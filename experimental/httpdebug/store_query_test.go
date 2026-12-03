package httpdebug

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"slices"
	"sync"
	"testing"
)

func TestCaptureQueryPagesSearchesAndExportsUnloadedHistory(t *testing.T) {
	store, request := bodyTestStore(t)
	ids := make([]string, 351)
	for i := range ids {
		r := request.Clone(request.Context())
		r.URL, _ = request.URL.Parse(fmt.Sprintf("/history-%03d", i))
		ids[i] = store.begin(Metadata{ConnectionID: "shared", Packages: []string{"com.example"}}, r, 4)
		store.mu.Lock()
		store.records[ids[i]].StartedAt = int64(i + 1)
		store.mu.Unlock()
		store.finish(ids[i])
	}
	query := CaptureQuery{Limit: 50, Parents: map[string]string{"shared": "process", "other": "udp"}}
	first, err := store.Query(query)
	if err != nil || len(first.Items) != 50 || first.Total != 351 || !first.HasMore || first.HARCount != 351 ||
		!slices.Equal(first.Represented, []string{"shared"}) || first.IDs[0] != ids[350] {
		t.Fatalf("unbounded or incomplete first page: items=%d total=%d err=%v", len(first.Items), first.Total, err)
	}
	query.Offset = 300
	tail, err := store.Query(query)
	if err != nil || len(tail.Items) != 50 || tail.IDs[0] != ids[50] || tail.IDs[49] != ids[1] || !tail.HasMore {
		t.Fatalf("lost older history: %+v %v", tail, err)
	}
	query.Offset = 350
	last, err := store.Query(query)
	if err != nil || !slices.Equal(last.IDs, []string{ids[0]}) || last.HasMore {
		t.Fatalf("invalid last page: %+v %v", last, err)
	}
	query.Offset = 0
	query.Query = "COM.EXAMPLE history-000 PROCESS"
	found, err := store.Query(query)
	if err != nil || found.Total != 1 || !slices.Equal(found.IDs, []string{ids[0]}) {
		t.Fatalf("search did not include saved and observed parent fields: %+v %v", found, err)
	}
	selection, err := store.SelectHAR(query)
	if err != nil || !slices.Equal(selection, []string{ids[0]}) {
		t.Fatalf("filtered export lost an unloaded record: %v %v", selection, err)
	}
	query.Query = ""
	selection, err = store.SelectHAR(query)
	if err != nil || len(selection) != 351 || selection[0] != ids[350] {
		t.Fatalf("HAR selection was limited to the UI page: %d %v", len(selection), err)
	}
	store.Clear()
	store.finish(store.begin(Metadata{}, request, 4))
	var output bytes.Buffer
	if err := store.WriteHARSelection(&output, selection); err != nil {
		t.Fatal(err)
	}
	var document struct{ Log struct{ Entries []any } }
	if err := json.Unmarshal(output.Bytes(), &document); err != nil || len(document.Log.Entries) != 0 {
		t.Fatal("cleared export selection expanded to new records", err)
	}
}

func TestCaptureQueryDeltasAndFiltersRetainIndependentRequestState(t *testing.T) {
	store, request := bodyTestStore(t)
	finished := store.begin(Metadata{ConnectionID: "idle"}, request, 4)
	store.finish(finished)
	live := store.begin(Metadata{ConnectionID: "active", Outbound: "node"}, request, 4)
	domain := store.begin(Metadata{ConnectionID: "domain"}, request, 4)
	store.domainOnly(domain)
	raw := store.begin(Metadata{RawTCP: true, ConnectionID: "raw"}, request, 4)
	store.finish(raw)
	query := CaptureQuery{Limit: 1, Filter: "Active", Parents: map[string]string{"active": "", "idle": "", "domain": ""}}
	page, err := store.Query(query)
	if err != nil || !slices.Equal(page.IDs, []string{live}) || !slices.Equal(page.Represented, []string{"active"}) || page.HARCount != 1 {
		t.Fatalf("domain observation or finished HTTP work treated as active: %+v %v", page, err)
	}
	query.Known = page.Versions
	store.appendBody(live, true, []byte("response is larger than its retained prefix"))
	store.finish(live)
	query.Filter = "Captured"
	query.ConnectionID = "active"
	next, err := store.Query(query)
	if err != nil || len(next.Items) != 1 || !next.Items[0].Complete || next.Items[0].ResponseBytes <= 4 {
		t.Fatalf("delta did not replace the completed request or body counts: %+v %v", next, err)
	}
	query.Known = next.Versions
	unchanged, err := store.Query(query)
	if err != nil || len(unchanged.Items) != 0 || !slices.Equal(unchanged.IDs, []string{live}) {
		t.Fatalf("unchanged summary crossed the bridge again: %+v %v", unchanged, err)
	}
	query.ConnectionID = ""
	query.Filter = "Finished"
	query.Limit = 10
	page, err = store.Query(query)
	if err != nil || page.Total != 4 || page.HARCount != 2 {
		t.Fatalf("finished or non-HTTP filter mismatch: %+v %v", page, err)
	}
	query.Filter = "Active"
	page, err = store.Query(query)
	if err != nil || len(page.Represented) != 0 || len(page.Items) != 0 {
		t.Fatal("idle keep-alive parent remains suppressed after HTTP completion", err)
	}
	store.Clear()
	page, err = store.Query(CaptureQuery{Limit: 50, Known: next.Versions})
	if err != nil || len(page.IDs) != 0 || page.CapturedTotal != 0 || len(page.Versions) != 0 {
		t.Fatal("clear retained an old page", err)
	}
}

func TestCaptureQueryRanksAndRepresentedParentsCoverTheWholeFilter(t *testing.T) {
	store, request := bodyTestStore(t)
	first := store.begin(Metadata{ConnectionID: "older"}, request, 4)
	store.appendBody(first, false, []byte("123456789"))
	store.finish(first)
	second := store.begin(Metadata{ConnectionID: "newer"}, request, 4)
	store.appendBody(second, true, []byte("123456789"))
	store.finish(second)
	store.mu.Lock()
	store.records[first].StartedAt = 1
	store.records[second].StartedAt = 2
	store.mu.Unlock()
	for _, test := range []struct{ sort, expected string }{{"Created", second}, {"Upload", first}, {"Download", second}, {"Speed", min(first, second)}} {
		page, err := store.Query(CaptureQuery{Limit: 1, Sort: test.sort, Parents: map[string]string{"older": "", "newer": "", "unrelated": ""}})
		if err != nil || !slices.Equal(page.IDs, []string{test.expected}) || !slices.Equal(page.Represented, []string{"newer", "older"}) {
			t.Fatalf("%s lost ranking or an unloaded parent's identity: %+v %v", test.sort, page, err)
		}
	}
}

func TestCaptureQueryRejectsInvalidRangesAndOptions(t *testing.T) {
	store, _ := bodyTestStore(t)
	for _, query := range []CaptureQuery{{}, {Limit: -1}, {Limit: 1, Offset: -1}, {Limit: 2, Offset: math.MaxInt},
		{Limit: 1, Filter: "unknown"}, {Limit: 1, Sort: "unknown"}} {
		if _, err := store.Query(query); err == nil {
			t.Fatalf("accepted invalid query: %+v", query)
		}
	}
	for _, value := range []string{`null`, `[]`, `{"limit":"50"}`, `{"limit":1.5}`, `{"unknown":true}`, `{} {}`, `{"parents":{"id":10}}`} {
		if _, err := DecodeCaptureQuery(value); err == nil {
			t.Fatal("accepted invalid JSON query", value)
		}
	}
}

func TestCaptureQueryRacesWithRecordingAndClear(t *testing.T) {
	store, request := bodyTestStore(t)
	var workers sync.WaitGroup
	workers.Go(func() {
		for range 25 {
			id := store.begin(Metadata{ConnectionID: "connection"}, request, 4)
			store.response(id, &http.Response{StatusCode: 200, Proto: "HTTP/1.1"})
			store.appendBody(id, true, []byte("response"))
			store.finish(id)
		}
	})
	for range 25 {
		page, err := store.Query(CaptureQuery{Limit: 5, Query: "example"})
		if err != nil || len(page.Items) > 5 || len(page.IDs) > 5 {
			t.Errorf("concurrent query failed: %+v %v", page, err)
		}
		store.Clear()
	}
	workers.Wait()
}

func TestCaptureQueryStructuredFiltersHeadersBodyAndSorting(t *testing.T) {
	store, baseReq := bodyTestStore(t)

	// 1. Fast GET 200 JSON with gzipped response body and custom header.
	req1 := baseReq.Clone(baseReq.Context())
	req1.Method = http.MethodGet
	req1.URL, _ = baseReq.URL.Parse("https://api.example.test/v1/items")
	req1.Header = http.Header{"X-Trace-Id": {"trace-alpha-99"}}
	id1 := store.begin(Metadata{Host: "api.example.test", Destination: "api.example.test:443"}, req1, 4096)
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write([]byte(`{"message":"Hello Compressed World","ok":true}`))
	_ = gzw.Close()
	store.response(id1, &http.Response{
		StatusCode: 200,
		Proto:      "HTTP/2.0",
		Header: http.Header{
			"Content-Type":     {"application/json; charset=utf-8"},
			"Content-Encoding": {"gzip"},
			"X-Server":         {"edge-01"},
		},
	})
	store.appendBody(id1, true, gzBuf.Bytes())
	store.finish(id1)

	// 2. Slow POST 502 HTML with request body and error header.
	req2 := baseReq.Clone(baseReq.Context())
	req2.Method = http.MethodPost
	req2.URL, _ = baseReq.URL.Parse("https://checkout.shop.test/pay")
	req2.Header = http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Authorization": {"Bearer secret-xyz"}}
	id2 := store.begin(Metadata{Host: "checkout.shop.test", Destination: "checkout.shop.test:443", Source: "192.0.2.1:54321"}, req2, 4096)
	store.appendBody(id2, false, []byte("order=42&note=urgent+retry"))
	store.response(id2, &http.Response{
		StatusCode: 502,
		Proto:      "HTTP/1.1",
		Header:     http.Header{"Content-Type": {"text/html; charset=utf-8"}},
	})
	store.appendBody(id2, true, []byte("<html>Bad Gateway</html>"))
	store.finish(id2)

	// 3. Medium DELETE 404 SSE.
	req3 := baseReq.Clone(baseReq.Context())
	req3.Method = http.MethodDelete
	req3.URL, _ = baseReq.URL.Parse("https://events.example.test/stream")
	id3 := store.begin(Metadata{Host: "events.example.test", Destination: "events.example.test:443"}, req3, 4096)
	store.response(id3, &http.Response{
		StatusCode: 404,
		Proto:      "HTTP/2.0",
		Header:     http.Header{"Content-Type": {"text/event-stream"}},
	})
	store.finish(id3)

	store.mu.Lock()
	store.records[id1].DurationMS = 45
	store.records[id2].DurationMS = 1250
	store.records[id3].DurationMS = 300
	store.mu.Unlock()

	assertIDs := func(name string, q CaptureQuery, want []string) {
		t.Helper()
		q.Limit = 20
		page, err := store.Query(q)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", name, err)
		}
		if !slices.Equal(page.IDs, want) {
			t.Fatalf("%s: got IDs %v, want %v", name, page.IDs, want)
		}
	}

	assertIDs("method single", CaptureQuery{Query: "method:post"}, []string{id2})
	assertIDs("method csv", CaptureQuery{Query: "method:get,delete", Sort: "Duration"}, []string{id3, id1})
	assertIDs("status 2xx", CaptureQuery{Query: "status:2xx"}, []string{id1})
	assertIDs("status err", CaptureQuery{Query: "status:err", Sort: "Status"}, []string{id2, id3})
	assertIDs("status range", CaptureQuery{Query: "status:400-505", Sort: "Status"}, []string{id2, id3})
	assertIDs("status negated", CaptureQuery{Query: "-status:200", Sort: "Status"}, []string{id2, id3})
	assertIDs("type json", CaptureQuery{Query: "type:json"}, []string{id1})
	assertIDs("type sse", CaptureQuery{Query: "type:sse"}, []string{id3})
	assertIDs("type html,json", CaptureQuery{Query: "type:html,json", Sort: "Duration"}, []string{id2, id1})
	assertIDs("host filter", CaptureQuery{Query: "host:shop.test"}, []string{id2})
	assertIDs("header name", CaptureQuery{Query: "header:authorization"}, []string{id2})
	assertIDs("header name=value", CaptureQuery{Query: "header:x-trace-id=alpha-99"}, []string{id1})
	assertIDs("header response", CaptureQuery{Query: "header:x-server:edge-01"}, []string{id1})
	assertIDs("min-ms", CaptureQuery{Query: "min-ms:200", Sort: "Duration"}, []string{id2, id3})
	assertIDs("duration gt", CaptureQuery{Query: "duration:>1s"}, []string{id2})
	assertIDs("size min-bytes", CaptureQuery{Query: "min-bytes:40", Sort: "Duration"}, []string{id2, id1})
	assertIDs("body gzip decoded quoted", CaptureQuery{Query: `body:"compressed world"`}, []string{id1})
	assertIDs("reqbody only", CaptureQuery{Query: "reqbody:urgent+retry"}, []string{id2})
	assertIDs("resbody only", CaptureQuery{Query: `resbody:"bad gateway"`}, []string{id2})
	assertIDs("negated body", CaptureQuery{Query: "-body:gateway", Sort: "Duration"}, []string{id3, id1})
	assertIDs("colon free word compatibility", CaptureQuery{Query: "192.0.2.1:54321"}, []string{id2})
	assertIDs("sort duration", CaptureQuery{Sort: "Duration"}, []string{id2, id3, id1})
	assertIDs("sort status", CaptureQuery{Sort: "Status"}, []string{id2, id3, id1})

	// Summary exposes normalized Content-Type.
	page, err := store.Query(CaptureQuery{Limit: 10, Query: "type:json"})
	if err != nil || len(page.Items) != 1 || page.Items[0].ContentType != "application/json" {
		t.Fatalf("expected application/json contentType in summary: %+v err=%v", page.Items, err)
	}

	// SelectHAR respects structured body and header filters.
	harIDs, err := store.SelectHAR(CaptureQuery{Query: `header:x-trace-id=alpha resbody:"compressed world"`})
	if err != nil || !slices.Equal(harIDs, []string{id1}) {
		t.Fatalf("SelectHAR failed for structured body/header query: %v err=%v", harIDs, err)
	}
}

func TestCaptureQueryFiltersStreamMessagesByParentDirectionOpcodeAndOldest(t *testing.T) {
	store, baseReq := bodyTestStore(t)

	handshakeReq := baseReq.Clone(baseReq.Context())
	handshakeReq.URL, _ = baseReq.URL.Parse("https://ws.example.test/chat")
	parentA := store.begin(Metadata{ConnectionID: "ws-conn-1", StreamID: "stream-a"}, handshakeReq, 4096)
	store.response(parentA, &http.Response{
		StatusCode: 101,
		Proto:      "HTTP/1.1",
		Header:     http.Header{"Upgrade": {"websocket"}},
	})
	store.finish(parentA)

	parentB := store.begin(Metadata{ConnectionID: "ws-conn-2", StreamID: "stream-b"}, handshakeReq, 4096)
	store.finish(parentB)

	makeMsg := func(parent, stream, direction string, opcode int, startedAt int64, body []byte) string {
		r := baseReq.Clone(baseReq.Context())
		r.Method = "WS"
		r.Proto = "WebSocket"
		r.URL, _ = baseReq.URL.Parse("wss://ws.example.test/chat")
		id := store.begin(Metadata{
			ConnectionID: "ws-conn-1",
			StreamID:     stream,
			ParentID:     parent,
			Direction:    direction,
			Opcode:       opcode,
		}, r, 4096)
		store.appendBody(id, direction == "server", body)
		store.mu.Lock()
		store.records[id].StartedAt = startedAt
		store.mu.Unlock()
		store.finish(id)
		return id
	}

	m1 := makeMsg(parentA, "stream-a", "client", webSocketText, 1000, []byte(`{"type":"hello","tag":"alpha"}`))
	m2 := makeMsg(parentA, "stream-a", "server", webSocketBinary, 2000, []byte{0x01, 0x02, 0x03})
	m3 := makeMsg(parentA, "stream-a", "server", webSocketText, 3000, []byte(`{"type":"reply","tag":"beta"}`))
	_ = makeMsg(parentB, "stream-b", "client", webSocketText, 2500, []byte(`{"type":"other"}`))

	assertIDs := func(name string, q CaptureQuery, want []string) {
		t.Helper()
		q.Limit = 20
		page, err := store.Query(q)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", name, err)
		}
		if !slices.Equal(page.IDs, want) {
			t.Fatalf("%s: got IDs %v, want %v", name, page.IDs, want)
		}
	}

	assertIDs("parent newest", CaptureQuery{ParentID: parentA}, []string{m3, m2, m1})
	assertIDs("parent oldest", CaptureQuery{ParentID: parentA, Sort: "Oldest"}, []string{m1, m2, m3})
	assertIDs("direction server", CaptureQuery{ParentID: parentA, Direction: "server", Sort: "Oldest"}, []string{m2, m3})
	assertIDs("direction client", CaptureQuery{ParentID: parentA, Direction: "client", Sort: "Oldest"}, []string{m1})
	assertIDs("opcode binary", CaptureQuery{ParentID: parentA, Opcode: webSocketBinary, Sort: "Oldest"}, []string{m2})
	assertIDs("opcode text", CaptureQuery{ParentID: parentA, Opcode: webSocketText, Sort: "Oldest"}, []string{m1, m3})
	assertIDs("parent + body search", CaptureQuery{ParentID: parentA, Query: `body:"alpha"`, Sort: "Oldest"}, []string{m1})

	// Pagination in Oldest order.
	page, err := store.Query(CaptureQuery{ParentID: parentA, Sort: "Oldest", Offset: 1, Limit: 1})
	if err != nil || !slices.Equal(page.IDs, []string{m2}) || page.Total != 3 || !page.HasMore {
		t.Fatalf("expected paged oldest slice [%s] total=3 hasMore=true, got %+v err=%v", m2, page, err)
	}

	// Validation rejects unknown direction or opcode.
	for _, invalid := range []CaptureQuery{
		{Limit: 1, Direction: "both"},
		{Limit: 1, Opcode: 9},
	} {
		if _, err := store.Query(invalid); err == nil {
			t.Fatalf("expected validation error for %+v", invalid)
		}
	}

	// DecodeCaptureQuery accepts parentId, direction, opcode.
	decoded, err := DecodeCaptureQuery(`{"parentId":"p1","direction":"server","opcode":2,"sort":"Oldest","limit":50}`)
	if err != nil || decoded.ParentID != "p1" || decoded.Direction != "server" || decoded.Opcode != 2 || decoded.Sort != "Oldest" {
		t.Fatalf("unexpected decoded query: %+v err=%v", decoded, err)
	}
}
