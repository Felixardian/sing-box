package httpdebug

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type replaySeen struct {
	method, target, host, agent, header, encoding, body, length string
}

func replayOrigin(t *testing.T) (*httptest.Server, <-chan replaySeen, RewriteDialFunc, *[]string) {
	t.Helper()
	requests := make(chan replaySeen, 4)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, agent := r.Header["User-Agent"]
		requests <- replaySeen{r.Method, r.URL.RequestURI(), r.Host, map[bool]string{true: "sent"}[agent], r.Header.Get("X-A") + r.Header.Get("X-B"),
			r.Header.Get("Content-Encoding"), string(body), r.Header.Get("Content-Length")}
		w.Header().Set("X-Replayed", "1")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("reply:" + string(body)))
	}))
	t.Cleanup(origin.Close)
	dialed := new([]string)
	dial := func(ctx context.Context, address string) (net.Conn, error) {
		*dialed = append(*dialed, address)
		return (&net.Dialer{}).DialContext(ctx, "tcp", origin.Listener.Addr().String())
	}
	return origin, requests, dial, dialed
}

func TestReplayResendsCapturedRequestAsNewRecord(t *testing.T) {
	origin, requests, dial, dialed := replayOrigin(t)
	e, store := testEngine(t, Config{})
	client := debugClient(t, e, origin.Listener.Addr().String())
	request, _ := http.NewRequest("POST", "http://example.test/submit?x=1", strings.NewReader("payload"))
	request.Header.Set("X-A", "1")
	request.Header.Set("Content-Encoding", "identity")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	response.Body.Close()
	<-requests
	source := waitComplete(t, store, 1)[0].ID

	result, err := store.Replay(context.Background(), source, `{}`, dial, nil)
	if err != nil || result.ID == "" || result.ID == source || result.Status != http.StatusAccepted || result.Error != "" {
		t.Fatalf("replay result: %+v %v", result, err)
	}
	if got := <-requests; got != (replaySeen{"POST", "/submit?x=1", "example.test", "sent", "1", "identity", "payload", "7"}) {
		t.Fatalf("server did not receive the captured request: %+v", got)
	}
	if len(*dialed) != 1 || (*dialed)[0] != "example.test:80" {
		t.Fatalf("replay did not use the routed destination: %v", *dialed)
	}
	waitComplete(t, store, 2)
	d, err := store.detailWithBodies(result.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.Metadata.Inbound != "b-box-replay" || d.Metadata.CaptureSource != "Replay" || d.Metadata.Destination != "example.test:80" || d.Metadata.UID != -1 ||
		!strings.Contains(d.Note, source) || d.Error != "" || d.Request.Method != "POST" || d.Request.URL != "http://example.test/submit?x=1" ||
		string(d.RequestBody) != "payload" || d.Response.Status != http.StatusAccepted || string(d.ResponseBody) != "reply:payload" ||
		headerValue(d.Response, "X-Replayed") != "1" || !d.Request.BodyComplete || !d.Response.BodyComplete {
		t.Fatalf("replay record: %+v", d.Exchange)
	}

	options, _ := json.Marshal(map[string]any{"method": "put", "url": "http://other.test:8080/new", "headers": []Header{{"X-B", "2"}, {"Content-Encoding", "gzip"}, {"Content-Length", "99"}, {"Connection", "close"}},
		"body": base64.StdEncoding.EncodeToString([]byte("edited"))})
	result, err = store.Replay(context.Background(), source, string(options), dial, nil)
	if err != nil || result.Status != http.StatusAccepted || result.Error != "" {
		t.Fatalf("edited replay result: %+v %v", result, err)
	}
	if got := <-requests; got != (replaySeen{"PUT", "/new", "other.test:8080", "", "2", "", "edited", "6"}) {
		t.Fatalf("server did not receive the edited request: %+v", got)
	}
	if (*dialed)[1] != "other.test:8080" {
		t.Fatalf("edited replay destination: %v", *dialed)
	}
	waitComplete(t, store, 3)
	d, err = store.detailWithBodies(result.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.Request.Method != "PUT" || string(d.RequestBody) != "edited" || headerValue(d.Request, "User-Agent") != "" || !strings.Contains(d.Note, "Content-Encoding removed") {
		t.Fatalf("edited replay record: %+v", d.Exchange)
	}
}

func TestReplayRejectsWhatItCannotReproduce(t *testing.T) {
	origin, requests, dial, dialed := replayOrigin(t)
	e, store := testEngine(t, Config{BodyLimit: 4})
	client := debugClient(t, e, origin.Listener.Addr().String())
	response, err := client.Post("http://example.test/long", "text/plain", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	response.Body.Close()
	<-requests
	source := waitComplete(t, store, 1)[0].ID
	for name, call := range map[string][2]string{
		"truncated body": {source, `{}`}, "unknown record": {strings.Repeat("0", 32), `{}`}, "invalid ID": {"../x", `{}`},
		"unknown option": {source, `{"follow":true}`}, "relative URL": {source, `{"url":"/path","body":""}`},
		"upgrade": {source, `{"headers":[{"name":"Upgrade","value":"websocket"}],"body":""}`},
		"method":  {source, `{"method":"CONNECT","body":""}`}, "body": {source, `{"body":"***"}`},
	} {
		if result, err := store.Replay(context.Background(), call[0], call[1], dial, nil); err == nil {
			t.Fatalf("%s was replayed: %+v", name, result)
		}
	}
	if len(*dialed) != 0 || len(store.Page(0, "").Items) != 1 {
		t.Fatal("a rejected replay dialed or left a record")
	}

	// A replacement body makes a truncated capture replayable; the body limit follows the source.
	result, err := store.Replay(context.Background(), source, `{"body":"bmV3IGJvZHk="}`, dial, nil)
	if err != nil || result.Error != "" {
		t.Fatalf("replay with a replacement body: %+v %v", result, err)
	}
	if got := <-requests; got.body != "new body" || got.length != "8" {
		t.Fatalf("replacement body not sent: %+v", got)
	}
	waitComplete(t, store, 2)
	d, err := store.detailWithBodies(result.ID)
	if err != nil || d.BodyLimit != 4 || string(d.RequestBody) != "new " || !d.Request.BodyTruncated {
		t.Fatalf("replay record ignores the source body limit: %+v %v", d, err)
	}

	// A failed send still leaves a record that explains it.
	failing := func(context.Context, string) (net.Conn, error) { return nil, errors.New("route rejected") }
	result, err = store.Replay(context.Background(), source, `{"body":""}`, failing, nil)
	if err != nil || result.ID == "" || !strings.Contains(result.Error, "route rejected") || result.Status != 0 {
		t.Fatalf("failed replay result: %+v %v", result, err)
	}
	// Pages list the newest record first.
	items := waitComplete(t, store, 3)
	if items[0].ID != result.ID || !strings.Contains(items[0].Error, "route rejected") {
		t.Fatalf("failed replay record: %+v", items[0])
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if result, err = store.Replay(cancelled, source, `{"body":""}`, dial, nil); err != nil || result.Error == "" {
		t.Fatalf("cancelled replay result: %+v %v", result, err)
	}
	waitComplete(t, store, 4)
}

func TestReplayUpdatesHostOnURLChangeUnlessExplicitlyEdited(t *testing.T) {
	origin, requests, dial, _ := replayOrigin(t)
	e, store := testEngine(t, Config{})
	client := debugClient(t, e, origin.Listener.Addr().String())
	req, _ := http.NewRequest("POST", "http://example.test/submit", strings.NewReader("payload"))
	req.Header.Set("X-A", "1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	<-requests
	source := waitComplete(t, store, 1)[0].ID

	// Changing URL host while keeping the pre-filled captured Host header must
	// still target the new URL's Host.
	opts, _ := json.Marshal(map[string]any{
		"url":     "http://new-host.test:8080/api",
		"headers": []Header{{Name: "Host", Value: "example.test"}, {Name: "X-B", Value: "2"}},
	})
	result, err := store.Replay(context.Background(), source, string(opts), dial, nil)
	if err != nil || result.Error != "" {
		t.Fatalf("replay with changed URL and unchanged Host failed: %+v %v", result, err)
	}
	if got := <-requests; got.host != "new-host.test:8080" || got.header != "2" {
		t.Fatalf("stale captured Host overrode new URL host: %+v", got)
	}

	// Explicitly editing Host to a distinct value must be respected.
	opts, _ = json.Marshal(map[string]any{
		"url":     "http://new-host.test:8080/api",
		"headers": []Header{{Name: "Host", Value: "explicit.vhost"}, {Name: "X-B", Value: "3"}},
	})
	result, err = store.Replay(context.Background(), source, string(opts), dial, nil)
	if err != nil || result.Error != "" {
		t.Fatalf("replay with explicit Host failed: %+v %v", result, err)
	}
	if got := <-requests; got.host != "explicit.vhost" || got.header != "3" {
		t.Fatalf("explicit Host was not preserved: %+v", got)
	}
}

func TestReplayCleansDigestAndConnectionHopByHopHeaders(t *testing.T) {
	seen := make(chan http.Header, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		seen <- r.Header.Clone()
		_, _ = w.Write([]byte("ok"))
	}))
	defer origin.Close()
	dial := func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", origin.Listener.Addr().String())
	}
	e, store := testEngine(t, Config{})
	client := debugClient(t, e, origin.Listener.Addr().String())
	req, _ := http.NewRequest("POST", "http://example.test/digest", strings.NewReader("old"))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	<-seen
	source := waitComplete(t, store, 1)[0].ID

	opts, _ := json.Marshal(map[string]any{
		"headers": []Header{
			{Name: "Connection", Value: "X-Secret-Hop, keep-alive"},
			{Name: "X-Secret-Hop", Value: "drop-me"},
			{Name: "Content-Digest", Value: "sha-256=:old:"},
			{Name: "Content-Range", Value: "bytes 0-2/3"},
			{Name: "X-Keep", Value: "yes"},
		},
		"body": base64.StdEncoding.EncodeToString([]byte("new-payload")),
	})
	result, err := store.Replay(context.Background(), source, string(opts), dial, nil)
	if err != nil || result.Error != "" {
		t.Fatalf("replay failed: %+v %v", result, err)
	}
	gotHeader := <-seen
	if gotHeader.Get("X-Secret-Hop") != "" || gotHeader.Get("Content-Digest") != "" || gotHeader.Get("Content-Range") != "" || gotHeader.Get("X-Keep") != "yes" {
		t.Fatalf("unexpected headers sent on replay: %+v", gotHeader)
	}
	waitComplete(t, store, 2)
	d, err := store.detailWithBodies(result.ID)
	if err != nil {
		t.Fatal(err)
	}
	if headerValue(d.Request, "Content-Length") != "11" {
		t.Fatalf("replay record missing Content-Length: %+v", d.Request.Headers)
	}
}

func TestReplayInheritsMITMServerVerification(t *testing.T) {
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("tls-ok"))
	}))
	defer tlsServer.Close()
	dial := func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", tlsServer.Listener.Addr().String())
	}
	e, store := testEngine(t, Config{})
	e.mitm = &MITMConfig{Enabled: true, H2: true, SkipServerCertVerify: true, BlockQUIC: true}
	recordingManager(t, e)

	// Record a plain HTTP source first, then replay it to https:// against the
	// self-signed TLS server without supplying roots.
	plainOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("plain"))
	}))
	defer plainOrigin.Close()
	client := debugClient(t, e, plainOrigin.Listener.Addr().String())
	resp, err := client.Get("http://example.test/start")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	source := waitComplete(t, store, 1)[0].ID

	result, err := store.Replay(context.Background(), source, `{"url":"https://selfsigned.test/secure"}`, dial, nil)
	if err != nil || result.Error != "" || result.Status != http.StatusOK {
		t.Fatalf("replay did not inherit MITM SkipServerCertVerify: %+v %v", result, err)
	}
}

func TestComposeSendsStandaloneRequestAndRecordsExchange(t *testing.T) {
	_, requests, dial, dialed := replayOrigin(t)
	_, store := testEngine(t, Config{})

	// Default method is GET with no prior capture record required.
	result, err := store.Compose(context.Background(), `{"url":"http://compose.test/ping?a=1"}`, dial, nil)
	if err != nil || result.ID == "" || result.Status != http.StatusAccepted || result.Error != "" {
		t.Fatalf("compose GET result: %+v %v", result, err)
	}
	if got := <-requests; got != (replaySeen{"GET", "/ping?a=1", "compose.test", "", "", "", "", ""}) {
		t.Fatalf("server did not receive composed GET: %+v", got)
	}
	if len(*dialed) != 1 || (*dialed)[0] != "compose.test:80" {
		t.Fatalf("compose destination: %v", *dialed)
	}
	waitComplete(t, store, 1)
	d, err := store.detailWithBodies(result.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.Metadata.Inbound != "b-box-replay" || d.Metadata.CaptureSource != "Composer" || d.Metadata.Destination != "compose.test:80" ||
		d.Request.Method != "GET" || d.Request.URL != "http://compose.test/ping?a=1" || d.Response.Status != http.StatusAccepted ||
		string(d.ResponseBody) != "reply:" || d.Timings == nil {
		t.Fatalf("composed GET record: %+v", d.Exchange)
	}

	// Custom method, Host, headers, body, and hop-by-hop/encoding sanitization.
	opts, _ := json.Marshal(map[string]any{
		"method": "post",
		"url":    "http://api.compose.test:8080/items",
		"headers": []Header{
			{Name: "Host", Value: "vhost.compose.test"},
			{Name: "X-A", Value: "9"},
			{Name: "Connection", Value: "X-Drop-Me"},
			{Name: "X-Drop-Me", Value: "secret"},
			{Name: "Content-Encoding", Value: "gzip"},
			{Name: "Content-Length", Value: "999"},
		},
		"body": base64.StdEncoding.EncodeToString([]byte(`{"ok":true}`)),
	})
	result, err = store.Compose(context.Background(), string(opts), dial, nil)
	if err != nil || result.Status != http.StatusAccepted || result.Error != "" {
		t.Fatalf("compose POST result: %+v %v", result, err)
	}
	if got := <-requests; got != (replaySeen{"POST", "/items", "vhost.compose.test", "", "9", "", `{"ok":true}`, "11"}) {
		t.Fatalf("server did not receive composed POST: %+v", got)
	}
	if (*dialed)[1] != "api.compose.test:8080" {
		t.Fatalf("compose POST destination: %v", *dialed)
	}
	waitComplete(t, store, 2)
	d, err = store.detailWithBodies(result.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.Request.Method != "POST" || string(d.RequestBody) != `{"ok":true}` || !strings.Contains(d.Note, "Content-Encoding removed") {
		t.Fatalf("composed POST record: %+v", d.Exchange)
	}

	// A failed composed request still records the error and returns the record ID.
	failing := func(context.Context, string) (net.Conn, error) { return nil, errors.New("route blocked") }
	result, err = store.Compose(context.Background(), `{"url":"http://compose.test/fail"}`, failing, nil)
	if err != nil || result.ID == "" || !strings.Contains(result.Error, "route blocked") || result.Status != 0 {
		t.Fatalf("failed compose result: %+v %v", result, err)
	}
	items := waitComplete(t, store, 3)
	if items[0].ID != result.ID || !strings.Contains(items[0].Error, "route blocked") {
		t.Fatalf("failed compose record: %+v", items[0])
	}
}

func TestComposeRejectsInvalidOptions(t *testing.T) {
	_, _, dial, dialed := replayOrigin(t)
	_, store := testEngine(t, Config{})
	for name, body := range map[string]string{
		"missing url":    `{}`,
		"relative url":   `{"url":"/only-path"}`,
		"empty method":   `{"method":"  ","url":"http://compose.test/a"}`,
		"connect method": `{"method":"CONNECT","url":"http://compose.test/a"}`,
		"upgrade header": `{"url":"http://compose.test/a","headers":[{"name":"Upgrade","value":"websocket"}]}`,
		"invalid base64": `{"url":"http://compose.test/a","body":"***"}`,
		"unknown field":  `{"url":"http://compose.test/a","follow":true}`,
	} {
		if result, err := store.Compose(context.Background(), body, dial, nil); err == nil {
			t.Fatalf("%s was accepted: %+v", name, result)
		}
	}
	if len(*dialed) != 0 || len(store.Page(0, "").Items) != 0 {
		t.Fatal("a rejected compose request dialed or left a record")
	}
}
