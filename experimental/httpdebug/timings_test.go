package httpdebug

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

func TestMeasuredExchangeTimingsAndHARTimings(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(15 * time.Millisecond)
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		time.Sleep(15 * time.Millisecond)
		_, _ = io.WriteString(w, "timed-response")
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(parsed.Port())
	config := Config{Ports: []uint16{uint16(port)}, BodyLimit: DefaultBodyLimit}
	engine := newEngine(config, store)
	defer engine.Close()

	clientConn, proxyConn := net.Pipe()
	done := make(chan struct{})
	metadata := Metadata{
		ConnectionID: "conn-timing",
		Protocol:     "http",
		Host:         parsed.Hostname(),
		Port:         uint16(port),
		Destination:  parsed.Host,
	}
	if !engine.Handle(context.Background(), proxyConn, metadata, func(ctx context.Context) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", parsed.Host)
	}, nil, func(error) { close(done) }) {
		t.Fatal("engine did not handle HTTP connection")
	}

	transport := &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) { return clientConn, nil },
	}
	client := &http.Client{Transport: transport}
	for i := range 2 {
		resp, err := client.Get(server.URL + "/step/" + strconv.Itoa(i))
		if err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	transport.CloseIdleConnections()
	clientConn.Close()
	<-done

	page := store.Page(10, "")
	if len(page.Items) != 2 {
		t.Fatalf("expected 2 captured requests, got %d", len(page.Items))
	}
	// Page returns newest first.
	second, err := store.Detail(page.Items[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.Detail(page.Items[1].ID)
	if err != nil {
		t.Fatal(err)
	}
	if first.Timings == nil || second.Timings == nil {
		t.Fatalf("expected measured timings on both exchanges: first=%+v second=%+v", first.Timings, second.Timings)
	}
	if first.Timings.ConnectMS < 0 || first.Timings.SendMS < 0 || first.Timings.WaitMS < 10 || first.Timings.ReceiveMS < 10 {
		t.Fatalf("unexpected first timings: %+v", first.Timings)
	}
	if second.Timings.ConnectMS != -1 || second.Timings.TLSMS != -1 {
		t.Fatalf("reused keep-alive request should not report connect/tls: %+v", second.Timings)
	}
	if second.Timings.SendMS < 0 || second.Timings.WaitMS < 10 || second.Timings.ReceiveMS < 10 {
		t.Fatalf("unexpected second timings: %+v", second.Timings)
	}

	var harBuf bytes.Buffer
	if err := store.WriteHARSelection(&harBuf, []string{first.ID}); err != nil {
		t.Fatal(err)
	}
	var har struct {
		Log struct {
			Entries []struct {
				Comment string           `json:"comment"`
				Timings map[string]int64 `json:"timings"`
				BBox    map[string]any   `json:"_bBox"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(harBuf.Bytes(), &har); err != nil {
		t.Fatal(err)
	}
	if len(har.Log.Entries) != 1 {
		t.Fatalf("expected 1 HAR entry, got %d", len(har.Log.Entries))
	}
	entry := har.Log.Entries[0]
	if entry.Comment != "" {
		t.Fatalf("measured HAR entry should not emit total-only placeholder comment: %q", entry.Comment)
	}
	if entry.BBox["timingAccuracy"] != "measured" {
		t.Fatalf("unexpected timingAccuracy: %v", entry.BBox["timingAccuracy"])
	}
	if entry.Timings["wait"] < 10 || entry.Timings["receive"] < 10 || entry.Timings["connect"] < 0 {
		t.Fatalf("unexpected HAR timings: %+v", entry.Timings)
	}
}

func TestHARTimingsConnectIncludesSSLAndLegacyFallback(t *testing.T) {
	measured := harTimings(&ExchangeTimings{
		DNSMS:     4,
		ConnectMS: 12,
		TLSMS:     25,
		SendMS:    1,
		WaitMS:    40,
		ReceiveMS: 8,
	})
	if measured["dns"] != 4 || measured["connect"] != 37 || measured["ssl"] != 25 ||
		measured["send"] != 1 || measured["wait"] != 40 || measured["receive"] != 8 {
		t.Fatalf("unexpected HAR timings conversion: %+v", measured)
	}

	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://legacy.test/old", nil)
	id := store.begin(Metadata{Host: "legacy.test", Protocol: "http"}, req, DefaultBodyLimit)
	store.response(id, &http.Response{StatusCode: http.StatusOK, Proto: "HTTP/1.1", Header: make(http.Header), Body: http.NoBody})
	store.finish(id)

	var harBuf bytes.Buffer
	if err := store.WriteHARSelection(&harBuf, []string{id}); err != nil {
		t.Fatal(err)
	}
	var har struct {
		Log struct {
			Entries []struct {
				Comment string         `json:"comment"`
				BBox    map[string]any `json:"_bBox"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(harBuf.Bytes(), &har); err != nil {
		t.Fatal(err)
	}
	if len(har.Log.Entries) != 1 || har.Log.Entries[0].BBox["timingAccuracy"] != "total-only" || har.Log.Entries[0].Comment == "" {
		t.Fatalf("legacy record without timings should keep total-only fallback: %+v", har.Log.Entries)
	}
}
