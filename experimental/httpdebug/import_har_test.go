package httpdebug

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestStoreImportHARStandardAndEdgeCases(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	pngBytes := []byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0x01}
	har := `{
  "log": {
    "version": "1.2",
    "creator": {"name": "Chrome", "version": "130"},
    "entries": [
      {
        "startedDateTime": "2026-01-10T12:00:00.000Z",
        "time": 125.4,
        "request": {
          "method": "POST",
          "url": "https://api.example.com/v1/login",
          "httpVersion": "h2",
          "headers": [
            {"name": "Accept", "value": "application/json"}
          ],
          "postData": {
            "mimeType": "application/x-www-form-urlencoded",
            "params": [
              {"name": "user", "value": "alice"},
              {"name": "note", "value": "a b"}
            ]
          },
          "bodySize": 19
        },
        "response": {
          "status": 200,
          "statusText": "OK",
          "httpVersion": "h2",
          "headers": [
            {"name": "Content-Type", "value": "application/json"},
            {"name": "Content-Encoding", "value": "gzip"}
          ],
          "content": {
            "size": 17,
            "mimeType": "application/json",
            "text": "{\"ok\":true,\"n\":1}"
          },
          "bodySize": 17
        },
        "timings": {
          "dns": 10,
          "connect": 45,
          "ssl": 25,
          "send": 2,
          "wait": 60,
          "receive": 8
        }
      },
      {
        "startedDateTime": "2026-01-10T12:00:01.000Z",
        "time": 30,
        "request": {
          "method": "GET",
          "url": "https://cdn.example.com/logo.png",
          "httpVersion": "HTTP/1.1",
          "headers": []
        },
        "response": {
          "status": 200,
          "httpVersion": "HTTP/1.1",
          "headers": [{"name": "Content-Type", "value": "image/png"}],
          "content": {
            "size": 6,
            "mimeType": "image/png",
            "encoding": "base64",
            "text": "` + base64.StdEncoding.EncodeToString(pngBytes) + `"
          }
        }
      },
      {
        "startedDateTime": "2026-01-10T12:00:02.000Z",
        "request": {
          "method": "GET",
          "url": "chrome-extension://ignored/path"
        },
        "response": {"status": 200}
      }
    ]
  }
}`

	res, err := store.ImportHAR(strings.NewReader(har))
	if err != nil {
		t.Fatalf("ImportHAR: %v", err)
	}
	if res.Imported != 2 || res.Skipped != 1 {
		t.Fatalf("unexpected import counts: %+v", res)
	}

	page := store.Page(10, "")
	if page.Total != 2 || len(page.Items) != 2 {
		t.Fatalf("unexpected page total: %+v", page)
	}
	// Newest first (logo.png at 12:00:01, login at 12:00:00).
	logoID := page.Items[0].ID
	loginID := page.Items[1].ID

	detail, err := store.Detail(loginID)
	if err != nil {
		t.Fatalf("Detail(login): %v", err)
	}
	if detail.Request.Protocol != "HTTP/2.0" {
		t.Fatalf("expected normalized HTTP/2.0, got %q", detail.Request.Protocol)
	}
	if detail.RequestPreview.Text != "user=alice&note=a+b" {
		t.Fatalf("unexpected synthesized form body: %+v", detail.RequestPreview)
	}
	// Decoded HAR response text must strip Content-Encoding so preview succeeds without gunzip error.
	if detail.ResponsePreview.Text != `{"ok":true,"n":1}` {
		t.Fatalf("unexpected decoded response preview: %+v", detail.ResponsePreview)
	}
	if hasHeaderFold(detail.Response.Headers, "Content-Encoding") {
		t.Fatalf("expected Content-Encoding stripped for decoded HAR text: %+v", detail.Response.Headers)
	}
	if detail.Timings == nil || detail.Timings.DNSMS != 10 || detail.Timings.ConnectMS != 20 || detail.Timings.TLSMS != 25 || detail.Timings.WaitMS != 60 {
		t.Fatalf("unexpected converted timings: %+v", detail.Timings)
	}

	logoDetail, err := store.Detail(logoID)
	if err != nil {
		t.Fatalf("Detail(logo): %v", err)
	}
	if logoDetail.Response.CapturedBytes != int64(len(pngBytes)) || logoDetail.ResponsePreview.Encoding != "base64" {
		t.Fatalf("unexpected binary response detail: %+v", logoDetail.ResponsePreview)
	}

	// Reopen store from disk to verify persistence and OpenStore invariants.
	reopened, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("reopen OpenStore: %v", err)
	}
	if reopened.Page(10, "api.example.com").Total != 1 {
		t.Fatalf("expected imported record persisted and searchable after reopen")
	}
}

func TestStoreExportImportHARRoundTripWithGzipAndTimings(t *testing.T) {
	srcDir := t.TempDir()
	src, err := OpenStore(srcDir)
	if err != nil {
		t.Fatalf("OpenStore src: %v", err)
	}

	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write([]byte(`{"roundtrip":"ok"}`))
	_ = gz.Close()

	req, _ := http.NewRequest("POST", "https://roundtrip.test/api?k=1", strings.NewReader(`{"req":1}`))
	req.Proto = "HTTP/2.0"
	req.Header.Set("Content-Type", "application/json")
	id := src.begin(Metadata{
		Host: "roundtrip.test", Port: 443, Protocol: "tls",
		Destination: "roundtrip.test:443", Inbound: "tun", Outbound: "direct",
	}, req, DefaultBodyLimit)
	src.appendBody(id, false, []byte(`{"req":1}`))
	src.bodyComplete(id, false)
	src.response(id, &http.Response{
		StatusCode: 201,
		Proto:      "HTTP/2.0",
		Header: http.Header{
			"Content-Type":     {"application/json"},
			"Content-Encoding": {"gzip"},
		},
	})
	src.appendBody(id, true, gzBuf.Bytes())
	src.bodyComplete(id, true)
	src.setTimings(id, &ExchangeTimings{DNSMS: 4, ConnectMS: 12, TLSMS: 18, SendMS: 1, WaitMS: 22, ReceiveMS: 3}, time.Now().Add(-5*time.Millisecond))
	src.finish(id)
	srcDetail, err := src.Detail(id)
	if err != nil {
		t.Fatalf("Detail src: %v", err)
	}
	if srcDetail.Timings == nil || srcDetail.Timings.ReceiveMS < 5 {
		t.Fatalf("expected non-zero src ReceiveMS, got %+v", srcDetail.Timings)
	}

	var exported bytes.Buffer
	if err := src.WriteHAR(&exported, ""); err != nil {
		t.Fatalf("WriteHAR: %v", err)
	}

	dstDir := t.TempDir()
	dst, err := OpenStore(dstDir)
	if err != nil {
		t.Fatalf("OpenStore dst: %v", err)
	}
	res, err := dst.ImportHAR(&exported)
	if err != nil {
		t.Fatalf("ImportHAR roundtrip: %v", err)
	}
	if res.Imported != 1 || res.Skipped != 0 {
		t.Fatalf("unexpected roundtrip counts: %+v", res)
	}
	page := dst.Page(10, "")
	if len(page.Items) != 1 {
		t.Fatalf("expected 1 imported item, got %d", len(page.Items))
	}
	detail, err := dst.Detail(page.Items[0].ID)
	if err != nil {
		t.Fatalf("Detail roundtrip: %v", err)
	}
	if detail.RequestPreview.Text != `{"req":1}` {
		t.Fatalf("unexpected request preview: %+v", detail.RequestPreview)
	}
	// _rawBody preserved raw gzip bytes AND Content-Encoding, so Store decompresses it cleanly.
	if detail.ResponsePreview.Text != `{"roundtrip":"ok"}` {
		t.Fatalf("unexpected decompressed response preview: %+v", detail.ResponsePreview)
	}
	if !hasHeaderFold(detail.Response.Headers, "Content-Encoding") {
		t.Fatalf("expected Content-Encoding preserved when _rawBody is present")
	}
	if detail.Timings == nil || *detail.Timings != *srcDetail.Timings {
		t.Fatalf("expected exact _bBox timings %+v preserved, got %+v", srcDetail.Timings, detail.Timings)
	}
	if detail.Metadata.Outbound != "direct" {
		t.Fatalf("expected _bBox metadata preserved, got %+v", detail.Metadata)
	}
}

func TestStoreImportHARValidationErrors(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	cases := []struct {
		name  string
		input string
	}{
		{"invalid json", `{not-json`},
		{"missing log", `{}`},
		{"missing entries", `{"log":{"version":"1.2"}}`},
		{"empty entries", `{"log":{"version":"1.2","entries":[]}}`},
		{"no valid http entries", `{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"ftp://example.com/a"}}]}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := store.ImportHAR(strings.NewReader(tc.input)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
