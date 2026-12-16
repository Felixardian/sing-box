package httpdebug

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func mitmConfig(t *testing.T, content string) *MITMConfig {
	t.Helper()
	var config MITMConfig
	if err := json.Unmarshal([]byte(content), &config); err != nil {
		t.Fatal(err)
	}
	return &config
}

func TestDomainSelection(t *testing.T) {
	for _, test := range []struct {
		name, config, host string
		want               bool
	}{
		{"off", `{}`, "example.com", false},
		{"empty allowlist", `{"enabled":true}`, "any.example", false},
		{"exact", `{"enabled":true,"hosts":["EXAMPLE.com."]}`, "example.com", true},
		{"exact is not suffix", `{"enabled":true,"hosts":["example.com"]}`, "api.example.com", false},
		{"wildcard", `{"enabled":true,"hosts":["*.example.com"]}`, "api.example.com", true},
		{"wildcard not apex", `{"enabled":true,"hosts":["*.example.com"]}`, "example.com", false},
		{"suffix boundary", `{"enabled":true,"hosts":["*.example.com"]}`, "otherexample.com", false},
		{"ipv6", `{"enabled":true,"hosts":["::1"]}`, "[::1]", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := mitmConfig(t, test.config)
			if got := config.matches(Metadata{Host: test.host, Port: 443, Protocol: "tls"}); got != test.want {
				t.Fatalf("matches = %v, want %v", got, test.want)
			}
		})
	}
	for _, host := range []string{"https://example.com", "example.com:65536", "a..b", "-", "a[bc].test", ".example.com", "hello world", "example.com/"} {
		c := MITMConfig{Hosts: []string{host}}
		if c.validate() == nil {
			t.Errorf("accepted invalid filter %q", host)
		}
	}
	for _, invalid := range []string{`{"excluded_hosts":[]}`, `{"hosts":["<unknown>"]}`, `{"ports":[0]}`, `null`} {
		var c MITMConfig
		if json.Unmarshal([]byte(invalid), &c) == nil {
			t.Fatalf("accepted invalid MITM settings: %s", invalid)
		}
	}
	sc := scope{packages: []string{"com.test"}}
	if err := sc.validate(); err != nil {
		t.Fatal(err)
	}
	if sc.matches(Metadata{Host: "example.com", Port: 80, Protocol: "http"}) {
		t.Fatal("unknown application matched allowlist")
	}
	if !sc.matches(Metadata{Host: "example.com", Port: 80, Protocol: "http", Packages: []string{"com.shared", "com.test"}}) {
		t.Fatal("shared UID did not match")
	}
	e := testEngine(t)
	if e.Matches(Metadata{Host: "any.test", Port: 443, Protocol: "tls"}) {
		t.Fatal("empty processing enabled TLS interception")
	}
	if e.Matches(Metadata{Host: "any.test", Port: 80, Protocol: "http"}) {
		t.Fatal("empty processing claimed ordinary HTTP")
	}
}

func testEngine(t *testing.T) *Engine {
	t.Helper()
	e := newEngine(t.TempDir())
	t.Cleanup(e.Close)
	return e
}

// enableRewrite admits plain HTTP into the engine without changing it, the
// way an enabled profile rewrite program with no matching rule does.
func enableRewrite(t *testing.T, e *Engine) {
	t.Helper()
	e.rewrite = rewriteProgram(t, `{"enabled":true}`).RewriteProgram
}

func debugClient(t *testing.T, e *Engine, origin string) *http.Client {
	t.Helper()
	var connections atomic.Int32
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		metadata := Metadata{ConnectionID: fmt.Sprintf("http-client-%d", connections.Add(1)),
			Host: "example.test", Port: 80, Protocol: "http", Outbound: "selected-proxy", Rule: "test rule", UID: 1234, Packages: []string{"com.test"}}
		client, server := net.Pipe()
		if !e.Handle(context.Background(), server, metadata, func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", origin)
		}, nil, nil) {
			t.Error("connection not processed")
			client.Close()
			server.Close()
		}
		return client, nil
	}}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

func TestHTTPStreamingBodiesHeadersAndOriginalRoute(t *testing.T) {
	var calls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if r.Host != "example.test" || r.Header.Get("X-Forwarded-For") != "original" {
			t.Error("request headers changed")
		}
		if r.URL.RawQuery != "q=1;raw=2&escaped=%2F" {
			t.Error("request query changed")
		}
		w.Header().Add("Set-Cookie", "first=1")
		w.Header().Add("Set-Cookie", "second=2")
		w.WriteHeader(201)
		_, _ = w.Write(body)
	}))
	defer origin.Close()
	e := testEngine(t)
	enableRewrite(t, e)
	client := debugClient(t, e, origin.Listener.Addr().String())
	body := strings.Repeat("payload", 1000)
	for i := 0; i < 2; i++ {
		req, _ := http.NewRequest("POST", "http://example.test/path?q=1;raw=2&escaped=%2F", strings.NewReader(body))
		req.Header.Set("X-Forwarded-For", "original")
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || string(got) != body || response.StatusCode != 201 {
			t.Fatalf("response mismatch: status=%d bytes=%d want=%d error=%v", response.StatusCode, len(got), len(body), err)
		}
	}
	if calls.Load() != 2 {
		t.Fatal("request duplicated")
	}
}

func TestSSEVisibleBeforeCompletionAndEngineClose(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer origin.Close()
	e := testEngine(t)
	enableRewrite(t, e)
	client := debugClient(t, e, origin.Listener.Addr().String())
	response, err := client.Get("http://example.test/events")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	line, err := bufio.NewReader(response.Body).ReadString('\n')
	if err != nil || line != "data: first\n" {
		t.Fatalf("stream not flushed: %q, %v", line, err)
	}
	stopped := make(chan struct{})
	go func() { e.Close(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("stop leaked a stream")
	}
}

func TestTLSRequiresAuthorityAndStoppedEngineRejectsHTTP(t *testing.T) {
	e := testEngine(t)
	e.mitm = mitmConfig(t, `{"enabled":true,"hosts":["test.example"]}`)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if e.Handle(context.Background(), a, Metadata{Host: "test.example", Port: 443, Protocol: "tls"}, nil, nil, nil) {
		t.Fatal("TLS was intercepted")
	}
	e.Close()
	if e.Handle(context.Background(), a, Metadata{Port: 80, Protocol: "http"}, nil, nil, nil) {
		t.Fatal("closed engine accepted a connection")
	}
}

func TestWebSocketUpgradeForwardsFramesAndStops(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, stream, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = stream.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
		if err := stream.Flush(); err != nil {
			return
		}
		for {
			frame, err := readWebSocketFrame(stream, true, false)
			if err != nil {
				return
			}
			var payload bytes.Buffer
			if err = readWebSocketPayload(context.Background(), stream, frame, nil, &payload); err != nil {
				return
			}
			if err = writeWebSocketFrame(context.Background(), conn, frame.opcode, frame.final, false, false,
				bytes.NewReader(payload.Bytes()), int64(payload.Len())); err != nil {
				return
			}
			if frame.opcode == webSocketClose {
				return
			}
		}
	}))
	defer origin.Close()
	e := testEngine(t)
	enableRewrite(t, e)
	client, inbound := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	if !e.Handle(context.Background(), inbound, Metadata{Host: "example.test", Port: 80, Protocol: "http"},
		func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", origin.Listener.Addr().String())
		}, nil, nil) {
		t.Fatal("upgrade was not processed")
	}
	_, err := io.WriteString(client, "GET /socket HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	response, err := http.ReadResponse(reader, nil)
	if err != nil || response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatal("upgrade failed", err)
	}
	if err := writeWebSocketFrame(context.Background(), client, webSocketText, true, false, true, strings.NewReader("ok"), 2); err != nil {
		t.Fatal(err)
	}
	echo, err := readWebSocketFrame(reader, false, false)
	var payload bytes.Buffer
	if err == nil {
		err = readWebSocketPayload(context.Background(), reader, echo, nil, &payload)
	}
	if err != nil || echo.opcode != webSocketText || payload.String() != "ok" {
		t.Fatal("upgraded stream changed the frame", err)
	}
	if err := writeWebSocketFrame(context.Background(), client, webSocketText, true, false, true, strings.NewReader("ok"), 2); err != nil {
		t.Fatal("second WebSocket frame failed:", err)
	}
	echo, err = readWebSocketFrame(reader, false, false)
	payload.Reset()
	if err == nil {
		err = readWebSocketPayload(context.Background(), reader, echo, nil, &payload)
	}
	if err != nil || payload.String() != "ok" {
		t.Fatal("WebSocket did not continue", err)
	}
	e.Close()
}
