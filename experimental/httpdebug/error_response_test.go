package httpdebug

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestLocalHTTPErrorsReturnedToHTTP1AndHTTP2(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		for _, test := range []struct {
			name, method, body, rewrite, scripts, cause string
			status                                      int
			upstreamFailure                             bool
		}{
			{
				name: "request limit", method: http.MethodPost, body: "12345",
				rewrite: `{"enabled":true,"max_body_bytes":4,"body_rewrite":[{"pattern":".","phase":"request","regex":"old","replacement":"new"}]}`,
				status:  http.StatusRequestEntityTooLarge, cause: "max_body_bytes",
			},
			{
				name: "request processing", method: http.MethodGet,
				scripts: `{"http":[{"pattern":".","phase":"request","source":"$done({intentionalFailure:true});"}]}`,
				status:  http.StatusBadGateway, cause: "intentionalFailure",
			},
			{
				name: "upstream connection", method: http.MethodGet,
				status: http.StatusBadGateway, cause: "origin unavailable", upstreamFailure: true,
			},
			{
				name: "response processing", method: http.MethodGet,
				scripts: `{"http":[{"pattern":".","phase":"response","source":"$done({intentionalFailure:true});"}]}`,
				status:  http.StatusBadGateway, cause: "intentionalFailure",
			},
			{
				name: "HEAD upstream connection", method: http.MethodHead,
				status: http.StatusBadGateway, cause: "origin unavailable", upstreamFailure: true,
			},
			{
				name: "HEAD request processing", method: http.MethodHead,
				scripts: `{"http":[{"pattern":".","phase":"request","source":"$done({intentionalFailure:true});"}]}`,
				status:  http.StatusBadGateway, cause: "intentionalFailure",
			},
		} {
			t.Run(fmt.Sprintf("h2=%t/%s", h2, test.name), func(t *testing.T) {
				e := testEngine(t)
				if test.rewrite != "" {
					e.rewrite = rewriteProgram(t, test.rewrite).RewriteProgram
				}
				if test.scripts != "" {
					e.scripts = scriptProgram(t, test.scripts)
				}
				target, _ := url.Parse("http://example.test")
				upstream := roundTripperFunc(func(request *http.Request) (*http.Response, error) {
					if test.upstreamFailure {
						return nil, errors.New(test.cause)
					}
					return &http.Response{StatusCode: http.StatusOK, Proto: "HTTP/1.1", Header: http.Header{"X-Upstream": {"discarded"}},
						Body: io.NopCloser(strings.NewReader("upstream")), ContentLength: 8, Request: request}, nil
				})
				server := httptest.NewUnstartedServer(e.handler(Metadata{Host: "example.test", Port: 80, Protocol: "http"}, target, upstream, nil))
				server.EnableHTTP2 = h2
				server.StartTLS()
				defer server.Close()
				client := server.Client()
				client.Timeout = 3 * time.Second
				client.Transport.(*http.Transport).ForceAttemptHTTP2 = h2
				request, _ := http.NewRequest(test.method, server.URL+"/error", strings.NewReader(test.body))
				response, err := client.Do(request)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(response.Body)
				response.Body.Close()
				wantProtocol := 1
				if h2 {
					wantProtocol = 2
				}
				if err != nil || response.StatusCode != test.status || response.ProtoMajor != wantProtocol ||
					test.method != http.MethodHead && !strings.Contains(string(body), "B-box:") ||
					test.method == http.MethodHead && len(body) != 0 {
					t.Fatalf("wrong client response: status=%d protocol=%s body=%q error=%v", response.StatusCode, response.Proto, body, err)
				}
			})
		}
	}
}

type failingErrorWriter struct {
	header http.Header
	status int
	wrote  string
	limit  int
	err    error
}

func (w *failingErrorWriter) Header() http.Header    { return w.header }
func (w *failingErrorWriter) WriteHeader(status int) { w.status = status }
func (w *failingErrorWriter) Write(p []byte) (int, error) {
	n := min(len(p), w.limit)
	w.wrote += string(p[:n])
	return n, w.err
}

func TestLocalHTTPErrorWriteFailure(t *testing.T) {
	for _, test := range []struct {
		name  string
		limit int
		err   error
	}{
		{"no body accepted", 0, io.ErrClosedPipe},
		{"partial body accepted", 5, io.ErrClosedPipe},
		{"short write without error", 5, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			e := testEngine(t)
			target, _ := url.Parse("http://example.test")
			upstream := roundTripperFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("origin unavailable") })
			request := httptest.NewRequest(http.MethodGet, "http://example.test/error", nil)
			writer := &failingErrorWriter{header: make(http.Header), limit: test.limit, err: test.err}
			e.handler(Metadata{Host: "example.test", Port: 80, Protocol: "http"}, target, upstream, nil).ServeHTTP(writer, request)
			if writer.status != http.StatusBadGateway || len(writer.wrote) > test.limit {
				t.Fatalf("failed write: status=%d wrote=%q", writer.status, writer.wrote)
			}
		})
	}
}

func TestCancelledHTTPExchangeSendsNoErrorResponse(t *testing.T) {
	e := testEngine(t)
	target, _ := url.Parse("http://example.test")
	ctx, cancel := context.WithCancel(context.Background())
	request := httptest.NewRequest(http.MethodGet, "http://example.test/error", nil).WithContext(ctx)
	upstream := roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		cancel()
		return nil, request.Context().Err()
	})
	writer := &failingErrorWriter{header: make(http.Header), limit: 1024}
	e.handler(Metadata{Host: "example.test", Port: 80, Protocol: "http"}, target, upstream, nil).ServeHTTP(writer, request)
	if writer.status != 0 || writer.wrote != "" {
		t.Fatalf("cancelled exchange sent an error response: status=%d body=%q", writer.status, writer.wrote)
	}
}

func TestScriptAbortSendsNoLocalOrUpstreamResponse(t *testing.T) {
	for _, phase := range []string{"request", "response"} {
		t.Run(phase, func(t *testing.T) {
			e := testEngine(t)
			e.scripts = scriptProgram(t, fmt.Sprintf(`{"http":[{"pattern":".","phase":%q,"source":"$done({abort:true});"}]}`, phase))
			target, _ := url.Parse("http://example.test")
			upstream := roundTripperFunc(func(request *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Proto: "HTTP/1.1", Header: make(http.Header),
					Body: io.NopCloser(strings.NewReader("not sent")), ContentLength: 8, Request: request}, nil
			})
			writer := &failingErrorWriter{header: make(http.Header), limit: 1024}
			request := httptest.NewRequest(http.MethodGet, "http://example.test/error", nil)
			var recovered any
			func() {
				defer func() { recovered = recover() }()
				e.handler(Metadata{Host: "example.test", Port: 80, Protocol: "http"}, target, upstream, nil).ServeHTTP(writer, request)
			}()
			if recovered != http.ErrAbortHandler || writer.status != 0 || writer.wrote != "" {
				t.Fatalf("script abort sent a response: recovered=%v status=%d body=%q", recovered, writer.status, writer.wrote)
			}
		})
	}
}

func TestLocalHTTPAuthorityAndConnectErrors(t *testing.T) {
	for _, test := range []struct {
		name, host, method, protocol string
		status                       int
	}{
		{"invalid authority", "user@example.test", http.MethodGet, "http", http.StatusBadRequest},
		{"different TLS origin", "other.test", http.MethodGet, "tls", http.StatusMisdirectedRequest},
		{"nested CONNECT", "example.test", http.MethodConnect, "http", http.StatusNotImplemented},
	} {
		t.Run(test.name, func(t *testing.T) {
			e := testEngine(t)
			target, _ := url.Parse("https://example.test")
			request := httptest.NewRequest(test.method, "https://example.test/error", nil)
			request.Host = test.host
			writer := httptest.NewRecorder()
			e.handler(Metadata{Host: "example.test", Port: 443, Protocol: test.protocol}, target, nil, nil).ServeHTTP(writer, request)
			if writer.Code != test.status {
				t.Fatalf("local error status: %d, want %d", writer.Code, test.status)
			}
		})
	}
}

func TestStoppedServiceRejectsHTTP(t *testing.T) {
	e := testEngine(t)
	e.Close()
	target, _ := url.Parse("http://example.test")
	writer := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "http://example.test/error", nil)
	e.handler(Metadata{Host: "example.test", Port: 80, Protocol: "http"}, target, nil, nil).ServeHTTP(writer, request)
	if writer.Code != http.StatusServiceUnavailable {
		t.Fatal("stopped service did not reject the request")
	}
}
