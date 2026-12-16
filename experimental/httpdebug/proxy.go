package httpdebug

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

type DialFunc func(context.Context) (net.Conn, error)

type Engine struct {
	rewrite              *RewriteProgram
	mitm                 *MITMConfig
	scripts              *ScriptProgram
	scriptEnvironment    scriptEnvironment
	ca                   *authority
	directory            string
	ctx                  context.Context
	cancel               context.CancelFunc
	mu                   sync.Mutex
	wg                   sync.WaitGroup
	closed               bool
	connections          map[net.Conn]context.CancelFunc
	packetConnections    map[net.PacketConn]context.CancelFunc
	preparing            map[*tlsSelection]struct{}
	skipped              atomic.Int64
	warning              atomic.Pointer[string]
	tlsOpened            atomic.Int64
	tlsFailed            atomic.Int64
	tlsNoRequest         atomic.Int64
	blockedQUIC          atomic.Int64
	plaintextConnections atomic.Int64
	plaintextBytes       atomic.Int64
	parsedRequests       atomic.Int64
}

func newEngine(directory string) *Engine {
	e := &Engine{directory: directory, connections: make(map[net.Conn]context.CancelFunc), packetConnections: make(map[net.PacketConn]context.CancelFunc), preparing: make(map[*tlsSelection]struct{})}
	e.ctx, e.cancel = context.WithCancel(context.Background())
	return e
}

func (e *Engine) Candidate(metadata Metadata) bool {
	if metadata.Protocol == "tls" {
		return e.mitm.candidate(metadata)
	}
	return e.httpProgram(metadata) != nil || e.WantsRawTCP(metadata) || e.wantsWebSocket(metadata)
}

func (e *Engine) Matches(metadata Metadata) bool {
	if metadata.Protocol == "tls" {
		return e.mitm.matches(metadata)
	}
	return e.httpProgram(metadata) != nil || e.WantsRawTCP(metadata) || e.wantsWebSocket(metadata)
}

func (e *Engine) WantsQUIC(metadata Metadata) bool {
	metadata.Protocol = "tls"
	return e.mitm.candidate(metadata) && (e.mitm.BlockQUIC || e.H3Enabled())
}

// The caller must have observed a QUIC ClientHello, never just an IP/UDP port.
func (e *Engine) RejectQUIC(metadata Metadata) bool {
	metadata.Protocol = "tls"
	metadata.sniffedSNI = true
	if !e.mitm.matches(metadata) || !e.mitm.BlockQUIC || e.H3Enabled() {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return false
	}
	e.blockedQUIC.Add(1)
	return true
}

func (e *Engine) Handle(ctx context.Context, conn net.Conn, metadata Metadata, dial DialFunc, roots *x509.CertPool, onClose func(error)) bool {
	return e.HandleRouted(ctx, conn, metadata, dial, nil, roots, onClose)
}

func (e *Engine) HandleRouted(ctx context.Context, conn net.Conn, metadata Metadata, dial DialFunc, mapped RewriteDialFunc, roots *x509.CertPool, onClose func(error)) bool {
	selected, hasSelection := conn.(*selectedTLSConn)
	if hasSelection {
		defer selected.selection.release(false)
		if selected.selection.engine != e {
			return false
		}
	}
	if !e.Matches(metadata) || metadata.Protocol == "tls" && e.ca == nil {
		return false
	}
	e.mu.Lock()
	if e.closed || hasSelection && !selected.selection.held {
		e.mu.Unlock()
		e.connectionSkipped(metadata, "HTTP processing unavailable: service stopped or selection cancelled")
		return false
	}
	ctx, cancel := context.WithCancel(ctx)
	e.connections[conn] = cancel
	if hasSelection {
		selected.selection.detachLocked()
	} else {
		e.wg.Add(1)
	}
	e.mu.Unlock()
	go func() {
		defer e.wg.Done()
		stopClose := context.AfterFunc(ctx, func() { conn.Close() })
		err := e.serve(ctx, conn, metadata, dial, mapped, roots)
		stopClose()
		cancel()
		conn.Close()
		e.mu.Lock()
		delete(e.connections, conn)
		e.mu.Unlock()
		if onClose != nil {
			onClose(err)
		}
	}()
	return true
}

func (e *Engine) Close() {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.closed = true
	connections := maps.Clone(e.connections)
	packets := maps.Clone(e.packetConnections)
	e.mu.Unlock()
	e.cancel()
	// Selected TLS wrappers release lifecycle tracking in Close, which takes
	// e.mu too. Close transports after releasing the engine lock.
	for conn, cancel := range connections {
		cancel()
		conn.Close()
	}
	for conn, cancel := range packets {
		cancel()
		conn.Close()
	}
	e.wg.Wait()
}

func (e *Engine) serve(ctx context.Context, conn net.Conn, metadata Metadata, dial DialFunc, mapped RewriteDialFunc, roots *x509.CertPool) error {
	dial = bindDialLifetime(ctx, dial)
	transport := newTransport(dial)
	scheme := "http"
	if metadata.Protocol == "tls" {
		var cleanup func()
		var err error
		conn, transport, metadata, cleanup, err = e.openMITM(ctx, conn, metadata, dial, roots)
		if err != nil {
			return err
		}
		defer cleanup()
		if metadata.RawTCP {
			defer transport.CloseIdleConnections()
			upstream, err := transport.DialTLSContext(ctx, "tcp", "")
			if err != nil {
				return err
			}
			defer upstream.Close()
			return e.serveTCP(ctx, conn, upstream, metadata)
		}
		scheme = "https"
	} else {
		if metadata.RawTCP {
			upstream, err := dial(ctx)
			if err != nil {
				return err
			}
			defer upstream.Close()
			return e.serveTCP(ctx, conn, upstream, metadata)
		}
		e.plaintextConnections.Add(1)
	}
	defer transport.CloseIdleConnections()
	var mappedTransport *http.Transport
	if mapped != nil {
		mappedTransport = newRewriteTransport(ctx, mapped, roots)
		if e.mitm != nil {
			mappedTransport.ForceAttemptHTTP2 = e.mitm.H2
			mappedTransport.TLSClientConfig.NextProtos = e.mitm.httpProtocols()
			mappedTransport.TLSClientConfig.InsecureSkipVerify = e.mitm.SkipServerCertVerify
		}
		defer mappedTransport.CloseIdleConnections()
	}
	target := &url.URL{Scheme: scheme, Host: net.JoinHostPort(metadata.Host, strconv.Itoa(int(metadata.Port)))}
	process := e.handler(metadata, target, transport, mappedTransport)
	var received atomic.Bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		received.Store(true)
		process.ServeHTTP(w, request)
	})
	defer func() {
		if metadata.Protocol == "tls" && !received.Load() && ctx.Err() == nil && e.ctx.Err() == nil {
			e.tlsNoRequest.Add(1)
			reason := "TLS handshake completed but no HTTP request was received; possible certificate pinning or client cancellation"
			writeLog("warn", reason+"; connection="+metadata.ConnectionID+" host="+metadata.Host)
		}
	}()
	base := &http.Server{
		Handler: handler,
		// Go adds 4096 bytes of parser lookahead; leave integer headroom.
		MaxHeaderBytes: int(^uint(0)>>1) - 4096, ErrorLog: log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	h2 := &http2.Server{
		// SETTINGS uses uint32, and HTTP/2 frames have a 24-bit length.
		MaxConcurrentStreams: ^uint32(0), MaxReadFrameSize: 1<<24 - 1,
	}
	if metadata.Protocol == "tls" {
		if metadata.TLS != nil && metadata.TLS.ALPN == "h2" {
			h2.ServeConn(conn, &http2.ServeConnOpts{Context: ctx, BaseConfig: base, Handler: handler})
			return nil
		}
	} else {
		reader := bufio.NewReader(conn)
		prefix, _ := reader.Peek(3)
		conn = &bufferedConn{Conn: conn, reader: reader}
		if string(prefix) == "PRI" {
			h2.ServeConn(conn, &http2.ServeConnOpts{Context: ctx, BaseConfig: base, Handler: handler})
			return nil
		}
	}
	listener := newSingleListener(conn)
	defer listener.Close()
	stop := context.AfterFunc(ctx, func() { base.Close() })
	defer stop()
	err := base.Serve(listener)
	if errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// net/http may detach a dial from a request's cancellation to reuse it. The
// selected route must still end when this intercepted client connection ends.
func bindDialLifetime(lifetime context.Context, dial DialFunc) DialFunc {
	return func(callCtx context.Context) (net.Conn, error) {
		ctx, cancel := context.WithCancel(callCtx)
		stop := context.AfterFunc(lifetime, cancel)
		conn, err := dial(ctx)
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			stop()
			cancel()
			if conn != nil {
				conn.Close()
			}
			return nil, err
		}
		return &cancelConn{Conn: conn, cancel: func() { stop(); cancel() }}, nil
	}
}

func newTransport(dial DialFunc) *http.Transport {
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dial(ctx)
		},
		DisableCompression: true, ExpectContinueTimeout: time.Second,
		MaxResponseHeaderBytes: int64(^uint64(0)>>1) - 4096,
	}
}

func (e *Engine) handler(metadata Metadata, target *url.URL, transport http.RoundTripper, mapped *http.Transport) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		e.mu.Lock()
		if e.closed {
			e.mu.Unlock()
			http.Error(w, "Local service stopped; reconnect", http.StatusServiceUnavailable)
			return
		}
		e.wg.Add(1)
		e.mu.Unlock()
		defer e.wg.Done()
		display := request.Clone(request.Context())
		if display.URL.Scheme == "" {
			display.URL.Scheme = target.Scheme
		}
		if display.URL.Host == "" {
			display.URL.Host = request.Host
		}
		if display.URL.Host == "" {
			display.URL.Host = target.Host
		}
		requestMetadata := metadata
		if strings.EqualFold(request.Header.Get("Upgrade"), "websocket") {
			requestMetadata.StreamID = newStreamID()
		}
		requestURL, err := url.Parse(target.Scheme + "://" + request.Host)
		requestHost := ""
		if err == nil {
			requestHost = normalizeHost(requestURL.Hostname())
			requestMetadata.Host = requestHost
		}
		e.parsedRequests.Add(1)
		defer func() {
			if recovered := recover(); recovered != nil {
				panic(recovered)
			}
		}()
		if err != nil || requestHost == "" || requestURL.User != nil {
			e.writeError(w, request, "Invalid request authority", http.StatusBadRequest)
			return
		}
		if metadata.Protocol == "tls" {
			port := requestURL.Port()
			if port == "" {
				port = "443"
			}
			if requestHost != normalizeHost(metadata.Host) || port != strconv.Itoa(int(metadata.Port)) {
				// HTTP/2 clients can retry this origin on its own TLS connection.
				e.writeError(w, request, "Reconnect using this origin's own TLS connection", http.StatusMisdirectedRequest)
				return
			}
		}
		if request.Method == http.MethodConnect {
			e.writeError(w, request, "Nested CONNECT is not supported", http.StatusNotImplemented)
			return
		}
		request.URL = display.URL
		defer func() {
			if request.Body != nil {
				request.Body.Close()
			}
		}()
		originalURL := *request.URL
		program := e.httpProgram(metadata)
		scriptID := rand.Text()
		note := func(message string) {
			writeLog("debug", "HTTP processing; connection="+metadata.ConnectionID+" request="+scriptID+": "+message)
		}
		var local *http.Response
		if program != nil {
			// Abort rejected HTTP/1 uploads without draining unfinished bodies.
			controller := http.NewResponseController(w)
			var progress *requestBodyProgress
			if request.Body != nil && request.Body != http.NoBody {
				progress = &requestBodyProgress{ReadCloser: request.Body, expected: request.ContentLength}
				request.Body = progress
			}
			local, err = program.request(request, scriptID, originalURL.String(), note)
			if err != nil && request.ProtoMajor == 1 {
				// HTTP/1 Body.Close may drain unread data before the response is
				// flushed. Stop those reads and never reuse a rejected upload's
				// connection, even when the client leaves its body unfinished.
				if progress != nil && !progress.complete() {
					_ = controller.SetReadDeadline(time.Now())
				}
				w.Header().Set("Connection", "close")
			} else {
				_ = controller.SetReadDeadline(time.Time{})
			}
			if err != nil {
				if errors.Is(err, errScriptAbort) {
					panic(http.ErrAbortHandler)
				}
				e.reportError("HTTP request rewrite: " + err.Error())
				status := http.StatusBadGateway
				if errors.Is(err, errRewriteSize) {
					status = http.StatusRequestEntityTooLarge
				}
				e.writeError(w, request, "B-box: request processing failed; see service logs", status)
				return
			}
			if !sameRewriteOrigin(request.URL, &originalURL) {
				note("Mapped destination uses sing-box routing; connection metadata describes the original client route")
			}
		}
		proxy := &httputil.ReverseProxy{
			Rewrite: func(r *httputil.ProxyRequest) {
				if sameRewriteOrigin(r.In.URL, &originalURL) {
					r.Out.URL.Scheme = target.Scheme
					r.Out.URL.Host = target.Host
				}
				r.Out.URL.User = nil
				// ReverseProxy otherwise cleans query parameters before Rewrite.
				// Processing must preserve the client's original request target.
				r.Out.URL.RawQuery = r.In.URL.RawQuery
				r.Out.Host = r.In.Host
				// Preserve client-supplied forwarding headers without adding our own.
				// Trailer values arrive while reading the incoming body. Keep that
				// map shared instead of ReverseProxy's early clone with empty values.
				r.Out.Trailer = r.In.Trailer
				for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
					if values := r.In.Header.Values(name); len(values) > 0 {
						r.Out.Header[name] = append([]string(nil), values...)
					}
				}
			},
			Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				var response *http.Response
				var err error
				if local != nil {
					response = local
				} else if sameRewriteOrigin(request.URL, &originalURL) {
					response, err = transport.RoundTrip(r)
				} else if mapped != nil {
					response, err = mapped.RoundTrip(r)
				} else {
					err = errors.New("mapped destination requires a sing-box route dialer")
				}
				if err != nil {
					return nil, err
				}
				if program != nil {
					if err = program.response(request, response, scriptID, originalURL.String(), note); err != nil {
						response.Body.Close()
						return nil, err
					}
				}
				// Only a WebSocket stream script needs frame inspection; otherwise
				// the upgraded connection passes through untouched.
				if response.StatusCode == http.StatusSwitchingProtocols && strings.EqualFold(response.Header.Get("Upgrade"), "websocket") && e.wantsWebSocket(requestMetadata) {
					body, reason, wrapErr := e.wrapWebSocket(request.Context(), request, response, requestMetadata, scriptID)
					if wrapErr != nil {
						response.Body.Close()
						return nil, wrapErr
					}
					if body != nil {
						response.Body = body
					}
					if reason != "" {
						note(reason)
					}
				}
				return response, nil
			}),
			FlushInterval: -1, // SSE and other streaming responses are visible immediately.
			ErrorLog:      log.New(io.Discard, "", 0),
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				if errors.Is(err, errScriptAbort) {
					panic(http.ErrAbortHandler)
				}
				e.reportError("Upstream HTTP " + metadata.Host + ": " + err.Error())
				e.writeError(w, r, "B-box: upstream connection failed; see service logs", http.StatusBadGateway)
			},
		}
		proxy.ServeHTTP(w, request)
	})
}

func (e *Engine) writeError(w http.ResponseWriter, request *http.Request, message string, status int) {
	if request.Context().Err() != nil {
		return
	}
	writer := &errorResponseWriter{ResponseWriter: w, engine: e, request: request}
	http.Error(writer, message, status)
}

type errorResponseWriter struct {
	http.ResponseWriter
	engine      *Engine
	request     *http.Request
	wroteHeader bool
	err         error
}

// Once an HTTP/1 body is complete, net/http starts a background read for the
// next request. Interrupting that read cancels this request's context too, so
// only an unfinished upload should be stopped before sending its rejection.
type requestBodyProgress struct {
	io.ReadCloser
	expected int64
	read     int64
	eof      bool
}

func (b *requestBodyProgress) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.read += int64(n)
	b.eof = b.eof || err == io.EOF
	return n, err
}

func (b *requestBodyProgress) complete() bool {
	return b.eof || b.expected >= 0 && b.read == b.expected
}

func (w *errorResponseWriter) WriteHeader(status int) {
	w.ResponseWriter.WriteHeader(status)
	if w.wroteHeader || status < 200 {
		return
	}
	w.wroteHeader = true
}

func (w *errorResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(p)
	if n > 0 && w.request.Method != http.MethodHead {
		w.engine.plaintextBytes.Add(int64(n))
	}
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		w.err = err
	}
	return n, err
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

type singleListener struct {
	conn     net.Conn
	accepted bool
	done     chan struct{}
	once     sync.Once
}

func newSingleListener(conn net.Conn) *singleListener {
	listener := &singleListener{done: make(chan struct{})}
	listener.conn = &closeNotifyConn{Conn: conn, notify: func() { listener.once.Do(func() { close(listener.done) }) }}
	return listener
}

func (l *singleListener) Accept() (net.Conn, error) {
	if !l.accepted {
		l.accepted = true
		return l.conn, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *singleListener) Close() error { return l.conn.Close() }

func (l *singleListener) Addr() net.Addr { return l.conn.LocalAddr() }

type closeNotifyConn struct {
	net.Conn
	notify func()
}

func (c *closeNotifyConn) Close() error {
	err := c.Conn.Close()
	c.notify()
	return err
}

func (e *Engine) reportError(message string) {
	message = strings.ToValidUTF8(message[:min(len(message), 4096)], "")
	e.warning.Store(&message)
	writeLog("error", message)
}
