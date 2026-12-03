package httpdebug

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptrace"
	"sync"
	"time"
)

// ExchangeTimings records measured phase durations in milliseconds.
// -1 indicates a phase did not occur (for example, a reused connection or local mock).
type ExchangeTimings struct {
	DNSMS     int64 `json:"dnsMs"`
	ConnectMS int64 `json:"connectMs"`
	TLSMS     int64 `json:"tlsMs"`
	SendMS    int64 `json:"sendMs"`
	WaitMS    int64 `json:"waitMs"`
	ReceiveMS int64 `json:"receiveMs"`
}

func (t *ExchangeTimings) clone() *ExchangeTimings {
	if t == nil {
		return nil
	}
	copy := *t
	return &copy
}

type dialTimingKey struct{}

type dialTimingSink struct {
	mu          sync.Mutex
	connectMS   int64
	tlsMS       int64
	inRoundTrip bool
}

func newDialTimingSink() *dialTimingSink {
	return &dialTimingSink{connectMS: -1, tlsMS: -1}
}

func withDialTimingSink(ctx context.Context, sink *dialTimingSink) context.Context {
	return context.WithValue(ctx, dialTimingKey{}, sink)
}

func recordDialTiming(ctx context.Context, connectMS, tlsMS int64, inRoundTrip bool) {
	sink, _ := ctx.Value(dialTimingKey{}).(*dialTimingSink)
	if sink == nil {
		return
	}
	sink.mu.Lock()
	if connectMS >= 0 {
		sink.connectMS = connectMS
	}
	if tlsMS >= 0 {
		sink.tlsMS = tlsMS
	}
	if inRoundTrip {
		sink.inRoundTrip = true
	}
	sink.mu.Unlock()
}

func (s *dialTimingSink) read() (connectMS, tlsMS int64, inRoundTrip bool) {
	if s == nil {
		return -1, -1, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connectMS, s.tlsMS, s.inRoundTrip
}

type timingTrace struct {
	mu             sync.Mutex
	started        time.Time
	dnsStart       time.Time
	dnsEnd         time.Time
	connectStart   time.Time
	connectEnd     time.Time
	tlsStart       time.Time
	tlsEnd         time.Time
	gotConnAt      time.Time
	wroteRequestAt time.Time
	firstByteAt    time.Time
	sink           *dialTimingSink
}

func beginRequestTiming(request *http.Request) (*http.Request, *timingTrace) {
	trace := &timingTrace{started: time.Now(), sink: newDialTimingSink()}
	clientTrace := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) {
			trace.mu.Lock()
			trace.dnsStart = time.Now()
			trace.mu.Unlock()
		},
		DNSDone: func(httptrace.DNSDoneInfo) {
			trace.mu.Lock()
			if !trace.dnsStart.IsZero() {
				trace.dnsEnd = time.Now()
			}
			trace.mu.Unlock()
		},
		ConnectStart: func(_, _ string) {
			trace.mu.Lock()
			trace.connectStart = time.Now()
			trace.mu.Unlock()
		},
		ConnectDone: func(_, _ string, _ error) {
			trace.mu.Lock()
			if !trace.connectStart.IsZero() {
				trace.connectEnd = time.Now()
			}
			trace.mu.Unlock()
		},
		TLSHandshakeStart: func() {
			trace.mu.Lock()
			trace.tlsStart = time.Now()
			trace.mu.Unlock()
		},
		TLSHandshakeDone: func(tls.ConnectionState, error) {
			trace.mu.Lock()
			if !trace.tlsStart.IsZero() {
				trace.tlsEnd = time.Now()
			}
			trace.mu.Unlock()
		},
		GotConn: func(httptrace.GotConnInfo) {
			trace.mu.Lock()
			trace.gotConnAt = time.Now()
			trace.mu.Unlock()
		},
		WroteRequest: func(httptrace.WroteRequestInfo) {
			trace.mu.Lock()
			trace.wroteRequestAt = time.Now()
			trace.mu.Unlock()
		},
		GotFirstResponseByte: func() {
			trace.mu.Lock()
			if trace.firstByteAt.IsZero() {
				trace.firstByteAt = time.Now()
			}
			trace.mu.Unlock()
		},
	}
	ctx := withDialTimingSink(httptrace.WithClientTrace(request.Context(), clientTrace), trace.sink)
	return request.WithContext(ctx), trace
}

func (t *timingTrace) finish(responseReceived bool) *ExchangeTimings {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	result := &ExchangeTimings{
		DNSMS: -1, ConnectMS: -1, TLSMS: -1, SendMS: -1, WaitMS: -1, ReceiveMS: -1,
	}
	if !t.dnsStart.IsZero() && !t.dnsEnd.IsZero() {
		result.DNSMS = max(0, t.dnsEnd.Sub(t.dnsStart).Milliseconds())
	}
	sinkConnect, sinkTLS, inRoundTrip := t.sink.read()
	if sinkConnect >= 0 {
		result.ConnectMS = sinkConnect
	} else if !t.connectStart.IsZero() && !t.connectEnd.IsZero() {
		result.ConnectMS = max(0, t.connectEnd.Sub(t.connectStart).Milliseconds())
	}
	if sinkTLS >= 0 {
		result.TLSMS = sinkTLS
	} else if !t.tlsStart.IsZero() && !t.tlsEnd.IsZero() {
		result.TLSMS = max(0, t.tlsEnd.Sub(t.tlsStart).Milliseconds())
	}
	sendStart := t.gotConnAt
	if sendStart.IsZero() {
		sendStart = t.started
	}
	if !t.wroteRequestAt.IsZero() {
		result.SendMS = max(0, t.wroteRequestAt.Sub(sendStart).Milliseconds())
	}
	if responseReceived {
		waitEnd := t.firstByteAt
		if waitEnd.IsZero() {
			waitEnd = now
		}
		if !t.wroteRequestAt.IsZero() {
			result.WaitMS = max(0, waitEnd.Sub(t.wroteRequestAt).Milliseconds())
		} else {
			elapsed := max(0, waitEnd.Sub(t.started).Milliseconds())
			if inRoundTrip {
				if sinkConnect > 0 {
					elapsed -= sinkConnect
				}
				if sinkTLS > 0 {
					elapsed -= sinkTLS
				}
			}
			result.WaitMS = max(0, elapsed)
		}
		result.ReceiveMS = 0
	}
	return result
}

func localExchangeTimings(wait time.Duration) *ExchangeTimings {
	return &ExchangeTimings{
		DNSMS:     -1,
		ConnectMS: -1,
		TLSMS:     -1,
		SendMS:    0,
		WaitMS:    max(0, wait.Milliseconds()),
		ReceiveMS: 0,
	}
}

// harTimings converts measured timings to HAR 1.2 format where connect includes ssl.
func harTimings(t *ExchangeTimings) map[string]int64 {
	connect := t.ConnectMS
	if t.TLSMS >= 0 {
		if connect >= 0 {
			connect += t.TLSMS
		} else {
			connect = t.TLSMS
		}
	}
	return map[string]int64{
		"dns":     t.DNSMS,
		"connect": connect,
		"ssl":     t.TLSMS,
		"send":    t.SendMS,
		"wait":    t.WaitMS,
		"receive": t.ReceiveMS,
	}
}
