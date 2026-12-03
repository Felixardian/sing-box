package httpdebug

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxThrottleKBps      = 1_000_000
	maxThrottleLatencyMs = 30_000
	maxThrottleHosts     = 64

	throttleDirNone  int32 = 0
	throttleDirRead  int32 = 1
	throttleDirWrite int32 = 2
)

// ThrottleConfig controls process-wide weak-network simulation (bandwidth
// shaping and added RTT latency). Like breakpoints, active throttling lives in
// process memory and is never silently enabled after a restart.
type ThrottleConfig struct {
	Enabled      bool     `json:"enabled"`
	Preset       string   `json:"preset,omitempty"`
	DownloadKBps int      `json:"downloadKBps"`
	UploadKBps   int      `json:"uploadKBps"`
	LatencyMs    int      `json:"latencyMs"`
	Hosts        []string `json:"hosts"`
}

func (c *ThrottleConfig) UnmarshalJSON(data []byte) error {
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return errors.New("throttle settings must be an object")
	}
	type plain ThrottleConfig
	var value plain
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return err
	}
	*c = ThrottleConfig(value)
	return c.validate()
}

func (c *ThrottleConfig) validate() error {
	if c.DownloadKBps < 0 || c.DownloadKBps > maxThrottleKBps {
		return fmt.Errorf("download limit must be between 0 and %d KB/s", maxThrottleKBps)
	}
	if c.UploadKBps < 0 || c.UploadKBps > maxThrottleKBps {
		return fmt.Errorf("upload limit must be between 0 and %d KB/s", maxThrottleKBps)
	}
	if c.LatencyMs < 0 || c.LatencyMs > maxThrottleLatencyMs {
		return fmt.Errorf("latency must be between 0 and %d ms", maxThrottleLatencyMs)
	}
	c.Preset = strings.ToLower(strings.TrimSpace(c.Preset))
	switch c.Preset {
	case "", "slow_3g", "fast_3g", "4g", "high_latency", "custom":
	default:
		return errors.New("unsupported network throttling preset")
	}
	if len(c.Hosts) > maxThrottleHosts {
		return fmt.Errorf("at most %d target hosts are supported", maxThrottleHosts)
	}
	normalized := make([]string, 0, len(c.Hosts))
	seen := make(map[string]struct{}, len(c.Hosts))
	for _, raw := range c.Hosts {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if strings.ContainsAny(trimmed, " \t\r\n/\\,;:@") ||
			strings.ContainsFunc(trimmed, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return errors.New("invalid throttle host pattern; use hostnames, IPs, or * / ? wildcards")
		}
		host := normalizeHost(trimmed)
		if !validHost(strings.NewReplacer("*", "a", "?", "a").Replace(host)) {
			return errors.New("invalid throttle host pattern; use hostnames, IPs, or * / ? wildcards")
		}
		if _, exists := seen[host]; exists {
			continue
		}
		seen[host] = struct{}{}
		normalized = append(normalized, host)
	}
	c.Hosts = normalized
	return nil
}

func (c ThrottleConfig) clone() ThrottleConfig {
	out := c
	if len(c.Hosts) == 0 {
		out.Hosts = []string{}
	} else {
		out.Hosts = append([]string(nil), c.Hosts...)
	}
	return out
}

type byteLimiter struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newByteLimiter(kbps int) *byteLimiter {
	rate := float64(kbps) * 1024
	burst := rate / 4
	if burst < 4096 {
		burst = 4096
	}
	if burst > 65536 {
		burst = 65536
	}
	return &byteLimiter{
		rate:   rate,
		burst:  burst,
		tokens: burst,
		last:   time.Now(),
	}
}

func (l *byteLimiter) chunkSize() int {
	chunk := int(l.rate / 4)
	if chunk < 1024 {
		return 1024
	}
	if chunk > 16384 {
		return 16384
	}
	return chunk
}

func (l *byteLimiter) reserve(n int) time.Duration {
	if n <= 0 {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	elapsed := now.Sub(l.last).Seconds()
	if elapsed > 0 {
		l.tokens += elapsed * l.rate
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		l.last = now
	}
	l.tokens -= float64(n)
	if l.tokens >= 0 {
		return 0
	}
	waitSeconds := -l.tokens / l.rate
	return time.Duration(waitSeconds * float64(time.Second))
}

type throttleRuntime struct {
	hosts         []string
	download      *byteLimiter
	downloadChunk int
	upload        *byteLimiter
	uploadChunk   int
	readLatency   time.Duration
	writeLatency  time.Duration
	stopped       chan struct{}
}

func newThrottleRuntime(cfg ThrottleConfig) *throttleRuntime {
	if !cfg.Enabled || (cfg.DownloadKBps == 0 && cfg.UploadKBps == 0 && cfg.LatencyMs == 0) {
		return nil
	}
	rt := &throttleRuntime{
		hosts:   append([]string(nil), cfg.Hosts...),
		stopped: make(chan struct{}),
	}
	if cfg.DownloadKBps > 0 {
		rt.download = newByteLimiter(cfg.DownloadKBps)
		rt.downloadChunk = rt.download.chunkSize()
	}
	if cfg.UploadKBps > 0 {
		rt.upload = newByteLimiter(cfg.UploadKBps)
		rt.uploadChunk = rt.upload.chunkSize()
	}
	if cfg.LatencyMs > 0 {
		half := cfg.LatencyMs / 2
		rt.readLatency = time.Duration(half) * time.Millisecond
		rt.writeLatency = time.Duration(cfg.LatencyMs-half) * time.Millisecond
	}
	return rt
}

func (rt *throttleRuntime) matchesHost(host string) bool {
	if len(rt.hosts) == 0 {
		return true
	}
	normalized := normalizeHost(host)
	if normalized == "" {
		return false
	}
	for _, pattern := range rt.hosts {
		if matchHostGlob(pattern, normalized) {
			return true
		}
	}
	return false
}

type throttleRegistry struct {
	mu      sync.Mutex
	config  ThrottleConfig
	current atomic.Pointer[throttleRuntime]
}

var throttle = &throttleRegistry{
	config: ThrottleConfig{Hosts: []string{}},
}

func ValidateThrottle(configJSON string) (string, error) {
	var config ThrottleConfig
	if err := json.Unmarshal([]byte(configJSON), &config); err != nil {
		return "", err
	}
	data, err := json.Marshal(config)
	return string(data), err
}

func SetThrottle(configJSON string) (ThrottleConfig, error) {
	var config ThrottleConfig
	if err := json.Unmarshal([]byte(configJSON), &config); err != nil {
		return ThrottleConfig{}, err
	}
	throttle.mu.Lock()
	prev := throttle.current.Load()
	throttle.config = config.clone()
	next := newThrottleRuntime(throttle.config)
	throttle.current.Store(next)
	if prev != nil {
		close(prev.stopped)
	}
	result := throttle.config.clone()
	throttle.mu.Unlock()
	return result, nil
}

func Throttle() ThrottleConfig {
	throttle.mu.Lock()
	defer throttle.mu.Unlock()
	return throttle.config.clone()
}

func (r *throttleRegistry) state() (active bool, downloadKBps, uploadKBps, latencyMs int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.config.Enabled {
		return false, 0, 0, 0
	}
	return true, r.config.DownloadKBps, r.config.UploadKBps, r.config.LatencyMs
}

// WrapThrottledConn wraps a routed client connection when network throttling is
// enabled and matches host. When disabled it performs only an atomic load.
func WrapThrottledConn(ctx context.Context, conn net.Conn, host string) net.Conn {
	rt := throttle.current.Load()
	if rt == nil || !rt.matchesHost(host) {
		return conn
	}
	return &throttledConn{
		Conn: conn,
		ctx:  ctx,
		rt:   rt,
		done: make(chan struct{}),
	}
}

type throttledConn struct {
	net.Conn
	ctx       context.Context
	rt        *throttleRuntime
	closeOnce sync.Once
	done      chan struct{}
	dir       atomic.Int32
}

// Upstream preserves sagernet/sing/common unwrapping for trackers and handshake hooks.
func (c *throttledConn) Upstream() any {
	return c.Conn
}

func (c *throttledConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.done)
	})
	return c.Conn.Close()
}

func (c *throttledConn) sleep(d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-c.rt.stopped:
		return nil
	case <-c.done:
		return net.ErrClosed
	case <-c.ctx.Done():
		return c.ctx.Err()
	}
}

func (c *throttledConn) Read(p []byte) (int, error) {
	if c.rt.readLatency > 0 && c.dir.Swap(throttleDirRead) != throttleDirRead {
		if err := c.sleep(c.rt.readLatency); err != nil {
			return 0, err
		}
	}
	buf := p
	if c.rt.upload != nil && len(buf) > c.rt.uploadChunk {
		buf = buf[:c.rt.uploadChunk]
	}
	n, err := c.Conn.Read(buf)
	if n > 0 && c.rt.upload != nil {
		if sleepErr := c.sleep(c.rt.upload.reserve(n)); sleepErr != nil && err == nil {
			err = sleepErr
		}
	}
	return n, err
}

func (c *throttledConn) Write(p []byte) (int, error) {
	if c.rt.writeLatency > 0 && c.dir.Swap(throttleDirWrite) != throttleDirWrite {
		if err := c.sleep(c.rt.writeLatency); err != nil {
			return 0, err
		}
	}
	if c.rt.download == nil {
		return c.Conn.Write(p)
	}
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > c.rt.downloadChunk {
			chunk = chunk[:c.rt.downloadChunk]
		}
		if err := c.sleep(c.rt.download.reserve(len(chunk))); err != nil {
			return written, err
		}
		n, err := c.Conn.Write(chunk)
		written += n
		if err != nil {
			return written, err
		}
		p = p[n:]
	}
	return written, nil
}
