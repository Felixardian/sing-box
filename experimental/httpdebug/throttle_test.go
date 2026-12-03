package httpdebug

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing/common"
)

func resetThrottleForTest(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		_, _ = SetThrottle(`{"enabled":false,"downloadKBps":0,"uploadKBps":0,"latencyMs":0,"hosts":[]}`)
	})
}

type taggedTestConn struct {
	net.Conn
}

func TestThrottleValidationAndState(t *testing.T) {
	resetThrottleForTest(t)

	normalized, err := ValidateThrottle(`{"enabled":true,"preset":"Slow_3G","downloadKBps":50,"uploadKBps":25,"latencyMs":400,"hosts":[" *.Example.COM ","api.example.com","*.example.com",""]}`)
	if err != nil {
		t.Fatalf("ValidateThrottle: %v", err)
	}
	if !strings.Contains(normalized, `"preset":"slow_3g"`) || !strings.Contains(normalized, `"hosts":["*.example.com","api.example.com"]`) {
		t.Fatalf("unexpected normalized JSON: %s", normalized)
	}

	if _, err := ValidateThrottle(`null`); err == nil {
		t.Fatal("expected null config to fail")
	}
	if _, err := ValidateThrottle(`{"unknown":1}`); err == nil {
		t.Fatal("expected unknown field to fail")
	}
	if _, err := ValidateThrottle(`{"downloadKBps":-1}`); err == nil {
		t.Fatal("expected negative download limit to fail")
	}
	if _, err := ValidateThrottle(`{"latencyMs":30001}`); err == nil {
		t.Fatal("expected excessive latency to fail")
	}
	if _, err := ValidateThrottle(`{"preset":"dialup"}`); err == nil {
		t.Fatal("expected unknown preset to fail")
	}
	if _, err := ValidateThrottle(`{"hosts":["https://example.com/path"]}`); err == nil {
		t.Fatal("expected URL with slash in hosts to fail")
	}

	cfg, err := SetThrottle(`{"enabled":true,"preset":"fast_3g","downloadKBps":180,"uploadKBps":80,"latencyMs":150,"hosts":["*.example.com"]}`)
	if err != nil {
		t.Fatalf("SetThrottle: %v", err)
	}
	if !cfg.Enabled || cfg.Preset != "fast_3g" || cfg.DownloadKBps != 180 || cfg.UploadKBps != 80 || cfg.LatencyMs != 150 {
		t.Fatalf("unexpected saved config: %+v", cfg)
	}
	status := Status()
	if !status.ThrottleActive || status.ThrottleDownloadKBps != 180 || status.ThrottleUploadKBps != 80 || status.ThrottleLatencyMs != 150 {
		t.Fatalf("unexpected status throttle fields: %+v", status)
	}

	// Non-matching host bypasses wrapping.
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	if wrapped := WrapThrottledConn(context.Background(), client, "other.org"); wrapped != client {
		t.Fatal("expected non-matching host not to be wrapped")
	}
	tagged := &taggedTestConn{Conn: client}
	wrapped := WrapThrottledConn(context.Background(), tagged, "api.example.com")
	if wrapped == tagged {
		t.Fatal("expected matching host to be wrapped")
	}
	if unwrapped, ok := common.Cast[*taggedTestConn](wrapped); !ok || unwrapped != tagged {
		t.Fatal("expected throttledConn to preserve common.Upstream unwrapping")
	}
}

func TestThrottledConnLatencyAndBandwidth(t *testing.T) {
	resetThrottleForTest(t)

	// 1. Latency on direction switch.
	if _, err := SetThrottle(`{"enabled":true,"preset":"high_latency","downloadKBps":0,"uploadKBps":0,"latencyMs":80,"hosts":[]}`); err != nil {
		t.Fatalf("SetThrottle latency: %v", err)
	}
	c1, s1 := net.Pipe()
	defer c1.Close()
	defer s1.Close()
	wrapped := WrapThrottledConn(context.Background(), c1, "api.example.com")

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 4)
		if _, err := io.ReadFull(s1, buf); err != nil {
			done <- err
			return
		}
		_, err := s1.Write([]byte("pong"))
		done <- err
	}()

	start := time.Now()
	if _, err := wrapped.Write([]byte("ping")); err != nil {
		t.Fatalf("wrapped.Write: %v", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(wrapped, reply); err != nil {
		t.Fatalf("wrapped.Read: %v", err)
	}
	elapsed := time.Since(start)
	if err := <-done; err != nil {
		t.Fatalf("peer error: %v", err)
	}
	if string(reply) != "pong" {
		t.Fatalf("unexpected reply %q", string(reply))
	}
	if elapsed < 60*time.Millisecond {
		t.Fatalf("expected >=60ms RTT delay for 80ms latency, got %v", elapsed)
	}

	// 2. Download bandwidth shaping (Write on client-facing conn).
	if _, err := SetThrottle(`{"enabled":true,"preset":"custom","downloadKBps":64,"uploadKBps":0,"latencyMs":0,"hosts":[]}`); err != nil {
		t.Fatalf("SetThrottle download: %v", err)
	}
	c2, s2 := net.Pipe()
	defer c2.Close()
	defer s2.Close()
	dlConn := WrapThrottledConn(context.Background(), c2, "api.example.com")
	payload := bytes.Repeat([]byte("x"), 24*1024) // 24 KiB: 16 KiB initial burst + 8 KiB paced (~125ms at 64 KB/s)
	readDone := make(chan error, 1)
	go func() {
		got := make([]byte, len(payload))
		_, err := io.ReadFull(s2, got)
		readDone <- err
	}()
	start = time.Now()
	if n, err := dlConn.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("dlConn.Write: n=%d err=%v", n, err)
	}
	if err := <-readDone; err != nil {
		t.Fatalf("dlConn peer read: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 80*time.Millisecond {
		t.Fatalf("expected download pacing >=80ms, got %v", elapsed)
	}
}

func TestThrottledConnWakesImmediatelyWhenDisabled(t *testing.T) {
	resetThrottleForTest(t)

	if _, err := SetThrottle(`{"enabled":true,"preset":"custom","downloadKBps":0,"uploadKBps":0,"latencyMs":5000,"hosts":[]}`); err != nil {
		t.Fatalf("SetThrottle: %v", err)
	}
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	wrapped := WrapThrottledConn(context.Background(), c, "api.example.com")

	go func() {
		buf := make([]byte, 2)
		_, _ = io.ReadFull(s, buf)
	}()

	writeDone := make(chan time.Duration, 1)
	go func() {
		start := time.Now()
		_, _ = wrapped.Write([]byte("hi"))
		writeDone <- time.Since(start)
	}()

	time.Sleep(40 * time.Millisecond)
	if _, err := SetThrottle(`{"enabled":false,"downloadKBps":0,"uploadKBps":0,"latencyMs":0,"hosts":[]}`); err != nil {
		t.Fatalf("disable throttle: %v", err)
	}
	select {
	case dur := <-writeDone:
		if dur > 500*time.Millisecond {
			t.Fatalf("expected sleeping write to wake quickly after disabling throttle, took %v", dur)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for throttled write to wake on disable")
	}
}
