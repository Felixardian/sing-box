package libbox

import (
	"encoding/json"
	"testing"
)

func TestUICaptureThrottleBindings(t *testing.T) {
	t.Cleanup(func() {
		_, _ = SetUICaptureThrottle(`{"enabled":false,"downloadKBps":0,"uploadKBps":0,"latencyMs":0,"hosts":[]}`)
	})

	validated, err := ValidateUICaptureThrottle(`{"enabled":true,"preset":"slow_3g","downloadKBps":50,"uploadKBps":25,"latencyMs":400,"hosts":["*.Example.com"]}`)
	if err != nil {
		t.Fatalf("ValidateUICaptureThrottle: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(validated), &cfg); err != nil {
		t.Fatalf("decode validated: %v", err)
	}
	if cfg["enabled"] != true || cfg["preset"] != "slow_3g" {
		t.Fatalf("unexpected validated config: %+v", cfg)
	}

	if _, err := SetUICaptureThrottle(`{"enabled":true,"preset":"4g","downloadKBps":1500,"uploadKBps":750,"latencyMs":40,"hosts":["api.example.com"]}`); err != nil {
		t.Fatalf("SetUICaptureThrottle: %v", err)
	}
	readRaw, err := ReadUICaptureThrottle()
	if err != nil {
		t.Fatalf("ReadUICaptureThrottle: %v", err)
	}
	var readCfg map[string]any
	if err := json.Unmarshal([]byte(readRaw), &readCfg); err != nil {
		t.Fatalf("decode read: %v", err)
	}
	if readCfg["enabled"] != true || readCfg["preset"] != "4g" || readCfg["downloadKBps"] != float64(1500) {
		t.Fatalf("unexpected read config: %+v", readCfg)
	}

	statusRaw, err := ReadUICaptureStatus()
	if err != nil {
		t.Fatalf("ReadUICaptureStatus: %v", err)
	}
	var status map[string]any
	if err := json.Unmarshal([]byte(statusRaw), &status); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if status["throttleActive"] != true || status["throttleDownloadKBps"] != float64(1500) || status["throttleLatencyMs"] != float64(40) {
		t.Fatalf("unexpected status: %+v", status)
	}
}
