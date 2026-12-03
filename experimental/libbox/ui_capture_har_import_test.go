package libbox

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestImportUICaptureHAR(t *testing.T) {
	captureDir := t.TempDir()
	if err := OpenUICapture(captureDir); err != nil {
		t.Fatalf("OpenUICapture: %v", err)
	}
	harPath := filepath.Join(t.TempDir(), "sample.har")
	har := `{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-01-10T12:00:00Z","time":42,"request":{"method":"GET","url":"https://libbox.test/ping","httpVersion":"HTTP/1.1","headers":[]},"response":{"status":200,"httpVersion":"HTTP/1.1","headers":[],"content":{"size":4,"mimeType":"text/plain","text":"pong"}}}]}}`
	if err := os.WriteFile(harPath, []byte(har), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	raw, err := ImportUICaptureHAR(harPath)
	if err != nil {
		t.Fatalf("ImportUICaptureHAR: %v", err)
	}
	var result struct {
		Imported int `json:"imported"`
		Skipped  int `json:"skipped"`
	}
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if result.Imported != 1 || result.Skipped != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}
	pageJSON, err := ListUICapture(10, "libbox.test")
	if err != nil {
		t.Fatalf("ListUICapture: %v", err)
	}
	var page struct {
		Total int `json:"total"`
	}
	if err := json.Unmarshal([]byte(pageJSON), &page); err != nil {
		t.Fatalf("unmarshal page: %v", err)
	}
	if page.Total != 1 {
		t.Fatalf("expected 1 imported record in store, got %d", page.Total)
	}
}
