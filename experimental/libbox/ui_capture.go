package libbox

import (
	"encoding/json"
	"sync"

	"github.com/sagernet/sing-box/experimental/httpdebug"
)

// Core reload/stop exclusively own the lifecycle. Probe and processing
// admission share a stable instance; their own locks serialize mutations.
var uiCaptureLifecycle sync.RWMutex

// StopUICapture is retained for existing platform callers. Traffic recording
// was retired with its UI, so there is nothing to stop; profile MITM,
// rewrites and scripts keep running until the service itself stops.
func StopUICapture() {}

// ReadUICaptureStatus reports profile processing state (notably mitmActive),
// which the platform checks before regenerating the MITM CA.
func ReadUICaptureStatus() (string, error) {
	data, err := json.Marshal(httpdebug.Status())
	return string(data), err
}
