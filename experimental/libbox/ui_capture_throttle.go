package libbox

import "github.com/sagernet/sing-box/experimental/httpdebug"

// Network throttling is process state; active shaping is never silently enabled
// after a restart. Settings remain readable and writable while the service is stopped.
func ValidateUICaptureThrottle(configJSON string) (string, error) {
	return httpdebug.ValidateThrottle(configJSON)
}

func SetUICaptureThrottle(configJSON string) (string, error) {
	config, err := httpdebug.SetThrottle(configJSON)
	if err != nil {
		return "", err
	}
	return captureJSON(config)
}

func ReadUICaptureThrottle() (string, error) {
	return captureJSON(httpdebug.Throttle())
}
