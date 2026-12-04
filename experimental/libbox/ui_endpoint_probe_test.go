package libbox

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProbeUIEndpointTCPTLSHTTPAndRouteReject(t *testing.T) {
	server := uiProcessingTaskTestServer(t)

	if _, err := server.ProbeUIEndpoint(`{"target":"127.0.0.1:443"}`); err == nil {
		t.Fatal("expected error when service is not running")
	}

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "B-box-HTTP")
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer httpSrv.Close()

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "B-box-TLS")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tlsSrv.Close()

	profile := `{
		"outbounds": [
			{"type": "direct", "tag": "direct"}
		],
		"route": {
			"final": "direct",
			"rules": [
				{"domain_suffix": ["blocked.probe.test"], "action": "reject"}
			]
		}
	}`
	if err := server.StartOrReloadService(profile, &OverrideOptions{}); err != nil {
		t.Fatal(err)
	}

	run := func(req uiEndpointProbeRequest) uiEndpointProbeResult {
		t.Helper()
		rawReq, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		rawRes, err := server.ProbeUIEndpoint(string(rawReq))
		if err != nil {
			t.Fatalf("ProbeUIEndpoint(%s): %v", rawReq, err)
		}
		var res uiEndpointProbeResult
		if err := json.Unmarshal([]byte(rawRes), &res); err != nil {
			t.Fatal(err)
		}
		return res
	}

	// 1. TCP-only probe against local HTTP listener.
	httpAddr := httpSrv.Listener.Addr().(*net.TCPAddr)
	tcpRes := run(uiEndpointProbeRequest{
		Target:   httpAddr.String(),
		Mode:     "tcp",
		Outbound: "direct",
	})
	if !tcpRes.Success || tcpRes.Outbound != "direct" || tcpRes.Port != uint16(httpAddr.Port) {
		t.Fatalf("expected successful TCP probe, got %+v", tcpRes)
	}

	// 2. Plain HTTP probe reads status and headers.
	httpRes := run(uiEndpointProbeRequest{
		Target: httpSrv.URL + "/health",
	})
	if !httpRes.Success || httpRes.Mode != "http" || httpRes.HTTPStatus != 200 || httpRes.HTTPServer != "B-box-HTTP" {
		t.Fatalf("expected successful HTTP probe, got %+v", httpRes)
	}

	// 3. Strict TLS probe against self-signed server fails at tls stage after TCP succeeds.
	tlsAddr := tlsSrv.Listener.Addr().(*net.TCPAddr)
	strictRes := run(uiEndpointProbeRequest{
		Target:   tlsAddr.String(),
		Mode:     "tls",
		Insecure: false,
	})
	if strictRes.Success || strictRes.Stage != "tls" || strictRes.Error == "" {
		t.Fatalf("expected TLS verification failure at tls stage, got %+v", strictRes)
	}

	// 4. Insecure TLS probe succeeds and returns certificate details + SHA-256 fingerprint.
	tlsRes := run(uiEndpointProbeRequest{
		Target:   tlsAddr.String(),
		Mode:     "tls",
		Insecure: true,
	})
	if !tlsRes.Success || tlsRes.TLSVersion == "" || tlsRes.CipherSuite == "" || tlsRes.Verified {
		t.Fatalf("expected successful insecure TLS probe, got %+v", tlsRes)
	}
	if tlsRes.Certificate == nil || len(strings.Split(tlsRes.Certificate.SHA256, ":")) != 32 {
		t.Fatalf("expected leaf certificate with 32-byte SHA-256, got %+v", tlsRes.Certificate)
	}

	// 5. HTTPS probe inspects both TLS cert and HTTP response headers.
	httpsRes := run(uiEndpointProbeRequest{
		Target:   tlsSrv.URL + "/api/v1",
		Insecure: true,
	})
	if !httpsRes.Success || httpsRes.Mode != "https" || httpsRes.HTTPStatus != 201 ||
		httpsRes.HTTPServer != "B-box-TLS" || httpsRes.ContentType != "application/json" ||
		httpsRes.Certificate == nil {
		t.Fatalf("expected successful HTTPS probe, got %+v", httpsRes)
	}

	// 6. Reject rule stops at route stage.
	rejectRes := run(uiEndpointProbeRequest{
		Target: "api.blocked.probe.test:443",
		Mode:   "tcp",
	})
	if rejectRes.Success || rejectRes.Stage != "route" || !strings.Contains(rejectRes.Error, "rejected") {
		t.Fatalf("expected route rejection, got %+v", rejectRes)
	}

	// 7. Unknown outbound & empty target fail cleanly.
	if _, err := server.ProbeUIEndpoint(`{"target":"127.0.0.1:443","outbound":"missing"}`); err == nil {
		t.Fatal("expected error for unknown outbound")
	}
	if _, err := server.ProbeUIEndpoint(`{"target":"   "}`); err == nil {
		t.Fatal("expected error for empty target")
	}
}
