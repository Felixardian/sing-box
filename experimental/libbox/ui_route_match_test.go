package libbox

import (
	"encoding/json"
	"testing"
)

func TestUIRouteMatchEvaluatesLiveRulesAndOutboundChain(t *testing.T) {
	server := uiProcessingTaskTestServer(t)

	if _, err := server.TestUIRouteMatch(`{"target":"example.com"}`); err == nil {
		t.Fatal("expected error when service is not running")
	}

	profile := `{
		"outbounds": [
			{"type": "direct", "tag": "direct"},
			{"type": "direct", "tag": "node-a"},
			{"type": "selector", "tag": "proxy", "outbounds": ["node-a", "direct"], "default": "node-a"}
		],
		"route": {
			"final": "direct",
			"rules": [
				{"action": "sniff"},
				{"protocol": "dns", "action": "hijack-dns"},
				{"domain_suffix": ["ads.example.com"], "action": "reject"},
				{"domain_suffix": ["blocked.test"], "outbound": "proxy"},
				{"ip_cidr": ["10.20.0.0/16"], "outbound": "proxy"},
				{"package_name": ["com.example.chat"], "outbound": "proxy"}
			]
		}
	}`
	if err := server.StartOrReloadService(profile, &OverrideOptions{}); err != nil {
		t.Fatal(err)
	}

	run := func(req uiRouteMatchRequest) uiRouteMatchResult {
		t.Helper()
		rawReq, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		rawRes, err := server.TestUIRouteMatch(string(rawReq))
		if err != nil {
			t.Fatalf("TestUIRouteMatch(%s): %v", rawReq, err)
		}
		var res uiRouteMatchResult
		if err := json.Unmarshal([]byte(rawRes), &res); err != nil {
			t.Fatal(err)
		}
		return res
	}

	// 1. Domain matches proxy selector -> traces chain proxy -> node-a, with sniff step recorded first.
	proxyRes := run(uiRouteMatchRequest{Target: "api.blocked.test"})
	if proxyRes.ActionType != "route" || proxyRes.Outbound != "proxy" {
		t.Fatalf("expected route to proxy, got %+v", proxyRes)
	}
	if proxyRes.MatchedIndex != 3 || proxyRes.TotalRules != 6 {
		t.Fatalf("unexpected match index/total: %+v", proxyRes)
	}
	if len(proxyRes.Steps) != 2 || proxyRes.Steps[0].ActionType != "sniff" || !proxyRes.Steps[1].Final {
		t.Fatalf("expected sniff + final route steps, got %+v", proxyRes.Steps)
	}
	if len(proxyRes.OutboundChain) != 2 || proxyRes.OutboundChain[0].Tag != "proxy" || proxyRes.OutboundChain[1].Tag != "node-a" {
		t.Fatalf("expected outbound chain proxy -> node-a, got %+v", proxyRes.OutboundChain)
	}

	// 2. URL input strips path, infers port 443 & protocol tls, matches reject rule.
	rejectRes := run(uiRouteMatchRequest{Target: "https://track.ads.example.com/pixel?id=1"})
	if rejectRes.ActionType != "reject" || rejectRes.Domain != "track.ads.example.com" || rejectRes.Port != 443 || rejectRes.Protocol != "tls" {
		t.Fatalf("unexpected reject result: %+v", rejectRes)
	}

	// 3. Protocol dns matches hijack-dns rule and defaults UDP port to 53.
	dnsRes := run(uiRouteMatchRequest{Target: "1.1.1.1", Network: "udp", Protocol: "dns"})
	if dnsRes.ActionType != "hijack-dns" || dnsRes.Port != 53 {
		t.Fatalf("expected hijack-dns on port 53, got %+v", dnsRes)
	}

	// 4. IP CIDR matches proxy rule even with explicit host:port syntax.
	ipRes := run(uiRouteMatchRequest{Target: "10.20.3.4:8443"})
	if ipRes.ActionType != "route" || ipRes.Outbound != "proxy" || ipRes.Port != 8443 {
		t.Fatalf("expected IP CIDR route to proxy:8443, got %+v", ipRes)
	}

	// 5. Android package_name matches proxy rule.
	pkgRes := run(uiRouteMatchRequest{Target: "plain.example.org", Package: "com.example.chat"})
	if pkgRes.ActionType != "route" || pkgRes.Outbound != "proxy" || pkgRes.Package != "com.example.chat" {
		t.Fatalf("expected package_name route to proxy, got %+v", pkgRes)
	}

	// 6. Unmatched destination falls through to final/default outbound.
	defaultRes := run(uiRouteMatchRequest{Target: "unmatched.example.org"})
	if defaultRes.ActionType != "default" || defaultRes.Outbound != "direct" || defaultRes.MatchedIndex != -1 {
		t.Fatalf("expected default direct outbound, got %+v", defaultRes)
	}

	// 7. Validation errors.
	if _, err := server.TestUIRouteMatch(`{"target":""}`); err == nil {
		t.Fatal("expected error for empty target")
	}
	if _, err := server.TestUIRouteMatch(`{"target":"example.com","network":"icmp"}`); err == nil {
		t.Fatal("expected error for invalid network")
	}
}
