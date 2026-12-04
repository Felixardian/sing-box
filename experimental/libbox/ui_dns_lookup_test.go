package libbox

import (
	"encoding/json"
	"fmt"
	"net"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

func TestUIDNSLookupQueriesTransportsAndClearsCache(t *testing.T) {
	server := uiProcessingTaskTestServer(t)

	if _, err := server.ListUIDNSTransports(); err == nil {
		t.Fatal("expected error listing DNS transports while stopped")
	}
	if err := server.ClearUIDNSCache(); err == nil {
		t.Fatal("expected error clearing DNS cache while stopped")
	}
	if _, err := server.QueryUIDNS(`{"domain":"example.com"}`); err == nil {
		t.Fatal("expected error querying DNS while stopped")
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	udpAddr := pc.LocalAddr().(*net.UDPAddr)

	var hits atomic.Int32
	mockDNS := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			hits.Add(1)
			resp := new(dns.Msg)
			resp.SetReply(req)
			resp.Authoritative = true
			if len(req.Question) > 0 {
				q := req.Question[0]
				switch {
				case q.Name == "live.test." && q.Qtype == dns.TypeA:
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
						A:   net.ParseIP("203.0.113.10").To4(),
					})
				case q.Name == "live.test." && q.Qtype == dns.TypeTXT:
					resp.Answer = append(resp.Answer, &dns.TXT{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
						Txt: []string{"v=bbox-test"},
					})
				case q.Name == "4.3.2.1.in-addr.arpa." && q.Qtype == dns.TypePTR:
					resp.Answer = append(resp.Answer, &dns.PTR{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60},
						Ptr: "ptr.live.test.",
					})
				default:
					resp.Rcode = dns.RcodeNameError
				}
			}
			_ = w.WriteMsg(resp)
		}),
	}
	ready := make(chan struct{})
	mockDNS.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = mockDNS.ActivateAndServe() }()
	<-ready
	defer func() { _ = mockDNS.Shutdown() }()

	profile := fmt.Sprintf(`{
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"dns": {
			"servers": [
				{"tag": "mock-udp", "type": "udp", "server": "127.0.0.1", "server_port": %d}
			],
			"rules": [
				{"domain": ["predefined.test"], "action": "predefined", "answer": ["predefined.test. 60 IN A 192.0.2.55"]}
			],
			"final": "mock-udp"
		}
	}`, udpAddr.Port)
	if err := server.StartOrReloadService(profile, &OverrideOptions{}); err != nil {
		t.Fatal(err)
	}

	rawTransports, err := server.ListUIDNSTransports()
	if err != nil {
		t.Fatalf("ListUIDNSTransports: %v", err)
	}
	var transports uiDNSTransportsResult
	if err := json.Unmarshal([]byte(rawTransports), &transports); err != nil {
		t.Fatal(err)
	}
	if len(transports.Transports) != 1 || transports.Transports[0].Tag != "mock-udp" || transports.Transports[0].Type != "udp" || !transports.Transports[0].IsDefault {
		t.Fatalf("unexpected transports: %+v", transports.Transports)
	}

	query := func(req uiDNSLookupRequest) uiDNSLookupResult {
		t.Helper()
		rawReq, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		rawRes, err := server.QueryUIDNS(string(rawReq))
		if err != nil {
			t.Fatalf("QueryUIDNS(%s): %v", rawReq, err)
		}
		var res uiDNSLookupResult
		if err := json.Unmarshal([]byte(rawRes), &res); err != nil {
			t.Fatal(err)
		}
		return res
	}

	// 1. Router query hits predefined DNS rule without touching upstream UDP server.
	predef := query(uiDNSLookupRequest{Domain: "https://predefined.test/path", RecordType: "A"})
	if predef.Rcode != "NOERROR" || len(predef.Answers) != 1 || predef.Answers[0].Value != "192.0.2.55" {
		t.Fatalf("unexpected predefined result: %+v", predef)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 upstream hits for predefined rule, got %d", hits.Load())
	}

	// 2. Explicit server query caches response, disableCache bypasses cache, ClearUIDNSCache flushes it.
	a1 := query(uiDNSLookupRequest{Domain: "live.test", RecordType: "A", Server: "mock-udp"})
	if a1.Rcode != "NOERROR" || a1.Server != "mock-udp" || a1.ServerType != "udp" || len(a1.Answers) != 1 || a1.Answers[0].Value != "203.0.113.10" {
		t.Fatalf("unexpected A lookup result: %+v", a1)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 hit, got %d", hits.Load())
	}

	_ = query(uiDNSLookupRequest{Domain: "live.test", RecordType: "A", Server: "mock-udp"})
	if hits.Load() != 1 {
		t.Fatalf("expected cached lookup to keep hit count at 1, got %d", hits.Load())
	}

	_ = query(uiDNSLookupRequest{Domain: "live.test", RecordType: "A", Server: "mock-udp", DisableCache: true})
	if hits.Load() != 2 {
		t.Fatalf("expected disableCache to hit upstream (2), got %d", hits.Load())
	}

	if err := server.ClearUIDNSCache(); err != nil {
		t.Fatalf("ClearUIDNSCache: %v", err)
	}
	_ = query(uiDNSLookupRequest{Domain: "live.test", RecordType: "A", Server: "mock-udp"})
	if hits.Load() != 3 {
		t.Fatalf("expected cache clear to trigger fresh upstream query (3), got %d", hits.Load())
	}

	// 3. TXT & PTR (auto-reversing raw IPv4).
	txt := query(uiDNSLookupRequest{Domain: "live.test", RecordType: "TXT"})
	if len(txt.Answers) != 1 || txt.Answers[0].Type != "TXT" || txt.Answers[0].Value != `"v=bbox-test"` {
		t.Fatalf("unexpected TXT result: %+v", txt)
	}
	ptr := query(uiDNSLookupRequest{Domain: "1.2.3.4", RecordType: "PTR"})
	if ptr.Domain != "4.3.2.1.in-addr.arpa" || len(ptr.Answers) != 1 || ptr.Answers[0].Value != "ptr.live.test." {
		t.Fatalf("unexpected PTR result: %+v", ptr)
	}

	// 4. Error handling.
	if _, err := server.QueryUIDNS(`{"domain":""}`); err == nil {
		t.Fatal("expected error for empty domain")
	}
	if _, err := server.QueryUIDNS(`{"domain":"live.test","recordType":"BAD"}`); err == nil {
		t.Fatal("expected error for unsupported record type")
	}
	if _, err := server.QueryUIDNS(`{"domain":"live.test","server":"missing"}`); err == nil {
		t.Fatal("expected error for unknown server tag")
	}
}
