package libbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"

	"github.com/miekg/dns"
)

type uiDNSLookupRequest struct {
	Domain       string `json:"domain"`
	RecordType   string `json:"recordType,omitempty"`
	Server       string `json:"server,omitempty"`
	DisableCache bool   `json:"disableCache,omitempty"`
}

type uiDNSRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   uint32 `json:"ttl"`
	Value string `json:"value"`
}

type uiDNSTransportInfo struct {
	Tag       string `json:"tag"`
	Type      string `json:"type"`
	IsDefault bool   `json:"isDefault"`
}

type uiDNSTransportsResult struct {
	Transports []uiDNSTransportInfo `json:"transports"`
}

type uiDNSLookupResult struct {
	Domain             string        `json:"domain"`
	RecordType         string        `json:"recordType"`
	Server             string        `json:"server,omitempty"`
	ServerType         string        `json:"serverType,omitempty"`
	Rcode              string        `json:"rcode"`
	RcodeValue         int           `json:"rcodeValue"`
	Authoritative      bool          `json:"authoritative"`
	Truncated          bool          `json:"truncated"`
	RecursionAvailable bool          `json:"recursionAvailable"`
	DurationMS         int64         `json:"durationMs"`
	Answers            []uiDNSRecord `json:"answers,omitempty"`
	Authority          []uiDNSRecord `json:"authority,omitempty"`
	Additional         []uiDNSRecord `json:"additional,omitempty"`
	Raw                string        `json:"raw"`
}

func parseUIDNSRecordType(raw string) (uint16, string, error) {
	name := strings.ToUpper(strings.TrimSpace(raw))
	if name == "" {
		name = "A"
	}
	switch name {
	case "A":
		return dns.TypeA, "A", nil
	case "AAAA":
		return dns.TypeAAAA, "AAAA", nil
	case "CNAME":
		return dns.TypeCNAME, "CNAME", nil
	case "TXT":
		return dns.TypeTXT, "TXT", nil
	case "MX":
		return dns.TypeMX, "MX", nil
	case "NS":
		return dns.TypeNS, "NS", nil
	case "HTTPS":
		return dns.TypeHTTPS, "HTTPS", nil
	case "SRV":
		return dns.TypeSRV, "SRV", nil
	case "PTR":
		return dns.TypePTR, "PTR", nil
	case "SOA":
		return dns.TypeSOA, "SOA", nil
	case "ANY":
		return dns.TypeANY, "ANY", nil
	default:
		return 0, "", errors.New("unsupported DNS record type")
	}
}

func normalizeUIDNSDomain(raw string, qtype uint16) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("enter a domain name")
	}
	if strings.Contains(trimmed, "://") {
		parsed, err := url.Parse(trimmed)
		if err != nil {
			return "", errors.New("invalid URL")
		}
		trimmed = strings.TrimSpace(parsed.Hostname())
	} else if slash := strings.IndexByte(trimmed, '/'); slash >= 0 {
		trimmed = trimmed[:slash]
	}
	trimmed = strings.Trim(trimmed, "[]")
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n") {
		return "", errors.New("invalid domain name")
	}
	if qtype == dns.TypePTR {
		if addr, err := netip.ParseAddr(trimmed); err == nil {
			reversed, revErr := dns.ReverseAddr(addr.Unmap().String())
			if revErr != nil {
				return "", errors.New("invalid IP address for PTR lookup")
			}
			return strings.TrimSuffix(reversed, "."), nil
		}
	}
	normalized := strings.ToLower(strings.TrimSuffix(trimmed, "."))
	if normalized == "" {
		return "", errors.New("invalid domain name")
	}
	return normalized, nil
}

func convertUIDNSRecords(rrs []dns.RR) []uiDNSRecord {
	if len(rrs) == 0 {
		return nil
	}
	out := make([]uiDNSRecord, 0, len(rrs))
	for _, rr := range rrs {
		if rr == nil {
			continue
		}
		hdr := rr.Header()
		if hdr.Rrtype == dns.TypeOPT {
			continue
		}
		typeName := dns.TypeToString[hdr.Rrtype]
		if typeName == "" {
			typeName = fmt.Sprintf("TYPE%d", hdr.Rrtype)
		}
		value := strings.TrimSpace(strings.TrimPrefix(rr.String(), hdr.String()))
		out = append(out, uiDNSRecord{
			Name:  strings.TrimSuffix(hdr.Name, "."),
			Type:  typeName,
			TTL:   hdr.Ttl,
			Value: value,
		})
	}
	return out
}

func (s *CommandServer) ListUIDNSTransports() (string, error) {
	if !uiCaptureLifecycle.TryRLock() {
		return "", errors.New("local service is changing")
	}
	defer uiCaptureLifecycle.RUnlock()

	instance := s.Instance()
	if instance == nil || instance.Box() == nil {
		return "", errors.New("local service is not running")
	}
	manager := service.FromContext[adapter.DNSTransportManager](instance.Context())
	result := uiDNSTransportsResult{Transports: make([]uiDNSTransportInfo, 0)}
	if manager != nil {
		defaultTag := ""
		if def := manager.Default(); def != nil {
			defaultTag = def.Tag()
		}
		for _, transport := range manager.Transports() {
			if transport == nil {
				continue
			}
			tag := transport.Tag()
			result.Transports = append(result.Transports, uiDNSTransportInfo{
				Tag:       tag,
				Type:      transport.Type(),
				IsDefault: tag != "" && tag == defaultTag,
			})
		}
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func (s *CommandServer) ClearUIDNSCache() error {
	if !uiCaptureLifecycle.TryRLock() {
		return errors.New("local service is changing")
	}
	defer uiCaptureLifecycle.RUnlock()

	instance := s.Instance()
	if instance == nil || instance.Box() == nil {
		return errors.New("local service is not running")
	}
	dnsRouter := service.FromContext[adapter.DNSRouter](instance.Context())
	if dnsRouter == nil {
		return errors.New("DNS router is not available")
	}
	dnsRouter.ClearCache()
	return nil
}

func (s *CommandServer) QueryUIDNS(requestJSON string) (string, error) {
	var req uiDNSLookupRequest
	if err := json.Unmarshal([]byte(requestJSON), &req); err != nil {
		return "", errors.New("invalid DNS query request")
	}
	qtype, recordType, err := parseUIDNSRecordType(req.RecordType)
	if err != nil {
		return "", err
	}
	domain, err := normalizeUIDNSDomain(req.Domain, qtype)
	if err != nil {
		return "", err
	}

	if !uiCaptureLifecycle.TryRLock() {
		return "", errors.New("local service is changing")
	}
	defer uiCaptureLifecycle.RUnlock()

	instance := s.Instance()
	if instance == nil || instance.Box() == nil {
		return "", errors.New("local service is not running")
	}
	dnsRouter := service.FromContext[adapter.DNSRouter](instance.Context())
	if dnsRouter == nil {
		return "", errors.New("DNS router is not available")
	}

	options := adapter.DNSQueryOptions{
		DisableCache: req.DisableCache,
	}
	serverTag := strings.TrimSpace(req.Server)
	serverType := ""
	if serverTag != "" {
		manager := service.FromContext[adapter.DNSTransportManager](instance.Context())
		if manager == nil {
			return "", errors.New("DNS transport manager is not available")
		}
		transport, found := manager.Transport(serverTag)
		if !found || transport == nil {
			return "", errors.New("DNS server not found")
		}
		options.Transport = transport
		serverType = transport.Type()
	}

	message := new(dns.Msg)
	message.SetQuestion(dns.Fqdn(domain), qtype)
	message.RecursionDesired = true

	start := time.Now()
	queryCtx, cancel := context.WithTimeout(instance.Context(), 5*time.Second)
	response, exchangeErr := dnsRouter.Exchange(queryCtx, message, options)
	cancel()
	durationMS := time.Since(start).Milliseconds()
	if exchangeErr != nil {
		return "", exchangeErr
	}
	if response == nil {
		return "", errors.New("empty DNS response")
	}

	rcodeName := dns.RcodeToString[response.Rcode]
	if rcodeName == "" {
		rcodeName = fmt.Sprintf("RCODE%d", response.Rcode)
	}
	result := uiDNSLookupResult{
		Domain:             domain,
		RecordType:         recordType,
		Server:             serverTag,
		ServerType:         serverType,
		Rcode:              rcodeName,
		RcodeValue:         response.Rcode,
		Authoritative:      response.Authoritative,
		Truncated:          response.Truncated,
		RecursionAvailable: response.RecursionAvailable,
		DurationMS:         durationMS,
		Answers:            convertUIDNSRecords(response.Answer),
		Authority:          convertUIDNSRecords(response.Ns),
		Additional:         convertUIDNSRecords(response.Extra),
		Raw:                response.String(),
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}
