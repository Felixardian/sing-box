package libbox

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	R "github.com/sagernet/sing-box/route/rule"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type uiEndpointProbeRequest struct {
	Target    string `json:"target"`
	Mode      string `json:"mode,omitempty"`
	Port      uint16 `json:"port,omitempty"`
	SNI       string `json:"sni,omitempty"`
	Outbound  string `json:"outbound,omitempty"`
	Insecure  bool   `json:"insecure,omitempty"`
	TimeoutMS int    `json:"timeoutMs,omitempty"`
}

type uiEndpointProbeCert struct {
	Subject     string   `json:"subject,omitempty"`
	Issuer      string   `json:"issuer,omitempty"`
	CommonName  string   `json:"commonName,omitempty"`
	SANs        []string `json:"sans,omitempty"`
	NotBefore   string   `json:"notBefore,omitempty"`
	NotAfter    string   `json:"notAfter,omitempty"`
	SHA256      string   `json:"sha256,omitempty"`
	ChainLength int      `json:"chainLength,omitempty"`
}

type uiEndpointProbeResult struct {
	Target         string               `json:"target"`
	Host           string               `json:"host"`
	Port           uint16               `json:"port"`
	Mode           string               `json:"mode"`
	Path           string               `json:"path,omitempty"`
	Outbound       string               `json:"outbound,omitempty"`
	OutboundType   string               `json:"outboundType,omitempty"`
	MatchedRule    string               `json:"matchedRule,omitempty"`
	ResolvedIPs    []string             `json:"resolvedIps,omitempty"`
	RemoteAddr     string               `json:"remoteAddr,omitempty"`
	DNSMs          int64                `json:"dnsMs,omitempty"`
	TCPMs          int64                `json:"tcpMs,omitempty"`
	TLSMs          int64                `json:"tlsMs,omitempty"`
	HTTPMs         int64                `json:"httpMs,omitempty"`
	TotalMs        int64                `json:"totalMs"`
	TLSVersion     string               `json:"tlsVersion,omitempty"`
	CipherSuite    string               `json:"cipherSuite,omitempty"`
	ALPN           string               `json:"alpn,omitempty"`
	SNI            string               `json:"sni,omitempty"`
	Verified       bool                 `json:"verified"`
	Insecure       bool                 `json:"insecure,omitempty"`
	Certificate    *uiEndpointProbeCert `json:"certificate,omitempty"`
	HTTPStatus     int                  `json:"httpStatus,omitempty"`
	HTTPStatusText string               `json:"httpStatusText,omitempty"`
	HTTPProtocol   string               `json:"httpProtocol,omitempty"`
	HTTPServer     string               `json:"httpServer,omitempty"`
	ContentType    string               `json:"contentType,omitempty"`
	Location       string               `json:"location,omitempty"`
	Success        bool                 `json:"success"`
	Stage          string               `json:"stage,omitempty"`
	Error          string               `json:"error,omitempty"`
}

type parsedEndpointProbeTarget struct {
	host string
	addr netip.Addr
	port uint16
	mode string
	path string
}

func parseUIEndpointProbeTarget(raw, modeOverride string, portOverride uint16) (parsedEndpointProbeTarget, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return parsedEndpointProbeTarget{}, errors.New("enter a host, host:port, or URL")
	}

	var (
		host         string
		port         uint16
		inferredMode string
		reqPath      string
	)

	if strings.Contains(trimmed, "://") {
		parsed, err := url.Parse(trimmed)
		if err != nil {
			return parsedEndpointProbeTarget{}, errors.New("invalid URL")
		}
		host = strings.TrimSpace(parsed.Hostname())
		if host == "" {
			return parsedEndpointProbeTarget{}, errors.New("URL has no host")
		}
		if rawPort := parsed.Port(); rawPort != "" {
			p, err := parseRouteMatchPort(rawPort)
			if err != nil {
				return parsedEndpointProbeTarget{}, err
			}
			port = p
		}
		switch strings.ToLower(parsed.Scheme) {
		case "https", "wss":
			inferredMode = "https"
			if port == 0 {
				port = 443
			}
		case "http", "ws":
			inferredMode = "http"
			if port == 0 {
				port = 80
			}
		case "tls":
			inferredMode = "tls"
			if port == 0 {
				port = 443
			}
		case "tcp":
			inferredMode = "tcp"
		default:
			return parsedEndpointProbeTarget{}, errors.New("unsupported URL scheme")
		}
		reqPath = parsed.RequestURI()
	} else {
		hostPart := trimmed
		if slash := strings.IndexByte(trimmed, '/'); slash >= 0 {
			hostPart = trimmed[:slash]
			reqPath = trimmed[slash:]
		}
		if addr, err := netip.ParseAddr(strings.Trim(hostPart, "[]")); err == nil {
			host = addr.String()
		} else if splitHost, splitPort, err := net.SplitHostPort(hostPart); err == nil {
			p, err := parseRouteMatchPort(splitPort)
			if err != nil {
				return parsedEndpointProbeTarget{}, err
			}
			host = strings.TrimSpace(splitHost)
			port = p
		} else {
			host = strings.TrimSpace(hostPart)
		}
	}

	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if host == "" {
		return parsedEndpointProbeTarget{}, errors.New("enter a host, host:port, or URL")
	}

	mode := strings.ToLower(strings.TrimSpace(modeOverride))
	if mode == "" || mode == "auto" {
		if inferredMode != "" {
			mode = inferredMode
		} else if port == 80 {
			mode = "http"
		} else if port == 0 || port == 443 {
			mode = "tls"
		} else {
			mode = "tcp"
		}
	}
	switch mode {
	case "tcp", "tls", "http", "https":
	default:
		return parsedEndpointProbeTarget{}, errors.New("mode must be auto, tcp, tls, http, or https")
	}

	if portOverride > 0 {
		port = portOverride
	}
	if port == 0 {
		switch mode {
		case "http":
			port = 80
		default:
			port = 443
		}
	}

	if (mode == "http" || mode == "https") && reqPath == "" {
		reqPath = "/"
	}

	var addr netip.Addr
	if parsedAddr, err := netip.ParseAddr(host); err == nil {
		addr = parsedAddr
	}
	return parsedEndpointProbeTarget{
		host: host,
		addr: addr,
		port: port,
		mode: mode,
		path: reqPath,
	}, nil
}

func uiTLSVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", version)
	}
}

func formatUICertSHA256(raw []byte) string {
	sum := sha256.Sum256(raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func buildUIEndpointProbeCert(certs []*x509.Certificate) *uiEndpointProbeCert {
	if len(certs) == 0 {
		return nil
	}
	leaf := certs[0]
	sans := make([]string, 0, len(leaf.DNSNames)+len(leaf.IPAddresses))
	sans = append(sans, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		sans = append(sans, ip.String())
	}
	return &uiEndpointProbeCert{
		Subject:     leaf.Subject.String(),
		Issuer:      leaf.Issuer.String(),
		CommonName:  leaf.Subject.CommonName,
		SANs:        sans,
		NotBefore:   leaf.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:    leaf.NotAfter.UTC().Format(time.RFC3339),
		SHA256:      formatUICertSHA256(leaf.Raw),
		ChainLength: len(certs),
	}
}

// ProbeUIEndpoint performs a live TCP, TLS, or HTTP(S) connectivity probe
// through the active sing-box router or an explicit outbound tag and returns
// per-phase latency, TLS handshake/certificate metadata, and HTTP status info.
func (s *CommandServer) ProbeUIEndpoint(requestJSON string) (string, error) {
	if !uiCaptureLifecycle.TryRLock() {
		return "", errors.New("local service is changing during endpoint probe")
	}
	defer uiCaptureLifecycle.RUnlock()

	instance := s.Instance()
	if instance == nil {
		return "", errors.New("local service is not running")
	}

	var req uiEndpointProbeRequest
	if err := json.Unmarshal([]byte(requestJSON), &req); err != nil {
		return "", errors.New("invalid endpoint probe request")
	}
	parsed, err := parseUIEndpointProbeTarget(req.Target, req.Mode, req.Port)
	if err != nil {
		return "", err
	}

	timeout := 8 * time.Second
	if req.TimeoutMS > 0 {
		ms := req.TimeoutMS
		if ms < 1000 {
			ms = 1000
		} else if ms > 15000 {
			ms = 15000
		}
		timeout = time.Duration(ms) * time.Millisecond
	}

	ctx, cancel := context.WithTimeout(instance.Context(), timeout)
	defer cancel()

	totalStart := time.Now()
	result := uiEndpointProbeResult{
		Target:   strings.TrimSpace(req.Target),
		Host:     parsed.host,
		Port:     parsed.port,
		Mode:     parsed.mode,
		Path:     parsed.path,
		Insecure: req.Insecure,
	}

	marshal := func() (string, error) {
		result.TotalMs = time.Since(totalStart).Milliseconds()
		encoded, err := json.Marshal(result)
		if err != nil {
			return "", err
		}
		return string(encoded), nil
	}

	var destAddr M.Socksaddr
	if parsed.addr.IsValid() {
		destAddr = M.SocksaddrFrom(parsed.addr, parsed.port)
	} else {
		destAddr = M.ParseSocksaddrHostPort(parsed.host, parsed.port)
	}

	// Step 1: Optional DNS resolution via active DNS router (used both for timing and IP-based route rules).
	var resolvedAddrs []netip.Addr
	if !parsed.addr.IsValid() {
		dnsRouter := service.FromContext[adapter.DNSRouter](instance.Context())
		if dnsRouter != nil {
			dnsStart := time.Now()
			dnsCtx, dnsCancel := context.WithTimeout(ctx, 3*time.Second)
			addrs, lookupErr := dnsRouter.Lookup(dnsCtx, parsed.host, adapter.DNSQueryOptions{})
			dnsCancel()
			if lookupErr == nil && len(addrs) > 0 {
				result.DNSMs = time.Since(dnsStart).Milliseconds()
				resolvedAddrs = addrs
				result.ResolvedIPs = make([]string, 0, len(addrs))
				for _, ip := range addrs {
					result.ResolvedIPs = append(result.ResolvedIPs, ip.String())
				}
			}
		}
	}

	// Step 2: Resolve outbound (explicit tag or live route rule match).
	outboundManager := instance.Box().Outbound()
	var outbound adapter.Outbound
	requestedOutbound := strings.TrimSpace(req.Outbound)
	if requestedOutbound != "" {
		foundOutbound, exists := outboundManager.Outbound(requestedOutbound)
		if !exists {
			return "", fmt.Errorf("outbound not found: %s", requestedOutbound)
		}
		outbound = foundOutbound
	} else {
		protoHint := ""
		switch parsed.mode {
		case "tls", "https":
			protoHint = "tls"
		case "http":
			protoHint = "http"
		}
		metadata := adapter.InboundContext{
			Inbound:              "b-box-dashboard",
			Network:              N.NetworkTCP,
			Source:               M.ParseSocksaddr("127.0.0.1:0"),
			Destination:          destAddr,
			DestinationAddresses: resolvedAddrs,
			Protocol:             protoHint,
		}
		if !parsed.addr.IsValid() {
			metadata.Domain = parsed.host
		}

		matchedTag := ""
		for _, rule := range instance.Box().Router().Rules() {
			if !rule.Match(&metadata) {
				continue
			}
			switch action := rule.Action().(type) {
			case *R.RuleActionRoute:
				matchedTag = action.Outbound
				result.MatchedRule = rule.String()
			case *R.RuleActionReject:
				result.MatchedRule = rule.String()
				result.Stage = "route"
				result.Error = "rejected by route rule"
				return marshal()
			case *R.RuleActionBypass:
				if action.Outbound != "" {
					matchedTag = action.Outbound
					result.MatchedRule = rule.String()
				} else {
					continue
				}
			case *R.RuleActionHijackDNS:
				result.MatchedRule = rule.String()
			default:
				continue
			}
			break
		}
		if matchedTag != "" {
			if foundOutbound, exists := outboundManager.Outbound(matchedTag); exists {
				outbound = foundOutbound
			}
		}
		if outbound == nil {
			outbound = outboundManager.Default()
		}
	}
	if outbound == nil {
		return "", errors.New("no outbound available")
	}
	result.Outbound = outbound.Tag()
	result.OutboundType = outbound.Type()

	// Step 3: Dial TCP through the chosen outbound.
	tcpStart := time.Now()
	conn, err := outbound.DialContext(ctx, N.NetworkTCP, destAddr)
	if err != nil {
		result.Stage = "tcp"
		result.Error = err.Error()
		return marshal()
	}
	defer conn.Close()
	result.TCPMs = time.Since(tcpStart).Milliseconds()
	if remote := conn.RemoteAddr(); remote != nil {
		result.RemoteAddr = remote.String()
	}

	if parsed.mode == "tcp" {
		result.Success = true
		return marshal()
	}

	var ioConn net.Conn = conn

	// Step 4: Optional TLS handshake & certificate inspection.
	if parsed.mode == "tls" || parsed.mode == "https" {
		sni := strings.TrimSpace(req.SNI)
		if sni == "" && !parsed.addr.IsValid() {
			sni = parsed.host
		}
		result.SNI = sni

		var rootCAs *x509.CertPool
		if !req.Insecure {
			helper := NewHTTPClient().(*httpClient)
			defer helper.Close()
			rootCAs = helper.tls.RootCAs
		}
		nextProtos := []string{"h2", "http/1.1"}
		if parsed.mode == "https" {
			// Probe reads HTTP/1.1 response headers directly over the TLS stream.
			nextProtos = []string{"http/1.1"}
		}
		tlsConfig := &tls.Config{
			ServerName:         sni,
			RootCAs:            rootCAs,
			InsecureSkipVerify: req.Insecure,
			NextProtos:         nextProtos,
		}
		tlsStart := time.Now()
		tlsConn := tls.Client(conn, tlsConfig)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			result.Stage = "tls"
			result.Error = err.Error()
			return marshal()
		}
		result.TLSMs = time.Since(tlsStart).Milliseconds()
		state := tlsConn.ConnectionState()
		result.TLSVersion = uiTLSVersionName(state.Version)
		result.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
		result.ALPN = state.NegotiatedProtocol
		result.Verified = !req.Insecure
		result.Certificate = buildUIEndpointProbeCert(state.PeerCertificates)
		ioConn = tlsConn

		if parsed.mode == "tls" {
			result.Success = true
			return marshal()
		}
	}

	// Step 5: Lightweight HTTP/1.1 GET (headers only; response body is not downloaded).
	if deadline, ok := ctx.Deadline(); ok {
		_ = ioConn.SetDeadline(deadline)
	}
	hostHeader := parsed.host
	if parsed.addr.Is6() {
		hostHeader = "[" + parsed.host + "]"
	}
	if (parsed.mode == "http" && parsed.port != 80) || (parsed.mode == "https" && parsed.port != 443) {
		hostHeader = fmt.Sprintf("%s:%d", hostHeader, parsed.port)
	}
	scheme := "http"
	if parsed.mode == "https" {
		scheme = "https"
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s://%s%s", scheme, hostHeader, parsed.path), nil)
	if err != nil {
		result.Stage = "http"
		result.Error = err.Error()
		return marshal()
	}
	httpReq.Host = hostHeader
	httpReq.Header.Set("User-Agent", "B-box")
	httpReq.Header.Set("Accept", "*/*")
	httpReq.Header.Set("Connection", "close")

	httpStart := time.Now()
	if err := httpReq.Write(ioConn); err != nil {
		result.Stage = "http"
		result.Error = err.Error()
		return marshal()
	}
	resp, err := http.ReadResponse(bufio.NewReader(ioConn), httpReq)
	if err != nil {
		result.Stage = "http"
		result.Error = err.Error()
		return marshal()
	}
	defer resp.Body.Close()

	result.HTTPMs = time.Since(httpStart).Milliseconds()
	result.HTTPStatus = resp.StatusCode
	result.HTTPStatusText = resp.Status
	result.HTTPProtocol = resp.Proto
	result.HTTPServer = resp.Header.Get("Server")
	result.ContentType = resp.Header.Get("Content-Type")
	result.Location = resp.Header.Get("Location")
	result.Success = true
	return marshal()
}
