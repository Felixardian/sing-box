package libbox

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	R "github.com/sagernet/sing-box/route/rule"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type uiRouteMatchRequest struct {
	Target     string `json:"target"`
	Network    string `json:"network,omitempty"`
	Port       uint16 `json:"port,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	Inbound    string `json:"inbound,omitempty"`
	Package    string `json:"package,omitempty"`
	Process    string `json:"process,omitempty"`
	ResolveDNS bool   `json:"resolveDns,omitempty"`
}

type uiRouteMatchStep struct {
	Index      int    `json:"index"`
	Rule       string `json:"rule"`
	ActionType string `json:"actionType"`
	Action     string `json:"action"`
	Outbound   string `json:"outbound,omitempty"`
	Final      bool   `json:"final"`
}

type uiRouteMatchOutboundNode struct {
	Tag  string `json:"tag"`
	Type string `json:"type"`
}

type uiRouteMatchResult struct {
	Target        string                     `json:"target"`
	Domain        string                     `json:"domain,omitempty"`
	Destination   string                     `json:"destination"`
	Network       string                     `json:"network"`
	Port          uint16                     `json:"port"`
	Protocol      string                     `json:"protocol,omitempty"`
	Inbound       string                     `json:"inbound,omitempty"`
	Package       string                     `json:"package,omitempty"`
	ResolvedIPs   []string                   `json:"resolvedIps,omitempty"`
	DNSError      string                     `json:"dnsError,omitempty"`
	ActionType    string                     `json:"actionType"`
	Action        string                     `json:"action"`
	MatchedIndex  int                        `json:"matchedIndex"`
	MatchedRule   string                     `json:"matchedRule,omitempty"`
	Outbound      string                     `json:"outbound,omitempty"`
	OutboundType  string                     `json:"outboundType,omitempty"`
	OutboundChain []uiRouteMatchOutboundNode `json:"outboundChain,omitempty"`
	Steps         []uiRouteMatchStep         `json:"steps,omitempty"`
	TotalRules    int                        `json:"totalRules"`
	DurationMS    int64                      `json:"durationMs"`
}

type parsedRouteMatchTarget struct {
	host     string
	addr     netip.Addr
	port     uint16
	protocol string
}

func parseRouteMatchTarget(raw, network string, portOverride uint16, protocolOverride string) (parsedRouteMatchTarget, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return parsedRouteMatchTarget{}, errors.New("enter a domain, IP address, or URL")
	}
	var (
		host          string
		port          uint16
		inferredProto string
	)
	if strings.Contains(trimmed, "://") {
		parsed, err := url.Parse(trimmed)
		if err != nil {
			return parsedRouteMatchTarget{}, errors.New("invalid URL")
		}
		host = strings.TrimSpace(parsed.Hostname())
		if host == "" {
			return parsedRouteMatchTarget{}, errors.New("URL has no host")
		}
		if rawPort := parsed.Port(); rawPort != "" {
			p, err := parseRouteMatchPort(rawPort)
			if err != nil {
				return parsedRouteMatchTarget{}, err
			}
			port = p
		} else {
			switch strings.ToLower(parsed.Scheme) {
			case "http", "ws":
				port = 80
			case "https", "wss":
				port = 443
			case "dns":
				port = 53
			}
		}
		switch strings.ToLower(parsed.Scheme) {
		case "http", "ws":
			inferredProto = "http"
		case "https", "wss":
			inferredProto = "tls"
		case "dns":
			inferredProto = "dns"
		}
	} else {
		// Strip accidental path/query suffix on bare host/path input.
		if slash := strings.IndexByte(trimmed, '/'); slash >= 0 {
			trimmed = trimmed[:slash]
		}
		if addr, err := netip.ParseAddr(strings.Trim(trimmed, "[]")); err == nil {
			host = addr.String()
		} else if splitHost, splitPort, err := net.SplitHostPort(trimmed); err == nil {
			p, err := parseRouteMatchPort(splitPort)
			if err != nil {
				return parsedRouteMatchTarget{}, err
			}
			host = strings.TrimSpace(splitHost)
			port = p
		} else {
			host = strings.TrimSpace(trimmed)
		}
	}
	if host == "" {
		return parsedRouteMatchTarget{}, errors.New("enter a domain, IP address, or URL")
	}
	if portOverride > 0 {
		port = portOverride
	}
	if port == 0 {
		if network == N.NetworkUDP {
			port = 53
		} else {
			port = 443
		}
	}
	proto := strings.ToLower(strings.TrimSpace(protocolOverride))
	if proto == "" {
		proto = inferredProto
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return parsedRouteMatchTarget{
			host:     addr.Unmap().String(),
			addr:     addr.Unmap(),
			port:     port,
			protocol: proto,
		}, nil
	}
	normalized := strings.ToLower(strings.TrimSuffix(host, "."))
	if normalized == "" || strings.ContainsAny(normalized, " \t\r\n") {
		return parsedRouteMatchTarget{}, errors.New("invalid host")
	}
	return parsedRouteMatchTarget{
		host:     normalized,
		port:     port,
		protocol: proto,
	}, nil
}

func parseRouteMatchPort(raw string) (uint16, error) {
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || value < 1 || value > 65535 {
		return 0, errors.New("port must be between 1 and 65535")
	}
	return uint16(value), nil
}

func traceRouteMatchOutbounds(manager adapter.OutboundManager, tag, network string) (string, []uiRouteMatchOutboundNode) {
	if manager == nil || tag == "" {
		return "", nil
	}
	current, ok := manager.Outbound(tag)
	if !ok || current == nil {
		return "", nil
	}
	topType := current.Type()
	chain := make([]uiRouteMatchOutboundNode, 0, 4)
	visited := make(map[string]struct{}, 4)
	for current != nil && len(chain) < 16 {
		currentTag := current.Tag()
		if _, seen := visited[currentTag]; seen {
			break
		}
		visited[currentTag] = struct{}{}
		chain = append(chain, uiRouteMatchOutboundNode{
			Tag:  currentTag,
			Type: current.Type(),
		})
		group, isGroup := current.(adapter.OutboundGroup)
		if !isGroup {
			break
		}
		next := group.Selected(network)
		if next == nil {
			break
		}
		current = next
	}
	return topType, chain
}

func (s *CommandServer) TestUIRouteMatch(requestJSON string) (string, error) {
	var req uiRouteMatchRequest
	if err := json.Unmarshal([]byte(requestJSON), &req); err != nil {
		return "", errors.New("invalid route match request")
	}
	network := strings.ToLower(strings.TrimSpace(req.Network))
	if network == "" {
		network = N.NetworkTCP
	}
	if network != N.NetworkTCP && network != N.NetworkUDP {
		return "", errors.New("network must be tcp or udp")
	}
	parsed, err := parseRouteMatchTarget(req.Target, network, req.Port, req.Protocol)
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

	start := time.Now()
	boxInstance := instance.Box()
	router := boxInstance.Router()
	outboundManager := boxInstance.Outbound()

	metadata := adapter.InboundContext{
		Inbound:  strings.TrimSpace(req.Inbound),
		Network:  network,
		Protocol: parsed.protocol,
		Source:   M.ParseSocksaddr("127.0.0.1:0"),
	}
	if parsed.addr.IsValid() {
		metadata.Destination = M.SocksaddrFrom(parsed.addr, parsed.port)
		metadata.DestinationAddresses = []netip.Addr{parsed.addr}
	} else {
		metadata.Domain = parsed.host
		metadata.Destination = M.ParseSocksaddrHostPort(parsed.host, parsed.port)
	}
	pkg := strings.TrimSpace(req.Package)
	proc := strings.TrimSpace(req.Process)
	if pkg != "" || proc != "" {
		owner := &adapter.ConnectionOwner{}
		if pkg != "" {
			owner.PackageNames = []string{pkg}
		}
		if proc != "" {
			owner.ProcessPaths = []string{proc}
		}
		metadata.ProcessInfo = owner
	}

	result := uiRouteMatchResult{
		Target:       strings.TrimSpace(req.Target),
		Domain:       metadata.Domain,
		Destination:  metadata.Destination.String(),
		Network:      network,
		Port:         parsed.port,
		Protocol:     parsed.protocol,
		Inbound:      metadata.Inbound,
		Package:      pkg,
		MatchedIndex: -1,
	}

	if req.ResolveDNS && metadata.Domain != "" {
		if dnsRouter := service.FromContext[adapter.DNSRouter](instance.Context()); dnsRouter != nil {
			dnsCtx, cancel := context.WithTimeout(instance.Context(), 2*time.Second)
			addrs, lookupErr := dnsRouter.Lookup(dnsCtx, metadata.Domain, adapter.DNSQueryOptions{})
			cancel()
			if lookupErr != nil {
				result.DNSError = lookupErr.Error()
			} else if len(addrs) > 0 {
				metadata.DestinationAddresses = addrs
				result.ResolvedIPs = make([]string, 0, len(addrs))
				for _, addr := range addrs {
					result.ResolvedIPs = append(result.ResolvedIPs, addr.String())
				}
			}
		}
	}

	rules := router.Rules()
	result.TotalRules = len(rules)
	var finalRule adapter.Rule
	finalIndex := -1
	var selectedOutbound string

	for idx, currentRule := range rules {
		metadata.ResetRuleCache()
		if !currentRule.Match(&metadata) {
			continue
		}
		action := currentRule.Action()
		if action == nil {
			continue
		}
		actionType := action.Type()
		step := uiRouteMatchStep{
			Index:      idx,
			Rule:       currentRule.String(),
			ActionType: actionType,
			Action:     action.String(),
		}

		var routeOptions *R.RuleActionRouteOptions
		switch typed := action.(type) {
		case *R.RuleActionRoute:
			routeOptions = &typed.RuleActionRouteOptions
			step.Outbound = typed.Outbound
			step.Final = true
		case *R.RuleActionRouteOptions:
			routeOptions = typed
		case *R.RuleActionBypass:
			step.Outbound = typed.Outbound
			if typed.Outbound != "" {
				routeOptions = &typed.RuleActionRouteOptions
				step.Final = true
			}
		case *R.RuleActionReject, *R.RuleActionHijackDNS:
			step.Final = true
		}

		if routeOptions != nil {
			if routeOptions.OverrideAddress.IsValid() {
				metadata.Destination.Addr = routeOptions.OverrideAddress.Addr
				metadata.Destination.Fqdn = routeOptions.OverrideAddress.Fqdn
				metadata.DestinationAddresses = nil
			}
			if routeOptions.OverridePort > 0 {
				metadata.Destination.Port = routeOptions.OverridePort
			}
		}

		result.Steps = append(result.Steps, step)
		if step.Final {
			finalRule = currentRule
			finalIndex = idx
			selectedOutbound = step.Outbound
			break
		}
	}

	if finalRule != nil {
		result.MatchedIndex = finalIndex
		result.MatchedRule = finalRule.String()
		result.ActionType = finalRule.Action().Type()
		result.Action = finalRule.Action().String()
		result.Outbound = selectedOutbound
	} else {
		result.ActionType = "default"
		if def := outboundManager.Default(); def != nil {
			result.Outbound = def.Tag()
			result.Action = "default(" + def.Tag() + ")"
		} else {
			result.Action = "default"
		}
	}

	if result.Outbound != "" {
		result.OutboundType, result.OutboundChain = traceRouteMatchOutbounds(outboundManager, result.Outbound, network)
	}
	result.DurationMS = time.Since(start).Milliseconds()

	encoded, err := json.Marshal(result)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}
