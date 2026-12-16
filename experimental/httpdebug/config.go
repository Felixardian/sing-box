// Package httpdebug runs profile MITM, HTTP rewriting and scripts for routed
// connections. It does not record traffic: capture was retired with the UI
// that drove it, and only the shared processing engine remains.
package httpdebug

import (
	"errors"
	"net"
	"slices"
	"strings"
)

// scope selects the connections one processing program (rewrite or scripts)
// applies to, by destination port and owning application package.
type scope struct {
	packages []string
	ports    []uint16
	rawTCP   bool
}

func (s *scope) validate() error {
	if len(s.ports) == 0 {
		s.ports = []uint16{80, 443, 8080, 8443}
	}
	if slices.Contains(s.ports, 0) {
		return errors.New("ports must be between 1 and 65535")
	}
	for _, name := range s.packages {
		if name == "" || strings.ContainsAny(name, " \t\r\n/\\") {
			return errors.New("invalid application package name")
		}
	}
	return nil
}

func validHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

type Metadata struct {
	// ConnectionID identifies the original routed client connection, when tracked.
	ConnectionID        string   `json:"connectionId,omitempty"`
	ProcessingReason    string   `json:"processingReason,omitempty"`
	Host                string   `json:"host"`
	Port                uint16   `json:"port"`
	Protocol            string   `json:"protocol"`
	Source              string   `json:"source"`
	Destination         string   `json:"destination"`
	OriginalDestination string   `json:"originalDestination,omitempty"`
	Inbound             string   `json:"inbound"`
	Outbound            string   `json:"outbound"`
	Rule                string   `json:"rule"`
	UID                 int32    `json:"uid"`
	Packages            []string `json:"packages"`
	RawTCP              bool     `json:"rawTCP,omitempty"`
	StreamID            string   `json:"streamId,omitempty"`
	ParentID            string   `json:"parentId,omitempty"`
	StreamURL           string   `json:"streamUrl,omitempty"`
	TLS                 *TLSInfo `json:"tls,omitempty"`
	sniffedSNI          bool     // only an inspected ClientHello can set this
	messageID           string   // one stream-script invocation, shared across its rules
}

// TLSInfo carries only what processing decisions need from the intercepted
// handshake; certificate and cipher details were capture display data.
type TLSInfo struct {
	ALPN string `json:"alpn"`
}

func (s scope) candidate(m Metadata) bool {
	if !slices.Contains(s.ports, m.Port) {
		return false
	}
	if m.Protocol != "" && m.Protocol != "http" && m.Protocol != "tls" && !s.rawTCP {
		return false
	}
	if len(s.packages) == 0 {
		return true
	}
	for _, name := range m.Packages {
		if slices.Contains(s.packages, name) {
			return true
		}
	}
	return false // An unknown owner never matches an application allowlist.
}

func (s scope) matches(m Metadata) bool { return s.candidate(m) }

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
}

// Header is one name/value pair in a header rewrite rule.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
