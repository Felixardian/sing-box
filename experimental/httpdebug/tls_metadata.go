package httpdebug

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"slices"
	"strings"
)

const (
	maxCertDNSNames    = 64
	maxCertIPAddresses = 32
)

func tlsCipherSuite(id uint16) string {
	if id == 0 {
		return ""
	}
	return tls.CipherSuiteName(id)
}

func extractCertificateMetadata(certs []*x509.Certificate) *CertificateMetadata {
	if len(certs) == 0 || certs[0] == nil {
		return nil
	}
	leaf := certs[0]
	info := &CertificateMetadata{
		Subject:            leaf.Subject.String(),
		Issuer:             leaf.Issuer.String(),
		NotBefore:          leaf.NotBefore.UnixMilli(),
		NotAfter:           leaf.NotAfter.UnixMilli(),
		SignatureAlgorithm: leaf.SignatureAlgorithm.String(),
		PublicKeyAlgorithm: leaf.PublicKeyAlgorithm.String(),
		IsCA:               leaf.IsCA,
		ChainLength:        len(certs),
	}
	if leaf.SerialNumber != nil {
		info.SerialNumber = strings.ToUpper(leaf.SerialNumber.Text(16))
	}
	if len(leaf.DNSNames) > 0 {
		limit := min(len(leaf.DNSNames), maxCertDNSNames)
		info.DNSNames = slices.Clone(leaf.DNSNames[:limit])
	}
	if len(leaf.IPAddresses) > 0 {
		limit := min(len(leaf.IPAddresses), maxCertIPAddresses)
		ips := make([]string, 0, limit)
		for _, ip := range leaf.IPAddresses[:limit] {
			ips = append(ips, ip.String())
		}
		info.IPAddresses = ips
	}
	return info
}

func populateUpstreamTLS(metadata *TLSMetadata, state tls.ConnectionState) {
	metadata.UpstreamVersion = tlsVersion(state.Version)
	metadata.UpstreamCipherSuite = tlsCipherSuite(state.CipherSuite)
	protocol := state.NegotiatedProtocol
	metadata.UpstreamALPN = &protocol
	if state.ServerName != "" {
		metadata.UpstreamServerName = state.ServerName
	}
	if len(state.PeerCertificates) > 0 && state.PeerCertificates[0] != nil {
		fingerprint := sha256.Sum256(state.PeerCertificates[0].Raw)
		metadata.UpstreamCertificate = hex.EncodeToString(fingerprint[:])
		metadata.UpstreamCertificateInfo = extractCertificateMetadata(state.PeerCertificates)
	}
}
