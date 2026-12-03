package httpdebug

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"
)

func TestPopulateUpstreamTLSExtractsCipherAndCertificateMetadata(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notBefore := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(0x1a2b3c4d),
		Subject: pkix.Name{
			CommonName:   "api.example.test",
			Organization: []string{"Example Corp"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"api.example.test", "*.example.test"},
		IPAddresses:           []net.IP{net.ParseIP("192.0.2.10")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	meta := &TLSMetadata{
		ServerName:        "api.example.test",
		ClientVersion:     tlsVersion(tls.VersionTLS13),
		ClientCipherSuite: tlsCipherSuite(tls.TLS_AES_128_GCM_SHA256),
		ALPN:              "h2",
	}
	populateUpstreamTLS(meta, tls.ConnectionState{
		Version:            tls.VersionTLS13,
		CipherSuite:        tls.TLS_AES_256_GCM_SHA384,
		NegotiatedProtocol: "h2",
		ServerName:         "origin.example.test",
		PeerCertificates:   []*x509.Certificate{leaf, leaf},
	})

	if meta.UpstreamVersion != "TLS 1.3" || meta.UpstreamCipherSuite != "TLS_AES_256_GCM_SHA384" {
		t.Fatalf("unexpected upstream TLS handshake fields: %+v", meta)
	}
	if meta.UpstreamALPN == nil || *meta.UpstreamALPN != "h2" || meta.UpstreamServerName != "origin.example.test" {
		t.Fatalf("unexpected ALPN or upstream SNI: %+v", meta)
	}
	if len(meta.UpstreamCertificate) != 64 {
		t.Fatalf("expected 64-char SHA-256 fingerprint, got %q", meta.UpstreamCertificate)
	}
	info := meta.UpstreamCertificateInfo
	if info == nil {
		t.Fatal("expected UpstreamCertificateInfo")
	}
	if info.SerialNumber != "1A2B3C4D" || info.NotBefore != notBefore.UnixMilli() || info.NotAfter != notAfter.UnixMilli() {
		t.Fatalf("unexpected serial or validity: %+v", info)
	}
	if !slices.Equal(info.DNSNames, []string{"api.example.test", "*.example.test"}) || !slices.Equal(info.IPAddresses, []string{"192.0.2.10"}) {
		t.Fatalf("unexpected SANs: %+v", info)
	}
	if info.ChainLength != 2 || info.PublicKeyAlgorithm != "ECDSA" || info.SignatureAlgorithm == "" {
		t.Fatalf("unexpected certificate algorithms/chain: %+v", info)
	}

	// Verify persistence through Store.response and Store.Detail.
	store, req := bodyTestStore(t)
	id := store.begin(Metadata{Host: "api.example.test", TLS: &TLSMetadata{ServerName: "api.example.test"}}, req, 1024)
	store.response(id, &http.Response{
		StatusCode: 200,
		Proto:      "HTTP/2.0",
		TLS: &tls.ConnectionState{
			Version:            tls.VersionTLS13,
			CipherSuite:        tls.TLS_AES_128_GCM_SHA256,
			NegotiatedProtocol: "h2",
			ServerName:         "api.example.test",
			PeerCertificates:   []*x509.Certificate{leaf},
		},
	})
	store.finish(id)
	detail, err := store.Detail(id)
	if err != nil || detail.Metadata.TLS == nil || detail.Metadata.TLS.UpstreamCertificateInfo == nil {
		t.Fatalf("lost certificate metadata in store detail: %+v err=%v", detail, err)
	}
	if detail.Metadata.TLS.UpstreamCertificateInfo.SerialNumber != "1A2B3C4D" {
		t.Fatalf("unexpected stored serial: %+v", detail.Metadata.TLS.UpstreamCertificateInfo)
	}
}
