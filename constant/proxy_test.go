package constant

import "testing"

func TestProxyDisplayNameCNS(t *testing.T) {
	if got := ProxyDisplayName(TypeCNS); got != "CNS" {
		t.Fatalf("ProxyDisplayName(%q) = %q, want CNS", TypeCNS, got)
	}
	if got := ProxyDisplayName("no-such-type"); got != "Unknown" {
		t.Fatalf("ProxyDisplayName(unknown) = %q, want Unknown", got)
	}
}
