package netutil

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
)

func TestTorCircuitIdentifierUsesOnlyLow32Bits(t *testing.T) {
	for _, address := range []string{
		"fc00:dead:beef:4dad:1234:5678:0001:000a",
		"fd12:3456:789a:bcde:ffff:eeee:0001:000a",
	} {
		if got, ok := torCircuitIdentifier(address); !ok || got != "tor:65546" {
			t.Errorf("torCircuitIdentifier(%q) = %q, %t; want tor:65546, true", address, got, ok)
		}
	}
}

func TestGetClientIdentifierUsesTorCircuitIDWithArbitraryPrivatePrefix(t *testing.T) {
	const onion = "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234.onion"
	resolver := NewTrustResolver(config.TrustedProxiesConfig{}, "")
	resolver.SetOnionAddress(onion)
	request := httptest.NewRequest(http.MethodGet, "http://"+onion+"/", nil)
	request.RemoteAddr = "[fd12:3456:789a:bcde:ffff:eeee:0001:000a]:43210"

	if got := GetClientIdentifier(request, resolver); got != "tor:65546" {
		t.Fatalf("client identifier = %q, want tor:65546", got)
	}
}

func TestTorCircuitIdentifierRejectsNonIPv6Peer(t *testing.T) {
	for _, address := range []string{"192.0.2.1", "2001:db8::1", "::ffff:127.0.0.1", "not-an-address"} {
		if got, ok := torCircuitIdentifier(address); ok || got != "" {
			t.Errorf("torCircuitIdentifier(%q) = %q, %t; want empty, false", address, got, ok)
		}
	}
}
