package netutil

import (
	"net/http/httptest"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
)

func TestTorCircuitIdentityIsNotReturnedAsPublicClientIP(t *testing.T) {
	resolver := NewTrustResolver(config.TrustedProxiesConfig{}, "")
	resolver.SetOnionAddress("exampleonionaddress.onion")
	request := httptest.NewRequest("GET", "http://exampleonionaddress.onion/", nil)
	request.Host = "exampleonionaddress.onion"
	request.RemoteAddr = "[fc00:dead:beef:4dad::1:0]:443"

	if got := GetClientIPWithResolver(request, resolver); got != "" {
		t.Fatalf("public client IP = %q, want no address for Tor request", got)
	}
	if got := GetClientIdentifier(request, resolver); got != "tor:65536" {
		t.Fatalf("private client identifier = %q, want tor:65536", got)
	}
}
