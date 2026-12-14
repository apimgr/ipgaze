package run

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/netutil"
)

func TestRedirectHTTPToHTTPSPreservesRequestAndUsesAllowedHost(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	netutil.ConfigureURLResolver(config.DefaultConfig())
	request := httptest.NewRequest(http.MethodPost, "http://example.com:8080/path?keep=1", nil)
	request.RemoteAddr = "198.51.100.7:4123"
	response := httptest.NewRecorder()
	redirected := redirectHTTPToHTTPS(nil, "8443", func() []string { return []string{"example.com"} })(response, request)
	if !redirected {
		t.Fatal("redirectHTTPToHTTPS() did not redirect a public request")
	}
	if response.Code != http.StatusPermanentRedirect {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusPermanentRedirect)
	}
	if got := response.Header().Get("Location"); got != "https://example.com:8443/path?keep=1" {
		t.Fatalf("Location = %q, want https://example.com:8443/path?keep=1", got)
	}
}

func TestRedirectHTTPToHTTPSRejectsUnconfiguredHost(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	netutil.ConfigureURLResolver(config.DefaultConfig())
	request := httptest.NewRequest(http.MethodGet, "http://attacker.example/path", nil)
	request.RemoteAddr = "198.51.100.7:4123"
	response := httptest.NewRecorder()
	redirected := redirectHTTPToHTTPS(nil, "443", func() []string { return []string{"example.com"} })(response, request)
	if !redirected {
		t.Fatal("redirectHTTPToHTTPS() did not redirect to the configured fallback host")
	}
	if got := response.Header().Get("Location"); got != "https://example.com/path" {
		t.Fatalf("Location = %q, want https://example.com/path", got)
	}
}

func TestRedirectHTTPToHTTPSLeavesLoopbackAndOverlayRequestsOnHTTP(t *testing.T) {
	tests := []struct {
		name       string
		remoteAddr string
		host       string
		trust      *netutil.TrustResolver
	}{
		{name: "loopback peer", remoteAddr: "127.0.0.1:1234", host: "example.test"},
		{name: "Tor host", remoteAddr: "198.51.100.7:1234", host: "site.onion", trust: &netutil.TrustResolver{OnionAddress: "site.onion"}},
		{name: "I2P host", remoteAddr: "198.51.100.7:1234", host: "site.b32.i2p", trust: &netutil.TrustResolver{I2PAddress: "site.b32.i2p"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://"+test.host+"/healthz", nil)
			request.RemoteAddr = test.remoteAddr
			response := httptest.NewRecorder()
			if redirectHTTPToHTTPS(test.trust, "8443", func() []string { return []string{"example.com"} })(response, request) {
				t.Fatal("request should remain on HTTP")
			}
		})
	}
}
