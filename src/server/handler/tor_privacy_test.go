package handler

import (
	"net/http/httptest"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/netutil"
)

func TestCaptchaRemoteIPExcludesTorCircuitIdentity(t *testing.T) {
	pages := &PagesHandler{
		Trust: netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "exampleonionaddress.onion"),
	}

	torRequest := httptest.NewRequest("GET", "http://exampleonionaddress.onion/", nil)
	torRequest.Host = "exampleonionaddress.onion"
	torRequest.RemoteAddr = "[fc00:dead:beef:4dad::10000]:443"
	if got := pages.captchaRemoteIP(torRequest); got != "" {
		t.Fatalf("captcha remote IP for Tor request = %q, want omitted", got)
	}

	clearnetRequest := httptest.NewRequest("GET", "http://example.com/", nil)
	clearnetRequest.RemoteAddr = "198.51.100.7:443"
	if got := pages.captchaRemoteIP(clearnetRequest); got != "198.51.100.7" {
		t.Fatalf("captcha remote IP = %q, want 198.51.100.7", got)
	}
}
