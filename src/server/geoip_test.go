package server

import (
	"bytes"
	"context"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/iputil/geo"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/netutil"
)

func TestIsPrivateIP(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"10.0.0.1", true},
		{"10.255.255.255", true},
		{"172.16.0.1", true},
		{"172.31.255.255", true},
		{"192.168.0.1", true},
		{"192.168.255.255", true},
		{"169.254.0.1", true},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"203.0.113.5", false},
	}
	for _, tt := range tests {
		ip := net.ParseIP(tt.ip)
		got := isPrivateIP(ip)
		if got != tt.want {
			t.Errorf("isPrivateIP(%s) = %v, want %v", tt.ip, got, tt.want)
		}
	}
}

func TestGeoIPMiddlewareNilReader(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	handler := GeoIPMiddleware(nil, []string{"CN"}, nil)(next)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !called {
		t.Error("expected next handler to be called when geo reader is nil")
	}
}

func TestGeoIPMiddlewareEmptyLists(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	gr := &testDb{}
	handler := GeoIPMiddleware(gr, nil, nil)(next)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "8.8.8.8:1234"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !called {
		t.Error("expected next handler when no country rules configured")
	}
}

func TestGeoIPMiddlewareDenyCountry(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	gr := &testDb{}
	handler := GeoIPMiddleware(gr, []string{"EB"}, nil)(next)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "8.8.8.8:1234"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403 for denied country", rec.Code)
	}
}

func TestGeoIPMiddlewareAuditsCountryBlock(t *testing.T) {
	logDir := t.TempDir()
	manager, err := applog.NewManager(logDir, applog.DefaultConfig())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	gr := &testDb{}
	handler := GeoIPMiddleware(gr, []string{"EB"}, nil, "", "", (*netutil.TrustResolver)(nil), manager)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("blocked request reached the next handler")
	}))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/ip", nil)
	request.RemoteAddr = "8.8.8.8:1234"
	request.Header.Set("User-Agent", "geoip-test-agent")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	manager.Close()

	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.Code)
	}
	data, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit.log: %v", err)
	}
	for _, want := range []string{
		`"event_code":"security.country_blocked"`,
		`"source":"api"`,
		`"user_agent":"geoip-test-agent"`,
		`"country_code":"EB"`,
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("audit log missing %q: %s", want, data)
		}
	}
	if strings.Contains(string(data), `"src_endpoint"`) || strings.Contains(string(data), `"ip":"8.8.8.8"`) {
		t.Errorf("country-block audit event persisted a client address outside PCI DSS: %s", data)
	}
	securityData, err := os.ReadFile(filepath.Join(logDir, "security.log"))
	if err != nil {
		t.Fatalf("read security.log: %v", err)
	}
	if !strings.Contains(string(securityData), "8.8.8.8") || !strings.Contains(string(securityData), "country_blocked") {
		t.Errorf("security log missing the country-block event and client address: %s", securityData)
	}
}

func TestGeoIPMiddlewareAllowCountryNotListed(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	gr := &testDb{}
	handler := GeoIPMiddleware(gr, nil, []string{"US"})(next)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "8.8.8.8:1234"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403 for country not in allowlist", rec.Code)
	}
}

func TestGeoIPMiddlewareAllowCountryMatches(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	gr := &testDb{}
	handler := GeoIPMiddleware(gr, nil, []string{"EB"})(next)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "8.8.8.8:1234"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 for country in allowlist", rec.Code)
	}
}

func TestGeoIPMiddlewarePrivateIPBypass(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	gr := &testDb{}
	handler := GeoIPMiddleware(gr, []string{"EB"}, nil)(next)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !called {
		t.Error("expected private IP to bypass country blocking")
	}
}

func TestGeoIPMiddlewareAllowlistedBypass(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	gr := &testDb{}
	handler := GeoIPMiddleware(gr, []string{"EB"}, nil)(next)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "8.8.8.8:1234"
	ctx := context.WithValue(req.Context(), ctxKeyAllowlisted, true)
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !called {
		t.Error("expected allowlisted IP to bypass country blocking")
	}
}

type emptyGeoReader struct{}

func (e *emptyGeoReader) Country(net.IP) (geo.Country, error) { return geo.Country{}, nil }
func (e *emptyGeoReader) City(net.IP) (geo.City, error)       { return geo.City{}, nil }
func (e *emptyGeoReader) ASN(net.IP) (geo.ASN, error)         { return geo.ASN{}, nil }
func (e *emptyGeoReader) IsEmpty() bool                       { return true }
func (e *emptyGeoReader) HasCountryDatabase() bool            { return false }

func TestGeoIPMiddlewareEmptyReader(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	handler := GeoIPMiddleware(&emptyGeoReader{}, []string{"CN"}, nil)(next)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !called {
		t.Error("expected next handler to be called when geo reader is empty")
	}
}

func TestGeoIPMiddlewareWarnsWhenConfiguredCountryPolicyHasNoDatabase(t *testing.T) {
	var logOutput bytes.Buffer
	previousLogger := log.Writer()
	log.SetOutput(&logOutput)
	defer log.SetOutput(previousLogger)

	handler := GeoIPMiddleware(countryUnavailableGeoReader{}, []string{"CN"}, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if !strings.Contains(logOutput.String(), "country database unavailable") || !strings.Contains(logOutput.String(), "fail-open") {
		t.Fatalf("missing country database warning = %q", logOutput.String())
	}

	logOutput.Reset()
	_ = GeoIPMiddleware(countryUnavailableGeoReader{}, nil, nil, "allow", "block")
	if logOutput.Len() != 0 {
		t.Fatalf("Tor-only policy logged a country database warning: %q", logOutput.String())
	}
	_ = handler
}

type countryUnavailableGeoReader struct{}

func (countryUnavailableGeoReader) Country(net.IP) (geo.Country, error) { return geo.Country{}, nil }
func (countryUnavailableGeoReader) City(net.IP) (geo.City, error)       { return geo.City{}, nil }
func (countryUnavailableGeoReader) ASN(net.IP) (geo.ASN, error)         { return geo.ASN{}, nil }
func (countryUnavailableGeoReader) IsEmpty() bool                       { return false }
func (countryUnavailableGeoReader) HasCountryDatabase() bool            { return false }

type unknownCountryGeoReader struct{}

func (unknownCountryGeoReader) Country(net.IP) (geo.Country, error) { return geo.Country{}, nil }
func (unknownCountryGeoReader) City(net.IP) (geo.City, error)       { return geo.City{}, nil }
func (unknownCountryGeoReader) ASN(net.IP) (geo.ASN, error)         { return geo.ASN{}, nil }
func (unknownCountryGeoReader) IsEmpty() bool                       { return false }
func (unknownCountryGeoReader) HasCountryDatabase() bool            { return true }

func TestGeoIPMiddlewareBlockBehaviorValue(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	handler := GeoIPMiddleware(unknownCountryGeoReader{}, nil, nil, "block")(next)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "8.8.8.8:1234"
	rec := httptest.NewRecorder()
	var logOutput bytes.Buffer
	previousLogger := log.Writer()
	log.SetOutput(&logOutput)
	defer log.SetOutput(previousLogger)
	handler.ServeHTTP(rec, req)
	if called || rec.Code != http.StatusForbidden {
		t.Fatalf("unknown country behavior = called %v, status %d; want blocked with 403", called, rec.Code)
	}
	if !strings.Contains(logOutput.String(), "8.8.8.8") || !strings.Contains(logOutput.String(), "unknown country") {
		t.Fatalf("unknown country denial was not logged with its source IP: %q", logOutput.String())
	}
}

func TestGeoIPMiddlewareBlocksTorWithBlockBehaviorValue(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	trust := netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	trust.SetOnionAddress("abc123.onion")
	handler := GeoIPMiddleware(nil, nil, nil, "allow", "block", trust)(next)
	req := httptest.NewRequest(http.MethodGet, "http://abc123.onion/", nil)
	req.RemoteAddr = "8.8.8.8:1234"
	rec := httptest.NewRecorder()
	var logOutput bytes.Buffer
	previousLogger := log.Writer()
	log.SetOutput(&logOutput)
	defer log.SetOutput(previousLogger)
	handler.ServeHTTP(rec, req)
	if called || rec.Code != http.StatusForbidden {
		t.Fatalf("Tor behavior = called %v, status %d; want blocked with 403", called, rec.Code)
	}
	if !strings.Contains(logOutput.String(), "8.8.8.8") || !strings.Contains(logOutput.String(), "tor") {
		t.Fatalf("Tor denial was not logged with its source IP: %q", logOutput.String())
	}
}

func TestGeoIPMiddlewareMissingCountryDatabaseFailsOpen(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	handler := GeoIPMiddleware(countryUnavailableGeoReader{}, nil, nil, "deny")(next)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "8.8.8.8:1234"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !called || rec.Code != http.StatusOK {
		t.Fatalf("missing country database blocked request: called=%v status=%d", called, rec.Code)
	}
}
