package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	i18n "github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/privacysignal"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/netutil"
)

func analyticsTestHandler() *PagesHandler {
	cfg := config.DefaultConfig()
	cfg.Tracking = config.TrackingConfig{Type: "simple"}
	cfg.Privacy.Cookies.AnalyticsEnabled = true
	cfg.Web.CSP.Enabled = true
	cfg.Web.CSP.Mode = "enforce"
	cfg.Web.CSP.ScriptSrcExtra = "https://scripts.simpleanalyticscdn.com"
	return &PagesHandler{Config: cfg, Trust: netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")}
}

func TestAnalyticsTrackingHonorsRequestWideDNT(t *testing.T) {
	h := analyticsTestHandler()
	r := httptest.NewRequest(http.MethodGet, "https://ipgaze.example/", nil)
	r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"analytics":true}`)})
	r = privacysignal.WithSignal(r, privacysignal.DNT)
	if enabled, _ := h.analyticsTracking(r); enabled {
		t.Fatal("analyticsTracking enabled for an honored DNT signal")
	}
}

func TestAnalyticsTrackingConsentAndPolicy(t *testing.T) {
	tests := []struct {
		name       string
		cookie     string
		ccpa       bool
		gpc        string
		wantEnable bool
	}{
		{name: "first visit waits for consent"},
		{name: "consent granted", cookie: `{"analytics":true}`, wantEnable: true},
		{name: "consent denied", cookie: `{"analytics":false}`},
		{name: "CCPA opt out", cookie: `{"analytics":true}`, ccpa: true},
		{name: "global privacy control", cookie: `{"analytics":true}`, gpc: "1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := analyticsTestHandler()
			r := httptest.NewRequest(http.MethodGet, "https://ipgaze.example/", nil)
			if tt.cookie != "" {
				r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(tt.cookie)})
			}
			if tt.ccpa {
				r.AddCookie(&http.Cookie{Name: "ccpa_opt_out", Value: "true"})
			}
			if tt.gpc != "" {
				r.Header.Set("Sec-GPC", tt.gpc)
				if signal := privacysignal.DetectPrivacySignal(r, h.Config.Web.Headers.HonorSecGPC, h.Config.Web.Headers.HonorDNT); signal != "" {
					r = privacysignal.WithSignal(r, signal)
				}
			}
			gotEnabled, gotURL := h.analyticsTracking(r)
			if gotEnabled != tt.wantEnable {
				t.Fatalf("analyticsTracking enabled = %v, want %v", gotEnabled, tt.wantEnable)
			}
			if gotEnabled && gotURL != "https://scripts.simpleanalyticscdn.com/latest.js" {
				t.Fatalf("analyticsTracking URL = %q", gotURL)
			}
		})
	}
}

func TestAnalyticsTrackingRespectsSecGPCOverride(t *testing.T) {
	h := analyticsTestHandler()
	h.Config.Web.Headers.HonorSecGPC = false
	r := httptest.NewRequest(http.MethodGet, "https://ipgaze.example/", nil)
	r.Header.Set("Sec-GPC", "1")
	r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"analytics":true}`)})
	if enabled, _ := h.analyticsTracking(r); !enabled {
		t.Fatal("analytics tracking was disabled by Sec-GPC after the operator disabled honor_sec_gpc")
	}
}

func TestGeneratedTrackingEndpointConsentAndOverlayGate(t *testing.T) {
	h := analyticsTestHandler()
	r := httptest.NewRequest(http.MethodGet, "https://ipgaze.example/server/tracking.js", nil)
	w := httptest.NewRecorder()
	h.ServerTrackingScript(w, r)
	if w.Code != http.StatusNotFound || !strings.Contains(w.Header().Get("Cache-Control"), "no-cache") {
		t.Fatalf("no-consent response = %d cache=%q", w.Code, w.Header().Get("Cache-Control"))
	}
	r = httptest.NewRequest(http.MethodGet, "https://ipgaze.example/server/tracking.js", nil)
	r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"analytics":true}`)})
	w = httptest.NewRecorder()
	h.ServerTrackingScript(w, r)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/javascript; charset=utf-8" {
		t.Fatalf("consented script response = %d content-type=%q", w.Code, w.Header().Get("Content-Type"))
	}
	if !strings.Contains(w.Body.String(), "scripts.simpleanalyticscdn.com/latest.js") {
		t.Fatalf("generated script omitted configured source: %s", w.Body.String())
	}
	h.Trust.OnionAddress = "ipgazeexample.onion"
	onion := httptest.NewRequest(http.MethodGet, "http://ipgazeexample.onion/server/tracking.js", nil)
	onion.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"analytics":true}`)})
	w = httptest.NewRecorder()
	h.ServerTrackingScript(w, onion)
	if w.Code != http.StatusNotFound {
		t.Fatalf("onion tracking response = %d, want 404", w.Code)
	}
}

func TestGeneratedTrackingEndpointMethodErrorIsTranslated(t *testing.T) {
	h := analyticsTestHandler()
	r := httptest.NewRequest(http.MethodPost, "https://ipgaze.example/server/tracking.js", nil)
	r.Header.Set("Accept-Language", "fr")
	w := httptest.NewRecorder()
	h.ServerTrackingScript(w, r)

	want := i18n.T(i18n.WithLang(r.Context(), i18n.DetectLocale(r)), "errors.method_not_allowed")
	if w.Code != http.StatusMethodNotAllowed || strings.TrimSpace(w.Body.String()) != want {
		t.Fatalf("method error = %d %q, want %d %q", w.Code, strings.TrimSpace(w.Body.String()), http.StatusMethodNotAllowed, want)
	}
}

func TestGeneratedOWATrackingScriptEnablesClickTracking(t *testing.T) {
	h := analyticsTestHandler()
	h.Config.Tracking = config.TrackingConfig{
		Type: "owa",
		ID:   "site-123",
		URL:  "https://analytics.example",
	}
	h.Config.Web.CSP.ScriptSrcExtra = "https://analytics.example"
	r := httptest.NewRequest(http.MethodGet, "https://ipgaze.example/server/tracking.js", nil)
	r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"analytics":true}`)})
	w := httptest.NewRecorder()
	h.ServerTrackingScript(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("OWA script response = %d, want %d", w.Code, http.StatusOK)
	}
	for _, command := range []string{"trackPageView", "trackClicks"} {
		if !strings.Contains(w.Body.String(), "window.owa_cmds.push(['"+command+"'])") {
			t.Errorf("generated OWA script omitted %s", command)
		}
	}
}

func TestAnalyticsTrackingAddsProviderCSPAndDisablesClearnetOnion(t *testing.T) {
	h := analyticsTestHandler()
	r := httptest.NewRequest(http.MethodGet, "https://ipgaze.example/", nil)
	r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"analytics":true}`)})
	h.Config.Web.CSP.ScriptSrcExtra = ""
	if enabled, _ := h.analyticsTracking(r); !enabled {
		t.Fatal("valid configured analytics must not depend on a manually added CSP source")
	}

	h.Config.Tracking = config.TrackingConfig{Type: "fathom", ID: "ABCDEFGH"}
	h.Config.Web.CSP.ScriptSrcExtra = "https://cdn.usefathom.com"
	h.Trust.OnionAddress = "ipgazeexample.onion"
	onionRequest := httptest.NewRequest(http.MethodGet, "http://ipgazeexample.onion/", nil)
	if enabled, _ := h.analyticsTracking(onionRequest); enabled {
		t.Fatal("clearnet analytics provider enabled for onion request")
	}
}

func TestAnalyticsTrackingDisabledOnOnionEvenForSelfHostedProvider(t *testing.T) {
	h := analyticsTestHandler()
	h.Config.Tracking = config.TrackingConfig{Type: "matomo", ID: "1", URL: "http://ipgazeexample.onion/matomo"}
	h.Config.Web.CSP.ScriptSrcExtra = ""
	h.Trust.OnionAddress = "ipgazeexample.onion"
	r := httptest.NewRequest(http.MethodGet, "http://ipgazeexample.onion/", nil)
	enabled, source := h.analyticsTracking(r)
	if enabled || source != "" {
		t.Fatalf("analytics should be disabled on onion, got enabled=%v source=%q", enabled, source)
	}
}

func TestSimpleAnalyticsNoScriptPixelHonorsConsentCSPAndTor(t *testing.T) {
	h := analyticsTestHandler()
	r := httptest.NewRequest(http.MethodGet, "https://ipgaze.example/", nil)
	if h.analyticsNoScriptAllowed(r) {
		t.Fatal("Simple Analytics pixel must wait for consent on first visit")
	}
	r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"analytics":true}`)})
	if !h.analyticsNoScriptAllowed(r) {
		t.Fatal("default img-src should permit the consented Simple Analytics pixel")
	}
	h.Config.Web.CSP.ImgSrcOverride = "'self'"
	if h.analyticsNoScriptAllowed(r) {
		t.Fatal("img-src self must reject the external pixel")
	}
	h.Config.Web.CSP.ImgSrcOverride = "https://queue.simpleanalyticscdn.com"
	h.Trust.OnionAddress = "ipgazeexample.onion"
	onion := httptest.NewRequest(http.MethodGet, "http://ipgazeexample.onion/", nil)
	if h.analyticsNoScriptAllowed(onion) {
		t.Fatal("clearnet pixel must not load for an onion request")
	}
	r.Header.Set("Sec-GPC", "1")
	r = privacysignal.WithSignal(r, privacysignal.GPC)
	if enabled, _ := h.analyticsTracking(r); enabled {
		t.Fatal("global privacy control must disable tracking despite stored consent")
	}
}

func TestCSPHostSourceHonorsConfiguredPath(t *testing.T) {
	tests := []struct {
		name      string
		rule      string
		sourceURL string
		want      bool
	}{
		{name: "host-only rule", rule: "https://analytics.example", sourceURL: "https://analytics.example/private.js", want: true},
		{name: "matching path prefix", rule: "https://analytics.example/public/", sourceURL: "https://analytics.example/public/tracker.js", want: true},
		{name: "different path", rule: "https://analytics.example/public/", sourceURL: "https://analytics.example/private/tracker.js"},
		{name: "exact path", rule: "https://analytics.example/tracker.js", sourceURL: "https://analytics.example/tracker.js", want: true},
		{name: "exact path mismatch", rule: "https://analytics.example/tracker.js", sourceURL: "https://analytics.example/tracker-v2.js"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			source, err := url.Parse(tt.sourceURL)
			if err != nil {
				t.Fatal(err)
			}
			if got := cspHostSourceMatches(tt.rule, source); got != tt.want {
				t.Fatalf("cspHostSourceMatches(%q, %q) = %v, want %v", tt.rule, tt.sourceURL, got, tt.want)
			}
		})
	}
}
