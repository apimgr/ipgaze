package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/common/privacysignal"
	"github.com/apimgr/ipgaze/src/config"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/netutil"
)

func TestPrivacySignalMiddlewareAddsRequestWideOptOut(t *testing.T) {
	for _, tt := range []struct {
		name     string
		gpc      string
		dnt      string
		honorGPC bool
		honorDNT bool
		want     privacysignal.Signal
	}{
		{name: "gpc honored", gpc: "1", honorGPC: true, want: privacysignal.GPC},
		{name: "gpc operator override", gpc: "1"},
		{name: "honored dnt", dnt: "1", honorDNT: true, want: privacysignal.DNT},
		{name: "default dnt ignored", dnt: "1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if tt.gpc != "" {
				r.Header.Set("Sec-GPC", tt.gpc)
			}
			if tt.dnt != "" {
				r.Header.Set("DNT", tt.dnt)
			}
			called := false
			handler := PrivacySignalMiddleware(tt.honorGPC, tt.honorDNT, nil, nil)(http.HandlerFunc(func(_ http.ResponseWriter, got *http.Request) {
				called = true
				if signal := privacysignal.FromRequest(got); signal != tt.want {
					t.Errorf("request signal = %q, want %q", signal, tt.want)
				}
				if privacysignal.OptedOut(got) != (tt.want != "") {
					t.Errorf("request opt-out = %t, want %t", privacysignal.OptedOut(got), tt.want != "")
				}
			}))
			handler.ServeHTTP(httptest.NewRecorder(), r)
			if !called {
				t.Fatal("downstream handler was not called")
			}
		})
	}
}

func TestPrivacySignalMiddlewareAuditsSignalWithoutHeaderValues(t *testing.T) {
	dir := t.TempDir()
	logger, err := applog.NewManager(dir, applog.DefaultConfig())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	r := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	r.RemoteAddr = "192.0.2.9:1234"
	r.Header.Set("Sec-GPC", "1")
	r.Header.Set("User-Agent", "privacy-test-agent")
	PrivacySignalMiddleware(true, false, logger, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), r)
	logger.Close()
	content, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatalf("ReadFile audit log: %v", err)
	}
	if !strings.Contains(string(content), `"event_code":"compliance.gpc_honored"`) || !strings.Contains(string(content), `"signal":"gpc"`) || !strings.Contains(string(content), `"user_agent":"privacy-test-agent"`) {
		t.Fatalf("audit log does not identify the GPC signal: %s", content)
	}
	if strings.Contains(string(content), `"header"`) || strings.Contains(string(content), `"value":"1"`) {
		t.Fatalf("audit log contains raw signal-header data: %s", content)
	}
}

func TestPrivacySignalMiddlewareDoesNotAuditDisabledGPC(t *testing.T) {
	dir := t.TempDir()
	logger, err := applog.NewManager(dir, applog.DefaultConfig())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	r := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	r.Header.Set("Sec-GPC", "1")
	PrivacySignalMiddleware(false, false, logger, nil)(http.HandlerFunc(func(_ http.ResponseWriter, got *http.Request) {
		if signal := privacysignal.FromRequest(got); signal != "" {
			t.Errorf("disabled GPC attached signal %q", signal)
		}
	})).ServeHTTP(httptest.NewRecorder(), r)
	logger.Close()
	content, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatalf("ReadFile audit log: %v", err)
	}
	if strings.Contains(string(content), "compliance.gpc_honored") {
		t.Fatalf("disabled GPC wrote an audit event: %s", content)
	}
}

func TestWriteUnauthorizedUsesCanonicalJSONErrorShape(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/private", nil)
	request.Header.Set("Accept", "application/json")
	recorder := httptest.NewRecorder()
	writeUnauthorized(recorder, request)

	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusUnauthorized)
	}
	var response map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode unauthorized response: %v", err)
	}
	if _, ok := response["details"]; ok {
		t.Errorf("error without structured context includes details: %#v", response["details"])
	}
	if !strings.Contains(recorder.Body.String(), "\n  \"ok\"") || !strings.HasSuffix(recorder.Body.String(), "\n") {
		t.Errorf("unauthorized JSON is not indented with a trailing newline: %q", recorder.Body.String())
	}
}

func TestWriteTokenInvalidUsesSpecificCode(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/private", nil)
	request.Header.Set("Accept", "application/json")
	recorder := httptest.NewRecorder()
	writeTokenInvalid(recorder, request)
	var response map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode invalid-token response: %v", err)
	}
	if response["error"] != "TOKEN_INVALID" || response["message"] != "Invalid token" {
		t.Fatalf("invalid-token response = %#v", response)
	}
}

func TestContactCaptchaCSPAddsOnlySelectedProviderHosts(t *testing.T) {
	for _, tt := range []struct {
		provider string
		want     string
		reject   string
	}{
		{provider: "recaptcha", want: "www.google.com/recaptcha", reject: "hcaptcha.com"},
		{provider: "hcaptcha", want: "*.hcaptcha.com", reject: "www.google.com/recaptcha"},
		{provider: "simple", reject: "hcaptcha.com"},
	} {
		header := SecurityHeaderConfigFromApp(&config.AppConfig{Server: config.ServerConfig{Pages: config.PagesConfig{Contact: config.ContactPageConfig{Captcha: tt.provider}}}})
		var policy strings.Builder
		for _, directive := range header.CSP.Directives {
			if directive.Name == "script-src" || directive.Name == "frame-src" || directive.Name == "connect-src" {
				policy.WriteString(directive.resolved())
			}
		}
		if tt.want != "" && !strings.Contains(policy.String(), tt.want) {
			t.Errorf("provider %s CSP omitted %q: %s", tt.provider, tt.want, policy.String())
		}
		if strings.Contains(policy.String(), tt.reject) {
			t.Errorf("provider %s CSP unexpectedly contains %q", tt.provider, tt.reject)
		}
	}
}

func TestTrackingCSPAddsOnlyConfiguredAnalyticsHosts(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Tracking = config.TrackingConfig{Type: "matomo", ID: "1", URL: "https://analytics.example/matomo"}
	header := SecurityHeaderConfigFromApp(cfg)
	var script, connect string
	for _, directive := range header.CSP.Directives {
		switch directive.Name {
		case "script-src":
			script = directive.resolved()
		case "connect-src":
			connect = directive.resolved()
		}
	}
	if !strings.Contains(script, "https://analytics.example") || !strings.Contains(connect, "https://analytics.example") {
		t.Fatalf("configured Matomo host missing from CSP: script-src=%q connect-src=%q", script, connect)
	}
	if strings.Contains(script, "unsafe-inline") || strings.Contains(connect, "unsafe-inline") {
		t.Fatal("tracking CSP must not add unsafe-inline")
	}

	cfg.Tracking = config.TrackingConfig{Type: "none"}
	header = SecurityHeaderConfigFromApp(cfg)
	for _, directive := range header.CSP.Directives {
		if strings.Contains(directive.resolved(), "analytics.example") {
			t.Fatalf("disabled analytics host leaked into %s: %s", directive.Name, directive.resolved())
		}
	}
}

func TestOpenStreetMapTileSourceIsHomepageOnly(t *testing.T) {
	cfg := config.DefaultConfig()
	middleware := SecurityHeadersMiddleware(SecurityHeaderConfigFromApp(cfg), false, false)
	for _, tt := range []struct {
		path, host string
		wantMap    bool
	}{
		{path: "/", host: "example.test", wantMap: true},
		{path: "/server/help", host: "example.test"},
		{path: "/", host: "service.onion"},
		{path: "/", host: "service.b32.i2p"},
	} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, tt.path, nil)
		request.Host = tt.host
		middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(recorder, request)
		policy := recorder.Header().Get("Content-Security-Policy")
		if got := strings.Contains(policy, "https://tile.openstreetmap.org"); got != tt.wantMap {
			t.Errorf("CSP for %s host %s contains OSM=%v, want %v: %s", tt.path, tt.host, got, tt.wantMap, policy)
		}
	}
}

func TestResolveOnionAddressRequiresExposure(t *testing.T) {
	status := &stubTorController{}
	s := &Server{
		TorStatus: status,
		config: &config.AppConfig{
			Server: config.ServerConfig{Tor: config.TorConfig{Expose: false}},
		},
	}
	if got := s.resolveOnionAddress(); got != "" {
		t.Fatalf("resolveOnionAddress with exposure disabled = %q, want empty", got)
	}
	s.config.Server.Tor.Expose = true
	if got := s.resolveOnionAddress(); got != "stub.onion" {
		t.Fatalf("resolveOnionAddress with exposure enabled = %q, want runtime address", got)
	}
	s.TorStatus = nil
	if got := s.resolveOnionAddress(); got != "" {
		t.Fatalf("resolveOnionAddress without runtime Tor status = %q, want empty", got)
	}
}

func TestOnionLocationMiddlewareUsesOnionURLOnlyForHTMLDocuments(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html></html>"))
	})
	middleware := OnionLocationMiddleware(func() string { return "exampleonion.onion" })(next)
	request := httptest.NewRequest(http.MethodGet, "/docs?q=one", nil)
	request.Host = "example.com"
	request.Header.Set("Sec-Fetch-Dest", "document")
	response := httptest.NewRecorder()
	middleware.ServeHTTP(response, request)
	if got, want := response.Header().Get("Onion-Location"), "http://exampleonion.onion/docs?q=one"; got != want {
		t.Fatalf("Onion-Location = %q, want %q", got, want)
	}

	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/info", nil)
	apiRequest.Host = "example.com"
	apiRequest.Header.Set("Sec-Fetch-Dest", "document")
	apiResponse := httptest.NewRecorder()
	middleware.ServeHTTP(apiResponse, apiRequest)
	if got := apiResponse.Header().Get("Onion-Location"); got != "" {
		t.Fatalf("API response Onion-Location = %q, want empty", got)
	}
}

func TestPermissionsPolicyIsFixed(t *testing.T) {
	policy := permissionsPolicyValue(DefaultSecurityHeaderConfig().PermissionsPolicy)
	for _, required := range []string{
		"accelerometer=()", "camera=()",
		"display-capture=()", "geolocation=()", "hid=()", "idle-detection=()",
		"microphone=()", "midi=()", "serial=()", "usb=()", "xr-spatial-tracking=()",
		"autoplay=(self)", "publickey-credentials-get=(self)",
	} {
		if !strings.Contains(policy, required) {
			t.Errorf("Permissions-Policy missing %q: %s", required, policy)
		}
	}
	for _, unexpected := range []string{
		"ambient-light-sensor", "battery", "web-share", "interest-cohort", "attribution-reporting", "browsing-topics",
		"cross-origin-isolated", "document-domain", "sync-xhr", "keyboard-map",
	} {
		if strings.Contains(policy, unexpected) {
			t.Errorf("Permissions-Policy unexpectedly contains %q: %s", unexpected, policy)
		}
	}
	configured := permissionsPolicyValue([]PermissionsPolicyFeature{
		{Feature: "web-share", Value: "()"},
		{Feature: "camera", Value: "()"},
	})
	if strings.Contains(configured, "web-share") || !strings.Contains(configured, "camera=()") {
		t.Fatalf("configured Permissions-Policy = %q, want unsupported feature filtered and camera retained", configured)
	}
}

func TestSecurityHeadersMiddleware(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	t.Run("report endpoints ignore an untrusted Host", func(t *testing.T) {
		t.Setenv("DOMAIN", "reports.example.com")
		appConfig := config.DefaultConfig()
		trust := netutil.NewTrustResolver(appConfig.Proxy, "")
		trust.SetURLConfig(appConfig)
		headerConfig := DefaultSecurityHeaderConfig()
		headerConfig.Trust = trust
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "http://attacker.example.net/", nil)
		SecurityHeadersMiddleware(headerConfig, false, false)(handler).ServeHTTP(recorder, request)

		for _, header := range []string{"Reporting-Endpoints", "Report-To"} {
			value := recorder.Header().Get(header)
			if strings.Contains(value, "attacker.example.test") {
				t.Errorf("%s contains untrusted Host: %q", header, value)
			}
			if !strings.Contains(value, "reports.example.com") {
				t.Errorf("%s does not contain configured host: %q", header, value)
			}
		}
	})

	t.Run("development mode defaults CSP to report-only", func(t *testing.T) {
		appConfig := config.DefaultConfig()
		appConfig.Server.Mode = "development"
		middleware := SecurityHeadersMiddleware(SecurityHeaderConfigFromApp(appConfig), false, false)
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		middleware(handler).ServeHTTP(recorder, request)
		if got := recorder.Header().Get("Content-Security-Policy-Report-Only"); got == "" {
			t.Fatal("development mode did not emit Content-Security-Policy-Report-Only")
		}
		if got := recorder.Header().Get("Content-Security-Policy"); got != "" {
			t.Fatalf("development mode emitted enforcing CSP: %q", got)
		}
	})

	t.Run("explicit CSP enforce overrides development default", func(t *testing.T) {
		appConfig := config.DefaultConfig()
		appConfig.Server.Mode = "development"
		appConfig.Web.CSP.Mode = "enforce"
		middleware := SecurityHeadersMiddleware(SecurityHeaderConfigFromApp(appConfig), false, false)
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		middleware(handler).ServeHTTP(recorder, request)
		if got := recorder.Header().Get("Content-Security-Policy"); got == "" {
			t.Fatal("explicit enforce mode did not emit Content-Security-Policy")
		}
		if got := recorder.Header().Get("Content-Security-Policy-Report-Only"); got != "" {
			t.Fatalf("explicit enforce mode also emitted report-only CSP: %q", got)
		}
	})

	t.Run("without SSL", func(t *testing.T) {
		headerConfig := DefaultSecurityHeaderConfig()
		headerConfig.Headers.OriginAgentCluster = false
		middleware := SecurityHeadersMiddleware(headerConfig, false, false)
		wrapped := middleware(handler)

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()

		wrapped.ServeHTTP(rec, req)

		// Check required headers
		expectedHeaders := map[string]string{
			"X-Content-Type-Options": "nosniff",
			"X-Frame-Options":        "SAMEORIGIN",
			"X-XSS-Protection":       "1; mode=block",
			"Referrer-Policy":        "strict-origin-when-cross-origin",
			"Origin-Agent-Cluster":   "?1",
		}

		for header, expected := range expectedHeaders {
			got := rec.Header().Get(header)
			if got != expected {
				t.Errorf("Header %s = %q, want %q", header, got, expected)
			}
		}

		// HSTS should NOT be set when SSL is disabled
		if hsts := rec.Header().Get("Strict-Transport-Security"); hsts != "" {
			t.Errorf("HSTS header should not be set when SSL disabled, got %q", hsts)
		}

		// Server-Timing MUST NOT be set in non-debug mode
		if st := rec.Header().Get("Server-Timing"); st != "" {
			t.Errorf("Server-Timing header must not be set in production mode, got %q", st)
		}
	})

	t.Run("with SSL", func(t *testing.T) {
		middleware := SecurityHeadersMiddleware(DefaultSecurityHeaderConfig(), true, false)
		wrapped := middleware(handler)

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()

		wrapped.ServeHTTP(rec, req)

		// HSTS SHOULD be set when SSL is enabled per AI.md PART 11 (2-year, preload ON by default).
		hsts := rec.Header().Get("Strict-Transport-Security")
		expected := "max-age=63072000; includeSubDomains; preload"
		if hsts != expected {
			t.Errorf("HSTS header = %q, want %q", hsts, expected)
		}
	})

	t.Run("HSTS emergency disable", func(t *testing.T) {
		appConfig := config.DefaultConfig()
		appConfig.Web.HSTS.MaxAgeSeconds = 0
		middleware := SecurityHeadersMiddleware(SecurityHeaderConfigFromApp(appConfig), true, false)
		wrapped := middleware(handler)
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)
		if hsts := rec.Header().Get("Strict-Transport-Security"); hsts != "" {
			t.Errorf("HSTS header = %q, want no header when max-age is zero", hsts)
		}
	})

	t.Run("debug mode emits Server-Timing", func(t *testing.T) {
		middleware := SecurityHeadersMiddleware(DefaultSecurityHeaderConfig(), false, true)
		wrapped := middleware(handler)

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()

		wrapped.ServeHTTP(rec, req)

		// Server-Timing MUST be present in debug mode
		if st := rec.Header().Get("Server-Timing"); st == "" {
			t.Error("Server-Timing header must be set in debug mode")
		}
	})

	t.Run("disabled Server-Timing stays absent in debug mode", func(t *testing.T) {
		appConfig := config.DefaultConfig()
		appConfig.Web.Headers.ServerTimingInDebugOnly = false
		middleware := SecurityHeadersMiddleware(SecurityHeaderConfigFromApp(appConfig), false, true)
		recorder := httptest.NewRecorder()
		middleware(handler).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
		if got := recorder.Header().Get("Server-Timing"); got != "" {
			t.Fatalf("Server-Timing = %q, want absent when disabled", got)
		}
	})
}

func TestCSPForbidsFramingUsesEffectiveDirective(t *testing.T) {
	for _, tt := range []struct {
		name      string
		mode      string
		directive CSPDirective
		want      bool
	}{
		{name: "default none", mode: "enforce", directive: CSPDirective{Name: "frame-ancestors", Value: "'none'"}, want: true},
		{name: "override none", mode: "enforce", directive: CSPDirective{Name: "frame-ancestors", Value: "*", Override: "'none'"}, want: true},
		{name: "extra permits ancestor", mode: "enforce", directive: CSPDirective{Name: "frame-ancestors", Value: "'none'", Extra: "https://embed.example"}},
		{name: "report only", mode: "report-only", directive: CSPDirective{Name: "frame-ancestors", Value: "'none'"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := cspForbidsFraming(CSPHeaderConfig{Enabled: true, Mode: tt.mode, Directives: []CSPDirective{tt.directive}}, "production", false)
			if got != tt.want {
				t.Fatalf("cspForbidsFraming() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestNELHeaderIncludesConfiguredFailureFraction(t *testing.T) {
	for _, sampleRate := range []float64{1.0, 0.1, 0.0} {
		value := (NELHeaderConfig{Enabled: true, MaxAgeSeconds: 2592000, IncludeSubdomains: true, SampleRate: sampleRate}).nelHeaderValue()
		if !strings.Contains(value, `"failure_fraction":`+strconv.FormatFloat(sampleRate, 'f', -1, 64)) {
			t.Errorf("NEL header %q does not contain failure_fraction %v", value, sampleRate)
		}
		if strings.Contains(value, "success_fraction") {
			t.Errorf("NEL header %q unexpectedly contains success_fraction", value)
		}
	}
}

func TestBuildStampMiddleware(t *testing.T) {
	for _, path := range []string{"/api/v1/healthz", "/server/events"} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, path, nil)
		if strings.HasSuffix(path, "events") {
			request.Header.Set("Accept", "text/event-stream")
		}
		BuildStampMiddleware("1.2.3-abcdef0")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(recorder, request)
		if got := recorder.Header().Get("X-Build"); got != "1.2.3-abcdef0" {
			t.Errorf("%s X-Build = %q, want current build stamp", path, got)
		}
	}
}

func TestCSPUpgradeInsecureRequestsFollowsResolvedScheme(t *testing.T) {
	trust := netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	trust.SetOnionAddress("exampleonion.onion")
	cases := []struct {
		name        string
		request     *http.Request
		wantUpgrade bool
	}{
		{
			name:        "plain HTTP",
			request:     httptest.NewRequest(http.MethodGet, "http://example.com/", nil),
			wantUpgrade: false,
		},
		{
			name:        "direct TLS",
			request:     httptest.NewRequest(http.MethodGet, "https://example.com/", nil),
			wantUpgrade: true,
		},
		{
			name: "trusted HTTPS proxy",
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
				request.RemoteAddr = "127.0.0.1:4321"
				request.Header.Set("X-Forwarded-Proto", "https")
				return request
			}(),
			wantUpgrade: true,
		},
		{
			name: "untrusted HTTPS proxy",
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
				request.RemoteAddr = "203.0.113.10:4321"
				request.Header.Set("X-Forwarded-Proto", "https")
				return request
			}(),
			wantUpgrade: false,
		},
		{
			name: "Tor overlay",
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "http://exampleonion.onion/", nil)
				request.Header.Set("X-Forwarded-Proto", "https")
				return request
			}(),
			wantUpgrade: false,
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			cfg := DefaultSecurityHeaderConfig()
			cfg.Trust = trust
			wrapped := SecurityHeadersMiddleware(cfg, true, false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			response := httptest.NewRecorder()
			wrapped.ServeHTTP(response, test.request)
			gotUpgrade := strings.Contains(response.Header().Get("Content-Security-Policy"), "upgrade-insecure-requests")
			if gotUpgrade != test.wantUpgrade {
				t.Fatalf("upgrade-insecure-requests present = %t, want %t; CSP=%q", gotUpgrade, test.wantUpgrade, response.Header().Get("Content-Security-Policy"))
			}
		})
	}
}

func TestDefaultCSPAllowsDataURLFonts(t *testing.T) {
	for _, directive := range DefaultSecurityHeaderConfig().CSP.Directives {
		if directive.Name == "font-src" {
			if !strings.Contains(directive.Value, "data:") {
				t.Fatalf("font-src = %q, want data: for vendored GraphiQL fonts", directive.Value)
			}
			return
		}
	}
	t.Fatal("default CSP has no font-src directive")
}

func TestHomepageMapSourcePreservesSchemeSpecificCSP(t *testing.T) {
	headerCfg := DefaultSecurityHeaderConfig()
	headerCfg.MapsEnabled = true
	headerCfg.MapTileHost = "tiles.example"
	headerCfg.Trust = netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	response := httptest.NewRecorder()
	SecurityHeadersMiddleware(headerCfg, false, false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(response, request)

	policy := response.Header().Get("Content-Security-Policy")
	if strings.Contains(policy, "upgrade-insecure-requests") {
		t.Fatalf("plain HTTP homepage CSP includes upgrade-insecure-requests: %q", policy)
	}
	if !strings.Contains(policy, "https://tiles.example") {
		t.Fatalf("homepage CSP omitted configured tile source: %q", policy)
	}
}

func TestTimingResponseWriterAllowsHandlerHeaderOverride(t *testing.T) {
	response := httptest.NewRecorder()
	response.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")

	writer := newTimingResponseWriter(response)
	writer.Header().Set("Referrer-Policy", "no-referrer")
	writer.WriteHeader(http.StatusOK)
	if _, err := writer.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	writer.flush()

	if got := response.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q, want handler override no-referrer", got)
	}
}

func TestURLNormalizeMiddleware(t *testing.T) {
	tests := []struct {
		name           string
		method         string
		inputPath      string
		expectedPath   string
		expectRedirect bool
		wantStatus     int
	}{
		{"double slashes", http.MethodGet, "/api//v1//test", "/api/v1/test", true, http.StatusMovedPermanently},
		{"trailing slash", http.MethodGet, "/api/v1/", "/api/v1", true, http.StatusMovedPermanently},
		{"head trailing slash", http.MethodHead, "/api/v1/", "/api/v1", true, http.StatusMovedPermanently},
		{"post trailing slash", http.MethodPost, "/api/v1/", "/api/v1", true, http.StatusPermanentRedirect},
		{"put trailing slash", http.MethodPut, "/api/v1/", "/api/v1", true, http.StatusPermanentRedirect},
		{"root path", http.MethodGet, "/", "/", false, 0},
		{"already normalized", http.MethodGet, "/api/v1", "/api/v1", false, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var capturedPath string
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				capturedPath = r.URL.Path
				w.WriteHeader(http.StatusOK)
			})

			wrapped := URLNormalizeMiddleware(handler)

			req := httptest.NewRequest(tt.method, tt.inputPath, strings.NewReader("request body"))
			rec := httptest.NewRecorder()

			wrapped.ServeHTTP(rec, req)

			if tt.expectRedirect {
				if rec.Code != tt.wantStatus {
					t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
				}
				loc := rec.Header().Get("Location")
				if loc != tt.expectedPath {
					t.Errorf("Location header = %q, want %q", loc, tt.expectedPath)
				}
			} else if capturedPath != tt.expectedPath {
				t.Errorf("Normalized path = %q, want %q", capturedPath, tt.expectedPath)
			}
		})
	}
}

func TestPathSecurityMiddleware(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	wrapped := PathSecurityMiddleware(handler)

	tests := []struct {
		name       string
		path       string
		wantStatus int
	}{
		{"valid path", "/api/v1/test", http.StatusOK},
		{"valid with dots", "/api/.config", http.StatusOK},
		{"traversal attempt", "/api/../etc/passwd", http.StatusBadRequest},
		{"encoded traversal", "/api/%2e%2e/etc", http.StatusBadRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			rec := httptest.NewRecorder()

			wrapped.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("Status = %d, want %d", rec.Code, tt.wantStatus)
			}
		})
	}
}

func TestURLNormalizeMiddlewareLeavesTraversalForSecurityRejection(t *testing.T) {
	handler := URLNormalizeMiddleware(PathSecurityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	for _, rawPath := range []string{"/api/../etc/passwd", "/api/%2e%2e/etc/passwd"} {
		t.Run(rawPath, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, rawPath, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("traversal response = %d, want 400", response.Code)
			}
			if response.Header().Get("Location") != "" {
				t.Fatalf("traversal request redirected to %q", response.Header().Get("Location"))
			}
		})
	}
}

func TestChainMiddleware(t *testing.T) {
	// Track the order middleware is applied
	var order []string

	m1 := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			order = append(order, "m1-before")
			next.ServeHTTP(w, r)
			order = append(order, "m1-after")
		})
	}

	m2 := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			order = append(order, "m2-before")
			next.ServeHTTP(w, r)
			order = append(order, "m2-after")
		})
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		order = append(order, "handler")
	})

	wrapped := ChainMiddleware(handler, m1, m2)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	wrapped.ServeHTTP(rec, req)

	// First middleware (m1) should be outermost
	expected := []string{"m1-before", "m2-before", "handler", "m2-after", "m1-after"}
	if len(order) != len(expected) {
		t.Errorf("Order length = %d, want %d", len(order), len(expected))
		return
	}

	for i, v := range expected {
		if order[i] != v {
			t.Errorf("Order[%d] = %q, want %q", i, order[i], v)
		}
	}
}

func TestSanitizeInput(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"no whitespace", "hello", "hello"},
		{"leading space", "  hello", "hello"},
		{"trailing space", "hello  ", "hello"},
		{"both spaces", "  hello  ", "hello"},
		{"internal spaces preserved", "hello world", "hello world"},
		{"tabs", "\thello\t", "hello"},
		{"newlines", "\nhello\n", "hello"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := SanitizeInput(tt.input)
			if got != tt.want {
				t.Errorf("SanitizeInput() = %q, want %q", got, tt.want)
			}
		})
	}
}
