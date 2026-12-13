package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
)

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
	details, ok := response["details"].(map[string]any)
	if !ok || len(details) != 0 {
		t.Errorf("details = %#v, want empty object", response["details"])
	}
	if !strings.Contains(recorder.Body.String(), "\n  \"ok\"") || !strings.HasSuffix(recorder.Body.String(), "\n") {
		t.Errorf("unauthorized JSON is not indented with a trailing newline: %q", recorder.Body.String())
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

	t.Run("without SSL", func(t *testing.T) {
		middleware := SecurityHeadersMiddleware(DefaultSecurityHeaderConfig(), false, false)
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
