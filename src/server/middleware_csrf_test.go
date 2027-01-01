package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCSRFMiddleware_SecFetchValidation(t *testing.T) {
	tests := []struct {
		name       string
		path       string
		method     string
		site       string
		dest       string
		frameNone  bool
		compatible bool
		wantStatus int
	}{
		{name: "cross-site state change blocked", path: "/server/contact", method: http.MethodPost, site: "cross-site", wantStatus: http.StatusForbidden},
		{name: "absent metadata passes to handler", path: "/server/contact", method: http.MethodPost, wantStatus: http.StatusOK},
		{name: "same-site state change passes metadata check", path: "/server/contact", method: http.MethodPost, site: "same-site", wantStatus: http.StatusOK},
		{name: "API route excluded", path: "/api/v1/server/contact", method: http.MethodPost, site: "cross-site", wantStatus: http.StatusOK},
		{name: "compatibility route excluded", path: "/ip", method: http.MethodPost, site: "cross-site", compatible: true, wantStatus: http.StatusOK},
		{name: "configured exempt path excluded", path: "/server/consent", method: http.MethodPost, site: "cross-site", wantStatus: http.StatusOK},
		{name: "iframe rejected only when CSP forbids framing", path: "/server/about", method: http.MethodGet, dest: "iframe", frameNone: true, wantStatus: http.StatusForbidden},
		{name: "API iframe is outside frontend document validation", path: "/api/v1/server/about", method: http.MethodGet, dest: "iframe", frameNone: true, wantStatus: http.StatusOK},
		{name: "frame destination checked for state-changing method too", path: "/server/contact", method: http.MethodPost, dest: "frame", frameNone: true, wantStatus: http.StatusForbidden},
		{name: "iframe allowed when CSP permits framing", path: "/server/about", method: http.MethodGet, dest: "iframe", wantStatus: http.StatusOK},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := csrfTestConfig()
			cfg.Enabled = false
			cfg.FrameAncestorsNone = test.frameNone
			cfg.IsCompatibilityRequest = func(*http.Request) bool { return test.compatible }
			handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			request := httptest.NewRequest(test.method, test.path, nil)
			if test.site != "" {
				request.Header.Set("Sec-Fetch-Site", test.site)
			}
			if test.dest != "" {
				request.Header.Set("Sec-Fetch-Dest", test.dest)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d", response.Code, test.wantStatus)
			}
		})
	}
}

func TestCSRFMiddleware_SafeMethods_NoValidation(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	methods := []string{http.MethodGet, http.MethodHead, http.MethodOptions}
	for _, method := range methods {
		req := httptest.NewRequest(method, "/test", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("%s request should pass without CSRF token, got %d", method, rec.Code)
		}
	}
}

func TestCSRFMiddleware_SafeMethods_SetsCookie(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	cookies := rec.Result().Cookies()
	found := false
	for _, c := range cookies {
		if c.Name == cfg.CookieName {
			found = true
			if c.Value == "" {
				t.Error("CSRF cookie should have a value")
			}
		}
	}
	if !found {
		t.Error("GET request should set CSRF cookie for subsequent forms")
	}
}

func TestCSRFMiddleware_GetRefreshesValidCookieWithoutRotatingToken(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	token := mustGenerateTestCSRFToken(t, cfg, "")
	request := httptest.NewRequest(http.MethodGet, "/test", nil)
	request.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: token})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	cookies := response.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("GET refreshed %d cookies, want 1 CSRF cookie", len(cookies))
	}
	if cookies[0].Value != token {
		t.Fatalf("GET rotated valid CSRF token: got %q, want existing token", cookies[0].Value)
	}
	if cookies[0].MaxAge != 30*24*60*60 {
		t.Fatalf("CSRF cookie MaxAge = %d, want 30 days", cookies[0].MaxAge)
	}
	if cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("CSRF cookie SameSite = %d, want Lax", cookies[0].SameSite)
	}
}

func TestCSRFMiddleware_HeadDoesNotSetOrRefreshCookie(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	token := mustGenerateTestCSRFToken(t, cfg, "")
	req := httptest.NewRequest(http.MethodHead, "/test", nil)
	req.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: token})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HEAD status = %d, want %d", rec.Code, http.StatusOK)
	}
	if cookies := rec.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("HEAD set or refreshed cookies: %#v", cookies)
	}
}

func TestCSRFMiddleware_POST_NoCookie_Fails(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/submit", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("POST without CSRF token should fail, got %d", rec.Code)
	}
}

func TestCSRFMiddleware_POST_WithValidToken_Passes(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Simulate having a CSRF token
	token := mustGenerateTestCSRFToken(t, cfg, "")

	// POST with matching cookie and header
	req := httptest.NewRequest(http.MethodPost, "/submit", nil)
	req.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: token})
	req.Header.Set(cfg.HeaderName, token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("POST with valid CSRF token should pass, got %d", rec.Code)
	}
}

func TestCSRFMiddleware_POST_WithMismatchedToken_Fails(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	cookieToken := mustGenerateTestCSRFToken(t, cfg, "")
	headerToken := mustGenerateTestCSRFToken(t, cfg, "")

	req := httptest.NewRequest(http.MethodPost, "/submit", nil)
	req.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: cookieToken})
	req.Header.Set(cfg.HeaderName, headerToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("POST with mismatched token should fail, got %d", rec.Code)
	}
}

func TestCSRFMiddleware_POST_WithFormField_Passes(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	token := mustGenerateTestCSRFToken(t, cfg, "")

	// POST with token in form field instead of header
	body := strings.NewReader("csrf_token=" + token)
	req := httptest.NewRequest(http.MethodPost, "/submit", body)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: token})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("POST with valid form token should pass, got %d", rec.Code)
	}
}

func TestCSRFMiddleware_BearerAuth_Bypasses(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/data", nil)
	req.Header.Set("Authorization", "Bearer some-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("POST with Bearer auth should bypass CSRF, got %d", rec.Code)
	}
}

func TestCSRFMiddleware_APIToken_Bypasses(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/data", nil)
	req.Header.Set("X-API-Token", "some-api-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("POST with X-API-Token should bypass CSRF, got %d", rec.Code)
	}
}

func TestCSRFMiddleware_PrimaryTokenIssueAPIBypassesWithoutCredentials(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))

	for _, path := range []string{
		"/api/v1/server/preferences/tokens/primary",
		"/service/api/v2/server/preferences/tokens/primary",
	} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Errorf("POST %s without credentials should issue a primary token, got %d", path, rec.Code)
		}
	}
}

func TestCSRFMiddleware_PrimaryTokenOtherMutationsStillRequireToken(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, test := range []struct {
		path string
		want int
	}{
		{path: "/api/v1/server/preferences/tokens/primary/rotate", want: http.StatusOK},
		{path: "/server/preferences/token/create", want: http.StatusForbidden},
	} {
		req := httptest.NewRequest(http.MethodPost, test.path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != test.want {
			t.Errorf("POST %s without a CSRF token returned %d, want %d", test.path, rec.Code, test.want)
		}
	}
}

func TestCSRFMiddleware_WebSocket_Bypasses(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("WebSocket upgrade should bypass CSRF, got %d", rec.Code)
	}
}

func TestCSRFMiddleware_ExemptPath_Bypasses(t *testing.T) {
	cfg := csrfTestConfig()
	cfg.ExemptPaths = []string{"/api/v1/webhooks/*", "/callback"}
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	paths := []string{"/api/v1/webhooks/github", "/api/v1/webhooks/stripe", "/callback"}
	for _, p := range paths {
		req := httptest.NewRequest(http.MethodPost, p, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("POST to exempt path %s should pass, got %d", p, rec.Code)
		}
	}
}

func TestCSRFMiddleware_BackendPathBypassesTokenCheck(t *testing.T) {
	cfg := csrfTestConfig()
	cfg.ExemptPaths = []string{"/api/v1/webhooks/*"}
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Backend paths never use browser-cookie authentication.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("POST to backend API should bypass CSRF, got %d", rec.Code)
	}
}

func TestCSRFMiddleware_Disabled_AllowsAll(t *testing.T) {
	cfg := csrfTestConfig()
	cfg.Enabled = false
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/submit", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("Disabled CSRF should allow POST, got %d", rec.Code)
	}
}

func TestCSRFMiddleware_DELETE_RequiresToken(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodDelete, "/resource/123", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("DELETE without token should fail, got %d", rec.Code)
	}
}

func TestCSRFMiddleware_PUT_RequiresToken(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPut, "/resource/123", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("PUT without token should fail, got %d", rec.Code)
	}
}

func TestCSRFMiddleware_PATCH_RequiresToken(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPatch, "/resource/123", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("PATCH without token should fail, got %d", rec.Code)
	}
}

func TestGenerateCSRFToken_UniqueTokens(t *testing.T) {
	cfg := csrfTestConfig()
	tokens := make(map[string]bool)
	for i := 0; i < 100; i++ {
		token := mustGenerateTestCSRFToken(t, cfg, "")
		if tokens[token] {
			t.Error("Generated duplicate CSRF token")
		}
		tokens[token] = true
	}
}

func TestGenerateCSRFToken_ValidLength(t *testing.T) {
	cfg := csrfTestConfig()
	token := mustGenerateTestCSRFToken(t, cfg, "")
	if len(token) != 86 {
		t.Errorf("Token length = %d, want exactly 86 unpadded base64url characters", len(token))
	}
	if !validCSRFCookie(token, cfg.Secret, "") {
		t.Error("generated token did not validate")
	}
}

func TestCSRFMiddleware_RejectsTamperedSignature(t *testing.T) {
	cfg := csrfTestConfig()
	token := mustGenerateTestCSRFToken(t, cfg, "")
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		t.Fatal("decoding generated token:", err)
	}
	decoded[len(decoded)-1] ^= 1
	tampered := base64.RawURLEncoding.EncodeToString(decoded)
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	request := httptest.NewRequest(http.MethodPost, "/submit", nil)
	request.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: tampered})
	request.Header.Set(cfg.HeaderName, tampered)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("tampered signed token status = %d, want 403", response.Code)
	}
}

func TestCSRFMiddleware_BindsTokenToOwnerCookie(t *testing.T) {
	cfg := csrfTestConfig()
	ownerToken := "owner-token-one"
	token := mustGenerateTestCSRFToken(t, cfg, ownerToken)
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, test := range []struct {
		name       string
		ownerToken string
		want       int
	}{
		{name: "same owner", ownerToken: ownerToken, want: http.StatusOK},
		{name: "different owner", ownerToken: "owner-token-two", want: http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/submit", nil)
			request.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: token})
			request.AddCookie(&http.Cookie{Name: cfg.OwnerCookieName, Value: test.ownerToken})
			request.Header.Set(cfg.HeaderName, token)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("owner-bound token status = %d, want %d", response.Code, test.want)
			}
		})
	}
}

func csrfTestConfig() CSRFConfig {
	cfg := DefaultCSRFConfig()
	cfg.Secret = []byte("0123456789abcdef0123456789abcdef")
	return cfg
}

func mustGenerateTestCSRFToken(t *testing.T, cfg CSRFConfig, ownerToken string) string {
	t.Helper()
	token, err := generateCSRFToken(cfg.Secret, ownerToken)
	if err != nil {
		t.Fatal("generating test CSRF token:", err)
	}
	return token
}

func TestMatchPath_ExactMatch(t *testing.T) {
	if !matchPath("/callback", "/callback") {
		t.Error("Exact match should return true")
	}
}

func TestMatchPath_WildcardSuffix(t *testing.T) {
	pattern := "/api/v1/webhooks/*"
	cases := []struct {
		path  string
		match bool
	}{
		{"/api/v1/webhooks/github", true},
		{"/api/v1/webhooks/stripe", true},
		{"/api/v1/webhooks", false},
		{"/api/v1/users", false},
	}
	for _, tc := range cases {
		if matchPath(pattern, tc.path) != tc.match {
			t.Errorf("matchPath(%q, %q) = %v, want %v", pattern, tc.path, !tc.match, tc.match)
		}
	}
}

func extractHost(urlStr string) string {
	if idx := strings.Index(urlStr, "://"); idx != -1 {
		urlStr = urlStr[idx+3:]
	}
	if idx := strings.Index(urlStr, "/"); idx != -1 {
		urlStr = urlStr[:idx]
	}
	return urlStr
}

func TestExtractHost(t *testing.T) {
	cases := []struct {
		url  string
		host string
	}{
		{"https://example.com/path", "example.com"},
		{"http://localhost:8080/api", "localhost:8080"},
		{"https://api.example.com:443", "api.example.com:443"},
		{"example.com/path", "example.com"},
	}
	for _, tc := range cases {
		got := extractHost(tc.url)
		if got != tc.host {
			t.Errorf("extractHost(%q) = %q, want %q", tc.url, got, tc.host)
		}
	}
}

func TestHasBearerAuth(t *testing.T) {
	cases := []struct {
		authHeader string
		apiToken   string
		want       bool
	}{
		{"Bearer abc123", "", true},
		{"", "api-key-123", true},
		{"Basic dXNlcjpwYXNz", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if tc.authHeader != "" {
			req.Header.Set("Authorization", tc.authHeader)
		}
		if tc.apiToken != "" {
			req.Header.Set("X-API-Token", tc.apiToken)
		}
		got := hasBearerAuth(req)
		if got != tc.want {
			t.Errorf("hasBearerAuth(Auth=%q, Token=%q) = %v, want %v",
				tc.authHeader, tc.apiToken, got, tc.want)
		}
	}
}

func TestGetCSRFToken(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "ipgaze_csrf", Value: "test-token-123"})

	token := GetCSRFToken(req, "")
	if token != "test-token-123" {
		t.Errorf("GetCSRFToken() = %q, want %q", token, "test-token-123")
	}

	// Custom cookie name
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.AddCookie(&http.Cookie{Name: "custom_csrf", Value: "custom-value"})
	token2 := GetCSRFToken(req2, "custom_csrf")
	if token2 != "custom-value" {
		t.Errorf("GetCSRFToken(custom) = %q, want %q", token2, "custom-value")
	}

	// Missing cookie
	req3 := httptest.NewRequest(http.MethodGet, "/", nil)
	token3 := GetCSRFToken(req3, "")
	if token3 != "" {
		t.Errorf("GetCSRFToken(missing) = %q, want empty", token3)
	}
}

func TestCSRFMiddleware_SameOrigin_NoBypass_RequiresToken(t *testing.T) {
	cfg := csrfTestConfig()
	cfg.SameSite = http.SameSiteStrictMode
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/submit", nil)
	req.Host = "example.com"
	req.Header.Set("Origin", "https://example.com")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	// AI.md PART 16 "CSRF Protection": "There is NO Origin-based bypass." A
	// same-origin Origin header must never skip token validation.
	if rec.Code != http.StatusForbidden {
		t.Errorf("Same-origin POST without a token must still be rejected, got %d", rec.Code)
	}
}

func TestCSRFMiddleware_CrossOrigin_RequiresToken(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/submit", nil)
	req.Host = "example.com"
	req.Header.Set("Origin", "https://evil.com")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("Cross-origin POST should require CSRF token, got %d", rec.Code)
	}
}

// A CSRF rejection is content-negotiated like every other error: a JSON client
// gets the canonical envelope, a browser gets the themed 403 page (AI.md 24407
// "ALL error pages MUST use the site theme system", 24413 listing 403 as
// theme-required, 24426 "honoring content negotiation - HTML for browsers, JSON
// for API clients"). It must not hand a raw JSON body to a form-posting browser.
func TestCSRFMiddleware_ErrorResponse_JSON(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/submit", nil)
	req.Header.Set("Accept", jsonMediaType)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("Expected 403, got %d", rec.Code)
	}

	contentType := rec.Header().Get("Content-Type")
	if !strings.Contains(contentType, "application/json") {
		t.Errorf("Error response should be JSON, got Content-Type: %s", contentType)
	}

	var body struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("Error response is not valid JSON: %v (%s)", err, rec.Body.String())
	}
	if body.OK {
		t.Errorf("Error response should contain ok:false, got: %s", rec.Body.String())
	}
	// 403 maps to both FORBIDDEN and CSRF_FAILED in AI.md PART 9's error-code
	// table; a CSRF rejection must emit the specific one.
	if body.Error != "CSRF_FAILED" {
		t.Errorf("Expected error code CSRF_FAILED, got %q", body.Error)
	}
}

func TestCSRFMiddleware_ErrorResponse_BrowserIsNotJSON(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/submit", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("Expected 403, got %d", rec.Code)
	}
	// The themed page itself needs the server's template set, which a unit test
	// does not wire up, so the render falls through to the guaranteed plain-text
	// response. What must hold either way is that a browser is never handed the
	// raw JSON envelope.
	if strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
		t.Errorf("Browser CSRF rejection should not be JSON, got Content-Type: %s", rec.Header().Get("Content-Type"))
	}
	if strings.Contains(rec.Body.String(), `"error"`) {
		t.Errorf("Browser CSRF rejection leaked the JSON envelope: %s", rec.Body.String())
	}
}

func TestCSRFMiddleware_APIClassPOSTsReachTheirHandlersWithoutCookies(t *testing.T) {
	for _, path := range []string{"/api/v1/server/graphql", "/mcp", "/server/mcp"} {
		t.Run(path, func(t *testing.T) {
			handler := CSRFMiddleware(csrfTestConfig(), false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			request := httptest.NewRequest(http.MethodPost, path, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusNoContent {
				t.Fatalf("API POST status = %d, want handler response 204", response.Code)
			}
			for _, cookie := range response.Result().Cookies() {
				if cookie.Name == csrfTestConfig().CookieName {
					t.Fatal("API POST received a browser-only CSRF cookie")
				}
			}
		})
	}
}

func TestCSRFMiddleware_APIGetDoesNotIssueCSRFCookie(t *testing.T) {
	handler := CSRFMiddleware(csrfTestConfig(), false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/ip", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == csrfTestConfig().CookieName {
			t.Fatal("API GET received a browser-only CSRF cookie")
		}
	}
}
