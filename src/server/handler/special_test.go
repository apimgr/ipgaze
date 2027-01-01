package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/apimgr/ipgaze/src/swagger"
)

func configureSpecialTestOrigin(t *testing.T, handler *SpecialHandler, host string) {
	t.Helper()
	t.Setenv("DOMAIN", host)
	handler.Trust = netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	handler.Trust.SetURLConfig(config.DefaultConfig())
}

func TestRobotsTxtHandler(t *testing.T) {
	h := NewSpecialHandler()
	req := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	w := httptest.NewRecorder()

	h.RobotsTxtHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
	}
	ct := res.Header.Get("Content-Type")
	if ct != "text/plain" {
		t.Errorf("Content-Type = %q, want %q", ct, "text/plain")
	}
	body := w.Body.String()
	if !strings.Contains(body, "User-agent: *") {
		t.Errorf("body missing User-agent directive: %q", body)
	}
	if !strings.Contains(body, "Allow: /") {
		t.Errorf("body missing Allow: /: %q", body)
	}
	if strings.Contains(body, "Disallow:") {
		t.Errorf("default robots policy must not disallow paths: %q", body)
	}
}

func TestRobotsTxtHandlerUsesBaseURLPrefix(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	cfg := config.DefaultConfig()
	h := NewSpecialHandler()
	h.BaseURLPath = "/myproject"
	h.RobotsAllow = []string{"/", "/api"}
	h.RobotsDeny = []string{"/server/private"}
	h.Trust = netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	h.Trust.SetURLConfig(cfg)
	h.Trust.SetBaseURLPath(h.BaseURLPath)
	req := httptest.NewRequest(http.MethodGet, "http://example.com/myproject/robots.txt", nil)
	w := httptest.NewRecorder()
	h.RobotsTxtHandler(w, req)
	body := w.Body.String()
	for _, want := range []string{
		"Allow: /myproject/",
		"Allow: /myproject/api",
		"Disallow: /myproject/server/private",
		"Sitemap: http://example.com/myproject/sitemap.xml",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("robots.txt is missing %q: %s", want, body)
		}
	}
}

func TestSecurityTxtHandler(t *testing.T) {
	h := NewSpecialHandler()
	configureSpecialTestOrigin(t, h, "request.example.com")
	h.SecurityContact = "security@mysite.example"
	req := httptest.NewRequest(http.MethodGet, "https://request.example.com/.well-known/security.txt", nil)
	w := httptest.NewRecorder()

	h.SecurityTxtHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
	}
	ct := res.Header.Get("Content-Type")
	if ct != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type = %q, want %q", ct, "text/plain; charset=utf-8")
	}
	body := w.Body.String()
	if !strings.Contains(body, "Contact: mailto:") {
		t.Errorf("body missing Contact field: %q", body)
	}
	if !strings.Contains(body, "Expires:") {
		t.Errorf("body missing Expires field: %q", body)
	}
	if !strings.Contains(body, "Canonical: https://request.example.com/.well-known/security.txt") {
		t.Errorf("body missing request-resolved canonical URL: %q", body)
	}
	if strings.Contains(body, "reference-only.example") {
		t.Errorf("security.txt used the cached reference-only site: %q", body)
	}
	if !strings.Contains(body, "Policy: https://request.example.com/server/security/policy") {
		t.Errorf("body missing request-resolved policy URL: %q", body)
	}
}

func TestSecurityTxtHandlerOmitsEmptySecurityContact(t *testing.T) {
	h := NewSpecialHandler()
	w := httptest.NewRecorder()
	h.SecurityTxtHandler(w, httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil))
	if strings.Contains(w.Body.String(), "Contact: mailto:") {
		t.Fatalf("security.txt published a mailto contact when the public security email is empty: %s", w.Body.String())
	}
}

func TestSecurityTxtPreferredLanguagesFollowConfiguredOrder(t *testing.T) {
	h := NewSpecialHandler()
	h.AvailableLanguages = []string{"en", "fr", "de"}
	h.DefaultLanguage = "fr"
	response := httptest.NewRecorder()
	h.SecurityTxtHandler(response, httptest.NewRequest(http.MethodGet, "https://example.test/.well-known/security.txt", nil))
	if !strings.Contains(response.Body.String(), "Preferred-Languages: fr, en, de\n") {
		t.Fatalf("security.txt preferred languages do not put the default first: %s", response.Body.String())
	}
}

func TestSecurityTxtOmitsPreferredLanguagesOnOverlays(t *testing.T) {
	h := NewSpecialHandler()
	h.AvailableLanguages = []string{"en", "fr"}
	h.DefaultLanguage = "en"
	h.OnionAddress = "example.onion"
	h.Trust = netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	h.Trust.SetI2PAddress("example.b32.i2p")
	for _, rawURL := range []string{
		"http://example.onion/.well-known/security.txt",
		"http://example.b32.i2p/.well-known/security.txt",
	} {
		response := httptest.NewRecorder()
		h.SecurityTxtHandler(response, httptest.NewRequest(http.MethodGet, rawURL, nil))
		if strings.Contains(response.Body.String(), "Preferred-Languages:") {
			t.Errorf("overlay security.txt disclosed preferred languages: %s", response.Body.String())
		}
	}
}

func TestSecurityTxtHandlerIncludesPGPFingerprintComment(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "pgp.pub.asc")
	if err := os.WriteFile(keyPath, []byte("public key"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := NewSpecialHandler()
	configureSpecialTestOrigin(t, h, "example.com")
	h.PGPPublicKeyPath = keyPath
	h.PGPFingerprint = func() string { return strings.Repeat("a", 40) }
	w := httptest.NewRecorder()
	h.SecurityTxtHandler(w, httptest.NewRequest(http.MethodGet, "https://example.com/.well-known/security.txt", nil))
	if !strings.Contains(w.Body.String(), "# PGP Fingerprint: "+strings.Repeat("A", 40)) {
		t.Fatalf("security.txt omitted the full PGP fingerprint comment: %s", w.Body.String())
	}
}

func TestSecurityTxtHandlerOmitsInvalidPGPFingerprint(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "pgp.pub.asc")
	if err := os.WriteFile(keyPath, []byte("public key"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := NewSpecialHandler()
	h.PGPPublicKeyPath = keyPath
	h.PGPFingerprint = func() string { return "invalid\nContact: mailto:attacker@example.test" }
	w := httptest.NewRecorder()
	h.SecurityTxtHandler(w, httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil))
	if strings.Contains(w.Body.String(), "attacker@example.test") {
		t.Fatalf("invalid fingerprint injected a security.txt field: %s", w.Body.String())
	}
}

func TestIsTorRequest(t *testing.T) {
	h := NewSpecialHandler()

	// No onion address configured: never a Tor request.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "example.onion"
	if h.isTorRequest(req) {
		t.Error("isTorRequest with no OnionAddress configured = true, want false")
	}

	h.OnionAddress = "example.onion"

	// Host matches the configured onion address (case-insensitive).
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.Host = "EXAMPLE.onion"
	if !h.isTorRequest(req2) {
		t.Error("isTorRequest with matching Host = false, want true")
	}

	// Host does not match.
	req3 := httptest.NewRequest(http.MethodGet, "/", nil)
	req3.Host = "clearnet.example.com"
	if h.isTorRequest(req3) {
		t.Error("isTorRequest with non-matching Host = true, want false")
	}
}

func TestIsTorRequestUsesLiveTrustAddress(t *testing.T) {
	h := NewSpecialHandler()
	h.Trust = netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	h.Trust.SetOnionAddress("generated.onion")
	request := httptest.NewRequest(http.MethodGet, "http://generated.onion/.well-known/security.txt", nil)
	if !h.isTorRequest(request) {
		t.Fatal("isTorRequest did not recognize the onion address published after async startup")
	}
}

func TestHasPGPKey(t *testing.T) {
	h := NewSpecialHandler()

	// Disabled by default.
	if h.hasPGPKey() {
		t.Error("hasPGPKey with default handler = true, want false")
	}

	// No public key path configured.
	if h.hasPGPKey() {
		t.Error("hasPGPKey with empty PGPPublicKeyPath = true, want false")
	}

	// A configured path without a keypair is not available.
	h.PGPPublicKeyPath = "/nonexistent/path/pgp.asc"
	if h.hasPGPKey() {
		t.Error("hasPGPKey with nonexistent path = true, want false")
	}

	// A path with a keypair makes the endpoint available.
	f, err := os.CreateTemp(t.TempDir(), "pgp-*.asc")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	h.PGPPublicKeyPath = f.Name()
	if !h.hasPGPKey() {
		t.Error("hasPGPKey with existing file = false, want true")
	}
}

func TestManifestHandler(t *testing.T) {
	h := NewSpecialHandler()
	req := httptest.NewRequest(http.MethodGet, "/manifest.json", nil)
	w := httptest.NewRecorder()

	h.ManifestHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
	}
	ct := res.Header.Get("Content-Type")
	if ct != "application/manifest+json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/manifest+json")
	}
	body := w.Body.String()
	if !strings.Contains(body, `"name"`) {
		t.Errorf("manifest body missing name field: %q", body)
	}
	if !strings.Contains(body, `"start_url"`) {
		t.Errorf("manifest body missing start_url field: %q", body)
	}
}

func TestManifestHandlerUsesRequestLocalizedBranding(t *testing.T) {
	h := NewSpecialHandler()
	h.BrandingTitle = "Example Service"
	h.DefaultLanguage = "en"
	h.BrandingDescription = config.LocalizedText{Values: map[string]string{"en": "English description", "fr": "Description française"}}
	req := httptest.NewRequest(http.MethodGet, "/manifest.json", nil)
	req.Header.Set("Accept-Language", "fr")
	w := httptest.NewRecorder()

	h.ManifestHandler(w, req)

	body := w.Body.String()
	if !strings.Contains(body, `"name": "Example Service"`) || !strings.Contains(body, `"description": "Description française"`) {
		t.Fatalf("manifest did not use request-localized branding: %s", body)
	}
}

func TestServiceWorkerHandler(t *testing.T) {
	h := NewSpecialHandler()
	req := httptest.NewRequest(http.MethodGet, "/sw.js", nil)
	w := httptest.NewRecorder()

	h.ServiceWorkerHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
	}
	ct := res.Header.Get("Content-Type")
	if ct != "application/javascript" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/javascript")
	}
	body := w.Body.String()
	if !strings.Contains(body, "Service Worker") {
		t.Errorf("body missing 'Service Worker': %q", body)
	}
	if !strings.Contains(body, "self.addEventListener") {
		t.Errorf("body missing event listeners: %q", body)
	}
}

// The emitted worker keeps navigation caches limited to explicitly public pages
// and always synthesizes a translated offline response when no public copy exists.
func TestServiceWorkerHandler_SpecContract(t *testing.T) {
	h := NewSpecialHandler()
	req := httptest.NewRequest(http.MethodGet, "/sw.js", nil)
	w := httptest.NewRecorder()

	h.ServiceWorkerHandler(w, req)
	body := w.Body.String()

	required := []string{
		"event.request.method !== 'GET'",
		"url.origin !== self.location.origin",
		"self.addEventListener('message'",
		"event.data.type === 'SKIP_WAITING'",
		"self.skipWaiting()",
		"PRECACHE_ASSETS.map(function(url) { return fetchAndCacheStatic(url); })",
		"response.headers.get('X-Offline-Cache') === 'public'",
		"response.headers.get('X-Offline-Variant')",
		"const VARIANT_KEY = '/__offline/current-variant'",
		"event.data.type === 'OFFLINE_VARIANT'",
		"cache.put(VARIANT_KEY, new Response(event.data.variant))",
		"cacheResponseIfWithinLimits(cache, offlineKey(variant, url), copy)",
		"const MAX_CACHE_BYTES = 50 * 1024 * 1024",
		"self.navigator.storage.estimate()",
		"cacheResponseIfWithinLimits(cache, request, expiringCopy)",
		"cache.match(offlineKey(variant, url))",
		"deleteOfflineCopies(cache, url)",
		"async function fetchNavigation(request)",
		"const STATIC_CACHE_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000",
		"cached.headers.get('X-IPGaze-Cached-At')",
		"function fetchAndCacheStatic(request)",
		"headers.set('X-IPGaze-Cached-At', String(Date.now()))",
		"withTimeout(fetch(request), NAV_TIMEOUT_MS)",
		"if (remaining <= 0) { throw error; }",
		"fetchNavigation(event.request)",
		"offlineFallbackResponse(url.href)",
		"const STRINGS_CACHE = 'ipgaze-offline-strings-' + CACHE_VERSION",
		"key.startsWith('ipgaze-offline-strings')",
		"cache.match('/offline-strings.json')",
		"function offlineFallbackResponse(rawUrl)",
		"self.navigator.onLine === false",
		"strings.unavailable_heading",
		"requestedURL.pathname + requestedURL.search",
		"<meta name=\"color-scheme\" content=\"dark light\">",
		"<main id=\"main-content\" role=\"main\" class=\"main-content\" tabindex=\"-1\" autofocus>",
		"escapeHtml(target)",
		"The site did not respond. It may be restarting; use the link below to retry.",
		"new Response(",
	}
	if strings.Contains(body, "caches.match(event.request)") {
		t.Error("service worker reads a request from a cache belonging to another version")
	}
	for _, want := range required {
		if !strings.Contains(body, want) {
			t.Errorf("service worker missing %q", want)
		}
	}
	if strings.Contains(body, "/offline.html") {
		t.Error("service worker depends on a static offline page")
	}
	if !strings.Contains(body, "if (response.ok && !response.redirected && response.headers.get('X-Offline-Cache') === 'public')") {
		t.Error("service worker navigation cache is not restricted to successful public responses")
	}
}

func TestLLMsTxtHandler(t *testing.T) {
	h := NewSpecialHandler()
	configureSpecialTestOrigin(t, h, "example.com")
	req := httptest.NewRequest(http.MethodGet, "http://example.com/.well-known/llms.txt", nil)
	w := httptest.NewRecorder()

	h.LLMsTxtHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
	}
	ct := res.Header.Get("Content-Type")
	if ct != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type = %q, want %q", ct, "text/plain; charset=utf-8")
	}
	body := w.Body.String()
	if !strings.Contains(body, "# IPGaze") {
		t.Errorf("body missing '# IPGaze' header: %q", body)
	}
	if !strings.Contains(body, "## API") {
		t.Errorf("body missing '## API' section: %q", body)
	}
	if !strings.Contains(body, "## Endpoints") {
		t.Errorf("body missing '## Endpoints' section: %q", body)
	}
	if !strings.Contains(body, "## Capabilities") {
		t.Errorf("body missing '## Capabilities' section: %q", body)
	}
	if !strings.Contains(body, "GET /api/v1/server/healthz") {
		t.Errorf("body missing generated health API endpoint: %q", body)
	}
	if !strings.Contains(body, "GET /api/v1/ip/{ip}") {
		t.Errorf("body missing generated IP lookup API endpoint: %q", body)
	}
	for _, endpoint := range []string{"GET /", "GET /{ip}", "GET /country", "GET /api/v1/port/{port}", "GET /api/graphql", "GET /server/healthz", "GET /server/about"} {
		if !strings.Contains(body, endpoint) {
			t.Errorf("body missing generated public endpoint %q: %q", endpoint, body)
		}
	}
	for _, endpoint := range []string{"GET /static/{path}"} {
		if strings.Contains(body, endpoint) {
			t.Errorf("body unexpectedly lists non-API route %q: %q", endpoint, body)
		}
	}
	if !strings.Contains(body, "Versioned API base URL: http://example.com/api/v1") {
		t.Errorf("body missing request-resolved API base URL: %q", body)
	}
}

func TestLLMsTxtHandlerUsesRequestLocalizedBranding(t *testing.T) {
	h := NewSpecialHandler()
	h.BrandingTitle = "Example Service"
	h.DefaultLanguage = "en"
	h.BrandingDescription = config.LocalizedText{Values: map[string]string{"en": "English description", "fr": "Description française"}}
	req := httptest.NewRequest(http.MethodGet, "http://example.com/llms.txt", nil)
	req.Header.Set("Accept-Language", "fr")
	w := httptest.NewRecorder()

	h.LLMsTxtHandler(w, req)

	body := w.Body.String()
	if !strings.HasPrefix(body, "# Example Service\n> Description française\n") {
		t.Fatalf("llms.txt did not use request-localized branding: %s", body)
	}
}

func TestLLMCustomSectionValidationAndLinkSafety(t *testing.T) {
	sections := []config.LLMCustomSection{
		{Title: "Valid", Content: "[secure](https://example.test) and [relative](./guide)"},
		{Title: "", Content: "invalid"},
		{Title: "Unsafe", Content: "[bad](javascript:alert(1)) <script>"},
	}
	valid := validLLMCustomSections(sections)
	if len(valid) != 2 {
		t.Fatalf("validLLMCustomSections() returned %d sections, want 2", len(valid))
	}
	got := safeLLMMarkdown(valid[1].Content)
	if strings.Contains(got, "<script>") || strings.Contains(got, "javascript:") || !strings.Contains(got, "](#)") {
		t.Fatalf("unsafe section content = %q", got)
	}
}

func TestLLMsReadRateLimitUsesConfiguration(t *testing.T) {
	tests := []struct {
		name string
		cfg  *config.AppConfig
		want string
	}{
		{name: "default fallback", want: "120 requests per 1 minute per IP"},
		{name: "configured bucket", cfg: func() *config.AppConfig {
			cfg := config.DefaultConfig()
			cfg.Limit.Read.Requests = 25
			cfg.Limit.Read.Window = 30
			return cfg
		}(), want: "25 requests per 30 seconds per IP"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := llmsReadRateLimit(tt.cfg); got != tt.want {
				t.Fatalf("llmsReadRateLimit() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLLMsAPIRouteDefinitionsRespectActiveRuntimeRegistry(t *testing.T) {
	active := map[string]struct{}{"v1Healthz": {}}
	endpoints := llmsAPIRouteDefinitions(swagger.LLMRouteDefinitions(), active, "v1")
	joined := strings.Join(endpoints, "\n")
	if !strings.Contains(joined, "GET /api/v1/server/healthz") {
		t.Fatal("active health endpoint missing from llms.txt endpoint list")
	}
	if strings.Contains(joined, "GET /api/v1/server/about") {
		t.Fatal("unregistered API operation listed in llms.txt")
	}
	if !strings.Contains(joined, "GET /") || !strings.Contains(joined, "GET /{ip}") {
		t.Fatal("runtime filtering removed echoip-compatible root routes")
	}
}

func TestLLMsAPIRouteDefinitionsUseListedRegistryValues(t *testing.T) {
	routes := []swagger.Route{
		{Method: "GET", Path: "/api/v1/visible", OperationID: "visible", Summary: "Visible endpoint", Listed: true},
		{Method: "GET", Path: "/api/v1/hidden", OperationID: "hidden", Summary: "Hidden endpoint", Listed: false},
		{Method: "GET", Path: "/api/v1/internal", OperationID: "internal", Summary: "Internal endpoint", Listed: true, Internal: true},
	}
	got := llmsAPIRouteDefinitions(routes, nil, "v1")
	if len(got) != 1 || got[0] != "GET /api/v1/visible — Visible endpoint" {
		t.Fatalf("llmsAPIRouteDefinitions() = %#v", got)
	}
}

func TestLLMsAPIRouteDefinitionsUseConfiguredVersion(t *testing.T) {
	routes := []swagger.Route{{Method: "GET", Path: "/api/v1/ip", OperationID: "v1IP", Listed: true}}
	got := llmsAPIRouteDefinitions(routes, nil, "v2")
	if len(got) != 1 || got[0] != "GET /api/v2/ip" {
		t.Fatalf("llmsAPIRouteDefinitions() = %#v, want configured v2 route", got)
	}
}
