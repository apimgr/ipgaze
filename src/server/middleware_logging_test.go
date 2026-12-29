package server

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/netutil"
)

// newTestLogManager builds a Manager writing into a temp dir and returns it
// alongside that directory.
func newTestLogManager(t *testing.T) (*applog.Manager, string) {
	t.Helper()
	dir := t.TempDir()
	m, err := applog.NewManager(dir, applog.DefaultConfig())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { m.Close() })
	return m, dir
}

func readLogFile(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}

// serveThrough runs one request through LoggingMiddleware.
func serveThrough(t *testing.T, lm *applog.Manager, debug bool, method, path string) {
	t.Helper()
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	tr := netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	handler := LoggingMiddleware(tr, lm, debug)(next)
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = "192.0.2.10:1234"
	handler.ServeHTTP(httptest.NewRecorder(), req)
}

// TestHealthCheckSuppressedFromAccessLog covers AI.md PART 11: a successful
// health poll writes no access-log entry.
func TestHealthCheckSuppressedFromAccessLog(t *testing.T) {
	lm, dir := newTestLogManager(t)
	serveThrough(t, lm, false, http.MethodGet, "/healthz")
	lm.Close()

	if got := readLogFile(t, dir, "access.log"); strings.Contains(got, "/healthz") {
		t.Errorf("healthz poll was logged: %q", got)
	}
}

// TestHealthCheckSuppressedInDebug covers the always-suppressed rule.
func TestHealthCheckSuppressedInDebug(t *testing.T) {
	lm, dir := newTestLogManager(t)
	serveThrough(t, lm, true, http.MethodGet, "/healthz")
	lm.Close()

	if got := readLogFile(t, dir, "access.log"); strings.Contains(got, "/healthz") {
		t.Errorf("healthz poll was logged in debug mode: %q", got)
	}
}

// TestNonHealthRequestIsLogged guards against over-broad suppression.
func TestNonHealthRequestIsLogged(t *testing.T) {
	lm, dir := newTestLogManager(t)
	serveThrough(t, lm, false, http.MethodGet, "/api/v1/ip")
	lm.Close()

	if got := readLogFile(t, dir, "access.log"); !strings.Contains(got, "/api/v1/ip") {
		t.Errorf("ordinary request was not logged, got %q", got)
	}
}

func TestNormalizationRedirectKeepsRequestIDAndAccessLog(t *testing.T) {
	lm, dir := newTestLogManager(t)
	trust := netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	handler := RequestIDMiddleware(LoggingMiddleware(trust, lm, false)(URLNormalizeMiddleware(http.NotFoundHandler())))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/items/", nil)
	req.RemoteAddr = "192.0.2.10:1234"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	requestID := response.Header().Get("X-Request-ID")
	if requestID == "" {
		t.Fatal("normalization redirect did not include X-Request-ID")
	}
	if response.Code != http.StatusMovedPermanently || response.Header().Get("Location") != "/api/v1/items" {
		t.Fatalf("normalization response = %d %q, want 301 /api/v1/items", response.Code, response.Header().Get("Location"))
	}
	lm.Close()
	accessLog := readLogFile(t, dir, "access.log")
	if !strings.Contains(accessLog, requestID) || !strings.Contains(accessLog, "/api/v1/items/") {
		t.Fatalf("normalization redirect log missing request ID/path %q: %q", requestID, accessLog)
	}
}

func TestRecoverMiddlewareLogsStackOnlyToErrorFile(t *testing.T) {
	lm, dir := newTestLogManager(t)
	var console bytes.Buffer
	previousOutput := log.Writer()
	log.SetOutput(&console)
	t.Cleanup(func() { log.SetOutput(previousOutput) })

	const panicValue = "panic details must stay in the error file"
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(panicValue)
	})
	req := httptest.NewRequest(http.MethodGet, "/panic-test", nil)
	req.Header.Set("Accept", "application/json")
	resp := httptest.NewRecorder()
	RecoverMiddleware(lm)(next).ServeHTTP(resp, req)

	if resp.Code != http.StatusInternalServerError {
		t.Fatalf("panic response status = %d, want %d", resp.Code, http.StatusInternalServerError)
	}
	if strings.Contains(resp.Body.String(), panicValue) || strings.Contains(resp.Body.String(), "goroutine ") {
		t.Errorf("panic details leaked in response: %q", resp.Body.String())
	}
	if strings.Contains(console.String(), panicValue) || strings.Contains(console.String(), "goroutine ") {
		t.Errorf("panic details leaked to console: %q", console.String())
	}
	errorLog := readLogFile(t, dir, "error.log")
	if !strings.Contains(errorLog, panicValue) || !strings.Contains(errorLog, "goroutine ") || !strings.Contains(errorLog, "TestRecoverMiddlewareLogsStackOnlyToErrorFile") {
		t.Errorf("error.log does not contain panic context and stack: %q", errorLog)
	}
}

func TestRequestURIForLogRedactsSensitiveQueryValues(t *testing.T) {
	lm, dir := newTestLogManager(t)
	serveThrough(t, lm, false, http.MethodGet, "/server/security/report/sec_test?token=one-shot-secret&security_id=rotating-secret&client-key=access-url-key-secret&keep=visible")
	lm.Close()
	logged := readLogFile(t, dir, "access.log")
	for _, secret := range []string{"one-shot-secret", "rotating-secret", "access-url-key-secret"} {
		if strings.Contains(logged, secret) {
			t.Errorf("access log contains sensitive query value %q: %s", secret, logged)
		}
	}
	for _, redacted := range []string{"token=xxxxx", "security_id=xxxxx", "client-key=xxxxx", "keep=visible"} {
		if !strings.Contains(logged, redacted) {
			t.Errorf("access log does not contain %q: %s", redacted, logged)
		}
	}
	if got := sanitizeLogQuery("%74oken=hidden&api-key=another-secret&client_key=client-secret&keep=visible"); got != "%74oken=xxxxx&api-key=xxxxx&client_key=xxxxx&keep=visible" {
		t.Errorf("sanitizeLogQuery() = %q", got)
	}
	debugConfig := applog.DefaultConfig()
	debugConfig.Debug.Enabled = true
	debugDir := t.TempDir()
	debugManager, err := applog.NewManager(debugDir, debugConfig)
	if err != nil {
		t.Fatal(err)
	}
	debugRequest := httptest.NewRequest(http.MethodGet, "/server/security/report/sec_test?token=one-shot-secret&client_key=debug-url-key-secret", nil)
	debugLogRequest(debugManager, true, debugRequest, http.StatusOK, time.Millisecond, 0, debugRequest.Header.Clone(), nil)
	debugManager.Close()
	debugLog := readLogFile(t, debugDir, "debug.log")
	if strings.Contains(debugLog, "one-shot-secret") || strings.Contains(debugLog, "debug-url-key-secret") || !strings.Contains(debugLog, "client_key=xxxxx") {
		t.Errorf("debug log failed to redact query token: %s", debugLog)
	}
}

func TestDebugLoggingIncludesRedactedRequestAndResponseHeaders(t *testing.T) {
	debugConfig := applog.DefaultConfig()
	debugConfig.Debug.Enabled = true
	debugDir := t.TempDir()
	manager, err := applog.NewManager(debugDir, debugConfig)
	if err != nil {
		t.Fatal(err)
	}

	tr := netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	handler := LoggingMiddleware(tr, manager, true)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/malformed") {
			w.Header().Set("Location", "https://example.com/%zz?access_token=malformed-response-secret")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("X-Visible-Response", "response-visible")
		w.Header().Set("Set-Cookie", "session=response-cookie-secret; HttpOnly")
		w.Header().Set("X-Key", "response-key-secret")
		w.Header().Set("Location", "https://example.com/next?access_token=response-url-secret&client-key=response-url-key-secret&keep=visible")
		w.WriteHeader(http.StatusOK)
	}))
	request := httptest.NewRequest(http.MethodGet, "/debug/header-test", nil)
	request.Header.Set("Authorization", "Bearer request-token-secret")
	request.Header.Set("Cookie", "session=request-cookie-secret")
	request.Header.Set("X-Key", "request-key-secret")
	request.Header.Set("Referer", "https://example.com/start?access_token=request-url-secret&refresh_token=request-refresh-secret&client_key=request-url-key-secret")
	request.Header.Set("X-Visible-Request", "request-visible")
	handler.ServeHTTP(httptest.NewRecorder(), request)
	malformedRequest := httptest.NewRequest(http.MethodGet, "/debug/header-test/malformed", nil)
	malformedRequest.Header.Set("Referer", "https://example.com/%zz?access_token=malformed-request-secret")
	handler.ServeHTTP(httptest.NewRecorder(), malformedRequest)
	manager.Close()

	for _, logName := range []string{"debug.log", "access.log"} {
		logged := readLogFile(t, debugDir, logName)
		for _, secret := range []string{"request-token-secret", "request-cookie-secret", "response-cookie-secret", "request-key-secret", "response-key-secret", "request-url-secret", "request-refresh-secret", "response-url-secret", "request-url-key-secret", "response-url-key-secret", "malformed-request-secret", "malformed-response-secret"} {
			if strings.Contains(logged, secret) {
				t.Errorf("%s exposed header credential %q: %s", logName, secret, logged)
			}
		}
	}
	debugLogged := readLogFile(t, debugDir, "debug.log")
	for _, expected := range []string{"request-visible", "response-visible", `"Authorization":["xxxxx"]`, `"Cookie":["xxxxx"]`, `"Set-Cookie":["xxxxx"]`, `"X-Key":["xxxxx"]`, "access_token=xxxxx", "refresh_token=xxxxx", "client_key=xxxxx", "client-key=xxxxx", "keep=visible", "[url omitted: invalid]"} {
		if !strings.Contains(debugLogged, expected) {
			t.Errorf("debug log missing sanitized header value %q: %s", expected, debugLogged)
		}
	}
	accessLogged := readLogFile(t, debugDir, "access.log")
	for _, expected := range []string{"access_token=xxxxx", "refresh_token=xxxxx", "client_key=xxxxx", "[url omitted: invalid]"} {
		if !strings.Contains(accessLogged, expected) {
			t.Errorf("access log missing sanitized referer value %q: %s", expected, accessLogged)
		}
	}
}

func TestSuppressAccessLog(t *testing.T) {
	tests := []struct {
		name   string
		method string
		path   string
		status int
		debug  bool
		want   bool
	}{
		{"healthy poll", http.MethodGet, "/healthz", 200, false, true},
		{"api healthz", http.MethodGet, "/api/v1/server/healthz", 200, false, true},
		{"failing poll", http.MethodGet, "/healthz", 503, false, false},
		{"debug mode", http.MethodGet, "/healthz", 200, true, true},
		{"post to healthz", http.MethodPost, "/healthz", 200, false, false},
		{"other path", http.MethodGet, "/api/v1/ip", 200, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, nil)
			if got := suppressAccessLog(req, tt.status, tt.debug); got != tt.want {
				t.Errorf("suppressAccessLog = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestFailedAuthTimingFloor covers AI.md PART 11: a rejected operator token
// takes at least the fixed floor so latency reveals nothing about which check
// failed.
func TestFailedAuthTimingFloor(t *testing.T) {
	srv := testServer()
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next handler must not run for a rejected token")
	})
	handler := srv.RequireOperatorToken(next)

	cases := []struct {
		name   string
		header string
	}{
		{"missing token", ""},
		{"wrong token", "Bearer not-the-right-token"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/server/config", nil)
			req.RemoteAddr = "192.0.2.11:1234"
			if c.header != "" {
				req.Header.Set("Authorization", c.header)
			}
			rec := httptest.NewRecorder()
			start := time.Now()
			handler.ServeHTTP(rec, req)
			elapsed := time.Since(start)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
			if elapsed < authResponseFloor {
				t.Errorf("rejection took %v, below the %v floor", elapsed, authResponseFloor)
			}
		})
	}
}
