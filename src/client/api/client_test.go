package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	commonversion "github.com/apimgr/ipgaze/src/common/version"
)

// ---------------------------------------------------------------------------
// NewAPIClient — URL normalisation
// ---------------------------------------------------------------------------

func TestNewAPIClient_AddsHTTPS(t *testing.T) {
	c := NewAPIClient("example.com", "tok", "ua/1", "")
	if !strings.HasPrefix(c.baseURL, "https://") {
		t.Errorf("baseURL = %q, want https:// prefix", c.baseURL)
	}
}

func TestNewAPIClientDefaultsUserAgent(t *testing.T) {
	c := NewAPIClient("example.com", "tok")
	if c.userAgent != commonversion.UserAgent() {
		t.Errorf("userAgent = %q, want %q", c.userAgent, commonversion.UserAgent())
	}
}

func TestVersionedAPIPath(t *testing.T) {
	for _, test := range []struct {
		version string
		route   string
		want    string
	}{
		{version: "v2", route: "server/healthz", want: "/api/v2/server/healthz"},
		{version: "", route: "/ip", want: "/api/v1/ip"},
		{version: "../other", route: "server/auth/check", want: "/api/v1/server/auth/check"},
		{version: "metrics", route: "server/healthz", want: "/api/v1/server/healthz"},
	} {
		if got := VersionedAPIPath(test.version, test.route); got != test.want {
			t.Errorf("VersionedAPIPath(%q, %q) = %q, want %q", test.version, test.route, got, test.want)
		}
	}
}

func TestNewAPIClient_PreservesHTTP(t *testing.T) {
	c := NewAPIClient("http://example.com", "tok", "ua/1", "")
	if !strings.HasPrefix(c.baseURL, "http://") {
		t.Errorf("baseURL = %q, want http:// prefix", c.baseURL)
	}
}

func TestNewAPIClient_PreservesHTTPS(t *testing.T) {
	c := NewAPIClient("https://example.com", "tok", "ua/1", "")
	if c.baseURL != "https://example.com" {
		t.Errorf("baseURL = %q, want https://example.com", c.baseURL)
	}
}

func TestNewAPIClient_StripsTrailingSlash(t *testing.T) {
	c := NewAPIClient("https://example.com/", "tok", "ua/1", "")
	if strings.HasSuffix(c.baseURL, "/") {
		t.Errorf("baseURL = %q still has trailing slash", c.baseURL)
	}
}

func TestNewAPIClient_StoresTokenAndUA(t *testing.T) {
	c := NewAPIClient("https://example.com", "secret-token", "my-agent/2", "")
	if c.token != "secret-token" {
		t.Errorf("token = %q, want secret-token", c.token)
	}
	if c.userAgent != "my-agent/2" {
		t.Errorf("userAgent = %q, want my-agent/2", c.userAgent)
	}
}

// ---------------------------------------------------------------------------
// Helper — fake server that routes by path
// ---------------------------------------------------------------------------

type routeMap map[string]http.HandlerFunc

func newTestServer(t *testing.T, routes routeMap) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	for path, handler := range routes {
		mux.HandleFunc(path, handler)
	}
	return httptest.NewServer(mux)
}

func jsonHandler(v interface{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(v); err != nil {
			panic(err)
		}
	}
}

func textHandler(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if _, err := fmt.Fprint(w, body); err != nil {
			panic(err)
		}
	}
}

func errorHandler(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		if _, err := fmt.Fprint(w, body); err != nil {
			panic(err)
		}
	}
}

// ---------------------------------------------------------------------------
// getMyIP
// ---------------------------------------------------------------------------

func TestGetMyIP_ReturnsIP(t *testing.T) {
	srv := newTestServer(t, routeMap{
		"/ip": textHandler("203.0.113.1\n"),
	})
	defer srv.Close()

	c := NewAPIClient(srv.URL, "", "test/1", "")
	got, err := c.getMyIP(context.Background())
	if err != nil {
		t.Fatalf("getMyIP: %v", err)
	}
	if got != "203.0.113.1" {
		t.Errorf("getMyIP = %q, want 203.0.113.1", got)
	}
}

func TestParseAPIResponseIncludesStructuredErrorDetails(t *testing.T) {
	resp, err := ParseAPIResponse([]byte(`{"ok":false,"error":"VALIDATION_FAILED","message":"Invalid input","details":{"field":"email","rule":"format"}}`))
	if err != nil {
		t.Fatalf("ParseAPIResponse: %v", err)
	}
	if resp.OK || resp.Error != "VALIDATION_FAILED" || resp.Message != "Invalid input" || resp.Details["field"] != "email" || resp.Details["rule"] != "format" {
		t.Errorf("ParseAPIResponse() = %#v, want structured error details", resp)
	}
}

func TestGetMyIP_TrimsWhitespace(t *testing.T) {
	srv := newTestServer(t, routeMap{
		"/ip": textHandler("  192.168.1.1  \n"),
	})
	defer srv.Close()

	c := NewAPIClient(srv.URL, "", "", "")
	got, err := c.getMyIP(context.Background())
	if err != nil {
		t.Fatalf("getMyIP: %v", err)
	}
	if got != "192.168.1.1" {
		t.Errorf("getMyIP = %q, want 192.168.1.1", got)
	}
}

func TestGetMyIP_ServerError(t *testing.T) {
	srv := newTestServer(t, routeMap{
		"/ip": errorHandler(http.StatusServiceUnavailable, "down"),
	})
	defer srv.Close()

	c := NewAPIClient(srv.URL, "", "", "")
	_, err := c.getMyIP(context.Background())
	if err == nil {
		t.Fatal("expected error from 503, got nil")
	}
}

// ---------------------------------------------------------------------------
// GetMyIPJSON
// ---------------------------------------------------------------------------

func TestGetMyIPJSON_DecodesResponse(t *testing.T) {
	eu, vpn, proxy, tor, hidden := true, true, false, true, false
	payload := IPResponse{
		IP:                 "203.0.113.1",
		Country:            "Elbonia",
		CountryISO:         "EB",
		City:               "Bornyasherk",
		CountryEU:          &eu,
		IsVPN:              &vpn,
		IsProxy:            &proxy,
		IsTor:              &tor,
		IsTorHiddenService: &hidden,
	}
	srv := newTestServer(t, routeMap{
		"/json": jsonHandler(payload),
	})
	defer srv.Close()

	c := NewAPIClient(srv.URL, "", "test/1", "")
	got, err := c.GetMyIPJSON(context.Background())
	if err != nil {
		t.Fatalf("GetMyIPJSON: %v", err)
	}
	if got.IP != "203.0.113.1" {
		t.Errorf("IP = %q, want 203.0.113.1", got.IP)
	}
	if got.Country != "Elbonia" {
		t.Errorf("Country = %q, want Elbonia", got.Country)
	}
	if got.CountryISO != "EB" {
		t.Errorf("CountryISO = %q, want EB", got.CountryISO)
	}
	if got.CountryEU == nil || !*got.CountryEU || got.IsVPN == nil || !*got.IsVPN || got.IsProxy == nil || *got.IsProxy || got.IsTor == nil || !*got.IsTor || got.IsTorHiddenService == nil || *got.IsTorHiddenService {
		t.Errorf("security response fields were not decoded: EU=%v VPN=%v proxy=%v Tor=%v hidden=%v", got.CountryEU, got.IsVPN, got.IsProxy, got.IsTor, got.IsTorHiddenService)
	}
}

func TestGetMyIPJSON_InvalidJSON(t *testing.T) {
	srv := newTestServer(t, routeMap{
		"/json": textHandler("not-json"),
	})
	defer srv.Close()

	c := NewAPIClient(srv.URL, "", "", "")
	_, err := c.GetMyIPJSON(context.Background())
	if err == nil {
		t.Fatal("expected decode error, got nil")
	}
}

func TestGetMyIPJSON_ServerError(t *testing.T) {
	srv := newTestServer(t, routeMap{
		"/json": errorHandler(http.StatusInternalServerError, "oops"),
	})
	defer srv.Close()

	c := NewAPIClient(srv.URL, "", "", "")
	_, err := c.GetMyIPJSON(context.Background())
	if err == nil {
		t.Fatal("expected error from 500, got nil")
	}
}

// ---------------------------------------------------------------------------
// GetIPJSON — specific IP lookup
// ---------------------------------------------------------------------------

func TestGetIPJSON_RoutesCorrectly(t *testing.T) {
	payload := IPResponse{IP: "1.2.3.4", Country: "Testland"}
	srv := newTestServer(t, routeMap{
		"/1.2.3.4/json": jsonHandler(payload),
	})
	defer srv.Close()

	c := NewAPIClient(srv.URL, "", "", "")
	got, err := c.GetIPJSON(context.Background(), "1.2.3.4")
	if err != nil {
		t.Fatalf("GetIPJSON: %v", err)
	}
	if got.IP != "1.2.3.4" {
		t.Errorf("IP = %q, want 1.2.3.4", got.IP)
	}
}

func TestGetIPJSON_NotFound(t *testing.T) {
	srv := newTestServer(t, routeMap{
		"/9.9.9.9/json": errorHandler(http.StatusNotFound, "not found"),
	})
	defer srv.Close()

	c := NewAPIClient(srv.URL, "", "", "")
	_, err := c.GetIPJSON(context.Background(), "9.9.9.9")
	if err == nil {
		t.Fatal("expected error from 404, got nil")
	}
}

// ---------------------------------------------------------------------------
// GetField
// ---------------------------------------------------------------------------

func TestGetField_ReturnsFieldValue(t *testing.T) {
	srv := newTestServer(t, routeMap{
		"/country": textHandler("Elbonia\n"),
	})
	defer srv.Close()

	c := NewAPIClient(srv.URL, "", "", "")
	got, err := c.GetField(context.Background(), "country")
	if err != nil {
		t.Fatalf("GetField: %v", err)
	}
	if got != "Elbonia" {
		t.Errorf("GetField = %q, want Elbonia", got)
	}
}

func TestGetField_ServerError(t *testing.T) {
	srv := newTestServer(t, routeMap{
		"/city": errorHandler(http.StatusBadRequest, "bad request"),
	})
	defer srv.Close()

	c := NewAPIClient(srv.URL, "", "", "")
	_, err := c.GetField(context.Background(), "city")
	if err == nil {
		t.Fatal("expected error from 400, got nil")
	}
}

func TestCheckPortUsesVersionedAPIAndDecodesEnvelope(t *testing.T) {
	srv := newTestServer(t, routeMap{
		"/api/autodiscover": func(w http.ResponseWriter, r *http.Request) {
			jsonHandler(map[string]any{
				"ok": true,
				"data": map[string]any{
					"name": "ipgaze", "version": "1.2.3",
					"api": map[string]string{"current_version": "v2"},
				},
			})(w, r)
		},
		"/api/v2/port/443": func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Accept") != "application/json" {
				t.Errorf("Accept = %q, want application/json", r.Header.Get("Accept"))
			}
			jsonHandler(map[string]any{
				"ok": true,
				"data": map[string]any{
					"ip": "203.0.113.4", "port": 443, "reachable": true,
				},
			})(w, r)
		},
	})
	defer srv.Close()

	client := NewAPIClient(srv.URL, "", "test/1", "en")
	got, err := client.CheckPort(context.Background(), 443)
	if err != nil {
		t.Fatalf("CheckPort: %v", err)
	}
	if got.IP != "203.0.113.4" || got.Port != 443 || !got.Reachable {
		t.Fatalf("CheckPort() = %+v, want reachable 203.0.113.4:443", got)
	}
}

func TestCheckPortRejectsOutOfRangePort(t *testing.T) {
	client := NewAPIClient("http://127.0.0.1", "")
	for _, port := range []uint64{0, 65536} {
		if _, err := client.CheckPort(context.Background(), port); err == nil {
			t.Errorf("CheckPort(%d) succeeded, want range error", port)
		}
	}
}

// ---------------------------------------------------------------------------
// Autodiscover
// ---------------------------------------------------------------------------

func TestAutodiscover_DecodesResponse(t *testing.T) {
	payload := map[string]interface{}{
		"ok": true,
		"data": map[string]interface{}{
			"name": "ipgaze", "version": "1.2.3", "api": map[string]string{"current_version": "v1"},
			"urls":            []string{"https://ifcfg.us"},
			"cli_versions":    map[string]interface{}{"linux-amd64": map[string]string{"version": "1.2.3", "sha256": "abc123"}},
			"cli_min_version": "1.0.0",
		},
	}
	srv := newTestServer(t, routeMap{
		"/api/autodiscover": jsonHandler(payload),
	})
	defer srv.Close()

	c := NewAPIClient(srv.URL, "", "test/1", "")
	got, err := c.Autodiscover(context.Background())
	if err != nil {
		t.Fatalf("Autodiscover: %v", err)
	}
	if got.Name != "ipgaze" || got.ServerName != "ipgaze" {
		t.Errorf("Name/ServerName = %q/%q, want ipgaze", got.Name, got.ServerName)
	}
	if !got.OK {
		t.Error("Autodiscover OK = false, want true")
	}
	if got.Version != "1.2.3" {
		t.Errorf("Version = %q, want 1.2.3", got.Version)
	}
	entry, ok := got.CLIVersions["linux-amd64"]
	if !ok {
		t.Fatal("missing linux-amd64 in CLIVersions")
	}
	if entry.SHA256 != "abc123" {
		t.Errorf("SHA256 = %q, want abc123", entry.SHA256)
	}
	if got.CLIMinVersion != "1.0.0" {
		t.Errorf("CLIMinVersion = %q, want 1.0.0", got.CLIMinVersion)
	}
	if got.APIVersion != "v1" || got.BaseURL != "https://ifcfg.us" || len(got.URLs) != 1 {
		t.Errorf("discovery API/URL data = %q %q %#v", got.APIVersion, got.BaseURL, got.URLs)
	}
}

func TestAutodiscover_RequiresSuccessEnvelope(t *testing.T) {
	srv := newTestServer(t, routeMap{
		"/api/autodiscover": jsonHandler(map[string]any{"data": map[string]any{"name": "ipgaze"}}),
	})
	defer srv.Close()

	c := NewAPIClient(srv.URL, "", "", "")
	if _, err := c.Autodiscover(context.Background()); err == nil {
		t.Fatal("Autodiscover without ok=true succeeded")
	}
}

func TestAutodiscover_BadJSON(t *testing.T) {
	srv := newTestServer(t, routeMap{
		"/api/autodiscover": textHandler("garbage"),
	})
	defer srv.Close()

	c := NewAPIClient(srv.URL, "", "", "")
	_, err := c.Autodiscover(context.Background())
	if err == nil {
		t.Fatal("expected decode error, got nil")
	}
}

func TestAutodiscover_ServerError(t *testing.T) {
	srv := newTestServer(t, routeMap{
		"/api/autodiscover": errorHandler(http.StatusUnauthorized, "unauthorized"),
	})
	defer srv.Close()

	c := NewAPIClient(srv.URL, "bad-tok", "", "")
	_, err := c.Autodiscover(context.Background())
	if err == nil {
		t.Fatal("expected error from 401, got nil")
	}
}

// ---------------------------------------------------------------------------
// Authorization header propagation
// ---------------------------------------------------------------------------

func TestDoAPIRequest_SendsBearerToken(t *testing.T) {
	var capturedAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuth = r.Header.Get("Authorization")
		if _, err := fmt.Fprint(w, "ok"); err != nil {
			panic(err)
		}
	}))
	defer srv.Close()

	c := NewAPIClient(srv.URL, "my-token", "", "")
	_, _ = c.getMyIP(context.Background())

	if capturedAuth != "Bearer my-token" {
		t.Errorf("Authorization = %q, want Bearer my-token", capturedAuth)
	}
}

func TestDoAPIRequest_NoAuthHeaderWhenNoToken(t *testing.T) {
	var capturedAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuth = r.Header.Get("Authorization")
		if _, err := fmt.Fprint(w, "127.0.0.1"); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))
	defer srv.Close()

	c := NewAPIClient(srv.URL, "", "", "")
	_, _ = c.getMyIP(context.Background())

	if capturedAuth != "" {
		t.Errorf("Authorization = %q, want empty (no token)", capturedAuth)
	}
}

func TestDoAPIRequest_SendsUserAgent(t *testing.T) {
	var capturedUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedUA = r.Header.Get("User-Agent")
		if _, err := fmt.Fprint(w, "127.0.0.1"); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))
	defer srv.Close()

	c := NewAPIClient(srv.URL, "", "myagent/3.0", "")
	_, _ = c.getMyIP(context.Background())

	if capturedUA != "myagent/3.0" {
		t.Errorf("User-Agent = %q, want myagent/3.0", capturedUA)
	}
}

func TestAPIClientRequestsSendAcceptLanguage(t *testing.T) {
	var received []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = append(received, r.Header.Get("Accept-Language"))
		switch r.URL.Path {
		case "/ip":
			_, _ = fmt.Fprint(w, "127.0.0.1")
		case "/api/autodiscover":
			_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"ipgaze"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewAPIClient(srv.URL, "", "test/1", "fr")
	if _, err := c.getMyIP(context.Background()); err != nil {
		t.Fatalf("getMyIP: %v", err)
	}
	if _, err := c.Autodiscover(context.Background()); err != nil {
		t.Fatalf("Autodiscover: %v", err)
	}
	if len(received) != 2 {
		t.Fatalf("received %d API requests, want 2", len(received))
	}
	for i, got := range received {
		if got != "fr" {
			t.Errorf("request %d Accept-Language = %q, want fr", i, got)
		}
	}
}

// TestDoAPIRequest_UnauthorizedIsGeneric verifies that a rejected token is
// returned through the same generic 401 path as any other authentication failure.
func TestDoAPIRequest_UnauthorizedIsGeneric(t *testing.T) {
	srv := newTestServer(t, routeMap{
		"/ip": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			if _, err := fmt.Fprint(w, `{"ok":false,"error":"UNAUTHORIZED","message":"Authentication required"}`); err != nil {
				t.Errorf("write response: %v", err)
			}
		},
	})
	defer srv.Close()

	c := NewAPIClient(srv.URL, "bad-token", "", "")
	_, err := c.getMyIP(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized || apiErr.Body != `{"ok":false,"error":"UNAUTHORIZED","message":"Authentication required"}` {
		t.Errorf("unauthorized error = %#v, want generic 401 APIError", err)
	}
}

// ---------------------------------------------------------------------------
// DownloadBinary
// ---------------------------------------------------------------------------

func TestDownloadBinary_WritesContentsToFile(t *testing.T) {
	content := []byte("fake binary data 1234")
	srv := newTestServer(t, routeMap{
		"/cli/binaries/testbin": func(w http.ResponseWriter, r *http.Request) {
			if _, err := w.Write(content); err != nil {
				panic(err)
			}
		},
	})
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "testbin.out")
	c := NewAPIClient(srv.URL, "tok", "ua", "")
	n, err := c.DownloadBinary(context.Background(), "testbin", dst)
	if err != nil {
		t.Fatalf("DownloadBinary: %v", err)
	}
	if n != int64(len(content)) {
		t.Errorf("bytes written = %d, want %d", n, len(content))
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read dst: %v", err)
	}
	if string(got) != string(content) {
		t.Errorf("file content = %q, want %q", got, content)
	}
}

func TestDownloadBinary_404ReturnsError(t *testing.T) {
	srv := newTestServer(t, routeMap{
		"/cli/binaries/missing": errorHandler(http.StatusNotFound, "not found"),
	})
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "missing.out")
	c := NewAPIClient(srv.URL, "", "", "")
	_, err := c.DownloadBinary(context.Background(), "missing", dst)
	if err == nil {
		t.Fatal("expected error from 404, got nil")
	}
	if !strings.Contains(err.Error(), "404") {
		t.Errorf("error %q does not mention 404", err.Error())
	}
}

func TestDownloadBinary_500ReturnsError(t *testing.T) {
	srv := newTestServer(t, routeMap{
		"/cli/binaries/bad": errorHandler(http.StatusInternalServerError, "server error"),
	})
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "bad.out")
	c := NewAPIClient(srv.URL, "", "", "")
	_, err := c.DownloadBinary(context.Background(), "bad", dst)
	if err == nil {
		t.Fatal("expected error from 500, got nil")
	}
}

func TestDownloadBinary_SendsAuthToken(t *testing.T) {
	var capturedAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuth = r.Header.Get("Authorization")
		if _, err := w.Write([]byte("data")); err != nil {
			panic(err)
		}
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "dl.out")
	c := NewAPIClient(srv.URL, "dl-token", "", "")
	_, _ = c.DownloadBinary(context.Background(), "anything", dst)

	if capturedAuth != "Bearer dl-token" {
		t.Errorf("Authorization = %q, want Bearer dl-token", capturedAuth)
	}
}

func TestDownloadBinary_SendsAcceptLanguage(t *testing.T) {
	var received string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Get("Accept-Language")
		_, _ = w.Write([]byte("data"))
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "dl.out")
	c := NewAPIClient(srv.URL, "", "test/1", "fr")
	if _, err := c.DownloadBinary(context.Background(), "anything", dst); err != nil {
		t.Fatalf("DownloadBinary: %v", err)
	}
	if received != "fr" {
		t.Errorf("Accept-Language = %q, want fr", received)
	}
}

// ---------------------------------------------------------------------------
// Context cancellation
// ---------------------------------------------------------------------------

func TestGetMyIP_CancelledContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Don't respond — the client should time out or be cancelled
		<-r.Context().Done()
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	c := NewAPIClient(srv.URL, "", "", "")
	_, err := c.getMyIP(ctx)
	if err == nil {
		t.Fatal("expected error from cancelled context, got nil")
	}
}

// ---------------------------------------------------------------------------
// URL encoding — user input must never be interpolated raw into the path
// (AI.md PART 32: "ALL user input in URLs MUST be encoded")
// ---------------------------------------------------------------------------

// captureRequestURI starts a test server that records the raw request URI of
// every request it receives and always answers with an empty JSON object.
func captureRequestURI(t *testing.T, recorded *string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*recorded = r.URL.EscapedPath()
		w.Header().Set("Content-Type", "application/json")
		if _, err := fmt.Fprint(w, `{"ip":"1.2.3.4"}`); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestGetIPJSON_EncodesPathTraversalPayload(t *testing.T) {
	var got string
	srv := captureRequestURI(t, &got)
	c := NewAPIClient(srv.URL, "", "ua/1", "")

	payload := "../../server/admin/tokens"
	if _, err := c.GetIPJSON(context.Background(), payload); err != nil {
		t.Fatalf("GetIPJSON: %v", err)
	}

	if strings.Contains(got, "..") && strings.Contains(got, "/server/admin") {
		t.Fatalf("path traversal payload was interpolated raw: %q", got)
	}
	want := "/" + url.PathEscape(payload) + "/json"
	if got != want {
		t.Errorf("request path = %q, want %q", got, want)
	}
}

func TestGetIPJSON_EncodesQueryInjectionPayload(t *testing.T) {
	var got string
	srv := captureRequestURI(t, &got)
	c := NewAPIClient(srv.URL, "", "ua/1", "")

	payload := "8.8.8.8?admin=true#frag"
	if _, err := c.GetIPJSON(context.Background(), payload); err != nil {
		t.Fatalf("GetIPJSON: %v", err)
	}
	if strings.Contains(got, "?") || strings.Contains(got, "#") {
		t.Fatalf("query/fragment injection reached the server unencoded: %q", got)
	}
}

func TestGetIPField_EncodesAndNormalizes(t *testing.T) {
	var got string
	srv := captureRequestURI(t, &got)
	c := NewAPIClient(srv.URL, "", "ua/1", "")

	if _, err := c.GetIPField(context.Background(), "8.8.8.8", "country-iso"); err != nil {
		t.Fatalf("GetIPField: %v", err)
	}
	if got != "/8.8.8.8/country_iso" {
		t.Errorf("request path = %q, want /8.8.8.8/country_iso", got)
	}
}

func TestGetIPField_EncodesTraversalInField(t *testing.T) {
	var got string
	srv := captureRequestURI(t, &got)
	c := NewAPIClient(srv.URL, "", "ua/1", "")

	if _, err := c.GetIPField(context.Background(), "8.8.8.8", "../../etc/passwd"); err != nil {
		t.Fatalf("GetIPField: %v", err)
	}
	if strings.Contains(got, "/etc/passwd") {
		t.Fatalf("traversal payload was interpolated raw: %q", got)
	}
}

func TestNormalizeFieldName(t *testing.T) {
	cases := map[string]string{
		"country-iso": "country_iso",
		"asn-org":     "asn_org",
		"ip":          "ip",
		"time-zone":   "time_zone",
	}
	for in, want := range cases {
		if got := normalizeFieldName(in); got != want {
			t.Errorf("normalizeFieldName(%q) = %q, want %q", in, got, want)
		}
	}
}

// ---------------------------------------------------------------------------
// Typed errors — status code classification for exit-code mapping
// ---------------------------------------------------------------------------

func TestAPIError_Classification(t *testing.T) {
	cases := []struct {
		status       int
		unauthorized bool
		notFound     bool
		invalidData  bool
	}{
		{http.StatusUnauthorized, true, false, false},
		{http.StatusForbidden, true, false, false},
		{http.StatusNotFound, false, true, false},
		{http.StatusBadRequest, false, false, true},
		{http.StatusUnprocessableEntity, false, false, true},
		{http.StatusInternalServerError, false, false, false},
	}
	for _, c := range cases {
		err := error(&APIError{StatusCode: c.status})
		if got := IsUnauthorized(err); got != c.unauthorized {
			t.Errorf("IsUnauthorized(%d) = %v, want %v", c.status, got, c.unauthorized)
		}
		if got := IsNotFound(err); got != c.notFound {
			t.Errorf("IsNotFound(%d) = %v, want %v", c.status, got, c.notFound)
		}
		if got := IsInvalidData(err); got != c.invalidData {
			t.Errorf("IsInvalidData(%d) = %v, want %v", c.status, got, c.invalidData)
		}
		if IsConnectionError(err) {
			t.Errorf("IsConnectionError(%d) = true, want false", c.status)
		}
	}
}

func TestConnectionError_Classification(t *testing.T) {
	c := NewAPIClient("http://127.0.0.1:1", "", "ua/1", "")
	_, err := c.GetMyIPJSON(context.Background())
	if err == nil {
		t.Fatal("expected a connection error against a closed port")
	}
	if !IsConnectionError(err) {
		t.Errorf("IsConnectionError(%v) = false, want true", err)
	}
	if IsUnauthorized(err) || IsNotFound(err) {
		t.Errorf("connection error misclassified as HTTP status error: %v", err)
	}
}

func TestDoAPIRequest_ReturnsTypedAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusNotFound)
	}))
	defer srv.Close()

	c := NewAPIClient(srv.URL, "", "ua/1", "")
	_, err := c.GetMyIPJSON(context.Background())
	if err == nil {
		t.Fatal("expected an error for a 404 response")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error type = %T, want *APIError", err)
	}
	if apiErr.StatusCode != http.StatusNotFound {
		t.Errorf("StatusCode = %d, want 404", apiErr.StatusCode)
	}
}

func TestAPIErrorResponseMessageReturnsLocalizedEnvelopeMessage(t *testing.T) {
	apiErr := &APIError{
		StatusCode: http.StatusUnprocessableEntity,
		Body:       `{"message":"Port is outside the allowed range","error":"VALIDATION_FAILED"}`,
	}
	if got := apiErr.ResponseMessage(); got != "Port is outside the allowed range" {
		t.Fatalf("ResponseMessage() = %q, want the API message", got)
	}
	if got := (&APIError{StatusCode: http.StatusBadRequest, Body: "not json"}).ResponseMessage(); got != "" {
		t.Fatalf("ResponseMessage() for invalid JSON = %q, want empty", got)
	}
}
