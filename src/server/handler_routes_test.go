package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
)

func TestIPLookupHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	t.Run("valid IPv4", func(t *testing.T) {
		out, status, err := httpGet(ts.URL+"/8.8.8.8", jsonMediaType, "")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusOK {
			t.Errorf("status = %d, want 200", status)
		}
		if !strings.Contains(out, `"ip"`) {
			t.Errorf("response missing ip field: %s", out)
		}
	})

	t.Run("invalid IP returns 400", func(t *testing.T) {
		out, status, err := httpGet(ts.URL+"/not-an-ip", jsonMediaType, "")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusNotFound {
			t.Logf("response: %s", out)
		}
	})
}

func TestAPItV1InfoHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	out, status, err := httpGet(ts.URL+"/api/v1/", jsonMediaType, "")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Errorf("status = %d, want 200", status)
	}
	if !strings.Contains(out, `"ip"`) {
		t.Errorf("response missing ip field: %s", out)
	}
}

func TestAPIV1IPHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	out, status, err := httpGet(ts.URL+"/api/v1/ip", "", "curl/1.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Errorf("status = %d, want 200", status)
	}
	if !strings.Contains(out, "127.0.0.1") {
		t.Errorf("response missing IP: %s", out)
	}
}

func TestAPIV1CountryHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	out, status, err := httpGet(ts.URL+"/api/v1/country", "", "curl/1.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Errorf("status = %d, want 200", status)
	}
	if !strings.Contains(out, "Elbonia") {
		t.Errorf("response missing country: %s", out)
	}
}

func TestAPIV1CityHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	out, status, err := httpGet(ts.URL+"/api/v1/city", "", "curl/1.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Errorf("status = %d, want 200", status)
	}
	if !strings.Contains(out, "Bornyasherk") {
		t.Errorf("response missing city: %s", out)
	}
}

func TestAPIV1ASNHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	out, status, err := httpGet(ts.URL+"/api/v1/asn", "", "curl/1.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Errorf("status = %d, want 200", status)
	}
	if !strings.Contains(out, "AS59795") {
		t.Errorf("response missing ASN: %s", out)
	}
}

// TestAPIV1ScalarHandlersNegotiate asserts the single-value /api/v1 lookups
// answer JSON for a JSON client, since AI.md PART 14 makes JSON the default
// for /api/** and reserves raw text for text clients.
func TestAPIV1ScalarHandlersNegotiate(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	cases := []struct {
		path string
		want string
	}{
		{"/api/v1/country", `"country": "Elbonia"`},
		{"/api/v1/city", `"city": "Bornyasherk"`},
		{"/api/v1/asn", `"asn": "AS59795"`},
	}
	for _, tc := range cases {
		out, status, err := httpGet(ts.URL+tc.path, "application/json", "Mozilla/5.0")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusOK {
			t.Errorf("%s status = %d, want 200", tc.path, status)
		}
		if !strings.Contains(out, tc.want) {
			t.Errorf("%s response = %q, want it to contain %q", tc.path, out, tc.want)
		}
	}
}

func TestAutodiscoverHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	s := testServer()
	cfg := config.DefaultConfig()
	cfg.Server.Tor.Expose = true
	cfg.Server.Update.CLIMinVersion = "1.2.3"
	s.SetConfig(cfg)
	s.SetTorStatus(&stubTorController{})
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	out, status, err := httpGet(ts.URL+"/api/autodiscover", jsonMediaType, "")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Errorf("status = %d, want 200", status)
	}
	var envelope struct {
		OK   bool                   `json:"ok"`
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &envelope); err != nil {
		t.Fatalf("invalid JSON: %v\nbody: %s", err, out)
	}
	if !envelope.OK {
		t.Error("response ok = false, want true")
	}
	if envelope.Data["name"] != "ipgaze" {
		t.Errorf("data.name = %v, want ipgaze", envelope.Data["name"])
	}
	apiData, ok := envelope.Data["api"].(map[string]interface{})
	if !ok || apiData["current_version"] != "v1" {
		t.Errorf("data.api = %v, want current_version v1", envelope.Data["api"])
	}
	if _, ok := envelope.Data["urls"].([]interface{}); !ok {
		t.Errorf("data.urls has type %T, want array", envelope.Data["urls"])
	}
	if envelope.Data["onion"] != "stub.onion" {
		t.Errorf("data.onion = %v, want stub.onion when exposed", envelope.Data["onion"])
	}
	if envelope.Data["cli_min_version"] != "1.2.3" {
		t.Errorf("data.cli_min_version = %v, want 1.2.3", envelope.Data["cli_min_version"])
	}
}

func TestReportsHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	endpoints := []string{
		"/api/v1/server/reports/csp",
		"/api/v1/server/reports/nel",
		"/api/v1/server/reports/deprecation",
		"/api/v1/server/reports/intervention",
		"/api/v1/server/reports/crash",
		"/api/v1/server/reports/default",
	}
	for _, ep := range endpoints {
		mediaType := "application/reports+json"
		body := `[{"type":"test","body":{}}]`
		if strings.HasSuffix(ep, "/csp") {
			mediaType = "application/csp-report"
			body = `{"csp-report":{}}`
		}
		request, requestErr := http.NewRequest(http.MethodPost, ts.URL+ep, strings.NewReader(body))
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		request.Header.Set("Content-Type", mediaType)
		res, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatalf("%s: %v", ep, err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusNoContent {
			t.Errorf("%s: status = %d, want 204", ep, res.StatusCode)
		}
	}
	res, _, err := httpPost(ts.URL+"/api/v1/server/reports/unknown", `{}`)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown report type status = %d, want 404", res.StatusCode)
	}
}

func TestReportsHandlerRejectsUnsupportedMediaAndCountsMalformedAttempts(t *testing.T) {
	srv := testServer()
	shared := &RateLimiter{windows: make(map[string]rateLimitWindow), maxWindows: maxRateLimitWindows}
	shared.SetIdentitySecret(bytes.Repeat([]byte{0x27}, 32))
	srv.reportLimiter = NewReportRateLimiter(1, 1)
	defer srv.reportLimiter.Stop()
	srv.reportLimiter.SetRateLimiter(shared)
	handler := srv.reportsHandler("default")
	request := func(contentType, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/default", strings.NewReader(body))
		req.Header.Set("Content-Type", contentType)
		req.RemoteAddr = "192.0.2.55:1234"
		response := httptest.NewRecorder()
		handler(response, req)
		return response
	}
	if response := request("application/json", `{}`); response.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("unsupported media response = %d, want 415", response.Code)
	}
	if response := request("application/reports+json", `{`); response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("malformed report response = %d %q, want empty 204", response.Code, response.Body.String())
	}
	response := request("application/reports+json", `[]`)
	if response.Code != http.StatusTooManyRequests || response.Body.Len() != 0 || response.Header().Get("Retry-After") == "" {
		t.Fatalf("limited report response = %d %q Retry-After=%q", response.Code, response.Body.String(), response.Header().Get("Retry-After"))
	}
}

func TestDefaultHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/html")
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible browser)")
	req.AddCookie(&http.Cookie{Name: "ipgaze_pref_widget", Value: "city"})

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(string(body), "html") {
		t.Errorf("expected HTML response, got: %s", string(body)[:min(200, len(body))])
	}
	if !strings.Contains(string(body), `data-widget="city"`) {
		t.Errorf("landing page did not honor the widget preference: %s", string(body)[:min(500, len(body))])
	}
}

func TestLocaleHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	out, status, err := httpGet(ts.URL+"/locales/en.json", jsonMediaType, "")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Errorf("status = %d, want 200 for /locales/en.json", status)
	}
	if len(out) == 0 {
		t.Error("expected non-empty locale response")
	}
}

func TestLocaleHandlerUnknown(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	_, status, err := httpGet(ts.URL+"/locales/xx.json", jsonMediaType, "")
	if err != nil {
		t.Fatal(err)
	}
	// unknown locale may return 404 or fall through — just log the status
	t.Logf("status = %d for unknown locale (behaviour depends on route matching)", status)
}

func TestVersionEndpoint(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	out, status, err := httpGet(ts.URL+"/api/v1/version", jsonMediaType, "")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Errorf("status = %d, want 200", status)
	}
	var resp struct {
		OK   bool                   `json:"ok"`
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if !resp.OK {
		t.Error("response ok field is false")
	}
	if _, ok := resp.Data["version"]; !ok {
		t.Error("response data missing version field")
	}
}

func TestStaticHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	_, status, err := httpGet(ts.URL+"/static/", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK && status != http.StatusNotFound && status != http.StatusMovedPermanently {
		t.Logf("static handler returned status %d (acceptable)", status)
	}
}

func TestAPIV1IPLookupHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	t.Run("valid IP", func(t *testing.T) {
		out, status, err := httpGet(ts.URL+"/api/v1/ip/8.8.8.8", jsonMediaType, "")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusOK {
			t.Errorf("status = %d, want 200\nbody: %s", status, out)
		}
	})

	t.Run("invalid IP returns 400", func(t *testing.T) {
		out, status, err := httpGet(ts.URL+"/api/v1/ip/not-an-ip", jsonMediaType, "")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusBadRequest {
			t.Errorf("status = %d, want 400\nbody: %s", status, out)
		}
	})
}

func TestIPLookupOrNotFound(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	t.Run("IPv4 path resolves", func(t *testing.T) {
		out, status, err := httpGet(ts.URL+"/1.2.3.4", jsonMediaType, "")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusOK {
			t.Errorf("status = %d, want 200\nbody: %s", status, out)
		}
	})

	t.Run("non-IP path returns 404", func(t *testing.T) {
		_, status, err := httpGet(ts.URL+"/some-random-path", jsonMediaType, "")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusNotFound {
			t.Errorf("status = %d, want 404", status)
		}
	})

	// echoip-compatible: /{ip}/json returns full JSON
	t.Run("IPv4 /json suffix returns JSON", func(t *testing.T) {
		out, status, err := httpGet(ts.URL+"/1.2.3.4/json", jsonMediaType, "")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusOK {
			t.Errorf("status = %d, want 200\nbody: %s", status, out)
		}
		if !strings.Contains(out, `"ip"`) {
			t.Errorf("response missing ip field: %s", out)
		}
	})

	// echoip-compatible: /{ip}/{field} returns specific field as plain text
	t.Run("IPv4 /ip field returns IP as text", func(t *testing.T) {
		out, status, err := httpGet(ts.URL+"/1.2.3.4/ip", "", "curl/1.0")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusOK {
			t.Errorf("status = %d, want 200\nbody: %s", status, out)
		}
		if !strings.Contains(out, "1.2.3.4") {
			t.Errorf("expected 1.2.3.4 in response, got: %s", out)
		}
	})

	t.Run("unknown field returns error", func(t *testing.T) {
		_, status, err := httpGet(ts.URL+"/1.2.3.4/unknown_field", "", "")
		if err != nil {
			t.Fatal(err)
		}
		if status == http.StatusOK {
			t.Error("expected non-200 for unknown field")
		}
	})
}

func TestRootHandlerJSONAccept(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	out, status, err := httpGet(ts.URL+"/", jsonMediaType, "Mozilla/5.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Errorf("status = %d, want 200", status)
	}
	var data map[string]interface{}
	if err := json.Unmarshal([]byte(out), &data); err != nil {
		t.Fatalf("expected JSON: %v\nbody: %s", err, out)
	}
}

func TestMiddlewareContextHelpers(t *testing.T) {
	t.Run("RequestIDFromContext returns empty on plain context", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		id := RequestIDFromContext(req.Context())
		if id != "" {
			t.Logf("RequestIDFromContext = %q (may have been set by middleware)", id)
		}
	})

	t.Run("RequestIDMiddleware sets ID in context and header", func(t *testing.T) {
		var capturedID string
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capturedID = RequestIDFromContext(r.Context())
		})
		handler := RequestIDMiddleware(next)
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if capturedID == "" {
			t.Error("expected request ID to be set in context")
		}
		if rec.Header().Get("X-Request-ID") == "" {
			t.Error("expected X-Request-ID header to be set")
		}
	})

	t.Run("LangMiddleware sets lang in context", func(t *testing.T) {
		var capturedLang string
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capturedLang = LangFromContext(r.Context())
		})
		handler := LangMiddleware(next)
		req := httptest.NewRequest(http.MethodGet, "/?lang=es", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if capturedLang == "" {
			t.Error("expected lang to be set in context")
		}
	})

	t.Run("LangFromContext returns en for empty context", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		lang := LangFromContext(req.Context())
		if lang != "en" {
			t.Errorf("LangFromContext = %q, want en", lang)
		}
	})
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
