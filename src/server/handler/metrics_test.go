package handler

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	applog "github.com/apimgr/ipgaze/src/log"
)

func TestIsLoopback_True(t *testing.T) {
	tests := []struct {
		remoteAddr string
	}{
		{"127.0.0.1:1234"},
		{"[::1]:5678"},
	}
	for _, tt := range tests {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.RemoteAddr = tt.remoteAddr
		if !IsLoopbackRequest(req) {
			t.Errorf("IsLoopbackRequest(%q) = false, want true", tt.remoteAddr)
		}
	}
}

func TestIsLoopback_False(t *testing.T) {
	tests := []struct {
		remoteAddr string
	}{
		{"203.0.113.5:1234"},
		{"[2001:db8::1]:5678"},
		{"10.0.0.1:80"},
	}
	for _, tt := range tests {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.RemoteAddr = tt.remoteAddr
		if IsLoopbackRequest(req) {
			t.Errorf("IsLoopbackRequest(%q) = true, want false", tt.remoteAddr)
		}
	}
}

func TestIsLoopback_NoPort(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "127.0.0.1"
	if !IsLoopbackRequest(req) {
		t.Errorf("IsLoopbackRequest(127.0.0.1 without port) = false, want true")
	}
}

// metricsTestConfig builds a PART 20 metrics config with the given tokens.
func metricsTestConfig(prom, grafana, loki string) config.MetricsConfig {
	return config.MetricsConfig{
		Enabled: true,
		Root:    config.MetricsRootConfig{Enabled: true},
		Auth: config.MetricsAuthConfig{
			Tokens: config.MetricsTokensConfig{
				Prometheus: prom,
				Grafana:    grafana,
				Loki:       loki,
			},
		},
	}
}

// recordingRouter captures the patterns RegisterMetricsRoutes mounts.
type recordingRouter struct {
	routes map[string]http.HandlerFunc
}

func newRecordingRouter() *recordingRouter {
	return &recordingRouter{routes: map[string]http.HandlerFunc{}}
}

func (r *recordingRouter) Get(pattern string, h http.HandlerFunc) {
	r.routes[pattern] = h
}

func TestRegisterMetricsRoutes_AllAliasesMounted(t *testing.T) {
	rr := newRecordingRouter()
	RegisterMetricsRoutes(rr, metricsTestConfig("ptok", "gtok", "ltok"), "v1", "ipgaze")

	prefixes := []string{
		"/server/metrics",
		"/api/v1/server/metrics",
		"/api/metrics",
		"/metrics",
	}
	for _, prefix := range prefixes {
		for _, suffix := range []string{"", "/prometheus", "/grafana", "/loki"} {
			path := prefix + suffix
			if rr.routes[path] == nil {
				t.Errorf("route %q not mounted", path)
			}
		}
	}
	if len(rr.routes) != len(prefixes)*4 {
		t.Errorf("mounted %d routes, want %d", len(rr.routes), len(prefixes)*4)
	}
}

func TestRegisterMetricsRoutes_RootAliasDisabled(t *testing.T) {
	cfg := metricsTestConfig("ptok", "gtok", "ltok")
	cfg.Root.Enabled = false
	rr := newRecordingRouter()
	RegisterMetricsRoutes(rr, cfg, "v1", "ipgaze")

	if rr.routes["/metrics"] != nil {
		t.Error("/metrics mounted while root.enabled is false")
	}
	if rr.routes["/server/metrics"] == nil {
		t.Error("/server/metrics must stay mounted when root.enabled is false")
	}
}

func TestMetricsRouteDefinitionsCarryMountConditions(t *testing.T) {
	cfg := metricsTestConfig("ptok", "gtok", "ltok")
	cfg.Enabled = true
	cfg.Root.Enabled = true
	routes := MetricsRouteDefinitions(cfg, "v1", "ipgaze")
	if len(routes) == 0 {
		t.Fatal("metrics route definitions are empty")
	}
	for _, route := range routes {
		want := "metrics.enabled"
		if strings.HasPrefix(route.Path, "/metrics") {
			want += " && metrics.root.enabled"
		}
		if route.MountedWhen != want {
			t.Errorf("%s mount condition = %q, want %q", route.Path, route.MountedWhen, want)
		}
		if !route.Internal {
			t.Errorf("metrics route %s is not classified INTERNAL", route.Path)
		}
	}
}

func TestRegisterMetricsRoutes_AliasesShareOneHandler(t *testing.T) {
	rr := newRecordingRouter()
	RegisterMetricsRoutes(rr, metricsTestConfig("ptok", "gtok", "ltok"), "v1", "ipgaze")

	for _, path := range []string{"/server/metrics", "/api/v1/server/metrics", "/api/metrics", "/metrics"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer ptok")
		w := httptest.NewRecorder()
		rr.routes[path](w, req)
		res := w.Result()
		if res.StatusCode != http.StatusOK {
			t.Errorf("%s: status = %d, want 200", path, res.StatusCode)
		}
		if loc := res.Header.Get("Location"); loc != "" {
			t.Errorf("%s: alias redirected to %q, want same handler", path, loc)
		}
	}
}

func TestRegisterMetricsRoutes_UsesConfiguredAPIVersion(t *testing.T) {
	rr := newRecordingRouter()
	RegisterMetricsRoutes(rr, metricsTestConfig("ptok", "gtok", "ltok"), "v2", "ipgaze")
	if rr.routes["/api/v2/server/metrics"] == nil {
		t.Fatal("configured versioned metrics route was not mounted")
	}
	if rr.routes["/api/v1/server/metrics"] != nil {
		t.Fatal("default versioned metrics route remained mounted")
	}
	if rr.routes["/api/metrics"] == nil {
		t.Fatal("unversioned metrics alias was not mounted")
	}
}

func TestMetricsAuth_EmptyTokenDisablesService(t *testing.T) {
	h := MetricsAuth(metricsTestConfig("", "", ""), "", okHandler())
	req := httptest.NewRequest(http.MethodGet, "/server/metrics", nil)
	req.RemoteAddr = "127.0.0.1:9999"
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", res.StatusCode)
	}
	body, _ := io.ReadAll(res.Body)
	if len(body) != 0 {
		t.Errorf("body = %q, want empty", string(body))
	}
}

func TestMetricsAuth_WrongTokenUnauthorized(t *testing.T) {
	h := MetricsAuth(metricsTestConfig("secret", "", ""), "secret", okHandler())
	req := httptest.NewRequest(http.MethodGet, "/server/metrics", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Result().StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Result().StatusCode)
	}
	var response APIResponse
	if err := json.NewDecoder(w.Body).Decode(&response); err != nil {
		t.Fatalf("decode wrong-token response: %v", err)
	}
	if response.Error != "TOKEN_INVALID" {
		t.Errorf("wrong-token error = %q, want TOKEN_INVALID", response.Error)
	}
}

func TestMetricsAuth_MissingHeaderUnauthorized(t *testing.T) {
	h := MetricsAuth(metricsTestConfig("secret", "", ""), "secret", okHandler())
	req := httptest.NewRequest(http.MethodGet, "/server/metrics", nil)
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Result().StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Result().StatusCode)
	}
	var response APIResponse
	if err := json.NewDecoder(w.Body).Decode(&response); err != nil {
		t.Fatalf("decode missing-header response: %v", err)
	}
	if response.Error != "UNAUTHORIZED" {
		t.Errorf("missing-token error = %q, want UNAUTHORIZED", response.Error)
	}
}

func TestMetricsAuth_QueryStringTokenRejected(t *testing.T) {
	h := MetricsAuth(metricsTestConfig("secret", "", ""), "secret", okHandler())
	req := httptest.NewRequest(http.MethodGet, "/server/metrics?token=secret", nil)
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Result().StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 (query-string tokens are forbidden)", w.Result().StatusCode)
	}
}

func TestMetricsAuth_ValidTokenAllowed(t *testing.T) {
	h := MetricsAuth(metricsTestConfig("secret", "", ""), "secret", okHandler())
	req := httptest.NewRequest(http.MethodGet, "/server/metrics", nil)
	req.Header.Set("Authorization", "Bearer secret")
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Result().StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Result().StatusCode)
	}
}

func TestMetricsAuthResponseTimingParity(t *testing.T) {
	h := MetricsAuth(metricsTestConfig("secret", "", ""), "secret", okHandler())
	valid := make([]time.Duration, 0, 200)
	invalid := make([]time.Duration, 0, 200)
	for range 200 {
		for _, outcome := range []struct {
			token string
			want  int
			dest  *[]time.Duration
		}{
			{token: "secret", want: http.StatusOK, dest: &valid},
			{token: "wrong", want: http.StatusUnauthorized, dest: &invalid},
		} {
			req := httptest.NewRequest(http.MethodGet, "/server/metrics", nil)
			req.Header.Set("Authorization", "Bearer "+outcome.token)
			rec := httptest.NewRecorder()
			start := time.Now()
			h.ServeHTTP(rec, req)
			*outcome.dest = append(*outcome.dest, time.Since(start))
			if rec.Code != outcome.want {
				t.Fatalf("metrics auth status for valid=%t = %d, want %d", outcome.want == http.StatusOK, rec.Code, outcome.want)
			}
		}
	}
	median := func(samples []time.Duration) time.Duration {
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		return samples[len(samples)/2]
	}
	validMedian, invalidMedian := median(valid), median(invalid)
	if validMedian < metricsAuthFloor || invalidMedian < metricsAuthFloor {
		t.Fatalf("metrics auth medians below floor: valid=%v invalid=%v floor=%v", validMedian, invalidMedian, metricsAuthFloor)
	}
	delta := validMedian - invalidMedian
	if delta < 0 {
		delta = -delta
	}
	if delta > 25*time.Millisecond {
		t.Fatalf("metrics auth outcome medians differ by %v: valid=%v invalid=%v (maximum 25ms)", delta, validMedian, invalidMedian)
	}
}

func TestMetricsAuth_AllowUnauthenticatedBypass(t *testing.T) {
	cfg := metricsTestConfig("", "", "")
	cfg.Auth.AllowUnauthenticated = true
	h := MetricsAuth(cfg, "", okHandler())
	req := httptest.NewRequest(http.MethodGet, "/server/metrics", nil)
	req.RemoteAddr = "203.0.113.5:4444"
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Result().StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200 with allow_unauthenticated", w.Result().StatusCode)
	}
}

func TestMetricsServicesAllowUnauthenticatedWhenConfigured(t *testing.T) {
	cfg := metricsTestConfig("ptok", "gtok", "ltok")
	cfg.Auth.AllowUnauthenticated = true
	router := newRecordingRouter()
	RegisterMetricsRoutes(router, cfg, "v1", "ipgaze")
	for _, path := range []string{"/server/metrics/prometheus", "/server/metrics/grafana", "/server/metrics/loki"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.RemoteAddr = "192.0.2.10:4000"
		response := httptest.NewRecorder()
		router.routes[path](response, request)
		if response.Code != http.StatusOK {
			t.Errorf("GET %s without a token returned %d, want 200 when unauthenticated access is enabled", path, response.Code)
		}
	}
	cfg.Auth.AllowUnauthenticated = false
	router = newRecordingRouter()
	RegisterMetricsRoutes(router, cfg, "v1", "ipgaze")
	for _, path := range []string{"/server/metrics/prometheus", "/server/metrics/grafana", "/server/metrics/loki"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		router.routes[path](response, request)
		if response.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without a token returned %d after restoring default auth, want 401", path, response.Code)
		}
	}
}

func TestGrafanaDashboardHandler_ImportableJSON(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/server/metrics/grafana", nil)
	w := httptest.NewRecorder()
	GrafanaDashboardHandler("ipgaze").ServeHTTP(w, req)
	assertMetricsJSONFormatting(t, w.Body.String())

	res := w.Result()
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var doc map[string]any
	if err := json.NewDecoder(res.Body).Decode(&doc); err != nil {
		t.Fatalf("dashboard is not valid JSON: %v", err)
	}
	panels, ok := doc["panels"].([]any)
	if !ok || len(panels) == 0 {
		t.Fatal("dashboard has no panels")
	}
	if schemaVersion, ok := doc["schemaVersion"].(float64); !ok || schemaVersion != 42 {
		t.Errorf("schemaVersion = %v, want 42", doc["schemaVersion"])
	}
	if title, ok := doc["title"].(string); !ok || title != "ipgaze Metrics" {
		t.Errorf("dashboard title = %v, want ipgaze Metrics", doc["title"])
	}
	panelTypes := map[string]bool{}
	for _, rawPanel := range panels {
		panel, ok := rawPanel.(map[string]any)
		if ok {
			panelType, ok := panel["type"].(string)
			if ok {
				panelTypes[panelType] = true
			}
		}
	}
	for _, panelType := range []string{"timeseries", "stat", "gauge"} {
		if !panelTypes[panelType] {
			t.Errorf("dashboard is missing required %q panels", panelType)
		}
	}
	templating, ok := doc["templating"].(map[string]any)
	if !ok {
		t.Fatal("dashboard has no templating block")
	}
	list, ok := templating["list"].([]any)
	if !ok || len(list) == 0 {
		t.Fatal("datasource must be a template variable")
	}
}

func TestLokiDeliveryStatusHandler_ReturnsSafeStatusShape(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/server/metrics/loki", nil)
	w := httptest.NewRecorder()
	LokiDeliveryStatusHandler().ServeHTTP(w, req)
	assertMetricsJSONFormatting(t, w.Body.String())

	var payload map[string]any
	if err := json.NewDecoder(w.Result().Body).Decode(&payload); err != nil {
		t.Fatalf("status payload is not valid JSON: %v", err)
	}
	wantKeys := []string{"enabled", "state", "queue_depth", "last_success_at", "last_failure_code"}
	if len(payload) != len(wantKeys) {
		t.Fatalf("payload keys = %v, want exactly %v", payload, wantKeys)
	}
	for _, key := range wantKeys {
		if _, ok := payload[key]; !ok {
			t.Errorf("payload is missing %q", key)
		}
	}
	if payload["enabled"] != false || payload["state"] != "disabled" || payload["queue_depth"] != float64(0) {
		t.Errorf("disabled payload = %v", payload)
	}
}

func assertMetricsJSONFormatting(t *testing.T, body string) {
	t.Helper()
	withoutFinalNewline := strings.TrimSuffix(body, "\n")
	if withoutFinalNewline == body || strings.HasSuffix(withoutFinalNewline, "\n") {
		t.Fatalf("JSON body must end with exactly one newline")
	}
	if !strings.Contains(body, "\n  ") {
		t.Fatalf("JSON body is not indented with two spaces per level")
	}
}

func TestLokiDeliveryStatusHandlerUsesLiveSinkState(t *testing.T) {
	want := applog.LokiDeliveryStatus{Enabled: true, State: "sending", QueueDepth: 3}
	handler := LokiDeliveryStatusHandler(func() applog.LokiDeliveryStatus { return want })
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/server/metrics/loki", nil))
	var got applog.LokiDeliveryStatus
	if err := json.NewDecoder(w.Result().Body).Decode(&got); err != nil {
		t.Fatalf("status payload is not valid JSON: %v", err)
	}
	if got != want {
		t.Fatalf("status = %+v, want %+v", got, want)
	}
}

// okHandler is the downstream handler used to prove auth let a request through.
func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
}
