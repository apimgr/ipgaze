package server

import (
	"io"
	"log"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/blocklist"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/apimgr/ipgaze/src/swagger"
)

func TestSetConfig(t *testing.T) {
	s := &Server{}
	type myConfig struct{ Name string }
	cfg := myConfig{Name: "test"}
	s.SetConfig(cfg)
	if s.cfg == nil {
		t.Error("expected cfg to be set")
	}
}

func TestReloadRuntimeConfigRebuildsActiveHandler(t *testing.T) {
	srv := testServer()
	stableHandler := srv.Handler()
	previousRouter := reflect.ValueOf(srv.router).Pointer()
	cfg := config.DefaultConfig()
	cfg.Server.BaseURL = "/nested"
	cfg.Server.Token = "reload-token"
	cfg.Server.Pages.Help.MCP = "Reloaded MCP project guidance."
	srv.ReloadRuntimeConfig(cfg, cfg.Server.BaseURL)

	if reflect.ValueOf(srv.router).Pointer() == previousRouter {
		t.Fatal("runtime config reload did not replace the active router")
	}
	if srv.config != cfg || srv.BaseURL != "/nested" {
		t.Errorf("runtime config/base URL = %p/%q, want %p/%q", srv.config, srv.BaseURL, cfg, "/nested")
	}
	if !srv.ValidateOperatorToken("reload-token") {
		t.Fatal("runtime config reload did not refresh the operator token hash")
	}
	if srv.PagesHandler.Config != cfg {
		t.Fatal("runtime config reload did not update public page configuration")
	}
	helpResponse := httptest.NewRecorder()
	srv.PagesHandler.APIV1ServerMCPHelpHandler(helpResponse, httptest.NewRequest("GET", "/api/v1/server/help/mcp", nil))
	if !strings.Contains(helpResponse.Body.String(), "Reloaded MCP project guidance.") {
		t.Error("runtime config reload did not update MCP project help content")
	}
	if stableHandler == nil {
		t.Fatal("Handler returned a nil stable dispatcher")
	}
}

func TestSetMetricsConfig(t *testing.T) {
	s := &Server{}

	t.Run("per-service tokens retained", func(t *testing.T) {
		cfg := config.MetricsConfig{Enabled: true}
		cfg.Auth.Tokens.Prometheus = "ptok"
		cfg.Auth.Tokens.Grafana = "gtok"
		cfg.Auth.Tokens.Loki = "ltok"
		s.SetMetricsConfig(cfg)
		if !s.metricsEnabled {
			t.Error("expected metricsEnabled to be true")
		}
		tokens := s.metricsConfig.Auth.Tokens
		if tokens.Prometheus != "ptok" || tokens.Grafana != "gtok" || tokens.Loki != "ltok" {
			t.Errorf("metricsConfig tokens = %+v, want ptok/gtok/ltok", tokens)
		}
	})

	t.Run("zero loki block gets spec defaults", func(t *testing.T) {
		s2 := &Server{}
		s2.SetMetricsConfig(config.MetricsConfig{Enabled: true})
		if s2.metricsConfig.Loki.MaxEntries != 1000 {
			t.Errorf("Loki.MaxEntries = %d, want 1000", s2.metricsConfig.Loki.MaxEntries)
		}
		if s2.metricsConfig.Loki.MaxAge != "1h" {
			t.Errorf("Loki.MaxAge = %q, want 1h", s2.metricsConfig.Loki.MaxAge)
		}
	})
}

func TestMetricsEndpointsUseInternalRouteRegistryValues(t *testing.T) {
	srv := testServer()
	cfg := config.MetricsConfig{Enabled: true}
	cfg.Auth.Tokens.Prometheus = "prom-token"
	cfg.Auth.Tokens.Grafana = "grafana-token"
	cfg.Auth.Tokens.Loki = "loki-token"
	srv.SetMetricsConfig(cfg)
	srv.Handler()

	want := map[string]bool{
		"/server/metrics":        false,
		"/api/v1/server/metrics": false,
		"/api/metrics":           false,
	}
	for _, route := range srv.RegisteredAPIRoutes() {
		if _, ok := want[route.Path]; !ok {
			continue
		}
		if !route.Internal || route.Listed || route.Handler == nil {
			t.Errorf("metrics route %q is not an unlisted Internal registry value", route.Path)
		}
		want[route.Path] = true
	}
	for path, found := range want {
		if !found {
			t.Errorf("metrics route %q is missing from the runtime registry", path)
		}
	}
	spec := swagger.GenerateSpec(swagger.SwaggerHandlerConfig{RegisteredRoutes: srv.RegisteredAPIRoutes}, "http://localhost", "en")
	if spec.Paths["/api/v1/server/metrics"].Get != nil || spec.Paths["/server/metrics"].Get != nil {
		t.Fatal("Internal metrics route was included in OpenAPI")
	}
	for _, operation := range srv.registeredMCPOperations(httptest.NewRequest("POST", "/mcp", nil)) {
		if operation.route.Internal {
			t.Errorf("Internal metrics route %q appeared in MCP tools", operation.route.Path)
		}
	}
}

func TestSetAllowlist(t *testing.T) {
	s := &Server{}
	al := NewAllowlistLookup(nil)
	s.SetAllowlist(al)
	if s.allowlistLookup == nil {
		t.Error("expected allowlistLookup to be set")
	}
}

func TestSetRateLimiter(t *testing.T) {
	s := &Server{}
	rl := NewRateLimiter(DefaultRateLimitConfig(), netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	defer rl.Stop()
	s.SetRateLimiter(rl)
	if s.rateLimiter == nil {
		t.Error("expected rateLimiter to be set")
	}
}

func TestSetBlocklistLookup(t *testing.T) {
	s := &Server{}
	bl := &blocklist.Lookup{}
	s.SetBlocklistLookup(bl)
	if s.blocklistLookup == nil {
		t.Error("expected blocklistLookup to be set")
	}
}

func TestSetGeoIPCountries(t *testing.T) {
	s := &Server{}
	s.SetGeoIPCountries([]string{"CN", "RU"}, []string{"US", "DE"})
	if len(s.geoipDenyCountries) != 2 {
		t.Errorf("geoipDenyCountries len = %d, want 2", len(s.geoipDenyCountries))
	}
	if len(s.geoipAllowCountries) != 2 {
		t.Errorf("geoipAllowCountries len = %d, want 2", len(s.geoipAllowCountries))
	}
}

func TestNew(t *testing.T) {
	log.SetOutput(io.Discard)
	cache := NewCache(100)
	gr := &testDb{}
	s := NewHTTPServer(gr, cache)
	if s == nil {
		t.Fatal("expected non-nil Server")
	}
	if s.cache != cache {
		t.Error("expected cache to be set")
	}
	if s.gr != gr {
		t.Error("expected geo reader to be set")
	}
	if s.StartTime.IsZero() {
		t.Error("expected StartTime to be set")
	}
}

func TestCacheStats(t *testing.T) {
	c := NewCache(50)
	stats := c.Stats()
	if stats.Capacity != 50 {
		t.Errorf("Capacity = %d, want 50", stats.Capacity)
	}
	if stats.Size != 0 {
		t.Errorf("Size = %d, want 0", stats.Size)
	}
	if stats.Evictions != 0 {
		t.Errorf("Evictions = %d, want 0", stats.Evictions)
	}
}

func TestContextHelpers(t *testing.T) {
	t.Run("LangFromContext default", func(t *testing.T) {
		ts := httptest.NewServer(testServer().Handler())
		out, _, err := httpGet(ts.URL+"/ip", "", "")
		if err != nil {
			t.Fatal(err)
		}
		if out == "" {
			t.Error("expected non-empty response")
		}
	})
}

func TestDebugLogNoop(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	// Should not panic when debug is disabled.
	debugLogRequest(nil, false, r, 200, 0, 0, r.Header.Clone(), nil)
}

func TestDebugLogActive(t *testing.T) {
	r := httptest.NewRequest("GET", "/test", nil)
	// Should not panic when debug is enabled and no log manager is attached.
	debugLogRequest(nil, true, r, 200, 0, 0, r.Header.Clone(), nil)
}

func TestDebugMemoryHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	t.Setenv("DEBUG", "true")
	srv := testServer()
	cfg := &config.AppConfig{Server: config.ServerConfig{Debug: config.DebugConfig{RuntimeEndpoints: true}}}
	srv.SetConfig(cfg)
	srv.SetOperatorToken("debug-token")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	out, status, err := httpGetBearer(ts.URL+"/debug/memory", "application/json", "", "debug-token")
	if err != nil {
		t.Fatal(err)
	}
	if status != 200 {
		t.Errorf("status = %d, want 200", status)
	}
	if len(out) == 0 {
		t.Error("expected non-empty debug memory response")
	}
}
