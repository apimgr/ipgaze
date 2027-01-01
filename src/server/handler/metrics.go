package handler

import (
	"crypto/subtle"
	"log/slog"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/common/publicjson"
	"github.com/apimgr/ipgaze/src/config"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/apimgr/ipgaze/src/server/metrics"
	"github.com/apimgr/ipgaze/src/swagger"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// IsLoopbackRequest returns true when the request's immediate TCP peer is a
// loopback address (127.0.0.0/8 or ::1). Proxy headers are deliberately
// ignored — this is the gate for INTERNAL endpoints (AI.md PART 20 /metrics,
// PART 31.1 /server/tor/*), which must never be reachable through a proxy.
func IsLoopbackRequest(r *http.Request) bool {
	ip, ok := netip.ParseAddr(netutil.GetClientIP(r, false))
	return ok == nil && ip.Unmap().IsLoopback()
}

// MetricsRouter is the subset of the router needed to mount metrics routes.
// chi.Router satisfies it, as does any router with the same Get signature.
type MetricsRouter interface {
	Get(pattern string, h http.HandlerFunc)
}

// MetricsAuth wraps a metrics service handler with the mandatory per-service
// bearer-token check from AI.md PART 20.
// An empty token disables that service: 403 with an empty body.
// The token is read from the Authorization header only — query-string tokens
// are forbidden because they leak into access logs and proxy logs.
func MetricsAuth(cfg config.MetricsConfig, token string, h http.Handler, onRejected ...func(*http.Request, string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		// Escape hatch for firewalled internal networks only; default false.
		if cfg.Auth.AllowUnauthenticated {
			h.ServeHTTP(w, r)
			return
		}
		if token == "" {
			padMetricsAuth(start)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		auth := r.Header.Get("Authorization")
		want := "Bearer " + token
		// Constant-time comparison; never an early exit on the first mismatch.
		if len(auth) != len(want) || subtle.ConstantTimeCompare([]byte(auth), []byte(want)) != 1 {
			if len(onRejected) > 0 && onRejected[0] != nil {
				parts := strings.Fields(auth)
				rejected := ""
				if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
					rejected = parts[1]
				}
				onRejected[0](r, rejected)
			}
			metrics.RecordAuthAttempt("metrics", "failed")
			padMetricsAuth(start)
			// Metrics clients are scrapers, never browsers, so the rejection is
			// the canonical AI.md PART 9 JSON envelope rather than http.Error's
			// bare text/plain body.
			code, key := "UNAUTHORIZED", "errors.unauthorized"
			if strings.TrimSpace(auth) != "" {
				code, key = "TOKEN_INVALID", "errors.token_invalid"
			}
			SendAPIResponseErrorForRequest(w, r, http.StatusUnauthorized, code, key, nil)
			return
		}
		metrics.RecordAuthAttempt("metrics", "success")
		padMetricsAuth(start)
		h.ServeHTTP(w, r)
	})
}

// metricsAuthFloor is the minimum wall time a rejected metrics request takes,
// per AI.md PART 11's requirement that failed auth be padded to at least
// 100ms. Duplicated here rather than shared with the server package's
// equivalent because importing src/server from a handler would cycle.
const metricsAuthFloor = 100 * time.Millisecond

// padMetricsAuth sleeps out the remainder of metricsAuthFloor so a missing
// header, a disabled service, and a wrong token are indistinguishable by
// response time.
func padMetricsAuth(start time.Time) {
	if remaining := metricsAuthFloor - time.Since(start); remaining > 0 {
		time.Sleep(remaining)
	}
}

// RegisterMetricsRoutes mounts the canonical metrics endpoint set of AI.md
// PART 20. Every alias invokes the SAME handler — never a redirect, because
// redirects break Prometheus scrapers. appName is both the metric-name prefix
// used in the Grafana queries and the Loki stream's app label.
func RegisterMetricsRoutes(r MetricsRouter, cfg config.MetricsConfig, apiVersion, appName string, onRejected ...func(*http.Request, string)) {
	var registry swagger.Registry
	for _, route := range MetricsRouteDefinitions(cfg, apiVersion, appName, onRejected...) {
		registry.Add(route)
	}
	for _, route := range registry.Routes() {
		r.Get(route.Path, route.Handler)
	}
}

// MetricsRouteDefinitions returns the Internal route values for every enabled
// metrics alias. The server adds these values to its shared route registry.
func MetricsRouteDefinitions(cfg config.MetricsConfig, apiVersion, appName string, onRejected ...func(*http.Request, string)) []swagger.Route {
	return MetricsRouteDefinitionsWithLokiStatus(cfg, apiVersion, appName, nil, onRejected...)
}

// MetricsRouteDefinitionsWithLokiStatus mounts metrics routes with live local Loki sink state.
func MetricsRouteDefinitionsWithLokiStatus(cfg config.MetricsConfig, apiVersion, appName string, status func() applog.LokiDeliveryStatus, onRejected ...func(*http.Request, string)) []swagger.Route {
	logDisabledMetricsServices(cfg, metrics.DefaultLogBuffer(1000))

	prom := MetricsAuth(cfg, cfg.Auth.Tokens.Prometheus, promhttp.Handler(), onRejected...)
	grafana := MetricsAuth(cfg, cfg.Auth.Tokens.Grafana, GrafanaDashboardHandler(appName), onRejected...)
	loki := MetricsAuth(cfg, cfg.Auth.Tokens.Loki, LokiDeliveryStatusHandler(status), onRejected...)

	var routes []swagger.Route
	auth := "service"
	if cfg.Auth.AllowUnauthenticated {
		auth = "none"
	}
	add := func(prefix, prefixID string) {
		mountedWhen := "metrics.enabled"
		if prefix == "/metrics" {
			mountedWhen += " && metrics.root.enabled"
		}
		// The bare path serves the same handler as the prometheus sub-endpoint.
		for _, endpoint := range []struct {
			path, id string
			handler  http.HandlerFunc
		}{
			{prefix, "PrometheusRoot", prom.ServeHTTP},
			{prefix + "/prometheus", "Prometheus", prom.ServeHTTP},
			{prefix + "/grafana", "Grafana", grafana.ServeHTTP},
			{prefix + "/loki", "Loki", loki.ServeHTTP},
		} {
			operation := "metrics" + prefixID + endpoint.id
			routes = append(routes, swagger.Route{
				Method: http.MethodGet, Path: endpoint.path, OperationID: operation,
				Auth: auth, Listed: false, Internal: true, Handler: endpoint.handler, MountedWhen: mountedWhen,
			})
		}
	}

	add("/server/metrics", "Server")
	add("/api/"+apiVersion+"/server/metrics", "VersionedAPI")
	add("/api/metrics", "API")
	if cfg.Root.Enabled {
		add("/metrics", "Root")
	}
	return routes
}

// logDisabledMetricsServices records, once at startup, which metrics services
// are disabled by an empty token, per AI.md PART 20. The notice goes to the log
// buffer and the structured log, never to the console, and never names a token.
func logDisabledMetricsServices(cfg config.MetricsConfig, buffer *metrics.LogBuffer) {
	if cfg.Auth.AllowUnauthenticated {
		return
	}
	services := map[string]string{
		"prometheus": cfg.Auth.Tokens.Prometheus,
		"grafana":    cfg.Auth.Tokens.Grafana,
		"loki":       cfg.Auth.Tokens.Loki,
	}
	names := make([]string, 0, len(services))
	for name, token := range services {
		if token == "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		buffer.Record("warn", "metrics service disabled: no bearer token configured",
			slog.String("service", name))
	}
}

// LokiDeliveryStatusHandler returns the local delivery state without probing
// the remote Loki service or exposing log data or destination settings.
func LokiDeliveryStatusHandler(status ...func() applog.LokiDeliveryStatus) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload := applog.LokiDeliveryStatus{State: "disabled"}
		if len(status) > 0 && status[0] != nil {
			payload = status[0]()
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if err := writeFormattedJSON(w, payload); err != nil {
			slog.Debug("metrics Loki status response write failed", "error", err)
		}
	})
}

// GrafanaDashboardHandler serves a complete, importable Grafana dashboard
// covering every metric category required by AI.md PART 20. The datasource is
// a template variable so the dashboard imports against any Prometheus source.
func GrafanaDashboardHandler(appName string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if err := writeFormattedJSON(w, grafanaDashboard(appName)); err != nil {
			slog.Debug("metrics Grafana dashboard response write failed", "error", err)
		}
	})
}

func writeFormattedJSON(w http.ResponseWriter, value any) error {
	data, err := publicjson.Marshal(value, false)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// grafanaDatasource points a panel at the dashboard's datasource variable.
type grafanaDatasource struct {
	Type string `json:"type"`
	UID  string `json:"uid"`
}

// grafanaGridPos is a panel's position on the dashboard grid.
type grafanaGridPos struct {
	H int `json:"h"`
	W int `json:"w"`
	X int `json:"x"`
	Y int `json:"y"`
}

// grafanaTarget is one PromQL query inside a panel.
type grafanaTarget struct {
	Expr         string `json:"expr"`
	LegendFormat string `json:"legendFormat"`
	RefID        string `json:"refId"`
}

// grafanaFieldDefaults holds the default field options for a panel.
type grafanaFieldDefaults struct {
	Unit string `json:"unit"`
}

// grafanaFieldConfig carries the panel's unit so axes render correctly.
type grafanaFieldConfig struct {
	Defaults grafanaFieldDefaults `json:"defaults"`
}

// grafanaPanel describes one Grafana time-series panel.
type grafanaPanel struct {
	Type       string             `json:"type"`
	Title      string             `json:"title"`
	ID         int                `json:"id"`
	Datasource grafanaDatasource  `json:"datasource"`
	GridPos    grafanaGridPos     `json:"gridPos"`
	Targets    []grafanaTarget    `json:"targets"`
	FieldCfg   grafanaFieldConfig `json:"fieldConfig"`
}

// grafanaTemplateVar is a dashboard template variable.
type grafanaTemplateVar struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	Type  string `json:"type"`
	Query string `json:"query"`
}

// grafanaTemplating holds the dashboard's variable list.
type grafanaTemplating struct {
	List []grafanaTemplateVar `json:"list"`
}

// grafanaTimeRange is the dashboard's default time window.
type grafanaTimeRange struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// grafanaDashboardDoc is a complete importable Grafana dashboard definition.
type grafanaDashboardDoc struct {
	Title         string              `json:"title"`
	UID           string              `json:"uid"`
	SchemaVersion int                 `json:"schemaVersion"`
	Version       int                 `json:"version"`
	Editable      bool                `json:"editable"`
	Refresh       string              `json:"refresh"`
	Tags          []string            `json:"tags"`
	Time          grafanaTimeRange    `json:"time"`
	Templating    grafanaTemplating   `json:"templating"`
	Panels        []grafanaPanel      `json:"panels"`
	Annotations   map[string][]any    `json:"annotations"`
	Links         []map[string]string `json:"links"`
}

// grafanaPanelSpec is the compact description each full panel is built from.
type grafanaPanelSpec struct {
	title  string
	typeID string
	expr   string
	legend string
	unit   string
}

// grafanaPanelSpecs lists at least one panel per metric category required by
// PART 20: HTTP, database, cache, scheduler, system, and business.
func grafanaPanelSpecs(prefix string) []grafanaPanelSpec {
	return []grafanaPanelSpec{
		{"Application Info", "stat", prefix + "_app_info", "{{version}}", "short"},
		{"Application Start", "stat", prefix + "_app_start_timestamp", "start", "dateTimeAsIso"},
		{"HTTP Request Rate", "timeseries", "sum(rate(" + prefix + "_http_requests_total[5m])) by (status)", "{{status}}", "reqps"},
		{"HTTP Request Duration (p95)", "timeseries", "histogram_quantile(0.95, sum(rate(" + prefix + "_http_request_duration_seconds_bucket[5m])) by (le, path))", "{{path}}", "s"},
		{"HTTP Request Size", "timeseries", "sum(rate(" + prefix + "_http_request_size_bytes_sum[5m]))", "request bytes/s", "Bps"},
		{"HTTP Response Size", "timeseries", "sum(rate(" + prefix + "_http_response_size_bytes_sum[5m]))", "response bytes/s", "Bps"},
		{"HTTP Active Requests", "timeseries", prefix + "_http_active_requests", "active", "short"},
		{"Database Queries", "timeseries", "sum(rate(" + prefix + "_db_queries_total[5m])) by (operation)", "{{operation}}", "ops"},
		{"Database Query Duration (p95)", "timeseries", "histogram_quantile(0.95, sum(rate(" + prefix + "_db_query_duration_seconds_bucket[5m])) by (le, operation))", "{{operation}}", "s"},
		{"Database Connections Open", "stat", prefix + "_db_connections_open", "open connections", "short"},
		{"Database Connections In Use", "stat", prefix + "_db_connections_in_use", "in use", "short"},
		{"Database Errors", "timeseries", "sum(rate(" + prefix + "_db_errors_total[5m])) by (operation, error_type)", "{{operation}} {{error_type}}", "ops"},
		{"SQLite Busy Retries", "timeseries", prefix + "_db_busy_total", "retries", "short"},
		{"SQLite Write Wait (p95)", "timeseries", "histogram_quantile(0.95, sum(rate(" + prefix + "_db_write_wait_seconds_bucket[5m])) by (le))", "write wait", "s"},
		{"Cache Hit Ratio", "gauge", "sum(rate(" + prefix + "_cache_hits_total[5m])) / clamp_min(sum(rate(" + prefix + "_cache_hits_total[5m])) + sum(rate(" + prefix + "_cache_misses_total[5m])), 1)", "hit ratio", "percentunit"},
		{"Cache Evictions", "timeseries", "sum(rate(" + prefix + "_cache_evictions_total[5m])) by (cache)", "{{cache}}", "ops"},
		{"Cache Size", "timeseries", prefix + "_cache_size", "{{cache}}", "short"},
		{"Cache Bytes", "timeseries", prefix + "_cache_bytes", "{{cache}}", "bytes"},
		{"Scheduler Task Runs", "timeseries", "sum(rate(" + prefix + "_scheduler_tasks_total[5m])) by (task)", "{{task}}", "ops"},
		{"Scheduler Task Failures", "timeseries", "sum(rate(" + prefix + "_scheduler_tasks_total{status=\"error\"}[5m])) by (task)", "{{task}}", "ops"},
		{"Scheduler Task Duration (p95)", "timeseries", "histogram_quantile(0.95, sum(rate(" + prefix + "_scheduler_task_duration_seconds_bucket[5m])) by (le, task))", "{{task}}", "s"},
		{"Scheduler Tasks Running", "timeseries", prefix + "_scheduler_tasks_running", "{{task}}", "short"},
		{"Scheduler Last Run", "timeseries", prefix + "_scheduler_last_run_timestamp", "{{task}}", "dateTimeAsIso"},
		{"Rate Limited Requests", "timeseries", "sum(rate(" + prefix + "_ratelimit_requests_total[5m])) by (limit, status)", "{{limit}} {{status}}", "reqps"},
		{"Rate Limited Blocks", "timeseries", "sum(rate(" + prefix + "_ratelimit_blocked_total[5m])) by (limit)", "{{limit}}", "reqps"},
		{"System CPU Usage", "gauge", prefix + "_system_cpu_usage_percent", "cpu", "percent"},
		{"System Memory Usage", "gauge", prefix + "_system_memory_usage_percent", "memory", "percent"},
		{"System Memory Used", "gauge", prefix + "_system_memory_used_bytes", "memory used", "bytes"},
		{"System Memory Total", "gauge", prefix + "_system_memory_total_bytes", "memory total", "bytes"},
		{"System Disk Usage", "gauge", prefix + "_system_disk_usage_percent", "{{path}}", "percent"},
		{"System Disk Used", "gauge", prefix + "_system_disk_used_bytes", "{{path}}", "bytes"},
		{"System Disk Total", "gauge", prefix + "_system_disk_total_bytes", "{{path}}", "bytes"},
		{"Goroutines", "timeseries", prefix + "_go_goroutines", "goroutines", "short"},
		{"Go Heap Allocation", "timeseries", prefix + "_go_mem_alloc_bytes", "heap", "bytes"},
		{"Go System Memory", "timeseries", prefix + "_go_mem_sys_bytes", "system", "bytes"},
		{"Go Garbage Collection Runs", "timeseries", prefix + "_go_gc_runs_total", "runs", "short"},
		{"Go Garbage Collection Pause", "timeseries", prefix + "_go_gc_pause_total_seconds", "pause", "s"},
		{"Application Uptime", "stat", prefix + "_app_uptime_seconds", "uptime", "s"},
		{"Owner Tokens Active", "timeseries", prefix + "_owner_tokens_active", "{{kind}}", "short"},
		{"Authentication Attempts", "timeseries", "sum(rate(" + prefix + "_auth_attempts_total[5m])) by (method, status)", "{{method}} {{status}}", "ops"},
		{"Tor Enabled", "stat", prefix + "_tor_enabled", "enabled", "short"},
		{"Tor Running", "stat", prefix + "_tor_running", "running", "short"},
		{"Tor Circuit Established", "stat", prefix + "_tor_circuit_established", "established", "short"},
		{"Tor Requests", "timeseries", "sum(rate(" + prefix + "_tor_requests_total[5m]))", "requests/s", "reqps"},
		{"API Calls", "timeseries", "sum(rate(" + prefix + "_http_requests_total{path=~\"/api/.*\"}[5m]))", "api calls/s", "reqps"},
	}
}

// grafanaDashboard builds the dashboard document served by the grafana service.
func grafanaDashboard(appName string) grafanaDashboardDoc {
	ds := grafanaDatasource{Type: "prometheus", UID: "${datasource}"}
	specs := grafanaPanelSpecs(appName)
	panels := make([]grafanaPanel, 0, len(specs))
	for i, spec := range specs {
		panels = append(panels, grafanaPanel{
			Type:       spec.typeID,
			Title:      spec.title,
			ID:         i + 1,
			Datasource: ds,
			GridPos:    grafanaGridPos{H: 8, W: 12, X: (i % 2) * 12, Y: (i / 2) * 8},
			Targets: []grafanaTarget{{
				Expr:         spec.expr,
				LegendFormat: spec.legend,
				RefID:        "A",
			}},
			FieldCfg: grafanaFieldConfig{Defaults: grafanaFieldDefaults{Unit: spec.unit}},
		})
	}
	return grafanaDashboardDoc{
		Title:         appName + " Metrics",
		UID:           appName + "-overview",
		SchemaVersion: 42,
		Version:       1,
		Editable:      true,
		Refresh:       "30s",
		Tags:          []string{appName, "prometheus"},
		Time:          grafanaTimeRange{From: "now-6h", To: "now"},
		Templating: grafanaTemplating{List: []grafanaTemplateVar{{
			Name:  "datasource",
			Label: "Datasource",
			Type:  "datasource",
			Query: "prometheus",
		}}},
		Panels:      panels,
		Annotations: map[string][]any{"list": {}},
		Links:       []map[string]string{},
	}
}
