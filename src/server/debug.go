// Package server debug routes — only registered when --debug / DEBUG=true is active.
package server

import (
	"bytes"
	"encoding/json"
	"expvar"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/http/pprof"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/publicjson"
	appmode "github.com/apimgr/ipgaze/src/mode"
	"github.com/apimgr/ipgaze/src/swagger"
	"github.com/go-chi/chi/v5"
)

// respondJSON writes v as indented JSON with the given status code.
func respondJSON(w http.ResponseWriter, r *http.Request, status int, v any) {
	encoded, err := publicjson.Marshal(v, true)
	if err != nil {
		http.Error(w, i18n.T(r.Context(), "errors.server_error"), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

// respondError writes a canonical JSON error response per AI.md PART 9.
// Used only by debug endpoints (registered only when mode.IsDebugEnabled() is true).
func respondError(w http.ResponseWriter, r *http.Request, status int) {
	respondJSON(w, r, status, map[string]interface{}{
		"ok":      false,
		"error":   "DEBUG_ERROR",
		"message": i18n.T(r.Context(), "errors.server_error"),
	})
}

// debugRouteDefinitions returns the debug-only Route values that belong to the
// shared registry. No route exists unless debug mode and its specific feature
// gate are enabled.
func (s *Server) debugRouteDefinitions() []swagger.Route {
	if s.config == nil || !appmode.IsDebugEnabled() {
		return nil
	}
	var routes []swagger.Route
	add := func(method, path, id string, h http.Handler) {
		mountedWhen := "debug flag enabled && server.debug.runtime_endpoints"
		if path == "pprof" || strings.HasPrefix(path, "pprof/") {
			mountedWhen = "debug flag enabled && server.debug.pprof"
		}
		routes = append(routes, swagger.Route{Method: method, Path: "/debug/" + strings.TrimPrefix(path, "/"), OperationID: "debug_" + id, Auth: "operator", Listed: false, Internal: true, Handler: h.ServeHTTP, MountedWhen: mountedWhen})
	}
	if s.config.Server.Debug.Pprof {
		add(http.MethodGet, "pprof", "pprof_index", http.HandlerFunc(pprof.Index))
		add(http.MethodGet, "pprof/cmdline", "pprof_cmdline", http.HandlerFunc(s.handleDebugPprofCmdline))
		add(http.MethodGet, "pprof/profile", "pprof_profile", http.HandlerFunc(pprof.Profile))
		add(http.MethodGet, "pprof/symbol", "pprof_symbol", http.HandlerFunc(pprof.Symbol))
		add(http.MethodPost, "pprof/symbol", "pprof_symbol_lookup", http.HandlerFunc(pprof.Symbol))
		add(http.MethodGet, "pprof/trace", "pprof_trace", http.HandlerFunc(pprof.Trace))
		for _, profile := range []string{"heap", "goroutine", "allocs", "block", "mutex", "threadcreate"} {
			add(http.MethodGet, "pprof/"+profile, "pprof_"+profile, pprof.Handler(profile))
		}
	}
	if s.config.Server.Debug.RuntimeEndpoints {
		add(http.MethodGet, "vars", "vars", http.HandlerFunc(s.handleDebugVars))
		add(http.MethodGet, "error500", "error500", http.HandlerFunc(s.handleDebugError500))
		add(http.MethodGet, "components", "components", http.HandlerFunc(s.handleDebugComponents))
		add(http.MethodGet, "config", "config", http.HandlerFunc(s.handleDebugConfig))
		add(http.MethodGet, "routes", "routes", http.HandlerFunc(s.handleDebugRoutes))
		add(http.MethodGet, "cache", "cache", http.HandlerFunc(s.handleDebugCache))
		add(http.MethodGet, "db", "db", http.HandlerFunc(s.handleDebugDB))
		add(http.MethodGet, "scheduler", "scheduler", http.HandlerFunc(s.handleDebugScheduler))
		add(http.MethodGet, "memory", "memory", http.HandlerFunc(s.handleDebugMemory))
		add(http.MethodGet, "goroutines", "goroutines", http.HandlerFunc(s.handleDebugGoroutines))
	}
	return routes
}

// handleDebugPprofCmdline exposes only the executable name, never arguments
// that may contain credentials or other sensitive values.
func (s *Server) handleDebugPprofCmdline(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/octet-stream")
	if _, err := io.WriteString(w, filepath.Base(os.Args[0])); err != nil {
		slog.Debug("write pprof command name", "error", err)
	}
}

// handleDebugVars preserves expvar metrics while replacing its process
// argument variable with the executable name only.
func (s *Server) handleDebugVars(w http.ResponseWriter, r *http.Request) {
	values := make(map[string]any)
	expvar.Do(func(value expvar.KeyValue) {
		if value.Key == "cmdline" {
			return
		}
		var decoded any
		if err := json.Unmarshal([]byte(value.Value.String()), &decoded); err != nil {
			slog.Warn("skip invalid expvar value", "key", value.Key, "error", err)
			return
		}
		values[value.Key] = decoded
	})
	respondJSON(w, r, http.StatusOK, values)
}

// registerDebugRoutes mounts the Internal values from the shared route list.
func (s *Server) registerDebugRoutes(r chi.Router, routes []swagger.Route) {
	readDeadline, writeDeadline := routeRequestDeadlines(s.config)
	var debugRoutes []swagger.Route
	for _, route := range routes {
		if route.Internal && strings.HasPrefix(route.Path, "/debug/") && route.Handler != nil {
			debugRoutes = append(debugRoutes, route)
		}
	}
	if len(debugRoutes) == 0 {
		return
	}
	r.Route("/debug", func(r chi.Router) {
		r.Use(s.RequireOperatorToken)
		for _, route := range debugRoutes {
			path := strings.TrimPrefix(route.Path, "/debug")
			r.Method(route.Method, path, withRouteDeadline(route, route.Handler, readDeadline, writeDeadline))
		}
	})
}

// handleDebugComponents renders the shared component gallery through the
// same page renderer and chrome as the public server pages.
func (s *Server) handleDebugComponents(w http.ResponseWriter, r *http.Request) {
	if s.PagesHandler == nil || s.PagesHandler.Render == nil {
		writeNegotiatedError(w, r, http.StatusInternalServerError, "", i18n.T(r.Context(), "errors.server_error"))
		return
	}

	data := s.PagesHandler.NewPageData(r)
	theme := strings.TrimSpace(r.URL.Query().Get("theme"))
	switch theme {
	case "dark", "light", "auto":
		data.Theme = theme
	}
	direction := strings.TrimSpace(r.URL.Query().Get("dir"))
	switch direction {
	case "ltr", "rtl":
		data.Dir = direction
	}
	data.RequestPath = "/debug/components"

	if err := s.PagesHandler.Render(w, r, "debug_components.tmpl", data); err != nil {
		writeNegotiatedError(w, r, http.StatusInternalServerError, "", i18n.T(r.Context(), "errors.server_error"))
	}
}

// handleDebugError500 provides a deterministic trigger for the themed 500
// page used by the E2E suite. It remains behind the debug routes and their
// operator-token middleware.
func (s *Server) handleDebugError500(w http.ResponseWriter, r *http.Request) {
	writeNegotiatedError(w, r, http.StatusInternalServerError, "", i18n.T(r.Context(), "errors.server_error"))
}

// handleDebugConfig returns sanitized configuration (sensitive values redacted).
func (s *Server) handleDebugConfig(w http.ResponseWriter, r *http.Request) {
	if s.config == nil {
		respondJSON(w, r, http.StatusOK, map[string]string{"status": "config not loaded"})
		return
	}
	sanitized := s.config.Sanitized()
	respondJSON(w, r, http.StatusOK, sanitized)
}

// handleDebugRoutes returns all registered routes from the chi router.
func (s *Server) handleDebugRoutes(w http.ResponseWriter, r *http.Request) {
	routes := []map[string]string{}

	if s.router != nil {
		walkFunc := func(method string, route string, handler http.Handler, middlewares ...func(http.Handler) http.Handler) error {
			routes = append(routes, map[string]string{
				"method": method,
				"route":  route,
			})
			return nil
		}
		if err := chi.Walk(s.router, walkFunc); err != nil {
			respondError(w, r, http.StatusInternalServerError)
			return
		}
	}

	respondJSON(w, r, http.StatusOK, map[string]any{
		"count":  len(routes),
		"routes": routes,
	})
}

// handleDebugCache returns cache statistics.
func (s *Server) handleDebugCache(w http.ResponseWriter, r *http.Request) {
	if s.CacheHandler != nil {
		s.CacheHandler.CacheStatsHandler(w, r)
		return
	}
	respondJSON(w, r, http.StatusOK, map[string]string{"status": "cache not available"})
}

// handleDebugDB returns database connection pool statistics.
func (s *Server) handleDebugDB(w http.ResponseWriter, r *http.Request) {
	db := s.database()
	if db == nil {
		respondJSON(w, r, http.StatusOK, map[string]string{"status": "database not available"})
		return
	}
	stats := db.Stats()
	respondJSON(w, r, http.StatusOK, map[string]any{
		"open_connections":    stats.OpenConnections,
		"in_use":              stats.InUse,
		"idle":                stats.Idle,
		"wait_count":          stats.WaitCount,
		"wait_duration_ms":    stats.WaitDuration.Milliseconds(),
		"max_idle_closed":     stats.MaxIdleClosed,
		"max_lifetime_closed": stats.MaxLifetimeClosed,
	})
}

// handleDebugScheduler returns scheduler task status.
func (s *Server) handleDebugScheduler(w http.ResponseWriter, r *http.Request) {
	if s.sched == nil {
		respondJSON(w, r, http.StatusOK, map[string]string{"status": "scheduler not available"})
		return
	}
	tasks := s.sched.Status()
	respondJSON(w, r, http.StatusOK, tasks)
}

// handleDebugMemory returns Go runtime memory statistics.
func (s *Server) handleDebugMemory(w http.ResponseWriter, r *http.Request) {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	respondJSON(w, r, http.StatusOK, map[string]any{
		"alloc_mb":       m.Alloc / 1024 / 1024,
		"total_alloc_mb": m.TotalAlloc / 1024 / 1024,
		"sys_mb":         m.Sys / 1024 / 1024,
		"num_gc":         m.NumGC,
		"heap_objects":   m.HeapObjects,
		"goroutines":     runtime.NumGoroutine(),
	})
}

// handleDebugGoroutines returns current goroutine count and full stack traces.
func (s *Server) handleDebugGoroutines(w http.ResponseWriter, r *http.Request) {
	buf := make([]byte, 1024*1024)
	n := runtime.Stack(buf, true)

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf[:n])
}

// bodyCapturingWriter wraps http.ResponseWriter, tee-ing every write into a
// bounded buffer (up to limit bytes) so debugBodyLoggingMiddleware can log a
// preview of the response body per AI.md PART 6 debug.log_bodies.
type bodyCapturingWriter struct {
	http.ResponseWriter
	limit      int64
	captured   bytes.Buffer
	statusCode int
}

func (w *bodyCapturingWriter) WriteHeader(code int) {
	w.statusCode = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *bodyCapturingWriter) Write(b []byte) (int, error) {
	if int64(w.captured.Len()) < w.limit {
		remaining := w.limit - int64(w.captured.Len())
		if remaining > int64(len(b)) {
			w.captured.Write(b)
		} else {
			w.captured.Write(b[:remaining])
		}
	}
	return w.ResponseWriter.Write(b)
}

// debugBodyLoggingMiddleware logs request and response bodies (truncated to
// debug.max_body_log_size) when both --debug/DEBUG=true and
// debug.log_bodies are active per AI.md PART 6. No-op passthrough
// otherwise so normal request handling never pays the buffering cost.
func (s *Server) debugBodyLoggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.config == nil || !appmode.IsDebugEnabled() || !s.config.Server.Debug.LogBodies {
			next.ServeHTTP(w, r)
			return
		}

		limit := s.config.Server.Debug.MaxBodyLogSizeBytes()

		var reqBody []byte
		if r.Body != nil {
			limited := io.LimitReader(r.Body, limit)
			reqBody, _ = io.ReadAll(limited)
			// Restore the body for downstream handlers using the captured
			// bytes plus whatever remains unread on the original body.
			r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(reqBody), r.Body))
		}

		wrapped := &bodyCapturingWriter{ResponseWriter: w, limit: limit, statusCode: http.StatusOK}
		next.ServeHTTP(wrapped, r)

		slog.Debug("http body",
			"method", r.Method,
			"path", r.URL.Path,
			"status", wrapped.statusCode,
			"request_body", sanitizeDebugBody(r.Header.Get("Content-Type"), reqBody),
			"response_body", sanitizeDebugBody(wrapped.Header().Get("Content-Type"), wrapped.captured.Bytes()),
		)
	})
}

func sanitizeDebugBody(contentType string, body []byte) string {
	if len(body) == 0 {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return "[body omitted: unsupported content type]"
	}
	switch {
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
		var value any
		if err := json.Unmarshal(body, &value); err != nil {
			return "[body omitted: invalid JSON]"
		}
		encoded, err := json.Marshal(sanitizeDebugJSON(value))
		if err != nil {
			return "[body omitted: invalid JSON]"
		}
		return sanitizeDebugBodyText(string(encoded))
	case mediaType == "application/x-www-form-urlencoded":
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return "[body omitted: invalid form data]"
		}
		for key, entries := range values {
			if sensitiveDebugBodyKey(key) {
				values[key] = []string{"xxxxx"}
				continue
			}
			for index, entry := range entries {
				entries[index] = sanitizeDebugBodyText(entry)
			}
			values[key] = entries
		}
		return sanitizeDebugBodyText(values.Encode())
	default:
		return "[body omitted: unsupported content type]"
	}
}

func sanitizeDebugJSON(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		for key, entry := range typed {
			if sensitiveDebugBodyKey(key) {
				typed[key] = "xxxxx"
			} else {
				typed[key] = sanitizeDebugJSON(entry)
			}
		}
		return typed
	case []any:
		for index, entry := range typed {
			typed[index] = sanitizeDebugJSON(entry)
		}
		return typed
	case string:
		return sanitizeDebugBodyText(typed)
	default:
		return value
	}
}

func sensitiveDebugBodyKey(key string) bool {
	lower := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
	if lower == "key" || strings.HasSuffix(lower, "_key") {
		return true
	}
	for _, marker := range []string{"token", "password", "passwd", "secret", "apikey", "api_key", "credential", "authorization", "cookie", "session", "encryption_key", "private_key"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

var debugBodyInlineCredential = regexp.MustCompile(`(?i)\b((?:[a-z0-9]+[-_])?key|password|passwd|token|secret|api[-_]?key|authorization|credential|encryption[-_]?key|private[-_]?key)(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&}]+)`)

func sanitizeDebugBodyText(value string) string {
	value = debugBodyInlineCredential.ReplaceAllString(value, "${1}${2}xxxxx")
	lower := strings.ToLower(value)
	for offset := 0; ; {
		index := strings.Index(lower[offset:], "bearer ")
		if index < 0 {
			break
		}
		start := offset + index + len("bearer ")
		end := start
		for end < len(value) && value[end] != ' ' && value[end] != '\t' && value[end] != '\r' && value[end] != '\n' && value[end] != '"' && value[end] != ',' {
			end++
		}
		value = value[:start] + "xxxxx" + value[end:]
		lower = strings.ToLower(value)
		offset = start + len("xxxxx")
	}
	return sanitizeLogValue(value)
}
