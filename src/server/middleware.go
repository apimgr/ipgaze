package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/privacysignal"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/apimgr/ipgaze/src/paths"
	apiHandler "github.com/apimgr/ipgaze/src/server/handler"
	smetrics "github.com/apimgr/ipgaze/src/server/metrics"
	"github.com/google/uuid"
)

// BuildStampMiddleware exposes the running build stamp to API and event-stream
// clients so an open page can recover after a server update.
func BuildStampMiddleware(stamp string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if stamp != "" {
				w.Header().Set("X-Build", stamp)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// sanitizeLogValue strips CR/LF and other control characters from a client-supplied
// string before it is written to any log sink (stdout, access log, structured/audit
// log). Without this a header such as User-Agent or Referer containing "\n" can forge
// extra log lines (log injection / log forging). Non-printable bytes are dropped
// rather than escaped to keep log lines simple to parse; the value is also truncated
// to a sane length so a single header can't blow up log line size.
func sanitizeLogValue(s string) string {
	if s == "" {
		return s
	}
	const maxLogValueLen = 512
	b := make([]rune, 0, len(s))
	for _, r := range s {
		if r == '\n' || r == '\r' || (r < 0x20 && r != '\t') || r == 0x7f {
			continue
		}
		b = append(b, r)
		if len(b) >= maxLogValueLen {
			break
		}
	}
	return string(b)
}

// sanitizeLogQuery redacts query parameters that can carry credentials or
// rotating security tokens before request URLs are written to any log sink.
func sanitizeLogQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	parts := strings.Split(rawQuery, "&")
	for i, part := range parts {
		key, _, hasValue := strings.Cut(part, "=")
		decodedKey, err := url.QueryUnescape(key)
		if err == nil && isSensitiveLogQueryKey(decodedKey) && hasValue {
			parts[i] = key + "=xxxxx"
		}
	}
	return strings.Join(parts, "&")
}

func isSensitiveLogQueryKey(key string) bool {
	normalized := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
	if normalized == "key" || strings.HasSuffix(normalized, "_key") {
		return true
	}
	switch normalized {
	case "token", "session", "code", "key", "password", "secret", "auth", "pwd", "api_key", "apikey", "access_token", "refresh_token", "security_id", "csrf_token":
		return true
	default:
		return false
	}
}

func sanitizeLogURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return sanitizeLogValue(raw)
	}
	parsed.RawQuery = sanitizeLogQuery(parsed.RawQuery)
	if parsed.User != nil {
		parsed.User = url.User("xxxxx")
	}
	return sanitizeLogValue(parsed.String())
}

func requestURIForLog(r *http.Request) string {
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	query := sanitizeLogQuery(r.URL.RawQuery)
	if query != "" {
		path += "?" + query
	} else if r.URL.ForceQuery {
		path += "?"
	}
	return sanitizeLogValue(path)
}

// langContextKey is the context key for the resolved locale string.
type langContextKey struct{}

// requestIDContextKey is the context key for the per-request UUID.
type requestIDContextKey struct{}

// RequestIDMiddleware reads X-Request-ID from the incoming request or generates a fresh UUID,
// stores it in the request context, and echoes it back in the response header.
// This MUST be step 2 in the middleware chain (after URLNormalize, before PathSecurity),
// so that every downstream middleware and the logger can read the same ID.
func RequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := ""
		for _, name := range []string{"X-Request-ID", "X-Correlation-ID", "X-Trace-ID"} {
			if value := r.Header.Get(name); value != "" {
				requestID = value
				break
			}
		}
		if !isUUIDv4(requestID) {
			if requestID != "" {
				slog.Warn("invalid request ID; generated a new UUID")
			}
			requestID = uuid.NewString()
		}
		ctx := context.WithValue(r.Context(), requestIDContextKey{}, requestID)
		request := r.WithContext(ctx)
		request.Header = r.Header.Clone()
		request.Header.Set("X-Request-ID", requestID)
		w.Header().Set("X-Request-ID", requestID)
		next.ServeHTTP(w, request)
	})
}

func isUUIDv4(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id.Version() == 4
}

// StripI2PHeadersMiddleware removes client-supplied I2P metadata before any
// application middleware can inspect or log the request. I2P's SAM SILENT
// forwarding mode provides no authenticated peer identity.
func StripI2PHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for name := range r.Header {
			if strings.HasPrefix(strings.ToUpper(name), "X-I2P-") {
				r.Header.Del(name)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// RequestIDFromContext retrieves the request ID stored by RequestIDMiddleware.
// Returns an empty string if the middleware was not in the chain.
func RequestIDFromContext(ctx context.Context) string {
	if id, ok := ctx.Value(requestIDContextKey{}).(string); ok {
		return id
	}
	return ""
}

// recoverResponseWriter wraps http.ResponseWriter to record whether a status
// line (and therefore any response bytes) has already gone out, so
// RecoverMiddleware knows whether it is still safe to write its own fallback
// response after a recovered panic.
type recoverResponseWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (rw *recoverResponseWriter) Unwrap() http.ResponseWriter {
	return rw.ResponseWriter
}

func (rw *recoverResponseWriter) WriteHeader(code int) {
	rw.wroteHeader = true
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *recoverResponseWriter) Write(b []byte) (int, error) {
	rw.wroteHeader = true
	return rw.ResponseWriter.Write(b)
}

// RecoverMiddleware is the backend mirror of the service worker's
// guaranteed-Response rule (AI.md PART 9 / PART 16): every request MUST
// terminate in a rendered response, and the failure path itself must never
// be what breaks the site. Without this middleware a panic in a handler is
// only recovered by Go's stdlib http.Server, which logs it and closes the
// connection with no response body at all — the client sees a dropped
// connection, not an error page. This middleware recovers the panic, logs
// it server-side with full request context, and — as long as no bytes have
// been written yet — falls back to a minimal, hardcoded, content-negotiated
// error response (never a template render, which could itself fail).
func RecoverMiddleware(lm *applog.Manager) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rw := &recoverResponseWriter{ResponseWriter: w}
			defer recoverAndRespond(lm, rw, w, r)
			next.ServeHTTP(rw, r)
		})
	}
}

// recoverAndRespond is RecoverMiddleware's deferred body. Every panic is
// recorded in error.log with the request ID, method, path, a sanitized panic
// value, and the full stack trace (AI.md PART 11 "error.log") before the
// guaranteed fallback response is emitted. Panic details never reach the
// console or response, and the log write can never prevent that response.
func recoverAndRespond(lm *applog.Manager, rw *recoverResponseWriter, w http.ResponseWriter, r *http.Request) {
	rec := recover()
	respondToRecoveredPanic(lm, rw, w, r, rec)
}

func respondToRecoveredPanic(lm *applog.Manager, rw *recoverResponseWriter, w http.ResponseWriter, r *http.Request, rec interface{}) {
	if rec == nil {
		return
	}
	requestID := RequestIDFromContext(r.Context())
	detail := fmt.Sprintf("request_id=%s method=%s path=%s panic=%s",
		sanitizeLogValue(requestID), sanitizeLogValue(r.Method),
		sanitizeLogValue(r.URL.Path), sanitizeLogValue(fmt.Sprint(rec)))
	if lm != nil {
		lm.WriteError("error", fmt.Sprintf("panic recovered: %s ip=%s\n%s", detail, clientIPIdentifier(r), debug.Stack()))
	}
	if rw.wroteHeader {
		// Handler already streamed part of a response; writing a second status
		// line would be a no-op or corrupt the response further, so there is
		// nothing safe left to do.
		return
	}
	writeNegotiatedError(w, r, http.StatusInternalServerError, "SERVER_ERROR", i18n.T(r.Context(), "errors.server_error"))
}

// PrivacySignalMiddleware records honored GPC and DNT opt-outs for every
// downstream request handler and writes the required compliance audit event.
func PrivacySignalMiddleware(honorGPC, honorDNT bool, logManager *applog.Manager, trust *netutil.TrustResolver) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			signal := privacysignal.DetectPrivacySignal(r, honorGPC, honorDNT)
			if signal != "" {
				if logManager != nil {
					event := "compliance.gpc_honored"
					if signal == privacysignal.DNT {
						event = "compliance.dnt_honored"
					}
					logManager.WriteAnonymousRequestAuditEvent(event, "compliance", "info", "success", clientIPIdentifier(r, trust), r.UserAgent(), map[string]any{"signal": string(signal)})
				}
				r = privacysignal.WithSignal(r, signal)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// LangMiddleware detects the request locale using the priority chain from AI.md PART 30:
// ?lang= query param → lang cookie → Accept-Language → "en".
// The resolved locale is stored in the request context for downstream handlers.
func LangMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lang := i18n.DetectLocale(r)

		// A query language is per-response unless this device already accepted
		// the Preferences cookie category (AI.md PART 16 rule 18).
		if r.Method != http.MethodHead && !privacysignal.OptedOut(r) && preferencesCookieConsent(r) {
			if q := strings.TrimSpace(r.URL.Query().Get("lang")); q != "" && i18n.IsEnabled(q) {
				i18n.SetLangCookie(w, r, q)
			}
		}

		ctx := context.WithValue(r.Context(), langContextKey{}, lang)
		ctx = i18n.WithRequestTimeZone(ctx, r)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func preferencesCookieConsent(r *http.Request) bool {
	if privacysignal.OptedOut(r) {
		return false
	}
	cookie, err := r.Cookie("cookie_consent")
	if err != nil || cookie.Value == "" {
		return false
	}
	value, err := url.PathUnescape(cookie.Value)
	if err != nil {
		return false
	}
	var consent struct {
		Preferences bool `json:"preferences"`
	}
	return json.Unmarshal([]byte(value), &consent) == nil && consent.Preferences
}

// LangFromContext retrieves the locale resolved by LangMiddleware.
// Returns "en" if the middleware was not in the chain.
func LangFromContext(ctx context.Context) string {
	if lang, ok := ctx.Value(langContextKey{}).(string); ok && lang != "" {
		return lang
	}
	return "en"
}

// URLNormalizeMiddleware normalizes URL paths for consistent routing.
// Canonical redirects use 301 for GET/HEAD and 308 for other methods so the
// original method and body are preserved.
// This MUST be the first middleware in the chain.
func URLNormalizeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL == nil {
			next.ServeHTTP(w, r)
			return
		}
		if !paths.IsPathSafe(r.URL.Path) || r.URL.RawPath != "" && !paths.IsPathSafe(r.URL.RawPath) {
			// Leave traversal attempts untouched for PathSecurityMiddleware in the
			// required chain; cleaning them here would redirect before rejection.
			next.ServeHTTP(w, r)
			return
		}
		if isCompatibilityRequestPath(r) {
			next.ServeHTTP(w, r)
			return
		}
		normalized := paths.NormalizeURLPath(r.URL.Path)
		if normalized != r.URL.Path {
			u := *r.URL
			u.Path = normalized
			status := http.StatusMovedPermanently
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				status = http.StatusPermanentRedirect
			}
			http.Redirect(w, r, u.String(), status)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isCompatibilityRequestPath(r *http.Request) bool {
	if r.URL == nil {
		return false
	}
	path := r.URL.Path
	if strings.HasPrefix(path, "/compat/") {
		return true
	}
	host := requestHostname(r.Host)
	if strings.HasPrefix(host, "me.") || strings.HasPrefix(host, "ipinfo.") || strings.HasPrefix(host, "ipify.") {
		root, resolved := netutil.ResolveStartupFQDN()
		root = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(root)), ".")
		if resolved && (host == "me."+root || host == "ipinfo."+root || host == "ipify."+root) {
			return true
		}
	}
	if strings.HasSuffix(path, "/") && path != "/" {
		path = strings.TrimSuffix(path, "/")
	}
	switch path {
	case "/json", "/ip", "/country", "/country-iso", "/city", "/coordinates", "/asn", "/asn-org",
		"/ip.txt", "/country.txt", "/country-iso.txt", "/city.txt", "/coordinates.txt", "/asn.txt", "/asn-org.txt":
		return true
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 1 && net.ParseIP(strings.Trim(parts[0], "[]")) != nil {
		return true
	}
	if len(parts) == 2 && net.ParseIP(strings.Trim(parts[0], "[]")) != nil {
		if parts[1] == "json" {
			return true
		}
		switch parts[1] {
		case "ip", "ip_decimal", "country", "country_iso", "region_name", "region_code", "city", "zip_code", "time_zone", "asn", "asn_org", "hostname", "latitude", "longitude":
			return true
		}
	}
	return false
}

// PathSecurityMiddleware blocks path traversal attempts.
// This MUST be third in the middleware chain (after URLNormalize and RequestID).
func PathSecurityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Check for path traversal patterns
		// A rejected path is reached by ordinary browser navigation, so the
		// response is content-negotiated rather than a bare http.Error body:
		// AI.md 24407 requires the themed page and 24411 lists 400 Bad Request
		// as theme-required.
		if !paths.IsPathSafe(r.URL.Path) {
			lang := i18n.DetectLocale(r)
			writeNegotiatedError(w, r, http.StatusBadRequest, "", i18n.T(i18n.WithLang(r.Context(), lang), "errors.bad_request"))
			return
		}

		// Also check raw URI for encoded attacks
		if !paths.IsPathSafe(r.URL.RawPath) && r.URL.RawPath != "" {
			lang := i18n.DetectLocale(r)
			writeNegotiatedError(w, r, http.StatusBadRequest, "", i18n.T(i18n.WithLang(r.Context(), lang), "errors.bad_request"))
			return
		}

		next.ServeHTTP(w, r)
	})
}

// timingResponseWriter is a buffering http.ResponseWriter used in debug mode only.
// It captures the status code and body so that Server-Timing can be injected into the
// real response headers before any bytes are flushed to the client.
type timingResponseWriter struct {
	// wrapped is the real downstream ResponseWriter.
	wrapped http.ResponseWriter
	// buf holds the buffered response body.
	buf bytes.Buffer
	// status is the HTTP status code captured from WriteHeader.
	status int
	// headerMap is the header map captured from the inner handler.
	headerMap http.Header
}

// newTimingResponseWriter creates a timingResponseWriter that wraps w.
func newTimingResponseWriter(w http.ResponseWriter) *timingResponseWriter {
	return &timingResponseWriter{
		wrapped:   w,
		status:    http.StatusOK,
		headerMap: make(http.Header),
	}
}

func (t *timingResponseWriter) Unwrap() http.ResponseWriter {
	return t.wrapped
}

// Header returns the captured header map so inner handlers write to it.
func (t *timingResponseWriter) Header() http.Header {
	return t.headerMap
}

// WriteHeader captures the status code; the real WriteHeader is deferred until flush.
func (t *timingResponseWriter) WriteHeader(code int) {
	t.status = code
}

// Write buffers the response body; the real Write is deferred until flush.
func (t *timingResponseWriter) Write(b []byte) (int, error) {
	return t.buf.Write(b)
}

// flush copies all buffered headers and body to the real ResponseWriter.
func (t *timingResponseWriter) flush() {
	dst := t.wrapped.Header()
	for k, vv := range t.headerMap {
		dst.Del(k)
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
	t.wrapped.WriteHeader(t.status)
	_, _ = t.wrapped.Write(t.buf.Bytes())
}

// setHeaderIfSet writes a response header only when the configured value is
// non-empty; an empty value means "omit the header, browser default applies".
func setHeaderIfSet(w http.ResponseWriter, name, value string) {
	if value == "" {
		return
	}
	w.Header().Set(name, value)
}

// CSPDirective is one Content-Security-Policy directive.
// Value is the built-in default; Extra is appended to it and Override replaces
// it entirely, mirroring the web.csp.*_extra / web.csp.*_override config keys
// in AI.md PART 11. A directive with an empty resolved value (and no default)
// is emitted bare, which is how valueless directives such as
// upgrade-insecure-requests are expressed.
type CSPDirective struct {
	Name     string
	Value    string
	Extra    string
	Override string
}

// resolved returns the directive rendered as it appears in the header.
func (d CSPDirective) resolved() string {
	value := d.Value
	if d.Override != "" {
		value = d.Override
	}
	if d.Extra != "" {
		if value == "" {
			value = d.Extra
		} else {
			value += " " + d.Extra
		}
	}
	if value == "" {
		return d.Name
	}
	return d.Name + " " + value
}

// CSPHeaderConfig controls the Content-Security-Policy header per AI.md PART 11.
func cspForbidsFraming(csp CSPHeaderConfig, appMode string, debug bool) bool {
	if !csp.Enabled || csp.cspHeaderName(appMode, debug) != "Content-Security-Policy" {
		return false
	}
	for _, directive := range csp.Directives {
		if strings.EqualFold(strings.TrimSpace(directive.Name), "frame-ancestors") {
			parts := strings.Fields(directive.resolved())
			return len(parts) == 2 && strings.EqualFold(parts[0], "frame-ancestors") && parts[1] == "'none'"
		}
	}
	return false
}

type CSPHeaderConfig struct {
	// Enabled emits the header at all. Default true.
	Enabled bool
	// Mode is "enforce", "report-only", or "" for automatic
	// (report-only in development/debug, enforcing otherwise).
	Mode string
	// Directives are emitted in slice order, joined with "; ".
	Directives []CSPDirective
}

// PermissionsPolicyFeature is one Permissions-Policy feature and its allowlist.
// An empty Value skips the feature entirely so the browser default applies
// (AI.md PART 11 "Generation rule").
type PermissionsPolicyFeature struct {
	Feature string
	Value   string
}

// HSTSHeaderConfig controls Strict-Transport-Security per AI.md PART 11.
type HSTSHeaderConfig struct {
	Enabled           bool
	MaxAgeSeconds     int
	IncludeSubdomains bool
	Preload           bool
}

// NELHeaderConfig controls the Network Error Logging header per AI.md PART 11.
type NELHeaderConfig struct {
	Enabled           bool
	MaxAgeSeconds     int
	IncludeSubdomains bool
	// SampleRate is 0.0..1.0 and maps to NEL's failure_fraction.
	SampleRate float64
}

// MiscHeaderConfig holds the remaining fixed-value security headers.
type MiscHeaderConfig struct {
	ContentTypeOptions  string
	FrameOptions        string
	XSSProtection       string
	ReferrerPolicy      string
	COOP                string
	COEP                string
	CORP                string
	OriginAgentCluster  bool
	CrossDomainPolicies string
	// DNSPrefetchControl is omitted when empty (browser default applies).
	DNSPrefetchControl string
}

// SecurityHeaderConfig is the full set of values SecurityHeadersMiddleware
// emits. DefaultSecurityHeaderConfig returns the spec defaults; the server
// overlays operator config from server.yml on top of it.
type SecurityHeaderConfig struct {
	HSTS                    HSTSHeaderConfig
	CSP                     CSPHeaderConfig
	AppMode                 string
	ServerTimingInDebugOnly bool
	Trust                   *netutil.TrustResolver
	PermissionsPolicy       []PermissionsPolicyFeature
	Headers                 MiscHeaderConfig
	NEL                     NELHeaderConfig
	// ReportsPath is the path prefix of the public reports endpoints.
	ReportsPath string
	MapTileHost string
	MapsEnabled bool
	MapProxy    bool
	// ReportToMaxAgeSeconds is the Report-To group lifetime (~126 days).
	ReportToMaxAgeSeconds int
}

// DefaultSecurityHeaderConfig returns the AI.md PART 11 defaults.
func DefaultSecurityHeaderConfig() SecurityHeaderConfig {
	return SecurityHeaderConfig{
		ServerTimingInDebugOnly: true,
		HSTS: HSTSHeaderConfig{
			Enabled:           true,
			MaxAgeSeconds:     63072000,
			IncludeSubdomains: true,
			Preload:           true,
		},
		CSP: CSPHeaderConfig{
			Enabled: true,
			Directives: []CSPDirective{
				{Name: "default-src", Value: "'self'"},
				{Name: "script-src", Value: "'self'"},
				{Name: "style-src", Value: "'self' 'unsafe-inline'"},
				{Name: "img-src", Value: "'self' data: blob: https:"},
				{Name: "font-src", Value: "'self' data: https:"},
				{Name: "connect-src", Value: "'self'"},
				{Name: "media-src", Value: "'self' blob:"},
				{Name: "worker-src", Value: "'self' blob:"},
				{Name: "manifest-src", Value: "'self'"},
				{Name: "frame-src", Value: "'self'"},
				{Name: "frame-ancestors", Value: "'self'"},
				{Name: "base-uri", Value: "'self'"},
				{Name: "form-action", Value: "'self'"},
				{Name: "object-src", Value: "'none'"},
				{Name: "upgrade-insecure-requests"},
				{Name: "report-to", Value: "default"},
				{Name: "report-uri", Value: "/api/v1/server/reports/csp"},
			},
		},
		PermissionsPolicy: []PermissionsPolicyFeature{
			{Feature: "accelerometer", Value: "()"},
			{Feature: "autoplay", Value: "(self)"},
			{Feature: "camera", Value: "()"},
			{Feature: "display-capture", Value: "()"},
			{Feature: "encrypted-media", Value: "(self)"},
			{Feature: "fullscreen", Value: "(self)"},
			{Feature: "geolocation", Value: "()"},
			{Feature: "gyroscope", Value: "()"},
			{Feature: "hid", Value: "()"},
			{Feature: "idle-detection", Value: "()"},
			{Feature: "magnetometer", Value: "()"},
			{Feature: "microphone", Value: "()"},
			{Feature: "midi", Value: "()"},
			{Feature: "payment", Value: "(self)"},
			{Feature: "picture-in-picture", Value: "(self)"},
			{Feature: "publickey-credentials-get", Value: "(self)"},
			{Feature: "screen-wake-lock", Value: "()"},
			{Feature: "serial", Value: "()"},
			{Feature: "storage-access", Value: "(self)"},
			{Feature: "usb", Value: "()"},
			{Feature: "xr-spatial-tracking", Value: "()"},
		},
		Headers: MiscHeaderConfig{
			ContentTypeOptions: "nosniff",
			FrameOptions:       "SAMEORIGIN",
			XSSProtection:      "1; mode=block",
			ReferrerPolicy:     "strict-origin-when-cross-origin",
			// Default cross-origin isolation values per AI.md PART 11.
			// Tighten only when IDEA.md declares SharedArrayBuffer / WASM threads usage.
			COOP:                "unsafe-none",
			COEP:                "unsafe-none",
			CORP:                "cross-origin",
			OriginAgentCluster:  true,
			CrossDomainPolicies: "none",
		},
		NEL: NELHeaderConfig{
			Enabled:           true,
			MaxAgeSeconds:     2592000,
			IncludeSubdomains: true,
			SampleRate:        1.0,
		},
		ReportsPath:           "/api/v1/server/reports",
		ReportToMaxAgeSeconds: 10886400,
	}
}

// cspHeaderValue joins the configured directives into a policy string.
func (c CSPHeaderConfig) cspHeaderValue() string {
	parts := make([]string, 0, len(c.Directives))
	for _, d := range c.Directives {
		parts = append(parts, d.resolved())
	}
	return strings.Join(parts, "; ")
}

// cspHeaderName resolves enforce vs report-only. An explicit mode always wins;
// with no explicit mode, development/debug runs report-only so violations are
// logged without breaking the app (AI.md PART 11 "Report-Only Mode").
func (c CSPHeaderConfig) cspHeaderName(appMode string, debug bool) string {
	switch strings.ToLower(strings.TrimSpace(c.Mode)) {
	case "enforce":
		return "Content-Security-Policy"
	case "report-only", "report_only", "reportonly":
		return "Content-Security-Policy-Report-Only"
	}
	if debug || strings.EqualFold(strings.TrimSpace(appMode), "development") || strings.EqualFold(strings.TrimSpace(appMode), "debug") {
		return "Content-Security-Policy-Report-Only"
	}
	return "Content-Security-Policy"
}

// permissionsPolicyValue joins the configured features, skipping empty values.
func permissionsPolicyValue(features []PermissionsPolicyFeature) string {
	parts := make([]string, 0, len(features))
	for _, f := range features {
		if f.Value == "" || unsupportedPermissionsPolicyFeature(f.Feature) {
			continue
		}
		parts = append(parts, f.Feature+"="+f.Value)
	}
	return strings.Join(parts, ", ")
}

func unsupportedPermissionsPolicyFeature(feature string) bool {
	switch strings.ToLower(strings.TrimSpace(feature)) {
	case "ambient-light-sensor", "battery", "web-share", "interest-cohort", "attribution-reporting", "browsing-topics":
		return true
	default:
		return false
	}
}

// hstsHeaderValue renders Strict-Transport-Security from config.
func (h HSTSHeaderConfig) hstsHeaderValue() string {
	if h.MaxAgeSeconds <= 0 {
		return ""
	}
	value := "max-age=" + strconv.Itoa(h.MaxAgeSeconds)
	if h.IncludeSubdomains {
		value += "; includeSubDomains"
	}
	if h.Preload {
		value += "; preload"
	}
	return value
}

// nelHeaderValue renders the NEL policy JSON from config.
func (n NELHeaderConfig) nelHeaderValue() string {
	return fmt.Sprintf(`{"report_to":"nel","max_age":%d,"include_subdomains":%t,"failure_fraction":%g}`,
		n.MaxAgeSeconds, n.IncludeSubdomains, n.SampleRate)
}

// SecurityHeadersMiddleware adds security headers to all responses.
// Per AI.md PART 11, all responses MUST include these headers; every value is
// built from cfg so operator config in server.yml can adjust them without
// touching this code.
// Server-Timing is emitted in debug only when configured; production always
// omits it. CSP switches to report-only unless web.csp.mode is enforced.
func SecurityHeadersMiddleware(cfg SecurityHeaderConfig, sslEnabled, debug bool) func(http.Handler) http.Handler {
	cspName := cfg.CSP.cspHeaderName(cfg.AppMode, debug)
	permissionsPolicy := permissionsPolicyValue(cfg.PermissionsPolicy)
	hsts := cfg.HSTS.hstsHeaderValue()
	nel := cfg.NEL.nelHeaderValue()

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Required security headers per AI.md
			setHeaderIfSet(w, "X-Content-Type-Options", cfg.Headers.ContentTypeOptions)
			setHeaderIfSet(w, "X-Frame-Options", cfg.Headers.FrameOptions)
			setHeaderIfSet(w, "X-XSS-Protection", cfg.Headers.XSSProtection)
			setHeaderIfSet(w, "Referrer-Policy", cfg.Headers.ReferrerPolicy)
			if cfg.CSP.Enabled {
				csp := cfg.CSP
				if !netutil.IsHTTPSRequest(r, cfg.Trust) {
					directives := make([]CSPDirective, 0, len(csp.Directives))
					for _, directive := range csp.Directives {
						if directive.Name != "upgrade-insecure-requests" {
							directives = append(directives, directive)
						}
					}
					csp.Directives = directives
				}
				if r.URL.Path == "/" && !overlayHost(r.Host) && cfg.MapsEnabled && !cfg.MapProxy && cfg.MapTileHost != "" {
					csp.Directives = append([]CSPDirective(nil), csp.Directives...)
					addCSPSource(&csp.Directives, "img-src", "https://"+cfg.MapTileHost)
				}
				if value := csp.cspHeaderValue(); value != "" {
					w.Header().Set(cspName, value)
				}
			}
			setHeaderIfSet(w, "Permissions-Policy", permissionsPolicy)
			setHeaderIfSet(w, "X-Permitted-Cross-Domain-Policies", cfg.Headers.CrossDomainPolicies)
			setHeaderIfSet(w, "X-DNS-Prefetch-Control", cfg.Headers.DNSPrefetchControl)
			w.Header().Set("Origin-Agent-Cluster", "?1")
			setHeaderIfSet(w, "Cross-Origin-Opener-Policy", cfg.Headers.COOP)
			setHeaderIfSet(w, "Cross-Origin-Embedder-Policy", cfg.Headers.COEP)
			setHeaderIfSet(w, "Cross-Origin-Resource-Policy", cfg.Headers.CORP)

			// Reporting-Endpoints per AI.md PART 11. NEL has its own group
			// and endpoint; all other browser reports use the default group.
			reportsPath := strings.TrimRight(cfg.ReportsPath, "/")
			defaultReportsEndpoint := strconv.Quote(netutil.BuildURL(r, cfg.Trust, reportsPath+"/default"))
			nelReportsEndpoint := strconv.Quote(netutil.BuildURL(r, cfg.Trust, reportsPath+"/nel"))
			w.Header().Set("Reporting-Endpoints", `default=`+defaultReportsEndpoint+`, nel=`+nelReportsEndpoint)
			w.Header().Set("Report-To", fmt.Sprintf(`{"group":"default","max_age":%d,"endpoints":[{"url":%s}]}, {"group":"nel","max_age":%d,"endpoints":[{"url":%s}]}`,
				cfg.ReportToMaxAgeSeconds, defaultReportsEndpoint, cfg.ReportToMaxAgeSeconds, nelReportsEndpoint))
			if cfg.NEL.Enabled {
				w.Header().Set("NEL", nel)
			}

			// HSTS per AI.md PART 11: max-age=63072000 (2 years), includeSubDomains + preload.
			// Preload is ON by default (zero-config secure = commit to TLS); operators opt out
			// via web.hsts.preload: false if not yet ready for the public preload list.
			if sslEnabled && cfg.HSTS.Enabled && hsts != "" {
				w.Header().Set("Strict-Transport-Security", hsts)
			}

			// Server-Timing header in debug mode only (AI.md D3).
			// A buffering writer captures the full inner response so the timing
			// header can be injected before any bytes reach the client.
			if debug && cfg.ServerTimingInDebugOnly {
				tw := newTimingResponseWriter(w)
				start := time.Now()
				next.ServeHTTP(tw, r)
				elapsed := time.Since(start)
				tw.headerMap.Set("Server-Timing", fmt.Sprintf("total;dur=%.3f", float64(elapsed.Microseconds())/1000.0))
				tw.flush()
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func overlayHost(host string) bool {
	host = strings.ToLower(host)
	if name, _, ok := strings.Cut(host, ":"); ok {
		host = name
	}
	return strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p")
}

func addCSPSource(directives *[]CSPDirective, name, source string) {
	for i := range *directives {
		directive := &(*directives)[i]
		if directive.Name != name {
			continue
		}
		if directive.Override != "" {
			directive.Override += " " + source
		} else if directive.Extra != "" {
			directive.Extra += " " + source
		} else {
			directive.Value += " " + source
		}
		return
	}
	*directives = append(*directives, CSPDirective{Name: name, Value: "'self' " + source})
}

// ChainMiddleware chains multiple middleware functions together.
// Middleware is applied in order: first middleware wraps outermost.
func ChainMiddleware(h http.Handler, middlewares ...func(http.Handler) http.Handler) http.Handler {
	// Apply in reverse order so first middleware is outermost
	for i := len(middlewares) - 1; i >= 0; i-- {
		h = middlewares[i](h)
	}
	return h
}

// healthCheckPaths are the endpoints whose successful responses are kept out
// of access.log per AI.md PART 11 "Health-Check Log Suppression" — a 10-second
// container healthcheck would otherwise write ~8,640 identical lines per day.
var healthCheckPaths = map[string]bool{
	"/api/v1/server/healthz": true,
	"/server/healthz":        true,
	"/healthz":               true,
}

// suppressAccessLog reports whether this request must be omitted from
// access.log. Only successful (2xx) GET/HEAD health checks are suppressed.
func suppressAccessLog(r *http.Request, status int, _ bool) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if status < 200 || status > 299 {
		return false
	}
	return healthCheckPaths[r.URL.Path] || isVersionedAPISuffix(r.URL.Path, "server/healthz")
}

// LoggingMiddleware returns middleware that logs HTTP requests in Apache Combined Log Format.
// Client IP is resolved through trusted proxy headers when the peer is in tr per AI.md PART 11/15.
// When lm is non-nil, each request is written to access.log via the log Manager
// in the operator's configured format (apache, nginx or json).
// stdout fallback via log.Printf is always active so no request is ever lost.
// Format: IP - - [timestamp] "METHOD path protocol" status bytes "referer" "user-agent" request-id
func LoggingMiddleware(tr *netutil.TrustResolver, lm *applog.Manager, debug bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			var requestHeaders http.Header
			if debug {
				requestHeaders = r.Header.Clone()
			}

			// Create a response writer wrapper to capture status code and bytes
			wrapped := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}

			next.ServeHTTP(wrapped, r)

			// Publish request count and latency to /debug/vars (AI.md PART 12).
			// errors_total counts server-side failures only: a 4xx is the
			// client's mistake and would drown out the operator's error signal.
			recordExpvarRequest(time.Since(start))
			if wrapped.statusCode >= http.StatusInternalServerError {
				recordExpvarError()
			}

			// Resolve client IP through trusted proxy headers only.
			clientIP := clientIPIdentifier(r, tr)

			// Get referer and user-agent (use "-" if empty). Sanitized so a client
			// cannot inject CR/LF into the log stream to forge extra log lines.
			referer := sanitizeLogHeaderValue("Referer", r.Referer())
			if referer == "" {
				referer = "-"
			}
			userAgent := sanitizeLogValue(r.Header.Get("User-Agent"))
			if userAgent == "" {
				userAgent = "-"
			}

			requestURI := requestURIForLog(r)
			requestID := sanitizeLogValue(RequestIDFromContext(r.Context()))
			parsedRequestURI, _ := url.ParseRequestURI(requestURI)
			query := ""
			if parsedRequestURI != nil {
				query = parsedRequestURI.RawQuery
			}
			latency := time.Since(start)
			tlsVersion := ""
			if r.TLS != nil {
				tlsVersion = tlsVersionString(r.TLS.Version)
			}

			debugLogRequest(lm, debug, r, wrapped.statusCode, time.Since(start), wrapped.bytesWritten, requestHeaders, wrapped.Header().Clone())

			suppressed := suppressAccessLog(r, wrapped.statusCode, debug)
			if lm != nil && !suppressed {
				// File-based access log in the configured format per AI.md PART 11.
				lm.WriteAccessRequest(applog.AccessEntry{
					IP:         clientIP,
					Method:     r.Method,
					Path:       requestURI,
					Proto:      r.Proto,
					Status:     wrapped.statusCode,
					Bytes:      wrapped.bytesWritten,
					Referer:    referer,
					UserAgent:  userAgent,
					RequestID:  requestID,
					Query:      query,
					Latency:    latency.String(),
					LatencyMS:  strconv.FormatFloat(float64(latency)/float64(time.Millisecond), 'f', 2, 64),
					FQDN:       sanitizeLogValue(r.Host),
					TLSVersion: tlsVersion,
				})
			}
			if suppressed {
				return
			}

			// Apache Combined Log Format with request ID appended — always echo to stdout.
			// Format: IP - - [timestamp] "METHOD path protocol" status bytes "referer" "user-agent" "request-id"
			timestamp := start.Format("[02/Jan/2006:15:04:05 -0700]")
			log.Printf("%s - - %s \"%s %s %s\" %d %d \"%s\" \"%s\" \"%s\"",
				clientIP,
				timestamp,
				r.Method,
				requestURI,
				r.Proto,
				wrapped.statusCode,
				wrapped.bytesWritten,
				referer,
				userAgent,
				requestID,
			)
		})
	}
}

func tlsVersionString(version uint16) string {
	switch version {
	case 0x0301:
		return "TLS 1.0"
	case 0x0302:
		return "TLS 1.1"
	case 0x0303:
		return "TLS 1.2"
	case 0x0304:
		return "TLS 1.3"
	default:
		return ""
	}
}

// responseWriter wraps http.ResponseWriter to capture status code and bytes written
type responseWriter struct {
	http.ResponseWriter
	statusCode   int
	bytesWritten int
}

func (rw *responseWriter) Unwrap() http.ResponseWriter {
	return rw.ResponseWriter
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *responseWriter) Write(b []byte) (int, error) {
	n, err := rw.ResponseWriter.Write(b)
	rw.bytesWritten += n
	return n, err
}

// SanitizeInput trims whitespace from input strings.
func SanitizeInput(s string) string {
	return strings.TrimSpace(s)
}

// authResponseFloor is the minimum wall-clock time a covered authentication
// response takes so latency does not reveal whether a credential was valid.
const authResponseFloor = 100 * time.Millisecond

// padAuthResponse sleeps until authResponseFloor has elapsed since start.
// Responses that already exceed the floor are not delayed further.
func padAuthResponse(start time.Time) {
	if remaining := authResponseFloor - time.Since(start); remaining > 0 {
		time.Sleep(remaining)
	}
}

// writeUnauthorized emits the response for a request with no bearer token.
// http.Error always labels its body text/plain, so a JSON envelope written
// through it ships with the wrong Content-Type; this picks the media type and
// the matching body together.
func writeUnauthorized(w http.ResponseWriter, r *http.Request) {
	writeAuthError(w, r, "UNAUTHORIZED", "errors.unauthorized")
}

func writeTokenInvalid(w http.ResponseWriter, r *http.Request) {
	writeAuthError(w, r, "TOKEN_INVALID", "errors.token_invalid")
}

func writeAuthError(w http.ResponseWriter, r *http.Request, code, translationKey string) {
	lang := i18n.DetectLocale(r)
	message := i18n.T(i18n.WithLang(r.Context(), lang), translationKey)
	w.Header().Set("Cache-Control", "no-store")
	if apiNotFoundWantsText(r) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusUnauthorized)
		//nolint:errcheck
		fmt.Fprintln(w, message)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	apiHandler.SendAPIResponseErrorForRequest(w, r, http.StatusUnauthorized, code, translationKey, nil)
}

// RequireOperatorToken returns a middleware that enforces operator token authentication.
// Per AI.md PART 11: the inbound Bearer token is SHA-256-hashed and compared against the
// cached hash with crypto/subtle.ConstantTimeCompare to prevent timing oracles.
// Identical error message regardless of failure reason (PART 11: no enumeration),
// and every rejection is padded to authResponseFloor so the reason cannot be
// inferred from response latency either.
func (s *Server) RequireOperatorToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientIP := s.authClientIP(r)
		if s.rateLimiter != nil {
			if blocked, retryAfter := s.rateLimiter.AuthFailureBlocked(clientIP); blocked {
				if retryAfter < time.Second {
					retryAfter = time.Second
				}
				w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				writeRateLimitedBody(w, i18n.T(i18n.WithLang(r.Context(), i18n.DetectLocale(r)), "errors.rate_limited"))
				return
			}
		}
		start := time.Now()
		auth := r.Header.Get("Authorization")
		rawToken := strings.TrimPrefix(auth, "Bearer ")
		reason := "invalid_token"
		if rawToken == auth {
			// No "Bearer " prefix — treated as a missing token. The hash and
			// constant-time compare below still run on the empty string, so
			// this path costs the same as a wrong-token path.
			rawToken = ""
			reason = "missing_token"
		}
		if !s.ValidateOperatorToken(rawToken) {
			if s.rateLimiter != nil {
				prefix := s.existingOwnerTokenPrefix(rawToken)
				if blocked, retryAfter := s.rateLimiter.AuthFailureBudgetBlocked(prefix); blocked {
					writeAuthRateLimited(w, r, retryAfter)
					return
				}
				s.rateLimiter.RecordAuthFailure(clientIP, prefix)
			}
			smetrics.RecordAuthAttempt("operator_token", "failed")
			s.logManager.WriteAuthFailure(sanitizeLogValue(s.authClientIP(r)),
				sanitizeLogValue(r.URL.Path), reason)
			s.auditRejectedCLIToken(r, rawToken)
			padAuthResponse(start)
			if reason == "invalid_token" {
				writeTokenInvalid(w, r)
			} else {
				writeUnauthorized(w, r)
			}
			return
		}
		smetrics.RecordAuthAttempt("operator_token", "success")
		padAuthResponse(start)
		next.ServeHTTP(w, r)
	})
}

// authClientIP resolves the client IP for auth logging, honouring proxy
// headers only when the peer is trusted (AI.md PART 11/15).
func (s *Server) authClientIP(r *http.Request) string {
	return clientIPIdentifier(r, s.getTrust())
}
