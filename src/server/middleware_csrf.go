package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/common/i18n"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/server/handler"
)

// CSRFConfig holds CSRF middleware configuration per AI.md PART 16.
type CSRFConfig struct {
	// Enabled controls whether CSRF protection is active. Default: true.
	Enabled bool
	// CookieName is the project-scoped CSRF cookie name.
	CookieName string
	// HeaderName is the header used for AJAX requests. Default: "X-CSRF-Token".
	HeaderName string
	// FormField is the hidden form field name. Default: "csrf_token".
	FormField string
	// Secure sets the Secure flag on the cookie. Default: auto (true if HTTPS).
	Secure *bool
	// SameSite sets the SameSite attribute. Default: Lax.
	SameSite http.SameSite
	// ExemptPaths is a list of path patterns exempt from CSRF validation.
	// Supports glob patterns (e.g., /api/v1/webhooks/*).
	ExemptPaths []string
	// Secret is the persistent 32-byte HMAC key from app_secrets.
	Secret []byte
	// SecFetchValidation enables the independent Fetch Metadata defense layer.
	SecFetchValidation bool
	// FrameAncestorsNone indicates the enforced CSP forbids all embedding.
	FrameAncestorsNone bool
	// IsCompatibilityRequest identifies routes exempt from browser-only checks.
	IsCompatibilityRequest func(*http.Request) bool
	// OwnerCookieName binds tokens to the current owner-token cookie.
	OwnerCookieName string
}

// DefaultCSRFConfig returns the default CSRF configuration per AI.md.
func DefaultCSRFConfig() CSRFConfig {
	return CSRFConfig{
		Enabled:            true,
		CookieName:         handler.CSRFCookieName,
		HeaderName:         "X-CSRF-Token",
		FormField:          "csrf_token",
		Secure:             nil,
		SameSite:           http.SameSiteLaxMode,
		OwnerCookieName:    handler.OwnerTokenCookieName,
		SecFetchValidation: true,
		ExemptPaths: []string{
			// Webhook callbacks — third-party services send these without browser context.
			"/api/v1/webhooks/*",
			// Browser report-to endpoints — browsers send CSP/NEL/Deprecation reports
			// without CSRF tokens; these are machine-initiated, not user-form submissions.
			"/api/v1/server/reports/*",
			// Debug endpoints — only exposed in debug mode, not user-facing browser forms.
			"/debug/*",
			// Cookie consent — public endpoint, no session to protect; sets only a
			// non-sensitive preference cookie. Cross-site forging this has no impact.
			"/server/consent",
			// Announcement dismiss — public endpoint, sets only a non-sensitive preference
			// cookie. Cross-site forging this has no impact.
			"/server/announcements/dismiss",
		},
	}
}

// csrfContextKey is the context key for the CSRF token.
type csrfContextKey struct{}

// CSRFMiddleware implements double-submit cookie CSRF protection per AI.md PART 16.
//
// CSRF protects cookie-authenticated browser forms from cross-site forgery.
// It does NOT apply to:
//   - Bearer/API-token requests (Authorization header present)
//   - Public endpoints (no auth required)
//   - Read-only methods (GET, HEAD, OPTIONS)
//   - WebSocket upgrade requests
//   - Endpoints in the explicit exempt_paths list
//
// There is deliberately NO Origin-based bypass (AI.md PART 16): Origin/Referer
// can be absent or spoofed by non-browser clients, so every mutating browser
// request must present the double-submit token regardless of same-origin status.
func CSRFMiddleware(cfg CSRFConfig, sslEnabled bool, lm *applog.Manager) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if cfg.SecFetchValidation && !isCSRFBackendPath(r.URL.Path) &&
				(cfg.IsCompatibilityRequest == nil || !cfg.IsCompatibilityRequest(r)) {
				method := strings.ToUpper(r.Method)
				stateChanging := method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete
				if stateChanging && !hasBearerAuth(r) && !isExemptPath(r.URL.Path, cfg.ExemptPaths) &&
					strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
					csrfError(w, r, lm, "sec_fetch_site_cross_site", time.Now())
					return
				}
				destination := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")))
				if cfg.FrameAncestorsNone && !isCSRFBackendPath(r.URL.Path) &&
					(destination == "iframe" || destination == "frame") {
					csrfError(w, r, lm, "sec_fetch_dest_frame", time.Now())
					return
				}
			}

			// Skip CSRF token validation when it is disabled. Fetch Metadata
			// validation above remains an independent defense layer.
			if !cfg.Enabled {
				next.ServeHTTP(w, r)
				return
			}

			// Backend APIs never issue or validate CSRF tokens. Keep these
			// routes outside CSRF handling even for safe requests so API clients
			// never receive the browser-only cookie.
			if isCSRFBackendPath(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}

			// Determine secure flag based on protocol if auto
			secure := sslEnabled
			if cfg.Secure != nil {
				secure = *cfg.Secure
			}

			// Bypass: WebSocket upgrade requests
			if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				next.ServeHTTP(w, r)
				return
			}

			// Bypass: Safe methods (GET, HEAD, OPTIONS) per RFC 9110
			method := strings.ToUpper(r.Method)
			if method == http.MethodHead {
				ctx := withCSRFToken(r.Context(), "")
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			if method == http.MethodGet || method == http.MethodOptions {
				// Still set/refresh the token cookie for subsequent form submissions,
				// and store the token in the request context so a page rendered on
				// THIS same response (GetCSRFToken -> NewPageData -> nav/contact/
				// privacy templates) can embed a valid hidden csrf_token field even
				// on a visitor's very first request — the Set-Cookie header on this
				// response hasn't round-tripped to the browser yet, so r.Cookie()
				// alone would find nothing and every first-visit form would submit
				// with an empty token and fail validation.
				token, err := ensureCSRFCookie(w, r, cfg, secure)
				if err != nil {
					// Safe routes, including health, remain readable when the
					// signing secret is temporarily unavailable. The empty context
					// value keeps an old or invalid cookie out of rendered forms;
					// state-changing frontend requests still fail closed below.
					ctx := withCSRFToken(r.Context(), "")
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
				ctx := withCSRFToken(r.Context(), token)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}

			// Bypass: Bearer or API token auth (not cookie-based)
			if hasBearerAuth(r) {
				next.ServeHTTP(w, r)
				return
			}

			// Bypass: Exempt paths (webhooks, callbacks, etc.)
			if isExemptPath(r.URL.Path, cfg.ExemptPaths) {
				next.ServeHTTP(w, r)
				return
			}

			// No Origin-based bypass per AI.md PART 16 "CSRF Protection": Origin/Referer
			// can be absent or spoofed by non-browser clients, so a same-origin Origin
			// header never skips token validation — every mutating browser request
			// presents the double-submit token.

			// For state-changing methods with cookie-based auth: validate CSRF token.
			// start anchors the failed-rejection timing floor below so a missing
			// token and a mismatched token take the same observable time.
			start := time.Now()

			// Get token from cookie
			cookieToken := ""
			if cookie, err := r.Cookie(cfg.CookieName); err == nil {
				cookieToken = cookie.Value
			}

			// Get token from header or form
			submittedToken := strings.TrimSpace(r.Header.Get(cfg.HeaderName))
			if submittedToken == "" {
				// Try form field (ParseForm is idempotent)
				if err := r.ParseForm(); err == nil {
					submittedToken = strings.TrimSpace(r.FormValue(cfg.FormField))
				}
			}

			// Validate: both must be present and match
			if cookieToken == "" || submittedToken == "" {
				csrfError(w, r, lm, "missing_token", start)
				return
			}

			// Both encoded tokens are checked in constant time, then their
			// signatures are checked against the current owner-cookie context.
			if subtle.ConstantTimeCompare([]byte(cookieToken), []byte(submittedToken)) != 1 ||
				!validCSRFCookie(cookieToken, cfg.Secret, ownerCookieValue(r, cfg)) {
				csrfError(w, r, lm, "token_mismatch", start)
				return
			}

			// Keep the signed token stable across ordinary submissions so open
			// forms do not invalidate each other. A changed owner-cookie binding
			// causes the next safe request to mint a replacement.
			ctx := withCSRFToken(r.Context(), cookieToken)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func isCSRFBackendPath(requestPath string) bool {
	return strings.Contains(requestPath, "/api/") || strings.HasSuffix(requestPath, "/mcp") || strings.HasSuffix(requestPath, "/server/mcp")
}

// ensureCSRFCookie sets a CSRF cookie if one doesn't exist, and returns the
// token now in effect (the pre-existing cookie's value, or the freshly
// generated one) so the caller can expose it via request context for
// same-response template rendering.
func ensureCSRFCookie(w http.ResponseWriter, r *http.Request, cfg CSRFConfig, secure bool) (string, error) {
	if cookie, err := r.Cookie(cfg.CookieName); err == nil && validCSRFCookie(cookie.Value, cfg.Secret, ownerCookieValue(r, cfg)) {
		setCSRFCookieWithToken(w, cfg, secure, cookie.Value)
		return cookie.Value, nil
	}
	token, err := generateCSRFToken(cfg.Secret, ownerCookieValue(r, cfg))
	if err != nil {
		return "", err
	}
	setCSRFCookieWithToken(w, cfg, secure, token)
	return token, nil
}

// setCSRFCookieWithToken sets a specific token value as the CSRF cookie.
func setCSRFCookieWithToken(w http.ResponseWriter, cfg CSRFConfig, secure bool, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     cfg.CookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   30 * 24 * 60 * 60,
		Secure:   secure,
		HttpOnly: false,
		SameSite: cfg.SameSite,
	})
}

// withCSRFToken stores the current CSRF token in the request context.
func withCSRFToken(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, csrfContextKey{}, token)
}

// generateCSRFToken creates a cryptographically random token.
func generateCSRFToken(secret []byte, ownerToken string) (string, error) {
	if len(secret) != sha256.Size {
		return "", errors.New("csrf: signing secret is unavailable")
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return "", errors.New("csrf: secure random source failed")
	}
	token := make([]byte, 0, 64)
	token = append(token, nonce...)
	signature, err := csrfMAC(secret, ownerToken, nonce)
	if err != nil {
		return "", err
	}
	token = append(token, signature...)
	return base64.RawURLEncoding.EncodeToString(token), nil
}

func validCSRFCookie(token string, secret []byte, ownerToken string) bool {
	if len(secret) != sha256.Size || len(token) != 86 {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(decoded) != 64 || base64.RawURLEncoding.EncodeToString(decoded) != token {
		return false
	}
	expected, err := csrfMAC(secret, ownerToken, decoded[:32])
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(decoded[32:], expected) == 1
}

func csrfMAC(secret []byte, ownerToken string, nonce []byte) ([]byte, error) {
	mac := hmac.New(sha256.New, secret)
	if _, err := mac.Write([]byte("csrf-v1\x00")); err != nil {
		return nil, err
	}
	if err := writeLengthPrefixed(mac, []byte(ownerToken)); err != nil {
		return nil, err
	}
	if err := writeLengthPrefixed(mac, nonce); err != nil {
		return nil, err
	}
	return mac.Sum(nil), nil
}

func writeLengthPrefixed(mac hash.Hash, value []byte) error {
	if uint64(len(value)) > uint64(^uint32(0)) {
		return errors.New("csrf: HMAC field exceeds maximum length")
	}
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	if _, err := mac.Write(length[:]); err != nil {
		return err
	}
	if _, err := mac.Write(value); err != nil {
		return err
	}
	return nil
}

func ownerCookieValue(r *http.Request, cfg CSRFConfig) string {
	name := cfg.OwnerCookieName
	if name == "" {
		name = handler.OwnerTokenCookieName
	}
	if cookie, err := r.Cookie(name); err == nil {
		return cookie.Value
	}
	return ""
}

// hasBearerAuth checks if the request uses Bearer token or API token auth.
func hasBearerAuth(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		return true
	}
	if r.Header.Get("X-API-Token") != "" {
		return true
	}
	return false
}

// isExemptPath checks if the request path matches any exempt pattern.
func isExemptPath(requestPath string, exemptPaths []string) bool {
	for _, pattern := range exemptPaths {
		if matchPath(pattern, requestPath) {
			return true
		}
	}
	return false
}

// matchPath performs glob-style path matching.
// Supports * for single segment and ** for multiple segments.
func matchPath(pattern, requestPath string) bool {
	// Normalize paths
	pattern = path.Clean("/" + pattern)
	requestPath = path.Clean("/" + requestPath)

	// Exact match
	if pattern == requestPath {
		return true
	}

	// Simple wildcard at end: /api/v1/webhooks/*
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "/*")
		if strings.HasPrefix(requestPath, prefix+"/") {
			return true
		}
	}

	// Double wildcard: /api/**/webhooks
	if strings.Contains(pattern, "/**") {
		parts := strings.Split(pattern, "/**")
		if len(parts) == 2 {
			if strings.HasPrefix(requestPath, parts[0]) && strings.HasSuffix(requestPath, parts[1]) {
				return true
			}
		}
	}

	return false
}

// csrfError returns a 403 Forbidden with the canonical error body per AI.md PART 14.
// start is when token validation began; the response is padded to the shared
// failed-auth floor so the reason for rejection is not observable as latency.
func csrfError(w http.ResponseWriter, r *http.Request, lm *applog.Manager, reason string, start time.Time) {
	lang := i18n.DetectLocale(r)

	// Log to audit.log as security.csrf_failure per AI.md PART 11/16, with
	// IP, endpoint, and reason as structured details. WriteAuditEvent is a
	// documented no-op on a nil manager (e.g. in unit tests).
	// Trust-resolved IP only. Reading X-Forwarded-For unconditionally would let
	// any client forge the address written to security.log, which fail2ban acts
	// on — turning a log line into a remote ban primitive (AI.md PART 12
	// "Trusted Proxies").
	clientIP := ""
	if ip := extractIP(r); ip != nil {
		clientIP = ip.String()
	}
	lm.WriteAnonymousRequestAuditEvent("security.csrf_failure", "security", "warn", "failure", clientIP, r.UserAgent(), map[string]any{
		"endpoint": r.URL.Path,
		"reason":   reason,
	})

	// Fail2ban-consumable record of the rejection (AI.md PART 11).
	lm.WriteSecurity("CSRF validation failed", sanitizeLogValue(clientIP))

	padAuthResponse(start)

	msg := i18n.T(i18n.WithLang(r.Context(), lang), "errors.csrf_failed")
	if msg == "" || msg == "errors.csrf_failed" {
		msg = "CSRF token validation failed"
	}

	// A CSRF rejection is overwhelmingly a browser form POST, so it must render
	// the themed 403 page, not a raw JSON body: AI.md 24407 "ALL error pages
	// MUST use the site theme system. No plain/unstyled error pages." and 24413
	// lists 403 Forbidden as theme-required. writeNegotiatedError keeps the
	// canonical {"ok":false,"error":"CSRF_FAILED","message":"..."} envelope for
	// API/JSON clients while giving browsers the themed page. The explicit code
	// is required because AI.md PART 9's table maps 403 to both FORBIDDEN and
	// CSRF_FAILED, and this path is the latter.
	writeNegotiatedError(w, r, http.StatusForbidden, "CSRF_FAILED", msg)
}

// GetCSRFToken returns the current CSRF token for use in templates and responses.
// Reads from the request context first (set by CSRFMiddleware after validation),
// then falls back to the cookie value for unauthenticated/GET requests.
func GetCSRFToken(r *http.Request, cookieName string) string {
	if t, ok := r.Context().Value(csrfContextKey{}).(string); ok {
		return t
	}
	if cookieName == "" {
		cookieName = handler.CSRFCookieName
	}
	if cookie, err := r.Cookie(cookieName); err == nil {
		return cookie.Value
	}
	return ""
}
