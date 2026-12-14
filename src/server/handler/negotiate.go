package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/apimgr/ipgaze/src/common/httputil"
	i18n "github.com/apimgr/ipgaze/src/common/i18n"
)

// ErrorMessageForStatus returns the localized user-facing message associated
// with an HTTP status, using the request's language preferences.
func ErrorMessageForStatus(r *http.Request, status int) string {
	lang := i18n.DetectLocale(r)
	return errorMessageForStatus(i18n.WithLang(r.Context(), lang), status)
}

func errorMessageForStatus(ctx context.Context, status int) string {
	key := "errors.server_error"
	switch status {
	case http.StatusBadRequest:
		key = "errors.bad_request"
	case http.StatusUnauthorized:
		key = "errors.unauthorized"
	case http.StatusForbidden:
		key = "errors.forbidden"
	case http.StatusNotFound:
		key = "errors.not_found"
	case http.StatusMethodNotAllowed:
		key = "errors.method_not_allowed"
	case http.StatusConflict:
		key = "errors.conflict"
	case http.StatusTooManyRequests:
		key = "errors.rate_limited"
	case http.StatusServiceUnavailable:
		key = "errors.maintenance_mode"
	}
	return i18n.T(ctx, key)
}

// bufferedResponseWriter captures a rendered response in memory so it can be
// post-processed before anything reaches the client. AI.md PART 9 requires the
// error/render path to buffer first and swap into the live response only on
// success, so a template failure falls through to the plain fallback instead of
// corrupting a partially written response.
type bufferedResponseWriter struct {
	headers http.Header
	body    bytes.Buffer
	status  int
}

// newBufferedResponseWriter returns a buffered writer with an empty header map.
func newBufferedResponseWriter() *bufferedResponseWriter {
	return &bufferedResponseWriter{headers: make(http.Header)}
}

// Header implements http.ResponseWriter.
func (b *bufferedResponseWriter) Header() http.Header { return b.headers }

// Write implements http.ResponseWriter, appending to the in-memory buffer.
func (b *bufferedResponseWriter) Write(p []byte) (int, error) { return b.body.Write(p) }

// WriteHeader implements http.ResponseWriter, recording the status only.
func (b *bufferedResponseWriter) WriteHeader(status int) { b.status = status }

// renderNegotiated renders a frontend page under the AI.md PART 14 "Smart
// Content Negotiation" rules:
//
// Explicit Accept preferences take priority: JSON, HTML, then plain text.
// Without an explicit preference, our CLI receives API-shaped JSON, text
// browsers receive server-rendered HTML, HTTP tools receive converted text,
// and unknown clients are treated as browsers.
func (h *PagesHandler) renderNegotiated(w http.ResponseWriter, r *http.Request, page string, data interface{}, apiData interface{}) {
	ua := r.Header.Get("User-Agent")
	if httputil.AcceptsMediaType(r.Header, jsonMediaType) {
		payload := apiData
		if payload == nil {
			payload = data
		}
		SendAPIResponseOK(w, payload, nil)
		return
	}

	explicitHTML := httputil.AcceptsMediaType(r.Header, "text/html")
	wantsText := httputil.AcceptsMediaType(r.Header, textMediaType) && !explicitHTML
	if !wantsText && !explicitHTML && httputil.IsOurCliClient(ua) {
		payload := apiData
		if payload == nil {
			payload = data
		}
		SendAPIResponseOK(w, payload, nil)
		return
	}
	if !wantsText && !explicitHTML {
		wantsText = httputil.IsNonInteractiveClient(ua)
	}
	if wantsText {
		buf := newBufferedResponseWriter()
		if err := h.Render(buf, r, page, data); err != nil {
			log.Printf("page render failed: status=%d method=%s path=%s err=%v", http.StatusInternalServerError, r.Method, r.URL.Path, err)
			writeHandlerFallback(w, r, http.StatusInternalServerError, i18n.T(r.Context(), "errors.server_error"), true, h.assetStamp())
			return
		}
		// Carry over cookies and any other headers the renderer set, but never
		// its Content-Type — the body is being converted to plain text.
		for key, values := range buf.headers {
			if strings.EqualFold(key, "Content-Type") {
				continue
			}
			for _, v := range values {
				w.Header().Add(key, v)
			}
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if buf.status != 0 && buf.status != http.StatusOK {
			w.WriteHeader(buf.status)
		}
		// Write errors are unrecoverable once headers are sent; log is not actionable here.
		w.Write([]byte(httputil.HTML2TextConverter(buf.body.String(), 80))) //nolint:errcheck
		return
	}

	// Only stable, anonymous information pages are eligible for the service
	// worker's offline navigation cache. Pages carrying visitor lookups,
	// preferences, tokens, submissions, or one-time security IDs stay online-only.
	switch page {
	case "about.tmpl", "help.tmpl", "help_mcp.tmpl", "terms.tmpl", "security_policy.tmpl":
		w.Header().Set("X-Offline-Cache", "public")
	}
	if err := h.Render(w, r, page, data); err != nil {
		log.Printf("page render failed: status=%d method=%s path=%s err=%v", http.StatusInternalServerError, r.Method, r.URL.Path, err)
		writeHandlerFallback(w, r, http.StatusInternalServerError, i18n.T(r.Context(), "errors.server_error"), false, h.assetStamp())
	}
}

func (h *PagesHandler) assetStamp() string {
	return h.Version + "-" + h.CommitID
}

// writeHandlerFallback guarantees a response when a page template cannot be
// rendered, without relying on the template system that just failed.
func writeHandlerFallback(w http.ResponseWriter, r *http.Request, status int, msg string, plain bool, assetStamp string) {
	isAPI := strings.HasPrefix(r.URL.Path, "/api/")
	apiWantsText := isAPI && httputil.APIResponseIsText(r.Header, r.URL.Path, r.Header.Get("User-Agent"))
	if isAPI && !apiWantsText || !isAPI && httputil.AcceptsMediaType(r.Header, jsonMediaType) {
		body, err := json.MarshalIndent(struct {
			OK      bool   `json:"ok"`
			Error   string `json:"error"`
			Message string `json:"message"`
		}{false, ErrorCodeForStatus(status), msg}, "", "  ")
		if err == nil {
			w.Header().Set("Content-Type", jsonMediaType)
			w.WriteHeader(status)
			_, _ = w.Write(append(body, '\n'))
			return
		}
	}
	if !isAPI && httputil.AcceptsMediaType(r.Header, "text/html") {
		WriteErrorHTML(w, r, status, msg, assetStamp)
		return
	}
	if apiWantsText || plain || !isAPI && httputil.FrontendResponseType(r.Header, r.Header.Get("User-Agent")) == "text" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(msg + "\n"))
		return
	}
	WriteErrorHTML(w, r, status, msg, assetStamp)
}

// WriteErrorHTML serves the minimal last-resort page after a themed error
// template cannot be rendered. Normal browser errors use error_page.tmpl.
func WriteErrorHTML(w http.ResponseWriter, _ *http.Request, status int, _ string, assetStamp string) {
	w.Header().Set("Cache-Control", "no-store")
	if assetStamp != "" {
		w.Header().Set("ETag", `"`+assetStamp+`"`)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>%d %s</title></head><body><main><h1>%d %s</h1><p><a href=\"/\">Home</a></p></main></body></html>", status, http.StatusText(status), status, http.StatusText(status))
}

// ErrorCodeForStatus maps an HTTP status to the UPPERCASE_SNAKE_CASE error code
// AI.md PART 9's error-code table pairs with it. It is the single definition of
// that mapping; the server package's error envelope delegates here rather than
// keeping a second copy that could drift.
//
// Statuses that PART 9 maps to more than one code (403 is both FORBIDDEN and
// CSRF_FAILED) resolve to the generic one; a caller needing the specific code
// supplies it itself.
func ErrorCodeForStatus(code int) string {
	switch code {
	case http.StatusBadRequest:
		return "BAD_REQUEST"
	case http.StatusUnauthorized:
		return "UNAUTHORIZED"
	case http.StatusForbidden:
		return "FORBIDDEN"
	case http.StatusNotFound:
		return "NOT_FOUND"
	case http.StatusMethodNotAllowed:
		return "METHOD_NOT_ALLOWED"
	case http.StatusConflict:
		return "CONFLICT"
	case http.StatusUnprocessableEntity:
		return "UNPROCESSABLE_ENTITY"
	case http.StatusUnsupportedMediaType:
		return "UNSUPPORTED_MEDIA_TYPE"
	case http.StatusTooManyRequests:
		return "RATE_LIMITED"
	case http.StatusRequestEntityTooLarge:
		return "CONTENT_TOO_LARGE"
	case http.StatusInternalServerError:
		return "SERVER_ERROR"
	case http.StatusBadGateway:
		return "BAD_GATEWAY"
	case http.StatusServiceUnavailable:
		return "MAINTENANCE"
	default:
		return "SERVER_ERROR"
	}
}

// WriteAPIError writes the canonical AI.md PART 9 error envelope
// {"ok": false, "error": "CODE", "message": "..."} with the given status.
//
// For API-only endpoints that have no page to render — a handler whose every
// client is a tool or script rather than a browser. Frontend handlers use
// PagesHandler.renderErrorPage instead, which negotiates the themed page.
//
// errorCode may be empty to take the status-derived default.
func WriteAPIError(w http.ResponseWriter, code int, errorCode, msg string) {
	if msg == "" {
		msg = errorMessageForStatus(context.Background(), code)
	}
	if errorCode == "" {
		errorCode = ErrorCodeForStatus(code)
	}
	body, err := json.MarshalIndent(struct {
		OK      bool           `json:"ok"`
		Error   string         `json:"error"`
		Message string         `json:"message"`
		Debug   map[string]any `json:"_debug,omitempty"`
	}{false, errorCode, msg, DebugErrorContext(w, code)}, "", "  ")
	if err != nil {
		// Marshalling three plain strings cannot realistically fail, but the
		// request must still terminate in a response rather than a blank body
		// (AI.md 24426).
		w.Header().Set("Content-Type", jsonMediaType)
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"ok":false,"error":"SERVER_ERROR","message":"Internal server error"}` + "\n"))
		return
	}
	w.Header().Set("Content-Type", jsonMediaType)
	w.WriteHeader(code)
	w.Write(append(body, '\n')) //nolint:errcheck
}

// renderErrorPage terminates a frontend request with a content-negotiated
// error response. AI.md 24407 requires that "ALL error pages MUST use the site
// theme system. No plain/unstyled error pages", with 24411-24417 listing
// 400/401/403/404/500/502/503 as theme-required, and 24426 requiring the error
// path itself to honor content negotiation — HTML for browsers, JSON for API
// clients — while never failing the request.
//
// Handlers in this package must use this instead of http.Error for any of those
// statuses: http.Error emits an unstyled text/plain body to every client alike.
// Statuses outside that table (405, for instance) are not error *pages* and may
// still use http.Error.
//
// The themed page is rendered into a buffer first, so a template failure falls
// through to the guaranteed plain-text response with nothing yet written to w.
func (h *PagesHandler) renderErrorPage(w http.ResponseWriter, r *http.Request, code int, msg string) {
	if msg == "" {
		msg = ErrorMessageForStatus(r, code)
	}
	// API clients and our own CLI get the canonical JSON error envelope
	// (AI.md PART 9 "{"ok": false, "error": "CODE", "message": "..."}").
	isAPI := strings.HasPrefix(r.URL.Path, "/api/")
	wantsJSON := isAPI && !httputil.APIResponseIsText(r.Header, r.URL.Path, r.Header.Get("User-Agent")) ||
		!isAPI && httputil.FrontendResponseType(r.Header, r.Header.Get("User-Agent")) == "json"
	if wantsJSON {
		body, err := json.MarshalIndent(struct {
			OK      bool           `json:"ok"`
			Error   string         `json:"error"`
			Message string         `json:"message"`
			Debug   map[string]any `json:"_debug,omitempty"`
		}{false, ErrorCodeForStatus(code), msg, DebugErrorContext(w, code)}, "", "  ")
		if err == nil {
			w.Header().Set("Content-Type", jsonMediaType)
			w.WriteHeader(code)
			w.Write(append(body, '\n')) //nolint:errcheck
			return
		}
	}

	// Browsers (graphical and text alike) get the themed error page.
	if !wantsJSON && httputil.FrontendResponseType(r.Header, r.Header.Get("User-Agent")) == "html" && h.Render != nil {
		data := h.NewPageData(r)
		data.Code = code
		data.Title = http.StatusText(code)
		data.Message = msg
		buf := newBufferedResponseWriter()
		if err := h.Render(buf, r, "error_page.tmpl", data); err == nil {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			if assetStamp := h.assetStamp(); assetStamp != "" {
				w.Header().Set("ETag", `"`+assetStamp+`"`)
			}
			w.WriteHeader(code)
			w.Write(buf.body.Bytes()) //nolint:errcheck
			return
		} else {
			log.Printf("error page render failed: status=%d method=%s path=%s err=%v", code, r.Method, r.URL.Path, err)
		}
	}

	// Guaranteed fallback: HTTP tools receive text, while browser clients
	// receive a minimal HTML document if the themed renderer failed.
	writeHandlerFallback(w, r, code, msg, false, h.assetStamp())
}
