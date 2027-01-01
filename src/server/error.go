package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/apimgr/ipgaze/src/common/httputil"
	i18n "github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/publicjson"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/server/handler"
)

// errorPageExecute renders "error.tmpl" (layout+partials applied) into
// an io.Writer for the current build's asset stamp. Injected at server
// startup (http.go, once PagesHandler/AssetStamp are available) so
// appHandler.ServeHTTP — a package-level function type with no access to a
// *handler.PagesHandler instance — can still render the full themed error
// page (AI.md PART 16 "Error Pages (MUST Match Theme)") without threading a
// PagesHandler through every appHandler call site. Mirrors the DetectTheme
// injection pattern in theme.go. Left nil in contexts that never call the
// route-setup code (e.g. some unit tests constructing appHandler directly),
// in which case ServeHTTP falls back to the guaranteed plain-text response.
var errorPageExecute func(w io.Writer, r *http.Request, page string, data interface{}) error

// errorPageData builds the shared PageData (theme, nav, footer, consent,
// branding) for the current request. Injected alongside errorPageExecute.
var errorPageData func(r *http.Request) handler.PageData

// errorPageAssetStamp is the running build's AssetStamp, injected alongside
// errorPageExecute for the themed error page's ETag. Error responses never
// apply the version-change purge (AI.md PART 9).
var errorPageAssetStamp string

// errorLogManager receives every 5xx so it lands in error.log, which AI.md
// PART 11 "Log Files" designates as the destination for error messages.
// Injected at server startup for the same reason as errorPageExecute:
// appHandler is a bare function type with no access to server state.
var errorLogManager *applog.Manager

// SetErrorLogManager injects the log Manager used for the error.log 5xx
// stream. Called once during server startup; nil leaves the stdout log as
// the only sink.
func SetErrorLogManager(lm *applog.Manager) {
	errorLogManager = lm
}

type appError struct {
	Error   error
	Message string
	Code    int
	// ErrorCode overrides the status-derived UPPERCASE_SNAKE_CASE code in the
	// JSON envelope. AI.md PART 9's error-code table maps some statuses to more
	// than one code — 403 is both FORBIDDEN ("Permission denied") and
	// CSRF_FAILED — so a caller that must emit the more specific one sets this;
	// an empty value keeps the httpStatusToErrorCode default.
	ErrorCode   string
	ContentType string
}

func internalServerError(err error) *appError {
	return &appError{
		Error: err,
		Code:  http.StatusInternalServerError,
	}
}

func notFound(err error) *appError {
	return &appError{Error: err, Code: http.StatusNotFound}
}

func badRequest(err error) *appError {
	return &appError{Error: err, Code: http.StatusBadRequest}
}

func (e *appError) AsJSON() *appError {
	e.ContentType = jsonMediaType
	return e
}

func (e *appError) WithMessage(message string) *appError {
	e.Message = message
	return e
}

// jsonErrorCode returns the UPPERCASE_SNAKE_CASE code for the JSON envelope,
// preferring an explicit ErrorCode over the status-derived default.
func (e *appError) jsonErrorCode() string {
	if e.ErrorCode != "" {
		return e.ErrorCode
	}
	return httpStatusToErrorCode(e.Code)
}

func (e *appError) IsJSON() bool {
	return e.ContentType == jsonMediaType
}

// appHandler is a handler function that returns an appError
type appHandler func(http.ResponseWriter, *http.Request) *appError

// ServeHTTP implements http.Handler for appHandler
func (fn appHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e := fn(w, r)
	if e == nil {
		return
	}
	// Every HTTP error is logged with request context per AI.md PART 9. Client
	// input from 4xx errors is excluded; internal details are retained only for
	// 5xx failures and remain out of the response body.
	if e.Code >= http.StatusBadRequest {
		level := "warn"
		prefix := "WARN"
		if e.Code >= http.StatusInternalServerError {
			level = "error"
			prefix = "ERROR"
		}
		detail := fmt.Sprintf("%s: request_id=%s error_code=%s http_status=%d method=%s path=%s ip=%s",
			prefix, sanitizeLogValue(RequestIDFromContext(r.Context())), sanitizeLogValue(e.jsonErrorCode()), e.Code,
			sanitizeLogValue(r.Method), sanitizeLogValue(r.URL.Path), sanitizeLogValue(clientIPIdentifier(r)))
		if e.Code >= http.StatusInternalServerError && e.Error != nil {
			detail += " internal=" + sanitizeLogValue(e.Error.Error())
		}
		log.Print(detail)
		if errorLogManager != nil {
			errorLogManager.WriteError(level, detail)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	// Resolve default message via i18n when not explicitly set
	msg := e.Message
	if msg == "" {
		switch e.Code {
		case http.StatusNotFound:
			msg = i18n.T(r.Context(), "errors.not_found")
		case http.StatusMethodNotAllowed:
			msg = i18n.T(r.Context(), "errors.method_not_allowed")
		case http.StatusBadRequest:
			msg = i18n.T(r.Context(), "errors.bad_request")
		case http.StatusUnauthorized:
			msg = i18n.T(r.Context(), "errors.unauthorized")
		case http.StatusForbidden:
			msg = i18n.T(r.Context(), "errors.forbidden")
		case http.StatusTooManyRequests:
			msg = i18n.T(r.Context(), "errors.rate_limited")
		default:
			msg = i18n.T(r.Context(), "errors.server_error")
		}
	}
	// For HTML clients, render the full themed error page (AI.md PART 16
	// "Error Pages (MUST Match Theme)") instead of the bare plain-text
	// fallback below. Rendered into a buffer first so a template failure
	// never corrupts a partially-written response — on failure we log it
	// and use the minimal HTML fallback, untouched, since nothing has been
	// written to w yet.
	if !e.IsJSON() && detectClientType(r) == "html" {
		if errorPageExecute != nil && errorPageData != nil {
			pd := errorPageData(r)
			pd.Code = e.Code
			pd.Title = http.StatusText(e.Code)
			pd.Message = msg
			pd.RequestID = RequestIDFromContext(r.Context())
			var buf bytes.Buffer
			err := errorPageExecute(&buf, r, "error.tmpl", pd)
			if err == nil {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store")
				// AI.md PART 9 "HTML is never cached": every HTML document pairs
				// no-store with a build-stamp ETag so an intermediary that ignores
				// no-store still revalidates rather than serving a stale error page.
				if errorPageAssetStamp != "" {
					w.Header().Set("ETag", `"`+errorPageAssetStamp+`"`)
				}
				w.WriteHeader(e.Code)
				//nolint:errcheck
				buf.WriteTo(w)
				return
			}
			log.Printf("error page render failed: request_id=%s http_status=%d err=%v",
				RequestIDFromContext(r.Context()), e.Code, err)
		}
		// AI.md PART 16 allows the minimal hardcoded page only when the shared
		// themed renderer is unavailable or fails. The fallback does not depend
		// on templates, theme state, or translations.
		handler.WriteErrorHTML(w, r, e.Code, msg, errorPageAssetStamp)
		return
	}
	// When Content-Type for error is JSON, marshal the response as JSON.
	// Format per AI.md PART 9: {"ok": false, "error": "ERROR_CODE", "message": "Human text"}
	if e.IsJSON() {
		data := struct {
			OK      bool           `json:"ok"`
			Error   string         `json:"error"`
			Message string         `json:"message"`
			Debug   map[string]any `json:"_debug,omitempty"`
		}{false, e.jsonErrorCode(), msg, handler.DebugErrorContext(w, e.Code)}
		b, err := publicjson.Marshal(data, data.Debug != nil)
		if err != nil {
			log.Printf("error response serialization failed: request_id=%s http_status=%d err=%v",
				RequestIDFromContext(r.Context()), e.Code, err)
			fallback := struct {
				OK      bool   `json:"ok"`
				Error   string `json:"error"`
				Message string `json:"message"`
			}{false, "SERVER_ERROR", i18n.T(r.Context(), "errors.server_error")}
			fallbackJSON, fallbackErr := json.MarshalIndent(fallback, "", "  ")
			if fallbackErr != nil {
				msg = i18n.T(r.Context(), "errors.server_error") + "\n"
			} else {
				msg = string(fallbackJSON) + "\n"
			}
		} else {
			msg = string(b) + "\n"
		}
	}
	// Set Content-Type of response if set in error
	if e.ContentType != "" {
		w.Header().Set("Content-Type", e.ContentType)
	}
	w.WriteHeader(e.Code)
	_, _ = fmt.Fprint(w, msg)
}

// httpStatusToErrorCode maps an HTTP status code to an UPPERCASE_SNAKE_CASE
// error code per AI.md PART 9. The mapping itself lives in handler so the
// frontend error path and this envelope cannot drift apart.
func httpStatusToErrorCode(code int) string {
	return handler.ErrorCodeForStatus(code)
}

// writeNegotiatedError terminates a request with a content-negotiated error
// response: a browser gets the themed error page (AI.md 24407 "ALL error pages
// MUST use the site theme system. No plain/unstyled error pages." — 24411-24417
// lists 400/401/403/404/500/502/503 as theme-required), an API/JSON client gets
// the canonical {"ok":false,"error":"CODE","message":"..."} envelope, and an
// HTTP tool gets plain text, per AI.md 24426 "honoring content negotiation —
// HTML for browsers, JSON for API clients".
//
// This is the single entry point for any rejection raised outside an appHandler
// (middleware, router-level guards). http.Error must not be used for those:
// it emits an unstyled text/plain body to every client alike.
//
// errorCode may be empty, in which case the JSON envelope uses the
// status-derived default from httpStatusToErrorCode.
//
// The JSON-vs-text split for /api/** mirrors NotFoundHandler's, since both are
// router-level rejections that have to serve both halves of the site.
func writeNegotiatedError(w http.ResponseWriter, r *http.Request, code int, errorCode, msg string) {
	e := &appError{Code: code, ErrorCode: errorCode, Message: msg}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if !apiNotFoundWantsText(r) {
			e = e.AsJSON()
		}
	} else if detectClientType(r) == "json" {
		e = e.AsJSON()
	}
	appHandler(func(http.ResponseWriter, *http.Request) *appError { return e }).ServeHTTP(w, r)
}

// NotFoundHandler returns a 404 error response.
// r.NotFound is the single catch-all for the entire router (API and
// frontend paths alike), so it must branch on the path itself rather than
// assuming one negotiation rule fits both halves of the site.
func NotFoundHandler(w http.ResponseWriter, r *http.Request) *appError {
	err := notFound(nil)
	if strings.HasPrefix(r.URL.Path, "/api/") {
		// Per AI.md PART 14 API content-negotiation priority, unmatched
		// /api/** paths default to the JSON error envelope for every
		// client except a `.txt` suffix, an explicit `Accept: text/plain`,
		// or a recognized non-interactive HTTP tool (curl/wget/httpie) —
		// the same rule already implemented correctly for the sibling
		// BAD_REQUEST paths (which hardcode .AsJSON()) and for
		// apiHealthWantsText in handler/health.go.
		if !apiNotFoundWantsText(r) {
			err = err.AsJSON()
		}
		return err
	}
	if detectClientType(r) == "json" {
		err = err.AsJSON()
	}
	return err
}

// apiNotFoundWantsText mirrors handler.apiHealthWantsText's priority order,
// reusing handler.IsNonInteractiveHTTPTool for the tool-detection step so the
// two content-negotiation checks never drift out of sync:
//  1. `.txt` extension on the path -> text (always wins)
//  2. `Accept: application/json` -> JSON
//  3. `Accept: text/plain` -> text
//  4. Unsupported Accept values are absent, so client detection decides
//  5. Non-interactive HTTP tool detected -> text
//  6. Default -> JSON
func apiNotFoundWantsText(r *http.Request) bool {
	if strings.HasSuffix(r.URL.Path, ".txt") {
		return true
	}
	if httputil.AcceptsMediaType(r.Header, jsonMediaType) {
		return false
	}
	if httputil.AcceptsMediaType(r.Header, "text/plain") {
		return true
	}
	return handler.IsNonInteractiveHTTPTool(r.Header.Get("User-Agent"))
}
