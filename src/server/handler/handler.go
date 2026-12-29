// Package handler contains HTTP handlers organized by domain.
// Per AI.md PART 14: all responses use JSON envelopes with data/error structure.
package handler

import (
	"log"
	"net/http"
	"os"

	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/publicjson"
	"github.com/apimgr/ipgaze/src/config"
)

// APIResponse is the canonical JSON envelope for all API responses per AI.md PART 9 and PART 14.
// Success:    {"ok": true, "data": ...}
// Paginated:  {"ok": true, "data": [...], "pagination": {"page","limit","total","pages"}}
// Error:      {"ok": false, "error": "ERROR_CODE", "message": "...", "details": {...}}
type APIResponse struct {
	// OK discriminates success (true) from failure (false).
	OK bool `json:"ok"`
	// Data is present on success; omitted on error.
	Data interface{} `json:"data,omitempty"`
	// Pagination carries list pagination metadata on success per AI.md PART 14.
	Pagination *APIPagination `json:"pagination,omitempty"`
	// Error is the UPPER_SNAKE_CASE error code on failure; omitted on success.
	Error string `json:"error,omitempty"`
	// Message is the human-readable error description on failure; omitted on success.
	Message string `json:"message,omitempty"`
	// Details carries optional structured error context and is omitted when absent.
	Details any `json:"details,omitempty"`
	// Debug carries safe diagnostics only while DEBUG is explicitly enabled.
	Debug map[string]any `json:"_debug,omitempty"`
}

// DebugErrorContext returns request diagnostics for error envelopes only when
// the operator explicitly enabled debug mode. It never copies request data.
func DebugErrorContext(w http.ResponseWriter, status int) map[string]any {
	if !config.IsTruthy(os.Getenv("DEBUG")) {
		return nil
	}
	debug := map[string]any{"http_status": status}
	if requestID := w.Header().Get("X-Request-ID"); requestID != "" {
		debug["request_id"] = requestID
	}
	return debug
}

// APIPagination carries list pagination metadata per AI.md PART 14 (default limit 250).
type APIPagination struct {
	Page  int `json:"page"`
	Limit int `json:"limit"`
	Total int `json:"total"`
	Pages int `json:"pages"`
}

// SendAPIResponseOK writes a 200 JSON success envelope to w.
func SendAPIResponseOK(w http.ResponseWriter, data interface{}, pagination *APIPagination) {
	sendAPIResponse(w, http.StatusOK, &APIResponse{OK: true, Data: data, Pagination: pagination})
}

// SendAPIResponseCreated writes a 201 JSON success envelope.
func SendAPIResponseCreated(w http.ResponseWriter, data interface{}) {
	sendAPIResponse(w, http.StatusCreated, &APIResponse{OK: true, Data: data})
}

// SendAPIResponseAccepted writes a 202 JSON success envelope for accepted
// asynchronous work.
func SendAPIResponseAccepted(w http.ResponseWriter, data interface{}) {
	sendAPIResponse(w, http.StatusAccepted, &APIResponse{OK: true, Data: data})
}

// writeAPIError serializes the canonical failure envelope after the caller has
// logged the failure with the request context available at that boundary.
func writeAPIError(w http.ResponseWriter, status int, code, message string, details map[string]any) {
	sendAPIResponse(w, status, &APIResponse{OK: false, Error: code, Message: message, Details: details, Debug: DebugErrorContext(w, status)})
}

// SendAPIResponseErrorForRequest writes an API error translated to the
// language selected by the request, using the canonical key for its error code.
func SendAPIResponseErrorForRequest(w http.ResponseWriter, r *http.Request, status int, code, translationKey string, details map[string]any) {
	logAPIError(w, r, status, code)
	ctx := i18n.WithLang(r.Context(), i18n.DetectLocale(r))
	writeAPIError(w, status, code, i18n.T(ctx, translationKey), details)
}

func logAPIError(w http.ResponseWriter, r *http.Request, status int, code string) {
	level := "WARN"
	if status >= http.StatusInternalServerError {
		level = "ERROR"
	}
	requestID, method, path := w.Header().Get("X-Request-ID"), "", ""
	if r != nil {
		method, path = r.Method, r.URL.Path
	}
	log.Printf("%s: api_error request_id=%q error_code=%q http_status=%d method=%q path=%q",
		level, requestID, code, status, method, path)
}

// sendAPIResponse sanitizes and writes resp as indented JSON with the given status code.
// Per AI.md PART 11 and PART 14, the shared JSON boundary applies response filtering and formatting.
func sendAPIResponse(w http.ResponseWriter, status int, resp *APIResponse) {
	w.Header().Set("Content-Type", "application/json")
	if status >= http.StatusBadRequest {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.WriteHeader(status)
	b, err := publicjson.Marshal(resp, config.IsTruthy(os.Getenv("DEBUG")))
	if err != nil {
		log.Printf("ERROR: api_error_encode_failed request_id=%q http_status=%d", w.Header().Get("X-Request-ID"), status)
		// Fallback: write a minimal error body; headers already sent so status is fixed.
		w.Write([]byte("{\n  \"ok\": false,\n  \"error\": \"SERVER_ERROR\",\n  \"message\": \"failed to encode response\"\n}\n")) //nolint:errcheck
		return
	}
	w.Write(b) //nolint:errcheck
}
