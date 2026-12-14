// Package handler contains HTTP handlers organized by domain.
// Per AI.md PART 14: all responses use JSON envelopes with data/error structure.
package handler

import (
	"encoding/json"
	"net/http"
	"os"

	"github.com/apimgr/ipgaze/src/common/i18n"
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
	// Details carries structured error context; errors with no context use an empty object.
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

// SendAPIResponseError writes a JSON error envelope with the given status code,
// UPPER_SNAKE_CASE error code, human-readable message, and optional structured
// details, per AI.md PART 14's canonical error shape.
func SendAPIResponseError(w http.ResponseWriter, status int, code, message string, details map[string]any) {
	if details == nil {
		details = map[string]any{}
	}
	sendAPIResponse(w, status, &APIResponse{OK: false, Error: code, Message: message, Details: details, Debug: DebugErrorContext(w, status)})
}

// SendAPIResponseErrorForRequest writes an API error translated to the
// language selected by the request, using the canonical key for its error code.
func SendAPIResponseErrorForRequest(w http.ResponseWriter, r *http.Request, status int, code, translationKey string, details map[string]any) {
	ctx := i18n.WithLang(r.Context(), i18n.DetectLocale(r))
	SendAPIResponseError(w, status, code, i18n.T(ctx, translationKey), details)
}

// sendAPIResponse marshals resp as 2-space-indented JSON and writes it with the given status code.
// Per AI.md PART 14: all JSON responses use json.MarshalIndent with 2-space indentation + trailing newline.
func sendAPIResponse(w http.ResponseWriter, status int, resp *APIResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	b, err := json.MarshalIndent(resp, "", "  ")
	if err != nil {
		// Fallback: write a minimal error body; headers already sent so status is fixed.
		w.Write([]byte("{\n  \"ok\": false,\n  \"error\": \"SERVER_ERROR\",\n  \"message\": \"failed to encode response\"\n}\n")) //nolint:errcheck
		return
	}
	w.Write(b)            //nolint:errcheck
	w.Write([]byte("\n")) //nolint:errcheck
}
