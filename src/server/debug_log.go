// Package server debug logging helpers — only active when --debug / DEBUG=true.
package server

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	applog "github.com/apimgr/ipgaze/src/log"
)

// debugLogRequest records detailed request information when debug mode is
// active. It emits to slog for the console and to debug.log through lm, which
// AI.md PART 11 mandates as one of the eight log files. Every interpolated
// value is sanitized so a client cannot forge extra log lines.
func debugLogRequest(lm *applog.Manager, debug bool, r *http.Request, status int, duration time.Duration, size int, requestHeaders, responseHeaders http.Header) {
	if !debug {
		return
	}

	method := r.Method
	path := sanitizeLogValue(r.URL.Path)
	query := sanitizeLogQuery(r.URL.RawQuery)
	remoteAddr := sanitizeLogValue(clientIPIdentifier(r))
	userAgent := sanitizeLogValue(r.UserAgent())
	referer := sanitizeLogHeaderValue("Referer", r.Referer())
	requestID := sanitizeLogValue(r.Header.Get("X-Request-ID"))
	requestHeadersJSON := sanitizedDebugHeadersJSON(requestHeaders)
	responseHeadersJSON := sanitizedDebugHeadersJSON(responseHeaders)

	slog.Debug("request",
		"method", method,
		"path", path,
		"query", query,
		"status", status,
		"duration_ms", duration.Milliseconds(),
		"size", size,
		"remote_addr", remoteAddr,
		"user_agent", userAgent,
		"referer", referer,
		"request_id", requestID,
		"request_headers", requestHeadersJSON,
		"response_headers", responseHeadersJSON,
	)

	lm.WriteDebug(fmt.Sprintf(
		"request method=%s path=%s query=%s status=%d duration_ms=%d size=%d remote_addr=%s user_agent=%q referer=%q request_id=%s request_headers=%s response_headers=%s",
		method, path, query, status, duration.Milliseconds(), size, remoteAddr, userAgent, referer, requestID, requestHeadersJSON, responseHeadersJSON))
}

func sanitizedDebugHeadersJSON(headers http.Header) string {
	sanitized := make(map[string][]string, len(headers))
	for name, values := range headers {
		key := http.CanonicalHeaderKey(sanitizeLogValue(name))
		if key == "" {
			continue
		}
		if sensitiveDebugBodyKey(key) {
			sanitized[key] = []string{"xxxxx"}
			continue
		}
		cleanValues := make([]string, len(values))
		for index, value := range values {
			cleanValues[index] = sanitizeLogHeaderValue(key, value)
		}
		sanitized[key] = cleanValues
	}
	encoded, err := json.Marshal(sanitized)
	if err != nil {
		return "{}"
	}
	return string(encoded)
}

func sanitizeLogHeaderValue(name, value string) string {
	value = sanitizeLogValue(value)
	switch http.CanonicalHeaderKey(name) {
	case "Referer", "Location", "Content-Location":
		if _, err := url.Parse(value); err != nil {
			return "[url omitted: invalid]"
		}
		value = sanitizeLogURL(value)
	}
	return sanitizeDebugBodyText(value)
}
