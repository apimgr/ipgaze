package server

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
)

func TestPublicJSONSanitizationMiddlewareCoversDirectWriters(t *testing.T) {
	handler := PublicJSONSanitizationMiddleware(false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"token":"secret","owner_token":"authorized","url":"https://example.test/?code=hidden&view=full","path":"/var/lib/ipgaze/server.yml","_debug":{"path":"/etc/passwd"}}`))
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/test", nil))
	body := response.Body.String()
	for _, want := range []string{`"token": "xxxxx"`, `"owner_token": "authorized"`, `"url": "https://example.test/?view=full"`, `"path": "[redacted]"`} {
		if !strings.Contains(body, want) {
			t.Errorf("sanitized response missing %q: %s", want, body)
		}
	}
	for _, forbidden := range []string{"hidden", "/var/lib/ipgaze", `"_debug"`} {
		if strings.Contains(body, forbidden) {
			t.Errorf("sanitized response retained %q: %s", forbidden, body)
		}
	}
	if response.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201", response.Code)
	}
}

func TestPublicJSONSanitizationMiddlewareLeavesPlainTextUntouched(t *testing.T) {
	handler := PublicJSONSanitizationMiddleware(false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("10.0.0.1 /var/lib/private"))
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/ip", nil))
	if got := response.Body.String(); got != "10.0.0.1 /var/lib/private" {
		t.Fatalf("plain text response changed to %q", got)
	}
}

func TestPublicJSONSanitizationMiddlewarePreservesEventStreamFlush(t *testing.T) {
	flushed := false
	handler := PublicJSONSanitizationMiddleware(false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("event stream response writer does not implement http.Flusher")
			return
		}
		_, _ = w.Write([]byte("event: progress\n\ndata: step 1\n\n"))
		flusher.Flush()
		flushed = true
		_, _ = w.Write([]byte("event: complete\n\ndata: done\n\n"))
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/mcp", nil))
	if !flushed {
		t.Fatal("event stream was not flushed")
	}
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/event-stream" {
		t.Fatalf("status/content type = %d/%q", response.Code, response.Header().Get("Content-Type"))
	}
	if got := response.Body.String(); !strings.Contains(got, "event: progress") || !strings.Contains(got, "event: complete") {
		t.Fatalf("event stream body = %q", got)
	}
}

func TestPublicJSONSanitizationPrecedesCompressionAndPreservesHeaders(t *testing.T) {
	cfg := config.CompressionConfig{Enabled: true, Level: 5, Types: []string{"application/json"}}
	handler := CompressionMiddleware(cfg)(PublicJSONSanitizationMiddleware(false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Length", "999")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"token":"raw-secret","owner_token":"one-time-value"}`))
	})))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/tokens", nil)
	request.Header.Set("Accept-Encoding", "gzip")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusCreated || response.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("status/encoding = %d/%q", response.Code, response.Header().Get("Content-Encoding"))
	}
	if response.Header().Get("Content-Length") != "" || !strings.Contains(response.Header().Get("Vary"), "Accept-Encoding") {
		t.Fatalf("compression headers = %#v", response.Header())
	}
	reader, err := gzip.NewReader(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	body, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"token": "xxxxx"`) || !strings.Contains(string(body), `"owner_token": "one-time-value"`) {
		t.Fatalf("compressed JSON was not sanitized/preserved: %s", body)
	}
}
