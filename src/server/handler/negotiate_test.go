package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/common/i18n"
)

func TestSendAPIResponseErrorForRequestUsesRequestedLanguage(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/api/v1/items/missing?lang=es", nil)
	w := httptest.NewRecorder()
	SendAPIResponseErrorForRequest(w, r, http.StatusNotFound, "NOT_FOUND", "errors.not_found", nil)

	var response APIResponse
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode API error response: %v", err)
	}
	want := i18n.T(i18n.WithLang(r.Context(), "es"), "errors.not_found")
	if response.Message != want {
		t.Errorf("message = %q, want translated value %q", response.Message, want)
	}
	if response.Error != "NOT_FOUND" || response.OK {
		t.Errorf("error envelope = %#v, want NOT_FOUND failure", response)
	}
}

func TestRenderNegotiatedAcceptAndClientPriority(t *testing.T) {
	h := &PagesHandler{Render: func(w http.ResponseWriter, _ *http.Request, _ string, _ interface{}) error {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, err := w.Write([]byte("<html><body><p>Page body</p></body></html>"))
		return err
	}}
	tests := []struct {
		name, accept, ua, contentType string
	}{
		{"explicit JSON overrides curl", "application/json", "curl/8.5.0", "application/json"},
		{"parameterized JSON overrides curl", "Application/JSON; charset=utf-8", "curl/8.5.0", "application/json"},
		{"JSON beats HTML and text", "text/plain, text/html, application/json", "custom-agent/1.0", "application/json"},
		{"JSON substring is unsupported", "application/jsonp", "custom-agent/1.0", "text/html; charset=utf-8"},
		{"zero quality falls through to client detection", "application/json;q=0", "curl/8.5.0", "text/plain; charset=utf-8"},
		{"explicit HTML overrides CLI", "text/html", "ipgaze-cli/1.0", "text/html; charset=utf-8"},
		{"explicit text overrides CLI", "text/plain", "ipgaze-cli/1.0", "text/plain; charset=utf-8"},
		{"curl defaults to text", "", "curl/8.5.0", "text/plain; charset=utf-8"},
		{"unknown client defaults to HTML", "", "custom-agent/1.0", "text/html; charset=utf-8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/about", nil)
			r.Header.Set("Accept", tt.accept)
			r.Header.Set("User-Agent", tt.ua)
			w := httptest.NewRecorder()
			h.renderNegotiated(w, r, "about.tmpl", map[string]string{"page": "data"}, map[string]string{"api": "data"})
			if got := w.Result().Header.Get("Content-Type"); got != tt.contentType {
				t.Fatalf("Content-Type = %q, want %q", got, tt.contentType)
			}
			if tt.contentType == "application/json" && !strings.Contains(w.Body.String(), "api") {
				t.Errorf("JSON response did not use API data: %s", w.Body.String())
			}
			if tt.contentType == "text/html; charset=utf-8" && !strings.Contains(w.Body.String(), "Page body") {
				t.Errorf("HTML response body missing page: %s", w.Body.String())
			}
		})
	}
}

func TestWriteHandlerFallbackFormatsJSON(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/api/v1/missing", nil)
	r.Header.Set("Accept", "application/json; charset=utf-8")
	w := httptest.NewRecorder()

	writeHandlerFallback(w, r, http.StatusInternalServerError, "failed", false, "1.0-abc1234")

	if got := w.Header().Get("Content-Type"); got != jsonMediaType {
		t.Fatalf("Content-Type = %q, want %q", got, jsonMediaType)
	}
	if got, want := w.Body.String(), "{\n  \"ok\": false,\n  \"error\": \"SERVER_ERROR\",\n  \"message\": \"failed\"\n}\n"; got != want {
		t.Errorf("JSON fallback body = %q, want %q", got, want)
	}
}

func TestWriteHandlerFallbackHTMLIncludesBuildStampETag(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/about", nil)
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()

	writeHandlerFallback(w, r, http.StatusInternalServerError, "failed", false, "1.0-abc1234")

	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := w.Header().Get("ETag"); got != `"1.0-abc1234"` {
		t.Errorf("ETag = %q, want build-stamp ETag", got)
	}
}

func TestThemedErrorPageIncludesBuildStampETag(t *testing.T) {
	h := &PagesHandler{
		Version:  "1.0",
		CommitID: "abc1234",
		Render: func(w http.ResponseWriter, _ *http.Request, _ string, _ interface{}) error {
			_, err := w.Write([]byte("<html><body>Error</body></html>"))
			return err
		},
	}
	r := httptest.NewRequest(http.MethodGet, "/broken", nil)
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()

	h.renderErrorPage(w, r, http.StatusInternalServerError, "failed")

	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := w.Header().Get("ETag"); got != `"1.0-abc1234"` {
		t.Errorf("ETag = %q, want build-stamp ETag", got)
	}
}
