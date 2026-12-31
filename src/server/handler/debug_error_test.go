package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	appmode "github.com/apimgr/ipgaze/src/mode"
)

func TestSendAPIResponseErrorDebugDetailsAreOptIn(t *testing.T) {
	t.Run("production omits debug", func(t *testing.T) {
		t.Setenv("DEBUG", "false")
		appmode.FromEnv()
		response := httptest.NewRecorder()
		writeAPIError(response, http.StatusBadRequest, "BAD_REQUEST", "Invalid request", nil)
		if strings.Contains(response.Body.String(), `"details"`) {
			t.Fatalf("error without structured context includes details: %s", response.Body.String())
		}
		if strings.Contains(response.Body.String(), `"_debug"`) {
			t.Fatalf("production error contains _debug: %s", response.Body.String())
		}
		if got := response.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("error Cache-Control = %q, want no-store", got)
		}
	})

	t.Run("debug includes safe request context", func(t *testing.T) {
		t.Setenv("DEBUG", "true")
		appmode.FromEnv()
		response := httptest.NewRecorder()
		response.Header().Set("X-Request-ID", "request-debug-123")
		writeAPIError(response, http.StatusBadRequest, "BAD_REQUEST", "Invalid request", nil)

		var body struct {
			OK    bool           `json:"ok"`
			Error string         `json:"error"`
			Debug map[string]any `json:"_debug"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode error response: %v", err)
		}
		if body.OK || body.Error != "BAD_REQUEST" {
			t.Fatalf("error envelope = %+v", body)
		}
		if body.Debug["http_status"] != float64(http.StatusBadRequest) || body.Debug["request_id"] != "request-debug-123" {
			t.Fatalf("debug details = %#v", body.Debug)
		}
	})
}
