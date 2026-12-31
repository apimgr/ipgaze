package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	appmode "github.com/apimgr/ipgaze/src/mode"
)

func TestAppHandlerErrorDebugDetailsAreOptIn(t *testing.T) {
	t.Run("production strips debug details", func(t *testing.T) {
		t.Setenv("DEBUG", "false")
		appmode.FromEnv()
		response := httptest.NewRecorder()
		request := httptest.NewRequest("GET", "/api/v1/debug-test", nil)
		appHandler(func(w http.ResponseWriter, _ *http.Request) *appError {
			w.Header().Set("X-Request-ID", "request-production-123")
			return badRequest(errors.New("internal diagnostic must not be returned")).AsJSON()
		}).ServeHTTP(response, request)
		if strings.Contains(response.Body.String(), `"_debug"`) || strings.Contains(response.Body.String(), "internal diagnostic") {
			t.Fatalf("production error leaked debug information: %s", response.Body.String())
		}
	})

	t.Run("debug adds safe context without error chain", func(t *testing.T) {
		t.Setenv("DEBUG", "true")
		appmode.FromEnv()
		response := httptest.NewRecorder()
		request := httptest.NewRequest("GET", "/api/v1/debug-test", nil)
		appHandler(func(w http.ResponseWriter, _ *http.Request) *appError {
			w.Header().Set("X-Request-ID", "request-debug-456")
			return badRequest(errors.New("internal diagnostic must not be returned")).AsJSON()
		}).ServeHTTP(response, request)
		body := response.Body.String()
		if !strings.Contains(body, `"_debug"`) || !strings.Contains(body, `"http_status": 400`) || !strings.Contains(body, `"request_id": "request-debug-456"`) {
			t.Fatalf("debug error omitted safe diagnostics: %s", body)
		}
		if strings.Contains(body, "internal diagnostic") {
			t.Fatalf("debug error included an error chain: %s", body)
		}
	})
}
