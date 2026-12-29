package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRejectJSONWithoutAPIPairLocalizesErrorMessage(t *testing.T) {
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", "es")

	if !rejectJSONWithoutAPIPair(recorder, request) {
		t.Fatal("JSON request without an API pair was not rejected")
	}
	if recorder.Code != http.StatusNotAcceptable {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusNotAcceptable)
	}
	if !strings.Contains(recorder.Body.String(), "Ninguna representación") {
		t.Fatalf("response did not use the Spanish NOT_ACCEPTABLE message: %s", recorder.Body.String())
	}
}
