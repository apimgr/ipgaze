package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWritePayloadTooLargeUsesCanonicalErrorCode(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/test", strings.NewReader("oversized"))
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()

	writePayloadTooLarge(response, request)

	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusRequestEntityTooLarge)
	}
	if !strings.Contains(response.Body.String(), `"error":"CONTENT_TOO_LARGE"`) {
		t.Fatalf("error response = %s, want CONTENT_TOO_LARGE", response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `"message":"Request body exceeds the maximum allowed size"`) {
		t.Fatalf("error response = %s, want canonical message", response.Body.String())
	}
}
