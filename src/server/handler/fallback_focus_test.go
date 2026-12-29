package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWriteErrorHTMLFallbackFocusesMainContent(t *testing.T) {
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/missing", nil)
	WriteErrorHTML(recorder, request, http.StatusInternalServerError, "failed", "")

	body := recorder.Body.String()
	if !strings.Contains(body, `<main id="main-content" role="main" tabindex="-1" autofocus>`) {
		t.Fatalf("fallback page main is not focusable and autofocusable: %s", body)
	}
	if !strings.Contains(body, "<h1>500 Internal Server Error</h1>") {
		t.Fatalf("fallback page is missing its error heading: %s", body)
	}
}
