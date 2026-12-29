package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIPFromRequestTrimsExplicitTextOverride(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/?ip=%20%20203.0.113.7%20%20", nil)
	got, err := ipFromRequestWithResolver(request, true, nil)
	if err != nil {
		t.Fatalf("ipFromRequestWithResolver() error = %v", err)
	}
	if got.String() != "203.0.113.7" {
		t.Fatalf("ipFromRequestWithResolver() = %q, want %q", got, "203.0.113.7")
	}
}
