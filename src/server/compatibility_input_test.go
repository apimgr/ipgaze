package server

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/apimgr/ipgaze/src/server/model"
)

func TestIPifyCompatibilityTrimsFormatQuery(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/?format=%20json%20", nil)
	response := httptest.NewRecorder()
	server := &Server{}
	server.serveIPifyCompatibility(response, request, "/", model.IPLookupResponse{IP: net.ParseIP("192.0.2.1")})

	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("response = %d %q, want 200 JSON", response.Code, response.Header().Get("Content-Type"))
	}
}
