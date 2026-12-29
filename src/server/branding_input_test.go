package server

import (
	"bytes"
	"image"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
)

func TestBrandingLogoHandlerTrimsSizeQuery(t *testing.T) {
	server := &Server{DataDir: t.TempDir(), brandingCache: newBrandingLogoCache()}
	logoURL := "https://example.com/logo.png"
	server.config = &config.AppConfig{}
	server.config.Server.Branding.LogoURL = logoURL
	server.brandingCache.set(testBrandingLogoPNG(t), "image/png", logoURL)
	request := httptest.NewRequest(http.MethodGet, "/branding/logo?size=%2050%20", nil)
	response := httptest.NewRecorder()
	server.brandingLogoHandler()(response, request)

	decoded, _, err := image.DecodeConfig(bytes.NewReader(response.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Width != 50 || decoded.Height != 25 {
		t.Fatalf("decoded size = %dx%d, want 50x25", decoded.Width, decoded.Height)
	}
}
