package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
)

func TestDebugComponentsRequiresOperatorTokenAndUsesSharedPageShell(t *testing.T) {
	t.Setenv("DEBUG", "true")
	srv := testServer()
	srv.SetConfig(&config.AppConfig{Server: config.ServerConfig{Debug: config.DebugConfig{RuntimeEndpoints: true}}})
	srv.SetOperatorToken("debug-components-token")
	handler := srv.Handler()
	ts := httptest.NewServer(handler)
	defer ts.Close()

	_, status, err := httpGetBearer(ts.URL+"/debug/components?theme=light&dir=rtl", "text/html", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated component gallery status = %d, want %d", status, http.StatusUnauthorized)
	}

	body, status, err := httpGetBearer(ts.URL+"/debug/components?theme=light&dir=rtl", "text/html", "", "debug-components-token")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Fatalf("authenticated component gallery status = %d, want %d; body=%q", status, http.StatusOK, body)
	}
	for _, want := range []string{
		`<html lang="en" dir="rtl" class="theme-light"`,
		`<main id="main-content"`,
		`<h1 class="page-title">Component gallery</h1>`,
		`class="btn btn-primary"`,
		`class="toggle-track"`,
		`class="badge badge-warning"`,
		`class="table-wrapper"`,
		`class="hub-link"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("component gallery does not contain %q", want)
		}
	}
}
