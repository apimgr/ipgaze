//go:build gui && (linux || darwin || windows)

package gui

import (
	"net/http"
	"testing"
)

func TestSetupControlLabels(t *testing.T) {
	if got := defaultLabel("en", true); got != "[x] Set as default server" {
		t.Fatalf("defaultLabel(enabled) = %q", got)
	}
	if got := defaultLabel("en", false); got != "[ ] Set as default server" {
		t.Fatalf("defaultLabel(disabled) = %q", got)
	}
	if got := autostartLabel("en", true); got != "[x] Start automatically on login" {
		t.Fatalf("autostartLabel(enabled) = %q", got)
	}
	if got := autostartLabel("en", false); got != "[ ] Start automatically on login" {
		t.Fatalf("autostartLabel(disabled) = %q", got)
	}
}

func TestClientIdentityTitleIncludesBinaryVersionAndServer(t *testing.T) {
	identity, server, title := clientIdentityTitle("renamed-cli", "1.2.3", " https://api.example.test ", "en")
	if identity != "renamed-cli: 1.2.3" {
		t.Errorf("identity line = %q, want renamed binary and version", identity)
	}
	if server != "server: https://api.example.test" {
		t.Errorf("server line = %q, want trimmed server URL", server)
	}
	if title != identity+" — "+server {
		t.Errorf("window title = %q, want both identity lines", title)
	}
}

func TestNewLocalizedRequestSetsLanguageOnEveryProbe(t *testing.T) {
	for _, path := range []string{"/api/v1/server/healthz", "/api/v1/server/auth/check"} {
		req, err := newLocalizedRequest(http.MethodGet, "https://example.test"+path, "fr", "ipgaze-test/1", "secret")
		if err != nil {
			t.Fatalf("newLocalizedRequest(%q): %v", path, err)
		}
		if got := req.Header.Get("Accept-Language"); got != "fr" {
			t.Errorf("%s Accept-Language = %q, want fr", path, got)
		}
		if got := req.Header.Get("Authorization"); got != "Bearer secret" {
			t.Errorf("%s Authorization = %q, want supplied bearer", path, got)
		}
	}
}
