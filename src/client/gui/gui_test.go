//go:build gui && (linux || darwin || windows)

package gui

import "testing"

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
