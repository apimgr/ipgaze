package netutil

import (
	"testing"

	"github.com/apimgr/ipgaze/src/config"
)

func TestBuildStartupURLUsesConfiguredURLSettings(t *testing.T) {
	t.Setenv("DOMAIN", "example.test,other.test")
	cfg := config.DefaultConfig()
	cfg.Server.Mode = "development"
	cfg.Server.Port = "8080,8443"
	cfg.Server.BaseURL = "/mounted/"
	resolver := NewURLResolver(cfg)

	got, ok := resolver.BuildStartupURL("/status")
	if !ok || got != "https://example.test:8443/mounted/status" {
		t.Fatalf("BuildStartupURL() = %q, %t; want https://example.test:8443/mounted/status, true", got, ok)
	}
}

func TestBuildStartupURLUsesHTTPSDefaultPort(t *testing.T) {
	t.Setenv("DOMAIN", "example.test")
	cfg := config.DefaultConfig()
	cfg.Server.Mode = "development"
	cfg.Server.Port = "8080"
	cfg.Server.SSL.Enabled = true
	resolver := NewURLResolver(cfg)

	got, ok := resolver.BuildStartupURL("")
	if !ok || got != "https://example.test" {
		t.Fatalf("BuildStartupURL() = %q, %t; want https://example.test, true", got, ok)
	}
}

func TestStartupHostnameValidationUsesMode(t *testing.T) {
	tests := []struct {
		host string
		mode string
		want bool
	}{
		{host: "api.example.com", mode: "production", want: true},
		{host: "localhost", mode: "production", want: false},
		{host: "192.168.1.1", mode: "development", want: false},
		{host: "api.example.test", mode: "production", want: false},
		{host: "api.example.test", mode: "development", want: true},
		{host: "singlelabel", mode: "development", want: false},
	}
	for _, tt := range tests {
		if got := validStartupHostname(tt.host, tt.mode); got != tt.want {
			t.Errorf("validStartupHostname(%q, %q) = %t; want %t", tt.host, tt.mode, got, tt.want)
		}
	}
}
