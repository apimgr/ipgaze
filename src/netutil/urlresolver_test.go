package netutil

import (
	"testing"
	"time"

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

func TestURLResolverLearnsWildcardWithinConfiguredWindow(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	cfg := config.DefaultConfig()
	cfg.Server.URLDetection.MinSamples = 3
	cfg.Server.URLDetection.SampleWindow = "1m"
	resolver := NewURLResolver(cfg)
	start := time.Now()
	for index, host := range []string{"example.com", "example.com", "www.example.com", "api.example.com"} {
		resolver.ObserveProxyRequest(host, "https", start.Add(time.Duration(index)*time.Second))
	}
	if got := resolver.WildcardDomain(); got != "*.example.com" {
		t.Fatalf("WildcardDomain() = %q, want *.example.com", got)
	}
	if got := resolver.BaseDomain(); got != "example.com" {
		t.Fatalf("BaseDomain() = %q, want example.com", got)
	}
	if !resolver.HostAllowed("other.example.com") {
		t.Fatal("learned wildcard did not allow a matching subdomain")
	}
}

func TestURLResolverLearningHonorsSampleWindow(t *testing.T) {
	t.Setenv("DOMAIN", "")
	cfg := config.DefaultConfig()
	cfg.Server.URLDetection.MinSamples = 3
	cfg.Server.URLDetection.SampleWindow = "1m"
	resolver := NewURLResolver(cfg)
	start := time.Now()
	resolver.ObserveProxyRequest("example.com", "http", start)
	resolver.ObserveProxyRequest("www.example.com", "http", start.Add(time.Second))
	resolver.ObserveProxyRequest("api.example.com", "http", start.Add(2*time.Second))
	if got := resolver.WildcardDomain(); got != "*.example.com" {
		t.Fatalf("WildcardDomain() = %q, want *.example.com", got)
	}
	resolver.ObserveProxyRequest("new.example.com", "https", start.Add(2*time.Minute))
	if got := resolver.WildcardDomain(); got != "" {
		t.Fatalf("WildcardDomain() after sample expiry = %q, want empty", got)
	}
}

func TestWildcardOriginAllowedRequiresSubdomainBoundary(t *testing.T) {
	for _, test := range []struct {
		origin string
		want   bool
	}{
		{origin: "https://api.example.com", want: true},
		{origin: "http://example.com", want: false},
		{origin: "https://example.com.attacker.test", want: false},
		{origin: "https://user@example.com", want: false},
		{origin: "https://api.example.com/path", want: false},
	} {
		if got := WildcardOriginAllowed(test.origin, "*.example.com"); got != test.want {
			t.Errorf("WildcardOriginAllowed(%q) = %t, want %t", test.origin, got, test.want)
		}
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

func TestResolveFQDNWithSettingsSkipsInvalidDomainEntries(t *testing.T) {
	t.Setenv("DOMAIN", "invalid host,valid.example.com")
	cfg := config.DefaultConfig()
	resolver := NewURLResolver(cfg)

	got, ok := resolveFQDNWithSettings(resolver.current())
	if !ok || got != "valid.example.com" {
		t.Fatalf("resolveFQDNWithSettings() = %q, %t; want valid.example.com, true", got, ok)
	}
}

func TestInvalidHostEnvironment(t *testing.T) {
	cfg := config.DefaultConfig()
	for _, test := range []struct {
		name     string
		domain   string
		hostname string
		want     bool
	}{
		{name: "valid names", domain: "example.com,api.example.com", hostname: "node.example.com"},
		{name: "invalid domain entry", domain: "bad host,example.com", hostname: "node.example.com", want: true},
		{name: "invalid hostname fallback", domain: "example.com", hostname: "singlelabel", want: true},
		{name: "overlay hostname", domain: "example.com", hostname: "service.onion", want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("DOMAIN", test.domain)
			t.Setenv("HOSTNAME", test.hostname)
			if got := invalidHostEnvironment(cfg); got != test.want {
				t.Errorf("invalidHostEnvironment() = %t, want %t", got, test.want)
			}
		})
	}
}
