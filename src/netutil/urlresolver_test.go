package netutil

import (
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
)

func TestIsOwnOriginUsesConfiguredListenerOrigins(t *testing.T) {
	t.Setenv("DOMAIN", "example.com,api.example.net")
	cfg := config.DefaultConfig()
	cfg.Server.Port = "8080,8443"
	resolver := NewTrustResolver(config.TrustedProxiesConfig{}, "")
	resolver.SetURLConfig(cfg)
	for _, value := range []string{"http://example.com:8080", "https://api.example.net:8443"} {
		origin, err := url.Parse(value)
		if err != nil {
			t.Fatal(err)
		}
		if !IsOwnOrigin(origin, resolver) {
			t.Errorf("IsOwnOrigin(%q) = false, want true", value)
		}
	}
	origin, _ := url.Parse("http://evil.example:8080")
	if IsOwnOrigin(origin, resolver) {
		t.Fatal("unconfigured origin was accepted")
	}
}

func TestIsOwnOriginUsesLoopbackOnlyWithoutConfiguredDomain(t *testing.T) {
	t.Setenv("DOMAIN", "")
	cfg := config.DefaultConfig()
	cfg.Server.Port = "64580"
	resolver := NewTrustResolver(config.TrustedProxiesConfig{}, "")
	resolver.SetURLConfig(cfg)
	loopback, _ := url.Parse("http://127.0.0.1:64580")
	if !IsOwnOrigin(loopback, resolver) {
		t.Fatal("loopback listener origin was rejected")
	}
	requestHost, _ := url.Parse("http://evil.example:64580")
	if IsOwnOrigin(requestHost, resolver) {
		t.Fatal("arbitrary request Host was accepted as an own origin")
	}
}

func TestIsOwnOriginUsesHTTPSForSingle443AndSSLEnabledPorts(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	for _, test := range []struct {
		port string
		ssl  bool
		want string
	}{
		{port: "443", want: "https://example.com"},
		{port: "8080", ssl: true, want: "https://example.com:8080"},
	} {
		cfg := config.DefaultConfig()
		cfg.Server.Port = test.port
		cfg.Server.SSL.Enabled = config.SSLModeFalse
		if test.ssl {
			cfg.Server.SSL.Enabled = config.SSLModeTrue
		}
		resolver := NewTrustResolver(config.TrustedProxiesConfig{}, "")
		resolver.SetURLConfig(cfg)
		origin, err := url.Parse(test.want)
		if err != nil {
			t.Fatal(err)
		}
		if !IsOwnOrigin(origin, resolver) {
			t.Errorf("IsOwnOrigin(%q) = false for port=%s ssl=%t", test.want, test.port, test.ssl)
		}
		wrongScheme := "http://example.com"
		if test.port != "80" {
			wrongScheme += ":" + test.port
		}
		wrong, _ := url.Parse(wrongScheme)
		if IsOwnOrigin(wrong, resolver) {
			t.Errorf("IsOwnOrigin(%q) = true for HTTPS listener", wrongScheme)
		}
	}
}

func TestIsOwnOriginUsesTrustedProxyLearnedHost(t *testing.T) {
	t.Setenv("DOMAIN", "")
	cfg := config.DefaultConfig()
	cfg.Server.Port = "8080"
	cfg.Server.URLDetection.MinSamples = 1
	cfg.Server.URLDetection.Learning = true
	cfg.Server.URLDetection.LiveReload = true
	resolver := NewTrustResolver(config.TrustedProxiesConfig{}, "")
	resolver.SetURLConfig(cfg)
	resolver.urlResolver.ObserveProxyRequest("public.example.com", "http", time.Now())
	origin, _ := url.Parse("http://public.example.com:8080")
	if !IsOwnOrigin(origin, resolver) {
		t.Fatal("trusted-proxy learned host origin was rejected")
	}
}

func TestIsOwnOriginUsesOverlayHTTPOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "")
	cfg := config.DefaultConfig()
	cfg.Server.Port = "8080"
	resolver := NewTrustResolver(config.TrustedProxiesConfig{}, "")
	resolver.SetURLConfig(cfg)
	resolver.SetOnionAddress("exampleonionaddress.onion")
	origin, _ := url.Parse("http://exampleonionaddress.onion")
	if !IsOwnOrigin(origin, resolver) {
		t.Fatal("Tor overlay HTTP origin was rejected")
	}
}

func TestBuildStartupURLUsesConfiguredURLSettings(t *testing.T) {
	t.Setenv("DOMAIN", "example.test,other.test")
	cfg := config.DefaultConfig()
	cfg.Server.Mode = "development"
	cfg.Server.Port = "8080,8443"
	cfg.Server.BasePath = "/mounted/"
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
	for index, host := range []string{"example.com", "example.com", "example.com", "www.example.com", "www.example.com", "www.example.com", "api.example.com"} {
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

func TestURLResolverHostAllowedWithoutDomainRequiresOwnIdentity(t *testing.T) {
	t.Setenv("DOMAIN", "")
	serverConfig := config.DefaultConfig()
	resolver := NewURLResolver(serverConfig)
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	if !resolver.HostAllowed(hostname) {
		t.Errorf("HostAllowed(%q) = false, want own system hostname allowed", hostname)
	}
	for _, host := range []string{"evil.example", "localhost", "127.0.0.1", "::1"} {
		if resolver.HostAllowed(host) {
			t.Errorf("HostAllowed(%q) = true, want false", host)
		}
	}
}

func TestURLResolverLearningHonorsSampleWindow(t *testing.T) {
	t.Setenv("DOMAIN", "")
	cfg := config.DefaultConfig()
	cfg.Server.URLDetection.MinSamples = 3
	cfg.Server.URLDetection.SampleWindow = "1m"
	resolver := NewURLResolver(cfg)
	start := time.Now()
	for index, host := range []string{"example.com", "example.com", "example.com", "www.example.com", "www.example.com", "www.example.com"} {
		resolver.ObserveProxyRequest(host, "http", start.Add(time.Duration(index)*time.Second))
	}
	if got := resolver.WildcardDomain(); got != "*.example.com" {
		t.Fatalf("WildcardDomain() = %q, want *.example.com", got)
	}
	resolver.ObserveProxyRequest("new.example.com", "https", start.Add(2*time.Minute))
	if got := resolver.WildcardDomain(); got != "" {
		t.Fatalf("WildcardDomain() after sample expiry = %q, want empty", got)
	}
}

func TestURLResolverWildcardThresholdIsPerHost(t *testing.T) {
	t.Setenv("DOMAIN", "")
	cfg := config.DefaultConfig()
	cfg.Server.URLDetection.MinSamples = 3
	resolver := NewURLResolver(cfg)
	start := time.Now()
	for index, host := range []string{"example.com", "www.example.com", "example.com", "www.example.com"} {
		resolver.ObserveProxyRequest(host, "http", start.Add(time.Duration(index)*time.Second))
	}
	if got := resolver.WildcardDomain(); got != "" {
		t.Fatalf("WildcardDomain() below per-host threshold = %q, want empty", got)
	}
	if got := resolver.current().learnedDomains; len(got) != 0 {
		t.Fatalf("learned domains below per-host threshold = %v, want none", got)
	}
	resolver.ObserveProxyRequest("example.com", "http", start.Add(4*time.Second))
	if got := resolver.WildcardDomain(); got != "" {
		t.Fatalf("WildcardDomain() with only apex qualified = %q, want empty", got)
	}
	resolver.ObserveProxyRequest("www.example.com", "http", start.Add(5*time.Second))
	if got := resolver.WildcardDomain(); got != "*.example.com" {
		t.Fatalf("WildcardDomain() after both hosts qualify = %q, want *.example.com", got)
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

func TestBuildStartupURLUsesConfiguredHTTPSListenerPort(t *testing.T) {
	t.Setenv("DOMAIN", "example.test")
	cfg := config.DefaultConfig()
	cfg.Server.Mode = "development"
	cfg.Server.Port = "8080"
	cfg.Server.SSL.Enabled = config.SSLModeTrue
	resolver := NewURLResolver(cfg)

	got, ok := resolver.BuildStartupURL("")
	if !ok || got != "https://example.test:8080" {
		t.Fatalf("BuildStartupURL() = %q, %t; want https://example.test:8080, true", got, ok)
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

func TestConfiguredURLDomainsValidateByMode(t *testing.T) {
	t.Setenv("DOMAIN", "https://Example.test/path,192.0.2.1,good.example.com,site.onion")
	if got := configuredURLDomains("production"); len(got) != 1 || got[0] != "good.example.com" {
		t.Errorf("configuredURLDomains(production) = %v; want [good.example.com]", got)
	}
	if got := configuredURLDomains("development"); len(got) != 2 || got[0] != "example.test" || got[1] != "good.example.com" {
		t.Errorf("configuredURLDomains(development) = %v; want [example.test good.example.com]", got)
	}
}

func TestResolveFQDNWithSettingsSkipsInvalidDomainEntries(t *testing.T) {
	t.Setenv("DOMAIN", "invalid host,https://Valid.Example.com:8443/path")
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
		{name: "normalized domain entries", domain: "https://Example.com:8443/path", hostname: "node.example.com"},
		{name: "unsupported domain scheme", domain: "ftp://example.com", hostname: "node.example.com", want: true},
		{name: "IP domain", domain: "https://192.0.2.1:8443", hostname: "node.example.com", want: true},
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
