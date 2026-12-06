package netutil

import (
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"

	"github.com/apimgr/ipgaze/src/config"
	"golang.org/x/net/publicsuffix"
)

type urlResolverSettings struct {
	domains     []string
	mode        string
	detection   config.URLDetectionConfig
	baseURLPath string
	port        string
	sslEnabled  bool
}

// URLResolver stores one immutable effective URL configuration snapshot.
// Updates replace the snapshot atomically so requests never see partial settings.
type URLResolver struct {
	settings atomic.Pointer[urlResolverSettings]
}

var startupURLResolver atomic.Pointer[URLResolver]

// NewURLResolver creates a resolver from the effective server URL settings.
func NewURLResolver(cfg *config.AppConfig) *URLResolver {
	resolver := &URLResolver{}
	resolver.Update(cfg)
	return resolver
}

// Update atomically replaces the resolver's URL configuration snapshot.
func (resolver *URLResolver) Update(cfg *config.AppConfig) {
	if resolver == nil {
		return
	}
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	settings := &urlResolverSettings{
		domains:     configuredURLDomains(),
		mode:        strings.TrimSpace(cfg.Server.Mode),
		detection:   cfg.Server.URLDetection,
		baseURLPath: cfg.Server.BaseURL,
		port:        cfg.Server.Port,
		sslEnabled:  cfg.Server.SSL.Enabled,
	}
	resolver.settings.Store(settings)
}

func (resolver *URLResolver) current() *urlResolverSettings {
	if resolver != nil {
		if settings := resolver.settings.Load(); settings != nil {
			return settings
		}
	}
	return NewURLResolver(config.Get()).settings.Load()
}

func requestURLResolver(tr *TrustResolver) *URLResolver {
	if tr != nil && tr.urlResolver != nil {
		return tr.urlResolver
	}
	return NewURLResolver(config.Get())
}

// ConfigureURLResolver replaces the process startup resolver after config load
// and reload. Request resolvers use their matching TrustResolver snapshot.
func ConfigureURLResolver(cfg *config.AppConfig) {
	startupURLResolver.Store(NewURLResolver(cfg))
}

func processURLResolver() *URLResolver {
	if resolver := startupURLResolver.Load(); resolver != nil {
		return resolver
	}
	resolver := NewURLResolver(config.Get())
	if startupURLResolver.CompareAndSwap(nil, resolver) {
		return resolver
	}
	return startupURLResolver.Load()
}

// BuildStartupURL builds an absolute URL from configured settings only.
// It returns false when no safe startup host can be resolved.
func BuildStartupURL(path string) (string, bool) {
	return processURLResolver().BuildStartupURL(path)
}

// BuildStartupURL builds an absolute URL without using request-only headers.
func (resolver *URLResolver) BuildStartupURL(path string) (string, bool) {
	settings := resolver.current()
	host := startupURLHost(settings)
	if host == "" {
		return "", false
	}

	proto := "http"
	port := strings.TrimSpace(settings.port)
	if httpPort, httpsPort, split := strings.Cut(port, ","); split {
		port = strings.TrimSpace(httpPort)
		if strings.TrimSpace(httpsPort) != "" {
			proto = "https"
			port = strings.TrimSpace(httpsPort)
		}
	} else if settings.sslEnabled {
		proto = "https"
		port = "443"
	}
	if port != "" {
		validated, valid := validatedPort(port)
		if !valid {
			return "", false
		}
		port = validated
	}
	if (proto == "http" && port == "80") || (proto == "https" && port == "443") {
		port = ""
	}
	path = startupURLPath(settings.baseURLPath, path)
	authority := host
	if net.ParseIP(host) != nil && strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	if port != "" {
		authority = net.JoinHostPort(host, port)
	}
	return fmt.Sprintf("%s://%s%s", proto, authority, path), true
}

func startupURLPath(baseURLPath, path string) string {
	prefix := normalizeBaseURLPath(baseURLPath)
	path = strings.TrimSpace(path)
	if path != "" && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if prefix == "/" {
		return path
	}
	if path == "" || path == "/" {
		return prefix
	}
	if path == prefix || strings.HasPrefix(path, prefix+"/") {
		return path
	}
	return prefix + "/" + strings.TrimLeft(path, "/")
}

func startupURLHost(settings *urlResolverSettings) string {
	for _, domain := range settings.domains {
		if validStartupHostname(domain, settings.mode) && !strings.EqualFold(domain, "localhost") {
			return domain
		}
	}
	for _, candidate := range startupHostnameCandidates() {
		if validStartupHostname(candidate, settings.mode) && !strings.EqualFold(candidate, "localhost") {
			return candidate
		}
	}
	if ipv6 := getGlobalIPv6(); ipv6 != "" {
		return ipv6
	}
	return getGlobalIPv4()
}

func startupHostnameCandidates() []string {
	var candidates []string
	if hostname, err := os.Hostname(); err == nil {
		candidates = append(candidates, hostname)
	}
	candidates = append(candidates, os.Getenv("HOSTNAME"))
	return candidates
}

func validStartupHostname(host, mode string) bool {
	host, ok := validatedRequestHost(host)
	if !ok || net.ParseIP(host) != nil {
		return false
	}
	lower := strings.ToLower(host)
	devMode := strings.EqualFold(strings.TrimSpace(mode), "development")
	if lower == "localhost" {
		return devMode
	}
	if !strings.Contains(lower, ".") || strings.HasSuffix(lower, ".onion") || strings.HasSuffix(lower, ".i2p") || strings.HasSuffix(lower, ".exit") {
		return false
	}
	_, icann := publicsuffix.PublicSuffix(lower)
	if hasDevelopmentTLD(lower) {
		return devMode
	}
	if !devMode && !icann {
		return false
	}
	_, err := publicsuffix.EffectiveTLDPlusOne(lower)
	return err == nil
}

func hasDevelopmentTLD(host string) bool {
	for _, tld := range devOnlyTLDs {
		if host == tld || strings.HasSuffix(host, "."+tld) {
			return true
		}
	}
	return false
}

// GetBaseDomain returns the configured primary domain's registrable base.
func GetBaseDomain() string {
	return processURLResolver().BaseDomain()
}

// BaseDomain returns the registrable base for the configured primary domain.
func (resolver *URLResolver) BaseDomain() string {
	settings := resolver.current()
	if len(settings.domains) == 0 {
		if host, ok := ResolveStartupFQDN(); ok {
			return extractBaseDomain(host)
		}
		return ""
	}
	return urlDomainBase(settings.domains[0])
}

// GetWildcardDomain returns the inferred wildcard when configured domains
// share one base domain.
func GetWildcardDomain() string {
	return processURLResolver().WildcardDomain()
}

// WildcardDomain returns a wildcard only when configured domains share a base.
func (resolver *URLResolver) WildcardDomain() string {
	settings := resolver.current()
	if len(settings.domains) < 2 {
		return ""
	}
	base := urlDomainBase(settings.domains[0])
	if base == "" {
		return ""
	}
	for _, domain := range settings.domains[1:] {
		if urlDomainBase(domain) != base {
			return ""
		}
	}
	return "*." + base
}

func configuredURLDomains() []string {
	var domains []string
	for _, value := range strings.Split(strings.TrimSpace(os.Getenv("DOMAIN")), ",") {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if strings.Contains(value, ":") && net.ParseIP(value) == nil {
			continue
		}
		if domain, ok := validatedRequestHost(value); ok {
			domains = append(domains, domain)
		}
	}
	return domains
}

func urlDomainBase(domain string) string {
	if base := extractBaseDomain(domain); base != "" {
		return base
	}
	labels := strings.Split(domain, ".")
	if len(labels) >= 2 {
		return strings.Join(labels[len(labels)-2:], ".")
	}
	return ""
}
