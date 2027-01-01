package netutil

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apimgr/ipgaze/src/common/domainutil"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/ssl"
	"golang.org/x/net/publicsuffix"
)

type urlResolverSettings struct {
	domains         []string
	mode            string
	detection       config.URLDetectionConfig
	baseURLPath     string
	port            string
	sslEnabled      bool
	learnedPrimary  string
	learnedBase     string
	learnedWildcard string
	learnedDomains  []string
	learnedProto    string
}

// URLResolver stores one immutable effective URL configuration snapshot.
// Updates replace the snapshot atomically so requests never see partial settings.
type URLResolver struct {
	settings     atomic.Pointer[urlResolverSettings]
	learningMu   sync.Mutex
	observations []urlDomainObservation
}

type urlDomainObservation struct {
	host  string
	proto string
	at    time.Time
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
		mode:        strings.TrimSpace(cfg.Server.Mode),
		detection:   cfg.Server.URLDetection,
		baseURLPath: cfg.Server.BasePath,
		port:        cfg.Server.Port,
		sslEnabled:  effectiveSSLForURL(cfg),
	}
	settings.domains = configuredURLDomains(settings.mode)
	resolver.learningMu.Lock()
	if previous := resolver.settings.Load(); previous != nil {
		settings.learnedPrimary = previous.learnedPrimary
		settings.learnedBase = previous.learnedBase
		settings.learnedWildcard = previous.learnedWildcard
		settings.learnedProto = previous.learnedProto
	}
	resolver.publishLearningState(settings, time.Now())
	resolver.learningMu.Unlock()
}

func effectiveSSLForURL(cfg *config.AppConfig) bool {
	if cfg == nil {
		return false
	}
	switch cfg.Server.SSL.Enabled {
	case config.SSLModeTrue:
		return true
	case config.SSLModeFalse:
		return false
	}
	if cfg.Server.SSL.LetsEncrypt.Enabled {
		return true
	}
	mode := strings.TrimSpace(cfg.Server.Mode)
	domains := configuredURLDomains(mode)
	fqdn := startupURLHost(&urlResolverSettings{mode: mode, domains: domains})
	if fqdn != "" {
		domains = append([]string{fqdn}, domains...)
	}
	domains = append(domains, cfg.Server.SSL.LetsEncrypt.Domains...)
	manager := ssl.NewSSLManager(ssl.SSLManagerConfig{
		CertPath: filepath.Join(config.ConfigDirectory(), "ssl"),
		CertFile: cfg.Server.SSL.Cert,
		KeyFile:  cfg.Server.SSL.Key,
	})
	return manager.HasValidCertificate(domains)
}

// ObserveProxyRequest records a validated host and protocol from a trusted proxy.
func (resolver *URLResolver) ObserveProxyRequest(host, proto string, now time.Time) {
	if resolver == nil {
		return
	}
	host, ok := validatedRequestHost(host)
	if !ok {
		return
	}
	proto = strings.ToLower(strings.TrimSpace(proto))
	if proto != "http" && proto != "https" {
		return
	}
	resolver.learningMu.Lock()
	defer resolver.learningMu.Unlock()
	settings := cloneURLResolverSettings(resolver.current())
	if !eligibleURLObservation(host, settings) {
		return
	}
	window := urlSampleWindow(settings.detection.SampleWindow)
	resolver.pruneObservations(now.Add(-window))
	if len(resolver.observations) >= 4096 {
		resolver.observations = append([]urlDomainObservation(nil), resolver.observations[len(resolver.observations)-4095:]...)
	}
	resolver.observations = append(resolver.observations, urlDomainObservation{host: host, proto: proto, at: now})
	resolver.publishLearningState(settings, now)
}

func (resolver *URLResolver) publishLearningState(settings *urlResolverSettings, now time.Time) {
	window := urlSampleWindow(settings.detection.SampleWindow)
	resolver.pruneObservations(now.Add(-window))
	if settings.detection.Learning && settings.detection.LiveReload && len(settings.domains) < 2 {
		settings.learnedPrimary, settings.learnedBase, settings.learnedWildcard, settings.learnedDomains = inferObservedDomains(resolver.observations, settings)
		if len(resolver.observations) > 0 {
			latestProto := resolver.observations[len(resolver.observations)-1].proto
			if settings.learnedProto != "" && settings.learnedProto != latestProto && settings.detection.LogChanges {
				if settings.learnedProto == "http" && latestProto == "https" {
					log.Printf("INFO: upgraded detected public protocol from http to https")
				} else {
					log.Printf("WARN: detected public protocol changed from %s to %s", settings.learnedProto, latestProto)
				}
			}
			settings.learnedProto = latestProto
		}
	} else {
		settings.learnedPrimary = ""
		settings.learnedBase = ""
		settings.learnedWildcard = ""
		settings.learnedDomains = nil
		settings.learnedProto = ""
	}
	resolver.settings.Store(settings)
}

func cloneURLResolverSettings(settings *urlResolverSettings) *urlResolverSettings {
	if settings == nil {
		return &urlResolverSettings{}
	}
	cloned := *settings
	cloned.domains = append([]string(nil), settings.domains...)
	cloned.learnedDomains = append([]string(nil), settings.learnedDomains...)
	return &cloned
}

func (resolver *URLResolver) pruneObservations(cutoff time.Time) {
	first := 0
	for first < len(resolver.observations) && resolver.observations[first].at.Before(cutoff) {
		first++
	}
	if first > 0 {
		resolver.observations = append([]urlDomainObservation(nil), resolver.observations[first:]...)
	}
}

func inferObservedDomains(observations []urlDomainObservation, settings *urlResolverSettings) (string, string, string, []string) {
	minimum := settings.detection.MinSamples
	if minimum < 1 {
		minimum = 3
	}
	counts := make(map[string]int)
	latest := make(map[string]time.Time)
	for _, observation := range observations {
		counts[observation.host]++
		latest[observation.host] = observation.at
	}
	qualified := make(map[string]int)
	for host, count := range counts {
		if count >= minimum {
			qualified[host] = count
		}
	}
	primary := ""
	domainsByBase := make(map[string]struct{})
	mostRecent := ""
	for _, observation := range observations {
		if _, ok := qualified[observation.host]; !ok {
			continue
		}
		if net.ParseIP(observation.host) == nil {
			domainsByBase[urlDomainBase(observation.host)] = struct{}{}
		}
		if mostRecent == "" || observation.at.After(latest[mostRecent]) {
			mostRecent = observation.host
		}
	}
	preferDomain := len(domainsByBase) > 0
	for host := range qualified {
		if preferDomain && net.ParseIP(host) != nil {
			continue
		}
		if primary == "" || counts[host] > counts[primary] || counts[host] == counts[primary] && latest[host].After(latest[primary]) || counts[host] == counts[primary] && latest[host].Equal(latest[primary]) && strings.HasPrefix(primary, "www.") && !strings.HasPrefix(host, "www.") {
			primary = host
		}
	}
	if len(domainsByBase) > 1 {
		primary = mostRecent
		if settings.detection.LogChanges && primary != settings.learnedPrimary {
			log.Printf("WARN: conflicting proxy host domains observed; using most recent host %s", primary)
		}
	}
	if len(settings.domains) == 1 {
		primary = settings.domains[0]
	}
	base := urlDomainBase(primary)
	if base == "" && len(settings.domains) == 1 {
		base = urlDomainBase(settings.domains[0])
	}
	learned := make([]string, 0, len(qualified))
	distinct := make(map[string]struct{})
	for host := range qualified {
		learned = append(learned, host)
		if urlDomainBase(host) == base && base != "" {
			distinct[host] = struct{}{}
		}
	}
	for _, host := range settings.domains {
		if urlDomainBase(host) == base && base != "" {
			distinct[host] = struct{}{}
		}
	}
	wildcard := ""
	if len(distinct) >= 2 {
		wildcard = "*." + base
	}
	if settings.detection.LogChanges && primary != "" && primary != settings.learnedPrimary {
		if settings.learnedPrimary == "" {
			log.Printf("INFO: learned public hostname %s", primary)
		} else if net.ParseIP(settings.learnedPrimary) != nil && net.ParseIP(primary) == nil {
			log.Printf("INFO: upgraded learned public hostname from IP to %s", primary)
		} else {
			log.Printf("WARN: learned public hostname changed from %s to %s", settings.learnedPrimary, primary)
		}
	}
	if settings.detection.LogChanges && wildcard != "" && wildcard != settings.learnedWildcard {
		log.Printf("INFO: inferred public hostname wildcard %s", wildcard)
	}
	return primary, base, wildcard, learned
}

func urlSampleWindow(value string) time.Duration {
	window, err := time.ParseDuration(strings.TrimSpace(value))
	if err != nil || window <= 0 {
		return 5 * time.Minute
	}
	return window
}

func (resolver *URLResolver) current() *urlResolverSettings {
	if resolver != nil {
		if settings := resolver.settings.Load(); settings != nil {
			return settings
		}
	}
	return NewURLResolver(config.GetCurrentServerConfig()).settings.Load()
}

func requestURLResolver(tr *TrustResolver) *URLResolver {
	if tr != nil && tr.urlResolver != nil {
		return tr.urlResolver
	}
	return NewURLResolver(config.GetCurrentServerConfig())
}

// ConfigureURLResolver replaces the process startup resolver after config load
// and reload. Request resolvers use their matching TrustResolver snapshot.
func ConfigureURLResolver(cfg *config.AppConfig) {
	resolver := processURLResolver()
	resolver.Update(cfg)
}

// WarnInvalidHostEnvironment logs once when startup host variables contain an
// invalid value; invalid entries are ignored during host resolution.
func WarnInvalidHostEnvironment(cfg *config.AppConfig) {
	if invalidHostEnvironment(cfg) {
		log.Printf("WARN: invalid DOMAIN or HOSTNAME environment host values were ignored")
	}
}

func invalidHostEnvironment(cfg *config.AppConfig) bool {
	mode := "production"
	if cfg != nil && strings.TrimSpace(cfg.Server.Mode) != "" {
		mode = strings.TrimSpace(cfg.Server.Mode)
	}
	invalid := false
	for _, entry := range strings.Split(os.Getenv("DOMAIN"), ",") {
		host := domainutil.NormalizeDomainEntry(entry)
		if host == "" && strings.TrimSpace(entry) != "" {
			invalid = true
			continue
		}
		if host != entry {
			log.Printf("INFO: normalized DOMAIN entry %q to %q", strings.TrimSpace(entry), host)
		}
		if host != "" && !validStartupHostname(host, mode) {
			invalid = true
		}
	}
	hostname := strings.TrimSpace(os.Getenv("HOSTNAME"))
	return invalid || hostname != "" && !validStartupHostname(hostname, mode)
}

// ShareTrustURLResolver makes request and process-level URL helpers use one snapshot.
func ShareTrustURLResolver(tr *TrustResolver) {
	if tr != nil && tr.urlResolver != nil {
		startupURLResolver.Store(tr.urlResolver)
	}
}

func processURLResolver() *URLResolver {
	if resolver := startupURLResolver.Load(); resolver != nil {
		return resolver
	}
	resolver := NewURLResolver(config.GetCurrentServerConfig())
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
		if port == "" {
			port = "443"
		}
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
	if len(settings.domains) == 0 && settings.learnedPrimary != "" {
		return settings.learnedPrimary
	}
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
	if settings.learnedBase != "" && len(settings.domains) == 0 {
		return settings.learnedBase
	}
	if len(settings.domains) == 0 {
		return urlDomainBase(startupURLHost(settings))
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
		return settings.learnedWildcard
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

func (resolver *URLResolver) HostAllowed(host string) bool {
	settings := resolver.current()
	host, ok := validatedRequestHost(host)
	if !ok || isLoopbackHost(host) {
		return false
	}
	for _, domain := range settings.domains {
		if host == domain {
			return true
		}
	}
	for _, domain := range settings.learnedDomains {
		if host == domain {
			return true
		}
	}
	wildcard := resolver.WildcardDomain()
	if wildcard == "" {
		if len(settings.domains) > 0 {
			return false
		}
		_, allowed := ownOriginHosts(settings, nil)[host]
		return allowed
	}
	base := strings.TrimPrefix(wildcard, "*.")
	return host != base && strings.HasSuffix(host, "."+base)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && address.IsLoopback()
}

func (resolver *URLResolver) CanLearnDomains() bool {
	settings := resolver.current()
	return settings.detection.Learning && settings.detection.LiveReload && len(settings.domains) < 2
}

func (resolver *URLResolver) CanLearnProxyHost(host string) bool {
	if resolver == nil {
		return false
	}
	settings := resolver.current()
	host, ok := validatedRequestHost(host)
	return ok && eligibleURLObservation(host, settings)
}

func eligibleURLObservation(host string, settings *urlResolverSettings) bool {
	if !settings.detection.Learning || !settings.detection.LiveReload || len(settings.domains) > 1 {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		if !isPublicIP(ip) {
			return false
		}
	} else if !validStartupHostname(host, settings.mode) {
		return false
	}
	if len(settings.domains) == 1 {
		base := urlDomainBase(settings.domains[0])
		if host != settings.domains[0] && base != "" && host != base && !strings.HasSuffix(host, "."+base) {
			return false
		}
	}
	return true
}

func (resolver *URLResolver) ObserveTrustedRequest(r *http.Request) {
	if r == nil || !resolver.CanLearnDomains() {
		return
	}
	for _, name := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
		value := firstHeaderValue(r.Header.Get(name))
		if value == "" {
			continue
		}
		resolver.ObserveProxyRequest(value, getProto(r, true), time.Now())
		return
	}
}

func configuredURLDomains(mode string) []string {
	var domains []string
	for _, value := range domainutil.NormalizeDomainEntries(os.Getenv("DOMAIN")) {
		if domain, ok := validatedRequestHost(value); ok && net.ParseIP(domain) == nil && validStartupHostname(domain, mode) && !strings.HasSuffix(domain, ".onion") && !strings.HasSuffix(domain, ".i2p") && !strings.HasSuffix(domain, ".exit") {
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

// WildcardOriginAllowed checks whether an origin's hostname matches a learned wildcard.
func WildcardOriginAllowed(origin, wildcard string) bool {
	base := strings.TrimPrefix(strings.TrimSpace(wildcard), "*.")
	if base == "" || base == wildcard {
		return false
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" && parsed.Path != "/" {
		return false
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return false
	}
	host, ok := validatedRequestHost(parsed.Host)
	if !ok || net.ParseIP(host) != nil {
		return false
	}
	host = strings.ToLower(host)
	base = strings.ToLower(base)
	return host != base && strings.HasSuffix(host, "."+base)
}
