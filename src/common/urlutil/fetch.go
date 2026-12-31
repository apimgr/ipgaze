// Package urlutil provides SSRF-safe helpers for fetching remote content
// (AI.md "Branding & SEO" → "Remote URL Fetching").
package urlutil

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/ipgaze/src/common/httpretry"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/tor"
)

// FetchRemoteImageConfig configures remote image fetching.
type FetchRemoteImageConfig struct {
	// MaxSize is the max file size in bytes (default: 10MB).
	MaxSize int64
	// Timeout is the request timeout (default: 30s).
	Timeout time.Duration
	// AllowedTypes lists allowed MIME types.
	AllowedTypes []string
	// AllowedSchemes lists allowed URL schemes (default: https only).
	AllowedSchemes []string
}

// DefaultFetchRemoteImageConfig returns safe defaults.
func DefaultFetchRemoteImageConfig() FetchRemoteImageConfig {
	return FetchRemoteImageConfig{
		MaxSize:        10 * 1024 * 1024,
		Timeout:        30 * time.Second,
		AllowedTypes:   []string{"image/png", "image/jpeg", "image/gif", "image/webp", "image/x-icon"},
		AllowedSchemes: []string{"https"},
	}
}

type ipLookup func(context.Context, string) ([]net.IP, error)
type contextDial func(context.Context, string, string) (net.Conn, error)

// ValidateRemoteURL validates a URL before fetching.
func ValidateRemoteURL(rawURL string, cfg FetchRemoteImageConfig) error {
	lookup := func(ctx context.Context, host string) ([]net.IP, error) {
		return net.DefaultResolver.LookupIP(ctx, "ip", host)
	}
	_, err := resolveValidatedURL(context.Background(), rawURL, cfg, lookup)
	return err
}

func resolveValidatedURL(ctx context.Context, rawURL string, cfg FetchRemoteImageConfig, lookup ipLookup) ([]net.IP, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if u.Host == "" || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
		return nil, fmt.Errorf("invalid URL authority")
	}
	allowed := false
	for _, scheme := range cfg.AllowedSchemes {
		if strings.EqualFold(u.Scheme, scheme) {
			allowed = true
			break
		}
	}
	if !allowed {
		return nil, fmt.Errorf("scheme not allowed: %s (allowed: %v)", u.Scheme, cfg.AllowedSchemes)
	}

	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return nil, fmt.Errorf("local or internal hostname not allowed")
	}

	if ip := net.ParseIP(host); ip != nil {
		if isBlockedFetchIP(ip) {
			return nil, fmt.Errorf("private/local IP not allowed: %s", ip)
		}
		return []net.IP{ip}, nil
	}
	ips, err := lookup(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("DNS lookup failed: %w", err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("DNS lookup returned no addresses")
	}
	for _, ip := range ips {
		if isBlockedFetchIP(ip) {
			return nil, fmt.Errorf("private/local IP not allowed: %s resolves to %s", host, ip)
		}
	}
	return ips, nil
}

func validateNotPrivateIPWithLookup(hostname string, lookupIP func(string) ([]net.IP, error)) error {
	ips, err := lookupIP(hostname)
	if err != nil {
		return fmt.Errorf("DNS lookup failed: %w", err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("DNS lookup returned no addresses")
	}
	for _, ip := range ips {
		if isBlockedFetchIP(ip) {
			return fmt.Errorf("private/local IP not allowed: %s resolves to %s", hostname, ip)
		}
	}
	return nil
}

var blockedFetchPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),      // Carrier-grade NAT.
	netip.MustParsePrefix("168.63.129.16/32"),   // Azure platform and metadata address.
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba metadata address.
}

// isBlockedFetchIP reports whether ip is not a public unicast destination.
func isBlockedFetchIP(ip net.IP) bool {
	if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	for _, prefix := range blockedFetchPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// FetchRemoteImage safely fetches an image from a remote URL.
func FetchRemoteImage(ctx context.Context, rawURL string, cfg FetchRemoteImageConfig) ([]byte, string, error) {
	lookup := func(ctx context.Context, host string) ([]net.IP, error) {
		return net.DefaultResolver.LookupIP(ctx, "ip", host)
	}
	shared := tor.NewHTTPClient(cfg.Timeout)
	if transport, ok := shared.Transport.(*http.Transport); ok && transport.DialContext != nil {
		return fetchRemoteImage(ctx, rawURL, cfg, lookup, transport.DialContext)
	}
	return fetchRemoteImage(ctx, rawURL, cfg, lookup, (&net.Dialer{Timeout: cfg.Timeout}).DialContext)
}

func fetchRemoteImage(ctx context.Context, rawURL string, cfg FetchRemoteImageConfig, lookup ipLookup, dial contextDial) ([]byte, string, error) {
	firstIPs, err := resolveValidatedURL(ctx, rawURL, cfg, lookup)
	if err != nil {
		return nil, "", fmt.Errorf("URL validation failed: %w", err)
	}
	firstURL, _ := url.Parse(rawURL)

	var pinsMu sync.RWMutex
	pins := make(map[string][]net.IP)
	setPins := func(u *url.URL, ips []net.IP) {
		pinsMu.Lock()
		pins[pinKey(u)] = ips
		pinsMu.Unlock()
	}
	setPins(firstURL, firstIPs)

	sharedClient := tor.NewHTTPClient(cfg.Timeout)
	baseTransport := sharedClient.Transport
	outboundRoutingConfigured := baseTransport != nil
	if baseTransport == nil {
		baseTransport = http.DefaultTransport
	}
	sharedTransport, ok := baseTransport.(*http.Transport)
	if !ok {
		return nil, "", fmt.Errorf("unsupported server outbound HTTP transport: %T", baseTransport)
	}
	transport := sharedTransport.Clone()
	transport.Proxy = nil
	transport.ForceAttemptHTTP2 = true
	transport.DisableKeepAlives = true
	transport.TLSHandshakeTimeout = 10 * time.Second
	transport.ResponseHeaderTimeout = cfg.Timeout
	dialContext := dial
	if outboundRoutingConfigured {
		dialContext = transport.DialContext
	}
	if dialContext == nil {
		dialContext = (&net.Dialer{Timeout: cfg.Timeout}).DialContext
	}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("invalid dial address: %w", err)
		}
		pinsMu.RLock()
		ips := pins[strings.ToLower(strings.TrimSuffix(host, "."))+":"+port]
		pinsMu.RUnlock()
		if len(ips) == 0 {
			return nil, fmt.Errorf("destination was not resolved and validated")
		}
		var lastErr error
		for _, ip := range ips {
			if isBlockedFetchIP(ip) {
				return nil, fmt.Errorf("connection blocked: %s is a private/local IP", ip)
			}
			pinnedAddress := net.JoinHostPort(ip.String(), port)
			var conn net.Conn
			conn, err = dialContext(ctx, network, pinnedAddress)
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Timeout:   cfg.Timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			ips, err := resolveValidatedURL(req.Context(), req.URL.String(), cfg, lookup)
			if err != nil {
				return fmt.Errorf("redirect blocked: %w", err)
			}
			setPins(req.URL, ips)
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("User-Agent", commonversion.ServerUserAgent())
	req.Header.Set("Accept", strings.Join(cfg.AllowedTypes, ", "))

	resp, err := httpretry.Do(ctx, client, req, 3, time.Second, true)
	if err != nil {
		return nil, "", fmt.Errorf("fetching URL: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("unexpected status: %d", resp.StatusCode)
	}
	contentType := resp.Header.Get("Content-Type")
	typeAllowed := false
	for _, allowedType := range cfg.AllowedTypes {
		if strings.HasPrefix(contentType, allowedType) {
			typeAllowed = true
			break
		}
	}
	if !typeAllowed {
		return nil, "", fmt.Errorf("content type not allowed: %s", contentType)
	}
	limitedReader := io.LimitReader(resp.Body, cfg.MaxSize+1)
	data, err := io.ReadAll(limitedReader)
	if err != nil {
		return nil, "", fmt.Errorf("reading response: %w", err)
	}
	if int64(len(data)) > cfg.MaxSize {
		return nil, "", fmt.Errorf("file too large (max: %d bytes)", cfg.MaxSize)
	}
	return data, contentType, nil
}

func pinKey(u *url.URL) string {
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	return host + ":" + port
}
