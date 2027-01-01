package netutil

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sync"

	"github.com/apimgr/ipgaze/src/config"
)

// TrustResolver checks IP and CIDR proxy entries and auto-trusts the /24 (IPv4)
// or /64 (IPv6) subnet containing the server's listen address per AI.md PART 12.
type TrustResolver struct {
	clientIPHeader string
	// listenCIDR is the /24 (IPv4) or /64 (IPv6) derived from the server's bind address.
	listenCIDR netip.Prefix
	// additional holds validated IP and CIDR entries from proxy.trusted.
	additional []string
	// BaseURLPath is the configured mount prefix used when no trusted proxy provides one.
	BaseURLPath string
	mu          sync.RWMutex
	urlResolver *URLResolver
	// OnionAddress is the live .onion hostname published by the Tor manager (AI.md PART 12).
	// When non-empty, requests whose Host header matches this value are Tor requests (priority 0).
	OnionAddress string
	// I2PAddress is the .b32.i2p hostname derived from the I2P eepsite destination
	// (AI.md PART 31.2). When non-empty, requests whose Host header matches this
	// value are I2P requests, trusted for FQDN resolution exactly like Tor (priority 0).
	I2PAddress string
}

type urlObservationContextKey struct{}

// NewTrustResolver creates a resolver from TrustedProxiesConfig and the server's listen address.
// listenAddr must be a bare IP (not host:port). Pass "" or "0.0.0.0" or "::" to skip /24 auto-trust.
// Only IP and CIDR entries are accepted in cfg.Trusted.
func NewTrustResolver(cfg config.TrustedProxiesConfig, listenAddr string) *TrustResolver {
	tr := &TrustResolver{
		additional:     cfg.Trusted,
		clientIPHeader: cfg.IPHeader,
		urlResolver:    NewURLResolver(config.GetCurrentServerConfig()),
	}
	if tr.clientIPHeader == "" {
		tr.clientIPHeader = "auto"
	}
	// Derive a subnet from the listen address so a sidecar proxy on the same Docker network
	// is automatically trusted without manual config.
	if listenAddr != "" && listenAddr != "0.0.0.0" && listenAddr != "::" && listenAddr != "[::]" {
		if addr, ok := ParseClientIP(listenAddr); ok {
			var cidrStr string
			if addr.Is4() {
				prefix, _ := addr.Prefix(24)
				cidrStr = prefix.Masked().String()
			} else {
				prefix, _ := addr.Prefix(64)
				cidrStr = prefix.Masked().String()
			}
			tr.listenCIDR, _ = netip.ParsePrefix(cidrStr)
		}
	}
	return tr
}

// SetURLConfig atomically refreshes the URL settings used by this resolver.
func (tr *TrustResolver) SetURLConfig(cfg *config.AppConfig) {
	if tr != nil && tr.urlResolver != nil {
		tr.urlResolver.Update(cfg)
	}
}

// CanLearnURLDomains reports whether current URL settings permit proxy learning.
func (tr *TrustResolver) CanLearnURLDomains() bool {
	return tr != nil && tr.urlResolver != nil && tr.urlResolver.CanLearnDomains()
}

// CanLearnURLRequest verifies trusted-proxy and domain eligibility for CORS learning.
func (tr *TrustResolver) CanLearnURLRequest(r *http.Request) bool {
	if tr == nil || tr.urlResolver == nil || r == nil || !tr.IsTrustedPeer(r) || !tr.CanLearnURLDomains() {
		return false
	}
	host := firstHeaderValue(r.Header.Get("X-Forwarded-Host"))
	return host != "" && tr.urlResolver.CanLearnProxyHost(host)
}

// ObserveTrustedURLRequest records URL settings only when the direct peer is trusted.
func (tr *TrustResolver) ObserveTrustedURLRequest(r *http.Request) {
	if tr == nil || tr.urlResolver == nil || r == nil || !tr.IsTrustedPeer(r) {
		return
	}
	if observed, _ := r.Context().Value(urlObservationContextKey{}).(bool); observed {
		return
	}
	*r = *r.WithContext(context.WithValue(r.Context(), urlObservationContextKey{}, true))
	tr.urlResolver.ObserveTrustedRequest(r)
}

// WildcardDomain returns the configured or currently learned host wildcard.
func (tr *TrustResolver) WildcardDomain() string {
	if tr == nil || tr.urlResolver == nil {
		return ""
	}
	return tr.urlResolver.WildcardDomain()
}

// SetBaseURLPath updates the configured mount prefix used by URL generation.
func (tr *TrustResolver) SetBaseURLPath(path string) {
	if tr == nil {
		return
	}
	tr.mu.Lock()
	tr.BaseURLPath = path
	tr.mu.Unlock()
}

// SetOnionAddress updates the live hidden-service identity used by request
// classification after Tor creates its hostname during asynchronous startup.
func (tr *TrustResolver) SetOnionAddress(address string) {
	if tr == nil {
		return
	}
	tr.mu.Lock()
	tr.OnionAddress = address
	tr.mu.Unlock()
}

// SetI2PAddress updates the live eepsite identity after I2P creates its
// destination during asynchronous startup.
func (tr *TrustResolver) SetI2PAddress(address string) {
	if tr == nil {
		return
	}
	tr.mu.Lock()
	tr.I2PAddress = address
	tr.mu.Unlock()
}

func (tr *TrustResolver) overlayAddresses() (string, string) {
	if tr == nil {
		return "", ""
	}
	tr.mu.RLock()
	defer tr.mu.RUnlock()
	return tr.OnionAddress, tr.I2PAddress
}

// IsTrustedPeer reports whether r's immediate peer is a trusted reverse proxy.
// Always-trusted: loopback, RFC 1918 private, RFC 4193 ULA, link-local, and the
// /24 subnet of the server's listen address (sidecar pattern).
// Additional trust entries from config are also honoured.
// Safe to call on a nil receiver — only alwaysTrustedCIDRs apply in that case.
func (tr *TrustResolver) IsTrustedPeer(r *http.Request) bool {
	ipAddr, ok := ParseClientIP(r.RemoteAddr)
	if !ok {
		return false
	}
	return tr.isTrustedIP(ipAddr)
}

func isAlwaysTrustedIP(ipAddr netip.Addr) bool {
	ip := net.IP(ipAddr.AsSlice())

	// Always-trusted ranges — checked even with nil resolver.
	for _, n := range alwaysTrustedCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (tr *TrustResolver) isTrustedIP(ipAddr netip.Addr) bool {
	if !ipAddr.IsValid() {
		return false
	}
	if isAlwaysTrustedIP(ipAddr) {
		return true
	}
	if tr == nil {
		return false
	}

	// Same /24 as configured listen address (containerised sidecar proxy pattern).
	if tr.listenCIDR.IsValid() && tr.listenCIDR.Contains(ipAddr) {
		return true
	}

	tr.mu.RLock()
	defer tr.mu.RUnlock()

	for _, entry := range tr.additional {
		// Try CIDR.
		if network, err := normalizedPrefix(entry); err == nil {
			if network.Contains(ipAddr) {
				return true
			}
			continue
		}
		// Try exact IP.
		if entryIP, ok := ParseClientIP(entry); ok {
			if entryIP == ipAddr {
				return true
			}
			continue
		}
	}
	return false
}

func normalizedPrefix(value string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
		return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96).Masked(), nil
	}
	return prefix.Masked(), nil
}
