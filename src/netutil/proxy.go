package netutil

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
)

// alwaysTrustedCIDRs lists CIDR ranges that are unconditionally trusted as reverse-proxy peers
// per AI.md PART 12. These cover loopback, RFC 1918 private, IPv6 ULA, and link-local ranges.
var alwaysTrustedCIDRs = func() []*net.IPNet {
	raw := []string{
		"127.0.0.0/8",
		"::1/128",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"fc00::/7",
		"169.254.0.0/16",
		"fe80::/10",
	}
	nets := make([]*net.IPNet, 0, len(raw))
	for _, cidr := range raw {
		_, n, err := net.ParseCIDR(cidr)
		if err == nil {
			nets = append(nets, n)
		}
	}
	return nets
}()

// getProto returns the request protocol, honoring proxy headers only when trusted.
// Resolution order per AI.md PART 15:
//  1. X-Forwarded-Proto (trusted only)
//  2. X-Forwarded-Ssl "on" → https (trusted only)
//  3. X-Url-Scheme (trusted only)
//  4. TLS on connection
//  5. "http" default
func getProto(r *http.Request, trusted bool) string {
	if trusted {
		if v := firstHeaderValue(r.Header.Get("X-Forwarded-Proto")); v == "http" || v == "https" {
			return v
		}
		if v := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Ssl"))); v == "on" {
			return "https"
		} else if v == "off" {
			return "http"
		}
		if v := firstHeaderValue(r.Header.Get("X-Url-Scheme")); v == "http" || v == "https" {
			return v
		}
		if strings.EqualFold(strings.TrimSpace(r.Header.Get("Front-End-Https")), "on") {
			return "https"
		}
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

// IsHTTPSRequest reports the resolved request scheme, honoring proxy headers
// only for a trusted peer and treating Tor/I2P requests as HTTP overlays.
func IsHTTPSRequest(r *http.Request, tr *TrustResolver) bool {
	if IsTorRequest(r, tr) || IsI2PRequest(r, tr) {
		return false
	}
	return getProto(r, tr.IsTrustedPeer(r)) == "https"
}

// getPort returns the non-default port for the request.
// Returns "" when the port matches the scheme default (80 for http, 443 for https),
// so callers never emit :80 or :443 in URLs.
// Resolution order per AI.md PART 15:
//  1. X-Forwarded-Port (trusted only)
//  2. Port in Host header
//  3. "" (fall through to proto default)
func getPort(r *http.Request, trusted bool) string {
	if trusted {
		if v := firstHeaderValue(r.Header.Get("X-Forwarded-Port")); v != "" {
			if port, ok := validatedPort(v); ok && port != "80" && port != "443" {
				return port
			}
			if v == "80" || v == "443" {
				return ""
			}
		}
		if v := firstHeaderValue(r.Header.Get("X-Real-Port")); v != "" {
			if port, ok := validatedPort(v); ok && port != "80" && port != "443" {
				return port
			}
			if v == "80" || v == "443" {
				return ""
			}
		}
		for _, name := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
			if value := firstHeaderValue(r.Header.Get(name)); value != "" {
				if port, ok := hostPort(value); ok {
					if port == "80" || port == "443" {
						return ""
					}
					return port
				}
			}
		}
	}
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	if _, port, err := net.SplitHostPort(host); err == nil {
		if validated, ok := validatedPort(port); ok && validated != "80" && validated != "443" {
			return validated
		}
	}
	return ""
}

func hostPort(value string) (string, bool) {
	_, port, err := net.SplitHostPort(strings.TrimSpace(value))
	if err != nil {
		return "", false
	}
	return validatedPort(port)
}

// getBaseURLPath returns the path prefix set by a reverse proxy.
// Returns "/" when no prefix header is present.
// Resolution order per AI.md PART 15:
//  1. X-Forwarded-Prefix (trusted only)
//  2. X-Forwarded-Path (trusted only)
//  3. X-Script-Name (trusted only)
//  4. "/"
func getBaseURLPath(r *http.Request, trusted bool) string {
	if trusted {
		for _, h := range []string{"X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
			if v := strings.TrimSpace(r.Header.Get(h)); v != "" {
				return v
			}
		}
	}
	return "/"
}

// BaseURLPath resolves the request mount prefix from trusted proxy headers,
// then the configured application prefix, and finally the root path.
func BaseURLPath(r *http.Request, tr *TrustResolver) string {
	trusted := tr != nil && tr.IsTrustedPeer(r)
	if prefix := getBaseURLPath(r, trusted); prefix != "/" {
		return normalizeBaseURLPath(prefix)
	}
	if tr != nil {
		tr.mu.RLock()
		configured := tr.BaseURLPath
		tr.mu.RUnlock()
		if configured != "" && configured != "/" {
			return normalizeBaseURLPath(configured)
		}
	}
	return "/"
}

func normalizeBaseURLPath(prefix string) string {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" || prefix == "/" {
		return "/"
	}
	if !strings.HasPrefix(prefix, "/") || strings.ContainsAny(prefix, "?#\\") {
		return "/"
	}
	for _, segment := range strings.Split(prefix, "/") {
		if segment == "." || segment == ".." {
			return "/"
		}
	}
	return strings.TrimRight(prefix, "/")
}

// GetClientIP returns the real client IP, honoring proxy headers only when trusted.
// For chain headers, it uses the built-in trusted proxy ranges to walk right to left.
func GetClientIP(r *http.Request, trusted bool) string {
	if trusted {
		if addr, ok := resolveProxyHeader(r, "auto", func(addr netip.Addr) bool {
			return isAlwaysTrustedIP(addr)
		}); ok {
			return addr.String()
		}
	}
	return remoteClientIP(r)
}

// GetClientIPWithResolver resolves a client IP using the configured proxy trust
// ranges for both the immediate peer and every hop in a forwarding chain.
func GetClientIPWithResolver(r *http.Request, resolver *TrustResolver) string {
	if resolver != nil && resolver.IsTrustedPeer(r) {
		if addr, ok := resolveProxyHeader(r, resolver.clientIPHeader, resolver.isTrustedIP); ok {
			return addr.String()
		}
	}
	return remoteClientIP(r)
}

func remoteClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if id, ok := torCircuitIdentifier(host); ok {
		return id
	}
	if addr, ok := ParseClientIP(r.RemoteAddr); ok {
		return addr.String()
	}
	return ""
}

var clientIPHeaderOrder = []string{
	"X-Forwarded-For", "Forwarded", "CF-Connecting-IP", "True-Client-IP", "X-Real-IP", "X-Client-IP",
}

func resolveProxyHeader(r *http.Request, configured string, trustedIP func(netip.Addr) bool) (netip.Addr, bool) {
	headers := clientIPHeaderOrder
	if configured != "" && !strings.EqualFold(configured, "auto") {
		headers = []string{textproto.CanonicalMIMEHeaderKey(configured)}
	}
	for _, name := range headers {
		values := r.Header.Values(name)
		if len(values) == 0 {
			continue
		}
		if name != "X-Forwarded-For" && name != "Forwarded" {
			if addr, ok := ParseClientIP(strings.Join(values, ",")); ok {
				return addr, true
			}
			// Invalid single-value headers do not hide a later configured
			// source. Chain headers retain their separate stop-on-invalid rule.
			continue
		}
		var hops []string
		if name == "X-Forwarded-For" {
			hops = splitHeaderValues(values, ',')
		} else {
			hops = forwardedForValues(values)
		}
		if len(hops) > 32 {
			hops = hops[len(hops)-32:]
		}
		peer := netip.Addr{}
		if addr, ok := ParseClientIP(r.RemoteAddr); ok {
			peer = addr
		}
		for i := len(hops) - 1; i >= 0; i-- {
			addr, ok := ParseClientIP(hops[i])
			if !ok {
				if peer.IsValid() {
					return peer, true
				}
				return netip.Addr{}, false
			}
			if !trustedIP(addr) {
				return addr, true
			}
			peer = addr
		}
		if peer.IsValid() {
			return peer, true
		}
		return netip.Addr{}, false
	}
	return netip.Addr{}, false
}

func splitHeaderValues(values []string, separator rune) []string {
	var result []string
	for _, value := range values {
		for _, item := range strings.Split(value, string(separator)) {
			result = append(result, strings.TrimSpace(item))
		}
	}
	return result
}

func forwardedForValues(values []string) []string {
	var result []string
	for _, value := range values {
		for _, element := range splitQuoted(value, ',') {
			found := false
			for _, parameter := range splitQuoted(element, ';') {
				key, raw, ok := strings.Cut(strings.TrimSpace(parameter), "=")
				if !ok || !strings.EqualFold(strings.TrimSpace(key), "for") {
					continue
				}
				raw = strings.TrimSpace(raw)
				if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
					unquoted, err := strconv.Unquote(raw)
					if err != nil {
						result = append(result, "")
						found = true
						break
					}
					raw = unquoted
				}
				result = append(result, raw)
				found = true
				break
			}
			if !found {
				result = append(result, "")
			}
		}
	}
	return result
}

func splitQuoted(value string, separator rune) []string {
	var result []string
	start := 0
	quoted, escaped := false, false
	for i, char := range value {
		if escaped {
			escaped = false
			continue
		}
		if quoted && char == '\\' {
			escaped = true
			continue
		}
		if char == '"' {
			quoted = !quoted
			continue
		}
		if char == separator && !quoted {
			result = append(result, strings.TrimSpace(value[start:i]))
			start = i + len(string(char))
		}
	}
	return append(result, strings.TrimSpace(value[start:]))
}

// ParseClientIP accepts an IP literal with optional transport port, brackets,
// or IPv6 zone and returns its canonical, unmapped address.
func ParseClientIP(value string) (netip.Addr, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return netip.Addr{}, false
	}
	if host, port, err := net.SplitHostPort(value); err == nil {
		parsedPort, portErr := strconv.ParseUint(port, 10, 16)
		if portErr != nil || parsedPort > 65535 {
			return netip.Addr{}, false
		}
		value = host
	} else if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		value = strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Addr{}, false
	}
	if addr.Zone() != "" {
		if !addr.Is6() {
			return netip.Addr{}, false
		}
		addr = addr.WithZone("")
	}
	return addr.Unmap(), true
}

// ParseForwardedIP reads the first RFC 7239 Forwarded element's for parameter.
func ParseForwardedIP(value string) (netip.Addr, bool) {
	if value == "" {
		return netip.Addr{}, false
	}
	element := strings.Split(value, ",")[0]
	for _, parameter := range strings.Split(element, ";") {
		key, raw, ok := strings.Cut(strings.TrimSpace(parameter), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "for") {
			continue
		}
		raw = strings.TrimSpace(raw)
		if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
			unquoted, err := strconv.Unquote(raw)
			if err != nil {
				return netip.Addr{}, false
			}
			raw = unquoted
		}
		if strings.EqualFold(raw, "unknown") || strings.HasPrefix(raw, "_") {
			return netip.Addr{}, false
		}
		return ParseClientIP(raw)
	}
	return netip.Addr{}, false
}

// torCircuitPrefix is the range Tor uses to carry the per-rendezvous-circuit
// ID in the PROXY-protocol source address when the hidden service is
// configured with `HiddenServiceExportCircuitID haproxy`. The address is not
// routable and is never a real client address.
var torCircuitPrefix = netip.MustParsePrefix("fc00:dead:beef:4dad::/64")

// torCircuitIdentifier renders a Tor circuit-ID source address as the
// `tor:{circuit_id}` identifier required by AI.md PART 12 "Tor Request Logging
// & Identity". It reports false for any address outside the exported-circuit
// range.
func torCircuitIdentifier(host string) (string, bool) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", false
	}
	if !torCircuitPrefix.Contains(addr) {
		return "", false
	}
	raw := addr.As16()
	return fmt.Sprintf("%s:%d", TorClientSentinel, binary.BigEndian.Uint64(raw[8:])), true
}

// TorClientSentinel is the literal client identifier recorded for a Tor
// request when circuit-ID export is not enabled. AI.md PART 12 forbids ever
// logging or displaying 127.0.0.1 for a Tor request, and the local Tor
// daemon's loopback address identifies nothing.
const TorClientSentinel = "tor"

// I2PClientSentinel gives all requests arriving through the shared loopback
// I2P listener one rate-limit identity without exposing 127.0.0.1 as a client.
const I2PClientSentinel = "i2p"

// GetClientIdentifier returns the value to record wherever a client IP would
// normally be logged, displayed, or used as a rate-limit key. For a Tor
// request that is `tor:{circuit_id}` when Tor exports the circuit ID, and the
// bare `tor` sentinel otherwise. I2P requests share one `i2p` identity because
// their listener exposes only the local loopback peer. Other requests resolve
// through GetClientIP.
func GetClientIdentifier(r *http.Request, tr *TrustResolver) string {
	if IsTorRequest(r, tr) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		if id, ok := torCircuitIdentifier(host); ok {
			return id
		}
		return TorClientSentinel
	}
	if IsI2PRequest(r, tr) {
		return I2PClientSentinel
	}
	return GetClientIPWithResolver(r, tr)
}

// hostMatchesOverlayAddress reports whether r's Host header (port stripped,
// case-insensitive) matches the given overlay-network address (.onion or
// .b32.i2p). Shared by isTorRequest and isI2PRequest.
func hostMatchesOverlayAddress(r *http.Request, address string) bool {
	if address == "" {
		return false
	}
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	// Strip port if present.
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.EqualFold(strings.TrimSpace(host), strings.TrimSpace(address))
}

// isTorRequest reports whether r is a Tor hidden service request per AI.md PART 12.
// A request is a Tor request when onionAddress is non-empty and the request's Host
// header matches it (case-insensitive, port stripped). This is priority 0 — evaluated
// before all proxy header checks, always trusted, no IP check required.
func isTorRequest(r *http.Request, onionAddress string) bool {
	return hostMatchesOverlayAddress(r, onionAddress)
}

// IsTorRequest reports whether r is a Tor hidden service request per AI.md
// PART 12 — the Host header matches tr.OnionAddress. Safe to call with a nil
// resolver (returns false, matching isTorRequest's own nil-OnionAddress path).
func IsTorRequest(r *http.Request, tr *TrustResolver) bool {
	if tr == nil {
		return false
	}
	onionAddress, _ := tr.overlayAddresses()
	return isTorRequest(r, onionAddress)
}

// isI2PRequest reports whether r is an I2P eepsite request per AI.md PART
// 31.2 — the Host header matches i2pAddress (case-insensitive, port
// stripped). Priority 0, exactly like Tor: no reverse-proxy header or IP
// check applies, always trusted.
func isI2PRequest(r *http.Request, i2pAddress string) bool {
	return hostMatchesOverlayAddress(r, i2pAddress)
}

// IsI2PRequest reports whether r is an I2P eepsite request per AI.md PART
// 31.2 — the Host header matches tr.I2PAddress. Safe to call with a nil
// resolver.
func IsI2PRequest(r *http.Request, tr *TrustResolver) bool {
	if tr == nil {
		return false
	}
	_, i2pAddress := tr.overlayAddresses()
	return isI2PRequest(r, i2pAddress)
}

// getURLVars returns the resolved proto, fqdn, and port for the request.
// Resolution order per AI.md PART 12:
//
//  0. Tor hidden service: Host matches tr.OnionAddress → proto=http, fqdn=onionAddress, port=""
//  0. I2P eepsite: Host matches tr.I2PAddress → proto=http, fqdn=i2pAddress, port="" (PART 31.2)
//  1. Trusted proxy headers (when IsTrustedPeer)
//  2. r.Host
//  3. DOMAIN env var
//  4. getFQDN() fallback
//
// port is "" when it matches the scheme default (80/443) per AI.md PART 15.
func getURLVars(r *http.Request, tr *TrustResolver) (proto, fqdn, port string) {
	// Priority 0: Tor hidden service / I2P eepsite — bypass all proxy header
	// inspection. Neither ever gets HTTPS upgrade, HSTS, or a cert.
	onionAddress, i2pAddress := tr.overlayAddresses()
	if isTorRequest(r, onionAddress) {
		return "http", onionAddress, ""
	}
	if isI2PRequest(r, i2pAddress) {
		return "http", i2pAddress, ""
	}
	tr.ObserveTrustedURLRequest(r)

	trusted := tr.IsTrustedPeer(r)

	proto = getProto(r, trusted)

	resolver := requestURLResolver(tr)
	settings := resolver.current()
	fqdn = resolveRequestHost(r, trusted, settings, resolver)

	port = getPort(r, trusted)
	if port == "" {
		port = configuredRequestPort(settings.port, proto)
	}
	if (proto == "http" && port == "80") || (proto == "https" && port == "443") {
		port = ""
	}

	return proto, fqdn, port
}

func configuredRequestPort(configured, proto string) string {
	configured = strings.TrimSpace(configured)
	if httpPort, httpsPort, dual := strings.Cut(configured, ","); dual {
		if proto == "https" {
			configured = strings.TrimSpace(httpsPort)
		} else {
			configured = strings.TrimSpace(httpPort)
		}
	}
	port, ok := validatedPort(configured)
	if !ok {
		return ""
	}
	return port
}

func resolveRequestHost(r *http.Request, trusted bool, settings *urlResolverSettings, resolver *URLResolver) string {
	if trusted {
		for _, name := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
			if host, ok := validatedRequestHost(firstHeaderValue(r.Header.Get(name))); ok {
				return host
			}
		}
	}
	requestHost := r.Host
	if requestHost == "" {
		requestHost = r.URL.Host
	}
	if host, ok := validatedRequestHost(requestHost); ok && resolver.HostAllowed(host) {
		return host
	}
	if host := primaryConfiguredDomain(settings.domains); host != "" {
		return host
	}
	if settings.learnedPrimary != "" {
		return settings.learnedPrimary
	}
	if host := startupURLHost(settings); host != "" {
		return host
	}
	return ""
}

func firstHeaderValue(value string) string {
	if index := strings.IndexByte(value, ','); index >= 0 {
		value = value[:index]
	}
	return strings.ToLower(strings.TrimSpace(value))
}

func validatedRequestHost(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, " /\\?#@\r\n\t") {
		return "", false
	}
	host := value
	if strings.HasPrefix(value, "[") {
		end := strings.IndexByte(value, ']')
		if end < 0 {
			return "", false
		}
		host = value[1:end]
		rest := value[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", false
			}
			if _, ok := validatedPort(strings.TrimPrefix(rest, ":")); !ok {
				return "", false
			}
		}
		if ip := net.ParseIP(host); ip == nil || ip.To4() != nil {
			return "", false
		}
		return strings.ToLower(host), true
	}
	if strings.Count(value, ":") > 1 {
		if ip := net.ParseIP(value); ip == nil || ip.To4() != nil {
			return "", false
		}
		return strings.ToLower(value), true
	}
	if strings.Contains(value, ":") {
		parts := strings.SplitN(value, ":", 2)
		if _, ok := validatedPort(parts[1]); !ok {
			return "", false
		}
		host = parts[0]
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if ip := net.ParseIP(host); ip != nil {
		return host, true
	}
	if len(host) == 0 || len(host) > 253 {
		return "", false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return "", false
			}
		}
	}
	return host, true
}

func validatedPort(value string) (string, bool) {
	port, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || port < 1 || port > 65535 {
		return "", false
	}
	return strconv.Itoa(port), true
}

func primaryConfiguredDomain(domains []string) string {
	if len(domains) > 0 {
		return domains[0]
	}
	return ""
}

// BuildURL constructs the full canonical URL for the given path.
// :80 and :443 are never included in the output per AI.md PART 15.
func BuildURL(r *http.Request, tr *TrustResolver, path string) string {
	proto, fqdn, port := getURLVars(r, tr)
	prefix := BaseURLPath(r, tr)
	if prefix != "/" && path != prefix && !strings.HasPrefix(path, prefix+"/") {
		path = prefix + "/" + strings.TrimLeft(path, "/")
	}
	if strings.TrimSpace(fqdn) == "" {
		return path
	}
	authority := fqdn
	if ip := net.ParseIP(fqdn); ip != nil && strings.Contains(fqdn, ":") {
		authority = "[" + fqdn + "]"
	}
	if port != "" {
		authority = net.JoinHostPort(fqdn, port)
	}
	if port == "" {
		return fmt.Sprintf("%s://%s%s", proto, authority, path)
	}
	return fmt.Sprintf("%s://%s%s", proto, authority, path)
}

// BuildAbsoluteURL returns an absolute URL only when request resolution finds
// a valid origin. Consumers that cannot send relative URLs must check ok.
func BuildAbsoluteURL(r *http.Request, path string) (string, bool) {
	return BuildAbsoluteURLWithTrust(r, nil, path)
}

// BuildAbsoluteURLWithTrust is BuildAbsoluteURL with the request's trust
// resolver, for server components that already hold one.
func BuildAbsoluteURLWithTrust(r *http.Request, tr *TrustResolver, path string) (string, bool) {
	value := BuildURL(r, tr, path)
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", false
	}
	return value, true
}
