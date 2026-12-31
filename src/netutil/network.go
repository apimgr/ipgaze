package netutil

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/ipgaze/src/common/httpretry"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/sourcehealth"
	"github.com/apimgr/ipgaze/src/tor"
)

// getAccessibleURL returns the most relevant URL for accessing the server
// Priority: FQDN > hostname > public IP > fallback
// NEVER shows localhost, 127.0.0.1, or 0.0.0.0
func getAccessibleURL(port string) string {
	// Try to get hostname
	hostname, err := os.Hostname()
	if err == nil && hostname != "" && hostname != "localhost" {
		// Try to resolve hostname to see if it's a valid FQDN
		if addrs, err := net.LookupHost(hostname); err == nil && len(addrs) > 0 {
			return formatURLWithHost(hostname, port)
		}
	}

	// Try to get outbound IP (most likely accessible IP)
	if ip := getOutboundIP(); ip != "" {
		return formatURLWithIP(ip, port)
	}

	// Fallback to hostname if we have one
	if hostname != "" && hostname != "localhost" {
		return formatURLWithHost(hostname, port)
	}

	// Last resort: use a generic message
	return fmt.Sprintf("http://<your-host>:%s", port)
}

// getOutboundIP gets the preferred outbound IP of this machine
func getOutboundIP() string {
	// Try IPv4 first
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err == nil {
		defer func() { _ = conn.Close() }()
		localAddr := conn.LocalAddr().(*net.UDPAddr)
		return localAddr.IP.String()
	}

	// Try IPv6
	conn, err = net.Dial("udp", "[2001:4860:4860::8888]:80")
	if err == nil {
		defer func() { _ = conn.Close() }()
		localAddr := conn.LocalAddr().(*net.UDPAddr)
		return localAddr.IP.String()
	}

	return ""
}

// DefaultGatewayIP returns this machine's default IPv4 gateway, or "" if it
// cannot be determined. Used by SMTP auto-detection (AI.md PART 17, priority
// 3: {gateway_ip}) as a best-effort hint — never an error if unavailable.
func DefaultGatewayIP() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[1] != "00000000" {
			continue
		}
		gwHex := fields[2]
		if len(gwHex) != 8 {
			continue
		}
		bytes := make([]byte, 4)
		for i := 0; i < 4; i++ {
			b, err := strconv.ParseUint(gwHex[i*2:i*2+2], 16, 8)
			if err != nil {
				return ""
			}
			bytes[3-i] = byte(b)
		}
		return net.IPv4(bytes[0], bytes[1], bytes[2], bytes[3]).String()
	}
	return ""
}

// formatURLWithIP formats a URL with IP address (handles IPv6 brackets)
func formatURLWithIP(ip, port string) string {
	// IPv6 addresses need brackets
	if strings.Contains(ip, ":") {
		return fmt.Sprintf("http://[%s]:%s", ip, port)
	}
	return fmt.Sprintf("http://%s:%s", ip, port)
}

// formatURLWithHost formats a URL with hostname
func formatURLWithHost(hostname, port string) string {
	return fmt.Sprintf("http://%s:%s", hostname, port)
}

// publicIPSources is the ordered list of external services used by FetchPublicIP.
// Each endpoint returns the public IP as plain text (no JSON parsing required).
var publicIPSources = []string{
	"http://ifcfg.us",
	"http://ifconfig.co/ip",
	"http://ifconfig.me/ip",
	"http://api.ipify.org",
	"http://icanhazip.com",
	"http://checkip.amazonaws.com",
}

var publicIPSourceIDs = []string{
	"ifcfg_us",
	"ifconfig_co",
	"ifconfig_me",
	"ipify",
	"icanhazip",
	"checkip_amazonaws",
}

var publicIPCache struct {
	sync.RWMutex
	ipv4 string
	ipv6 string
}

// PublicIPAddresses returns the last successfully discovered address of each family.
func PublicIPAddresses() (ipv4, ipv6 string) {
	publicIPCache.RLock()
	defer publicIPCache.RUnlock()
	return publicIPCache.ipv4, publicIPCache.ipv6
}

// SetPublicIPAddresses replaces the cached addresses with valid family matches.
func SetPublicIPAddresses(ipv4, ipv6 string) {
	publicIPCache.Lock()
	defer publicIPCache.Unlock()
	publicIPCache.ipv4 = ""
	publicIPCache.ipv6 = ""
	if parsed := net.ParseIP(ipv4); parsed != nil && parsed.To4() != nil {
		publicIPCache.ipv4 = parsed.String()
	}
	if parsed := net.ParseIP(ipv6); parsed != nil && parsed.To4() == nil {
		publicIPCache.ipv6 = parsed.String()
	}
}

// PublicIPSourceURLs returns the built-in public-IP lookup endpoints for
// operational checks without exposing the mutable internal slice.
func PublicIPSourceURLs() []string {
	return append([]string(nil), publicIPSources...)
}

// PublicIPSourceIDs returns stable identifiers aligned with PublicIPSourceURLs.
func PublicIPSourceIDs() []string {
	return append([]string(nil), publicIPSourceIDs...)
}

// FetchPublicIP fetches the server's own external public IP by querying
// public IP echo services in priority order. Returns the first valid IPv4
// response or an error if all sources fail. Used by the public_ip_refresh
// scheduler task (AI.md PART 18).
func FetchPublicIP() (string, error) {
	return FetchPublicIPContext(context.Background())
}

// FetchPublicIPContext fetches an IPv4 address until ctx is cancelled.
func FetchPublicIPContext(ctx context.Context) (string, error) {
	return fetchPublicIPContext(ctx, tor.NewHTTPClient(10*time.Second), publicIPSources, 4)
}

// FetchPublicIPs queries the ordered services independently over IPv4 and
// IPv6. Local global-unicast IPv6 is the fallback when external IPv6 lookup
// fails, as required for hosts without a reachable IPv6 echo service.
func FetchPublicIPs() (string, string, error) {
	return FetchPublicIPsContext(context.Background())
}

// FetchPublicIPsContext queries public IP services while honoring ctx.
func FetchPublicIPsContext(ctx context.Context) (string, string, error) {
	client := tor.NewHTTPClient(10 * time.Second)
	ipv4, err4 := fetchPublicIPContext(ctx, client, publicIPSources, 4)
	ipv6, err6 := fetchPublicIPContext(ctx, client, publicIPSources, 6)
	if err6 != nil {
		ipv6 = getGlobalIPv6()
	}
	if ipv4 == "" && ipv6 == "" {
		return "", "", fmt.Errorf("FetchPublicIPs: IPv4 lookup: %v; IPv6 lookup: %w", err4, err6)
	}
	return ipv4, ipv6, nil
}

func fetchPublicIP(client *http.Client, sources []string, family int) (string, error) {
	return fetchPublicIPContext(context.Background(), client, sources, family)
}

func fetchPublicIPContext(ctx context.Context, client *http.Client, sources []string, family int) (string, error) {
	var lastErr error
	for index, src := range sources {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		id := "public_ip_source"
		if index < len(publicIPSourceIDs) {
			id = "public_ip_" + publicIPSourceIDs[index]
		}
		requestURL, host, err := publicIPSourceURLContext(ctx, src, family)
		if err != nil {
			lastErr = fmt.Errorf("source %s: resolve IPv%d endpoint: %w", src, family, err)
			continue
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
		if err != nil {
			lastErr = fmt.Errorf("source %s: create request: %w", src, err)
			continue
		}
		request.Host = host
		request.Header.Set("User-Agent", commonversion.ServerUserAgent())
		resp, err := httpretry.Do(ctx, client, request, 3, time.Second, true)
		if err != nil {
			lastErr = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
			sourcehealth.MarkGone(id, src, resp.StatusCode, "error")
		}
		if err != nil {
			lastErr = fmt.Errorf("source %s: read response: %w", src, err)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("source %s: status %d", src, resp.StatusCode)
			continue
		}
		ip := strings.TrimSpace(string(body))
		if parsed := net.ParseIP(ip); parsed != nil && parsed.IsGlobalUnicast() && isPublicIP(parsed) && ((family == 4 && parsed.To4() != nil) || (family == 6 && parsed.To4() == nil)) {
			sourcehealth.Clear(id)
			return ip, nil
		}
		lastErr = fmt.Errorf("source %s: invalid IPv%d address %q", src, family, ip)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no public IP sources configured")
	}
	return "", fmt.Errorf("FetchPublicIP: all sources failed: %w", lastErr)
}

func publicIPSourceURLContext(parent context.Context, source string, family int) (*url.URL, string, error) {
	u, err := url.Parse(source)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, "", fmt.Errorf("invalid source URL")
	}
	host := u.Host
	network := map[int]string{4: "ip4", 6: "ip6"}[family]
	if network == "" {
		return nil, "", fmt.Errorf("unsupported IP family %d", family)
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, network, u.Hostname())
	if err != nil {
		return nil, "", err
	}
	if len(ips) == 0 {
		return nil, "", fmt.Errorf("no IPv%d endpoint address", family)
	}
	address := ips[0].String()
	if port := u.Port(); port != "" {
		u.Host = net.JoinHostPort(address, port)
	} else if family == 6 {
		u.Host = "[" + address + "]"
	} else {
		u.Host = address
	}
	return u, host, nil
}

// PublicIPHealthStatus reports the aggregate state of the public-IP lookup dependency.
func PublicIPHealthStatus() string {
	return publicIPHealthStatus(sourcehealth.Status)
}

func publicIPHealthStatus(statusFor func(string) (string, bool)) string {
	if len(publicIPSourceIDs) == 0 {
		return "error"
	}
	for _, id := range publicIPSourceIDs {
		status, ok := statusFor("public_ip_" + id)
		if !ok || status != "error" {
			return "ok"
		}
	}
	return "error"
}

// isIPv6 checks if the given IP is IPv6
func isIPv6(ip net.IP) bool {
	return ip.To4() == nil
}

// parseIP parses an IP address string, removing brackets if present
func parseIP(ipStr string) (net.IP, error) {
	// Remove brackets if present (from URL)
	ipStr = strings.Trim(ipStr, "[]")

	ip := net.ParseIP(ipStr)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP address: %s", ipStr)
	}

	return ip, nil
}
