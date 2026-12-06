package netutil

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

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

// PublicIPSourceURLs returns the built-in public-IP lookup endpoints for
// operational checks without exposing the mutable internal slice.
func PublicIPSourceURLs() []string {
	return append([]string(nil), publicIPSources...)
}

// FetchPublicIP fetches the server's own external public IP by querying
// public IP echo services in priority order. Returns the first valid IPv4
// response or an error if all sources fail. Used by the public_ip_refresh
// scheduler task (AI.md PART 18).
func FetchPublicIP() (string, error) {
	return fetchPublicIP(tor.NewHTTPClient(10*time.Second), publicIPSources)
}

func fetchPublicIP(client *http.Client, sources []string) (string, error) {
	var lastErr error
	for index, src := range sources {
		id := fmt.Sprintf("public_ip_%d", index+1)
		resp, err := client.Get(src)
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
		if parsed := net.ParseIP(ip); parsed != nil {
			sourcehealth.Clear(id)
			return ip, nil
		}
		lastErr = fmt.Errorf("source %s: invalid IP %q", src, ip)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no public IP sources configured")
	}
	return "", fmt.Errorf("FetchPublicIP: all sources failed: %w", lastErr)
}

// PublicIPHealthStatus reports a cached permanent failure for one echo source.
func PublicIPHealthStatus(id string) string {
	if status, ok := sourcehealth.Status(id); ok {
		return status
	}
	return "ok"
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
