package netutil

import (
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
)

type ownOriginEndpoint struct {
	scheme string
	port   string
}

// IsOwnOrigin checks an origin against identities that belong to this server.
// It never uses the request Host, which is attacker-controlled when DOMAIN is empty.
func IsOwnOrigin(origin *url.URL, trust *TrustResolver) bool {
	if origin == nil || origin.User != nil || origin.Host == "" || origin.Opaque != "" ||
		(origin.Scheme != "http" && origin.Scheme != "https") ||
		(origin.Path != "" && origin.Path != "/") || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" {
		return false
	}
	if _, ok := validatedRequestHost(origin.Host); !ok {
		return false
	}

	resolver := requestURLResolver(trust)
	settings := resolver.current()
	hosts := ownOriginHosts(settings, trust)
	endpoints := ownOriginEndpoints(settings)
	for host := range hosts {
		for _, endpoint := range endpoints {
			if ownOriginMatches(origin, host, endpoint) {
				return true
			}
		}
	}
	if trust != nil {
		onionAddress, i2pAddress := trust.overlayAddresses()
		for _, host := range []string{onionAddress, i2pAddress} {
			if host != "" && ownOriginMatches(origin, strings.ToLower(host), ownOriginEndpoint{scheme: "http", port: "80"}) {
				return true
			}
		}
	}
	return false
}

func ownOriginHosts(settings *urlResolverSettings, trust *TrustResolver) map[string]struct{} {
	hosts := make(map[string]struct{})
	add := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		if address, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
			hosts[address.Unmap().String()] = struct{}{}
			return
		}
		if host, ok := validatedRequestHost(value); ok {
			hosts[host] = struct{}{}
		}
	}
	for _, domain := range settings.domains {
		add(domain)
	}
	if settings.learnedPrimary != "" {
		add(settings.learnedPrimary)
	}
	for _, domain := range settings.learnedDomains {
		add(domain)
	}

	if len(settings.domains) == 0 {
		add("localhost")
		add("127.0.0.1")
		add("::1")
		if hostname, err := os.Hostname(); err == nil {
			add(hostname)
		}
		addInterfaceAddresses(add)
	}
	return hosts
}

func addInterfaceAddresses(add func(string)) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return
	}
	for _, networkInterface := range interfaces {
		addresses, err := networkInterface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil {
				add(prefix.Addr().Unmap().String())
				continue
			}
			if ip, _, err := net.ParseCIDR(address.String()); err == nil {
				add(ip.String())
			}
		}
	}
}

func ownOriginEndpoints(settings *urlResolverSettings) []ownOriginEndpoint {
	port := strings.TrimSpace(settings.port)
	httpPort, httpsPort, split := strings.Cut(port, ",")
	if split {
		var endpoints []ownOriginEndpoint
		if normalized, ok := validatedPort(strings.TrimSpace(httpPort)); ok {
			endpoints = append(endpoints, ownOriginEndpoint{scheme: "http", port: normalized})
		}
		if normalized, ok := validatedPort(strings.TrimSpace(httpsPort)); ok {
			endpoints = append(endpoints, ownOriginEndpoint{scheme: "https", port: normalized})
		}
		return endpoints
	}
	if normalized, ok := validatedPort(port); ok {
		if settings.sslEnabled || normalized == "443" {
			return []ownOriginEndpoint{{scheme: "https", port: normalized}}
		}
		return []ownOriginEndpoint{{scheme: "http", port: normalized}}
	}
	return nil
}

func ownOriginMatches(origin *url.URL, host string, endpoint ownOriginEndpoint) bool {
	if !strings.EqualFold(origin.Scheme, endpoint.scheme) || !strings.EqualFold(origin.Hostname(), host) {
		return false
	}
	port := origin.Port()
	if port == "" {
		if endpoint.scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	wantPort := endpoint.port
	if wantPort == "" {
		if endpoint.scheme == "https" {
			wantPort = "443"
		} else {
			wantPort = "80"
		}
	}
	return port == wantPort
}
