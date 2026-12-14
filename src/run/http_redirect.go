package run

import (
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/apimgr/ipgaze/src/netutil"
)

func redirectHTTPToHTTPS(trust *netutil.TrustResolver, httpsPort string, domains func() []string) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if r == nil || r.URL == nil || isLoopbackPeer(r.RemoteAddr) || netutil.IsTorRequest(r, trust) || netutil.IsI2PRequest(r, trust) {
			return false
		}
		target, err := url.Parse(netutil.BuildURL(r, trust, r.URL.Path))
		if err != nil || target.Host == "" || (target.Scheme != "http" && target.Scheme != "https") {
			return false
		}
		var allowedDomains []string
		if domains != nil {
			allowedDomains = domains()
		}
		hostname := target.Hostname()
		allowed := false
		for _, domain := range allowedDomains {
			if strings.EqualFold(strings.TrimSuffix(domain, "."), hostname) {
				allowed = true
				break
			}
		}
		if !allowed {
			if len(allowedDomains) == 0 || strings.TrimSpace(allowedDomains[0]) == "" {
				return false
			}
			hostname = strings.TrimSuffix(strings.TrimSpace(allowedDomains[0]), ".")
		}
		target.Scheme = "https"
		target.Host = hostname
		if strings.Contains(hostname, ":") {
			target.Host = "[" + hostname + "]"
		}
		if httpsPort != "" && httpsPort != "443" {
			target.Host = net.JoinHostPort(hostname, httpsPort)
		}
		target.RawQuery = r.URL.RawQuery
		target.ForceQuery = r.URL.ForceQuery
		w.Header().Set("Location", target.String())
		w.WriteHeader(http.StatusPermanentRedirect)
		return true
	}
}

func isLoopbackPeer(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}
