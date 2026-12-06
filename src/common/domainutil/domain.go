package domainutil

import (
	"net"
	"strings"
)

// NormalizeDomainEntry converts an operator-provided domain entry to a bare host.
func NormalizeDomainEntry(entry string) string {
	e := strings.TrimSpace(entry)
	if i := strings.Index(e, "://"); i >= 0 {
		scheme := strings.ToLower(e[:i])
		if scheme != "http" && scheme != "https" {
			return ""
		}
		e = e[i+3:]
	}
	if i := strings.IndexAny(e, "/?#"); i >= 0 {
		e = e[:i]
	}
	if strings.Contains(e, "@") {
		return ""
	}
	if host, _, err := net.SplitHostPort(e); err == nil {
		e = host
	}
	return strings.TrimSuffix(strings.ToLower(e), ".")
}

// NormalizeDomainEntries normalizes comma-separated DOMAIN values, rejects IP addresses, and removes duplicates.
func NormalizeDomainEntries(value string) []string {
	entries := strings.Split(value, ",")
	domains := make([]string, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		domain := NormalizeDomainEntry(entry)
		if domain == "" {
			continue
		}
		if strings.Contains(domain, ":") && net.ParseIP(strings.Trim(domain, "[]")) == nil {
			continue
		}
		if net.ParseIP(strings.Trim(domain, "[]")) != nil {
			continue
		}
		if _, exists := seen[domain]; exists {
			continue
		}
		seen[domain] = struct{}{}
		domains = append(domains, domain)
	}
	return domains
}
