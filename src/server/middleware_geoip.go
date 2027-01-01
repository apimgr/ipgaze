package server

import (
	"log"
	"net"
	"net/http"
	"strings"

	i18n "github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/iputil/geo"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/netutil"
)

// isPrivateIP returns true for RFC 1918, loopback, and link-local addresses.
// Private/internal IPs are never country-blocked per spec.
func isPrivateIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	privateRanges := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"fc00::/7",
		"::1/128",
	}
	for _, cidr := range privateRanges {
		_, ipnet, err := net.ParseCIDR(cidr)
		if err == nil && ipnet.Contains(ip) {
			return true
		}
	}
	return false
}

func geoIPBehaviorBlocks(behavior string) bool {
	normalized := strings.ToLower(strings.TrimSpace(behavior))
	return normalized == "block" || normalized == "deny"
}

func logGeoIPBlock(ip net.IP, reason, path string) {
	sourceIP := "unknown"
	if ip != nil {
		sourceIP = ip.String()
	}
	log.Printf("geoip: blocked request from %s (%s) %s", sourceIP, reason, sanitizeLogValue(path))
}

// GeoIPMiddleware performs country-level blocking using the GeoIP database.
//
// Blocking modes (per AI.md PART 19):
//   - Both lists empty  → no blocking (allow all)
//   - denyCountries set → block listed country codes, allow all others
//   - allowCountries set → allow ONLY listed codes, block all others
//   - Both set          → allowCountries wins (allowlist mode)
//
// Allowlisted IPs (set by AllowlistMiddleware) always bypass country blocking.
// Private/internal IPs are never blocked regardless of configuration.
// If gr is nil or country DB is unavailable, the middleware is a no-op.
func GeoIPMiddleware(gr geo.Reader, denyCountries, allowCountries []string, options ...any) func(http.Handler) http.Handler {
	unknownBehavior, torBehavior := "allow", "allow"
	var trust *netutil.TrustResolver
	var logManager *applog.Manager
	if len(options) > 0 {
		if v, ok := options[0].(string); ok && geoIPBehaviorBlocks(v) {
			unknownBehavior = strings.ToLower(strings.TrimSpace(v))
		}
	}
	if len(options) > 1 {
		if v, ok := options[1].(string); ok && geoIPBehaviorBlocks(v) {
			torBehavior = strings.ToLower(strings.TrimSpace(v))
		}
	}
	if len(options) > 2 {
		trust, _ = options[2].(*netutil.TrustResolver)
	}
	if len(options) > 3 {
		logManager, _ = options[3].(*applog.Manager)
	}
	// Normalise to uppercase sets for O(1) lookup.
	deny := make(map[string]struct{}, len(denyCountries))
	for _, c := range denyCountries {
		deny[strings.ToUpper(strings.TrimSpace(c))] = struct{}{}
	}
	allow := make(map[string]struct{}, len(allowCountries))
	for _, c := range allowCountries {
		allow[strings.ToUpper(strings.TrimSpace(c))] = struct{}{}
	}

	noop := gr == nil || gr.IsEmpty() || (len(deny) == 0 && len(allow) == 0 && !geoIPBehaviorBlocks(unknownBehavior) && !geoIPBehaviorBlocks(torBehavior))
	countryPolicyConfigured := len(deny) > 0 || len(allow) > 0 || geoIPBehaviorBlocks(unknownBehavior)
	if countryPolicyConfigured && (gr == nil || !gr.HasCountryDatabase()) {
		log.Print("Warning: GeoIP country database unavailable; country blocking is skipped (fail-open)")
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if IsAllowlisted(r.Context()) {
				next.ServeHTTP(w, r)
				return
			}

			ip := extractIP(r)
			if netutil.IsTorRequest(r, trust) {
				if geoIPBehaviorBlocks(torBehavior) {
					logGeoIPBlock(ip, "tor", r.URL.Path)
					writeForbidden(w, r, i18n.T(r.Context(), "errors.blocked_by_country"))
					return
				}
				next.ServeHTTP(w, r)
				return
			}
			if noop || ip == nil || isPrivateIP(ip) || !gr.HasCountryDatabase() {
				next.ServeHTTP(w, r)
				return
			}

			country, err := gr.Country(ip)
			if err != nil || country.ISO == "" {
				if geoIPBehaviorBlocks(unknownBehavior) && err == nil {
					logGeoIPBlock(ip, "unknown country", r.URL.Path)
					logGeoIPCountryBlock(logManager, r, ip, "unknown")
					writeForbidden(w, r, i18n.T(r.Context(), "errors.blocked_by_country"))
					return
				}
				next.ServeHTTP(w, r)
				return
			}

			code := strings.ToUpper(country.ISO)

			blocked := false
			if len(allow) > 0 {
				// Allowlist mode: block everything not explicitly allowed.
				if _, ok := allow[code]; !ok {
					blocked = true
				}
			} else if len(deny) > 0 {
				// Denylist mode: block only listed countries.
				if _, ok := deny[code]; ok {
					blocked = true
				}
			}

			if blocked {
				logGeoIPBlock(ip, "country "+code, r.URL.Path)
				logGeoIPCountryBlock(logManager, r, ip, code)
				lang := i18n.DetectLocale(r)
				writeForbidden(w, r, i18n.T(i18n.WithLang(r.Context(), lang), "errors.blocked_by_country"))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func logGeoIPCountryBlock(manager *applog.Manager, r *http.Request, ip net.IP, countryCode string) {
	if manager == nil {
		return
	}
	clientIP, userAgent := "", ""
	if ip != nil {
		clientIP = ip.String()
	}
	source := "web"
	if r != nil {
		userAgent = r.UserAgent()
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api" {
			source = "api"
		}
	}
	manager.WriteRequestAudit(applog.AuditEvent{
		Event: "security.country_blocked", Source: source, Category: "security", Severity: "warn", Result: "failure",
		Actor:   applog.AuditActor{Type: "anonymous", IP: clientIP},
		Details: map[string]any{"country_code": countryCode},
	}, userAgent)
	manager.WriteSecurity("country_blocked country_code="+sanitizeLogValue(countryCode), sanitizeLogValue(clientIP))
}
