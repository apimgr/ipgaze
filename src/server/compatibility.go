package server

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/apimgr/ipgaze/src/server/model"
)

func (s *Server) compatibilityRouteMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		profile, path, ok := s.compatibilityRequest(r)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			s.writeCompatibilityError(w, profile, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.serveCompatibility(w, r, profile, path)
	})
}

func compatibilityPath(method, path string) bool {
	if strings.HasPrefix(path, "/compat/") {
		return true
	}
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	path = strings.TrimSuffix(path, "/")
	switch path {
	case "/json", "/ip", "/ip.txt", "/country", "/country.txt", "/country-iso", "/country-iso.txt",
		"/city", "/city.txt", "/coordinates", "/coordinates.txt", "/asn", "/asn.txt", "/asn-org", "/asn-org.txt":
		return true
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	return len(parts) > 0 && net.ParseIP(strings.Trim(parts[0], "[]")) != nil
}

func (s *Server) compatibilityRequest(r *http.Request) (string, string, bool) {
	if r.URL != nil && strings.HasPrefix(r.URL.Path, "/compat/") {
		path := strings.TrimPrefix(r.URL.Path, "/compat/")
		profile, remainder, found := strings.Cut(path, "/")
		if !found {
			if profile != "ipinfo.io" && profile != "ipify" {
				return "", "", false
			}
			remainder = "/"
		} else {
			if remainder == "" || strings.Contains(remainder, "/") || (profile == "ipify") {
				return "", "", false
			}
			remainder = "/" + remainder
		}
		if supportedCompatibilityProfile(profile) {
			return profile, remainder, true
		}
		return "", "", false
	}

	root, resolved := netutil.ResolveStartupFQDN()
	if !resolved {
		return "", "", false
	}
	host := requestHostname(r.Host)
	root = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(root)), ".")
	profiles := map[string]string{
		"me." + root:     "ifconfig.me",
		"ipinfo." + root: "ipinfo.io",
		"ipify." + root:  "ipify",
	}
	profile, ok := profiles[host]
	if !ok {
		return "", "", false
	}
	path := "/"
	if r.URL != nil && r.URL.Path != "" {
		path = r.URL.Path
	}
	return profile, path, true
}

func requestHostname(hostport string) string {
	hostport = strings.TrimSpace(hostport)
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		hostport = host
	} else if strings.HasPrefix(hostport, "[") && strings.HasSuffix(hostport, "]") {
		hostport = strings.TrimSuffix(strings.TrimPrefix(hostport, "["), "]")
	}
	return strings.TrimSuffix(strings.ToLower(hostport), ".")
}

func supportedCompatibilityProfile(profile string) bool {
	switch profile {
	case "ifconfig.me", "ipinfo.io", "ipify":
		return true
	default:
		return false
	}
}

func (s *Server) serveCompatibility(w http.ResponseWriter, r *http.Request, profile, path string) {
	response, err := s.newResponse(r)
	if err != nil {
		s.writeCompatibilityError(w, profile, http.StatusBadRequest, "Invalid IP address")
		return
	}
	if response.IP == nil {
		s.writeCompatibilityError(w, profile, http.StatusBadRequest, "Invalid IP address")
		return
	}

	switch profile {
	case "ifconfig.me":
		s.serveIfconfigCompatibility(w, r, path, response)
	case "ipinfo.io":
		s.serveIPInfoCompatibility(w, r, path, response)
	case "ipify":
		s.serveIPifyCompatibility(w, r, path, response)
	}
}

func (s *Server) serveIfconfigCompatibility(w http.ResponseWriter, r *http.Request, path string, response model.IPLookupResponse) {
	switch path {
	case "/", "/ip":
		writeCompatibilityText(w, response.IP.String())
	case "/all.json":
		remotePort := ""
		if _, port, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			remotePort = port
		}
		fields := map[string]string{
			"ip_addr":     response.IP.String(),
			"remote_host": response.Hostname,
			"user_agent":  r.UserAgent(),
			"port":        requestPort(r),
			"language":    compatibilityHeader(r, "Accept-Language"),
			"encoding":    compatibilityHeader(r, "Accept-Encoding"),
			"mime":        compatibilityHeader(r, "Accept"),
			"via":         compatibilityHeader(r, "Via"),
			"forwarded":   compatibilityHeader(r, "Forwarded"),
			"remote_port": remotePort,
			"method":      r.Method,
			"host":        compatibilityHeader(r, "Host"),
			"connection":  compatibilityHeader(r, "Connection"),
			"keep_alive":  compatibilityHeader(r, "Keep-Alive"),
		}
		writeCompatibilityJSON(w, fields)
	default:
		s.writeCompatibilityError(w, "ifconfig.me", http.StatusNotFound, "Not found")
	}
}

func (s *Server) serveIPInfoCompatibility(w http.ResponseWriter, r *http.Request, path string, response model.IPLookupResponse) {
	if path != "/" {
		ip := strings.Trim(strings.TrimPrefix(path, "/"), "[]")
		if net.ParseIP(ip) == nil || strings.Contains(ip, "/") {
			s.writeCompatibilityError(w, "ipinfo.io", http.StatusBadRequest, "Invalid IP address")
			return
		}
		r2 := r.Clone(r.Context())
		query := r2.URL.Query()
		query.Set("ip", ip)
		r2.URL.RawQuery = query.Encode()
		var err error
		response, err = s.newResponse(r2)
		if err != nil || response.IP == nil {
			s.writeCompatibilityError(w, "ipinfo.io", http.StatusBadRequest, "Invalid IP address")
			return
		}
	}
	location := ""
	if response.Latitude != 0 || response.Longitude != 0 {
		location = fmt.Sprintf("%s,%s", strconv.FormatFloat(response.Latitude, 'f', -1, 64), strconv.FormatFloat(response.Longitude, 'f', -1, 64))
	}
	fields := map[string]string{"ip": response.IP.String()}
	addCompatibilityField(fields, "hostname", response.Hostname)
	addCompatibilityField(fields, "city", response.City)
	addCompatibilityField(fields, "region", response.RegionName)
	addCompatibilityField(fields, "country", response.CountryISO)
	addCompatibilityField(fields, "loc", location)
	addCompatibilityField(fields, "org", strings.TrimSpace(response.ASN+" "+response.ASNOrg))
	addCompatibilityField(fields, "postal", response.PostalCode)
	addCompatibilityField(fields, "timezone", response.Timezone)
	writeCompatibilityJSON(w, fields)
}

func (s *Server) serveIPifyCompatibility(w http.ResponseWriter, r *http.Request, path string, response model.IPLookupResponse) {
	if path != "/" {
		s.writeCompatibilityError(w, "ipify", http.StatusNotFound, "Not found")
		return
	}
	if format := r.URL.Query().Get("format"); format != "" && format != "json" {
		s.writeCompatibilityError(w, "ipify", http.StatusBadRequest, "Unsupported format")
		return
	}
	if r.URL.Query().Get("format") == "json" {
		writeCompatibilityJSON(w, struct {
			IP string `json:"ip"`
		}{IP: response.IP.String()})
		return
	}
	writeCompatibilityText(w, response.IP.String())
}

func writeCompatibilityText(w http.ResponseWriter, value string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = fmt.Fprintln(w, value)
}

func writeCompatibilityJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		return
	}
}

func (s *Server) writeCompatibilityError(w http.ResponseWriter, profile string, status int, message string) {
	if profile == "ipinfo.io" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintln(w, message)
}

func compatibilityHeader(r *http.Request, name string) string {
	if strings.EqualFold(name, "Host") {
		return r.Host
	}
	value := strings.TrimSpace(r.Header.Get(name))
	if len(value) > 512 {
		value = value[:512]
	}
	return value
}

func requestPort(r *http.Request) string {
	if r.URL != nil && r.URL.Port() != "" {
		return r.URL.Port()
	}
	return "443"
}

func addCompatibilityField(fields map[string]string, key, value string) {
	if value != "" {
		fields[key] = value
	}
}
