// Package model contains data structures for the server
// Per AI.md: model/ for data models, structs, validation, serialization
package model

import (
	"bytes"
	"encoding/json"
	"math/big"
	"net"
	"time"

	"github.com/apimgr/ipgaze/src/useragent"
)

// IPLookupResponse represents the main IP lookup response
type IPLookupResponse struct {
	IP                   net.IP               `json:"ip"`
	IPDecimal            *big.Int             `json:"ip_decimal"`
	Country              string               `json:"country,omitempty"`
	CountryISO           string               `json:"country_iso,omitempty"`
	CountryEU            *bool                `json:"country_eu,omitempty"`
	RegionName           string               `json:"region_name,omitempty"`
	RegionCode           string               `json:"region_code,omitempty"`
	MetroCode            uint                 `json:"metro_code,omitempty"`
	PostalCode           string               `json:"zip_code,omitempty"`
	City                 string               `json:"city,omitempty"`
	Latitude             float64              `json:"latitude,omitempty"`
	Longitude            float64              `json:"longitude,omitempty"`
	CoordinatesAvailable bool                 `json:"-"`
	Timezone             string               `json:"time_zone,omitempty"`
	ASN                  string               `json:"asn,omitempty"`
	ASNOrg               string               `json:"asn_org,omitempty"`
	Hostname             string               `json:"hostname,omitempty"`
	UserAgent            *useragent.UserAgent `json:"user_agent,omitempty"`
	// IsVPN is true when the IP is associated with a known VPN or hosting provider.
	IsVPN *bool `json:"is_vpn,omitempty"`
	// IsProxy is true when the IP is a known open proxy or data-center proxy.
	IsProxy *bool `json:"is_proxy,omitempty"`
	// IsTor is true when the IP is a known Tor exit node.
	IsTor *bool `json:"is_tor,omitempty"`
	// IsTorHiddenService is true when this request arrived on the server's
	// own .onion address (AI.md PART 31/12). Tor hidden-service circuits never
	// carry the visitor's real IP to the server — IP above is only the local
	// loopback address Tor's ADD_ONION forwarding delivers, not the visitor's
	// address; consumers should treat IP as not meaningful when this is true.
	IsTorHiddenService *bool `json:"is_tor_hidden_service,omitempty"`
}

// PortResponse represents a port check response
type PortResponse struct {
	IP        net.IP `json:"ip"`
	Port      uint64 `json:"port"`
	Reachable bool   `json:"reachable"`
}

// VersionResponse is the canonical data model for the version endpoint.
type VersionResponse struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Date    string `json:"date"`
}

// CLIBinaryVersion is a verified published CLI artifact version and digest.
type CLIBinaryVersion struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// APIDiscoveryAPI describes the API version supported by this server.
type APIDiscoveryAPI struct {
	CurrentVersion string `json:"current_version"`
}

// APIDiscoveryData is the public service and CLI discovery document.
type APIDiscoveryData struct {
	Name          string                      `json:"name"`
	Version       string                      `json:"version"`
	API           APIDiscoveryAPI             `json:"api"`
	URLs          []string                    `json:"urls"`
	Onion         string                      `json:"onion,omitempty"`
	I2P           string                      `json:"i2p,omitempty"`
	CLIVersions   map[string]CLIBinaryVersion `json:"cli_versions"`
	CLIMinVersion string                      `json:"cli_min_version,omitempty"`
}

// APIDiscoveryEnvelope is the standard success envelope returned by API discovery.
type APIDiscoveryEnvelope struct {
	OK   bool             `json:"ok"`
	Data APIDiscoveryData `json:"data"`
}

// HealthResponse - canonical field order for /server/healthz
type HealthResponse struct {
	Project         ProjectInfo      `json:"project"`
	Status          string           `json:"status"`
	PendingRestart  bool             `json:"pending_restart,omitempty"`
	RestartReason   []string         `json:"restart_reason,omitempty"`
	DegradedReasons []string         `json:"degraded_reasons,omitempty"`
	Maintenance     *MaintenanceInfo `json:"maintenance,omitempty"`
	Version         string           `json:"version"`
	GoVersion       string           `json:"go_version"`
	Build           BuildInfo        `json:"build"`
	Uptime          string           `json:"uptime"`
	Mode            string           `json:"mode"`
	DBType          string           `json:"db_type"`
	DBLocality      string           `json:"db_locality"`
	Timestamp       time.Time        `json:"timestamp"`
	Features        FeaturesInfo     `json:"features"`
	Checks          ChecksInfo       `json:"checks"`
	Stats           StatsInfo        `json:"stats"`
}

// MaintenanceInfo describes degraded operation and the automatic retry state.
type MaintenanceInfo struct {
	Reason      string          `json:"reason"`
	Message     string          `json:"message"`
	Since       string          `json:"since"`
	SelfHealing SelfHealingInfo `json:"self_healing"`
}

// SelfHealingInfo reports retry timing and exhaustion state.
type SelfHealingInfo struct {
	Enabled     bool    `json:"enabled"`
	Exhausted   bool    `json:"exhausted"`
	Attempts    int     `json:"attempts"`
	LastAttempt *string `json:"last_attempt"`
	NextAttempt *string `json:"next_attempt"`
}

// ProjectInfo contains project branding fields
type ProjectInfo struct {
	Name        string `json:"name"`
	Tagline     string `json:"tagline"`
	Description string `json:"description"`
}

// BuildInfo contains VCS build metadata
type BuildInfo struct {
	Commit string `json:"commit"`
	Date   string `json:"date"`
}

// TorInfo contains Tor hidden-service status
type TorInfo struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
}

// I2PInfo contains I2P eepsite status
type I2PInfo struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
	// Provider names the eepsite backend: "i2pd", "sam", or "none".
	Provider string `json:"provider"`
}

// FeaturesInfo lists optional feature states
type FeaturesInfo struct {
	Tor      TorInfo       `json:"tor"`
	I2P      I2PInfo       `json:"i2p"`
	GeoIP    string        `json:"geoip"`
	Cache    CacheInfo     `json:"cache"`
	Database *DatabaseInfo `json:"database,omitempty"`
}

// CacheInfo reports whether rate limiting is using its in-process fallback.
type CacheInfo struct {
	Fallback bool `json:"fallback"`
}

// DatabaseInfo reports local mirror fallback for a remote database.
type DatabaseInfo struct {
	Fallback bool `json:"fallback"`
}

// ChecksInfo contains individual subsystem health results
type ChecksInfo struct {
	Database  string         `json:"database"`
	Cache     string         `json:"cache"`
	Disk      string         `json:"disk"`
	Scheduler string         `json:"scheduler"`
	Tor       string         `json:"tor,omitempty"`
	I2P       string         `json:"i2p,omitempty"`
	Datasets  []DatasetCheck `json:"-"`
}

// DatasetCheck is a public-safe, dynamically registered health result.
type DatasetCheck struct {
	Key      string `json:"-"`
	Status   string `json:"-"`
	Critical bool   `json:"-"`
}

// MarshalJSON preserves the AI.md-defined core check order before registered dataset checks.
func (c ChecksInfo) MarshalJSON() ([]byte, error) {
	var out bytes.Buffer
	out.WriteByte('{')
	fields := []struct {
		key string
		val string
	}{
		{"database", c.Database}, {"cache", c.Cache}, {"disk", c.Disk}, {"scheduler", c.Scheduler},
	}
	if c.Tor != "" {
		fields = append(fields, struct{ key, val string }{"tor", c.Tor})
	}
	if c.I2P != "" {
		fields = append(fields, struct{ key, val string }{"i2p", c.I2P})
	}
	for _, f := range fields {
		key, _ := json.Marshal(f.key)
		value, _ := json.Marshal(f.val)
		if out.Len() > 1 {
			out.WriteByte(',')
		}
		out.Write(key)
		out.WriteByte(':')
		out.Write(value)
	}
	for _, check := range c.Datasets {
		if check.Key == "" || (check.Status != "ok" && check.Status != "degraded" && check.Status != "error") {
			continue
		}
		key, _ := json.Marshal(check.Key)
		value, _ := json.Marshal(check.Status)
		if out.Len() > 1 {
			out.WriteByte(',')
		}
		out.Write(key)
		out.WriteByte(':')
		out.Write(value)
	}
	out.WriteByte('}')
	return out.Bytes(), nil
}

// StatsInfo contains aggregate request counters
type StatsInfo struct {
	RequestsTotal int64 `json:"requests_total"`
	Requests24h   int64 `json:"requests_24h"`
	ActiveConns   int   `json:"active_connections"`
}
