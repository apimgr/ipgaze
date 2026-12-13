package config

import (
	"bytes"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apimgr/ipgaze/src/common/domainutil"
	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/schedule"
	"github.com/apimgr/ipgaze/src/common/updatechannel"
	"github.com/apimgr/ipgaze/src/iputil/geo"
	"github.com/apimgr/ipgaze/src/paths"
	"github.com/apimgr/ipgaze/src/security/cryptoutil"
	"github.com/google/uuid"
	"gopkg.in/yaml.v3"
)

// brandingDefaultTitle is the fallback value for server.branding.title, which
// AI.md PART 16 defines as `{project_name}` both as the shipped default and as
// the fallback whenever an operator leaves the field empty.
const brandingDefaultTitle = "ipgaze"

// AppConfig is the root of server.yml — the sole source of truth for all
// operator configuration, grouping server, token, web, scheduler, data, cache,
// GeoIP, and proxy sections.
type AppConfig struct {
	Lang                 string                          `yaml:"lang,omitempty"`
	Server               ServerConfig                    `yaml:"server"`
	Tokens               OwnerTokensConfig               `yaml:"token"`
	Notify               ServerNotificationsConfig       `yaml:"notify"`
	Tracking             TrackingConfig                  `yaml:"tracking"`
	Privacy              PrivacyConfig                   `yaml:"privacy"`
	Compliance           ComplianceConfig                `yaml:"compliance"`
	ThirdParty           ThirdPartyRootConfig            `yaml:"third_party"`
	Web                  WebConfig                       `yaml:"web"`
	Data                 DataConfig                      `yaml:"data"`
	Log                  LogConfig                       `yaml:"log"`
	Backup               BackupConfig                    `yaml:"backup"`
	Limit                LimitConfig                     `yaml:"limit"`
	Cache                CacheConfig                     `yaml:"cache"`
	GeoIP                GeoIPConfig                     `yaml:"geoip"`
	Proxy                TrustedProxiesConfig            `yaml:"proxy"`
	Healthz              HealthzConfig                   `yaml:"healthz"`
	Scheduler            ScheduleConfig                  `yaml:"scheduler"`
	Output               OutputConfig                    `yaml:"output,omitempty"`
	sourceLocations      map[string]configSourceLocation `yaml:"-"`
	sourceValues         map[string][]configSourceValue  `yaml:"-"`
	sourceOverrides      map[string]struct{}             `yaml:"-"`
	backupDefaultDataDir string                          `yaml:"-"`
}

type configSourceLocation struct {
	file string
	line int
}

var configValidationMu sync.Mutex
var configValidationLocations map[string]configSourceLocation
var configValidationInvalid map[string]struct{}

// PagesConfig holds settings for public page forms per AI.md PART 12.
type PagesConfig struct {
	Contact ContactPageConfig `yaml:"contact"`
	Help    HelpPageConfig    `yaml:"help"`
}

// HelpPageConfig controls the localized public help content and MCP project guidance.
type HelpPageConfig struct {
	Content yaml.Node `yaml:"content"`
	MCP     string    `yaml:"mcp"`
}

// ContentForLanguage resolves help Markdown without relying on YAML map order.
func (c HelpPageConfig) ContentForLanguage(language, fallback string) string {
	node := &c.Content
	if node.Kind == yaml.DocumentNode && len(node.Content) > 0 {
		node = node.Content[0]
	}
	if node.Kind == yaml.ScalarNode && node.Tag != "!!null" && strings.TrimSpace(node.Value) != "" {
		return node.Value
	}
	if node.Kind != yaml.MappingNode {
		return fallback
	}
	defaultValue := ""
	for i := 0; i+1 < len(node.Content); i += 2 {
		key, value := node.Content[i].Value, node.Content[i+1]
		if strings.EqualFold(key, language) && value.Kind == yaml.ScalarNode && strings.TrimSpace(value.Value) != "" {
			return value.Value
		}
		if strings.EqualFold(key, "default") && value.Kind == yaml.ScalarNode && strings.TrimSpace(value.Value) != "" {
			defaultValue = value.Value
		}
	}
	if defaultValue != "" {
		return defaultValue
	}
	return fallback
}

// ContactPageConfig configures the public report form.
type ContactPageConfig struct {
	Enabled          bool                  `yaml:"enabled"`
	SuccessMessage   string                `yaml:"success_message"`
	Captcha          string                `yaml:"captcha"`
	CaptchaSiteKey   string                `yaml:"captcha_site_key"`
	CaptchaSecretKey string                `yaml:"captcha_secret_key"`
	Antispam         ContactAntispamConfig `yaml:"antispam"`
}

// ContactAntispamConfig controls the server-side contact form checks in AI.md PART 16.
type ContactAntispamConfig struct {
	Honeypot             bool     `yaml:"honeypot"`
	MinFillSeconds       int      `yaml:"min_fill_seconds"`
	MaxAgeSeconds        int      `yaml:"max_age_seconds"`
	PerIP                int      `yaml:"per_ip"`
	PerEmail             int      `yaml:"per_email"`
	Global               int      `yaml:"global"`
	Window               string   `yaml:"window"`
	MaxLinks             int      `yaml:"max_links"`
	RejectMarkup         bool     `yaml:"reject_markup"`
	BlockedWords         []string `yaml:"blocked_words"`
	BlockedEmailDomains  []string `yaml:"blocked_email_domains"`
	BlockedLinkDomains   []string `yaml:"blocked_link_domains"`
	Strikes              int      `yaml:"strikes"`
	BanHours             int      `yaml:"ban_hours"`
	ReviewMinSeconds     int      `yaml:"review_min_seconds"`
	ReviewMaxSeconds     int      `yaml:"review_max_seconds"`
	DuplicateWindowHours int      `yaml:"duplicate_window_hours"`
}

// OutputConfig controls terminal color and emoji output per AI.md PART 8.
// NO_COLOR and terminal capability always take priority over these settings.
type OutputConfig struct {
	Color *bool `yaml:"color,omitempty"`
	Emoji *bool `yaml:"emoji,omitempty"`
}

// DataConfig contains data source configuration per AI.md PART 20
// "Default Data Sources (Non-GeoIP)". GeoIP and blocklist sources live
// under geoip / server.security.blocklists respectively.
type DataConfig struct {
	Dir   string          `yaml:"dir"`
	CVE   CVEDataConfig   `yaml:"cve"`
	Trivy TrivyDataConfig `yaml:"trivy"`
}

// LogConfig contains the log directory selected before logger initialization.
type LogConfig struct {
	Dir string `yaml:"dir"`
}

// CVEDataConfig configures the CVE (NVD) feed per AI.md PART 20.
type CVEDataConfig struct {
	// Source is the CVE feed URL. Empty means use the compiled-in
	// NVD CVE API 2.0 default (cve.NVDAPIURL).
	Source string `yaml:"source"`
	APIKey string `yaml:"api_key,omitempty"`
	// FilterByCPE would restrict downloads to CVEs relevant to the
	// project's own dependencies. Left false by default: no verified
	// mapping from Go module paths to CPE (Common Platform Enumeration)
	// strings exists, so filtering could silently drop a real CVE
	// affecting a real dependency. See AI.md PART 20.
	FilterByCPE bool `yaml:"filter_by_cpe"`
}

// TrivyDataConfig controls the optional Trivy OCI vulnerability database.
type TrivyDataConfig struct {
	Enabled bool   `yaml:"enabled"`
	Source  string `yaml:"source"`
}

// WebConfig holds all web-layer settings per AI.md PART 16.
// YAML key: web (nested: web.ui, web.robots, web.cors, web.security).
type WebConfig struct {
	UI               WebUIConfig       `yaml:"ui"`
	Robots           WebRobotsConfig   `yaml:"robots"`
	CORS             string            `yaml:"cors"`
	AllowCredentials bool              `yaml:"allow_credentials"`
	Security         WebSecurityConfig `yaml:"security"`
	// HSTS controls the Strict-Transport-Security header (AI.md PART 11
	// "Security Header Config").
	HSTS HSTSConfig `yaml:"hsts"`
	// CSP controls the Content-Security-Policy header.
	CSP CSPConfig `yaml:"csp"`
	// Headers holds the modern / privacy / cross-origin response headers.
	Headers SecurityHeadersConfig `yaml:"headers"`
	// Reports controls the public browser-report endpoints.
	Reports ReportsConfig `yaml:"reports"`
	LLMs    LLMsConfig    `yaml:"llms"`
}

// LLMsConfig controls generated content in the llms.txt discovery document.
type LLMsConfig struct {
	IncludeEndpoints bool               `yaml:"include_endpoints"`
	IncludeSchemas   bool               `yaml:"include_schemas"`
	CustomSections   []LLMCustomSection `yaml:"custom_sections"`
}

// LLMCustomSection is an operator-authored Markdown section for llms.txt.
type LLMCustomSection struct {
	Title   string `yaml:"title"`
	Content string `yaml:"content"`
}

// HSTSConfig controls Strict-Transport-Security per AI.md PART 11.
// The header is only emitted when SSL is enabled.
type HSTSConfig struct {
	// Enabled gates the header. Set false only for HTTP-only deployments.
	Enabled bool `yaml:"enabled"`
	// MaxAgeSeconds defaults to 63072000 (2 years, preload-list eligible).
	MaxAgeSeconds int `yaml:"max_age_seconds"`
	// IncludeSubdomains appends "; includeSubDomains".
	IncludeSubdomains bool `yaml:"include_subdomains"`
	// Preload appends "; preload" for public preload-list submission.
	Preload bool `yaml:"preload"`
}

// CSPConfig controls the Content-Security-Policy header per AI.md PART 11
// "Configuration (per-directive append)". Each *Extra value is appended to the
// built-in default for that directive; each *Override replaces it outright.
type CSPConfig struct {
	// Enabled emits the header at all.
	Enabled bool `yaml:"enabled"`
	// Mode is "enforce" or "report-only". Empty means automatic: report-only in
	// development/debug, enforcing otherwise.
	Mode string `yaml:"mode"`
	// e.g. "https://js.stripe.com https://www.google.com/recaptcha/"
	ScriptSrcExtra string `yaml:"script_src_extra"`
	// e.g. "https://fonts.googleapis.com"
	StyleSrcExtra string `yaml:"style_src_extra"`
	// Rarely needed — the default already covers https:
	ImgSrcExtra string `yaml:"img_src_extra"`
	// Rarely needed — the default already covers https:
	FontSrcExtra string `yaml:"font_src_extra"`
	// e.g. "https://api.stripe.com wss://realtime.example.com"
	ConnectSrcExtra string `yaml:"connect_src_extra"`
	// e.g. "https://www.youtube.com https://player.vimeo.com"
	FrameSrcExtra string `yaml:"frame_src_extra"`
	// e.g. "https://accounts.google.com" for OAuth submit
	FormActionExtra string `yaml:"form_action_extra"`
	// Override-style keys REPLACE the directive instead of appending.
	ScriptSrcOverride string `yaml:"script_src_override"`
	// Replaces style-src entirely.
	StyleSrcOverride string `yaml:"style_src_override"`
	// Replaces img-src entirely.
	ImgSrcOverride string `yaml:"img_src_override"`
	// Replaces font-src entirely.
	FontSrcOverride string `yaml:"font_src_override"`
	// Replaces connect-src entirely.
	ConnectSrcOverride string `yaml:"connect_src_override"`
	// Replaces frame-src entirely.
	FrameSrcOverride string `yaml:"frame_src_override"`
	// Replaces form-action entirely.
	FormActionOverride string `yaml:"form_action_override"`
	// ReportsEnabled POSTs violations to the CSP report endpoint.
	ReportsEnabled bool `yaml:"reports_enabled"`
	// ReportsSampleRate is 0.0..1.0 — sample to control volume on busy sites.
	ReportsSampleRate float64 `yaml:"reports_sample_rate"`
}

// ClearSiteDataConfig controls when the Clear-Site-Data header is emitted per
// AI.md PART 11.
type ClearSiteDataConfig struct {
	// OnTokenRevocation clears client state when a token is revoked.
	OnTokenRevocation bool `yaml:"on_token_revocation"`
	// OnConsentWithdrawal clears client state when consent is withdrawn.
	OnConsentWithdrawal bool `yaml:"on_consent_withdrawal"`
	// ExecutionContexts also reloads open SPA tabs on token revocation.
	ExecutionContexts bool `yaml:"execution_contexts"`
}

// NELConfig controls the Network Error Logging policy header per AI.md PART 11.
type NELConfig struct {
	// Enabled emits the NEL header.
	Enabled bool `yaml:"enabled"`
	// MaxAgeSeconds defaults to 2592000 (30 days).
	MaxAgeSeconds int `yaml:"max_age_seconds"`
	// IncludeSubdomains applies the policy to subdomains too.
	IncludeSubdomains bool `yaml:"include_subdomains"`
	// SampleRate is 0.0..1.0 — sample failures to control report volume.
	SampleRate float64 `yaml:"sample_rate"`
}

// SecurityHeadersConfig holds the modern / privacy / cross-origin response
// headers under web.headers per AI.md PART 11 "Security Header Config".
// An empty string value means "omit the header, browser default applies".
type SecurityHeadersConfig struct {
	// ContentTypeOptions sets X-Content-Type-Options.
	ContentTypeOptions string `yaml:"content_type_options"`
	// FrameOptions sets X-Frame-Options.
	FrameOptions string `yaml:"frame_options"`
	// XSSProtection sets the legacy X-XSS-Protection header.
	XSSProtection string `yaml:"xss_protection"`
	// ReferrerPolicy sets Referrer-Policy.
	ReferrerPolicy string `yaml:"referrer_policy"`
	// COOP sets Cross-Origin-Opener-Policy.
	COOP string `yaml:"coop"`
	// COEP sets Cross-Origin-Embedder-Policy.
	COEP string `yaml:"coep"`
	// CORP sets Cross-Origin-Resource-Policy.
	CORP string `yaml:"corp"`
	// OriginAgentCluster emits "Origin-Agent-Cluster: ?1".
	OriginAgentCluster bool `yaml:"origin_agent_cluster"`
	// CrossDomainPolicies sets X-Permitted-Cross-Domain-Policies.
	CrossDomainPolicies string `yaml:"cross_domain_policies"`
	// DNSPrefetchControl sets X-DNS-Prefetch-Control; "" omits it,
	// "off" is privacy-strict.
	DNSPrefetchControl string `yaml:"dns_prefetch_control"`
	// HonorSecGPC treats "Sec-GPC: 1" as an opt-out signal.
	HonorSecGPC bool `yaml:"honor_sec_gpc"`
	// HonorDNT honours the legacy DNT header; dead in modern browsers.
	HonorDNT bool `yaml:"honor_dnt"`
	// SecFetchValidation rejects cross-site state-changing requests.
	SecFetchValidation bool `yaml:"sec_fetch_validation"`
	// ServerTimingInDebugOnly keeps Server-Timing out of production responses.
	ServerTimingInDebugOnly bool `yaml:"server_timing_in_debug_only"`
	// ClearSiteData controls the Clear-Site-Data header.
	ClearSiteData ClearSiteDataConfig `yaml:"clear_site_data"`
	// NEL controls the Network Error Logging policy header.
	NEL NELConfig `yaml:"nel"`
}

// ReportsConfig limits the public browser-report endpoints per AI.md PART 11
// "Security Header Config" → web.reports.
type ReportsConfig struct {
	// RateLimitPerMinute is the maximum reports per minute per IP across all
	// report types.
	RateLimitPerMinute int `yaml:"rate_limit_per_minute"`
	// RateLimitPerIPBurst is the short-burst allowance per IP.
	RateLimitPerIPBurst int `yaml:"rate_limit_per_ip_burst"`
}

// DefaultHSTSConfig returns the AI.md PART 11 Strict-Transport-Security
// defaults: 2 years, subdomains included, preload-list eligible.
func DefaultHSTSConfig() HSTSConfig {
	return HSTSConfig{
		Enabled:           true,
		MaxAgeSeconds:     63072000,
		IncludeSubdomains: true,
		Preload:           true,
	}
}

// DefaultCSPConfig returns the AI.md PART 11 CSP defaults. Mode is left empty
// so development runs report-only and production enforces.
func DefaultCSPConfig() CSPConfig {
	return CSPConfig{
		Enabled:           true,
		Mode:              "",
		ReportsEnabled:    true,
		ReportsSampleRate: 1.0,
	}
}

// DefaultSecurityHeaders returns the AI.md PART 11 defaults for web.headers.
func DefaultSecurityHeaders() SecurityHeadersConfig {
	return SecurityHeadersConfig{
		ContentTypeOptions:      "nosniff",
		FrameOptions:            "SAMEORIGIN",
		XSSProtection:           "1; mode=block",
		ReferrerPolicy:          "strict-origin-when-cross-origin",
		COOP:                    "unsafe-none",
		COEP:                    "unsafe-none",
		CORP:                    "cross-origin",
		OriginAgentCluster:      true,
		CrossDomainPolicies:     "none",
		DNSPrefetchControl:      "",
		HonorSecGPC:             true,
		HonorDNT:                false,
		SecFetchValidation:      true,
		ServerTimingInDebugOnly: true,
		ClearSiteData: ClearSiteDataConfig{
			OnTokenRevocation:   true,
			OnConsentWithdrawal: true,
			ExecutionContexts:   false,
		},
		NEL: NELConfig{
			Enabled:           true,
			MaxAgeSeconds:     2592000,
			IncludeSubdomains: true,
			SampleRate:        1.0,
		},
	}
}

// DefaultReportsConfig returns the AI.md PART 11 web.reports rate limits.
func DefaultReportsConfig() ReportsConfig {
	return ReportsConfig{
		RateLimitPerMinute:  60,
		RateLimitPerIPBurst: 10,
	}
}

// DefaultDatabasePoolConfig returns the AI.md PART 10 pool defaults for the
// single-writer SQLite deployment this project ships with.
func DefaultDatabasePoolConfig() DatabasePoolConfig {
	return DatabasePoolConfig{
		MaxOpen:     25,
		MaxIdle:     5,
		MaxLifetime: "5m",
		MaxIdleTime: "1m",
	}
}

// WebSecurityConfig controls the security.txt / GPG keypair surface per AI.md PART 11.
type WebSecurityConfig struct {
	// Keyservers are the HTTP submission endpoints the project's PGP public key
	// is published to on generate/rotate/publish (e.g. keys.openpgp.org).
	Keyservers []string `yaml:"keyservers"`
	// Contact is the secondary/CC mailto address for security.txt and the PGP
	// key identity ("{app_name} Security <{contact}>"), per AI.md PART 11.
	// Never the primary reporting channel — see report_url.
	Contact string `yaml:"contact"`
	// Policy is an optional operator-authored Markdown disclosure policy.
	Policy string `yaml:"policy"`
}

// ServerConfig contains server-related settings
type ServerConfig struct {
	Pages PagesConfig `yaml:"pages"`
	// Token is the operator token (server.token).
	// Auto-generated on first run, stored in secrets.yml.
	// Never stored in the DB — validated via SHA-256 hash comparison in memory.
	Token        string           `yaml:"token"`
	Port         string           `yaml:"port"`
	PIDFile      bool             `yaml:"pidfile"`
	CORS         ServerCORSConfig `yaml:"cors"`
	CSRF         CSRFConfig       `yaml:"csrf"`
	AdminPath    string           `yaml:"admin_path"`
	FQDN         string           `yaml:"fqdn"`
	BaseURL      string           `yaml:"baseurl"`
	Address      string           `yaml:"address"`
	Mode         string           `yaml:"mode"`
	UpdateBranch string           `yaml:"update_branch"`
	Update       UpdateConfig     `yaml:"update"`
	// CLIMinVersion is deprecated; use server.update.cli_min_version.
	CLIMinVersion string `yaml:"cli_min_version"`
	// Daemonize forks the process and detaches from the terminal on startup.
	// Default false — modern service managers (systemd, launchd, runit) prefer foreground.
	// Ignored when started via --service start (service manager controls daemonization).
	Daemonize    bool               `yaml:"daemonize"`
	Database     DatabaseConfig     `yaml:"database"`
	Metrics      MetricsConfig      `yaml:"metrics"`
	Logging      LoggingConfig      `yaml:"logs"`
	Security     SecurityConfig     `yaml:"security"`
	Tor          TorConfig          `yaml:"tor"`
	I2P          I2PConfig          `yaml:"i2p"`
	I18n         I18nConfig         `yaml:"i18n"`
	Contact      ContactConfig      `yaml:"contact"`
	SSL          SSLConfig          `yaml:"ssl"`
	Maintenance  MaintenanceConfig  `yaml:"maintenance"`
	Branding     BrandingConfig     `yaml:"branding"`
	SEO          SEOConfig          `yaml:"seo"`
	Compression  CompressionConfig  `yaml:"compression"`
	URLDetection URLDetectionConfig `yaml:"url_detection"`
	Restore      RestoreConfig      `yaml:"restore"`
	CLI          CLIConfig          `yaml:"cli"`
	Debug        DebugConfig        `yaml:"debug"`
}

// ServerCORSConfig defines the one global CORS policy for all server routes.
type ServerCORSConfig struct {
	AllowedOrigins   []string `yaml:"allowed_origins"`
	AllowCredentials bool     `yaml:"allow_credentials"`
	MaxAge           int      `yaml:"max_age"`
}

// DebugConfig contains debug-only diagnostic settings per AI.md PART 6.
// Every setting here is gated by the debug flag (--debug CLI > DEBUG env >
// MODE=debug alias) — NOT by development mode — and has no effect at all
// unless AppConfig.IsDebug() is also true.
type DebugConfig struct {
	// Pprof enables the /debug/pprof/* profiling endpoints.
	Pprof bool `yaml:"pprof"`
	// LogQueries logs every SQL query's text, args, duration, and error.
	LogQueries bool `yaml:"log_queries"`
	// LogCache logs cache operations (hits, misses, evictions).
	LogCache bool `yaml:"log_cache"`
	// LogBodies logs request/response bodies, capped at MaxBodyLogSize.
	LogBodies bool `yaml:"log_bodies"`
	// MaxBodyLogSize caps how much of a request/response body is logged
	// (e.g. "10KB"). Only meaningful when LogBodies is true.
	MaxBodyLogSize string `yaml:"max_body_log_size"`
	// BlockProfileRate sets runtime.SetBlockProfileRate. 0 disables block profiling.
	BlockProfileRate int `yaml:"block_profile_rate"`
	// MutexProfileFraction sets runtime.SetMutexProfileFraction. 0 disables mutex profiling.
	MutexProfileFraction int `yaml:"mutex_profile_fraction"`
	// RuntimeEndpoints enables the non-pprof /debug/* endpoints (vars, config,
	// routes, cache, db, scheduler, memory, goroutines).
	RuntimeEndpoints bool `yaml:"runtime_endpoints"`
}

// MaxBodyLogSizeBytes parses MaxBodyLogSize (e.g. "10KB") into a byte count.
// Returns the AI.md-documented default of 10KB if unset or invalid.
func (d DebugConfig) MaxBodyLogSizeBytes() int64 {
	n, err := ParseByteSize(d.MaxBodyLogSize)
	if err != nil || n <= 0 {
		return 10 * 1024
	}
	return n
}

// ParseByteSize parses sizes like "500B", "10KB", "5MB", "1GB", "1TB", or a
// plain byte count, per AI.md PART 6's max_body_log_size format.
func ParseByteSize(s string) (int64, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if s == "" {
		return 0, fmt.Errorf("empty size")
	}
	mult := int64(1)
	switch {
	case strings.HasSuffix(s, "TB"):
		mult = 1 << 40
		s = strings.TrimSuffix(s, "TB")
	case strings.HasSuffix(s, "GB"):
		mult = 1 << 30
		s = strings.TrimSuffix(s, "GB")
	case strings.HasSuffix(s, "MB"):
		mult = 1 << 20
		s = strings.TrimSuffix(s, "MB")
	case strings.HasSuffix(s, "KB"):
		mult = 1 << 10
		s = strings.TrimSuffix(s, "KB")
	case strings.HasSuffix(s, "B"):
		s = strings.TrimSuffix(s, "B")
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	bytes := n * float64(mult)
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || n <= 0 || bytes < 1 || bytes >= float64(math.MaxInt64) {
		if err == nil {
			err = fmt.Errorf("size must be positive and fit in int64")
		}
		return 0, fmt.Errorf("invalid size %q: %w", s, err)
	}
	return int64(bytes), nil
}

func hasByteSizeUnit(s string) bool {
	s = strings.ToUpper(strings.TrimSpace(s))
	for _, unit := range []string{"B", "KB", "MB", "GB", "TB"} {
		if strings.HasSuffix(s, unit) && strings.TrimSpace(strings.TrimSuffix(s, unit)) != "" {
			return true
		}
	}
	return false
}

// HealthzConfig controls the /healthz endpoint behaviour.
type HealthzConfig struct {
	Root RootHealthzConfig `yaml:"root"`
}

// RootHealthzConfig controls whether the root healthz endpoint is enabled.
type RootHealthzConfig struct {
	Enabled bool `yaml:"enabled"`
}

// ContactConfig holds contact addresses for the four standard contact roles per AI.md PART 12.
// Roles: admin (internal alerts), security (vulnerability reports), abuse (policy violations),
// general (public contact form). Empty role email falls back to admin email.
type ContactConfig struct {
	Admin    ContactEntry `yaml:"admin"`
	Security ContactEntry `yaml:"security"`
	// Abuse receives spam/harassment/DMCA/TOS-violation reports.
	// Default "" — never auto-advertised (unlike security@); operator must opt in.
	Abuse   ContactEntry     `yaml:"abuse"`
	General ContactEntry     `yaml:"general"`
	DPO     DPOContactConfig `yaml:"dpo"`
}

// DPOContactConfig supplies the public data protection officer contact.
type DPOContactConfig struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

// ContactEntry holds an email address and optional webhook transports for a contact role.
type ContactEntry struct {
	Email    string         `yaml:"email"`
	Webhooks WebhooksConfig `yaml:"webhooks"`
}

// ResolvedContact is the effective email + per-transport webhook URL/secret
// pairs for a contact role, after applying AI.md PART 12's fallback chains.
// Computed fresh per call — never cached — so a live config edit takes
// effect on the very next dispatch.
type ResolvedContact struct {
	Email                        string
	Telegram, TelegramSecret     string
	Discord, DiscordSecret       string
	Slack, SlackSecret           string
	Mattermost, MattermostSecret string
	Pushover, PushoverSecret     string
	Gotify, GotifySecret         string
	Generic, GenericSecret       string
	CustomWebhooks               map[string]WebhookTransport
}

// WebhookTransport stores one named webhook URL and its signing secret.
type WebhookTransport struct {
	URL    string
	Secret string
}

// ResolveContactRole resolves the effective email and webhook set for one of
// the four standard contact roles ("admin", "security", "abuse", "general"),
// applying the fallback chains in AI.md PART 12 → "Resolution Order Per
// Role". Each field falls back independently, not the entry as a whole.
func ResolveContactRole(cfg *AppConfig, role string) ResolvedContact {
	if cfg == nil {
		return ResolvedContact{}
	}
	c := cfg.Server.Contact
	switch role {
	case "admin":
		return resolveContactChain(c.Admin)
	case "security":
		return resolveContactChain(c.Security, c.Admin)
	case "abuse":
		return resolveContactChain(c.Abuse, c.General, c.Admin)
	case "general":
		return resolveContactChain(c.General, c.Admin)
	default:
		return ResolvedContact{}
	}
}

// ResolveContactRoleForFQDN resolves a contact role and expands the canonical
// security mailbox default with the effective public hostname.
func ResolveContactRoleForFQDN(cfg *AppConfig, role, fqdn string) ResolvedContact {
	resolved := ResolveContactRole(cfg, role)
	if role != "security" || resolved.Email != "security@{fqdn}" {
		return resolved
	}
	fqdn = strings.TrimSpace(fqdn)
	if fqdn != "" {
		resolved.Email = "security@" + fqdn
		return resolved
	}
	if cfg == nil {
		return resolved
	}
	copy := *cfg
	copy.Server.Contact.Security.Email = ""
	return ResolveContactRole(&copy, role)
}

// ResolvePublicSecurityContact returns the configured public security contact.
// An explicitly empty address remains empty and never exposes the admin role.
func ResolvePublicSecurityContact(cfg *AppConfig, fqdn string) string {
	if cfg == nil {
		return ""
	}
	email := strings.TrimSpace(cfg.Server.Contact.Security.Email)
	if email != "security@{fqdn}" {
		return email
	}
	fqdn = strings.TrimSpace(fqdn)
	if fqdn == "" {
		return ""
	}
	return "security@" + fqdn
}

// resolveContactChain walks entries in priority order, filling each field of
// the result from the first entry that has it set. A webhook URL and its
// secret are always taken from the same entry, never mixed across entries.
func resolveContactChain(entries ...ContactEntry) ResolvedContact {
	var r ResolvedContact
	for _, e := range entries {
		if r.Email == "" {
			r.Email = e.Email
		}
		if r.Telegram == "" && e.Webhooks.Telegram != "" {
			r.Telegram, r.TelegramSecret = e.Webhooks.Telegram, e.Webhooks.TelegramSecret
		}
		if r.Discord == "" && e.Webhooks.Discord != "" {
			r.Discord, r.DiscordSecret = e.Webhooks.Discord, e.Webhooks.DiscordSecret
		}
		if r.Slack == "" && e.Webhooks.Slack != "" {
			r.Slack, r.SlackSecret = e.Webhooks.Slack, e.Webhooks.SlackSecret
		}
		if r.Mattermost == "" && e.Webhooks.Mattermost != "" {
			r.Mattermost, r.MattermostSecret = e.Webhooks.Mattermost, e.Webhooks.MattermostSecret
		}
		if r.Pushover == "" && e.Webhooks.Pushover != "" {
			r.Pushover, r.PushoverSecret = e.Webhooks.Pushover, e.Webhooks.PushoverSecret
		}
		if r.Gotify == "" && e.Webhooks.Gotify != "" {
			r.Gotify, r.GotifySecret = e.Webhooks.Gotify, e.Webhooks.GotifySecret
		}
		if r.Generic == "" && e.Webhooks.Generic != "" {
			r.Generic, r.GenericSecret = e.Webhooks.Generic, e.Webhooks.GenericSecret
		}
		for name, target := range e.Webhooks.Custom {
			if target.URL == "" {
				continue
			}
			if _, exists := r.CustomWebhooks[name]; exists {
				continue
			}
			if r.CustomWebhooks == nil {
				r.CustomWebhooks = make(map[string]WebhookTransport)
			}
			r.CustomWebhooks[name] = target
		}
	}
	return r
}

// WebhooksConfig holds named outbound webhook URLs per AI.md PART 12.
// Each field is the full webhook URL for that service; empty means disabled.
// Each URL has a matching <name>_secret field: a random 32-byte value
// auto-generated when the URL is first saved, used as the HMAC-SHA256 key
// for the outbound X-Webhook-Signature header (AI.md PART 12 → "Outbound
// webhook signing"). Operators never set the secret themselves.
type WebhooksConfig struct {
	// Telegram: https://api.telegram.org/bot{TOKEN}/sendMessage?chat_id={CHAT}
	Telegram       string `yaml:"telegram"`
	TelegramSecret string `yaml:"telegram_secret"`
	// Discord: https://discord.com/api/webhooks/{ID}/{TOKEN}
	Discord       string `yaml:"discord"`
	DiscordSecret string `yaml:"discord_secret"`
	// Slack: https://hooks.slack.com/services/{T}/{B}/{X}
	Slack       string `yaml:"slack"`
	SlackSecret string `yaml:"slack_secret"`
	// Mattermost: incoming webhook URL (Slack-compatible)
	Mattermost       string `yaml:"mattermost"`
	MattermostSecret string `yaml:"mattermost_secret"`
	// Pushover: Pushover API URL with user/token query params
	Pushover       string `yaml:"pushover"`
	PushoverSecret string `yaml:"pushover_secret"`
	// Gotify: {url}/message?token={token}
	Gotify       string `yaml:"gotify"`
	GotifySecret string `yaml:"gotify_secret"`
	// Generic: any HTTPS URL — POSTed JSON body per spec
	Generic       string `yaml:"generic"`
	GenericSecret string `yaml:"generic_secret"`
	// Custom contains every transport not represented by the compatibility fields.
	Custom map[string]WebhookTransport `yaml:"-" json:"-"`
}

// UnmarshalYAML accepts arbitrary transport keys while retaining named fields
// for callers that use the legacy typed configuration API.
func (w *WebhooksConfig) UnmarshalYAML(node *yaml.Node) error {
	type webhookFields WebhooksConfig
	var fields webhookFields
	if err := node.Decode(&fields); err != nil {
		return err
	}
	*w = WebhooksConfig(fields)
	w.Custom = make(map[string]WebhookTransport)
	if node.Kind != yaml.MappingNode {
		return nil
	}
	known := map[string]struct{}{
		"telegram": {}, "telegram_secret": {}, "discord": {}, "discord_secret": {},
		"slack": {}, "slack_secret": {}, "mattermost": {}, "mattermost_secret": {},
		"pushover": {}, "pushover_secret": {}, "gotify": {}, "gotify_secret": {},
		"generic": {}, "generic_secret": {},
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index].Value, node.Content[index+1]
		if _, ok := known[key]; ok {
			continue
		}
		name, secret := key, false
		if strings.HasSuffix(key, "_secret") {
			name = strings.TrimSuffix(key, "_secret")
			secret = true
		}
		if name == "" {
			continue
		}
		var text string
		if err := value.Decode(&text); err != nil {
			return fmt.Errorf("webhook transport %q must be a string: %w", key, err)
		}
		target := w.Custom[name]
		if secret {
			target.Secret = text
		} else {
			target.URL = text
		}
		w.Custom[name] = target
	}
	return nil
}

// MarshalYAML keeps arbitrary transports when the complete config is saved.
func (w WebhooksConfig) MarshalYAML() (any, error) {
	type webhookFields WebhooksConfig
	base, err := yaml.Marshal(webhookFields(w))
	if err != nil {
		return nil, err
	}
	values := make(map[string]any)
	if err := yaml.Unmarshal(base, &values); err != nil {
		return nil, err
	}
	for name, target := range w.Custom {
		if name == "" {
			continue
		}
		values[name] = target.URL
		if target.Secret != "" {
			values[name+"_secret"] = target.Secret
		}
	}
	return values, nil
}

// EnsureSecrets generates a random 32-byte hex secret for any webhook URL
// that is set but has no matching secret yet. Returns true if any secret
// was generated (caller should persist the config in that case).
func (w *WebhooksConfig) EnsureSecrets() bool {
	changed := false
	pairs := []struct {
		url    string
		secret *string
	}{
		{w.Telegram, &w.TelegramSecret},
		{w.Discord, &w.DiscordSecret},
		{w.Slack, &w.SlackSecret},
		{w.Mattermost, &w.MattermostSecret},
		{w.Pushover, &w.PushoverSecret},
		{w.Gotify, &w.GotifySecret},
		{w.Generic, &w.GenericSecret},
	}
	for _, p := range pairs {
		if p.url != "" && *p.secret == "" {
			*p.secret = generateWebhookSecret()
			changed = true
		}
	}
	for name, target := range w.Custom {
		if target.URL != "" && target.Secret == "" {
			target.Secret = generateWebhookSecret()
			w.Custom[name] = target
			changed = true
		}
	}
	return changed
}

// generateWebhookSecret returns a random 32-byte value hex-encoded, used as
// the per-webhook HMAC-SHA256 signing key (AI.md PART 12).
func generateWebhookSecret() string {
	b := make([]byte, 32)
	// crypto/rand.Read only fails if the OS entropy source is unavailable,
	// which is unrecoverable here; falling back to a zero-value secret would
	// be silently insecure, so panic is the correct behavior.
	if _, err := cryptorand.Read(b); err != nil {
		panic("config: failed to generate webhook secret: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// EnsureContactWebhookSecrets generates secrets for every configured contact
// webhook URL across all four roles that doesn't already have one. Returns
// true if any secret was generated (caller should persist via
// SaveConfigToFile in that case).
func EnsureContactWebhookSecrets(cfg *AppConfig) bool {
	a := cfg.Server.Contact.Admin.Webhooks.EnsureSecrets()
	s := cfg.Server.Contact.Security.Webhooks.EnsureSecrets()
	ab := cfg.Server.Contact.Abuse.Webhooks.EnsureSecrets()
	g := cfg.Server.Contact.General.Webhooks.EnsureSecrets()
	return a || s || ab || g
}

// TrackingConfig holds unified analytics configuration per AI.md PART 12.
// Type selects the analytics platform; ID and URL are platform-specific.
type TrackingConfig struct {
	// Type is the analytics platform: google, matomo, piwik, owa, fathom,
	// plausible, umami, simple, cloudflare, or empty/"none" to disable.
	Type string `yaml:"type"`
	// ID is the tracking/site ID (format depends on Type).
	ID string `yaml:"id"`
	// URL is the self-hosted endpoint (required for: matomo, piwik, owa, umami;
	// optional for: fathom, plausible; not used for: google, simple, cloudflare).
	URL string `yaml:"url"`
}

// trackingTypeNames maps a TrackingConfig.Type value to its human-readable
// display name, used by privacy.tmpl's "Analytics Cookies" section (AI.md
// PART 16 "/server/privacy") to name the configured provider.
var trackingTypeNames = map[string]string{
	"google":     "Google Analytics",
	"matomo":     "Matomo",
	"piwik":      "Piwik",
	"owa":        "Open Web Analytics",
	"fathom":     "Fathom Analytics",
	"plausible":  "Plausible Analytics",
	"umami":      "Umami",
	"simple":     "Simple Analytics",
	"cloudflare": "Cloudflare Web Analytics",
}

// TypeName returns the human-readable display name for the configured
// analytics platform, or "" when tracking is disabled/unrecognized.
func (t TrackingConfig) TypeName() string {
	return trackingTypeNames[t.Type]
}

// ValidateTracking validates analytics provider configuration before any
// provider value can be rendered into a page or used to construct a script URL.
func ValidateTracking(cfg *TrackingConfig) error {
	if cfg == nil {
		return fmt.Errorf("tracking configuration is nil")
	}
	cfg.Type = strings.ToLower(strings.TrimSpace(cfg.Type))
	cfg.ID = strings.TrimSpace(cfg.ID)
	cfg.URL = strings.TrimSpace(cfg.URL)
	if cfg.Type == "" || cfg.Type == "none" {
		return nil
	}
	validateURL := func(required bool) error {
		if cfg.URL == "" {
			if required {
				return fmt.Errorf("tracking URL is required")
			}
			return nil
		}
		u, err := url.Parse(cfg.URL)
		if err != nil || !u.IsAbs() || u.Hostname() == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
			return fmt.Errorf("tracking URL must be an absolute HTTP or HTTPS URL without credentials or a fragment")
		}
		return nil
	}
	switch cfg.Type {
	case "google":
		if cfg.URL != "" {
			return fmt.Errorf("google analytics does not use a URL")
		}
		if !regexp.MustCompile(`^(UA-[0-9]+-[0-9]+|G-[A-Z0-9]+)$`).MatchString(cfg.ID) {
			return fmt.Errorf("invalid google analytics ID format")
		}
	case "matomo", "piwik":
		if _, err := strconv.Atoi(cfg.ID); err != nil || cfg.ID == "" {
			return fmt.Errorf("matomo/piwik ID must be an integer")
		}
		if err := validateURL(true); err != nil {
			return fmt.Errorf("matomo/piwik: %w", err)
		}
	case "owa":
		if cfg.ID == "" {
			return fmt.Errorf("owa requires a site ID")
		}
		if err := validateURL(true); err != nil {
			return fmt.Errorf("owa: %w", err)
		}
	case "fathom":
		if cfg.ID == "" {
			return fmt.Errorf("fathom requires a site ID")
		}
		if err := validateURL(false); err != nil {
			return fmt.Errorf("fathom: %w", err)
		}
	case "plausible":
		if !validTrackingDomain(cfg.ID) {
			return fmt.Errorf("plausible requires a domain name")
		}
		if err := validateURL(false); err != nil {
			return fmt.Errorf("plausible: %w", err)
		}
	case "umami":
		if _, err := uuid.Parse(cfg.ID); err != nil {
			return fmt.Errorf("umami ID must be a valid UUID")
		}
		if err := validateURL(true); err != nil {
			return fmt.Errorf("umami: %w", err)
		}
	case "simple":
		if cfg.URL != "" {
			return fmt.Errorf("simple analytics does not use a URL")
		}
	case "cloudflare":
		if cfg.ID == "" {
			return fmt.Errorf("cloudflare analytics requires a beacon token")
		}
		if cfg.URL != "" {
			return fmt.Errorf("cloudflare analytics does not use a URL")
		}
	default:
		return fmt.Errorf("unknown tracking type")
	}
	return nil
}

func validTrackingDomain(value string) bool {
	if len(value) == 0 || len(value) > 253 || strings.TrimSpace(value) != value || net.ParseIP(value) != nil {
		return false
	}
	labels := strings.Split(value, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

// PrivacyConfig controls data handling, consent, cookies, and retention per AI.md PART 16.
type PrivacyConfig struct {
	Data       DataPolicy              `yaml:"data"`
	Retention  RetentionPolicy         `yaml:"retention"`
	Consent    ConsentConfig           `yaml:"consent"`
	Cookies    CookieCategories        `yaml:"cookies"`
	ThirdParty PrivacyThirdPartyConfig `yaml:"third_party"`
	Content    PrivacyContent          `yaml:"-"`
}

// DataPolicy controls data handling and CCPA compliance.
type DataPolicy struct {
	Sold           bool               `yaml:"sold"`
	StoredOnServer bool               `yaml:"stored_on_server"`
	Sharing        []SharingCondition `yaml:"sharing"`
}

// SharingCondition describes when and what data is shared with third parties.
type SharingCondition struct {
	Condition string `yaml:"condition" json:"condition"`
	When      string `yaml:"when" json:"when"`
	Data      string `yaml:"data" json:"data"`
}

// RetentionPolicy sets data retention periods and export/deletion options.
type RetentionPolicy struct {
	Period            string `yaml:"period"`
	ExportAvailable   bool   `yaml:"export_available"`
	DeletionAvailable bool   `yaml:"deletion_available"`
}

// ConsentConfig controls the cookie consent banner appearance and text.
type ConsentConfig struct {
	ShowUntilAcknowledged bool   `yaml:"show_until_acknowledged"`
	Message               string `yaml:"message"`
	MessageIfSold         string `yaml:"message_if_sold"`
	PolicyText            string `yaml:"policy_text"`
	PolicyURL             string `yaml:"policy_url"`
	PolicyVersion         string `yaml:"policy_version"`
	ButtonsDecline        string `yaml:"buttons_decline"`
	ButtonsAccept         string `yaml:"buttons_accept"`
	ShowPreferences       bool   `yaml:"show_preferences"`
	PreferencesText       string `yaml:"preferences_text"`
}

// consentDefaults returns the default consent banner configuration per AI.md PART 12.
func consentDefaults() ConsentConfig {
	c := ConsentConfig{
		ShowUntilAcknowledged: true,
		Message:               "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold.",
		MessageIfSold:         "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy.",
		ShowPreferences:       true,
		PreferencesText:       "Manage Preferences",
	}
	c.PolicyText = "Privacy Policy"
	c.PolicyURL = "/server/privacy"
	c.PolicyVersion = "1"
	c.ButtonsDecline = "Decline"
	c.ButtonsAccept = "I Agree"
	return c
}

// CookieCategories describes cookie groupings shown in the consent UI.
type CookieCategories struct {
	PreferencesEnabled bool `yaml:"preferences_enabled"`
	AnalyticsEnabled   bool `yaml:"analytics_enabled"`
}

// PrivacyThirdPartyConfig lists third-party services disclosed in the privacy policy.
type PrivacyThirdPartyConfig struct {
	Services []ThirdPartyService `yaml:"services"`
}

// ThirdPartyRootConfig defines application-level third-party integrations.
type ThirdPartyRootConfig struct {
	Maps ThirdPartyMapsConfig `yaml:"maps"`
}

// ThirdPartyMapsConfig configures the GeoIP location map per AI.md PART 12.
type ThirdPartyMapsConfig struct {
	Enabled     bool   `yaml:"enabled"`
	Provider    string `yaml:"provider"`
	TileURL     string `yaml:"tile_url"`
	Attribution string `yaml:"attribution"`
	Proxy       bool   `yaml:"proxy"`
	GeocoderURL string `yaml:"geocoder_url"`
}

// ThirdPartyService is a single third-party service entry.
type ThirdPartyService struct {
	Name      string `yaml:"name" json:"name"`
	Purpose   string `yaml:"purpose" json:"purpose"`
	DataSent  string `yaml:"data_sent" json:"data_sent"`
	PolicyURL string `yaml:"policy_url" json:"policy_url"`
}

// PrivacyContent holds the Markdown content blocks for the privacy page.
type PrivacyContent struct {
	DataCollection  string
	DataUsage       string
	DataUsageIfSold string
	DataSecurity    string
}

var builtinPrivacy = PrivacyContent{
	DataCollection:  "**We collect only what is necessary to provide our service:**\n\n**Usage Information (with consent):**\n- Pages visited and features used\n- Browser type and device information\n- Approximate location (country/region from IP, not precise)\n\n**Technical Information:**\n- IP address (for security and abuse prevention)\n- API token identifiers (hashed, never stored in plain text)\n\n**We do NOT collect:**\n- Payment information (unless explicitly required by the service)\n- Precise location data\n- Data from other websites or apps",
	DataUsage:       "**Your data is used solely to:**\n\n- **Provide the service:** Authentication, core functionality\n- **Improve the experience:** Performance optimization, bug fixes, feature improvements\n- **Ensure security:** Prevent abuse, detect fraud, protect the service\n- **Communicate:** Service updates, security alerts, and (with consent) product news\n\n**Your data is NEVER:**\n- Sold to third parties\n- Used for targeted advertising\n- Shared without your explicit consent (except as required by law)",
	DataUsageIfSold: "**Your data may be used to:**\n\n- **Provide the service:** Authentication, core functionality\n- **Improve the experience:** Performance optimization, bug fixes, feature improvements\n- **Ensure security:** Prevent abuse, detect fraud, protect the service\n- **Communicate:** Service updates, security alerts, and (with consent) product news\n- **Third-party sharing:** Your data may be shared with or sold to third parties for analytics, advertising, or other purposes as described below\n\n**Your rights:**\n- You can opt out of data sales with the CCPA opt-out on the preferences page (`/server/preferences`)\n- You can delete the resources you created at any time with your owner token, and request deletion of other data through the contact details on the privacy page\n- See \"Your Rights\" section below for details",
	DataSecurity:    "**How we protect your data:**\n\n- All data is stored on our servers (not third-party cloud services unless specified)\n- API tokens are stored as SHA-256 hashes (never in plain text)\n- All connections are encrypted (HTTPS/TLS)\n- Regular security audits and updates\n- Access controls and audit logging for operator actions",
}

// GetConsentMessage returns the appropriate consent message based on the data.sold setting.
func (p *PrivacyConfig) GetConsentMessage() string {
	if p.Data.Sold {
		return p.Consent.MessageIfSold
	}
	return p.Consent.Message
}

// GetDataUsageContent returns the appropriate data-usage content based on the data.sold setting.
// Exported: called directly from privacy.tmpl (`.Privacy.GetDataUsageContent`) per AI.md PART 16.
func (p *PrivacyConfig) GetDataUsageContent() string {
	if p.Data.Sold {
		return builtinPrivacy.DataUsageIfSold
	}
	return builtinPrivacy.DataUsage
}

// IsCCPAApplicable returns true when CCPA "Do Not Sell" disclosure is required.
// Exported per AI.md PART 16's PrivacyConfig method signature.
func (p *PrivacyConfig) IsCCPAApplicable() bool {
	return p.Data.Sold
}

// CacheConfig defines the caching backend and its connection parameters.
type CacheConfig struct {
	// Dir is the cache directory used when no higher-priority path override is set.
	Dir string `yaml:"dir"`
	// Type is the cache backend: "none", "memory" (default), "valkey", or "redis".
	Type string `yaml:"type"`
	// URL is the full connection string (takes precedence over host/port when set).
	URL string `yaml:"url"`
	// Host, Port, Username, Password, and DB provide individual connection settings.
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	DB       int    `yaml:"db"`
	// TLS enables encrypted connections; TLSSkipVerify skips peer verification.
	TLS           bool   `yaml:"tls"`
	TLSSkipVerify bool   `yaml:"tls_skip_verify"`
	TLSCA         string `yaml:"tls_ca"`
	TLSCert       string `yaml:"tls_cert"`
	TLSKey        string `yaml:"tls_key"`
	// PoolSize and MinIdle control the connection pool.
	PoolSize int `yaml:"pool_size"`
	MinIdle  int `yaml:"min_idle"`
	// Timeout is the connection/operation timeout (e.g. "5s").
	Timeout string `yaml:"timeout"`
	// Prefix is prepended to all cache keys to avoid collisions.
	Prefix string `yaml:"prefix"`
	// TTL is the default cache entry time-to-live (e.g. "1h", "5m", "300s").
	TTL string `yaml:"ttl"`
}

// SSLConfig controls TLS and Let's Encrypt settings per AI.md PART 15.
type SSLConfig struct {
	// Enabled forces HTTPS; when false the server uses HTTP only.
	Enabled bool `yaml:"enabled"`
	// Cert and Key optionally select an explicit certificate pair instead of auto-detection.
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
	// MinVersion accepts TLS1.2 or TLS1.3; an empty value defaults to TLS1.2.
	MinVersion string `yaml:"min_version"`
	// LetsEncrypt controls ACME certificate issuance and renewal.
	LetsEncrypt LetsEncryptConfig `yaml:"letsencrypt"`
}

// LetsEncryptConfig holds ACME/Let's Encrypt options per AI.md PART 15.
type LetsEncryptConfig struct {
	// Enabled activates automatic certificate provisioning via ACME.
	Enabled bool `yaml:"enabled"`
	// Email is the contact address sent to Let's Encrypt for expiry notices.
	Email string `yaml:"email"`
	// Staging uses the Let's Encrypt staging environment (no rate limits).
	Staging bool `yaml:"staging"`
	// Challenge selects the ACME challenge type: "http-01" (default), "tls-alpn-01", or "dns-01".
	Challenge string `yaml:"challenge"`
	// Domains overrides the host names covered by managed certificates.
	Domains []string `yaml:"domains"`
	// DNSProvider is the lego DNS provider name (e.g. "cloudflare", "route53", "digitalocean"),
	// used only when Challenge is "dns-01". See https://go-acme.github.io/lego/dns/ for the full list.
	DNSProvider string `yaml:"dns_provider"`
	// DNSCredentials contains the flat map of lego environment-variable names
	// to encrypted values used only when Challenge is "dns-01".
	DNSCredentials DNSCredentialsConfig `yaml:"dns_credentials"`
}

// DNSCredentialsConfig stores lego environment-variable names and their encrypted values.
type DNSCredentialsConfig struct {
	Values               map[string]string `yaml:"-" json:"-"`
	Provider             string            `yaml:"-" json:"-"`
	CredentialsEncrypted string            `yaml:"-" json:"-"`
	ValidatedAt          string            `yaml:"-" json:"-"`
}

// MarshalJSON always redacts DNS credential values, including in config API responses.
func (c DNSCredentialsConfig) MarshalJSON() ([]byte, error) {
	redacted := make(map[string]string, len(c.Values))
	for name, value := range c.Values {
		if value != "" {
			redacted[name] = "********"
		}
	}
	return json.Marshal(redacted)
}

// UnmarshalYAML accepts the flat credential map and recognizes the previous
// nested storage shape so existing installations can migrate without losing credentials.
func (c *DNSCredentialsConfig) UnmarshalYAML(node *yaml.Node) error {
	var entries map[string]yaml.Node
	if err := node.Decode(&entries); err != nil {
		return err
	}
	c.Values = make(map[string]string)
	for name, value := range entries {
		switch name {
		case "provider":
			if err := value.Decode(&c.Provider); err != nil {
				return fmt.Errorf("decode legacy DNS provider: %w", err)
			}
		case "credentials_encrypted":
			if err := value.Decode(&c.CredentialsEncrypted); err != nil {
				return fmt.Errorf("decode legacy DNS credentials: %w", err)
			}
		case "validated_at":
			if err := value.Decode(&c.ValidatedAt); err != nil {
				return fmt.Errorf("decode legacy DNS validation timestamp: %w", err)
			}
		default:
			var credential string
			if err := value.Decode(&credential); err != nil {
				return fmt.Errorf("DNS credential %s must be a string", name)
			}
			c.Values[name] = credential
		}
	}
	return nil
}

// MarshalYAML emits only the flat environment-variable map.
func (c DNSCredentialsConfig) MarshalYAML() (any, error) {
	if c.Values == nil {
		return map[string]string{}, nil
	}
	return c.Values, nil
}

// MaintenanceConfig controls self-healing, auto-cleanup, and maintenance notifications.
type MaintenanceConfig struct {
	SelfHealing MaintenanceSelfHealingConfig `yaml:"self_healing"`
	Cleanup     MaintenanceCleanupConfig     `yaml:"cleanup"`
	Notify      MaintenanceNotifyConfig      `yaml:"notify"`
}

// MaintenanceSelfHealingConfig sets automatic recovery behaviour.
type MaintenanceSelfHealingConfig struct {
	RetryInterval string `yaml:"retry_interval"`
	MaxAttempts   int    `yaml:"max_attempts"`
}

// MaintenanceCleanupConfig sets disk and log cleanup thresholds.
type MaintenanceCleanupConfig struct {
	DiskThreshold    int `yaml:"disk_threshold"`
	LogRetentionDays int `yaml:"log_retention_days"`
}

// MaintenanceNotifyConfig controls when maintenance-mode notifications are sent.
type MaintenanceNotifyConfig struct {
	OnEnter bool `yaml:"on_enter"`
	OnExit  bool `yaml:"on_exit"`
}

// BrandingConfig holds site identity and theme customisation values.
type BrandingConfig struct {
	Title       string                           `yaml:"title"`
	Tagline     string                           `yaml:"tagline"`
	Description string                           `yaml:"description"`
	LogoURL     string                           `yaml:"logo"`
	FaviconURL  string                           `yaml:"favicon"`
	Content     map[string]BrandingContentConfig `yaml:"content"`
}

type BrandingContentConfig struct {
	Format string    `yaml:"format"`
	Body   yaml.Node `yaml:"body"`
}

func (content BrandingContentConfig) BodyForLanguage(language string) (string, bool) {
	if content.Body.Kind == yaml.ScalarNode && content.Body.Tag == "!!str" {
		return content.Body.Value, true
	}
	if content.Body.Kind != yaml.MappingNode {
		return "", false
	}
	for _, key := range []string{language, "default"} {
		for index := 0; index+1 < len(content.Body.Content); index += 2 {
			if content.Body.Content[index].Value == key {
				value := content.Body.Content[index+1]
				if value.Kind == yaml.ScalarNode && value.Tag == "!!str" {
					return value.Value, true
				}
				return "", false
			}
		}
	}
	return "", false
}

// SEOConfig holds search-engine metadata used to build the meta tags,
// OpenGraph/Twitter cards, and sitemap (AI.md PART 24 "Branding & SEO").
type SEOConfig struct {
	// TitleSeparator separates the branded title and tagline in document titles.
	TitleSeparator string `yaml:"title_separator"`
	// Keywords populates the meta keywords tag.
	Keywords []string `yaml:"keywords"`
	// Author populates the meta author tag.
	Author string `yaml:"author"`
	// OGImage is the OpenGraph and Twitter card image URL.
	OGImage string `yaml:"og_image"`
	// TwitterHandle is the @handle credited on Twitter cards.
	TwitterHandle string `yaml:"twitter_handle"`
	// Verification holds per-provider site-ownership codes.
	Verification SEOVerificationConfig `yaml:"verification"`
	// Sitemap controls /sitemap.xml generation.
	Sitemap SitemapConfig `yaml:"sitemap"`
	// Feed controls the public Atom and RSS feeds.
	Feed FeedConfig `yaml:"feed"`
}

// SEOVerificationConfig holds search-engine site-ownership codes. Every value
// is validated against its provider's documented format before it is rendered;
// an invalid code is dropped rather than echoed into the page (AI.md PART 24
// "Site Verification Meta Tags").
type SEOVerificationConfig struct {
	// Google Search Console code.
	Google string `yaml:"google"`
	// Bing Webmaster Tools code.
	Bing string `yaml:"bing"`
	// Yandex Webmaster code.
	Yandex string `yaml:"yandex"`
	// Baidu Webmaster code.
	Baidu string `yaml:"baidu"`
	// Pinterest verification code.
	Pinterest string `yaml:"pinterest"`
	// Facebook domain verification code.
	Facebook string `yaml:"facebook"`
	// Custom holds additional verification meta tags.
	Custom []SEOCustomVerificationTag `yaml:"custom"`
}

// SEOCustomVerificationTag is one operator-supplied verification meta tag.
// Exactly one of Name or Property must be set.
type SEOCustomVerificationTag struct {
	// Name renders as <meta name="...">.
	Name string `yaml:"name,omitempty"`
	// Property renders as <meta property="...">.
	Property string `yaml:"property,omitempty"`
	// Content is the verification value, max 256 characters.
	Content string `yaml:"content"`
}

// SitemapConfig controls the generated /sitemap.xml.
type SitemapConfig struct {
	// MaxURLs is the sitemap protocol limit of 50000 entries per file.
	MaxURLs int `yaml:"max_urls"`
	// IncludeImages adds image entries to each URL.
	IncludeImages bool `yaml:"include_images"`
}

// FeedConfig controls the generated public Atom and RSS feeds.
type FeedConfig struct {
	MaxItems int    `yaml:"max_items"`
	Title    string `yaml:"title"`
}

// DefaultSEOConfig returns the AI.md PART 24 defaults: no operator metadata,
// sitemap enabled at the protocol's 50000-URL ceiling.
func DefaultSEOConfig() SEOConfig {
	return SEOConfig{
		TitleSeparator: " - ",
		Sitemap:        SitemapConfig{MaxURLs: 50000},
		Feed: FeedConfig{
			MaxItems: 50,
		},
	}
}

// seoVerificationPatterns maps each provider to its documented code format
// (AI.md PART 24 "Validation Rules").
var seoVerificationPatterns = map[string]*regexp.Regexp{
	"google":    regexp.MustCompile(`^[a-zA-Z0-9_-]{1,43}$`),
	"bing":      regexp.MustCompile(`^[A-F0-9]{1,32}$`),
	"yandex":    regexp.MustCompile(`^[a-f0-9]{1,32}$`),
	"baidu":     regexp.MustCompile(`^[a-zA-Z0-9]{1,32}$`),
	"pinterest": regexp.MustCompile(`^[a-f0-9]{1,32}$`),
	"facebook":  regexp.MustCompile(`^[a-z0-9]{1,64}$`),
}

// seoCustomTagNamePattern constrains custom meta attribute names to characters
// that cannot break out of the attribute and inject markup.
var seoCustomTagNamePattern = regexp.MustCompile(`^[a-zA-Z0-9:._-]{1,64}$`)

// ValidVerificationCodes returns only the provider codes that pass their
// documented format check, keyed by the meta tag's attribute name. Invalid or
// empty codes are dropped: AI.md PART 24 forbids rendering them.
func (v SEOVerificationConfig) ValidVerificationCodes() map[string]string {
	candidates := map[string]string{
		"google":    v.Google,
		"bing":      v.Bing,
		"yandex":    v.Yandex,
		"baidu":     v.Baidu,
		"pinterest": v.Pinterest,
		"facebook":  v.Facebook,
	}
	metaNames := map[string]string{
		"google":    "google-site-verification",
		"bing":      "msvalidate.01",
		"yandex":    "yandex-verification",
		"baidu":     "baidu-site-verification",
		"pinterest": "p:domain_verify",
		"facebook":  "fb:domain_verification",
	}
	valid := make(map[string]string, len(candidates))
	for provider, code := range candidates {
		code = strings.TrimSpace(code)
		if code == "" {
			continue
		}
		if pattern, ok := seoVerificationPatterns[provider]; ok && pattern.MatchString(code) {
			valid[metaNames[provider]] = code
			continue
		}
		warnConfigReplaced("server.seo.verification."+provider, code, "(dropped: invalid format)")
	}
	return valid
}

// ValidCustomTags returns the custom verification tags that pass validation.
// A tag needs exactly one of name/property, a safe attribute name, and non-empty
// content of at most 256 characters.
func (v SEOVerificationConfig) ValidCustomTags() []SEOCustomVerificationTag {
	valid := make([]SEOCustomVerificationTag, 0, len(v.Custom))
	for _, tag := range v.Custom {
		name := strings.TrimSpace(tag.Name)
		property := strings.TrimSpace(tag.Property)
		content := strings.TrimSpace(tag.Content)
		attribute := name
		if attribute == "" {
			attribute = property
		}
		switch {
		case (name == "") == (property == ""):
			warnConfigReplaced("server.seo.verification.custom", attribute, "(dropped: needs exactly one of name/property)")
		case content == "" || len(content) > 256:
			warnConfigReplaced("server.seo.verification.custom", attribute, "(dropped: content empty or over 256 chars)")
		case !seoCustomTagNamePattern.MatchString(attribute):
			warnConfigReplaced("server.seo.verification.custom", attribute, "(dropped: invalid attribute name)")
		default:
			valid = append(valid, SEOCustomVerificationTag{Name: name, Property: property, Content: content})
		}
	}
	return valid
}

// TorConfig contains Tor hidden service settings per AI.md PART 31.
// The hidden service is auto-enabled when the Tor binary is found.
type TorConfig struct {
	// Binary is the path to the Tor binary. Leave empty for auto-detection.
	Binary string `yaml:"binary"`
	// UseNetwork routes all outbound connections through Tor.
	UseNetwork bool `yaml:"use_network"`
	// AllowUserPreference lets users set their own Tor network preference.
	AllowUserPreference bool `yaml:"allow_user_preference"`
	// MaxCircuits is the maximum open circuits (higher = faster, more memory).
	MaxCircuits int `yaml:"max_circuits"`
	// StartupTimeout bounds the wait for Tor's control-port file, in seconds.
	StartupTimeout int `yaml:"startup_timeout"`
	// Expose opts into publishing the .onion address in autodiscover.
	Expose bool `yaml:"expose"`
	// CircuitTimeout is how long (in seconds) to wait before giving up on a circuit.
	CircuitTimeout int `yaml:"circuit_timeout"`
	// BootstrapTimeout is how long (in seconds) to wait for Tor network bootstrap.
	BootstrapTimeout int `yaml:"bootstrap_timeout"`
	// SafeLogging scrubs sensitive info from Tor logs.
	SafeLogging bool `yaml:"safe_logging"`
	// MaxStreamsPerCircuit limits concurrent streams per circuit.
	MaxStreamsPerCircuit int `yaml:"max_streams_per_circuit"`
	// CloseCircuitOnStreamLimit closes a circuit when the stream limit is hit.
	CloseCircuitOnStreamLimit bool `yaml:"close_circuit_on_stream_limit"`
	// BandwidthRate is the maximum bandwidth rate (e.g. "1 MB").
	BandwidthRate string `yaml:"bandwidth_rate"`
	// BandwidthBurst is the maximum bandwidth burst (e.g. "2 MB").
	BandwidthBurst string `yaml:"bandwidth_burst"`
	// MaxMonthlyBandwidth is the monthly cap (e.g. "100 GB", "unlimited").
	MaxMonthlyBandwidth string `yaml:"max_monthly_bandwidth"`
	// NumIntroPoints is the number of introduction points (3–10).
	NumIntroPoints int `yaml:"num_intro_points"`
	// VirtualPort is the port exposed on the .onion address (default 80).
	VirtualPort int `yaml:"virtual_port"`
	// ContactEmail is the address shown in Tor responses; empty omits it.
	ContactEmail string `yaml:"contact_email"`
}

// I2PConfig contains I2P eepsite configuration per AI.md PART 31.2.
// The eepsite is enabled by default in containers and opt-in elsewhere.
type I2PConfig struct {
	// Enabled opts into the I2P eepsite. The default is computed from
	// container detection: true in containers and false elsewhere.
	Enabled bool `yaml:"enabled"`
	// Expose opts into publishing the .b32.i2p address in autodiscover.
	Expose bool `yaml:"expose"`
	// Binary is the path to the i2pd binary. Leave empty for auto-detection.
	// When found, the app spawns/manages a dedicated i2pd process (Model A).
	Binary string `yaml:"binary"`
	// SAMAddress is the SAMv3 bridge address for Model B, used only when no
	// i2pd binary is found. Default "127.0.0.1:7656".
	SAMAddress string `yaml:"sam_address"`
	// VirtualPort is the port exposed on the .b32.i2p address (default 80).
	VirtualPort int `yaml:"virtual_port"`
	// InboundLength/OutboundLength are tunnel hop counts (0-7, default 3).
	InboundLength  int `yaml:"inbound_length"`
	OutboundLength int `yaml:"outbound_length"`
	// InboundQuantity/OutboundQuantity are parallel tunnel counts (1-16, default 5).
	InboundQuantity  int `yaml:"inbound_quantity"`
	OutboundQuantity int `yaml:"outbound_quantity"`
	// SignatureType is the SAM/destination signature type (7 = EdDSA-SHA512-Ed25519).
	SignatureType int `yaml:"signature_type"`
	// BootstrapTimeout is how long (in seconds) to wait for the destination
	// and tunnels to become ready.
	BootstrapTimeout int `yaml:"bootstrap_timeout"`
}

// I18nConfig contains internationalisation settings.
type I18nConfig struct {
	DefaultLanguage    string   `yaml:"default_language"`
	AvailableLanguages []string `yaml:"available_languages"`
}

// DatabaseConfig holds database driver selection and connection settings per AI.md PART 10.
// Default driver is sqlite (modernc.org/sqlite — CGO_ENABLED=0 safe).
// Alternate driver is libsql (Turso/libSQL remote — tursodatabase/libsql-client-go).
type DatabaseConfig struct {
	// Driver selects the database backend.
	// Accepted values: "sqlite", "sqlite2", "sqlite3" → sqlite; "libsql", "turso" → libsql.
	Driver string `yaml:"driver"`
	// URL is the complete connection string; credentials are stored in secrets.yml.
	// Formats: libsql://your-db.turso.io?authToken=xxx  OR  https://your-db.turso.io
	URL     string `yaml:"url"`
	SSLCA   string `yaml:"ssl_ca"`
	SSLCert string `yaml:"ssl_cert"`
	SSLKey  string `yaml:"ssl_key"`
	// Token is the libsql auth token when URL does not embed authToken.
	// It is stored in secrets.yml.
	Token string `yaml:"token"`
	// Pool holds the connection pool settings applied by src/db.
	Pool DatabasePoolConfig `yaml:"pool"`
	// Cache controls the optional local SQLite read replica for remote libSQL.
	Cache DatabaseCacheConfig `yaml:"cache"`
	// SlowQueryThreshold is the minimum query duration, as a Go duration
	// string, that triggers a slow-query warning log. Applies regardless of
	// debug.log_queries. Empty or unparseable falls back to 1s.
	SlowQueryThreshold string `yaml:"slow_query_threshold"`
}

// DatabaseCacheConfig describes the always-on local SQLite mirror for a remote
// libSQL database.
type DatabaseCacheConfig struct {
	Path         string `yaml:"path"`
	SyncInterval string `yaml:"sync_interval"`
	MaxAge       string `yaml:"max_age"`
}

func DefaultDatabaseCacheConfig() DatabaseCacheConfig {
	return DatabaseCacheConfig{SyncInterval: "30s", MaxAge: "1h"}
}

func resolveDatabaseDriverFromURL(cfg *AppConfig, root *yaml.Node) {
	connection := strings.TrimSpace(cfg.Server.Database.URL)
	if connection == "" {
		return
	}
	selected := "sqlite"
	if strings.Contains(connection, "://") {
		scheme := strings.ToLower(strings.SplitN(connection, "://", 2)[0])
		switch scheme {
		case "libsql", "turso", "http", "https":
			selected = "libsql"
		case "file", "sqlite":
			selected = "sqlite"
		default:
			selected = scheme
		}
	} else if strings.HasPrefix(strings.ToLower(connection), "file:") {
		selected = "sqlite"
	} else if strings.Contains(connection, "=") || strings.Contains(connection, ";") {
		selected = "invalid-url"
	}
	driverNode := findConfigNode(root, "server.database.driver")
	if driverNode != nil && cfg.Server.Database.NormalizedDriver() != selected {
		slog.Warn("server.database.url scheme overrides server.database.driver")
	}
	cfg.Server.Database.Driver = selected
}

// ResolvedSlowQueryThreshold parses SlowQueryThreshold, falling back to the
// 1s default when unset or unparseable.
func (d DatabaseConfig) ResolvedSlowQueryThreshold() time.Duration {
	return parsePoolDuration(d.SlowQueryThreshold, time.Second)
}

// DatabasePoolConfig holds connection pool settings per AI.md PART 10
// "Connection Pooling". Values map directly onto database/sql's
// SetMaxOpenConns / SetMaxIdleConns / SetConnMaxLifetime / SetConnMaxIdleTime.
// SQLite uses a single writer, so the defaults match the spec's Development row.
type DatabasePoolConfig struct {
	// MaxOpen is the maximum number of open connections.
	MaxOpen int `yaml:"max_open"`
	// MaxIdle is the maximum number of idle connections.
	MaxIdle int `yaml:"max_idle"`
	// MaxLifetime is the maximum connection lifetime as a Go duration string.
	MaxLifetime string `yaml:"max_lifetime"`
	// MaxIdleTime is the maximum idle time before a connection is closed,
	// as a Go duration string.
	MaxIdleTime string `yaml:"max_idle_time"`
}

// ResolvedMaxLifetime parses MaxLifetime, falling back to the AI.md PART 10
// default of 5m when unset or unparseable.
func (p DatabasePoolConfig) ResolvedMaxLifetime() time.Duration {
	return parsePoolDuration(p.MaxLifetime, 5*time.Minute)
}

// ResolvedMaxIdleTime parses MaxIdleTime, falling back to the AI.md PART 10
// default of 1m when unset or unparseable.
func (p DatabasePoolConfig) ResolvedMaxIdleTime() time.Duration {
	return parsePoolDuration(p.MaxIdleTime, time.Minute)
}

// parsePoolDuration parses a pool duration string, returning fallback for an
// empty, unparseable, or non-positive value.
func parsePoolDuration(value string, fallback time.Duration) time.Duration {
	d, err := time.ParseDuration(strings.TrimSpace(value))
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}

// NormalizedDriver maps user-friendly config aliases to canonical Go driver names.
// sqlite2/sqlite3 → "sqlite" (modernc.org/sqlite); turso → "libsql" (tursodatabase).
func (d *DatabaseConfig) NormalizedDriver() string {
	switch strings.ToLower(d.Driver) {
	case "sqlite", "sqlite2", "sqlite3", "":
		return "sqlite"
	case "libsql", "turso":
		return "libsql"
	default:
		return d.Driver
	}
}

// ValidateLibSQL returns an error when the driver is libsql but no URL was provided.
func (d *DatabaseConfig) ValidateLibSQL() error {
	if d.NormalizedDriver() != "libsql" {
		return nil
	}
	if d.URL == "" {
		return fmt.Errorf("libsql driver requires url: use libsql://host?authToken=xxx or https://host with token field")
	}
	return nil
}

// ScheduleConfig contains scheduler settings per AI.md PART 18.
// Individual task schedules can be overridden here; defaults are used when empty.
type ScheduleConfig struct {
	Timezone            string `yaml:"timezone"`
	CatchUpWindow       string `yaml:"catch_up_window"`
	ScheduleTasksConfig `yaml:",inline"`
}

// ScheduleTasksConfig holds per-task schedule overrides.
type ScheduleTasksConfig struct {
	SSLRenewal           TaskScheduleConfig `yaml:"ssl_renewal"`
	GeoIPUpdate          TaskScheduleConfig `yaml:"geoip_update"`
	BlocklistUpdate      TaskScheduleConfig `yaml:"blocklist_update"`
	SecurityCleanup      TaskScheduleConfig `yaml:"-"`
	KeyserverRetry       TaskScheduleConfig `yaml:"keyserver_retry"`
	TokenCleanup         TaskScheduleConfig `yaml:"token_cleanup"`
	IPBlockCleanup       TaskScheduleConfig `yaml:"-"`
	ThreatUpdate         TaskScheduleConfig `yaml:"-"`
	CVEUpdate            TaskScheduleConfig `yaml:"cve_update"`
	UpdateCheck          TaskScheduleConfig `yaml:"update_check"`
	LogRotation          TaskScheduleConfig `yaml:"log_rotation"`
	BackupDaily          TaskScheduleConfig `yaml:"backup_daily"`
	BackupHourly         TaskScheduleConfig `yaml:"backup_hourly"`
	DiskCheck            TaskScheduleConfig `yaml:"disk_check"`
	DatabaseCheck        TaskScheduleConfig `yaml:"database_check"`
	HealthcheckSelf      TaskScheduleConfig `yaml:"healthcheck_self"`
	TorHealth            TaskScheduleConfig `yaml:"tor_health"`
	I2PHealth            TaskScheduleConfig `yaml:"-"`
	PublicIPRefresh      TaskScheduleConfig `yaml:"public_ip_refresh"`
	HealthDatasetRefresh TaskScheduleConfig `yaml:"-"`
}

// TaskScheduleConfig holds per-task scheduling overrides.
type TaskScheduleConfig struct {
	// Schedule is a cron expression or @every interval; empty means use the default.
	Schedule string `yaml:"schedule"`
	// Enabled controls whether the task runs (nil means use the built-in default).
	Enabled     *bool  `yaml:"enabled"`
	RetryOnFail *bool  `yaml:"retry_on_fail"`
	RetryDelay  string `yaml:"retry_delay"`
	Timeout     string `yaml:"timeout"`
}

// MetricsRootConfig gates the root aliases /metrics and /metrics/{service}
// per AI.md PART 20. Enabled by default because Prometheus scrapers default
// to /metrics.
type MetricsRootConfig struct {
	Enabled bool `yaml:"enabled"`
}

// MetricsTokensConfig holds per-service bearer tokens per AI.md PART 20.
// Empty tokens are generated on startup and persisted in secrets.yml.
type MetricsTokensConfig struct {
	Prometheus string `yaml:"prometheus"`
	Grafana    string `yaml:"grafana"`
	Loki       string `yaml:"loki"`
}

// MetricsAuthConfig configures metrics authentication per AI.md PART 20.
type MetricsAuthConfig struct {
	// AllowUnauthenticated skips token checks for ALL metrics services.
	// Firewalled internal networks only; never on a publicly reachable server.
	AllowUnauthenticated bool `yaml:"allow_unauthenticated"`
	// Tokens are the per-service bearer tokens.
	Tokens MetricsTokensConfig `yaml:"tokens"`
}

// MetricsConfig contains metrics settings per AI.md PART 20.
type MetricsConfig struct {
	Enabled bool `yaml:"enabled"`
	// Root gates the /metrics and /metrics/{service} root aliases.
	Root MetricsRootConfig `yaml:"root"`
	// Auth holds the per-service tokens and the unauthenticated escape hatch.
	Auth MetricsAuthConfig `yaml:"auth"`
	// IncludeSystem includes CPU, memory, and disk gauges.
	IncludeSystem bool `yaml:"include_system"`
	// IncludeRuntime includes Go runtime (goroutines, GC, memory) gauges.
	IncludeRuntime bool `yaml:"include_runtime"`
	// DurationBuckets are the histogram buckets for HTTP request duration in seconds.
	// Default: [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10]
	DurationBuckets []float64 `yaml:"duration_buckets"`
	// SizeBuckets are the histogram buckets for request/response size in bytes.
	// Default: [100, 1000, 10000, 100000, 1000000, 10000000]
	SizeBuckets []float64 `yaml:"size_buckets"`
}

// LogFileConfig configures a single log file per AI.md PART 11.
type LogFileConfig struct {
	// Enabled controls whether this log file is written (true by default).
	Enabled bool `yaml:"enabled"`
	// Filename is the base file name (e.g. "access.log").
	Filename string `yaml:"filename"`
	// Format is the output format (varies by log type).
	Format string `yaml:"format"`
	// Custom is the custom format string when Format=="custom".
	Custom string `yaml:"custom"`
	// Rotate is the rotation policy: "daily", "weekly", "monthly", "NMB", combined.
	Rotate string `yaml:"rotate"`
	// Keep is the retention policy: "none", "N", "Nd", "Nw", "Nm", "forever".
	Keep string `yaml:"keep"`
}

// AuditEventFilterConfig configures which event categories appear in audit.log.
type AuditEventFilterConfig struct {
	Configuration bool `yaml:"configuration"`
	Security      bool `yaml:"security"`
	Backup        bool `yaml:"backup"`
	Server        bool `yaml:"server"`
}

// AuditLogFileConfig extends LogFileConfig with audit-specific options.
type AuditLogFileConfig struct {
	LogFileConfig    `yaml:",inline"`
	Group            string                 `yaml:"group"`
	Compress         bool                   `yaml:"compress"`
	Events           AuditEventFilterConfig `yaml:"events"`
	IncludeUserAgent bool                   `yaml:"include_user_agent"`
}

// LoggingConfig contains logging settings per AI.md PART 11.
type LoggingConfig struct {
	// Level is the global log level: debug, info, warn, error.
	Level    string                `yaml:"level"`
	Defaults LoggingDefaultsConfig `yaml:"defaults"`
	// Per-file configuration
	Access   LogFileConfig       `yaml:"access"`
	Server   LogFileConfig       `yaml:"server"`
	Error    LogFileConfig       `yaml:"error"`
	App      LogFileConfig       `yaml:"app"`
	Auth     LogFileConfig       `yaml:"auth"`
	Audit    AuditLogFileConfig  `yaml:"audit"`
	Security LogFileConfig       `yaml:"security"`
	Debug    LogFileConfig       `yaml:"debug"`
	Remote   RemoteLoggingConfig `yaml:"remote"`
}

type RemoteLoggingConfig struct {
	IncludeDebug bool               `yaml:"include_debug"`
	Loki         LokiRemoteConfig   `yaml:"loki"`
	Syslog       SyslogRemoteConfig `yaml:"syslog"`
}

type LokiRemoteConfig struct {
	Enabled       bool                 `yaml:"enabled"`
	PushURL       string               `yaml:"push_url"`
	TenantID      string               `yaml:"tenant_id"`
	Auth          LokiRemoteAuthConfig `yaml:"auth"`
	Labels        LokiRemoteLabels     `yaml:"labels"`
	BatchSize     int                  `yaml:"batch_size"`
	FlushInterval string               `yaml:"flush_interval"`
	QueueCapacity int                  `yaml:"queue_capacity"`
}

type LokiRemoteAuthConfig struct {
	Type        string `yaml:"type"`
	BearerToken string `yaml:"bearer_token"`
	Username    string `yaml:"username"`
	Password    string `yaml:"password"`
}

type LokiRemoteLabels struct {
	Service     string `yaml:"service"`
	Environment string `yaml:"environment"`
}

type SyslogRemoteConfig struct {
	Enabled   bool            `yaml:"enabled"`
	Address   string          `yaml:"address"`
	Transport string          `yaml:"transport"`
	AppName   string          `yaml:"app_name"`
	Facility  string          `yaml:"facility"`
	TLS       SyslogTLSConfig `yaml:"tls"`
}

type SyslogTLSConfig struct {
	VerifyPeer     bool   `yaml:"verify_peer"`
	CAFile         string `yaml:"ca_file"`
	ClientCertFile string `yaml:"client_cert_file"`
	ClientKeyFile  string `yaml:"client_key_file"`
}

type LoggingDefaultsConfig struct {
	Custom string `yaml:"custom"`
	Rotate string `yaml:"rotate"`
	Keep   string `yaml:"keep"`
}

// UpdateConfig holds update check settings per AI.md PART 22.
type UpdateConfig struct {
	// Branch is the release channel: stable | beta | devel.
	Branch string `yaml:"branch"`
	// AutoInstall enables automatic installation of eligible updates.
	// Default false — the update_check task only notifies.
	AutoInstall bool `yaml:"auto_install"`
	// DeferDays is the number of days a release must be public before being eligible.
	// 0 = immediately eligible; 30 = adopt releases only after 30 days.
	DeferDays int `yaml:"defer_days"`
	// CLIMinVersion is the minimum CLI version advertised to clients.
	CLIMinVersion string `yaml:"cli_min_version"`
}

// GeoIPConfig contains GeoIP settings per AI.md PART 19.
type GeoIPConfig struct {
	UnknownBehavior     string              `yaml:"unknown_behavior"`
	TorBehavior         string              `yaml:"tor_behavior"`
	ContentRestrictions map[string][]string `yaml:"content_restrictions"`
	// DenyCountries blocks listed ISO 3166-1 alpha-2 country codes.
	// Mutually exclusive with AllowCountries (AllowCountries takes precedence if both set).
	DenyCountries []string `yaml:"deny_countries"`
	// AllowCountries allows ONLY listed country codes and blocks all others.
	AllowCountries []string `yaml:"allow_countries"`
	// Presets are named, operator-authored country lists (name -> []code) that
	// can be reused across the allow/deny fields and environments. Ships empty.
	// A preset is never applied on its own — only by being named in
	// DenyCountries or AllowCountries.
	Presets map[string][]string `yaml:"presets"`
}

// ResolvedDenyCountries returns the explicit deny list. Presets are not
// resolved at runtime; operators copy their country codes into this list.
func (g GeoIPConfig) ResolvedDenyCountries() []string {
	return append([]string(nil), g.DenyCountries...)
}

// ResolvedAllowCountries returns the explicit allow list. Presets are not
// resolved at runtime; operators copy their country codes into this list.
func (g GeoIPConfig) ResolvedAllowCountries() []string {
	return append([]string(nil), g.AllowCountries...)
}

// SecurityConfig contains server-level security settings (allowlist, etc.)
type SecurityConfig struct {
	Allowlist      []AllowlistEntry      `yaml:"allowlist"`
	BlockedIPs     []BlockedIPEntry      `yaml:"blocked_ips"`
	AbuseDetection AbuseDetectionConfig  `yaml:"abuse_detection"`
	Blocklists     BlocklistsConfig      `yaml:"blocklists"`
	Reports        SecurityReportsConfig `yaml:"reports"`
	// EncryptionKey is the base64-encoded 32-byte AES-256-GCM key used to encrypt
	// sensitive at-rest data (e.g. DNS-01 provider credentials), per AI.md PART 11.
	// Auto-generated via crypto/rand on first run and persisted to secrets.yml.
	EncryptionKey        string `yaml:"encryption_key"`
	EncryptionKeyVersion string `yaml:"encryption_key_version"`
	// PreviousEncryptionKey is the pre-rotation encryption key, kept for the
	// 30-day grace period described in AI.md PART 11 "Secret Rotation" so any
	// at-rest data not yet re-encrypted under the new key remains decryptable.
	PreviousEncryptionKey string `yaml:"previous_encryption_key,omitempty"`
	// PreviousEncryptionKeyUntil is the Unix timestamp the grace period above ends.
	PreviousEncryptionKeyUntil int64 `yaml:"previous_encryption_key_until,omitempty"`
}

// SecurityReportsConfig controls retention for closed coordinated-disclosure reports.
type SecurityReportsConfig struct {
	RetentionDays int `yaml:"retention_days"`
}

type BlocklistsConfig struct {
	Enabled      bool                    `yaml:"enabled"`
	ExtraSources []BlocklistSourceConfig `yaml:"extra_sources"`
}

type BlocklistSourceConfig struct {
	ID      string `yaml:"id"`
	Type    string `yaml:"type"`
	URL     string `yaml:"url"`
	Format  string `yaml:"format"`
	Enabled *bool  `yaml:"enabled"`
}

// BlockedIPEntry is a permanent operator-configured IP/CIDR block.
type BlockedIPEntry struct {
	CIDR   string `yaml:"cidr"`
	Reason string `yaml:"reason"`
}

// AbuseDetectionConfig configures automatic request-flood response.
type AbuseDetectionConfig struct {
	RequestFlood RequestFloodConfig `yaml:"request_flood"`
	AutoBlockIP  bool               `yaml:"auto_block_ip"`
	AutoAlert    bool               `yaml:"auto_alert"`
}

// RequestFloodConfig sets the class-based request flood threshold and block duration.
type RequestFloodConfig struct {
	Multiplier    int    `yaml:"multiplier"`
	Window        string `yaml:"window"`
	BlockDuration string `yaml:"block_duration"`
}

// AllowlistEntry is a trusted IP/CIDR that bypasses blocklist, rate limit, and GeoIP.
type AllowlistEntry struct {
	CIDR        string `yaml:"cidr"`
	Description string `yaml:"description"`
}

// RateLimitBucketConfig defines requests and window for one rate-limit bucket.
type RateLimitBucketConfig struct {
	// Requests is the number of requests allowed per window.
	Requests int `yaml:"requests"`
	// Window is the sliding window size in seconds.
	Window         int `yaml:"window"`
	PrefixRequests int `yaml:"prefix_requests,omitempty"`
	GlobalRequests int `yaml:"global_requests,omitempty"`
}

// OwnerTokensConfig controls anonymous owner identity lifetime and linked-token limits.
type OwnerTokensConfig struct {
	MaxLinked     int    `yaml:"max_linked"`
	CookieMaxAge  string `yaml:"cookie_max_age"`
	IdlePurgeDays int    `yaml:"idle_purge_days"`
}

// RateLimitConfig holds per-class rate limiting settings per AI.md PART 12.
type LimitConfig struct {
	// Read applies to GET and HEAD requests.
	Read RateLimitBucketConfig `yaml:"read"`
	// Write applies to POST, PUT, PATCH, DELETE requests.
	Write RateLimitBucketConfig `yaml:"write"`
	// Health applies to /healthz, /readyz, /livez endpoints.
	Health RateLimitBucketConfig `yaml:"health"`
	// Strict applies to token reveal, rotate, and restore attempts.
	Strict RateLimitBucketConfig `yaml:"strict"`
	// AuthFailures limits failed authentication attempts per client IP.
	AuthFailures RateLimitBucketConfig `yaml:"auth_failures"`
	// GlobalBurst is the absolute ceiling per IP across all classes (req/min).
	GlobalBurst int `yaml:"global_burst"`
	// MaxBodySize is the maximum request body size (e.g. "10MB").
	MaxBodySize string `yaml:"max_body_size"`
	// MaxActiveRequests is an optional cap for concurrently executing handlers.
	MaxActiveRequests OptionalInt `yaml:"max_active_requests"`
	// ReadTimeout is the server read timeout (e.g. "30s").
	ReadTimeout string `yaml:"read_timeout"`
	// WriteTimeout is the server write timeout (e.g. "30s").
	WriteTimeout string `yaml:"write_timeout"`
	// IdleTimeout is the idle connection timeout (e.g. "120s").
	IdleTimeout string `yaml:"idle_timeout"`
}

// OptionalInt retains malformed YAML values so config validation can warn and
// continue with the documented default.
type OptionalInt struct {
	Value   int
	Present bool
	Invalid bool
	Raw     string
}

// UnmarshalYAML records invalid values without aborting the full config load.
func (v *OptionalInt) UnmarshalYAML(node *yaml.Node) error {
	v.Present = true
	v.Raw = node.Value
	var parsed int
	if node.Decode(&parsed) != nil || node.Tag != "!!int" {
		v.Invalid = true
		return nil
	}
	v.Value = parsed
	v.Invalid = false
	return nil
}

func defaultMaxActiveRequests() int {
	limit := runtime.NumCPU() * 64
	if limit < 32 {
		return 32
	}
	if limit > 4096 {
		return 4096
	}
	return limit
}

// CompressionConfig controls response compression per AI.md PART 12.
type CompressionConfig struct {
	Enabled bool `yaml:"enabled"`
	// Level is the compression level 1-9.
	Level int `yaml:"level"`
	// Types is the list of MIME types to compress.
	Types []string `yaml:"types"`
}

// TrustedProxiesConfig lists additional trusted proxy CIDRs per AI.md PART 12.
// Private ranges are always trusted; this adds public CDN/reverse-proxy IPs.
type TrustedProxiesConfig struct {
	Trusted  []string `yaml:"trusted"`
	IPHeader string   `yaml:"ip_header"`
}

// URLDetectionConfig controls the smart domain learning and live-reload behaviour per AI.md PART 12.
type URLDetectionConfig struct {
	// Learning enables automatic domain learning from reverse proxy headers.
	Learning bool `yaml:"learning"`
	// MinSamples is the minimum number of requests before inferring a wildcard domain.
	MinSamples int `yaml:"min_samples"`
	// SampleWindow is the time window for pattern analysis (e.g. "5m").
	SampleWindow string `yaml:"sample_window"`
	// LogChanges logs domain or proto changes to the application log.
	LogChanges bool `yaml:"log_changes"`
	// LiveReload allows URL variable updates without a server restart.
	LiveReload bool `yaml:"live_reload"`
}

// WebUIConfig contains web UI settings
type WebUIConfig struct {
	Theme         string              `yaml:"theme"`
	Logo          string              `yaml:"logo"`
	Favicon       string              `yaml:"favicon"`
	Notifications NotificationsConfig `yaml:"notifications"`
	Announcements AnnouncementsConfig `yaml:"announcements"`
}

// NotificationsConfig contains notification settings (WebUI announcements).
type NotificationsConfig struct {
	Enabled       bool     `yaml:"enabled"`
	Announcements []string `yaml:"announcements"`
}

// AnnouncementsConfig holds operator announcement banner configuration per AI.md PART 16.
type AnnouncementsConfig struct {
	Enabled  bool                  `yaml:"enabled"`
	Messages []AnnouncementMessage `yaml:"messages"`
}

// AnnouncementMessage is a single operator announcement per AI.md PART 16 Site Banner.
type AnnouncementMessage struct {
	// ID uniquely identifies the announcement; used for dismissal cookie tracking.
	ID string `yaml:"id"`
	// Type controls color/icon: info, warning, error, success.
	Type    string `yaml:"type"`
	Title   string `yaml:"title"`
	Message string `yaml:"message"`
	// Start is the ISO 8601 UTC time when this announcement first appears.
	Start string `yaml:"start"`
	// End is the ISO 8601 UTC time when this announcement stops appearing.
	End string `yaml:"end"`
	// Dismissible controls whether the user can dismiss this announcement.
	Dismissible bool `yaml:"dismissible"`
}

// Active returns announcements that are currently within their start–end window
// and have not been dismissed by this user (dismissed is a slice of IDs from the
// dismissed_announcements cookie).
func (a *AnnouncementsConfig) Active(dismissed []string) []AnnouncementMessage {
	if !a.Enabled {
		return nil
	}
	dismissedSet := make(map[string]bool, len(dismissed))
	for _, id := range dismissed {
		dismissedSet[id] = true
	}
	now := time.Now().UTC()
	var active []AnnouncementMessage
	for _, msg := range a.Messages {
		if msg.ID == "" || dismissedSet[msg.ID] {
			continue
		}
		if msg.Start != "" {
			start, err := time.Parse(time.RFC3339, msg.Start)
			if err == nil && now.Before(start) {
				continue
			}
		}
		if msg.End != "" {
			end, err := time.Parse(time.RFC3339, msg.End)
			if err == nil && now.After(end) {
				continue
			}
		}
		active = append(active, msg)
	}
	return active
}

// ServerNotificationsConfig contains root notification settings per AI.md PART 12, 16 and 17.
type ServerNotificationsConfig struct {
	WebUI         WebUINotificationsConfig        `yaml:"webui"`
	DatabaseError DatabaseErrorNotificationConfig `yaml:"database_error"`
	DiskLow       DiskLowNotificationConfig       `yaml:"disk_low"`
	Email         EmailNotificationsConfig        `yaml:"email"`
}

type DatabaseErrorNotificationConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Failures int    `yaml:"failures"`
	Repeat   string `yaml:"repeat"`
}

type DiskLowNotificationConfig struct {
	Enabled          bool   `yaml:"enabled"`
	ThresholdPercent int    `yaml:"threshold_percent"`
	Repeat           string `yaml:"repeat"`
}

// WebUINotificationsConfig controls visitor-facing toast behavior per AI.md PART 16.
type WebUINotificationsConfig struct {
	Position        string `yaml:"position"`
	Duration        int    `yaml:"duration"`
	WarningDuration int    `yaml:"warning_duration"`
}

// EmailNotificationsConfig holds email/SMTP configuration per AI.md PART 17.
type EmailNotificationsConfig struct {
	SMTP SMTPSubConfig  `yaml:"smtp"`
	From SMTPFromConfig `yaml:"from"`
	// ReplyTo is the Reply-To address. Empty means no Reply-To header.
	ReplyTo string `yaml:"reply_to"`
	// Events controls which system events trigger email notifications per AI.md PART 17.
	Events EmailEventsConfig `yaml:"events"`
}

// UnmarshalYAML maps the flat notify.email keys from AI.md to the grouped
// fields used by the email runtime.
func (e *EmailNotificationsConfig) UnmarshalYAML(node *yaml.Node) error {
	type flatEmailConfig struct {
		SMTPHost               string `yaml:"smtp_host"`
		SMTPPort               int    `yaml:"smtp_port"`
		SMTPUsername           string `yaml:"smtp_username"`
		SMTPPassword           string `yaml:"smtp_password"`
		SMTPTLS                string `yaml:"smtp_tls"`
		FromName               string `yaml:"from_name"`
		FromEmail              string `yaml:"from_email"`
		ReplyTo                string `yaml:"reply_to"`
		EventsStartup          bool   `yaml:"events_startup"`
		EventsShutdown         bool   `yaml:"events_shutdown"`
		EventsBackupComplete   bool   `yaml:"events_backup_complete"`
		EventsBackupFailed     bool   `yaml:"events_backup_failed"`
		EventsSSLExpiring      bool   `yaml:"events_ssl_expiring"`
		EventsSSLRenewed       bool   `yaml:"events_ssl_renewed"`
		EventsSSLRenewalFailed bool   `yaml:"events_ssl_renewal_failed"`
		EventsSecurityAlert    bool   `yaml:"events_security_alert"`
		EventsIPBlocked        bool   `yaml:"events_ip_blocked"`
		EventsSchedulerError   bool   `yaml:"events_scheduler_error"`
		EventsUpdateAvailable  bool   `yaml:"events_update_available"`
		EventsUpdateInstalled  bool   `yaml:"events_update_installed"`
		EventsUpdateFailed     bool   `yaml:"events_update_failed"`
		EventsUpdateStaged     bool   `yaml:"events_update_staged"`
	}
	values := flatEmailConfig{
		SMTPHost: e.SMTP.Host, SMTPPort: e.SMTP.Port, SMTPUsername: e.SMTP.Username,
		SMTPPassword: e.SMTP.Password, SMTPTLS: e.SMTP.TLS,
		FromName: e.From.Name, FromEmail: e.From.Email, ReplyTo: e.ReplyTo,
		EventsStartup: e.Events.Startup, EventsShutdown: e.Events.Shutdown,
		EventsBackupComplete: e.Events.BackupComplete, EventsBackupFailed: e.Events.BackupFailed,
		EventsSSLExpiring: e.Events.SSLExpiring, EventsSSLRenewed: e.Events.SSLRenewed,
		EventsSSLRenewalFailed: e.Events.SSLRenewalFailed, EventsSecurityAlert: e.Events.SecurityAlert,
		EventsIPBlocked: e.Events.IPBlocked, EventsSchedulerError: e.Events.SchedulerError,
		EventsUpdateAvailable: e.Events.UpdateAvailable, EventsUpdateInstalled: e.Events.UpdateInstalled,
		EventsUpdateFailed: e.Events.UpdateFailed, EventsUpdateStaged: e.Events.UpdateStaged,
	}
	if err := node.Decode(&values); err != nil {
		return err
	}
	e.SMTP = SMTPSubConfig{Host: values.SMTPHost, Port: values.SMTPPort, Username: values.SMTPUsername, Password: values.SMTPPassword, TLS: values.SMTPTLS}
	e.From = SMTPFromConfig{Name: values.FromName, Email: values.FromEmail}
	e.ReplyTo = values.ReplyTo
	e.Events = EmailEventsConfig{
		Startup: values.EventsStartup, Shutdown: values.EventsShutdown,
		BackupComplete: values.EventsBackupComplete, BackupFailed: values.EventsBackupFailed,
		SSLExpiring: values.EventsSSLExpiring, SSLRenewed: values.EventsSSLRenewed,
		SSLRenewalFailed: values.EventsSSLRenewalFailed, SecurityAlert: values.EventsSecurityAlert,
		IPBlocked: values.EventsIPBlocked, SchedulerError: values.EventsSchedulerError,
		UpdateAvailable: values.EventsUpdateAvailable, UpdateInstalled: values.EventsUpdateInstalled,
		UpdateFailed: values.EventsUpdateFailed, UpdateStaged: values.EventsUpdateStaged,
	}
	return nil
}

// EmailEventsConfig controls per-event email notification toggles per AI.md PART 17.
type EmailEventsConfig struct {
	Startup          bool `yaml:"startup"`
	Shutdown         bool `yaml:"shutdown"`
	BackupComplete   bool `yaml:"backup_complete"`
	BackupFailed     bool `yaml:"backup_failed"`
	SSLExpiring      bool `yaml:"ssl_expiring"`
	SSLRenewed       bool `yaml:"ssl_renewed"`
	SSLRenewalFailed bool `yaml:"ssl_renewal_failed"`
	SecurityAlert    bool `yaml:"security_alert"`
	IPBlocked        bool `yaml:"ip_blocked"`
	SchedulerError   bool `yaml:"scheduler_error"`
	UpdateAvailable  bool `yaml:"update_available"`
	UpdateInstalled  bool `yaml:"update_installed"`
	UpdateFailed     bool `yaml:"update_failed"`
	UpdateStaged     bool `yaml:"update_staged"`
}

// SMTPSubConfig holds SMTP connection settings per AI.md PART 17.
type SMTPSubConfig struct {
	// Host: if empty → autodetect on first run.
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	// TLS mode: auto | starttls | tls | none. Default: auto.
	TLS string `yaml:"tls"`
}

// SMTPFromConfig holds the email sender identity per AI.md PART 17.
type SMTPFromConfig struct {
	// Name: defaults to app title if empty.
	Name string `yaml:"name"`
	// Email: defaults to no-reply@{fqdn} if empty.
	Email string `yaml:"email"`
}

// WebRobotsConfig contains robots.txt settings
type WebRobotsConfig struct {
	Allow []string `yaml:"allow"`
	Deny  []string `yaml:"deny"`
}

// CSRFConfig controls CSRF middleware behaviour per AI.md PART 16.
type CSRFConfig struct {
	// Enabled controls whether CSRF protection is active. Default: true.
	Enabled bool `yaml:"enabled"`
	// Secure sets the Secure flag on the cookie. "auto" (default) sets true when proto is https.
	Secure string `yaml:"secure"`
	// ExemptPaths is a list of path patterns exempt from CSRF validation.
	// Supports glob patterns (e.g., /api/v1/webhooks/*).
	ExemptPaths []string `yaml:"exempt_paths"`
}

// BackupEncryptionConfig controls backup encryption settings per AI.md PART 21.
type BackupEncryptionConfig struct {
	// Enabled is derived from Password and is never read from or written to YAML.
	Enabled bool `yaml:"-"`
	// Password is the AES-256-GCM key source (Argon2id-derived), stored in secrets.yml.
	Password string `yaml:"password"`
}

// BackupRetentionConfig controls backup retention policy per AI.md PART 21.
type BackupRetentionConfig struct {
	// MaxBackups is the number of daily full backups to keep. Default: 1.
	MaxBackups int `yaml:"max_backups"`
	// KeepWeekly keeps N Sunday backups (0 = disabled).
	KeepWeekly int `yaml:"keep_weekly"`
	// KeepMonthly keeps N first-of-month backups (0 = disabled).
	KeepMonthly int `yaml:"keep_monthly"`
	// KeepYearly keeps N January-1st backups (0 = disabled).
	KeepYearly int `yaml:"keep_yearly"`
	// MaxTotalSize is the hard size cap for the backup directory.
	// Accepts a percentage ("10%") or absolute size ("50G"). "0" disables.
	// Overrides count limits when the threshold is reached.
	MaxTotalSize string `yaml:"max_total_size"`
}

// BackupConfig groups backup encryption and retention policy per AI.md PART 21.
type BackupConfig struct {
	Dir        string                 `yaml:"dir"`
	Encryption BackupEncryptionConfig `yaml:"encryption"`
	Retention  BackupRetentionConfig  `yaml:"retention"`
}

// ErrBackupPasswordUnreadable reports an encrypted backup password that cannot
// be decrypted with the configured at-rest encryption key.
var ErrBackupPasswordUnreadable = errors.New("backup encryption password cannot be decrypted")

// RestoreConfig bounds archive parsing and extraction per AI.md PART 21.
type RestoreConfig struct {
	MaxArchiveSize  string `yaml:"max_archive_size"`
	MaxExpandedSize string `yaml:"max_expanded_size"`
	MaxFiles        int    `yaml:"max_files"`
	MaxFileSize     string `yaml:"max_file_size"`
	MaxRatio        int    `yaml:"max_ratio"`
}

// ComplianceConfig enables compliance standards described in AI.md PART 11.
// When any standard or the general flag is enabled, backup encryption is required.
type ComplianceConfig struct {
	GDPR     bool `yaml:"gdpr"`
	CCPA     bool `yaml:"ccpa"`
	HIPAA    bool `yaml:"hipaa"`
	SOC2     bool `yaml:"soc2"`
	PCIDSS   bool `yaml:"pci_dss"`
	ISO27001 bool `yaml:"iso27001"`
	FedRAMP  bool `yaml:"fedramp"`
	LGPD     bool `yaml:"lgpd"`
	PIPEDA   bool `yaml:"pipeda"`
	APPI     bool `yaml:"appi"`
	PDPA     bool `yaml:"pdpa"`
}

// IsEnabled reports whether any compliance standard is active.
func (c ComplianceConfig) IsEnabled() bool {
	return len(c.EnabledStandards()) > 0
}

// EnabledStandards returns active standards in the stable AI.md order.
func (c ComplianceConfig) EnabledStandards() []string {
	standards := make([]string, 0, 11)
	if c.GDPR {
		standards = append(standards, "gdpr")
	}
	if c.CCPA {
		standards = append(standards, "ccpa")
	}
	if c.HIPAA {
		standards = append(standards, "hipaa")
	}
	if c.SOC2 {
		standards = append(standards, "soc2")
	}
	if c.PCIDSS {
		standards = append(standards, "pci_dss")
	}
	if c.ISO27001 {
		standards = append(standards, "iso27001")
	}
	if c.FedRAMP {
		standards = append(standards, "fedramp")
	}
	if c.LGPD {
		standards = append(standards, "lgpd")
	}
	if c.PIPEDA {
		standards = append(standards, "pipeda")
	}
	if c.APPI {
		standards = append(standards, "appi")
	}
	if c.PDPA {
		standards = append(standards, "pdpa")
	}
	return standards
}

// CLIBinaryDownloadConfig controls CLI binary download authentication per AI.md PART 32.
type CLIBinaryDownloadConfig struct {
	// Dir contains operator-provisioned client release artifacts.
	Dir string `yaml:"dir"`
	// RequireAuth gates the CLI binary download endpoint behind a bearer token.
	// Default false — CLIs are public so new users can install before obtaining a token.
	RequireAuth bool `yaml:"require_auth"`
}

// CLIConfig holds server-side CLI settings per AI.md PART 32.
type CLIConfig struct {
	BinaryDownload CLIBinaryDownloadConfig `yaml:"binary_download"`
}

var (
	current                        *AppConfig
	mu                             sync.RWMutex
	configPath                     string
	configurationMigrationDegraded atomic.Bool
	secretsUnreadable              atomic.Bool
	secretsParseFailed             atomic.Bool
)

// ConfigurationMigrationDegraded reports whether a recoverable encrypted
// credential migration was preserved for operator repair.
func ConfigurationMigrationDegraded() bool {
	return configurationMigrationDegraded.Load()
}

// DefaultConfig returns the default configuration
func DefaultConfig() *AppConfig {
	return &AppConfig{
		Lang:   "auto",
		Tokens: OwnerTokensConfig{MaxLinked: 25, CookieMaxAge: "1y", IdlePurgeDays: 0},
		Notify: defaultServerNotificationsConfig(),
		GeoIP: GeoIPConfig{
			DenyCountries: []string{}, AllowCountries: []string{},
			UnknownBehavior: "allow", TorBehavior: "allow",
			Presets: map[string][]string{}, ContentRestrictions: map[string][]string{},
		},
		Log: LogConfig{Dir: paths.GetDirectories().Logs},
		Backup: BackupConfig{
			Dir:       paths.GetDefaultBackupDir(paths.GetDirectories().Data),
			Retention: BackupRetentionConfig{MaxBackups: 1, MaxTotalSize: "10%"},
		},
		Limit: LimitConfig{
			Read:         RateLimitBucketConfig{Requests: 120, Window: 60},
			Write:        RateLimitBucketConfig{Requests: 10, Window: 60},
			Health:       RateLimitBucketConfig{Requests: 120, Window: 60},
			Strict:       RateLimitBucketConfig{Requests: 10, Window: 900},
			AuthFailures: RateLimitBucketConfig{Requests: 5, Window: 900, PrefixRequests: 20, GlobalRequests: 1000},
			GlobalBurst:  240,
			MaxBodySize:  "10MB",
			ReadTimeout:  "30s",
			WriteTimeout: "30s",
			IdleTimeout:  "120s",
		},
		Cache: CacheConfig{
			Dir:           paths.GetDirectories().Cache,
			Type:          "memory",
			TLSSkipVerify: true,
			Host:          "localhost",
			Port:          6379,
			PoolSize:      10,
			MinIdle:       2,
			Timeout:       "5s",
			Prefix:        "ipgaze:",
			TTL:           "1h",
		},
		Proxy: TrustedProxiesConfig{Trusted: []string{}, IPHeader: "auto"},
		Server: ServerConfig{
			Pages: PagesConfig{
				Contact: ContactPageConfig{
					Enabled:        true,
					SuccessMessage: "Thank you for your message. We'll respond soon.",
					Captcha:        "simple",
					Antispam: ContactAntispamConfig{
						Honeypot: true, MinFillSeconds: 3, MaxAgeSeconds: 43200,
						PerIP: 5, PerEmail: 3, Global: 60, Window: "1h",
						MaxLinks: 10, RejectMarkup: true, Strikes: 3, BanHours: 24,
						ReviewMinSeconds: 2, ReviewMaxSeconds: 900, DuplicateWindowHours: 24,
					},
				},
				Help: HelpPageConfig{MCP: `IPGaze provides public IP and GeoIP lookup tools through its echoip-compatible API.

Tools:
- root returns the requesting address and available lookup data.
- json returns the requesting address and available lookup data as JSON.
- ipLookup looks up a supplied IPv4 or IPv6 address.
- country, countryIso, city, coordinates, asn, and asnOrg return the corresponding GeoIP field for the requesting address.
- portCheck checks TCP reachability for a supplied port.

Example prompts:
- Use root to report my public IP address and available GeoIP details.
- Use ipLookup to look up 8.8.8.8 and summarize its country, city, and ASN.
- Use portCheck to check whether port 443 is reachable on my public IP.

GeoIP fields are returned when their local databases are available. Port checks report reachability only. IPGaze exposes no additional MCP resources or prompts.`},
			},
			Port:    "",
			PIDFile: true,
			CSRF: CSRFConfig{
				Enabled: true,
				Secure:  "auto", ExemptPaths: []string{"/api/v1/webhooks/*"},
			},
			Restore: RestoreConfig{
				MaxArchiveSize: "1G", MaxExpandedSize: "4G", MaxFiles: 10000,
				MaxFileSize: "512M", MaxRatio: 100,
			},
			FQDN:         "",
			Address:      "[::]",
			Mode:         "production",
			UpdateBranch: "stable",
			Update:       UpdateConfig{Branch: "stable"},
			Database: DatabaseConfig{
				Driver:             "sqlite",
				Pool:               DefaultDatabasePoolConfig(),
				Cache:              DefaultDatabaseCacheConfig(),
				SlowQueryThreshold: "1s",
			},
			Tor: TorConfig{
				UseNetwork:                false,
				AllowUserPreference:       true,
				MaxCircuits:               32,
				StartupTimeout:            60,
				CircuitTimeout:            60,
				BootstrapTimeout:          180,
				SafeLogging:               true,
				MaxStreamsPerCircuit:      100,
				CloseCircuitOnStreamLimit: true,
				BandwidthRate:             "1 MB",
				BandwidthBurst:            "2 MB",
				MaxMonthlyBandwidth:       "100 GB",
				NumIntroPoints:            3,
				VirtualPort:               80,
			},
			I2P: I2PConfig{
				Enabled:          paths.IsRunningInContainer(),
				SAMAddress:       "127.0.0.1:7656",
				VirtualPort:      80,
				InboundLength:    3,
				OutboundLength:   3,
				InboundQuantity:  5,
				OutboundQuantity: 5,
				SignatureType:    7,
				BootstrapTimeout: 300,
			},
			Metrics: MetricsConfig{
				Enabled:         false,
				Root:            MetricsRootConfig{Enabled: true},
				Auth:            MetricsAuthConfig{AllowUnauthenticated: false},
				IncludeSystem:   true,
				IncludeRuntime:  true,
				DurationBuckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
				SizeBuckets:     []float64{100, 1000, 10000, 100000, 1000000, 10000000},
			},
			Logging: LoggingConfig{
				Level:    "",
				Defaults: LoggingDefaultsConfig{Rotate: "weekly,50MB", Keep: "none"},
				Access: LogFileConfig{
					Enabled:  true,
					Filename: "access.log",
					Format:   "apache",
					Rotate:   "monthly",
				},
				Server: LogFileConfig{
					Enabled:  true,
					Filename: "server.log",
					Format:   "text",
				},
				Error: LogFileConfig{
					Enabled:  true,
					Filename: "error.log",
					Format:   "text",
				},
				App: LogFileConfig{
					Enabled:  true,
					Filename: "app.log",
					Format:   "logfmt",
				},
				Auth: LogFileConfig{
					Enabled:  true,
					Filename: "auth.log",
					Format:   "syslog",
				},
				Audit: AuditLogFileConfig{
					LogFileConfig: LogFileConfig{
						Enabled:  true,
						Filename: "audit.log",
						Format:   "json",
						Rotate:   "daily",
					},
					Events: AuditEventFilterConfig{
						Configuration: true,
						Security:      true,
						Backup:        true,
						Server:        true,
					},
					IncludeUserAgent: true,
				},
				Security: LogFileConfig{
					Enabled:  true,
					Filename: "security.log",
					Format:   "fail2ban",
				},
				Debug: LogFileConfig{
					Enabled:  false,
					Filename: "debug.log",
					Format:   "text",
				},
				Remote: RemoteLoggingConfig{
					Loki: LokiRemoteConfig{
						Auth:          LokiRemoteAuthConfig{Type: "none"},
						Labels:        LokiRemoteLabels{Service: "ipgaze"},
						BatchSize:     1000,
						FlushInterval: "1s",
						QueueCapacity: 10000,
					},
					Syslog: SyslogRemoteConfig{
						Transport: "udp",
						AppName:   "ipgaze",
						Facility:  "user",
						TLS:       SyslogTLSConfig{VerifyPeer: true},
					},
				},
			},
			I18n: I18nConfig{
				DefaultLanguage:    "en",
				AvailableLanguages: []string{"en", "es", "fr", "de", "it", "ar"},
			},
			Security: SecurityConfig{Blocklists: BlocklistsConfig{Enabled: true}, Reports: SecurityReportsConfig{RetentionDays: 365}, AbuseDetection: AbuseDetectionConfig{
				RequestFlood: RequestFloodConfig{Multiplier: 10, Window: "60s", BlockDuration: "1h"},
				AutoBlockIP:  true, AutoAlert: true,
			}},
			Contact: ContactConfig{Security: ContactEntry{Email: "security@{fqdn}"}},
			SSL: SSLConfig{
				Enabled:     false,
				MinVersion:  "TLS1.2",
				LetsEncrypt: LetsEncryptConfig{Enabled: false, Staging: false, Challenge: "http-01"},
			},
			Maintenance: MaintenanceConfig{
				SelfHealing: MaintenanceSelfHealingConfig{
					RetryInterval: "30s",
					MaxAttempts:   0,
				},
				Cleanup: MaintenanceCleanupConfig{
					DiskThreshold:    90,
					LogRetentionDays: 7,
				},
				Notify: MaintenanceNotifyConfig{
					OnEnter: true,
					OnExit:  true,
				},
			},
			Branding: BrandingConfig{
				// AI.md PART 16 Branding Defaults: title defaults to the project
				// name and falls back to it whenever it is left empty; tagline,
				// description and the rest stay empty until an operator sets them.
				Title: brandingDefaultTitle,
			},
			SEO: DefaultSEOConfig(),
			Compression: CompressionConfig{
				Enabled: true,
				Level:   5,
				Types: []string{
					"text/html",
					"text/css",
					"text/javascript",
					"application/json",
					"application/xml",
				},
			},
			URLDetection: URLDetectionConfig{
				Learning:     true,
				MinSamples:   3,
				SampleWindow: "5m",
				LogChanges:   true,
				LiveReload:   true,
			},
			CLI: CLIConfig{
				BinaryDownload: CLIBinaryDownloadConfig{
					Dir:         "{data_dir}/cli",
					RequireAuth: false,
				},
			},
			Debug: DebugConfig{
				Pprof:                true,
				LogQueries:           true,
				LogCache:             true,
				LogBodies:            false,
				MaxBodyLogSize:       "10KB",
				BlockProfileRate:     1,
				MutexProfileFraction: 1,
				RuntimeEndpoints:     true,
			},
		},
		Privacy: PrivacyConfig{
			Content: builtinPrivacy,
			Data: DataPolicy{
				Sold:           false,
				StoredOnServer: true,
			},
			Retention: RetentionPolicy{
				Period:            "Account data is retained while your account is active. Upon account deletion, all personal data is permanently deleted within 30 days. Anonymized analytics data may be retained for up to 12 months.",
				ExportAvailable:   true,
				DeletionAvailable: true,
			},
			Consent: consentDefaults(),
			Cookies: CookieCategories{PreferencesEnabled: true, AnalyticsEnabled: true},
		},
		Tracking:   TrackingConfig{},
		Compliance: ComplianceConfig{},
		ThirdParty: ThirdPartyRootConfig{Maps: ThirdPartyMapsConfig{
			Enabled:     true,
			Provider:    "openstreetmap",
			TileURL:     "https://tile.openstreetmap.org/{z}/{x}/{y}.png",
			Attribution: "© OpenStreetMap contributors",
			GeocoderURL: "https://nominatim.openstreetmap.org",
		}},
		Scheduler: ScheduleConfig{
			Timezone:      "America/New_York",
			CatchUpWindow: "1h",
		},
		Web: WebConfig{
			UI: WebUIConfig{
				Theme:   "dark",
				Logo:    "",
				Favicon: "",
				Notifications: NotificationsConfig{
					Enabled:       true,
					Announcements: []string{},
				},
				Announcements: AnnouncementsConfig{
					Enabled:  false,
					Messages: []AnnouncementMessage{},
				},
			},
			Robots: WebRobotsConfig{
				Allow: []string{"/", "/api"},
				Deny:  []string{},
			},
			CORS: "*",
			Security: WebSecurityConfig{
				Keyservers: []string{"keys.openpgp.org", "keyserver.ubuntu.com"},
			},
			HSTS:    DefaultHSTSConfig(),
			CSP:     DefaultCSPConfig(),
			Headers: DefaultSecurityHeaders(),
			Reports: DefaultReportsConfig(),
			LLMs:    LLMsConfig{IncludeEndpoints: true},
		},
		Data: DataConfig{
			Dir: paths.GetDirectories().Data,
			CVE: CVEDataConfig{
				Source:      "https://services.nvd.nist.gov/rest/json/cves/2.0",
				FilterByCPE: false,
			},
			Trivy: TrivyDataConfig{
				Enabled: false,
				Source:  "ghcr.io/aquasecurity/trivy-db:2",
			},
		},
	}
}

func defaultServerNotificationsConfig() ServerNotificationsConfig {
	return ServerNotificationsConfig{
		WebUI:         WebUINotificationsConfig{Position: "top-right", Duration: 3, WarningDuration: 5},
		DatabaseError: DatabaseErrorNotificationConfig{Enabled: true, Failures: 3, Repeat: "24h"},
		DiskLow:       DiskLowNotificationConfig{Enabled: true, ThresholdPercent: 85, Repeat: "24h"},
		Email: EmailNotificationsConfig{
			SMTP: SMTPSubConfig{Port: 587, TLS: "auto"},
			Events: EmailEventsConfig{
				BackupFailed: true, SSLExpiring: true, SSLRenewalFailed: true,
				SecurityAlert: true, SchedulerError: true, UpdateInstalled: true,
				UpdateFailed: true, UpdateStaged: true,
			},
		},
	}
}

// Load loads configuration from a YAML file
// LoadConfigFromFile loads and returns configuration from the given YAML path.
// Creates a default config file at path if it does not exist.
func LoadConfigFromFile(path string) (*AppConfig, error) {
	return loadInitialConfigFromFile(path, nil, "")
}

// LoadConfigFromFileWithOverrides omits file values shadowed by higher-priority
// process inputs before parsing and validation.
func LoadConfigFromFileWithOverrides(path string, overridePaths ...string) (*AppConfig, error) {
	overrides := make(map[string]struct{}, len(overridePaths))
	for _, key := range overridePaths {
		overrides[key] = struct{}{}
	}
	return loadInitialConfigFromFile(path, overrides, "")
}

// LoadConfigFromFileWithOverridesAndBackupDefault applies the resolved data
// directory when selecting the platform backup fallback.
func LoadConfigFromFileWithOverridesAndBackupDefault(path, dataDir string, overridePaths ...string) (*AppConfig, error) {
	overrides := make(map[string]struct{}, len(overridePaths))
	for _, key := range overridePaths {
		overrides[key] = struct{}{}
	}
	return loadInitialConfigFromFile(path, overrides, dataDir)
}

func loadInitialConfigFromFile(path string, overrides map[string]struct{}, backupDefaultDataDir string) (*AppConfig, error) {
	mu.Lock()
	defer mu.Unlock()
	configurationMigrationDegraded.Store(false)
	secretsUnreadable.Store(false)
	secretsParseFailed.Store(false)

	configPath = path
	if err := prepareConfigDropInDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if err := secureConfigPermissions(path); err != nil {
		return nil, err
	}
	migrationWritable := configDirectoryWritable(filepath.Dir(path))

	if _, err := os.Stat(path); os.IsNotExist(err) {
		cfg := DefaultConfig()
		if backupDefaultDataDir != "" {
			cfg.backupDefaultDataDir = backupDefaultDataDir
			cfg.Backup.Dir = paths.GetDefaultBackupDir(backupDefaultDataDir)
		}
		seedConnectionEnvironment(cfg)
		seedFirstRunEnvironment(cfg)
		if err := validateOperatorSecurityConfig(cfg); err != nil {
			return nil, configValidationError(path, err)
		}
		if err := saveInitialConfig(cfg, path); err != nil {
			return nil, fmt.Errorf("failed to create default config: %w", err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("failed to read created config file: %w", err)
		}
		preserveDNSAliases := legacyDNSProviderAliasesConflictAcrossFiles(path, data)
		if preserveDNSAliases {
			configurationMigrationDegraded.Store(true)
		}
		data = migrateLegacyKeysMode(path, data, true, preserveDNSAliases)
		migrateLegacyDropInKeys(path, preserveDNSAliases)
		data = migrateConfiguredSecrets(path, data)
		cfg, err = parseMergedConfigWithOverridesAndBackupDefault(path, data, overrides, backupDefaultDataDir)
		if err != nil {
			return nil, err
		}
		secretsUnreadable.Store(secretsParseFailed.Load())
		changedDNS, err := normalizeDNSCredentials(cfg)
		if err != nil {
			configurationMigrationDegraded.Store(true)
			slog.Error("config: DNS credential migration failed; configuration health degraded", "error", err)
		}
		changedBackupPassword, err := normalizeBackupEncryptionPassword(cfg)
		if err != nil {
			configurationMigrationDegraded.Store(true)
			slog.Error("config: backup encryption password could not be secured", "error", err)
		}
		if (changedDNS || changedBackupPassword) && !configurationMigrationDegraded.Load() && migrationWritable {
			if err := saveConfig(cfg, path); err != nil {
				return nil, fmt.Errorf("failed to persist encrypted configuration secrets: %w", err)
			}
		}
		if err := validateOperatorSecurityConfig(cfg); err != nil {
			return nil, configValidationError(path, err)
		}
		validateConfig(cfg)
		current = cfg
		logInvalidOperatorToken(cfg)
		return cfg, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}
	if migrationWritable {
		preserveDNSAliases := legacyDNSProviderAliasesConflictAcrossFiles(path, data)
		if preserveDNSAliases {
			configurationMigrationDegraded.Store(true)
		}
		data = migrateLegacyKeysMode(path, data, true, preserveDNSAliases)
		migrateLegacyDropInKeys(path, preserveDNSAliases)
		data, err = migrateLegacySecrets(path, data)
		if err != nil {
			return nil, err
		}
		data = migrateConfiguredSecrets(path, data)
	} else {
		slog.Warn("configuration directory is read-only; automatic migration skipped for this start", "directory", filepath.Dir(path))
	}

	cfg, err := parseMergedConfigWithOverridesAndBackupDefault(path, data, overrides, backupDefaultDataDir)
	if err != nil {
		return nil, fmt.Errorf("failed to parse config file: %w", err)
	}
	secretsUnreadable.Store(secretsParseFailed.Load())
	changedDNS, err := normalizeDNSCredentials(cfg)
	if err != nil {
		configurationMigrationDegraded.Store(true)
		slog.Error("config: DNS credential migration failed; configuration health degraded", "error", err)
	}
	changedBackupPassword, err := normalizeBackupEncryptionPassword(cfg)
	if err != nil {
		configurationMigrationDegraded.Store(true)
		slog.Error("config: backup encryption password could not be secured", "error", err)
	}
	if (changedDNS || changedBackupPassword) && !configurationMigrationDegraded.Load() && migrationWritable {
		if err := saveConfig(cfg, path); err != nil {
			return nil, fmt.Errorf("failed to persist encrypted configuration secrets: %w", err)
		}
	}
	if err := validateOperatorSecurityConfig(cfg); err != nil {
		return nil, configValidationError(path, err)
	}

	validateConfig(cfg)
	warnIgnoredConnectionEnvironment(cfg)
	current = cfg
	logInvalidOperatorToken(cfg)
	return cfg, nil
}

func logInvalidOperatorToken(cfg *AppConfig) {
	if cfg != nil && cfg.Server.Token != "" && !validOperatorToken(cfg.Server.Token) {
		slog.Error("config: invalid operator token; operator authentication fails closed", "key", "server.token")
	}
}

// IsRecoverableConfigParseError reports errors caused by syntactically invalid
// server.yml content. Filesystem and security failures must remain fatal.
func IsRecoverableConfigParseError(err error) bool {
	return err != nil && strings.HasPrefix(err.Error(), "failed to parse config file:")
}

func migrateLegacySecrets(configFile string, content []byte) ([]byte, error) {
	var legacy struct {
		Server struct {
			Token    string `yaml:"token"`
			Security struct {
				EncryptionKey string `yaml:"encryption_key"`
			} `yaml:"security"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(content, &legacy); err != nil {
		return nil, err
	}
	secretsPath := filepath.Join(filepath.Dir(configFile), "secrets.yml")
	var secretsDoc yaml.Node
	if data, err := os.ReadFile(secretsPath); err == nil {
		if err := yaml.Unmarshal(data, &secretsDoc); err != nil {
			markSecretsUnreadable(secretsPath, err)
			return content, nil
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	} else {
		secretsDoc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if len(secretsDoc.Content) == 0 || secretsDoc.Content[0].Kind != yaml.MappingNode {
		markSecretsUnreadable(secretsPath, fmt.Errorf("line 1: secrets root must be a mapping"))
		return content, nil
	}
	root := secretsDoc.Content[0]
	secretToken := findConfigNode(root, "server.token")
	secretKey := findConfigNode(root, "server.security.encryption_key")
	missing := func(node *yaml.Node) bool {
		return node == nil || node.Tag == "!!null" || node.Value == ""
	}
	migrateToken := legacy.Server.Token != "" && missing(secretToken)
	migrateKey := legacy.Server.Security.EncryptionKey != "" && missing(secretKey)
	if !migrateToken && !migrateKey {
		return content, nil
	}
	updates := make([]yamlPathValue, 0, 3)
	if migrateToken {
		updates = append(updates, yamlPathValue{key: "server.token", value: legacy.Server.Token})
	}
	if migrateKey {
		updates = append(updates,
			yamlPathValue{key: "server.security.encryption_key", value: legacy.Server.Security.EncryptionKey},
			yamlPathValue{key: "server.security.encryption_key_version", value: "1"},
		)
	}
	if err := writeYAMLPathUpdates(secretsPath, updates, nil); err != nil {
		return nil, fmt.Errorf("migrate legacy secrets: %w", err)
	}
	cleaned, err := removeSelectedSecretValues(content, migrateToken, migrateKey)
	if err != nil {
		return nil, err
	}
	if err := atomicPrivateWrite(configFile, cleaned); err != nil {
		return nil, fmt.Errorf("remove migrated secrets from server config: %w", err)
	}
	return cleaned, nil
}

func removeSelectedSecretValues(content []byte, removeToken, removeKey bool) ([]byte, error) {
	var err error
	if removeToken {
		content, _, err = removeYAMLPathAndEmptyParents(content, "server.token")
		if err != nil {
			return nil, err
		}
	}
	if removeKey {
		content, _, err = removeYAMLPathAndEmptyParents(content, "server.security.encryption_key")
		if err != nil {
			return nil, err
		}
	}
	return content, nil
}

func removeYAMLPathAndEmptyParents(content []byte, key string) ([]byte, bool, error) {
	updated, removed, err := removeYAMLPathBytes(content, key)
	if err != nil || !removed {
		return updated, removed, err
	}
	parts := strings.Split(key, ".")
	for count := len(parts) - 1; count > 0; count-- {
		parentPath := strings.Join(parts[:count], ".")
		var doc yaml.Node
		if err := yaml.Unmarshal(updated, &doc); err != nil {
			return nil, false, err
		}
		if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
			break
		}
		parent := findConfigNode(doc.Content[0], parentPath)
		if parent == nil || parent.Kind != yaml.MappingNode || len(parent.Content) != 0 {
			break
		}
		updated, _, err = removeYAMLPathBytes(updated, parentPath)
		if err != nil {
			return nil, false, err
		}
	}
	return updated, true, nil
}

func yamlNodesEqual(left, right *yaml.Node) bool {
	if left == nil || right == nil || left.Kind != right.Kind || left.Tag != right.Tag || left.Value != right.Value || len(left.Content) != len(right.Content) {
		return left == nil && right == nil
	}
	if left.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(left.Content); index += 2 {
			if !yamlNodesEqual(left.Content[index+1], configNodeEntry(right, left.Content[index].Value)) {
				return false
			}
		}
		return true
	}
	for index := range left.Content {
		if !yamlNodesEqual(left.Content[index], right.Content[index]) {
			return false
		}
	}
	return true
}

func encodeYAMLNodeValue(node *yaml.Node) ([]byte, error) {
	value := cloneYAMLNode(node)
	var clear func(*yaml.Node)
	clear = func(current *yaml.Node) {
		current.HeadComment = ""
		current.LineComment = ""
		current.FootComment = ""
		for _, child := range current.Content {
			clear(child)
		}
	}
	clear(value)
	if value.Kind == yaml.SequenceNode {
		value.Style |= yaml.FlowStyle
	}
	encoded, err := yaml.Marshal(value)
	if err != nil {
		return nil, err
	}
	encoded = bytes.TrimSuffix(encoded, []byte("\n"))
	if bytes.Contains(encoded, []byte("\n")) {
		return nil, fmt.Errorf("YAML value cannot be written on one line")
	}
	return encoded, nil
}

func setYAMLRawPathBytes(content []byte, key string, encoded []byte) ([]byte, error) {
	var doc yaml.Node
	if len(content) > 0 {
		if err := yaml.Unmarshal(content, &doc); err != nil {
			return nil, fmt.Errorf("parse YAML source: %w", err)
		}
	}
	if len(doc.Content) == 0 {
		doc.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	if doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("YAML source root must be a mapping")
	}
	if node := findConfigNode(doc.Content[0], key); node != nil {
		return patchYAMLScalar(content, node, encoded)
	}
	return appendYAMLScalar(content, doc.Content[0], key, encoded)
}

func appendYAMLNodeValue(content []byte, path string, node *yaml.Node) ([]byte, error) {
	parts := strings.Split(path, ".")
	if len(content) == 0 {
		value := cloneYAMLNode(node)
		for index := len(parts) - 1; index >= 0; index-- {
			value = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: parts[index]}, value,
			}}
		}
		encoded, err := yaml.Marshal(value)
		if err != nil {
			return nil, err
		}
		return encoded, nil
	}
	var document yaml.Node
	if err := yaml.Unmarshal(content, &document); err != nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("parse YAML source while adding %s", path)
	}
	parent := document.Content[0]
	missing := len(parts)
	for index, part := range parts {
		if parent.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("configuration parent for %s is not a YAML mapping", path)
		}
		child := configNodeEntry(parent, part)
		if child != nil && index < len(parts)-1 && child.Kind != yaml.MappingNode {
			updated, _, err := removeYAMLPathAndEmptyParents(content, strings.Join(parts[:index+1], "."))
			if err != nil {
				return nil, err
			}
			return appendYAMLNodeValue(updated, path, node)
		}
		if child == nil {
			missing = index
			break
		}
		if index == len(parts)-1 {
			return nil, fmt.Errorf("configuration key %s unexpectedly exists", path)
		}
		parent = child
	}
	if missing < len(parts)-1 {
		value := cloneYAMLNode(node)
		for index := len(parts) - 1; index > missing; index-- {
			value = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: parts[index]}, value,
			}}
		}
		return appendYAMLNodeEntry(content, document.Content[0], strings.Join(parts[:missing], "."), parts[missing], value)
	}
	if missing == len(parts)-1 && node.Kind == yaml.MappingNode {
		return appendYAMLNodeEntry(content, document.Content[0], strings.Join(parts[:missing], "."), parts[missing], node)
	}
	if node.Kind != yaml.MappingNode {
		encoded, err := encodeYAMLNodeValue(node)
		if err != nil {
			return nil, err
		}
		return setYAMLRawPathBytes(content, path, encoded)
	}
	if len(node.Content) == 0 {
		return setYAMLRawPathBytes(content, path, []byte("{}"))
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		var err error
		content, err = appendYAMLNodeValue(content, path+"."+node.Content[index].Value, node.Content[index+1])
		if err != nil {
			return nil, err
		}
	}
	return content, nil
}

func appendYAMLNodeEntry(content []byte, root *yaml.Node, parentPath, key string, value *yaml.Node) ([]byte, error) {
	parent := root
	if parentPath != "" {
		parent = findConfigNode(root, parentPath)
	}
	if parent == nil || parent.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("configuration parent for %s.%s is not a YAML mapping", parentPath, key)
	}
	entry := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, cloneYAMLNode(value),
	}}
	encoded, err := yaml.Marshal(entry)
	if err != nil {
		return nil, err
	}
	indent := 0
	if parentPath != "" && len(parent.Content) >= 2 && parent.Content[0].Column > 0 {
		indent = parent.Content[0].Column - 1
	} else if parentPath != "" {
		indent = 2 * (strings.Count(parentPath, ".") + 1)
	}
	var block strings.Builder
	for _, line := range bytes.Split(bytes.TrimSuffix(encoded, []byte("\n")), []byte("\n")) {
		block.WriteString(strings.Repeat(" ", indent))
		block.Write(line)
		block.WriteByte('\n')
	}
	if parent.Style&yaml.FlowStyle != 0 {
		if len(parent.Content) != 0 {
			return nil, fmt.Errorf("configuration parent %s is a non-empty inline mapping", parentPath)
		}
		lines := bytes.Split(bytes.TrimSuffix(encoded, []byte("\n")), []byte("\n"))
		block.Reset()
		for index, line := range lines {
			if index > 0 && bytes.HasPrefix(line, []byte("  ")) {
				line = line[2:]
			}
			block.WriteString(strings.Repeat(" ", indent))
			block.Write(line)
			block.WriteByte('\n')
		}
		start, end, err := configLineBounds(content, parent.Line)
		if err != nil {
			return nil, err
		}
		line := content[start:end]
		column := parent.Column - 1
		if column < 0 || column+2 > len(line) || !bytes.Equal(line[column:column+2], []byte("{}")) {
			return nil, fmt.Errorf("inline mapping for %s has no empty brace pair", parentPath)
		}
		updated := make([]byte, 0, len(content)+block.Len())
		updated = append(updated, content[:start]...)
		updated = append(updated, line[:column]...)
		updated = append(updated, line[column+2:]...)
		updated = append(updated, '\n')
		updated = append(updated, block.String()...)
		if end < len(content) {
			updated = append(updated, content[end+1:]...)
		}
		return updated, nil
	}
	lastLine := configNodeLastLine(parent)
	if lastLine == 0 {
		lastLine = 1
	}
	_, insertAt, err := configLineBounds(content, lastLine)
	if err != nil {
		return nil, err
	}
	if insertAt < len(content) {
		insertAt++
	}
	updated := make([]byte, 0, len(content)+block.Len())
	updated = append(updated, content[:insertAt]...)
	updated = append(updated, block.String()...)
	updated = append(updated, content[insertAt:]...)
	return updated, nil
}

func syncYAMLNodeBytes(content []byte, original, updated *yaml.Node, prefix string) ([]byte, error) {
	if original == nil || updated == nil || original.Kind != yaml.MappingNode || updated.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("configuration migration requires mapping nodes")
	}
	pathFor := func(name string) string {
		if prefix == "" {
			return name
		}
		return prefix + "." + name
	}
	for index := len(updated.Content) - 2; index >= 0; index -= 2 {
		name, next := updated.Content[index].Value, updated.Content[index+1]
		previous := configNodeEntry(original, name)
		if previous == nil || yamlNodesEqual(previous, next) {
			continue
		}
		var err error
		switch {
		case previous.Kind == yaml.MappingNode && next.Kind == yaml.MappingNode:
			content, err = syncYAMLNodeBytes(content, previous, next, pathFor(name))
		case previous.Kind == yaml.SequenceNode && next.Kind == yaml.SequenceNode:
			content, err = syncYAMLSequenceBytes(content, previous, next)
		default:
			continue
		}
		if err != nil {
			return nil, err
		}
	}
	for index := 0; index+1 < len(original.Content); index += 2 {
		name := original.Content[index].Value
		if configNodeEntry(updated, name) == nil {
			var err error
			content, _, err = removeYAMLPathAndEmptyParents(content, pathFor(name))
			if err != nil {
				return nil, err
			}
		}
	}
	for index := 0; index+1 < len(updated.Content); index += 2 {
		name, next := updated.Content[index].Value, updated.Content[index+1]
		path := pathFor(name)
		previous := configNodeEntry(original, name)
		if previous == nil {
			var err error
			content, err = appendYAMLNodeValue(content, path, next)
			if err != nil {
				return nil, fmt.Errorf("add migrated key %s: %w", path, err)
			}
			continue
		}
		if previous.Kind == yaml.MappingNode && next.Kind == yaml.MappingNode {
			continue
		}
		if previous.Kind == yaml.SequenceNode && next.Kind == yaml.SequenceNode {
			continue
		}
		if yamlNodesEqual(previous, next) {
			continue
		}
		if next.Kind == yaml.MappingNode {
			var err error
			content, _, err = removeYAMLPathAndEmptyParents(content, path)
			if err != nil {
				return nil, err
			}
			content, err = appendYAMLNodeValue(content, path, next)
			if err != nil {
				return nil, fmt.Errorf("replace migrated key %s: %w", path, err)
			}
			continue
		}
		encoded, err := encodeYAMLNodeValue(next)
		if err != nil {
			return nil, fmt.Errorf("encode migrated key %s: %w", path, err)
		}
		content, err = setYAMLRawPathBytes(content, path, encoded)
		if err != nil {
			return nil, fmt.Errorf("update migrated key %s: %w", path, err)
		}
	}
	return content, nil
}

func syncYAMLSequenceBytes(content []byte, original, updated *yaml.Node) ([]byte, error) {
	if len(original.Content) != len(updated.Content) {
		return nil, fmt.Errorf("configuration migration changed a sequence length")
	}
	type removal struct {
		line int
		last int
	}
	var removals []removal
	for index, oldItem := range original.Content {
		newItem := updated.Content[index]
		if oldItem.Kind != yaml.MappingNode || newItem.Kind != yaml.MappingNode {
			if !yamlNodesEqual(oldItem, newItem) {
				return nil, fmt.Errorf("configuration migration changed a non-mapping sequence item")
			}
			continue
		}
		for item := 0; item+1 < len(oldItem.Content); item += 2 {
			if configNodeEntry(newItem, oldItem.Content[item].Value) == nil {
				value := oldItem.Content[item+1]
				removals = append(removals, removal{line: oldItem.Content[item].Line, last: configNodeLastLine(value)})
			}
		}
	}
	sort.Slice(removals, func(left, right int) bool { return removals[left].line > removals[right].line })
	for _, item := range removals {
		start, _, err := configLineBounds(content, item.line)
		if err != nil {
			return nil, err
		}
		_, end, err := configLineBounds(content, item.last)
		if err != nil {
			return nil, err
		}
		if end < len(content) {
			end++
		}
		content = append(append([]byte(nil), content[:start]...), content[end:]...)
	}
	return content, nil
}

func atomicPrivateWrite(path string, content []byte) error {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		if !isAppOwnedConfigFile(path) {
			return fmt.Errorf("configuration source %s is a read-only symlink", path)
		}
		target, resolveErr := resolveConfigFileTarget(path)
		if resolveErr != nil {
			return fmt.Errorf("resolve configuration file target %s: %w", path, resolveErr)
		}
		path = target
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	dir := filepath.Dir(path)
	if err := ensureConfigFileDirectory(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".config-secret-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := paths.SecurePrivateFile(name); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure private configuration file %s: %w", path, err)
	}
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	return syncDirectory(dir)
}

func isAppOwnedConfigFile(path string) bool {
	if configPath == "" || filepath.Clean(filepath.Dir(path)) != filepath.Clean(filepath.Dir(configPath)) {
		return false
	}
	return filepath.Base(path) == "server.yml" || filepath.Base(path) == "secrets.yml"
}

func resolveConfigFileTarget(path string) (string, error) {
	currentPath, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	visited := make(map[string]struct{})
	for {
		cleanPath := filepath.Clean(currentPath)
		if _, seen := visited[cleanPath]; seen {
			return "", fmt.Errorf("symlink loop")
		}
		visited[cleanPath] = struct{}{}
		info, statErr := os.Lstat(cleanPath)
		if os.IsNotExist(statErr) {
			return cleanPath, nil
		}
		if statErr != nil {
			return "", statErr
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return cleanPath, nil
		}
		linkTarget, readErr := os.Readlink(cleanPath)
		if readErr != nil {
			return "", readErr
		}
		if !filepath.IsAbs(linkTarget) {
			linkTarget = filepath.Join(filepath.Dir(cleanPath), linkTarget)
		}
		currentPath = linkTarget
	}
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}

func seedConnectionEnvironment(cfg *AppConfig) {
	databaseURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	dbType := strings.ToLower(strings.TrimSpace(os.Getenv("DB_TYPE")))
	legacyDBType := strings.ToLower(strings.TrimSpace(os.Getenv("DATABASE_DRIVER")))
	dbHost := strings.TrimSpace(os.Getenv("DB_HOST"))
	dbToken := os.Getenv("DB_TOKEN")
	dbFieldsSet := dbType != "" || legacyDBType != "" || dbHost != "" || strings.TrimSpace(dbToken) != ""
	if databaseURL != "" {
		if dbFieldsSet {
			slog.Warn("DATABASE_URL overrides separate database environment variables", "variables", "DB_TYPE, DB_HOST, DB_TOKEN")
		}
		cfg.Server.Database.URL = databaseURL
		scheme := strings.ToLower(strings.SplitN(databaseURL, ":", 2)[0])
		switch scheme {
		case "libsql", "https", "http":
			cfg.Server.Database.Driver = "libsql"
		case "sqlite", "file", "":
			cfg.Server.Database.Driver = "sqlite"
		}
		if dbType != "" && normalizeDatabaseDriver(dbType) != cfg.Server.Database.NormalizedDriver() || legacyDBType != "" && normalizeDatabaseDriver(legacyDBType) != cfg.Server.Database.NormalizedDriver() {
			slog.Warn("database connection string scheme overrides DB_TYPE or DATABASE_DRIVER")
		}
	} else {
		if dbType == "" {
			dbType = legacyDBType
		}
		if dbType != "" {
			cfg.Server.Database.Driver = normalizeDatabaseDriver(dbType)
		}
		if dbHost != "" {
			switch {
			case strings.HasPrefix(strings.ToLower(dbHost), "file:") || filepath.IsAbs(dbHost):
				cfg.Server.Database.URL = dbHost
				if dbType == "" {
					cfg.Server.Database.Driver = "sqlite"
				}
			case cfg.Server.Database.NormalizedDriver() == "libsql":
				if strings.Contains(dbHost, "://") {
					cfg.Server.Database.URL = dbHost
				} else {
					cfg.Server.Database.URL = "libsql://" + dbHost
				}
			default:
				cfg.Server.Database.Driver = "invalid-url"
				slog.Error("DB_TYPE is required when DB_HOST is a remote host; database URL was rejected", "variable", "DB_TYPE")
			}
		}
		if dbToken != "" {
			cfg.Server.Database.Token = dbToken
		}
	}
	for _, name := range []string{"DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD"} {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			slog.Warn("unsupported database environment variable is ignored", "variable", name)
		}
	}
	if dbType != "" && legacyDBType != "" && normalizeDatabaseDriver(dbType) != normalizeDatabaseDriver(legacyDBType) {
		slog.Warn("DB_TYPE overrides deprecated DATABASE_DRIVER")
	}
	cacheURL := strings.TrimSpace(os.Getenv("CACHE_URL"))
	cacheType := strings.ToLower(strings.TrimSpace(os.Getenv("CACHE_TYPE")))
	cacheHost := strings.TrimSpace(os.Getenv("CACHE_HOST"))
	cacheFieldsSet := cacheType != "" || cacheHost != "" || strings.TrimSpace(os.Getenv("CACHE_PORT")) != "" || strings.TrimSpace(os.Getenv("CACHE_DB")) != "" || strings.TrimSpace(os.Getenv("CACHE_USER")) != "" || os.Getenv("CACHE_PASSWORD") != ""
	if cacheURL != "" {
		if cacheFieldsSet {
			slog.Warn("CACHE_URL overrides separate cache environment variables", "variables", "CACHE_TYPE, CACHE_HOST, CACHE_PORT, CACHE_DB, CACHE_USER, CACHE_PASSWORD")
		}
		cfg.Cache.URL = cacheURL
		scheme := strings.ToLower(strings.SplitN(cacheURL, ":", 2)[0])
		switch scheme {
		case "redis", "rediss":
			cfg.Cache.Type = "redis"
		case "valkey", "valkeys", "unix":
			cfg.Cache.Type = "valkey"
		}
	} else {
		if cacheType == "" && cacheHost != "" {
			cacheType = "valkey"
		}
		if cacheType != "" {
			cfg.Cache.Type = cacheType
		}
		if strings.HasPrefix(strings.ToLower(cacheHost), "unix://") {
			cfg.Cache.URL = cacheHost
		} else if cacheHost != "" {
			cfg.Cache.Host = cacheHost
		}
		if value := strings.TrimSpace(os.Getenv("CACHE_PORT")); value != "" {
			if port, err := strconv.Atoi(value); err == nil && port > 0 && port <= 65535 {
				cfg.Cache.Port = port
			} else {
				slog.Warn("invalid init-only environment value; using default", "variable", "CACHE_PORT")
			}
		} else if cacheHost != "" && cfg.Cache.Port == 0 {
			cfg.Cache.Port = 6379
		}
		if value := strings.TrimSpace(os.Getenv("CACHE_DB")); value != "" {
			if index, err := strconv.Atoi(value); err == nil && index >= 0 {
				cfg.Cache.DB = index
			} else {
				slog.Warn("invalid init-only environment value; using default", "variable", "CACHE_DB")
			}
		}
		cfg.Cache.Username = os.Getenv("CACHE_USER")
		if password := os.Getenv("CACHE_PASSWORD"); password != "" {
			cfg.Cache.Password = password
		}
	}
}

func normalizeDatabaseDriver(driver string) string {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "sqlite", "sqlite2", "sqlite3":
		return "sqlite"
	case "libsql", "turso":
		return "libsql"
	default:
		return strings.ToLower(strings.TrimSpace(driver))
	}
}

func seedFirstRunEnvironment(cfg *AppConfig) {
	if value := strings.TrimSpace(os.Getenv("APPLICATION_NAME")); value != "" {
		cfg.Server.Branding.Title = value
	}
	if value := strings.TrimSpace(os.Getenv("APPLICATION_TAGLINE")); value != "" {
		cfg.Server.Branding.Tagline = value
	}
	if value := strings.TrimSpace(os.Getenv("I2P_ENABLED")); value != "" {
		if enabled, err := ParseBool(value, cfg.Server.I2P.Enabled); err == nil {
			cfg.Server.I2P.Enabled = enabled
		} else {
			slog.Warn("invalid init-only environment value; using default", "variable", "I2P_ENABLED")
		}
	}
	smtp := &cfg.Notify.Email
	if value := strings.TrimSpace(os.Getenv("SMTP_HOST")); value != "" {
		smtp.SMTP.Host = value
	}
	if value := strings.TrimSpace(os.Getenv("SMTP_USERNAME")); value != "" {
		smtp.SMTP.Username = value
	}
	if value := strings.TrimSpace(os.Getenv("SMTP_PASSWORD")); value != "" {
		smtp.SMTP.Password = value
	}
	if value := strings.TrimSpace(os.Getenv("SMTP_FROM_NAME")); value != "" {
		smtp.From.Name = value
	}
	if value := strings.TrimSpace(os.Getenv("SMTP_FROM_EMAIL")); value != "" {
		smtp.From.Email = value
	}
	if value := strings.TrimSpace(os.Getenv("SMTP_PORT")); value != "" {
		if port, err := strconv.Atoi(value); err == nil && port > 0 && port <= 65535 {
			smtp.SMTP.Port = port
		} else {
			slog.Warn("invalid init-only environment value; using default", "variable", "SMTP_PORT")
		}
	}
	if value := strings.TrimSpace(os.Getenv("SMTP_TLS")); value != "" {
		smtp.SMTP.TLS = strings.ToLower(value)
	}
}

func warnIgnoredConnectionEnvironment(cfg *AppConfig) {
	if value := os.Getenv("DATABASE_URL"); value != "" && value != cfg.Server.Database.URL {
		slog.Warn("DATABASE_URL differs from the saved connection and is ignored; update server.database.url to change it")
	}
	if value := os.Getenv("CACHE_URL"); value != "" && value != cfg.Cache.URL {
		slog.Warn("CACHE_URL differs from the saved connection and is ignored; update cache.url to change it")
	}
	if value := os.Getenv("DATABASE_DRIVER"); value != "" && normalizeDatabaseDriver(value) != cfg.Server.Database.NormalizedDriver() {
		slog.Warn("DATABASE_DRIVER differs from the saved connection and is ignored; update server.database.driver to change it")
	}
	if value := strings.TrimSpace(os.Getenv("DB_TYPE")); value != "" && normalizeDatabaseDriver(value) != cfg.Server.Database.NormalizedDriver() {
		slog.Warn("init-only connection environment variable differs from saved config and is ignored", "variable", "DB_TYPE")
	}
	if value := strings.TrimSpace(os.Getenv("DB_HOST")); value != "" {
		saved := value
		if cfg.Server.Database.NormalizedDriver() == "libsql" && !strings.Contains(value, "://") {
			saved = "libsql://" + value
		}
		if saved != cfg.Server.Database.URL {
			slog.Warn("init-only connection environment variable differs from saved config and is ignored", "variable", "DB_HOST")
		}
	}
	if value := os.Getenv("DB_TOKEN"); value != "" && value != cfg.Server.Database.Token {
		slog.Warn("init-only connection environment variable differs from saved config and is ignored", "variable", "DB_TOKEN")
	}
	if value := strings.TrimSpace(os.Getenv("CACHE_TYPE")); value != "" && !strings.EqualFold(value, cfg.Cache.Type) {
		slog.Warn("init-only connection environment variable differs from saved config and is ignored", "variable", "CACHE_TYPE")
	}
	if value := strings.TrimSpace(os.Getenv("CACHE_HOST")); value != "" {
		saved := cfg.Cache.Host
		if strings.HasPrefix(strings.ToLower(value), "unix://") {
			saved = cfg.Cache.URL
		}
		if value != saved {
			slog.Warn("init-only connection environment variable differs from saved config and is ignored", "variable", "CACHE_HOST")
		}
	}
	for _, item := range []struct{ name, value, saved string }{
		{"CACHE_PORT", os.Getenv("CACHE_PORT"), strconv.Itoa(cfg.Cache.Port)},
		{"CACHE_DB", os.Getenv("CACHE_DB"), strconv.Itoa(cfg.Cache.DB)},
		{"CACHE_USER", os.Getenv("CACHE_USER"), cfg.Cache.Username},
		{"CACHE_PASSWORD", os.Getenv("CACHE_PASSWORD"), cfg.Cache.Password},
	} {
		if value := strings.TrimSpace(item.value); value != "" && value != item.saved {
			slog.Warn("init-only connection environment variable differs from saved config and is ignored", "variable", item.name)
		}
	}
}

// validateConfig validates all config values, replacing invalid ones with safe defaults.
// It logs warnings but never returns an error — the server must start regardless.
func validateConfig(cfg *AppConfig) {
	configValidationMu.Lock()
	defer configValidationMu.Unlock()
	configValidationLocations = cfg.sourceLocations
	defer func() { configValidationLocations = nil }()
	for {
		configValidationInvalid = make(map[string]struct{})
		defaults := DefaultConfig()
		validateConfigValues(cfg, defaults)
		if len(configValidationInvalid) == 0 || len(cfg.sourceValues) == 0 {
			break
		}
		keys := make([]string, 0, len(configValidationInvalid))
		for key := range configValidationInvalid {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		changed := false
		for _, key := range keys {
			location := cfg.sourceLocations[key]
			if location.file == "" {
				continue
			}
			fallback, found := configSourceFallback(cfg.sourceValues[key], location)
			var value *yaml.Node
			if found {
				value = fallback.node
				cfg.sourceLocations[key] = fallback.location
			} else {
				delete(cfg.sourceLocations, key)
			}
			if err := setConfigStructValue(reflect.ValueOf(cfg).Elem(), key, value, reflect.ValueOf(defaults).Elem()); err != nil {
				slog.Error("config: could not apply lower-layer fallback", "key", key, "error", err)
				continue
			}
			changed = true
		}
		if !changed {
			break
		}
	}
	configValidationInvalid = nil
}

func validateScheduleOverrides(tasks *ScheduleTasksConfig) {
	for _, item := range []struct {
		key  string
		task *TaskScheduleConfig
	}{
		{key: "ssl_renewal", task: &tasks.SSLRenewal},
		{key: "geoip_update", task: &tasks.GeoIPUpdate},
		{key: "blocklist_update", task: &tasks.BlocklistUpdate},
		{key: "security_cleanup", task: &tasks.SecurityCleanup},
		{key: "keyserver_retry", task: &tasks.KeyserverRetry},
		{key: "token_cleanup", task: &tasks.TokenCleanup},
		{key: "ip_block_cleanup", task: &tasks.IPBlockCleanup},
		{key: "threat_update", task: &tasks.ThreatUpdate},
		{key: "cve_update", task: &tasks.CVEUpdate},
		{key: "update_check", task: &tasks.UpdateCheck},
		{key: "log_rotation", task: &tasks.LogRotation},
		{key: "backup_daily", task: &tasks.BackupDaily},
		{key: "backup_hourly", task: &tasks.BackupHourly},
		{key: "disk_check", task: &tasks.DiskCheck},
		{key: "database_check", task: &tasks.DatabaseCheck},
		{key: "healthcheck_self", task: &tasks.HealthcheckSelf},
		{key: "tor_health", task: &tasks.TorHealth},
		{key: "i2p_health", task: &tasks.I2PHealth},
		{key: "public_ip_refresh", task: &tasks.PublicIPRefresh},
		{key: "health_dataset_refresh", task: &tasks.HealthDatasetRefresh},
	} {
		retrySettingsAllowed := item.key == "geoip_update" || item.key == "blocklist_update" || item.key == "cve_update"
		enabledSettingAllowed := item.key != "database_check" && item.key != "disk_check"
		if !enabledSettingAllowed && item.task.Enabled != nil {
			warnSchedulerSettingIgnored("scheduler." + item.key + ".enabled")
			item.task.Enabled = nil
		}
		if enabledSettingAllowed && item.task.Enabled != nil && !schedulerTaskSkippable(item.key) && !*item.task.Enabled {
			warnSchedulerSettingIgnored("scheduler." + item.key + ".enabled")
			enabled := true
			item.task.Enabled = &enabled
		}
		if !retrySettingsAllowed && item.task.RetryOnFail != nil {
			warnSchedulerSettingIgnored("scheduler." + item.key + ".retry_on_fail")
			item.task.RetryOnFail = nil
		}
		if !retrySettingsAllowed && item.task.RetryDelay != "" {
			warnSchedulerSettingIgnored("scheduler." + item.key + ".retry_delay")
			item.task.RetryDelay = ""
		}
		value := strings.TrimSpace(item.task.Schedule)
		if value == "" {
			item.task.Schedule = ""
			continue
		}
		if _, err := schedule.Normalize(value); err != nil {
			warnConfigReplaced("scheduler."+item.key+".schedule", item.task.Schedule, "")
			item.task.Schedule = ""
			continue
		}
		item.task.Schedule = value
	}
}

func schedulerTaskSkippable(task string) bool {
	switch task {
	case "geoip_update", "blocklist_update", "cve_update", "update_check", "backup_daily", "backup_hourly", "disk_check", "database_check", "public_ip_refresh":
		return true
	default:
		return false
	}
}

func warnSchedulerSettingIgnored(key string) {
	attrs := []any{"key", key}
	if location := configValidationLocations[key]; location.file != "" {
		attrs = append(attrs, "file", location.file, "line", location.line)
	}
	slog.Warn("scheduler setting ignored because the task is not skippable or the key is unsupported", attrs...)
}

func validateConfigValues(cfg *AppConfig, def *AppConfig) {
	cfg.Backup.Encryption.Enabled = cfg.Backup.Encryption.Password != ""
	validateDirectoryConfig("data.dir", &cfg.Data.Dir, def.Data.Dir)
	backupDefaultDataDir := cfg.Data.Dir
	if cfg.backupDefaultDataDir != "" {
		backupDefaultDataDir = cfg.backupDefaultDataDir
	}
	def.Backup.Dir = paths.GetDefaultBackupDir(backupDefaultDataDir)
	validateBackupConfig(&cfg.Backup, def.Backup)
	validateDirectoryConfig("log.dir", &cfg.Log.Dir, def.Log.Dir)
	validateDirectoryConfig("backup.dir", &cfg.Backup.Dir, def.Backup.Dir)
	validateDirectoryConfig("cache.dir", &cfg.Cache.Dir, def.Cache.Dir)
	if port := strings.TrimSpace(cfg.Server.Port); port != "" && !validServerPortSpec(port) {
		warnConfigReplaced("server.port", cfg.Server.Port, def.Server.Port)
		cfg.Server.Port = def.Server.Port
	}
	validateScheduleOverrides(&cfg.Scheduler.ScheduleTasksConfig)
	baseURL, baseURLErr := NormalizeBaseURLPath(cfg.Server.BaseURL)
	if baseURLErr != nil {
		warnConfigReplaced("server.baseurl", cfg.Server.BaseURL, def.Server.BaseURL)
		cfg.Server.BaseURL = def.Server.BaseURL
	} else {
		cfg.Server.BaseURL = baseURL
	}
	validateRateLimitConfig(&cfg.Limit, def.Limit)
	validatePrivacyConfig(&cfg.Privacy, def.Privacy)
	validateThirdPartyMapsConfig(&cfg.ThirdParty.Maps, def.ThirdParty.Maps)
	validateCustomMapDisclosure(cfg)
	validateI18nConfig(&cfg.Server.I18n, def.Server.I18n)
	validateGeoIPConfig(&cfg.GeoIP, def.GeoIP)
	validateContactWebhookURLs(cfg)
	validateLetsEncryptDomains(&cfg.Server.SSL.LetsEncrypt, def.Server.SSL.LetsEncrypt)
	validateLetsEncryptChallenge(&cfg.Server.SSL.LetsEncrypt, def.Server.SSL.LetsEncrypt)
	if cfg.Server.Logging.Audit.Filename != "" && !auditFilenamePattern.MatchString(cfg.Server.Logging.Audit.Filename) {
		warnConfigReplaced("server.logs.audit.filename", cfg.Server.Logging.Audit.Filename, def.Server.Logging.Audit.Filename)
		cfg.Server.Logging.Audit.Filename = def.Server.Logging.Audit.Filename
	}
	if cfg.Server.Logging.Audit.Group != "" && !auditGroupPattern.MatchString(cfg.Server.Logging.Audit.Group) {
		warnConfigReplaced("server.logs.audit.group", cfg.Server.Logging.Audit.Group, "")
		cfg.Server.Logging.Audit.Group = ""
	}
	for _, item := range []struct {
		key    string
		values *[]float64
		def    []float64
	}{
		{key: "duration_buckets", values: &cfg.Server.Metrics.DurationBuckets, def: def.Server.Metrics.DurationBuckets},
		{key: "size_buckets", values: &cfg.Server.Metrics.SizeBuckets, def: def.Server.Metrics.SizeBuckets},
	} {
		if !validHistogramBuckets(*item.values) {
			key := "server.metrics." + item.key
			warnConfigReplaced(key, *item.values, item.def)
			*item.values = append([]float64(nil), item.def...)
		}
	}
	activeRequests := &cfg.Limit.MaxActiveRequests
	if !activeRequests.Present {
		activeRequests.Value = defaultMaxActiveRequests()
	} else if activeRequests.Invalid || activeRequests.Value < 1 || activeRequests.Value > 65536 {
		invalid := activeRequests.Raw
		activeRequests.Value = defaultMaxActiveRequests()
		warnConfigReplaced("limit.max_active_requests", invalid, activeRequests.Value)
	}
	limits := &cfg.Limit
	if !hasByteSizeUnit(limits.MaxBodySize) {
		warnConfigReplaced("limit.max_body_size", limits.MaxBodySize, def.Limit.MaxBodySize)
		limits.MaxBodySize = def.Limit.MaxBodySize
	} else if _, err := ParseByteSize(limits.MaxBodySize); err != nil {
		warnConfigReplaced("limit.max_body_size", limits.MaxBodySize, def.Limit.MaxBodySize)
		limits.MaxBodySize = def.Limit.MaxBodySize
	}
	for _, item := range []struct {
		key   string
		value *string
		def   string
	}{
		{key: "read_timeout", value: &limits.ReadTimeout, def: def.Limit.ReadTimeout},
		{key: "write_timeout", value: &limits.WriteTimeout, def: def.Limit.WriteTimeout},
		{key: "idle_timeout", value: &limits.IdleTimeout, def: def.Limit.IdleTimeout},
	} {
		duration, err := time.ParseDuration(strings.TrimSpace(*item.value))
		if err != nil || duration <= 0 {
			warnConfigReplaced("limit."+item.key, *item.value, item.def)
			*item.value = item.def
		}
	}
	compression := &cfg.Server.Compression
	if compression.Level < 1 || compression.Level > 9 {
		warnConfigReplaced("server.compression.level", compression.Level, def.Server.Compression.Level)
		compression.Level = def.Server.Compression.Level
	}
	smtp := &cfg.Notify.Email.SMTP
	if smtp.Port < 1 || smtp.Port > 65535 {
		warnConfigReplaced("notify.email.smtp_port", smtp.Port, def.Notify.Email.SMTP.Port)
		smtp.Port = def.Notify.Email.SMTP.Port
	}
	smtp.TLS = strings.ToLower(strings.TrimSpace(smtp.TLS))
	if smtp.TLS == "" {
		smtp.TLS = def.Notify.Email.SMTP.TLS
	}
	if smtp.TLS != "auto" && smtp.TLS != "starttls" && smtp.TLS != "tls" && smtp.TLS != "none" {
		warnConfigReplaced("notify.email.smtp_tls", smtp.TLS, def.Notify.Email.SMTP.TLS)
		smtp.TLS = def.Notify.Email.SMTP.TLS
	}
	webuiNotifications := &cfg.Notify.WebUI
	if webuiNotifications.Position == "" {
		webuiNotifications.Position = def.Notify.WebUI.Position
	}
	switch webuiNotifications.Position {
	case "top-right", "top-left", "bottom-right", "bottom-left":
	default:
		warnConfigReplaced("notify.webui.position", webuiNotifications.Position, def.Notify.WebUI.Position)
		webuiNotifications.Position = def.Notify.WebUI.Position
	}
	if webuiNotifications.Duration < 0 {
		warnConfigReplaced("notify.webui.duration", webuiNotifications.Duration, def.Notify.WebUI.Duration)
		webuiNotifications.Duration = def.Notify.WebUI.Duration
	}
	if webuiNotifications.WarningDuration < 0 {
		warnConfigReplaced("notify.webui.warning_duration", webuiNotifications.WarningDuration, def.Notify.WebUI.WarningDuration)
		webuiNotifications.WarningDuration = def.Notify.WebUI.WarningDuration
	}
	databaseError := &cfg.Notify.DatabaseError
	if databaseError.Failures < 1 {
		warnConfigReplaced("notify.database_error.failures", databaseError.Failures, def.Notify.DatabaseError.Failures)
		databaseError.Failures = def.Notify.DatabaseError.Failures
	}
	if repeat, err := time.ParseDuration(strings.TrimSpace(databaseError.Repeat)); err != nil || repeat <= 0 {
		warnConfigReplaced("notify.database_error.repeat", databaseError.Repeat, def.Notify.DatabaseError.Repeat)
		databaseError.Repeat = def.Notify.DatabaseError.Repeat
	}
	diskLow := &cfg.Notify.DiskLow
	if diskLow.ThresholdPercent < 1 || diskLow.ThresholdPercent > 100 {
		warnConfigReplaced("notify.disk_low.threshold_percent", diskLow.ThresholdPercent, def.Notify.DiskLow.ThresholdPercent)
		diskLow.ThresholdPercent = def.Notify.DiskLow.ThresholdPercent
	}
	if repeat, err := time.ParseDuration(strings.TrimSpace(diskLow.Repeat)); err != nil || repeat <= 0 {
		warnConfigReplaced("notify.disk_low.repeat", diskLow.Repeat, def.Notify.DiskLow.Repeat)
		diskLow.Repeat = def.Notify.DiskLow.Repeat
	}
	clientIPHeader := strings.ToLower(strings.TrimSpace(cfg.Proxy.IPHeader))
	if clientIPHeader == "" {
		clientIPHeader = "auto"
	}
	switch clientIPHeader {
	case "auto", "x-forwarded-for", "forwarded", "cf-connecting-ip", "true-client-ip", "x-real-ip", "x-client-ip":
		cfg.Proxy.IPHeader = clientIPHeader
	default:
		warnConfigReplaced("proxy.ip_header", cfg.Proxy.IPHeader, def.Proxy.IPHeader)
		cfg.Proxy.IPHeader = def.Proxy.IPHeader
	}
	additionalProxies := make([]string, 0, len(cfg.Proxy.Trusted))
	for _, entry := range cfg.Proxy.Trusted {
		entry = strings.TrimSpace(entry)
		if !validTrustedProxyEntry(entry) {
			warnConfigReplaced("proxy.trusted", entry, def.Proxy.Trusted)
			continue
		}
		additionalProxies = append(additionalProxies, entry)
	}
	cfg.Proxy.Trusted = additionalProxies
	if cfg.Server.SSL.MinVersion == "" {
		cfg.Server.SSL.MinVersion = def.Server.SSL.MinVersion
	}
	switch cfg.Server.SSL.MinVersion {
	case "TLS1.2", "TLS1.3":
	default:
		warnConfigReplaced("server.ssl.min_version", cfg.Server.SSL.MinVersion, def.Server.SSL.MinVersion)
		cfg.Server.SSL.MinVersion = def.Server.SSL.MinVersion
	}
	branch := cfg.Server.Update.Branch
	if strings.TrimSpace(branch) == "" {
		branch = cfg.Server.UpdateBranch
	}
	if strings.TrimSpace(branch) == "" {
		branch = "stable"
	}
	canonicalBranch, validBranch := updatechannel.Normalize(branch)
	if !validBranch {
		warningKey := "server.update.branch"
		if _, ok := configValidationLocations[warningKey]; !ok {
			if _, legacyOK := configValidationLocations["server.update_branch"]; legacyOK {
				warningKey = "server.update_branch"
			}
		}
		warnConfigReplaced(warningKey, branch, "stable")
		canonicalBranch = "stable"
	}
	cfg.Server.Update.Branch = canonicalBranch
	cfg.Server.UpdateBranch = canonicalBranch
	if cfg.Server.Update.DeferDays < 0 || cfg.Server.Update.DeferDays > 365 {
		warnConfigReplaced("server.update.defer_days", cfg.Server.Update.DeferDays, def.Server.Update.DeferDays)
		cfg.Server.Update.DeferDays = def.Server.Update.DeferDays
	}
	if cfg.Tokens.IdlePurgeDays < 0 {
		warnConfigReplaced("token.idle_purge_days", cfg.Tokens.IdlePurgeDays, def.Tokens.IdlePurgeDays)
		cfg.Tokens.IdlePurgeDays = def.Tokens.IdlePurgeDays
	}
	if cfg.Server.Security.Reports.RetentionDays < 1 {
		warnConfigReplaced("server.security.reports.retention_days", cfg.Server.Security.Reports.RetentionDays, def.Server.Security.Reports.RetentionDays)
		cfg.Server.Security.Reports.RetentionDays = def.Server.Security.Reports.RetentionDays
	}
	if err := ValidateTracking(&cfg.Tracking); err != nil {
		warnConfigReplaced("tracking", err.Error(), "disabled")
		cfg.Tracking = def.Tracking
	}
	if cfg.Server.Tor.StartupTimeout < 10 || cfg.Server.Tor.StartupTimeout > 300 {
		warnConfigReplaced("server.tor.startup_timeout", cfg.Server.Tor.StartupTimeout, def.Server.Tor.StartupTimeout)
		cfg.Server.Tor.StartupTimeout = def.Server.Tor.StartupTimeout
	}
	if cfg.Server.Tor.NumIntroPoints < 3 || cfg.Server.Tor.NumIntroPoints > 10 {
		warnConfigReplaced("server.tor.num_intro_points", cfg.Server.Tor.NumIntroPoints, def.Server.Tor.NumIntroPoints)
		cfg.Server.Tor.NumIntroPoints = def.Server.Tor.NumIntroPoints
	}
	if cfg.Server.I2P.BootstrapTimeout < 30 || cfg.Server.I2P.BootstrapTimeout > 600 {
		warnConfigReplaced("server.i2p.bootstrap_timeout", cfg.Server.I2P.BootstrapTimeout, def.Server.I2P.BootstrapTimeout)
		cfg.Server.I2P.BootstrapTimeout = def.Server.I2P.BootstrapTimeout
	}
	flood := &cfg.Server.Security.AbuseDetection.RequestFlood
	defaultFlood := def.Server.Security.AbuseDetection.RequestFlood
	if flood.Multiplier < 1 {
		warnConfigReplaced("server.security.abuse_detection.request_flood.multiplier", flood.Multiplier, defaultFlood.Multiplier)
		flood.Multiplier = defaultFlood.Multiplier
	}
	for _, item := range []struct {
		key   string
		value *string
		def   string
	}{
		{key: "window", value: &flood.Window, def: defaultFlood.Window},
		{key: "block_duration", value: &flood.BlockDuration, def: defaultFlood.BlockDuration},
	} {
		duration, err := time.ParseDuration(strings.TrimSpace(*item.value))
		if err != nil || duration <= 0 {
			warnConfigReplaced("server.security.abuse_detection.request_flood."+item.key, *item.value, item.def)
			*item.value = item.def
		}
	}
	if cfg.Server.Pages.Contact.Captcha == "" {
		cfg.Server.Pages.Contact.Captcha = def.Server.Pages.Contact.Captcha
	}
	if strings.TrimSpace(cfg.Server.Pages.Contact.SuccessMessage) == "" {
		cfg.Server.Pages.Contact.SuccessMessage = def.Server.Pages.Contact.SuccessMessage
	}
	if strings.TrimSpace(cfg.Server.Pages.Help.MCP) == "" {
		cfg.Server.Pages.Help.MCP = def.Server.Pages.Help.MCP
	}
	cfg.Server.Pages.Contact.Captcha = strings.ToLower(strings.TrimSpace(cfg.Server.Pages.Contact.Captcha))
	if err := ValidateContactCaptcha(cfg.Server.Pages.Contact); err != nil {
		key := "server.pages.contact.captcha"
		invalid := cfg.Server.Pages.Contact.Captcha
		if invalid == "recaptcha" || invalid == "hcaptcha" {
			if strings.TrimSpace(cfg.Server.Pages.Contact.CaptchaSiteKey) == "" {
				key, invalid = "server.pages.contact.captcha_site_key", "<missing>"
			} else {
				key, invalid = "server.pages.contact.captcha_secret_key", "<missing>"
			}
		}
		warnConfigReplaced(key, invalid, def.Server.Pages.Contact.Captcha)
		cfg.Server.Pages.Contact.Captcha = def.Server.Pages.Contact.Captcha
	}

	// AI.md PART 16 Branding Defaults: "If title is empty, fall back to
	// {project_name}." A persisted server.yml with a blank title must still
	// report a name on /server/healthz, in page titles, and in the User-Agent.
	if strings.TrimSpace(cfg.Server.Branding.Title) == "" {
		cfg.Server.Branding.Title = brandingDefaultTitle
	}
	if len([]rune(cfg.Server.SEO.TitleSeparator)) > 8 {
		warnConfigReplaced("server.seo.title_separator", cfg.Server.SEO.TitleSeparator, def.Server.SEO.TitleSeparator)
		cfg.Server.SEO.TitleSeparator = def.Server.SEO.TitleSeparator
	}

	// The sitemap protocol caps a single file at 50000 URLs; anything outside
	// 1..50000 is meaningless (AI.md PART 24 "Sitemap Configuration").
	if cfg.Server.SEO.Sitemap.MaxURLs <= 0 || cfg.Server.SEO.Sitemap.MaxURLs > 50000 {
		warnConfigReplaced("server.seo.sitemap.max_urls", cfg.Server.SEO.Sitemap.MaxURLs,
			def.Server.SEO.Sitemap.MaxURLs)
		cfg.Server.SEO.Sitemap.MaxURLs = def.Server.SEO.Sitemap.MaxURLs
	}
	if cfg.Server.SEO.Feed.MaxItems < 1 || cfg.Server.SEO.Feed.MaxItems > 200 {
		warnConfigReplaced("server.seo.feed.max_items", cfg.Server.SEO.Feed.MaxItems, def.Server.SEO.Feed.MaxItems)
		cfg.Server.SEO.Feed.MaxItems = def.Server.SEO.Feed.MaxItems
	}

	// Verification codes are validated on startup so operators see the error in
	// the log rather than silently missing meta tags (AI.md PART 24).
	cfg.Server.SEO.Verification.ValidVerificationCodes()
	cfg.Server.SEO.Verification.ValidCustomTags()

	// Cache type must be one of the supported backends.
	switch cfg.Cache.Type {
	case "none", "memory", "valkey", "redis":
	default:
		warnConfigReplaced("cache.type", cfg.Cache.Type, def.Cache.Type)
		cfg.Cache.Type = def.Cache.Type
	}

	// Cache pool size must be positive.
	if cfg.Cache.PoolSize < 1 {
		warnConfigReplaced("cache.pool_size", cfg.Cache.PoolSize, def.Cache.PoolSize)
		cfg.Cache.PoolSize = def.Cache.PoolSize
	}
	if cfg.Cache.MinIdle < 0 {
		warnConfigReplaced("cache.min_idle", cfg.Cache.MinIdle, def.Cache.MinIdle)
		cfg.Cache.MinIdle = def.Cache.MinIdle
	}
	usesSeparateCacheConnection := cfg.Cache.URL == "" &&
		(cfg.Cache.Type == "valkey" || cfg.Cache.Type == "redis")
	if usesSeparateCacheConnection && (cfg.Cache.Port < 1 || cfg.Cache.Port > 65535) {
		warnConfigReplaced("cache.port", cfg.Cache.Port, def.Cache.Port)
		cfg.Cache.Port = def.Cache.Port
	}
	if usesSeparateCacheConnection && cfg.Cache.DB < 0 {
		warnConfigReplaced("cache.db", cfg.Cache.DB, def.Cache.DB)
		cfg.Cache.DB = def.Cache.DB
	}
	for _, item := range []struct {
		key   string
		value *string
		def   string
	}{
		{key: "timeout", value: &cfg.Cache.Timeout, def: def.Cache.Timeout},
		{key: "ttl", value: &cfg.Cache.TTL, def: def.Cache.TTL},
	} {
		duration, err := time.ParseDuration(strings.TrimSpace(*item.value))
		if err != nil || duration <= 0 {
			warnConfigReplaced("cache."+item.key, *item.value, item.def)
			*item.value = item.def
		}
	}

	// Maintenance disk threshold must be 1-100.
	if cfg.Server.Maintenance.Cleanup.DiskThreshold < 1 || cfg.Server.Maintenance.Cleanup.DiskThreshold > 100 {
		warnConfigReplaced("server.maintenance.cleanup.disk_threshold",
			cfg.Server.Maintenance.Cleanup.DiskThreshold, def.Server.Maintenance.Cleanup.DiskThreshold)
		cfg.Server.Maintenance.Cleanup.DiskThreshold = def.Server.Maintenance.Cleanup.DiskThreshold
	}

	// Log retention days must be positive.
	if cfg.Server.Maintenance.Cleanup.LogRetentionDays < 1 {
		warnConfigReplaced("server.maintenance.cleanup.log_retention_days",
			cfg.Server.Maintenance.Cleanup.LogRetentionDays, def.Server.Maintenance.Cleanup.LogRetentionDays)
		cfg.Server.Maintenance.Cleanup.LogRetentionDays = def.Server.Maintenance.Cleanup.LogRetentionDays
	}

	// Database driver must be recognised.
	switch cfg.Server.Database.Driver {
	case "sqlite", "sqlite2", "sqlite3", "libsql", "turso", "invalid-url":
	default:
		warnConfigReplaced("server.database.driver", cfg.Server.Database.Driver, def.Server.Database.Driver)
		cfg.Server.Database.Driver = def.Server.Database.Driver
	}

	// Database pool sizes must be positive and max_idle must not exceed max_open.
	if cfg.Server.Database.Pool.MaxOpen < 1 {
		warnConfigReplaced("server.database.pool.max_open",
			cfg.Server.Database.Pool.MaxOpen, def.Server.Database.Pool.MaxOpen)
		cfg.Server.Database.Pool.MaxOpen = def.Server.Database.Pool.MaxOpen
	}
	if cfg.Server.Database.Pool.MaxIdle < 1 || cfg.Server.Database.Pool.MaxIdle > cfg.Server.Database.Pool.MaxOpen {
		warnConfigReplaced("server.database.pool.max_idle",
			cfg.Server.Database.Pool.MaxIdle, def.Server.Database.Pool.MaxIdle)
		cfg.Server.Database.Pool.MaxIdle = def.Server.Database.Pool.MaxIdle
	}
	for _, item := range []struct {
		key   string
		value *string
		def   string
	}{
		{key: "server.database.pool.max_lifetime", value: &cfg.Server.Database.Pool.MaxLifetime, def: def.Server.Database.Pool.MaxLifetime},
		{key: "server.database.pool.max_idle_time", value: &cfg.Server.Database.Pool.MaxIdleTime, def: def.Server.Database.Pool.MaxIdleTime},
		{key: "server.database.slow_query_threshold", value: &cfg.Server.Database.SlowQueryThreshold, def: def.Server.Database.SlowQueryThreshold},
		{key: "server.database.cache.sync_interval", value: &cfg.Server.Database.Cache.SyncInterval, def: def.Server.Database.Cache.SyncInterval},
		{key: "server.database.cache.max_age", value: &cfg.Server.Database.Cache.MaxAge, def: def.Server.Database.Cache.MaxAge},
	} {
		duration, err := time.ParseDuration(strings.TrimSpace(*item.value))
		if err != nil || duration <= 0 {
			warnConfigReplaced(item.key, *item.value, item.def)
			*item.value = item.def
		}
	}

	// Logging level must be a valid level.
	switch cfg.Server.Logging.Level {
	case "", "error", "warn", "info", "debug":
	default:
		warnConfigReplaced("server.logs.level", cfg.Server.Logging.Level, def.Server.Logging.Level)
		cfg.Server.Logging.Level = def.Server.Logging.Level
	}
	validateRemoteLogging(&cfg.Server.Logging.Remote, def.Server.Logging.Remote)

	// Mode must not be empty.
	if cfg.Server.Mode == "" {
		warnConfigReplaced("server.mode", cfg.Server.Mode, def.Server.Mode)
		cfg.Server.Mode = def.Server.Mode
	}

	// PGP keyservers list must not be empty.
	if len(cfg.Web.Security.Keyservers) == 0 {
		warnConfigReplaced("web.security.keyservers", cfg.Web.Security.Keyservers, def.Web.Security.Keyservers)
		cfg.Web.Security.Keyservers = def.Web.Security.Keyservers
	}

	// CVE feed source must not be empty.
	if cfg.Data.CVE.Source == "" {
		warnConfigReplaced("data.cve.source", cfg.Data.CVE.Source, def.Data.CVE.Source)
		cfg.Data.CVE.Source = def.Data.CVE.Source
	}

	// CSP mode must be enforce, report-only, or empty (automatic).
	switch strings.ToLower(strings.TrimSpace(cfg.Web.CSP.Mode)) {
	case "", "enforce", "report-only":
	default:
		warnConfigReplaced("web.csp.mode", cfg.Web.CSP.Mode, def.Web.CSP.Mode)
		cfg.Web.CSP.Mode = def.Web.CSP.Mode
	}

	// Zero is an explicit emergency switch; negative max-age values are invalid.
	if cfg.Web.HSTS.MaxAgeSeconds < 0 {
		warnConfigReplaced("web.hsts.max_age_seconds", cfg.Web.HSTS.MaxAgeSeconds, def.Web.HSTS.MaxAgeSeconds)
		cfg.Web.HSTS.MaxAgeSeconds = def.Web.HSTS.MaxAgeSeconds
	} else if cfg.Web.HSTS.MaxAgeSeconds == 0 {
		warnConfigNotice("web.hsts.max_age_seconds", "HSTS disabled by emergency configuration")
	}

	// NEL max-age must be positive.
	if cfg.Web.Headers.NEL.MaxAgeSeconds < 1 {
		warnConfigReplaced("web.headers.nel.max_age_seconds",
			cfg.Web.Headers.NEL.MaxAgeSeconds, def.Web.Headers.NEL.MaxAgeSeconds)
		cfg.Web.Headers.NEL.MaxAgeSeconds = def.Web.Headers.NEL.MaxAgeSeconds
	}

	// Sample rates are fractions in the 0.0..1.0 range.
	if cfg.Web.Headers.NEL.SampleRate < 0 || cfg.Web.Headers.NEL.SampleRate > 1 {
		warnConfigReplaced("web.headers.nel.sample_rate",
			cfg.Web.Headers.NEL.SampleRate, def.Web.Headers.NEL.SampleRate)
		cfg.Web.Headers.NEL.SampleRate = def.Web.Headers.NEL.SampleRate
	}
	if cfg.Web.CSP.ReportsSampleRate < 0 || cfg.Web.CSP.ReportsSampleRate > 1 {
		warnConfigReplaced("web.csp.reports_sample_rate",
			cfg.Web.CSP.ReportsSampleRate, def.Web.CSP.ReportsSampleRate)
		cfg.Web.CSP.ReportsSampleRate = def.Web.CSP.ReportsSampleRate
	}

	// Report endpoint rate limits must be positive.
	if cfg.Web.Reports.RateLimitPerMinute < 1 {
		warnConfigReplaced("web.reports.rate_limit_per_minute",
			cfg.Web.Reports.RateLimitPerMinute, def.Web.Reports.RateLimitPerMinute)
		cfg.Web.Reports.RateLimitPerMinute = def.Web.Reports.RateLimitPerMinute
	}
	if cfg.Web.Reports.RateLimitPerIPBurst < 1 {
		warnConfigReplaced("web.reports.rate_limit_per_ip_burst",
			cfg.Web.Reports.RateLimitPerIPBurst, def.Web.Reports.RateLimitPerIPBurst)
		cfg.Web.Reports.RateLimitPerIPBurst = def.Web.Reports.RateLimitPerIPBurst
	}

	// Invalid and overly broad allowlist entries are skipped with warnings.
	cfg.Server.Security.Allowlist = validateAllowlist(cfg.Server.Security.Allowlist)
}

func validateCustomMapDisclosure(cfg *AppConfig) {
	maps := &cfg.ThirdParty.Maps
	if !maps.Enabled || maps.Provider != "custom" {
		return
	}
	parsed, err := url.Parse(strings.ReplaceAll(maps.TileURL, "{z}", "0"))
	if err == nil && parsed.Hostname() != "" {
		for _, service := range cfg.Privacy.ThirdParty.Services {
			if strings.EqualFold(strings.TrimSpace(service.Name), parsed.Hostname()) {
				return
			}
		}
	}
	warnConfigReplaced("third_party.maps.enabled", true, false)
	maps.Enabled = false
}

func validateBackupConfig(value *BackupConfig, defaults BackupConfig) {
	value.Encryption.Enabled = value.Encryption.Password != ""
	for _, item := range []struct {
		key   string
		value *int
		def   int
		min   int
		max   int
	}{
		{"max_backups", &value.Retention.MaxBackups, defaults.Retention.MaxBackups, 1, 365},
		{"keep_weekly", &value.Retention.KeepWeekly, defaults.Retention.KeepWeekly, 0, 52},
		{"keep_monthly", &value.Retention.KeepMonthly, defaults.Retention.KeepMonthly, 0, 12},
		{"keep_yearly", &value.Retention.KeepYearly, defaults.Retention.KeepYearly, 0, 10},
	} {
		if *item.value < item.min || *item.value > item.max {
			warnConfigReplaced("backup.retention."+item.key, *item.value, item.def)
			*item.value = item.def
		}
	}
	size := strings.TrimSpace(value.Retention.MaxTotalSize)
	if isFalseyBackupRetentionValue(size) {
		value.Retention.MaxTotalSize = "0"
		return
	}
	if strings.HasSuffix(size, "%") {
		percentage, err := strconv.ParseFloat(strings.TrimSuffix(size, "%"), 64)
		if err == nil && !math.IsNaN(percentage) && !math.IsInf(percentage, 0) && percentage > 0 {
			value.Retention.MaxTotalSize = size
			return
		}
	} else if _, err := ParseByteSize(size); err == nil {
		value.Retention.MaxTotalSize = size
		return
	}
	warnConfigReplaced("backup.retention.max_total_size", value.Retention.MaxTotalSize, defaults.Retention.MaxTotalSize)
	value.Retention.MaxTotalSize = defaults.Retention.MaxTotalSize
}

func isFalseyBackupRetentionValue(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "0", "false", "no", "none", "disable", "disabled", "off", "nope", "nah", "nay", "negative", "nein", "non", "niet", "iie", "lie", "noway", "never", "deny", "reject", "block", "revoke", "n", "f":
		return true
	default:
		return false
	}
}

func validateDirectoryConfig(key string, value *string, fallback string) {
	cleaned, err := paths.SafeDirPath(*value)
	if err != nil {
		warnConfigReplaced(key, *value, fallback)
		*value = fallback
		return
	}
	*value = cleaned
}

func validServerPortSpec(value string) bool {
	ports := strings.Split(strings.TrimSpace(value), ",")
	if len(ports) == 0 || len(ports) > 2 {
		return false
	}
	for _, raw := range ports {
		port, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	}
	return true
}

func validateGeoIPConfig(value *GeoIPConfig, defaults GeoIPConfig) {
	for _, item := range []struct {
		key   string
		value *string
		def   string
	}{
		{key: "unknown_behavior", value: &value.UnknownBehavior, def: defaults.UnknownBehavior},
		{key: "tor_behavior", value: &value.TorBehavior, def: defaults.TorBehavior},
	} {
		configured := strings.TrimSpace(*item.value)
		if configured == "" {
			*item.value = item.def
			continue
		}
		normalized := strings.ToLower(configured)
		if normalized != "allow" && normalized != "deny" {
			key := "geoip." + item.key
			warnConfigReplaced(key, *item.value, item.def)
			*item.value = item.def
		} else {
			*item.value = normalized
		}
	}

	for _, item := range []struct {
		key    string
		values *[]string
		def    []string
	}{
		{key: "deny_countries", values: &value.DenyCountries, def: defaults.DenyCountries},
		{key: "allow_countries", values: &value.AllowCountries, def: defaults.AllowCountries},
	} {
		valid := true
		for _, code := range *item.values {
			if !geo.IsISO3166Alpha2(code) {
				valid = false
				break
			}
		}
		if !valid {
			key := "geoip." + item.key
			warnConfigReplaced(key, *item.values, item.def)
			*item.values = append([]string(nil), item.def...)
		}
	}

	validPresets := true
	for name, codes := range value.Presets {
		if strings.TrimSpace(name) == "" {
			validPresets = false
			break
		}
		for _, code := range codes {
			if !geo.IsISO3166Alpha2(code) {
				validPresets = false
				break
			}
		}
		if !validPresets {
			break
		}
	}
	if !validPresets {
		warnConfigReplaced("geoip.presets", value.Presets, defaults.Presets)
		value.Presets = make(map[string][]string, len(defaults.Presets))
		for name, codes := range defaults.Presets {
			value.Presets[name] = append([]string(nil), codes...)
		}
	}
}

var auditFilenamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
var auditGroupPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,31}$`)

// AuditFilenameValid reports whether a configured audit filename is a plain
// filename accepted by the startup permission check.
func AuditFilenameValid(filename string) bool {
	return auditFilenamePattern.MatchString(filename)
}

// AuditGroupValid reports whether an audit group has a Unix group-name form.
func AuditGroupValid(group string) bool {
	return auditGroupPattern.MatchString(group)
}

func validateLetsEncryptDomains(cfg *LetsEncryptConfig, defaults LetsEncryptConfig) {
	if cfg == nil {
		return
	}
	seen := make(map[string]struct{}, len(cfg.Domains))
	normalized := make([]string, 0, len(cfg.Domains))
	for _, value := range cfg.Domains {
		domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
		if !validCertificateDomain(domain) {
			warnConfigReplaced("server.ssl.letsencrypt.domains", cfg.Domains, defaults.Domains)
			cfg.Domains = append([]string(nil), defaults.Domains...)
			return
		}
		if _, exists := seen[domain]; exists {
			continue
		}
		seen[domain] = struct{}{}
		normalized = append(normalized, domain)
	}
	cfg.Domains = normalized
}

func validateLetsEncryptChallenge(cfg *LetsEncryptConfig, defaults LetsEncryptConfig) {
	if cfg == nil {
		return
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Challenge)) {
	case "", "http-01", "http01", "http":
		cfg.Challenge = "http-01"
	case "tls-alpn-01", "tlsalpn01", "tls-alpn", "tls":
		cfg.Challenge = "tls-alpn-01"
	case "dns-01", "dns01", "dns":
		cfg.Challenge = "dns-01"
	default:
		warnConfigReplaced("server.ssl.letsencrypt.challenge", cfg.Challenge, defaults.Challenge)
		cfg.Challenge = defaults.Challenge
	}
}

func validCertificateDomain(domain string) bool {
	domain = strings.TrimPrefix(domain, "*.")
	if len(domain) == 0 || len(domain) > 253 || net.ParseIP(domain) != nil {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func validateI18nConfig(value *I18nConfig, defaults I18nConfig) {
	defaultLanguage := strings.ToLower(strings.TrimSpace(value.DefaultLanguage))
	if !i18n.IsSupported(defaultLanguage) {
		warnConfigReplaced("server.i18n.default_language", value.DefaultLanguage, defaults.DefaultLanguage)
		defaultLanguage = defaults.DefaultLanguage
	}
	value.DefaultLanguage = defaultLanguage

	if len(value.AvailableLanguages) == 0 {
		warnConfigReplaced("server.i18n.available_languages", value.AvailableLanguages, defaults.AvailableLanguages)
		value.AvailableLanguages = append([]string(nil), defaults.AvailableLanguages...)
		return
	}
	available := make([]string, 0, len(value.AvailableLanguages))
	seen := make(map[string]struct{}, len(value.AvailableLanguages))
	for _, language := range value.AvailableLanguages {
		canonical := strings.ToLower(strings.TrimSpace(language))
		if !i18n.IsSupported(canonical) {
			warnConfigEntrySkipped("server.i18n.available_languages", fmt.Sprintf("unsupported language %q", language))
			continue
		}
		if _, exists := seen[canonical]; exists {
			continue
		}
		seen[canonical] = struct{}{}
		available = append(available, canonical)
	}
	if len(available) == 0 {
		value.AvailableLanguages = append([]string(nil), defaults.AvailableLanguages...)
		return
	}
	value.AvailableLanguages = available
}

// NormalizeBaseURLPath validates and canonicalizes the URL prefix used to
// mount routes. Path segments follow the configured-path SafePath contract.
func NormalizeBaseURLPath(value string) (string, error) {
	normalized, err := paths.SafePathSimple(strings.TrimSpace(value))
	if err != nil {
		return "", err
	}
	if normalized == "" {
		return "/", nil
	}
	return "/" + normalized, nil
}

func validTrustedProxyEntry(entry string) bool {
	if addr, err := netip.ParseAddr(entry); err == nil {
		return addr.Zone() == ""
	}
	if prefix, err := netip.ParsePrefix(entry); err == nil {
		return prefix.Addr().Zone() == ""
	}
	name := strings.TrimSuffix(entry, ".")
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func validatePrivacyConfig(value *PrivacyConfig, defaults PrivacyConfig) {
	checkText := func(key string, target *string, fallback string, max int) {
		if len([]rune(*target)) > max {
			warnConfigReplaced(key, "over maximum length", fallback)
			*target = fallback
		}
	}
	checkText("privacy.consent.message", &value.Consent.Message, defaults.Consent.Message, 2000)
	checkText("privacy.consent.message_if_sold", &value.Consent.MessageIfSold, defaults.Consent.MessageIfSold, 2000)
	checkText("privacy.retention.period", &value.Retention.Period, defaults.Retention.Period, 2000)
	checkText("privacy.consent.buttons_accept", &value.Consent.ButtonsAccept, defaults.Consent.ButtonsAccept, 40)
	checkText("privacy.consent.buttons_decline", &value.Consent.ButtonsDecline, defaults.Consent.ButtonsDecline, 40)
	checkText("privacy.consent.preferences_text", &value.Consent.PreferencesText, defaults.Consent.PreferencesText, 40)
	checkText("privacy.consent.policy_text", &value.Consent.PolicyText, defaults.Consent.PolicyText, 80)
	version := value.Consent.PolicyVersion
	if len(version) < 1 || len(version) > 32 || !regexp.MustCompile(`^[A-Za-z0-9._-]+$`).MatchString(version) {
		warnConfigReplaced("privacy.consent.policy_version", version, defaults.Consent.PolicyVersion)
		value.Consent.PolicyVersion = defaults.Consent.PolicyVersion
	}
	policyURL := value.Consent.PolicyURL
	parsedPolicy, policyErr := url.Parse(policyURL)
	validPolicyURL := false
	if policyErr == nil && parsedPolicy != nil {
		relativePolicyURL := strings.HasPrefix(policyURL, "/") && !strings.HasPrefix(policyURL, "//") &&
			parsedPolicy.Scheme == "" && parsedPolicy.Host == "" && !strings.Contains(policyURL, "\\") &&
			!strings.HasPrefix(parsedPolicy.Path, "//") && !strings.Contains(parsedPolicy.Path, "\\")
		absolutePolicyURL := parsedPolicy.Scheme == "https" && parsedPolicy.Hostname() != "" && parsedPolicy.User == nil
		validPolicyURL = relativePolicyURL || absolutePolicyURL
	}
	if !validPolicyURL {
		warnConfigReplaced("privacy.consent.policy_url", policyURL, defaults.Consent.PolicyURL)
		value.Consent.PolicyURL = defaults.Consent.PolicyURL
	}
	if len(value.Data.Sharing) > 20 {
		warnConfigReplaced("privacy.data.sharing", "over maximum entries", defaults.Data.Sharing)
		value.Data.Sharing = append([]SharingCondition(nil), defaults.Data.Sharing...)
	} else {
		for index := range value.Data.Sharing {
			item := &value.Data.Sharing[index]
			for _, field := range []struct {
				name   string
				target *string
			}{{"condition", &item.Condition}, {"when", &item.When}, {"data", &item.Data}} {
				if len([]rune(*field.target)) > 500 {
					key := fmt.Sprintf("privacy.data.sharing.%d.%s", index, field.name)
					warnConfigReplaced(key, "over maximum length", "")
					*field.target = ""
				}
			}
		}
	}
	servicesInvalid := len(value.ThirdParty.Services) > 50
	for _, service := range value.ThirdParty.Services {
		if len([]rune(service.Name)) > 200 || len([]rune(service.Purpose)) > 200 || len([]rune(service.DataSent)) > 200 {
			servicesInvalid = true
		}
		parsed, err := url.Parse(service.PolicyURL)
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
			servicesInvalid = true
		}
	}
	if servicesInvalid {
		warnConfigReplaced("privacy.third_party.services", "invalid service entry", defaults.ThirdParty.Services)
		value.ThirdParty.Services = append([]ThirdPartyService(nil), defaults.ThirdParty.Services...)
	}
}

func validateThirdPartyMapsConfig(value *ThirdPartyMapsConfig, defaults ThirdPartyMapsConfig) {
	if value.Provider != "openstreetmap" && value.Provider != "custom" {
		warnConfigReplaced("third_party.maps.provider", value.Provider, defaults.Provider)
		value.Provider = defaults.Provider
	}
	validateURL := func(key string, target *string, fallback string, placeholders []string) {
		candidate := *target
		check := candidate
		for _, placeholder := range placeholders {
			check = strings.ReplaceAll(check, "{"+placeholder+"}", "0")
		}
		validPlaceholders := true
		for strings.ContainsAny(check, "{}") {
			validPlaceholders = false
			break
		}
		parsed, err := url.Parse(check)
		if err != nil || parsed == nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" || !validPlaceholders {
			warnConfigReplaced(key, candidate, fallback)
			*target = fallback
		}
	}
	validateURL("third_party.maps.tile_url", &value.TileURL, defaults.TileURL, []string{"z", "x", "y"})
	for _, placeholder := range []string{"{z}", "{x}", "{y}"} {
		if !strings.Contains(value.TileURL, placeholder) {
			warnConfigReplaced("third_party.maps.tile_url", value.TileURL, defaults.TileURL)
			value.TileURL = defaults.TileURL
			break
		}
	}
	validateURL("third_party.maps.geocoder_url", &value.GeocoderURL, defaults.GeocoderURL, nil)
	if strings.TrimSpace(value.Attribution) == "" || len([]rune(value.Attribution)) > 300 || strings.ContainsAny(value.Attribution, "<>") {
		warnConfigReplaced("third_party.maps.attribution", value.Attribution, defaults.Attribution)
		value.Attribution = defaults.Attribution
	}
}

func validateRateLimitConfig(rateLimit *LimitConfig, defaults LimitConfig) {
	buckets := []struct {
		key   string
		value *RateLimitBucketConfig
		def   RateLimitBucketConfig
	}{
		{key: "read", value: &rateLimit.Read, def: defaults.Read},
		{key: "write", value: &rateLimit.Write, def: defaults.Write},
		{key: "health", value: &rateLimit.Health, def: defaults.Health},
		{key: "strict", value: &rateLimit.Strict, def: defaults.Strict},
		{key: "auth_failures", value: &rateLimit.AuthFailures, def: defaults.AuthFailures},
	}
	for _, bucket := range buckets {
		if bucket.value.Requests < 1 || bucket.value.Requests > 1000000 {
			warnConfigReplaced("limit."+bucket.key+".requests", bucket.value.Requests, bucket.def.Requests)
			bucket.value.Requests = bucket.def.Requests
		}
		if bucket.value.Window < 1 || bucket.value.Window > 86400 {
			warnConfigReplaced("limit."+bucket.key+".window", bucket.value.Window, bucket.def.Window)
			bucket.value.Window = bucket.def.Window
		}
	}
	if rateLimit.GlobalBurst < 1 || rateLimit.GlobalBurst > 1000000 {
		warnConfigReplaced("limit.global_burst", rateLimit.GlobalBurst, defaults.GlobalBurst)
		rateLimit.GlobalBurst = defaults.GlobalBurst
	}
	if rateLimit.AuthFailures.PrefixRequests < 1 || rateLimit.AuthFailures.PrefixRequests > 1000000 {
		warnConfigReplaced("limit.auth_failures.prefix_requests", rateLimit.AuthFailures.PrefixRequests, 20)
		rateLimit.AuthFailures.PrefixRequests = 20
	}
	if rateLimit.AuthFailures.GlobalRequests < 1 || rateLimit.AuthFailures.GlobalRequests > 1000000 {
		warnConfigReplaced("limit.auth_failures.global_requests", rateLimit.AuthFailures.GlobalRequests, 1000)
		rateLimit.AuthFailures.GlobalRequests = 1000
	}
}

func validateContactWebhookURLs(cfg *AppConfig) {
	if cfg == nil {
		return
	}
	roles := []struct {
		name    string
		webhook *WebhooksConfig
	}{
		{name: "admin", webhook: &cfg.Server.Contact.Admin.Webhooks},
		{name: "security", webhook: &cfg.Server.Contact.Security.Webhooks},
		{name: "abuse", webhook: &cfg.Server.Contact.Abuse.Webhooks},
		{name: "general", webhook: &cfg.Server.Contact.General.Webhooks},
	}
	for _, role := range roles {
		fields := []struct {
			name string
			url  *string
		}{
			{name: "telegram", url: &role.webhook.Telegram},
			{name: "discord", url: &role.webhook.Discord},
			{name: "slack", url: &role.webhook.Slack},
			{name: "mattermost", url: &role.webhook.Mattermost},
			{name: "pushover", url: &role.webhook.Pushover},
			{name: "gotify", url: &role.webhook.Gotify},
			{name: "generic", url: &role.webhook.Generic},
		}
		for _, field := range fields {
			if *field.url != "" && !validWebhookURL(*field.url) {
				warnConfigReplaced("server.contact."+role.name+".webhooks."+field.name, "invalid HTTPS URL", "")
				*field.url = ""
			}
		}
		customNames := make([]string, 0, len(role.webhook.Custom))
		for name := range role.webhook.Custom {
			customNames = append(customNames, name)
		}
		sort.Strings(customNames)
		for _, name := range customNames {
			transport := role.webhook.Custom[name]
			if transport.URL != "" && !validWebhookURL(transport.URL) {
				warnConfigReplaced("server.contact."+role.name+".webhooks."+name, "invalid HTTPS URL", "")
				transport.URL = ""
				role.webhook.Custom[name] = transport
			}
		}
	}
}

func validWebhookURL(raw string) bool {
	parsed, err := url.Parse(raw)
	return err == nil && parsed.IsAbs() && strings.EqualFold(parsed.Scheme, "https") &&
		parsed.Hostname() != "" && parsed.User == nil && parsed.Fragment == "" && !strings.Contains(raw, "#")
}

func validateRemoteLogging(remote *RemoteLoggingConfig, defaults RemoteLoggingConfig) {
	loki := &remote.Loki
	if loki.Auth.Type == "" {
		loki.Auth.Type = defaults.Loki.Auth.Type
	}
	switch loki.Auth.Type {
	case "none", "bearer", "basic":
	default:
		warnConfigReplaced("server.logs.remote.loki.auth.type", loki.Auth.Type, defaults.Loki.Auth.Type)
		loki.Auth.Type = defaults.Loki.Auth.Type
	}
	if loki.Labels.Service == "" {
		loki.Labels.Service = defaults.Loki.Labels.Service
	}
	if loki.BatchSize < 1 {
		warnConfigReplaced("server.logs.remote.loki.batch_size", loki.BatchSize, defaults.Loki.BatchSize)
		loki.BatchSize = defaults.Loki.BatchSize
	}
	if loki.QueueCapacity < 1 {
		warnConfigReplaced("server.logs.remote.loki.queue_capacity", loki.QueueCapacity, defaults.Loki.QueueCapacity)
		loki.QueueCapacity = defaults.Loki.QueueCapacity
	}
	if interval, err := time.ParseDuration(loki.FlushInterval); err != nil || interval <= 0 {
		warnConfigReplaced("server.logs.remote.loki.flush_interval", loki.FlushInterval, defaults.Loki.FlushInterval)
		loki.FlushInterval = defaults.Loki.FlushInterval
	}
	if loki.Enabled {
		pushURL, err := url.Parse(loki.PushURL)
		validURL := err == nil && (pushURL.Scheme == "http" || pushURL.Scheme == "https") && pushURL.Host != "" &&
			pushURL.User == nil && strings.HasSuffix(strings.TrimSuffix(pushURL.Path, "/"), "/loki/api/v1/push")
		validAuth := loki.Auth.Type == "none" || loki.Auth.Type == "bearer" && loki.Auth.BearerToken != "" ||
			loki.Auth.Type == "basic" && loki.Auth.Username != "" && loki.Auth.Password != ""
		if !validURL || !validAuth {
			warnConfigReplaced("server.logs.remote.loki.enabled", true, false)
			loki.Enabled = false
		}
	}

	syslog := &remote.Syslog
	if syslog.Transport == "" {
		syslog.Transport = defaults.Syslog.Transport
	}
	switch syslog.Transport {
	case "udp", "tcp", "tls":
	default:
		warnConfigReplaced("server.logs.remote.syslog.transport", syslog.Transport, defaults.Syslog.Transport)
		syslog.Transport = defaults.Syslog.Transport
	}
	if syslog.AppName == "" {
		syslog.AppName = defaults.Syslog.AppName
	}
	if syslog.Facility == "" {
		syslog.Facility = defaults.Syslog.Facility
	}
	if syslog.Enabled && (strings.TrimSpace(syslog.Address) == "" || strings.ContainsAny(syslog.Address, "/\\@ \t\r\n")) {
		warnConfigReplaced("server.logs.remote.syslog.enabled", true, false)
		syslog.Enabled = false
	}
}

func validHistogramBuckets(buckets []float64) bool {
	if len(buckets) == 0 {
		return false
	}
	for i, bucket := range buckets {
		if bucket <= 0 || math.IsNaN(bucket) || math.IsInf(bucket, 0) || (i > 0 && bucket <= buckets[i-1]) {
			return false
		}
	}
	return true
}

// warnConfigReplaced logs the warning required when an invalid setting falls
// through to a lower configuration layer or the built-in default.
func warnConfigReplaced(key string, invalid, replacement any) {
	if configValidationInvalid != nil {
		configValidationInvalid[key] = struct{}{}
	}
	location := configValidationLocations[key]
	attrs := []any{"key", key}
	if location.file != "" {
		attrs = append(attrs, "file", location.file, "line", location.line)
	}
	slog.Warn("invalid config value ignored; falling through to the next layer",
		attrs...)
}

func setConfigStructValue(target reflect.Value, path string, node *yaml.Node, defaults reflect.Value) error {
	segments := strings.Split(path, ".")
	var set func(reflect.Value, reflect.Value, []string) error
	set = func(value, defaultValue reflect.Value, parts []string) error {
		for value.Kind() == reflect.Pointer {
			if value.IsNil() {
				value.Set(reflect.New(value.Type().Elem()))
			}
			value = value.Elem()
		}
		for defaultValue.Kind() == reflect.Pointer {
			if defaultValue.IsNil() {
				break
			}
			defaultValue = defaultValue.Elem()
		}
		if len(parts) == 0 {
			if node == nil {
				if !defaultValue.IsValid() || !value.CanSet() || value.Type() != defaultValue.Type() {
					return fmt.Errorf("no built-in default for %q", path)
				}
				value.Set(defaultValue)
				return nil
			}
			decoded := reflect.New(value.Type())
			if err := node.Decode(decoded.Interface()); err != nil {
				return err
			}
			if !value.CanSet() {
				return fmt.Errorf("configuration field %q is not settable", path)
			}
			value.Set(decoded.Elem())
			return nil
		}
		switch value.Kind() {
		case reflect.Struct:
			for index := 0; index < value.NumField(); index++ {
				field := value.Type().Field(index)
				if field.PkgPath != "" {
					continue
				}
				tag := strings.Split(field.Tag.Get("yaml"), ",")
				name := tag[0]
				inline := field.Anonymous
				for _, option := range tag[1:] {
					inline = inline || option == "inline"
				}
				fieldDefault := reflect.Value{}
				if defaultValue.IsValid() && defaultValue.Kind() == reflect.Struct {
					fieldDefault = defaultValue.Field(index)
				}
				if inline {
					if err := set(value.Field(index), fieldDefault, parts); err == nil {
						return nil
					}
					continue
				}
				if name == "" {
					name = strings.ToLower(field.Name)
				}
				if name == parts[0] {
					return set(value.Field(index), fieldDefault, parts[1:])
				}
			}
			return fmt.Errorf("unknown configuration field %q", strings.Join(parts, "."))
		case reflect.Map:
			if value.Type().Key().Kind() != reflect.String {
				return fmt.Errorf("unsupported configuration map key for %q", path)
			}
			mapKey := reflect.ValueOf(parts[0]).Convert(value.Type().Key())
			entry := value.MapIndex(mapKey)
			if !entry.IsValid() {
				entry = reflect.Zero(value.Type().Elem())
			}
			defaultEntry := reflect.Value{}
			if defaultValue.IsValid() && defaultValue.Kind() == reflect.Map {
				defaultEntry = defaultValue.MapIndex(mapKey)
			}
			if node == nil && !defaultEntry.IsValid() {
				value.SetMapIndex(mapKey, reflect.Value{})
				return nil
			}
			copy := reflect.New(value.Type().Elem()).Elem()
			copy.Set(entry)
			if err := set(copy, defaultEntry, parts[1:]); err != nil {
				return err
			}
			if value.IsNil() {
				value.Set(reflect.MakeMap(value.Type()))
			}
			value.SetMapIndex(mapKey, copy)
			return nil
		case reflect.Slice:
			index, err := strconv.Atoi(parts[0])
			if err != nil || index < 0 || index >= value.Len() {
				return fmt.Errorf("invalid slice index for %q", path)
			}
			var defaultEntry reflect.Value
			if defaultValue.IsValid() && defaultValue.Kind() == reflect.Slice && index < defaultValue.Len() {
				defaultEntry = defaultValue.Index(index)
			}
			return set(value.Index(index), defaultEntry, parts[1:])
		default:
			return fmt.Errorf("configuration path %q is not a struct, map, or slice", path)
		}
	}
	return set(target, defaults, segments)
}

func warnConfigNotice(key, message string) {
	location := configValidationLocations[key]
	attrs := []any{"key", key}
	if location.file != "" {
		attrs = append(attrs, "file", location.file, "line", location.line)
	}
	slog.Warn(message, attrs...)
}

func warnConfigEntrySkipped(key, reason string) {
	location := configValidationLocations[key]
	attrs := []any{"key", key, "error", reason}
	if location.file != "" {
		attrs = append(attrs, "file", location.file, "line", location.line)
	}
	slog.Warn("invalid config entry skipped", attrs...)
}

// isOverlyBroadAllowlistRange reports whether cidr is broad enough that it
// defeats the purpose of an allowlist: /0 through /7 for IPv4, /0 through
// /15 for IPv6 (AI.md PART 12 "Validation"). Bare IPs (no "/" suffix) are
// never broad — normalizing them to /32 or /128 is what the allowlist
// lookup itself does. Unparseable input is treated as not broad; it is
// rejected elsewhere as simply invalid.
func isOverlyBroadAllowlistRange(rawCIDR string) bool {
	cidr := strings.TrimSpace(rawCIDR)
	if cidr == "" || !strings.Contains(cidr, "/") {
		return false
	}
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	ones, _ := ipnet.Mask.Size()
	if ip.To4() != nil {
		return ones <= 7
	}
	return ones <= 15
}

// validateAllowlist canonicalizes valid entries and skips invalid or overly
// broad ranges without failing startup or configuration reload.
func validateAllowlist(entries []AllowlistEntry) []AllowlistEntry {
	if len(entries) == 0 {
		return entries
	}
	kept := make([]AllowlistEntry, 0, len(entries))
	for index, e := range entries {
		cidr, err := normalizeSecurityCIDR(e.CIDR)
		key := fmt.Sprintf("server.security.allowlist.%d.cidr", index)
		if err != nil {
			warnConfigEntrySkipped(key, err.Error())
			continue
		}
		e.CIDR = cidr
		if isOverlyBroadAllowlistRange(cidr) {
			warnConfigEntrySkipped(key, "overly broad CIDR range")
			continue
		}
		kept = append(kept, e)
	}
	return kept
}

func normalizeSecurityCIDR(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("empty CIDR")
	}
	if !strings.Contains(value, "/") {
		ip := net.ParseIP(value)
		if ip == nil {
			return "", fmt.Errorf("invalid IP")
		}
		if v4 := ip.To4(); v4 != nil {
			value = v4.String() + "/32"
		} else {
			value = ip.String() + "/128"
		}
	}
	ip, network, err := net.ParseCIDR(value)
	if err != nil {
		return "", err
	}
	return ip.Mask(network.Mask).String() + "/" + strconv.Itoa(prefixLength(network.Mask)), nil
}

// getCurrentConfig returns the current in-memory configuration.
// Returns DefaultConfig() if no config has been loaded yet.
func getCurrentConfig() *AppConfig {
	mu.RLock()
	defer mu.RUnlock()
	if current == nil {
		return DefaultConfig()
	}
	return current
}

// getConfigPath returns the path of the currently loaded configuration file.
func getConfigPath() string {
	mu.RLock()
	defer mu.RUnlock()
	return configPath
}

func ConfigDirectory() string {
	return filepath.Dir(getConfigPath())
}

// SaveConfigToFile writes the current in-memory configuration to the loaded config path.
func SaveConfigToFile() error {
	mu.Lock()
	defer mu.Unlock()
	if current == nil || configPath == "" {
		return fmt.Errorf("no configuration loaded")
	}
	return saveConfig(current, configPath)
}

// SaveInitialConfigToFile creates the first-run file from explicitly seeded values.
func SaveInitialConfigToFile() error {
	mu.Lock()
	defer mu.Unlock()
	if current == nil || configPath == "" {
		return fmt.Errorf("no configuration loaded")
	}
	if _, err := os.Lstat(configPath); err == nil {
		return fmt.Errorf("configuration file %s already exists", configPath)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect configuration file %s: %w", configPath, err)
	}
	return saveInitialConfig(current, configPath)
}

func configNodeEntry(mapping *yaml.Node, key string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			return mapping.Content[index+1]
		}
	}
	return nil
}

func configNodeLastLine(node *yaml.Node) int {
	if node == nil {
		return 0
	}
	line := node.Line
	for _, child := range node.Content {
		if childLine := configNodeLastLine(child); childLine > line {
			line = childLine
		}
	}
	return line
}

func configLineBounds(content []byte, lineNumber int) (int, int, error) {
	if lineNumber < 1 {
		return 0, 0, fmt.Errorf("invalid YAML source line %d", lineNumber)
	}
	start := 0
	for line := 1; line < lineNumber; line++ {
		next := bytes.IndexByte(content[start:], '\n')
		if next < 0 {
			return 0, 0, fmt.Errorf("YAML source line %d is missing", lineNumber)
		}
		start += next + 1
	}
	end := start + bytes.IndexByte(content[start:], '\n')
	if end < start {
		end = len(content)
	}
	return start, end, nil
}

func yamlCommentOffset(line []byte) int {
	quote := byte(0)
	escaped := false
	for index := 0; index < len(line); index++ {
		char := line[index]
		if quote == '"' && escaped {
			escaped = false
			continue
		}
		if quote == '"' && char == '\\' {
			escaped = true
			continue
		}
		if quote != 0 {
			if char == quote {
				if quote == '\'' && index+1 < len(line) && line[index+1] == '\'' {
					index++
					continue
				}
				quote = 0
			}
			continue
		}
		if char == '\'' || char == '"' {
			quote = char
			continue
		}
		if char == '#' && (index == 0 || line[index-1] == ' ' || line[index-1] == '\t') {
			return index
		}
	}
	return len(line)
}

func patchYAMLScalar(content []byte, node *yaml.Node, encoded []byte) ([]byte, error) {
	if node == nil || node.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 ||
		(node.Kind != yaml.ScalarNode && (node.Style&yaml.FlowStyle == 0 || node.Line != configNodeLastLine(node))) {
		return nil, fmt.Errorf("configuration value is not a single-line YAML value")
	}
	start, end, err := configLineBounds(content, node.Line)
	if err != nil {
		return nil, err
	}
	line := content[start:end]
	valueStart := node.Column - 1
	if valueStart < 0 || valueStart >= len(line) {
		return nil, fmt.Errorf("configuration scalar location is invalid")
	}
	valueEnd := yamlCommentOffset(line)
	for valueEnd > valueStart && (line[valueEnd-1] == ' ' || line[valueEnd-1] == '\t' || line[valueEnd-1] == '\r') {
		valueEnd--
	}
	if valueEnd < valueStart {
		return nil, fmt.Errorf("configuration scalar location is invalid")
	}
	updated := make([]byte, 0, len(content)+len(encoded))
	updated = append(updated, content[:start+valueStart]...)
	updated = append(updated, encoded...)
	updated = append(updated, content[start+valueEnd:]...)
	return updated, nil
}

func appendYAMLScalar(content []byte, root *yaml.Node, key string, encoded []byte) ([]byte, error) {
	parts := strings.Split(key, ".")
	parent := root
	missing := len(parts)
	for index, part := range parts {
		if parent.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("configuration parent for %s is not a YAML mapping", key)
		}
		child := configNodeEntry(parent, part)
		if child == nil {
			missing = index
			break
		}
		if index == len(parts)-1 {
			return nil, fmt.Errorf("configuration key %s unexpectedly exists", key)
		}
		parent = child
	}
	if missing == len(parts) {
		return nil, fmt.Errorf("configuration key %s already exists", key)
	}
	indent := missing * 2
	if len(parent.Content) >= 2 && parent.Content[0].Column > 0 {
		indent = parent.Content[0].Column - 1
	}
	var block strings.Builder
	for index := missing; index < len(parts); index++ {
		block.WriteString(strings.Repeat(" ", indent))
		block.WriteString(parts[index])
		if index == len(parts)-1 {
			block.WriteString(": ")
			block.Write(encoded)
			block.WriteByte('\n')
			break
		}
		block.WriteString(":\n")
		indent += 2
	}
	if len(parent.Content) == 0 && parent.Line > 0 {
		start, end, err := configLineBounds(content, parent.Line)
		if err != nil {
			return nil, err
		}
		line := content[start:end]
		column := parent.Column - 1
		if column >= 0 && column < len(line) && line[column] == '{' {
			closeOffset := bytes.IndexByte(line[column+1:], '}')
			if closeOffset >= 0 && bytes.Equal(bytes.TrimSpace(line[column:column+closeOffset+2]), []byte("{}")) {
				braceEnd := column + closeOffset + 2
				prefix := content[:start+column]
				suffix := line[braceEnd:]
				updated := append([]byte(nil), prefix...)
				updated = append(updated, suffix...)
				updated = append(updated, '\n')
				updated = append(updated, block.String()...)
				tailStart := end
				if tailStart < len(content) && content[tailStart] == '\n' {
					tailStart++
				}
				updated = append(updated, content[tailStart:]...)
				return updated, nil
			}
		}
	}
	lastLine := configNodeLastLine(parent)
	if lastLine == 0 {
		lastLine = 1
	}
	_, lineEnd, err := configLineBounds(content, lastLine)
	if err != nil {
		return nil, err
	}
	insertAt := lineEnd
	if insertAt < len(content) {
		insertAt++
	} else if insertAt > 0 && content[insertAt-1] != '\n' {
		blockText := block.String()
		updated := make([]byte, 0, len(content)+len(blockText)+1)
		updated = append(updated, content[:insertAt]...)
		updated = append(updated, '\n')
		updated = append(updated, blockText...)
		updated = append(updated, content[insertAt:]...)
		return updated, nil
	}
	updated := make([]byte, 0, len(content)+block.Len())
	updated = append(updated, content[:insertAt]...)
	updated = append(updated, block.String()...)
	updated = append(updated, content[insertAt:]...)
	return updated, nil
}

type yamlPathValue struct {
	key   string
	value string
}

func setYAMLPathBytes(content []byte, key, value string) ([]byte, error) {
	encodedValue, err := yaml.Marshal(value)
	if err != nil {
		return nil, err
	}
	encoded := bytes.TrimSuffix(encodedValue, []byte("\n"))
	if bytes.Contains(encoded, []byte("\n")) {
		return nil, fmt.Errorf("configuration value for %s must be a single-line scalar", key)
	}
	doc := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if len(content) > 0 {
		if err := yaml.Unmarshal(content, doc); err != nil {
			return nil, fmt.Errorf("parse YAML source: %w", err)
		}
		if len(doc.Content) == 0 {
			doc.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
		}
		if doc.Content[0].Kind != yaml.MappingNode {
			return nil, fmt.Errorf("YAML source root must be a mapping")
		}
	}
	root := doc.Content[0]
	if node := findConfigNode(root, key); node != nil {
		return patchYAMLScalar(content, node, encoded)
	}
	return appendYAMLScalar(content, root, key, encoded)
}

func removeYAMLPathBytes(content []byte, key string) ([]byte, bool, error) {
	if len(content) == 0 {
		return content, false, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(content, &doc); err != nil {
		return nil, false, fmt.Errorf("parse YAML source: %w", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, false, fmt.Errorf("YAML source root must be a mapping")
	}
	parts := strings.Split(key, ".")
	parent := doc.Content[0]
	for _, part := range parts[:len(parts)-1] {
		parent = configNodeEntry(parent, part)
		if parent == nil {
			return content, false, nil
		}
	}
	if parent.Kind != yaml.MappingNode {
		return nil, false, fmt.Errorf("configuration parent for %s is not a YAML mapping", key)
	}
	if parent.Style&yaml.FlowStyle != 0 {
		return nil, false, fmt.Errorf("configuration parent for %s is an inline mapping that cannot be safely edited", key)
	}
	for index := 0; index+1 < len(parent.Content); index += 2 {
		keyNode, valueNode := parent.Content[index], parent.Content[index+1]
		if keyNode.Value != parts[len(parts)-1] {
			continue
		}
		if keyNode.Line == 0 || valueNode.Line == 0 || keyNode.Line != valueNode.Line && valueNode.Column <= keyNode.Column {
			return nil, false, fmt.Errorf("configuration key %s uses an inline mapping that cannot be safely edited", key)
		}
		start, _, err := configLineBounds(content, keyNode.Line)
		if err != nil {
			return nil, false, err
		}
		endLine := configNodeLastLine(valueNode)
		_, end, err := configLineBounds(content, endLine)
		if err != nil {
			return nil, false, err
		}
		if end < len(content) {
			end++
		}
		updated := make([]byte, 0, len(content)-(end-start))
		updated = append(updated, content[:start]...)
		updated = append(updated, content[end:]...)
		return updated, true, nil
	}
	return content, false, nil
}

func writeYAMLPathUpdates(path string, updates []yamlPathValue, removals []string) error {
	content, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if info, statErr := os.Lstat(path); statErr == nil {
		if !info.Mode().IsRegular() && (info.Mode()&os.ModeSymlink == 0 || !isAppOwnedConfigFile(path)) {
			return fmt.Errorf("configuration source %s is not a regular file", path)
		}
		mode := info.Mode()
		modeKnown := true
		if info.Mode()&os.ModeSymlink != 0 {
			if targetInfo, targetErr := os.Stat(path); targetErr == nil {
				mode = targetInfo.Mode()
			} else if os.IsNotExist(targetErr) {
				modeKnown = false
			} else {
				return fmt.Errorf("inspect configuration target %s: %w", path, targetErr)
			}
		}
		if modeKnown && mode.Perm()&0o222 == 0 {
			return fmt.Errorf("configuration source %s is read-only", path)
		}
	} else if !os.IsNotExist(statErr) {
		return statErr
	}
	content, changed, err := applyYAMLPathUpdates(content, updates, removals)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	return atomicPrivateWrite(path, content)
}

func applyYAMLPathUpdates(content []byte, updates []yamlPathValue, removals []string) ([]byte, bool, error) {
	changed := false
	var err error
	for _, update := range updates {
		content, err = setYAMLPathBytes(content, update.key, update.value)
		if err != nil {
			return nil, false, fmt.Errorf("update %s: %w", update.key, err)
		}
		changed = true
	}
	for _, key := range removals {
		var removed bool
		content, removed, err = removeYAMLPathBytes(content, key)
		if err != nil {
			return nil, false, fmt.Errorf("remove %s: %w", key, err)
		}
		changed = changed || removed
	}
	return content, changed, nil
}

// SetConfigValue updates one scalar in the file that currently supplies it.
func SetConfigValue(configDir, key string, value any) error {
	mu.Lock()
	defer mu.Unlock()
	if current == nil || configPath == "" {
		return fmt.Errorf("no configuration loaded")
	}
	path := configPath
	if location, ok := current.sourceLocations[key]; ok && location.file != "" {
		path = location.file
	}
	relativeDir, relativeErr := filepath.Rel(filepath.Clean(configDir), filepath.Clean(filepath.Dir(path)))
	if relativeErr != nil || relativeDir == ".." || strings.HasPrefix(relativeDir, ".."+string(os.PathSeparator)) || filepath.IsAbs(relativeDir) {
		return fmt.Errorf("configuration source %s is outside %s", path, configDir)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read configuration source %s: %w", path, err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect configuration source %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 && !isAppOwnedConfigFile(path) {
		return fmt.Errorf("configuration source %s is a read-only symlink", path)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		info, err = os.Stat(path)
		if err != nil {
			return fmt.Errorf("inspect configuration source target %s: %w", path, err)
		}
	}
	if info.Mode().Perm()&0o222 == 0 {
		return fmt.Errorf("configuration source %s is read-only", path)
	}
	doc := yaml.Node{Kind: yaml.DocumentNode}
	if err := yaml.Unmarshal(content, &doc); err != nil {
		return fmt.Errorf("parse configuration source %s: %w", path, err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("configuration source %s root must be a mapping", path)
	}
	encodedValue, err := yaml.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode configuration value for %s: %w", key, err)
	}
	var scalar yaml.Node
	if err := yaml.Unmarshal(encodedValue, &scalar); err != nil || len(scalar.Content) != 1 || scalar.Content[0].Kind != yaml.ScalarNode {
		return fmt.Errorf("configuration value for %s must be a YAML scalar", key)
	}
	encoded := bytes.TrimSuffix(encodedValue, []byte("\n"))
	if bytes.Contains(encoded, []byte("\n")) {
		return fmt.Errorf("configuration value for %s must be a single-line scalar", key)
	}
	var updated []byte
	if node := findConfigNode(doc.Content[0], key); node != nil {
		updated, err = patchYAMLScalar(content, node, encoded)
	} else {
		updated, err = appendYAMLScalar(content, doc.Content[0], key, encoded)
	}
	if err != nil {
		return fmt.Errorf("update configuration source %s: %w", path, err)
	}
	return atomicPrivateWrite(path, updated)
}

// SetBooleanConfigValue updates one boolean in its supplying configuration file.
func SetBooleanConfigValue(configDir, key string, value bool) error {
	return SetConfigValue(configDir, key, value)
}

func SaveGeneratedOperatorToken() error {
	mu.RLock()
	defer mu.RUnlock()
	if current == nil || configPath == "" {
		return fmt.Errorf("no configuration loaded")
	}
	return saveGeneratedSecrets(current, filepath.Join(filepath.Dir(configPath), "secrets.yml"), true, false)
}

func SaveGeneratedEncryptionKey() error {
	mu.RLock()
	defer mu.RUnlock()
	if current == nil || configPath == "" {
		return fmt.Errorf("no configuration loaded")
	}
	return saveGeneratedSecrets(current, filepath.Join(filepath.Dir(configPath), "secrets.yml"), false, true)
}

// StageEncryptionKeyRotation writes the replacement key to the inactive
// secrets file. The caller activates it only after database re-encryption and
// the wrapped previous key have committed.
func StageEncryptionKeyRotation(key, version string) error {
	mu.RLock()
	defer mu.RUnlock()
	if configPath == "" || key == "" || version == "" {
		return fmt.Errorf("configuration path, encryption key, and version are required")
	}
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	stagedPath := secretPath + ".new"
	if info, err := os.Lstat(secretPath); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("secrets file %s is not a regular file", secretPath)
		}
		if info.Mode().Perm()&0o222 == 0 {
			return fmt.Errorf("secrets file %s is read-only", secretPath)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if info, err := os.Lstat(stagedPath); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("staged secrets file %s is not a regular file", stagedPath)
		}
		if info.Mode().Perm()&0o222 == 0 {
			return fmt.Errorf("staged secrets file %s is read-only", stagedPath)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	content, err := os.ReadFile(stagedPath)
	if os.IsNotExist(err) {
		content, err = os.ReadFile(secretPath)
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	updates := []yamlPathValue{
		{key: "server.security.encryption_key", value: key},
		{key: "server.security.encryption_key_version", value: version},
	}
	if current != nil && current.Backup.Encryption.Password != "" {
		updates = append(updates, yamlPathValue{key: "backup.encryption.password", value: current.Backup.Encryption.Password})
	}
	if current != nil && len(current.Server.SSL.LetsEncrypt.DNSCredentials.Values) > 0 {
		names := make([]string, 0, len(current.Server.SSL.LetsEncrypt.DNSCredentials.Values))
		for name := range current.Server.SSL.LetsEncrypt.DNSCredentials.Values {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			updates = append(updates, yamlPathValue{
				key:   "server.ssl.letsencrypt.dns_credentials." + name,
				value: current.Server.SSL.LetsEncrypt.DNSCredentials.Values[name],
			})
		}
	}
	updated, _, err := applyYAMLPathUpdates(content, updates, nil)
	if err != nil {
		return fmt.Errorf("update staged encryption key: %w", err)
	}
	return atomicPrivateWrite(stagedPath, updated)
}

// ActivateStagedEncryptionKey atomically replaces secrets.yml with the staged
// rotation file after its database prerequisites have committed.
func ActivateStagedEncryptionKey() error {
	mu.RLock()
	defer mu.RUnlock()
	if configPath == "" {
		return fmt.Errorf("no configuration loaded")
	}
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	stagedPath := secretPath + ".new"
	if info, err := os.Lstat(secretPath); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("secrets file %s is not a regular file", secretPath)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if info, err := os.Lstat(stagedPath); err != nil {
		return fmt.Errorf("inspect staged secrets file %s: %w", stagedPath, err)
	} else if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("staged secrets file %s must be a private regular file", stagedPath)
	}
	if err := os.Rename(stagedPath, secretPath); err != nil {
		return fmt.Errorf("activate staged secrets file: %w", err)
	}
	dir, err := os.Open(filepath.Dir(secretPath))
	if err != nil {
		return err
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil {
		return fmt.Errorf("sync secrets directory: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close secrets directory: %w", closeErr)
	}
	return nil
}

// LoadStagedEncryptionKey reads the inactive key used to resume an interrupted
// encryption-key rotation. The key is returned only to the caller and is
// never included in an error message.
func LoadStagedEncryptionKey() (string, string, bool, error) {
	mu.RLock()
	defer mu.RUnlock()
	if configPath == "" {
		return "", "", false, fmt.Errorf("no configuration loaded")
	}
	path := filepath.Join(filepath.Dir(configPath), "secrets.yml.new")
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return "", "", false, fmt.Errorf("staged secrets file %s must be a private regular file", path)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return "", "", false, err
	}
	doc := &yaml.Node{}
	if err := yaml.Unmarshal(content, doc); err != nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return "", "", false, fmt.Errorf("parse staged secrets file %s", path)
	}
	keyNode := findConfigNode(doc.Content[0], "server.security.encryption_key")
	versionNode := findConfigNode(doc.Content[0], "server.security.encryption_key_version")
	if keyNode == nil || versionNode == nil || keyNode.Kind != yaml.ScalarNode || versionNode.Kind != yaml.ScalarNode || keyNode.Value == "" || versionNode.Value == "" {
		return "", "", false, fmt.Errorf("staged secrets file %s has no complete encryption key", path)
	}
	return keyNode.Value, versionNode.Value, true, nil
}

// SaveGeneratedRuntimeSecrets persists generated metrics and webhook secrets.
func SaveGeneratedRuntimeSecrets() error {
	mu.RLock()
	defer mu.RUnlock()
	if current == nil || configPath == "" {
		return fmt.Errorf("no configuration loaded")
	}
	return saveGeneratedSecrets(current, filepath.Join(filepath.Dir(configPath), "secrets.yml"), false, false)
}

// reloadConfigFromFile re-reads configuration from the previously loaded path.
func reloadConfigFromFile() error {
	mu.Lock()
	defer mu.Unlock()
	if configPath == "" {
		return fmt.Errorf("no configuration path set")
	}

	data, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("failed to read config file: %w", err)
	}

	cfg, err := parseMergedConfig(configPath, data)
	if err != nil {
		return fmt.Errorf("failed to parse config file: %w", err)
	}
	if err := validateOperatorSecurityConfig(cfg); err != nil {
		return configValidationError(configPath, err)
	}

	validateConfig(cfg)
	current = cfg
	return nil
}

// validateOperatorSecurityConfig rejects security-sensitive settings whose
// invalid values must leave the currently active configuration untouched.
func validateOperatorSecurityConfig(cfg *AppConfig) error {
	if len(cfg.GeoIP.ContentRestrictions) > 0 {
		return fmt.Errorf("geoip.content_restrictions requires public content entities declared in IDEA.md; this project has none")
	}
	blocked, err := NormalizeBlockedIPs(cfg.Server.Security.BlockedIPs)
	if err != nil {
		return err
	}
	cfg.Server.Security.BlockedIPs = blocked
	seen := map[string]bool{"firehol_level1": true}
	for _, source := range cfg.Server.Security.Blocklists.ExtraSources {
		id := strings.TrimSpace(source.ID)
		if id == "" || !regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`).MatchString(id) || seen[id] {
			return fmt.Errorf("security.blocklists.extra_sources has invalid or duplicate id %q", source.ID)
		}
		seen[id] = true
		if source.Type != "ip" && source.Type != "domain" {
			return fmt.Errorf("security.blocklists.extra_sources[%s].type must be ip or domain", id)
		}
		format := source.Format
		if format == "" {
			format = "auto"
		}
		if format != "auto" && format != "plain" && format != "cidr" && format != "hosts" {
			return fmt.Errorf("security.blocklists.extra_sources[%s].format must be auto, plain, cidr, or hosts", id)
		}
		if (format == "cidr" || format == "hosts") && source.Type != "ip" {
			return fmt.Errorf("security.blocklists.extra_sources[%s].format %s requires type ip", id, format)
		}
		parsed, parseErr := url.Parse(source.URL)
		if parseErr != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return fmt.Errorf("security.blocklists.extra_sources[%s].url must be an https URL", id)
		}
	}
	return nil
}

func validOperatorToken(token string) bool {
	if len(token) != len("adm_")+32 || !strings.HasPrefix(token, "adm_") {
		return false
	}
	for _, char := range token[len("adm_"):] {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') {
			return false
		}
	}
	return true
}

// IsValidOperatorToken reports whether a configured operator token has the required format.
func IsValidOperatorToken(token string) bool { return validOperatorToken(token) }

// HealthDegradedReasons returns public-safe credential health identifiers.
func HealthDegradedReasons() []string {
	if secretsUnreadable.Load() {
		return []string{"secrets_unreadable"}
	}
	cfg := getCurrentConfig()
	if cfg == nil || cfg.Server.Token == "" || validOperatorToken(cfg.Server.Token) {
		return nil
	}
	return []string{"server_token_invalid"}
}

// SecretsUnreadable reports whether startup has no parseable secrets file.
func SecretsUnreadable() bool { return secretsUnreadable.Load() }

// ValidateContactCaptcha checks that the selected public-form provider has
// the credentials it needs. The keys are ignored for the self-hosted mode.
func ValidateContactCaptcha(cfg ContactPageConfig) error {
	provider := strings.ToLower(strings.TrimSpace(cfg.Captcha))
	switch provider {
	case "", "simple":
		return nil
	case "recaptcha", "hcaptcha":
		if strings.TrimSpace(cfg.CaptchaSiteKey) == "" {
			return fmt.Errorf("server.pages.contact.captcha_site_key is required when server.pages.contact.captcha is %q", provider)
		}
		if strings.TrimSpace(cfg.CaptchaSecretKey) == "" {
			return fmt.Errorf("server.pages.contact.captcha_secret_key is required when server.pages.contact.captcha is %q", provider)
		}
		return nil
	default:
		return fmt.Errorf("server.pages.contact.captcha must be simple, recaptcha, or hcaptcha (got %q)", cfg.Captcha)
	}
}

// NormalizeBlockedIPs canonicalizes permanent operator blocks and skips
// malformed entries with warnings so a bad entry cannot reject the full config.
func NormalizeBlockedIPs(entries []BlockedIPEntry) ([]BlockedIPEntry, error) {
	result := make([]BlockedIPEntry, 0, len(entries))
	for index, entry := range entries {
		value, err := normalizeSecurityCIDR(entry.CIDR)
		if err != nil {
			warnConfigEntrySkipped(fmt.Sprintf("server.security.blocked_ips.%d.cidr", index), err.Error())
			continue
		}
		entry.CIDR = value
		entry.Reason = strings.TrimSpace(entry.Reason)
		result = append(result, entry)
	}
	return result, nil
}

func prefixLength(mask net.IPMask) int {
	oneBits, _ := mask.Size()
	return oneBits
}

// saveConfig persists credentials and generated secrets without reserializing
// server.yml. Operator settings are written through SetConfigValue.
func saveConfig(cfg *AppConfig, path string) error {
	if _, err := normalizeDNSCredentials(cfg); err != nil {
		return err
	}
	if _, err := normalizeBackupEncryptionPassword(cfg); err != nil {
		return err
	}
	if err := ensureConfigDirectory(filepath.Dir(path)); err != nil {
		return fmt.Errorf("prepare config directory: %w", err)
	}
	if err := persistConfigSecrets(cfg, path); err != nil {
		return err
	}
	return saveGeneratedSecrets(cfg, filepath.Join(filepath.Dir(path), "secrets.yml"), true, true)
}

func persistConfigSecrets(cfg *AppConfig, path string) error {
	for _, item := range []struct {
		name string
		fn   func(*AppConfig, string) error
	}{
		{"SMTP credential", persistSMTPPasswordSecret},
		{"database credential", persistDatabaseTokenSecret},
		{"cache credential", persistCachePasswordSecret},
		{"connection credentials", persistConnectionURLSecrets},
		{"DNS credentials", persistDNSCredentialSecrets},
		{"backup encryption password", persistBackupEncryptionPasswordSecret},
		{"Loki credentials", persistLokiCredentialSecrets},
	} {
		if err := item.fn(cfg, path); err != nil {
			return fmt.Errorf("persist %s: %w", item.name, err)
		}
	}
	return nil
}

func saveInitialConfig(cfg *AppConfig, path string) error {
	if _, err := normalizeDNSCredentials(cfg); err != nil {
		return err
	}
	if _, err := normalizeBackupEncryptionPassword(cfg); err != nil {
		return err
	}
	if err := ensureConfigDirectory(filepath.Dir(path)); err != nil {
		return fmt.Errorf("prepare config directory: %w", err)
	}
	if err := persistConfigSecrets(cfg, path); err != nil {
		return err
	}
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	setInitial := func(path string, value any) error {
		encoded, err := yaml.Marshal(value)
		if err != nil {
			return err
		}
		var doc yaml.Node
		if err := yaml.Unmarshal(encoded, &doc); err != nil || len(doc.Content) != 1 {
			return fmt.Errorf("encode initial configuration value %s", path)
		}
		setConfigNode(root, path, doc.Content[0])
		return nil
	}
	setWhenPresent := func(variable, path string, value any) error {
		if strings.TrimSpace(os.Getenv(variable)) == "" {
			return nil
		}
		return setInitial(path, value)
	}
	seeds := []struct {
		variable string
		path     string
		value    any
	}{
		{"APPLICATION_NAME", "server.branding.title", cfg.Server.Branding.Title},
		{"APPLICATION_TAGLINE", "server.branding.tagline", cfg.Server.Branding.Tagline},
		{"I2P_ENABLED", "server.i2p.enabled", cfg.Server.I2P.Enabled},
		{"DATABASE_URL", "server.database.url", cfg.Server.Database.URL},
		{"DB_TYPE", "server.database.driver", cfg.Server.Database.Driver},
		{"DATABASE_DRIVER", "server.database.driver", cfg.Server.Database.Driver},
		{"DB_HOST", "server.database.url", cfg.Server.Database.URL},
		{"CACHE_URL", "cache.url", cfg.Cache.URL},
		{"CACHE_TYPE", "cache.type", cfg.Cache.Type},
		{"CACHE_HOST", "cache.host", cfg.Cache.Host},
		{"CACHE_PORT", "cache.port", cfg.Cache.Port},
		{"CACHE_DB", "cache.db", cfg.Cache.DB},
		{"CACHE_USER", "cache.username", cfg.Cache.Username},
		{"SMTP_HOST", "notify.email.smtp_host", cfg.Notify.Email.SMTP.Host},
		{"SMTP_USERNAME", "notify.email.smtp_username", cfg.Notify.Email.SMTP.Username},
		{"SMTP_PORT", "notify.email.smtp_port", cfg.Notify.Email.SMTP.Port},
		{"SMTP_TLS", "notify.email.smtp_tls", cfg.Notify.Email.SMTP.TLS},
		{"SMTP_FROM_NAME", "notify.email.from_name", cfg.Notify.Email.From.Name},
		{"SMTP_FROM_EMAIL", "notify.email.from_email", cfg.Notify.Email.From.Email},
	}
	for _, seed := range seeds {
		if err := setWhenPresent(seed.variable, seed.path, seed.value); err != nil {
			return fmt.Errorf("encode init-only setting %s: %w", seed.variable, err)
		}
	}
	if strings.TrimSpace(os.Getenv("DATABASE_URL")) == "" && strings.TrimSpace(os.Getenv("DB_HOST")) != "" {
		if err := setInitial("server.database.driver", cfg.Server.Database.Driver); err != nil {
			return fmt.Errorf("encode init-only database driver: %w", err)
		}
	}
	if strings.TrimSpace(os.Getenv("CACHE_URL")) == "" && strings.TrimSpace(os.Getenv("CACHE_HOST")) != "" {
		if err := setInitial("cache.type", cfg.Cache.Type); err != nil {
			return fmt.Errorf("encode init-only cache type: %w", err)
		}
	}
	stripSecretConfigNodes(root, "")
	doc := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}}
	encoded, err := yaml.Marshal(doc)
	if err != nil {
		return fmt.Errorf("encode initial configuration: %w", err)
	}
	content := "# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.\n"
	if len(root.Content) == 0 {
		content += "{}\n"
	} else {
		content += string(encoded)
	}
	return atomicPrivateWrite(path, []byte(content))
}

func persistDatabaseTokenSecret(cfg *AppConfig, configFile string) error {
	return persistConfigSecret(filepath.Join(filepath.Dir(configFile), "secrets.yml"), "server.database.token", cfg.Server.Database.Token)
}

func persistCachePasswordSecret(cfg *AppConfig, configFile string) error {
	return persistConfigSecret(filepath.Join(filepath.Dir(configFile), "secrets.yml"), "cache.password", cfg.Cache.Password)
}

func persistBackupEncryptionPasswordSecret(cfg *AppConfig, configFile string) error {
	return persistConfigSecret(filepath.Join(filepath.Dir(configFile), "secrets.yml"), "backup.encryption.password", cfg.Backup.Encryption.Password)
}

func persistConfigSecret(secretPath, key, value string) error {
	if value == "" {
		return nil
	}
	return writeYAMLPathUpdates(secretPath, []yamlPathValue{{key: key, value: value}}, nil)
}

func saveGeneratedSecrets(cfg *AppConfig, path string, saveToken, saveEncryptionKey bool) error {
	updates := make([]yamlPathValue, 0, 40)
	if saveToken && cfg.Server.Token != "" {
		updates = append(updates, yamlPathValue{key: "server.token", value: cfg.Server.Token})
	}
	if saveEncryptionKey && cfg.Server.Security.EncryptionKey != "" {
		version := cfg.Server.Security.EncryptionKeyVersion
		if version == "" {
			version = "1"
		}
		updates = append(updates,
			yamlPathValue{key: "server.security.encryption_key", value: cfg.Server.Security.EncryptionKey},
			yamlPathValue{key: "server.security.encryption_key_version", value: version},
		)
	}
	metricTokens := []yamlPathValue{
		{key: "server.metrics.auth.tokens.prometheus", value: cfg.Server.Metrics.Auth.Tokens.Prometheus},
		{key: "server.metrics.auth.tokens.grafana", value: cfg.Server.Metrics.Auth.Tokens.Grafana},
		{key: "server.metrics.auth.tokens.loki", value: cfg.Server.Metrics.Auth.Tokens.Loki},
	}
	for _, token := range metricTokens {
		if token.value != "" {
			updates = append(updates, token)
		}
	}
	roles := []struct {
		name     string
		webhooks WebhooksConfig
	}{
		{name: "admin", webhooks: cfg.Server.Contact.Admin.Webhooks},
		{name: "security", webhooks: cfg.Server.Contact.Security.Webhooks},
		{name: "abuse", webhooks: cfg.Server.Contact.Abuse.Webhooks},
		{name: "general", webhooks: cfg.Server.Contact.General.Webhooks},
	}
	for _, role := range roles {
		fields := []yamlPathValue{
			{key: "telegram", value: role.webhooks.Telegram},
			{key: "telegram_secret", value: role.webhooks.TelegramSecret},
			{key: "discord", value: role.webhooks.Discord},
			{key: "discord_secret", value: role.webhooks.DiscordSecret},
			{key: "slack", value: role.webhooks.Slack},
			{key: "slack_secret", value: role.webhooks.SlackSecret},
			{key: "mattermost", value: role.webhooks.Mattermost},
			{key: "mattermost_secret", value: role.webhooks.MattermostSecret},
			{key: "pushover", value: role.webhooks.Pushover},
			{key: "pushover_secret", value: role.webhooks.PushoverSecret},
			{key: "gotify", value: role.webhooks.Gotify},
			{key: "gotify_secret", value: role.webhooks.GotifySecret},
			{key: "generic", value: role.webhooks.Generic},
			{key: "generic_secret", value: role.webhooks.GenericSecret},
		}
		customNames := make([]string, 0, len(role.webhooks.Custom))
		for name := range role.webhooks.Custom {
			customNames = append(customNames, name)
		}
		sort.Strings(customNames)
		for _, name := range customNames {
			custom := role.webhooks.Custom[name]
			fields = append(fields,
				yamlPathValue{key: name, value: custom.URL},
				yamlPathValue{key: name + "_secret", value: custom.Secret},
			)
		}
		for _, field := range fields {
			if field.value != "" {
				updates = append(updates, yamlPathValue{
					key:   "server.contact." + role.name + ".webhooks." + field.key,
					value: field.value,
				})
			}
		}
	}
	return writeYAMLPathUpdates(path, updates, nil)
}

func removeGeneratedSecretValues(content string, original []byte) (string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil {
		return "", err
	}
	if len(doc.Content) == 0 {
		return content, nil
	}
	stripSecretConfigNodes(doc.Content[0], "")
	if len(original) > 0 {
		var oldDoc yaml.Node
		if err := yaml.Unmarshal(original, &oldDoc); err != nil {
			return "", fmt.Errorf("parse existing server config before save: %w", err)
		}
		if len(oldDoc.Content) > 0 {
			restorePrimarySecretConfigNodes(doc.Content[0], oldDoc.Content[0], "")
		}
	}
	encoded, err := yaml.Marshal(&doc)
	return string(encoded), err
}

func findConfigNode(root *yaml.Node, path string) *yaml.Node {
	current := root
	for _, part := range strings.Split(path, ".") {
		if current == nil || current.Kind != yaml.MappingNode {
			return nil
		}
		var next *yaml.Node
		for index := 0; index+1 < len(current.Content); index += 2 {
			if current.Content[index].Value == part {
				next = current.Content[index+1]
				break
			}
		}
		current = next
	}
	return current
}

func setConfigNode(root *yaml.Node, path string, value *yaml.Node) {
	parts := strings.Split(path, ".")
	current := root
	for _, part := range parts[:len(parts)-1] {
		next := findConfigNode(current, part)
		if next == nil {
			next = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			current.Content = append(current.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: part}, next)
		}
		current = next
	}
	key := parts[len(parts)-1]
	for index := 0; index+1 < len(current.Content); index += 2 {
		if current.Content[index].Value == key {
			current.Content[index+1] = value
			return
		}
	}
	current.Content = append(current.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func isSecretConfigKey(path string) bool {
	path = strings.ReplaceAll(path, "[]", "")
	if path == "server.ssl.dns01.credentials_encrypted" || path == "server.ssl.letsencrypt.credentials_encrypted" {
		return true
	}
	if path == "server.token" || path == "server.security.encryption_key" || path == "server.security.encryption_key_version" ||
		path == "notify.email.smtp_password" || path == "server.notifications.email.smtp.password" || path == "cache.password" ||
		path == "server.database.password" || path == "server.database.token" || path == "server.pages.contact.captcha_secret_key" ||
		path == "server.ssl.letsencrypt.dns_credentials" || path == "data.cve.api_key" || path == "backup.encryption.password" ||
		path == "server.backup.encryption_password" || path == "server.backup.encryption.password" || path == "server.backup.encryption.encryption_password" ||
		path == "server.logs.remote.loki.auth.bearer_token" || path == "server.logs.remote.loki.auth.username" || path == "server.logs.remote.loki.auth.password" {
		return true
	}
	if strings.HasPrefix(path, "server.metrics.auth.tokens.") || path == "server.metrics.auth.tokens" {
		return true
	}
	if strings.Contains(path, ".webhooks.") {
		return true
	}
	return strings.Contains(path, ".providers.") && (strings.HasSuffix(path, ".bind_password") || strings.HasSuffix(path, ".client_secret"))
}

func isSecretConfigValue(path string, value *yaml.Node) bool {
	if isSecretConfigKey(path) {
		return true
	}
	if path != "server.database.url" && path != "cache.url" {
		return false
	}
	return connectionURLHasCredential(path, value.Value)
}

func connectionURLHasCredential(path, raw string) bool {
	if raw == "" {
		return false
	}
	if parsed, err := url.Parse(raw); err == nil {
		if parsed.User != nil {
			if password, ok := parsed.User.Password(); ok && password != "" {
				return true
			}
			if parsed.User.Username() != "" {
				return true
			}
		}
		for key, values := range parsed.Query() {
			switch strings.ToLower(key) {
			case "password", "pwd", "token", "authtoken":
				for _, value := range values {
					if value != "" {
						return true
					}
				}
			}
		}
		return false
	}
	// Malformed URLs still need secret placement when their raw form contains
	// a password-shaped userinfo or a credential query parameter.
	if schemeEnd := strings.Index(raw, "://"); schemeEnd >= 0 {
		rest := raw[schemeEnd+3:]
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			userinfo := rest[:at]
			if colon := strings.IndexByte(userinfo, ':'); colon >= 0 && colon+1 < len(userinfo) || colon < 0 && userinfo != "" {
				return true
			}
		}
	}
	if queryStart := strings.IndexByte(raw, '?'); queryStart >= 0 {
		for _, part := range strings.Split(raw[queryStart+1:], "&") {
			key, value, _ := strings.Cut(part, "=")
			switch strings.ToLower(key) {
			case "password", "pwd", "token", "authtoken":
				if value != "" {
					return true
				}
			}
		}
	}
	return false
}

func RedactConnectionURL(raw string) string {
	if raw == "" {
		return ""
	}
	if parsed, err := url.Parse(raw); err == nil {
		if parsed.User != nil {
			username := parsed.User.Username()
			parsed.User = url.UserPassword(username, "********")
		}
		query := parsed.Query()
		for key := range query {
			switch strings.ToLower(key) {
			case "password", "pwd", "token", "authtoken":
				query[key] = []string{"********"}
			}
		}
		parsed.RawQuery = query.Encode()
		return parsed.String()
	}
	return "********"
}

func persistDNSCredentialSecrets(cfg *AppConfig, configFile string) error {
	secretPath := filepath.Join(filepath.Dir(configFile), "secrets.yml")
	credentials := cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values
	content, err := os.ReadFile(secretPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	updates := make([]yamlPathValue, 0, len(credentials))
	removals := make([]string, 0)
	if len(credentials) == 0 {
		removals = append(removals, "server.ssl.letsencrypt.dns_credentials")
	} else {
		var doc yaml.Node
		if len(content) > 0 {
			if err := yaml.Unmarshal(content, &doc); err != nil {
				return fmt.Errorf("parse existing secrets file: %w", err)
			}
		}
		var existing *yaml.Node
		if len(doc.Content) > 0 {
			if doc.Content[0].Kind != yaml.MappingNode {
				return fmt.Errorf("existing secrets file root must be a mapping")
			}
			existing = findConfigNode(doc.Content[0], "server.ssl.letsencrypt.dns_credentials")
		}
		if existing != nil && existing.Kind == yaml.MappingNode {
			for index := 0; index+1 < len(existing.Content); index += 2 {
				name := existing.Content[index].Value
				if _, ok := credentials[name]; !ok {
					removals = append(removals, "server.ssl.letsencrypt.dns_credentials."+name)
				}
			}
		}
		names := make([]string, 0, len(credentials))
		for name := range credentials {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			updates = append(updates, yamlPathValue{
				key:   "server.ssl.letsencrypt.dns_credentials." + name,
				value: credentials[name],
			})
		}
	}
	return writeYAMLPathUpdates(secretPath, updates, removals)
}

func persistConnectionURLSecrets(cfg *AppConfig, configFile string) error {
	secretPath := filepath.Join(filepath.Dir(configFile), "secrets.yml")
	connections := []struct{ path, value string }{
		{"server.database.url", cfg.Server.Database.URL},
		{"cache.url", cfg.Cache.URL},
	}
	updates := make([]yamlPathValue, 0, len(connections))
	removals := make([]string, 0, len(connections))
	for _, connection := range connections {
		if connectionURLHasCredential(connection.path, connection.value) {
			updates = append(updates, yamlPathValue{key: connection.path, value: connection.value})
		} else {
			removals = append(removals, connection.path)
		}
	}
	return writeYAMLPathUpdates(secretPath, updates, removals)
}

func persistLokiCredentialSecrets(cfg *AppConfig, configFile string) error {
	secretPath := filepath.Join(filepath.Dir(configFile), "secrets.yml")
	auth := cfg.Server.Logging.Remote.Loki.Auth
	secrets := []struct{ key, value string }{
		{"bearer_token", auth.BearerToken}, {"username", auth.Username}, {"password", auth.Password},
	}
	updates := make([]yamlPathValue, 0, len(secrets))
	removals := make([]string, 0, len(secrets))
	for _, secret := range secrets {
		path := "server.logs.remote.loki.auth." + secret.key
		if secret.value == "" {
			removals = append(removals, path)
			continue
		}
		updates = append(updates, yamlPathValue{key: path, value: secret.value})
	}
	return writeYAMLPathUpdates(secretPath, updates, removals)
}

func persistSMTPPasswordSecret(cfg *AppConfig, configFile string) error {
	password := cfg.Notify.Email.SMTP.Password
	if password == "" {
		return nil
	}
	secretPath := filepath.Join(filepath.Dir(configFile), "secrets.yml")
	return persistConfigSecret(secretPath, "notify.email.smtp_password", password)
}

func stripSecretConfigNodes(node *yaml.Node, prefix string) {
	if node.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(node.Content); {
			key, value := node.Content[index], node.Content[index+1]
			full := key.Value
			if prefix != "" {
				full = prefix + "." + full
			}
			if isSecretConfigValue(full, value) {
				node.Content = append(node.Content[:index], node.Content[index+2:]...)
				continue
			}
			stripSecretConfigNodes(value, full)
			index += 2
		}
		return
	}
	for _, child := range node.Content {
		stripSecretConfigNodes(child, prefix)
	}
}

func restorePrimarySecretConfigNodes(target, source *yaml.Node, prefix string) {
	if source.Kind == yaml.MappingNode {
		if target.Kind != yaml.MappingNode {
			target.Kind, target.Tag, target.Content = yaml.MappingNode, "!!map", nil
		}
		for index := 0; index+1 < len(source.Content); index += 2 {
			key, value := source.Content[index], source.Content[index+1]
			full := key.Value
			if prefix != "" {
				full = prefix + "." + full
			}
			destinationIndex := -1
			for i := 0; i+1 < len(target.Content); i += 2 {
				if target.Content[i].Value == key.Value {
					destinationIndex = i + 1
					break
				}
			}
			if isSecretConfigValue(full, value) {
				if full == "server.ssl.letsencrypt.dns_credentials" || full == "server.database.url" || full == "cache.url" {
					if destinationIndex >= 0 {
						target.Content = append(target.Content[:destinationIndex-1], target.Content[destinationIndex+1:]...)
					}
					continue
				}
				if destinationIndex < 0 {
					target.Content = append(target.Content, key, value)
				} else {
					target.Content[destinationIndex] = value
				}
				continue
			}
			if destinationIndex < 0 {
				child := &yaml.Node{Kind: value.Kind, Tag: value.Tag}
				target.Content = append(target.Content, key, child)
				destinationIndex = len(target.Content) - 1
			}
			restorePrimarySecretConfigNodes(target.Content[destinationIndex], value, full)
		}
		return
	}
	if source.Kind == yaml.SequenceNode {
		if target.Kind != yaml.SequenceNode {
			target.Kind, target.Tag, target.Content = yaml.SequenceNode, "!!seq", nil
		}
		for index, value := range source.Content {
			if index >= len(target.Content) {
				target.Content = append(target.Content, &yaml.Node{Kind: value.Kind, Tag: value.Tag})
			}
			restorePrimarySecretConfigNodes(target.Content[index], value, prefix)
		}
	}
}

func normalizeDNSCredentials(cfg *AppConfig) (bool, error) {
	credentials := &cfg.Server.SSL.LetsEncrypt.DNSCredentials
	changed := false
	if credentials.Values == nil {
		credentials.Values = make(map[string]string)
	}
	if credentials.Provider != "" {
		if cfg.Server.SSL.LetsEncrypt.DNSProvider == "" {
			cfg.Server.SSL.LetsEncrypt.DNSProvider = credentials.Provider
		}
		credentials.Provider = ""
		changed = true
	}
	if credentials.ValidatedAt != "" {
		credentials.ValidatedAt = ""
		changed = true
	}
	if credentials.CredentialsEncrypted != "" {
		if cfg.Server.SSL.LetsEncrypt.DNSProvider == "" && credentials.Provider != "" {
			cfg.Server.SSL.LetsEncrypt.DNSProvider = credentials.Provider
		}
		if !validDNSProviderID(cfg.Server.SSL.LetsEncrypt.DNSProvider) {
			return false, fmt.Errorf("legacy DNS credentials require a valid DNS provider")
		}
		keyText := strings.TrimSpace(cfg.Server.Security.EncryptionKey)
		if keyText == "" {
			return false, fmt.Errorf("legacy DNS credentials require server.security.encryption_key")
		}
		key, err := base64.StdEncoding.DecodeString(keyText)
		if err != nil {
			return false, fmt.Errorf("decode server.security.encryption_key for legacy DNS credential migration: %w", err)
		}
		if !strings.HasPrefix(credentials.CredentialsEncrypted, "enc:v1:") {
			return false, fmt.Errorf("legacy DNS credentials must use enc:v1 encryption")
		}
		ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(credentials.CredentialsEncrypted, "enc:v1:"))
		if err != nil {
			return false, fmt.Errorf("decode legacy DNS credentials: %w", err)
		}
		plaintext, err := cryptoutil.DecryptWithSecret(key, ciphertext, "dns_credentials")
		if err != nil {
			return false, fmt.Errorf("decrypt legacy DNS credentials: %w", err)
		}
		var legacyValues map[string]string
		if err := json.Unmarshal(plaintext, &legacyValues); err != nil {
			return false, fmt.Errorf("parse legacy DNS credentials: %w", err)
		}
		if legacyValues == nil {
			return false, fmt.Errorf("parse legacy DNS credentials: expected a JSON object")
		}
		for name := range legacyValues {
			if _, exists := credentials.Values[name]; exists {
				return false, fmt.Errorf("legacy DNS credentials collide with existing field %s", name)
			}
			if !regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`).MatchString(name) {
				return false, fmt.Errorf("legacy DNS credential name %q is not a valid environment variable name", name)
			}
		}
		for name, value := range legacyValues {
			credentials.Values[name] = value
		}
		credentials.Provider = ""
		credentials.CredentialsEncrypted = ""
		credentials.ValidatedAt = ""
		changed = true
	}
	if len(credentials.Values) == 0 {
		return changed, nil
	}
	keyText := strings.TrimSpace(cfg.Server.Security.EncryptionKey)
	if keyText == "" {
		for _, value := range credentials.Values {
			if strings.HasPrefix(value, "enc:v1:") {
				return false, fmt.Errorf("server.security.encryption_key is required to decrypt DNS credentials")
			}
		}
		key := make([]byte, 32)
		if _, err := cryptorand.Read(key); err != nil {
			return false, fmt.Errorf("generate encryption key for DNS credentials: %w", err)
		}
		cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(key)
		keyText = cfg.Server.Security.EncryptionKey
		changed = true
	}
	key, err := base64.StdEncoding.DecodeString(keyText)
	if err != nil {
		return false, fmt.Errorf("decode server.security.encryption_key for DNS credentials: %w", err)
	}
	for name, value := range credentials.Values {
		if !regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`).MatchString(name) {
			return false, fmt.Errorf("DNS credential name %q is not a valid environment variable name", name)
		}
		if strings.HasPrefix(value, "enc:v1:") {
			continue
		}
		ciphertext, err := cryptoutil.EncryptWithSecret(key, []byte(value), "dns_credentials:"+name)
		if err != nil {
			return false, fmt.Errorf("encrypt DNS credential %s: %w", name, err)
		}
		credentials.Values[name] = "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
		changed = true
	}
	return changed, nil
}

func normalizeBackupEncryptionPassword(cfg *AppConfig) (bool, error) {
	if cfg == nil {
		return false, nil
	}
	password := &cfg.Backup.Encryption.Password
	cfg.Backup.Encryption.Enabled = *password != ""
	if *password == "" || strings.HasPrefix(*password, "enc:v1:") {
		return false, nil
	}
	keyText := strings.TrimSpace(cfg.Server.Security.EncryptionKey)
	if keyText == "" {
		key := make([]byte, 32)
		if _, err := cryptorand.Read(key); err != nil {
			return false, fmt.Errorf("generate key for backup password encryption: %w", err)
		}
		cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(key)
		if cfg.Server.Security.EncryptionKeyVersion == "" {
			cfg.Server.Security.EncryptionKeyVersion = "1"
		}
		keyText = cfg.Server.Security.EncryptionKey
	}
	key, err := base64.StdEncoding.DecodeString(keyText)
	if err != nil || len(key) != 32 {
		return false, errors.New("server.security.encryption_key is invalid for backup password encryption")
	}
	ciphertext, err := cryptoutil.EncryptWithSecret(key, []byte(*password), "backup.encryption.password")
	if err != nil {
		return false, fmt.Errorf("encrypt backup password: %w", err)
	}
	*password = "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
	return true, nil
}

// ResolveBackupEncryptionPassword returns the configured backup password in
// memory, decrypting the secrets.yml representation when necessary.
func ResolveBackupEncryptionPassword(cfg *AppConfig) (string, error) {
	if cfg == nil || cfg.Backup.Encryption.Password == "" {
		return "", nil
	}
	value := cfg.Backup.Encryption.Password
	if !strings.HasPrefix(value, "enc:v1:") {
		return value, nil
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cfg.Server.Security.EncryptionKey))
	if err != nil || len(key) != 32 {
		return "", fmt.Errorf("%w: server.security.encryption_key is invalid", ErrBackupPasswordUnreadable)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
	if err != nil {
		return "", ErrBackupPasswordUnreadable
	}
	plaintext, err := cryptoutil.DecryptWithSecret(key, ciphertext, "backup.encryption.password")
	if err != nil {
		return "", ErrBackupPasswordUnreadable
	}
	return string(plaintext), nil
}

// ReencryptBackupEncryptionPassword changes the at-rest key for a configured
// backup password without exposing its plaintext to callers.
func ReencryptBackupEncryptionPassword(value string, oldKey, newKey []byte) (string, error) {
	if value == "" {
		return "", nil
	}
	if !strings.HasPrefix(value, "enc:v1:") {
		return "", errors.New("backup encryption password is not encrypted")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
	if err != nil {
		return "", errors.New("decode encrypted backup password")
	}
	plaintext, err := cryptoutil.DecryptWithSecret(oldKey, ciphertext, "backup.encryption.password")
	if err != nil {
		return "", errors.New("decrypt backup password for key rotation")
	}
	ciphertext, err = cryptoutil.EncryptWithSecret(newKey, plaintext, "backup.encryption.password")
	if err != nil {
		return "", fmt.Errorf("re-encrypt backup password: %w", err)
	}
	return "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext), nil
}

func validDNSProviderID(provider string) bool {
	return regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`).MatchString(provider)
}

// ReencryptDNSCredentials applies a new server encryption key to each DNS
// credential while preserving the flat lego environment-variable map.
func ReencryptDNSCredentials(values map[string]string, oldKey, newKey []byte) (map[string]string, error) {
	reencrypted := make(map[string]string, len(values))
	for name, value := range values {
		if !strings.HasPrefix(value, "enc:v1:") {
			return nil, fmt.Errorf("DNS credential %s is not encrypted", name)
		}
		ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
		if err != nil {
			return nil, fmt.Errorf("decode DNS credential %s: %w", name, err)
		}
		plaintext, err := cryptoutil.DecryptWithSecret(oldKey, ciphertext, "dns_credentials:"+name)
		if err != nil {
			return nil, fmt.Errorf("decrypt DNS credential %s: %w", name, err)
		}
		ciphertext, err = cryptoutil.EncryptWithSecret(newKey, plaintext, "dns_credentials:"+name)
		if err != nil {
			return nil, fmt.Errorf("re-encrypt DNS credential %s: %w", name, err)
		}
		reencrypted[name] = "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
	}
	return reencrypted, nil
}

// DNSCredentialsFingerprint returns a stable digest of the decrypted DNS
// provider identity and values without exposing them to callers.
func DNSCredentialsFingerprint(provider, keyText string, values map[string]string) (string, error) {
	key, err := base64.StdEncoding.DecodeString(keyText)
	if err != nil {
		return "", fmt.Errorf("decode server.security.encryption_key: %w", err)
	}
	plaintextValues := make(map[string]string, len(values))
	for name, value := range values {
		if !strings.HasPrefix(value, "enc:v1:") {
			return "", fmt.Errorf("DNS credential %s is not encrypted", name)
		}
		ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
		if err != nil {
			return "", fmt.Errorf("decode DNS credential %s: %w", name, err)
		}
		plaintext, err := cryptoutil.DecryptWithSecret(key, ciphertext, "dns_credentials:"+name)
		if err != nil {
			return "", fmt.Errorf("decrypt DNS credential %s: %w", name, err)
		}
		plaintextValues[name] = string(plaintext)
	}
	encoded, err := json.Marshal(struct {
		Provider string            `json:"provider"`
		Values   map[string]string `json:"values"`
	}{provider, plaintextValues})
	if err != nil {
		return "", fmt.Errorf("encode DNS credential fingerprint: %w", err)
	}
	digest := sha256.Sum256(encoded)
	return base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

// formatAllowlist renders security.allowlist entries as an indented YAML block.
func formatAllowlist(entries []AllowlistEntry) string {
	if len(entries) == 0 {
		return "    allowlist: []\n"
	}
	var b strings.Builder
	b.WriteString("    allowlist:\n")
	for _, e := range entries {
		fmt.Fprintf(&b, "      - cidr: %q\n        description: %q\n", e.CIDR, e.Description)
	}
	return b.String()
}

func formatBlocklists(cfg BlocklistsConfig) string {
	var out strings.Builder
	fmt.Fprintf(&out, "    blocklists:\n      enabled: %t\n      extra_sources:", cfg.Enabled)
	if len(cfg.ExtraSources) == 0 {
		out.WriteString(" []\n")
		return out.String()
	}
	out.WriteByte('\n')
	for _, source := range cfg.ExtraSources {
		enabled := source.Enabled == nil || *source.Enabled
		format := source.Format
		if format == "" {
			format = "auto"
		}
		fmt.Fprintf(&out, "        - id: %q\n          type: %q\n          url: %q\n          format: %q\n          enabled: %t\n", source.ID, source.Type, source.URL, format, enabled)
	}
	return out.String()
}

func formatDNSCredentials(values map[string]string) string {
	if len(values) == 0 {
		return "        {}\n"
	}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		fmt.Fprintf(&b, "        %s: %q\n", name, values[name])
	}
	return b.String()
}

func formatBlockedIPs(entries []BlockedIPEntry) string {
	if len(entries) == 0 {
		return "    blocked_ips: []\n"
	}
	var b strings.Builder
	b.WriteString("    blocked_ips:\n")
	for _, entry := range entries {
		fmt.Fprintf(&b, "      - cidr: %q\n", entry.CIDR)
		if entry.Reason != "" {
			fmt.Fprintf(&b, "        reason: %q\n", entry.Reason)
		}
	}
	return b.String()
}

// formatTaskOverride renders a single root scheduler task override block.
func formatTaskOverride(name string, t TaskScheduleConfig) string {
	var fields strings.Builder
	if t.Schedule != "" {
		fmt.Fprintf(&fields, "    schedule: %q\n", t.Schedule)
	}
	if t.Enabled != nil {
		fmt.Fprintf(&fields, "    enabled: %t\n", *t.Enabled)
	}
	if t.RetryOnFail != nil {
		fmt.Fprintf(&fields, "    retry_on_fail: %t\n", *t.RetryOnFail)
	}
	if t.RetryDelay != "" {
		fmt.Fprintf(&fields, "    retry_delay: %q\n", t.RetryDelay)
	}
	if t.Timeout != "" {
		fmt.Fprintf(&fields, "    timeout: %q\n", t.Timeout)
	}
	if fields.Len() == 0 {
		return ""
	}
	return fmt.Sprintf("  %s:\n%s", name, fields.String())
}

func formatRootConfigSection(name string, value any) string {
	content, err := yaml.Marshal(value)
	if err != nil {
		return name + ": {}"
	}
	lines := strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")
	for index := range lines {
		lines[index] = "  " + lines[index]
	}
	return name + ":\n" + strings.Join(lines, "\n")
}

// formatScheduleTasks renders all per-task scheduler overrides under scheduler.
func formatScheduleTasks(t ScheduleTasksConfig) string {
	var b strings.Builder
	b.WriteString(formatTaskOverride("ssl_renewal", t.SSLRenewal))
	b.WriteString(formatTaskOverride("geoip_update", t.GeoIPUpdate))
	b.WriteString(formatTaskOverride("blocklist_update", t.BlocklistUpdate))
	b.WriteString(formatTaskOverride("keyserver_retry", t.KeyserverRetry))
	b.WriteString(formatTaskOverride("token_cleanup", t.TokenCleanup))
	b.WriteString(formatTaskOverride("cve_update", t.CVEUpdate))
	b.WriteString(formatTaskOverride("update_check", t.UpdateCheck))
	b.WriteString(formatTaskOverride("log_rotation", t.LogRotation))
	b.WriteString(formatTaskOverride("backup_daily", t.BackupDaily))
	b.WriteString(formatTaskOverride("backup_hourly", t.BackupHourly))
	b.WriteString(formatTaskOverride("disk_check", t.DiskCheck))
	b.WriteString(formatTaskOverride("database_check", t.DatabaseCheck))
	b.WriteString(formatTaskOverride("healthcheck_self", t.HealthcheckSelf))
	b.WriteString(formatTaskOverride("tor_health", t.TorHealth))
	b.WriteString(formatTaskOverride("public_ip_refresh", t.PublicIPRefresh))
	return strings.TrimRight(b.String(), "\n")
}

// formatLogFile renders one log-kind block containing only non-default options.
func formatLogFile(name string, l LogFileConfig, defaults LoggingDefaultsConfig) string {
	var b strings.Builder
	fmt.Fprintf(&b, "    %s:\n", name)
	if l.Filename != "" && l.Filename != name+".log" {
		fmt.Fprintf(&b, "      filename: %q\n", l.Filename)
	}
	if !l.Enabled {
		b.WriteString("      enabled: false\n")
	}
	fmt.Fprintf(&b, "      format: %q\n", l.Format)
	if l.Custom != "" && l.Custom != defaults.Custom {
		fmt.Fprintf(&b, "      custom: %q\n", l.Custom)
	}
	if l.Rotate != "" && l.Rotate != defaults.Rotate {
		fmt.Fprintf(&b, "      rotate: %q\n", l.Rotate)
	}
	if l.Keep != "" && l.Keep != defaults.Keep {
		fmt.Fprintf(&b, "      keep: %q\n", l.Keep)
	}
	return b.String()
}

// formatAuditLogFile renders the audit log block, which extends LogFileConfig
// with compression, event-category filters, and user-agent inclusion.
func formatAuditLogFile(a AuditLogFileConfig, defaults LoggingDefaultsConfig) string {
	var b strings.Builder
	b.WriteString(formatLogFile("audit", a.LogFileConfig, defaults))
	if a.Group != "" {
		fmt.Fprintf(&b, "      group: %q\n", a.Group)
	}
	fmt.Fprintf(&b, "      compress: %t\n", a.Compress)
	fmt.Fprintf(&b, "      include_user_agent: %t\n", a.IncludeUserAgent)
	b.WriteString("      events:\n")
	fmt.Fprintf(&b, "        configuration: %t\n", a.Events.Configuration)
	fmt.Fprintf(&b, "        security: %t\n", a.Events.Security)
	fmt.Fprintf(&b, "        backup: %t\n", a.Events.Backup)
	fmt.Fprintf(&b, "        server: %t\n", a.Events.Server)
	return b.String()
}

// formatLoggingFiles renders all per-file logging blocks under server.logs.
func formatLoggingFiles(l LoggingConfig) string {
	var b strings.Builder
	fmt.Fprintf(&b, "    defaults:\n      custom: %q\n      rotate: %q\n      keep: %q\n", l.Defaults.Custom, l.Defaults.Rotate, l.Defaults.Keep)
	b.WriteString(formatLogFile("access", l.Access, l.Defaults))
	b.WriteString(formatLogFile("server", l.Server, l.Defaults))
	b.WriteString(formatLogFile("error", l.Error, l.Defaults))
	b.WriteString(formatLogFile("app", l.App, l.Defaults))
	b.WriteString(formatLogFile("auth", l.Auth, l.Defaults))
	b.WriteString(formatAuditLogFile(l.Audit, l.Defaults))
	b.WriteString(formatLogFile("security", l.Security, l.Defaults))
	b.WriteString(formatLogFile("debug", l.Debug, l.Defaults))
	remote := l.Remote
	fmt.Fprintf(&b, "    remote:\n      include_debug: %t\n", remote.IncludeDebug)
	fmt.Fprintf(&b, "      loki:\n        enabled: %t\n        push_url: %q\n        tenant_id: %q\n", remote.Loki.Enabled, remote.Loki.PushURL, remote.Loki.TenantID)
	fmt.Fprintf(&b, "        auth:\n          type: %q\n", remote.Loki.Auth.Type)
	fmt.Fprintf(&b, "        labels:\n          service: %q\n          environment: %q\n", remote.Loki.Labels.Service, remote.Loki.Labels.Environment)
	fmt.Fprintf(&b, "        batch_size: %d\n        flush_interval: %q\n        queue_capacity: %d\n", remote.Loki.BatchSize, remote.Loki.FlushInterval, remote.Loki.QueueCapacity)
	fmt.Fprintf(&b, "      syslog:\n        enabled: %t\n        address: %q\n        transport: %q\n        app_name: %q\n        facility: %q\n", remote.Syslog.Enabled, remote.Syslog.Address, remote.Syslog.Transport, remote.Syslog.AppName, remote.Syslog.Facility)
	fmt.Fprintf(&b, "        tls:\n          verify_peer: %t\n          ca_file: %q\n          client_cert_file: %q\n          client_key_file: %q\n", remote.Syslog.TLS.VerifyPeer, remote.Syslog.TLS.CAFile, remote.Syslog.TLS.ClientCertFile, remote.Syslog.TLS.ClientKeyFile)
	return strings.TrimRight(b.String(), "\n")
}

// generateConfigYAML generates YAML content with comments
func generateConfigYAML(cfg *AppConfig) string {
	generated := fmt.Sprintf(`# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.

lang: "%s"

server:
  # Operator token for authenticated maintenance operations. Auto-generated
  # on first run; treat as a secret, never share or log the raw value.
  token: "%s"
  port: "%s"
  # PID checks are enabled by default; containers and Windows ignore this setting.
  pidfile: %t
  cors:
    allowed_origins: %s
    allow_credentials: %t
    max_age: %d
  fqdn: "%s"
  # URL path prefix for all routes; trusted reverse-proxy prefix headers take priority.
  baseurl: "%s"
  address: "%s"
  i18n:
    default_language: %q
    available_languages: %s
  update:
    branch: "%s"
    auto_install: %t
    defer_days: %d
    cli_min_version: "%s"

  # Local SQLite or remote libsql/Turso database connection
  database:
    driver: "%s"
    url: "%s"
    token: "%s"
    ssl_ca: "%s"
    ssl_cert: "%s"
    ssl_key: "%s"
    # Connection pool (libsql/remote mainly; SQLite uses a single writer)
    pool:
      max_open: %d
      max_idle: %d
      max_lifetime: "%s"
      max_idle_time: "%s"
    # Always-on local SQLite mirror when using the remote libSQL driver
    cache:
      path: %q
      sync_interval: %q
      max_age: %q

  metrics:
    enabled: %t
    # Root aliases /metrics and /metrics/{service}
    # (default true - Prometheus scrapers expect /metrics)
    root:
      enabled: %t
    auth:
      # true skips token checks for ALL metrics services
      # ONLY for firewalled internal networks - never on a public server
      allow_unauthenticated: %t
      # Per-service bearer tokens; missing tokens are generated into secrets.yml
      tokens:
        prometheus: "%s"
        grafana: "%s"
        loki: "%s"
    include_system: %t
    include_runtime: %t
    duration_buckets: %s
    size_buckets: %s
  # Response compression
  compression:
    enabled: %t
    level: %d
    types: %s

  # Smart FQDN/proto/baseurl learning from reverse proxy headers
  url_detection:
    learning: %t
    min_samples: %d
    sample_window: "%s"
    log_changes: %t
    live_reload: %t

  logs:
    level: "%s"
%s

  tor:
    binary: "%s"
    expose: %t
    use_network: %t
    max_circuits: %d
    startup_timeout: %d
    circuit_timeout: %d
    bootstrap_timeout: %d
    safe_logging: %t
    max_streams_per_circuit: %d
    bandwidth_rate: "%s"
    bandwidth_burst: "%s"
    max_monthly_bandwidth: "%s"
    num_intro_points: %d
    virtual_port: %d
    contact_email: "%s"

  i2p:
    # Enabled by default in containers and disabled elsewhere; explicit config overrides it.
    enabled: %t
    expose: %t
    binary: "%s"
    sam_address: "%s"
    virtual_port: %d
    inbound_length: %d
    outbound_length: %d
    inbound_quantity: %d
    outbound_quantity: %d
    signature_type: %d
    bootstrap_timeout: %d

  contact:
    admin:
      email: "%s"
      webhooks:
        telegram: "%s"
        telegram_secret: "%s"
        discord: "%s"
        discord_secret: "%s"
        slack: "%s"
        slack_secret: "%s"
        mattermost: "%s"
        mattermost_secret: "%s"
        pushover: "%s"
        pushover_secret: "%s"
        gotify: "%s"
        gotify_secret: "%s"
        generic: "%s"
        generic_secret: "%s"
    security:
      email: "%s"
      webhooks:
        telegram: "%s"
        telegram_secret: "%s"
        discord: "%s"
        discord_secret: "%s"
        slack: "%s"
        slack_secret: "%s"
        mattermost: "%s"
        mattermost_secret: "%s"
        pushover: "%s"
        pushover_secret: "%s"
        gotify: "%s"
        gotify_secret: "%s"
        generic: "%s"
        generic_secret: "%s"
    abuse:
      email: "%s"
      webhooks:
        telegram: "%s"
        telegram_secret: "%s"
        discord: "%s"
        discord_secret: "%s"
        slack: "%s"
        slack_secret: "%s"
        mattermost: "%s"
        mattermost_secret: "%s"
        pushover: "%s"
        pushover_secret: "%s"
        gotify: "%s"
        gotify_secret: "%s"
        generic: "%s"
        generic_secret: "%s"
    general:
      email: "%s"
      webhooks:
        telegram: "%s"
        telegram_secret: "%s"
        discord: "%s"
        discord_secret: "%s"
        slack: "%s"
        slack_secret: "%s"
        mattermost: "%s"
        mattermost_secret: "%s"
        pushover: "%s"
        pushover_secret: "%s"
        gotify: "%s"
        gotify_secret: "%s"
        generic: "%s"
        generic_secret: "%s"
    dpo:
      name: %q
      email: %q

  ssl:
    enabled: %t
    cert: %q
    key: %q
    min_version: %q
    letsencrypt:
      enabled: %t
      email: "%s"
      staging: %t
      challenge: "%s"
      domains: %s
      dns_provider: "%s"
      dns_credentials:
%s

  # EncryptionKey is the base64-encoded 32-byte AES-256-GCM key used to encrypt
  # sensitive at-rest data (e.g. DNS-01 credentials and the backup password), per AI.md PART 11.
  security:
    encryption_key: "%s"
    reports:
      retention_days: %d
    # Trusted IP/CIDR entries that bypass blocklist, rate limiting, and GeoIP
%s
%s
    abuse_detection:
      request_flood:
        multiplier: %d
        window: %q
        block_duration: %q
      auto_block_ip: %t
      auto_alert: %t
%s

  maintenance:
    self_healing:
      retry_interval: "%s"
      max_attempts: %d
    cleanup:
      disk_threshold: %d
      log_retention_days: %d
    notify:
      on_enter: %t
      on_exit: %t

  branding:
    title: "%s"
    tagline: "%s"
    description: "%s"
    favicon: "%s"
    logo: "%s"

  seo:
    # Separator between the branding title and tagline in page titles
    title_separator: %q
    # Meta keywords, e.g. ["ip", "geolocation", "api"]
    keywords: []
    # Author or organization name for the meta author tag
    author: "%s"
    # OpenGraph and Twitter card image URL
    og_image: "%s"
    # Twitter @handle credited on cards
    twitter_handle: "%s"
    # Site-ownership codes; invalid values are dropped, never rendered
    verification:
      # Google Search Console
      google: "%s"
      # Bing Webmaster Tools
      bing: "%s"
      # Yandex Webmaster
      yandex: "%s"
      # Baidu Webmaster
      baidu: "%s"
      # Pinterest
      pinterest: "%s"
      # Facebook domain verification
      facebook: "%s"
      # Additional tags: [{name: "...", content: "..."}]
      custom: []
    sitemap:
      # Sitemap protocol limit
      max_urls: %d
      # Include image URLs in each entry
      include_images: %t
    feed:
      max_items: %d
      title: "%s"

  cli:
    binary_download:
      dir: "%s"
      require_auth: %t

  # Debug-only diagnostics; every field here is inert unless --debug/DEBUG is also active
  debug:
    pprof: %t
    log_queries: %t
    log_cache: %t
    log_bodies: %t
    max_body_log_size: "%s"
    block_profile_rate: %d
    mutex_profile_fraction: %d
    runtime_endpoints: %t

  pages:
    contact:
      enabled: %t
      success_message: %q
      captcha: %q
      captcha_site_key: %q
      captcha_secret_key: %q
      antispam:
        honeypot: %t
        min_fill_seconds: %d
        max_age_seconds: %d
        per_ip: %d
        per_email: %d
        global: %d
        window: %q
        max_links: %d
        reject_markup: %t
        blocked_words: %s
        blocked_email_domains: %s
        blocked_link_domains: %s
        strikes: %d
        ban_hours: %d
        review_min_seconds: %d
        review_max_seconds: %d
        duplicate_window_hours: %d
    help:
      # Markdown, either one string or a language-code map with optional default
      content: ""
      mcp: %q

notify:
  webui:
    position: "%s"
    duration: %d
    warning_duration: %d
  database_error:
    enabled: %t
    failures: %d
    repeat: %q
  disk_low:
    enabled: %t
    threshold_percent: %d
    repeat: %q
  email:
    smtp_host: %q
    smtp_port: %d
    smtp_username: %q
    smtp_tls: %q
    from_name: %q
    from_email: %q
    reply_to: %q
    events_startup: %t
    events_shutdown: %t
    events_backup_complete: %t
    events_backup_failed: %t
    events_ssl_expiring: %t
    events_ssl_renewed: %t
    events_ssl_renewal_failed: %t
    events_security_alert: %t
    events_ip_blocked: %t
    events_scheduler_error: %t
    events_update_available: %t
    events_update_installed: %t
    events_update_failed: %t
    events_update_staged: %t

token:
  max_linked: %d
  cookie_max_age: "%s"
  idle_purge_days: %d

log:
  dir: %q

backup:
  dir: %q
  retention:
    max_backups: %d
    keep_weekly: %d
    keep_monthly: %d
    keep_yearly: %d
    max_total_size: %q

cache:
  dir: %q
  type: "%s"
  url: "%s"
  host: "%s"
  port: %d
  username: "%s"
  password: "%s"
  db: %d
  tls: %t
  tls_skip_verify: %t
  tls_ca: "%s"
  tls_cert: "%s"
  tls_key: "%s"
  pool_size: %d
  min_idle: %d
  timeout: "%s"
  prefix: "%s"
  ttl: "%s"

scheduler:
  timezone: "%s"
  catch_up_window: "%s"
%s

%s
%s
%s
%s

web:
  llms:
    include_endpoints: %t
    include_schemas: %t
    custom_sections: %s
  security:
    # Optional Markdown disclosure policy; empty uses the built-in policy.
    policy: %q
  ui:
    theme: "%s"
    logo: "%s"
    favicon: "%s"
    notifications:
      enabled: %t
      announcements: %s
  robots:
    allow: %s
    deny: %s
  # Strict-Transport-Security; only emitted when SSL is enabled
  hsts:
    enabled: %t
    # 63072000 = 2 years, eligible for the browser preload list
    max_age_seconds: %d
    include_subdomains: %t
    preload: %t
  csp:
    enabled: %t
    # "enforce" | "report-only"; empty means report-only in debug, enforce otherwise
    mode: "%s"
    # Per-directive append — added to the built-in default for that directive
    script_src_extra: "%s"
    style_src_extra: "%s"
    img_src_extra: "%s"
    font_src_extra: "%s"
    connect_src_extra: "%s"
    frame_src_extra: "%s"
    form_action_extra: "%s"
    # Per-directive override — REPLACES the built-in default. Use sparingly
    script_src_override: "%s"
    style_src_override: "%s"
    img_src_override: "%s"
    font_src_override: "%s"
    connect_src_override: "%s"
    frame_src_override: "%s"
    form_action_override: "%s"
    reports_enabled: %t
    # 0.0 .. 1.0 — sample to control volume on busy sites
    reports_sample_rate: %g
  headers:
    content_type_options: "%s"
    frame_options: "%s"
    xss_protection: "%s"
    referrer_policy: "%s"
    # Cross-Origin-Opener-Policy
    coop: "%s"
    # Cross-Origin-Embedder-Policy
    coep: "%s"
    # Cross-Origin-Resource-Policy
    corp: "%s"
    origin_agent_cluster: %t
    # X-Permitted-Cross-Domain-Policies
    cross_domain_policies: "%s"
    # "" = omit (browser default); "off" = privacy-strict
    dns_prefetch_control: "%s"
    # treat "Sec-GPC: 1" as an opt-out signal
    honor_sec_gpc: %t
    # DNT is dead in modern browsers — off by default
    honor_dnt: %t
    # reject cross-site state-changing requests
    sec_fetch_validation: %t
    # never emit Server-Timing in production
    server_timing_in_debug_only: %t
    clear_site_data:
      on_token_revocation: %t
      on_consent_withdrawal: %t
      # set true to also reload SPA tabs on token revocation
      execution_contexts: %t
    # Network Error Logging
    nel:
      enabled: %t
      # 2592000 = 30 days
      max_age_seconds: %d
      include_subdomains: %t
      # 0.0 .. 1.0 — sample failures to control report volume
      sample_rate: %g
  # Public browser-report endpoints (/api/v1/server/reports/*)
  reports:
    # max reports/min/IP across all report types
    rate_limit_per_minute: %d
    # short-burst allowance
    rate_limit_per_ip_burst: %d

data:
  dir: %q
  cve:
    # NVD (NIST National Vulnerability Database) CVE API 2.0 endpoint
    source: "%s"
    # Filtering the feed to "relevant" CVEs requires reliably deriving CPE
    # strings from the project's dependency manifest; no such mapping is
    # defined, so this stays false — see AI.md PART 20
    filter_by_cpe: %t

  trivy:
    # Optional OCI vulnerability database used for container scanning
    enabled: %t
    # OCI image reference; the layer media type is validated before use
    source: "%s"

geoip:
  # Request country policies; GeoIP data is always active.
  deny_countries: %s
  allow_countries: %s
  unknown_behavior: %q
  tor_behavior: %q
  # Named operator-authored country lists, reusable in the fields above.
  presets: %s
  content_restrictions: %s

proxy:
  # Additional IPs/CIDRs to trust (the always-trusted ranges are never listed here)
  trusted: %s
  # Header carrying the client IP: auto or a pinned header name
  ip_header: "%s"

`,
		cfg.Lang,
		cfg.Server.Token,
		cfg.Server.Port,
		cfg.Server.PIDFile,
		formatStringSlice(effectiveCORSOrigins(cfg)),
		GetCORSAllowCredentialsFor(cfg),
		GetCORSMaxAgeFor(cfg),
		cfg.Server.FQDN,
		cfg.Server.BaseURL,
		cfg.Server.Address,
		cfg.Server.I18n.DefaultLanguage,
		formatStringSlice(cfg.Server.I18n.AvailableLanguages),
		cfg.Server.Update.Branch,
		cfg.Server.Update.AutoInstall,
		cfg.Server.Update.DeferDays,
		cfg.Server.Update.CLIMinVersion,
		cfg.Server.Database.Driver,
		cfg.Server.Database.URL,
		cfg.Server.Database.Token,
		cfg.Server.Database.SSLCA,
		cfg.Server.Database.SSLCert,
		cfg.Server.Database.SSLKey,
		cfg.Server.Database.Pool.MaxOpen,
		cfg.Server.Database.Pool.MaxIdle,
		cfg.Server.Database.Pool.MaxLifetime,
		cfg.Server.Database.Pool.MaxIdleTime,
		cfg.Server.Database.Cache.Path,
		cfg.Server.Database.Cache.SyncInterval,
		cfg.Server.Database.Cache.MaxAge,
		cfg.Server.Metrics.Enabled,
		cfg.Server.Metrics.Root.Enabled,
		cfg.Server.Metrics.Auth.AllowUnauthenticated,
		cfg.Server.Metrics.Auth.Tokens.Prometheus,
		cfg.Server.Metrics.Auth.Tokens.Grafana,
		cfg.Server.Metrics.Auth.Tokens.Loki,
		cfg.Server.Metrics.IncludeSystem,
		cfg.Server.Metrics.IncludeRuntime,
		formatFloatSlice(cfg.Server.Metrics.DurationBuckets),
		formatFloatSlice(cfg.Server.Metrics.SizeBuckets),
		cfg.Server.Compression.Enabled,
		cfg.Server.Compression.Level,
		formatStringSlice(cfg.Server.Compression.Types),
		cfg.Server.URLDetection.Learning,
		cfg.Server.URLDetection.MinSamples,
		cfg.Server.URLDetection.SampleWindow,
		cfg.Server.URLDetection.LogChanges,
		cfg.Server.URLDetection.LiveReload,
		cfg.Server.Logging.Level,
		formatLoggingFiles(cfg.Server.Logging),
		cfg.Server.Tor.Binary,
		cfg.Server.Tor.Expose,
		cfg.Server.Tor.UseNetwork,
		cfg.Server.Tor.MaxCircuits,
		cfg.Server.Tor.StartupTimeout,
		cfg.Server.Tor.CircuitTimeout,
		cfg.Server.Tor.BootstrapTimeout,
		cfg.Server.Tor.SafeLogging,
		cfg.Server.Tor.MaxStreamsPerCircuit,
		cfg.Server.Tor.BandwidthRate,
		cfg.Server.Tor.BandwidthBurst,
		cfg.Server.Tor.MaxMonthlyBandwidth,
		cfg.Server.Tor.NumIntroPoints,
		cfg.Server.Tor.VirtualPort,
		cfg.Server.Tor.ContactEmail,
		cfg.Server.I2P.Enabled,
		cfg.Server.I2P.Expose,
		cfg.Server.I2P.Binary,
		cfg.Server.I2P.SAMAddress,
		cfg.Server.I2P.VirtualPort,
		cfg.Server.I2P.InboundLength,
		cfg.Server.I2P.OutboundLength,
		cfg.Server.I2P.InboundQuantity,
		cfg.Server.I2P.OutboundQuantity,
		cfg.Server.I2P.SignatureType,
		cfg.Server.I2P.BootstrapTimeout,
		cfg.Server.Contact.Admin.Email,
		cfg.Server.Contact.Admin.Webhooks.Telegram,
		cfg.Server.Contact.Admin.Webhooks.TelegramSecret,
		cfg.Server.Contact.Admin.Webhooks.Discord,
		cfg.Server.Contact.Admin.Webhooks.DiscordSecret,
		cfg.Server.Contact.Admin.Webhooks.Slack,
		cfg.Server.Contact.Admin.Webhooks.SlackSecret,
		cfg.Server.Contact.Admin.Webhooks.Mattermost,
		cfg.Server.Contact.Admin.Webhooks.MattermostSecret,
		cfg.Server.Contact.Admin.Webhooks.Pushover,
		cfg.Server.Contact.Admin.Webhooks.PushoverSecret,
		cfg.Server.Contact.Admin.Webhooks.Gotify,
		cfg.Server.Contact.Admin.Webhooks.GotifySecret,
		cfg.Server.Contact.Admin.Webhooks.Generic,
		cfg.Server.Contact.Admin.Webhooks.GenericSecret,
		cfg.Server.Contact.Security.Email,
		cfg.Server.Contact.Security.Webhooks.Telegram,
		cfg.Server.Contact.Security.Webhooks.TelegramSecret,
		cfg.Server.Contact.Security.Webhooks.Discord,
		cfg.Server.Contact.Security.Webhooks.DiscordSecret,
		cfg.Server.Contact.Security.Webhooks.Slack,
		cfg.Server.Contact.Security.Webhooks.SlackSecret,
		cfg.Server.Contact.Security.Webhooks.Mattermost,
		cfg.Server.Contact.Security.Webhooks.MattermostSecret,
		cfg.Server.Contact.Security.Webhooks.Pushover,
		cfg.Server.Contact.Security.Webhooks.PushoverSecret,
		cfg.Server.Contact.Security.Webhooks.Gotify,
		cfg.Server.Contact.Security.Webhooks.GotifySecret,
		cfg.Server.Contact.Security.Webhooks.Generic,
		cfg.Server.Contact.Security.Webhooks.GenericSecret,
		cfg.Server.Contact.Abuse.Email,
		cfg.Server.Contact.Abuse.Webhooks.Telegram,
		cfg.Server.Contact.Abuse.Webhooks.TelegramSecret,
		cfg.Server.Contact.Abuse.Webhooks.Discord,
		cfg.Server.Contact.Abuse.Webhooks.DiscordSecret,
		cfg.Server.Contact.Abuse.Webhooks.Slack,
		cfg.Server.Contact.Abuse.Webhooks.SlackSecret,
		cfg.Server.Contact.Abuse.Webhooks.Mattermost,
		cfg.Server.Contact.Abuse.Webhooks.MattermostSecret,
		cfg.Server.Contact.Abuse.Webhooks.Pushover,
		cfg.Server.Contact.Abuse.Webhooks.PushoverSecret,
		cfg.Server.Contact.Abuse.Webhooks.Gotify,
		cfg.Server.Contact.Abuse.Webhooks.GotifySecret,
		cfg.Server.Contact.Abuse.Webhooks.Generic,
		cfg.Server.Contact.Abuse.Webhooks.GenericSecret,
		cfg.Server.Contact.General.Email,
		cfg.Server.Contact.General.Webhooks.Telegram,
		cfg.Server.Contact.General.Webhooks.TelegramSecret,
		cfg.Server.Contact.General.Webhooks.Discord,
		cfg.Server.Contact.General.Webhooks.DiscordSecret,
		cfg.Server.Contact.General.Webhooks.Slack,
		cfg.Server.Contact.General.Webhooks.SlackSecret,
		cfg.Server.Contact.General.Webhooks.Mattermost,
		cfg.Server.Contact.General.Webhooks.MattermostSecret,
		cfg.Server.Contact.General.Webhooks.Pushover,
		cfg.Server.Contact.General.Webhooks.PushoverSecret,
		cfg.Server.Contact.General.Webhooks.Gotify,
		cfg.Server.Contact.General.Webhooks.GotifySecret,
		cfg.Server.Contact.General.Webhooks.Generic,
		cfg.Server.Contact.General.Webhooks.GenericSecret,
		cfg.Server.Contact.DPO.Name,
		cfg.Server.Contact.DPO.Email,
		cfg.Server.SSL.Enabled,
		cfg.Server.SSL.Cert,
		cfg.Server.SSL.Key,
		cfg.Server.SSL.MinVersion,
		cfg.Server.SSL.LetsEncrypt.Enabled,
		cfg.Server.SSL.LetsEncrypt.Email,
		cfg.Server.SSL.LetsEncrypt.Staging,
		cfg.Server.SSL.LetsEncrypt.Challenge,
		formatStringSlice(cfg.Server.SSL.LetsEncrypt.Domains),
		cfg.Server.SSL.LetsEncrypt.DNSProvider,
		formatDNSCredentials(cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values),
		cfg.Server.Security.EncryptionKey,
		cfg.Server.Security.Reports.RetentionDays,
		formatAllowlist(cfg.Server.Security.Allowlist),
		formatBlocklists(cfg.Server.Security.Blocklists),
		cfg.Server.Security.AbuseDetection.RequestFlood.Multiplier,
		cfg.Server.Security.AbuseDetection.RequestFlood.Window,
		cfg.Server.Security.AbuseDetection.RequestFlood.BlockDuration,
		cfg.Server.Security.AbuseDetection.AutoBlockIP,
		cfg.Server.Security.AbuseDetection.AutoAlert,
		formatBlockedIPs(cfg.Server.Security.BlockedIPs),
		cfg.Server.Maintenance.SelfHealing.RetryInterval,
		cfg.Server.Maintenance.SelfHealing.MaxAttempts,
		cfg.Server.Maintenance.Cleanup.DiskThreshold,
		cfg.Server.Maintenance.Cleanup.LogRetentionDays,
		cfg.Server.Maintenance.Notify.OnEnter,
		cfg.Server.Maintenance.Notify.OnExit,
		cfg.Server.Branding.Title,
		cfg.Server.Branding.Tagline,
		cfg.Server.Branding.Description,
		cfg.Server.Branding.FaviconURL,
		cfg.Server.Branding.LogoURL,
		cfg.Server.SEO.TitleSeparator,
		cfg.Server.SEO.Author,
		cfg.Server.SEO.OGImage,
		cfg.Server.SEO.TwitterHandle,
		cfg.Server.SEO.Verification.Google,
		cfg.Server.SEO.Verification.Bing,
		cfg.Server.SEO.Verification.Yandex,
		cfg.Server.SEO.Verification.Baidu,
		cfg.Server.SEO.Verification.Pinterest,
		cfg.Server.SEO.Verification.Facebook,
		cfg.Server.SEO.Sitemap.MaxURLs,
		cfg.Server.SEO.Sitemap.IncludeImages,
		cfg.Server.SEO.Feed.MaxItems,
		cfg.Server.SEO.Feed.Title,
		cfg.Server.CLI.BinaryDownload.Dir,
		cfg.Server.CLI.BinaryDownload.RequireAuth,
		cfg.Server.Debug.Pprof,
		cfg.Server.Debug.LogQueries,
		cfg.Server.Debug.LogCache,
		cfg.Server.Debug.LogBodies,
		cfg.Server.Debug.MaxBodyLogSize,
		cfg.Server.Debug.BlockProfileRate,
		cfg.Server.Debug.MutexProfileFraction,
		cfg.Server.Debug.RuntimeEndpoints,
		cfg.Server.Pages.Contact.Enabled,
		cfg.Server.Pages.Contact.SuccessMessage,
		cfg.Server.Pages.Contact.Captcha,
		cfg.Server.Pages.Contact.CaptchaSiteKey,
		cfg.Server.Pages.Contact.CaptchaSecretKey,
		cfg.Server.Pages.Contact.Antispam.Honeypot,
		cfg.Server.Pages.Contact.Antispam.MinFillSeconds,
		cfg.Server.Pages.Contact.Antispam.MaxAgeSeconds,
		cfg.Server.Pages.Contact.Antispam.PerIP,
		cfg.Server.Pages.Contact.Antispam.PerEmail,
		cfg.Server.Pages.Contact.Antispam.Global,
		cfg.Server.Pages.Contact.Antispam.Window,
		cfg.Server.Pages.Contact.Antispam.MaxLinks,
		cfg.Server.Pages.Contact.Antispam.RejectMarkup,
		formatStringSlice(cfg.Server.Pages.Contact.Antispam.BlockedWords),
		formatStringSlice(cfg.Server.Pages.Contact.Antispam.BlockedEmailDomains),
		formatStringSlice(cfg.Server.Pages.Contact.Antispam.BlockedLinkDomains),
		cfg.Server.Pages.Contact.Antispam.Strikes,
		cfg.Server.Pages.Contact.Antispam.BanHours,
		cfg.Server.Pages.Contact.Antispam.ReviewMinSeconds,
		cfg.Server.Pages.Contact.Antispam.ReviewMaxSeconds,
		cfg.Server.Pages.Contact.Antispam.DuplicateWindowHours,
		cfg.Server.Pages.Help.MCP,
		cfg.Notify.WebUI.Position,
		cfg.Notify.WebUI.Duration,
		cfg.Notify.WebUI.WarningDuration,
		cfg.Notify.DatabaseError.Enabled,
		cfg.Notify.DatabaseError.Failures,
		cfg.Notify.DatabaseError.Repeat,
		cfg.Notify.DiskLow.Enabled,
		cfg.Notify.DiskLow.ThresholdPercent,
		cfg.Notify.DiskLow.Repeat,
		cfg.Notify.Email.SMTP.Host,
		cfg.Notify.Email.SMTP.Port,
		cfg.Notify.Email.SMTP.Username,
		cfg.Notify.Email.SMTP.TLS,
		cfg.Notify.Email.From.Name,
		cfg.Notify.Email.From.Email,
		cfg.Notify.Email.ReplyTo,
		cfg.Notify.Email.Events.Startup,
		cfg.Notify.Email.Events.Shutdown,
		cfg.Notify.Email.Events.BackupComplete,
		cfg.Notify.Email.Events.BackupFailed,
		cfg.Notify.Email.Events.SSLExpiring,
		cfg.Notify.Email.Events.SSLRenewed,
		cfg.Notify.Email.Events.SSLRenewalFailed,
		cfg.Notify.Email.Events.SecurityAlert,
		cfg.Notify.Email.Events.IPBlocked,
		cfg.Notify.Email.Events.SchedulerError,
		cfg.Notify.Email.Events.UpdateAvailable,
		cfg.Notify.Email.Events.UpdateInstalled,
		cfg.Notify.Email.Events.UpdateFailed,
		cfg.Notify.Email.Events.UpdateStaged,
		cfg.Tokens.MaxLinked,
		cfg.Tokens.CookieMaxAge,
		cfg.Tokens.IdlePurgeDays,
		cfg.Log.Dir,
		cfg.Backup.Dir,
		cfg.Backup.Retention.MaxBackups,
		cfg.Backup.Retention.KeepWeekly,
		cfg.Backup.Retention.KeepMonthly,
		cfg.Backup.Retention.KeepYearly,
		cfg.Backup.Retention.MaxTotalSize,
		cfg.Cache.Dir,
		cfg.Cache.Type,
		cfg.Cache.URL,
		cfg.Cache.Host,
		cfg.Cache.Port,
		cfg.Cache.Username,
		cfg.Cache.Password,
		cfg.Cache.DB,
		cfg.Cache.TLS,
		cfg.Cache.TLSSkipVerify,
		cfg.Cache.TLSCA,
		cfg.Cache.TLSCert,
		cfg.Cache.TLSKey,
		cfg.Cache.PoolSize,
		cfg.Cache.MinIdle,
		cfg.Cache.Timeout,
		cfg.Cache.Prefix,
		cfg.Cache.TTL,
		cfg.Scheduler.Timezone,
		cfg.Scheduler.CatchUpWindow,
		formatScheduleTasks(cfg.Scheduler.ScheduleTasksConfig),
		formatRootConfigSection("tracking", cfg.Tracking),
		formatRootConfigSection("privacy", cfg.Privacy),
		formatRootConfigSection("compliance", cfg.Compliance),
		formatRootConfigSection("third_party", cfg.ThirdParty),
		cfg.Web.LLMs.IncludeEndpoints,
		cfg.Web.LLMs.IncludeSchemas,
		formatLLMCustomSections(cfg.Web.LLMs.CustomSections),
		cfg.Web.Security.Policy,
		cfg.Web.UI.Theme,
		cfg.Web.UI.Logo,
		cfg.Web.UI.Favicon,
		cfg.Web.UI.Notifications.Enabled,
		formatStringSlice(cfg.Web.UI.Notifications.Announcements),
		formatStringSlice(cfg.Web.Robots.Allow),
		formatStringSlice(cfg.Web.Robots.Deny),
		cfg.Web.HSTS.Enabled,
		cfg.Web.HSTS.MaxAgeSeconds,
		cfg.Web.HSTS.IncludeSubdomains,
		cfg.Web.HSTS.Preload,
		cfg.Web.CSP.Enabled,
		cfg.Web.CSP.Mode,
		cfg.Web.CSP.ScriptSrcExtra,
		cfg.Web.CSP.StyleSrcExtra,
		cfg.Web.CSP.ImgSrcExtra,
		cfg.Web.CSP.FontSrcExtra,
		cfg.Web.CSP.ConnectSrcExtra,
		cfg.Web.CSP.FrameSrcExtra,
		cfg.Web.CSP.FormActionExtra,
		cfg.Web.CSP.ScriptSrcOverride,
		cfg.Web.CSP.StyleSrcOverride,
		cfg.Web.CSP.ImgSrcOverride,
		cfg.Web.CSP.FontSrcOverride,
		cfg.Web.CSP.ConnectSrcOverride,
		cfg.Web.CSP.FrameSrcOverride,
		cfg.Web.CSP.FormActionOverride,
		cfg.Web.CSP.ReportsEnabled,
		cfg.Web.CSP.ReportsSampleRate,
		cfg.Web.Headers.ContentTypeOptions,
		cfg.Web.Headers.FrameOptions,
		cfg.Web.Headers.XSSProtection,
		cfg.Web.Headers.ReferrerPolicy,
		cfg.Web.Headers.COOP,
		cfg.Web.Headers.COEP,
		cfg.Web.Headers.CORP,
		cfg.Web.Headers.OriginAgentCluster,
		cfg.Web.Headers.CrossDomainPolicies,
		cfg.Web.Headers.DNSPrefetchControl,
		cfg.Web.Headers.HonorSecGPC,
		cfg.Web.Headers.HonorDNT,
		cfg.Web.Headers.SecFetchValidation,
		cfg.Web.Headers.ServerTimingInDebugOnly,
		cfg.Web.Headers.ClearSiteData.OnTokenRevocation,
		cfg.Web.Headers.ClearSiteData.OnConsentWithdrawal,
		cfg.Web.Headers.ClearSiteData.ExecutionContexts,
		cfg.Web.Headers.NEL.Enabled,
		cfg.Web.Headers.NEL.MaxAgeSeconds,
		cfg.Web.Headers.NEL.IncludeSubdomains,
		cfg.Web.Headers.NEL.SampleRate,
		cfg.Web.Reports.RateLimitPerMinute,
		cfg.Web.Reports.RateLimitPerIPBurst,
		cfg.Data.Dir,
		cfg.Data.CVE.Source,
		cfg.Data.CVE.FilterByCPE,
		cfg.Data.Trivy.Enabled,
		cfg.Data.Trivy.Source,
		formatStringSlice(cfg.GeoIP.DenyCountries),
		formatStringSlice(cfg.GeoIP.AllowCountries),
		cfg.GeoIP.UnknownBehavior,
		cfg.GeoIP.TorBehavior,
		formatCountryPresets(cfg.GeoIP.Presets),
		formatCountryPresets(cfg.GeoIP.ContentRestrictions),
		formatStringSlice(cfg.Proxy.Trusted),
		cfg.Proxy.IPHeader,
	)
	generated = strings.Replace(generated, "\nweb:\n", "\n"+formatLimitYAML(cfg.Limit)+fmt.Sprintf("\nhealthz:\n  root:\n    enabled: %t\n", cfg.Healthz.Root.Enabled)+"\nweb:\n", 1)
	return strings.TrimRight(generated, "\n") + "\n"
}

func formatLimitYAML(cfg LimitConfig) string {
	return fmt.Sprintf(`limit:
  read:
    requests: %d
    window: %d
  write:
    requests: %d
    window: %d
  health:
    requests: %d
    window: %d
  strict:
    requests: %d
    window: %d
  auth_failures:
    requests: %d
    window: %d
    prefix_requests: %d
    global_requests: %d
  global_burst: %d
  max_body_size: %q
  %s
  read_timeout: %q
  write_timeout: %q
  idle_timeout: %q`,
		cfg.Read.Requests,
		cfg.Read.Window,
		cfg.Write.Requests,
		cfg.Write.Window,
		cfg.Health.Requests,
		cfg.Health.Window,
		cfg.Strict.Requests,
		cfg.Strict.Window,
		cfg.AuthFailures.Requests,
		cfg.AuthFailures.Window,
		cfg.AuthFailures.PrefixRequests,
		cfg.AuthFailures.GlobalRequests,
		cfg.GlobalBurst,
		cfg.MaxBodySize,
		formatOptionalMaxActiveRequests(cfg.MaxActiveRequests),
		cfg.ReadTimeout,
		cfg.WriteTimeout,
		cfg.IdleTimeout,
	)
}

func formatOptionalMaxActiveRequests(value OptionalInt) string {
	if !value.Present || value.Invalid {
		return ""
	}
	return fmt.Sprintf("max_active_requests: %d", value.Value)
}

// formatCountryPresets renders geoip.presets as an inline YAML mapping with
// preset names sorted so a rewritten server.yml stays byte-stable.
func formatCountryPresets(presets map[string][]string) string {
	if len(presets) == 0 {
		return "{}"
	}
	names := make([]string, 0, len(presets))
	for name := range presets {
		names = append(names, name)
	}
	sort.Strings(names)
	result := "{"
	for i, name := range names {
		if i > 0 {
			result += ", "
		}
		result += fmt.Sprintf("\"%s\": %s", name, formatStringSlice(presets[name]))
	}
	result += "}"
	return result
}

func formatStringSlice(s []string) string {
	if len(s) == 0 {
		return "[]"
	}
	result := "["
	for i, v := range s {
		if i > 0 {
			result += ", "
		}
		result += fmt.Sprintf("\"%s\"", v)
	}
	result += "]"
	return result
}

func formatFloatSlice(values []float64) string {
	if len(values) == 0 {
		return "[]"
	}
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = strconv.FormatFloat(value, 'f', -1, 64)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func formatLLMCustomSections(sections []LLMCustomSection) string {
	if len(sections) == 0 {
		return "[]"
	}
	data, err := json.Marshal(sections)
	if err != nil {
		return "[]"
	}
	return string(data)
}

// getTheme returns the current theme
func getTheme() string {
	cfg := getCurrentConfig()
	return cfg.Web.UI.Theme
}

// GetCORS returns the CORS setting
func GetCORS() string {
	cfg := getCurrentConfig()
	return strings.Join(effectiveCORSOrigins(cfg), ",")
}

// GetCORSAllowCredentials reports whether credentialed CORS is enabled.
func GetCORSAllowCredentials() bool {
	return GetCORSAllowCredentialsFor(getCurrentConfig())
}

func effectiveCORSOrigins(cfg *AppConfig) []string {
	if cfg == nil {
		return []string{"*"}
	}
	if cfg.Server.CORS.AllowedOrigins != nil {
		origins := make([]string, 0, len(cfg.Server.CORS.AllowedOrigins))
		for _, origin := range cfg.Server.CORS.AllowedOrigins {
			origins = append(origins, strings.TrimSpace(origin))
		}
		if len(origins) == 1 && origins[0] == "" {
			return origins
		}
		return appendDomainCORSOrigins(origins)
	}
	var origins []string
	if strings.TrimSpace(cfg.Web.CORS) == "" {
		origins = []string{"*"}
	} else {
		origins = strings.Split(cfg.Web.CORS, ",")
		for i := range origins {
			origins[i] = strings.TrimSpace(origins[i])
		}
	}
	if len(origins) == 1 && origins[0] == "" || (len(origins) == 1 && origins[0] == "*") {
		return origins
	}
	return appendDomainCORSOrigins(origins)
}

func appendDomainCORSOrigins(origins []string) []string {
	seen := make(map[string]struct{}, len(origins))
	for _, origin := range origins {
		seen[origin] = struct{}{}
	}
	for _, domain := range domainutil.NormalizeDomainEntries(os.Getenv("DOMAIN")) {
		origin := "https://" + domain
		if _, exists := seen[origin]; !exists {
			origins = append(origins, origin)
			seen[origin] = struct{}{}
		}
	}
	return origins
}

// GetCORSAllowCredentialsFor applies credentials only to explicit origins.
func GetCORSAllowCredentialsFor(cfg *AppConfig) bool {
	origins := effectiveCORSOrigins(cfg)
	for _, origin := range origins {
		if origin == "*" {
			return false
		}
	}
	if cfg == nil {
		return false
	}
	if cfg.Server.CORS.AllowedOrigins != nil {
		return cfg.Server.CORS.AllowCredentials
	}
	return cfg.Web.AllowCredentials
}

// GetCORSMaxAgeFor returns the CORS preflight cache duration in seconds.
func GetCORSMaxAgeFor(cfg *AppConfig) int {
	if cfg != nil && cfg.Server.CORS.MaxAge > 0 {
		return cfg.Server.CORS.MaxAge
	}
	return 86400
}

func GetCORSMaxAge() int {
	return GetCORSMaxAgeFor(getCurrentConfig())
}

// PeekServerPort reads only the server.port scalar from a YAML document without
// loading or validating the rest of the application configuration.
func PeekServerPort(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return "", fmt.Errorf("parse server.port peek: %w", err)
	}
	if len(document.Content) == 0 {
		return "", nil
	}
	root := document.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "server" {
			continue
		}
		server := root.Content[i+1]
		for j := 0; j+1 < len(server.Content); j += 2 {
			if server.Content[j].Value == "port" {
				return strings.TrimSpace(server.Content[j+1].Value), nil
			}
		}
		return "", nil
	}
	return "", nil
}

// PeekDataDir reads only data.dir from the base config and ordered drop-ins.
func PeekDataDir(path string) (string, bool, error) {
	return peekDirectoryConfig(path, "data")
}

// PeekLogDir reads only log.dir from the base config and ordered drop-ins.
func PeekLogDir(path string) (string, bool, error) {
	return peekDirectoryConfig(path, "log")
}

// PeekBackupDir reads only backup.dir from the base config and ordered drop-ins.
func PeekBackupDir(path string) (string, bool, error) {
	return peekDirectoryConfig(path, "backup")
}

// PeekCacheDir reads only cache.dir from the base config and ordered drop-ins.
func PeekCacheDir(path string) (string, bool, error) {
	return peekDirectoryConfig(path, "cache")
}

// Invalid documents, duplicate keys, and invalid directory values do not
// override the lower configuration layer.
func peekDirectoryConfig(path, section string) (string, bool, error) {
	var directory string
	found := false
	files := []string{path}
	dropins, err := configDropInPaths(configDropInDirectory(filepath.Dir(path)))
	if err != nil {
		return "", false, err
	}
	files = append(files, dropins...)
	for _, file := range files {
		data, readErr := os.ReadFile(file)
		if readErr != nil {
			if os.IsNotExist(readErr) {
				continue
			}
			return "", false, readErr
		}
		var document yaml.Node
		if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 {
			continue
		}
		root := document.Content[0]
		if root.Kind != yaml.MappingNode {
			continue
		}
		var cache *yaml.Node
		sectionMatches := 0
		for i := 0; i+1 < len(root.Content); i += 2 {
			if root.Content[i].Value == section {
				sectionMatches++
				cache = root.Content[i+1]
			}
		}
		if sectionMatches != 1 || cache == nil || cache.Kind != yaml.MappingNode {
			continue
		}
		var value *yaml.Node
		valueMatches := 0
		for i := 0; i+1 < len(cache.Content); i += 2 {
			if cache.Content[i].Value == "dir" {
				valueMatches++
				value = cache.Content[i+1]
			}
		}
		if valueMatches != 1 || value == nil || value.Tag != "!!str" || strings.TrimSpace(value.Value) == "" {
			continue
		}
		candidate, pathErr := paths.SafeDirPath(value.Value)
		if pathErr != nil {
			continue
		}
		directory = candidate
		found = true
	}
	return directory, found, nil
}

// PeekServerPIDFile reads only server.pidfile from the base config and ordered
// drop-ins. Invalid documents or values do not override the lower layer.
func PeekServerPIDFile(path string) (bool, error) {
	enabled := true
	files := []string{path}
	dropins, err := configDropInPaths(configDropInDirectory(filepath.Dir(path)))
	if err != nil {
		return enabled, err
	}
	files = append(files, dropins...)
	for _, file := range files {
		data, readErr := os.ReadFile(file)
		if readErr != nil {
			if os.IsNotExist(readErr) {
				continue
			}
			return enabled, readErr
		}
		var document yaml.Node
		if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 {
			continue
		}
		root := document.Content[0]
		if root.Kind != yaml.MappingNode {
			continue
		}
		var server *yaml.Node
		serverMatches := 0
		for i := 0; i+1 < len(root.Content); i += 2 {
			if root.Content[i].Value == "server" {
				serverMatches++
				server = root.Content[i+1]
			}
		}
		if serverMatches != 1 || server == nil || server.Kind != yaml.MappingNode {
			continue
		}
		var value *yaml.Node
		matches := 0
		for i := 0; i+1 < len(server.Content); i += 2 {
			if server.Content[i].Value == "pidfile" {
				matches++
				value = server.Content[i+1]
			}
		}
		if matches != 1 || value == nil || value.Tag == "!!null" || strings.TrimSpace(value.Value) == "" {
			continue
		}
		var candidate bool
		if value.Decode(&candidate) == nil {
			enabled = candidate
		}
	}
	return enabled, nil
}

// PeekAuditLogPermissions reads only the audit group and filename scalars from
// the base file and ordered drop-ins. Invalid YAML documents are skipped so
// the full configuration load can report them later.
func PeekAuditLogPermissions(path string) (string, string, error) {
	files := []string{path}
	dropins, err := configDropInPaths(configDropInDirectory(filepath.Dir(path)))
	if err != nil {
		return "", "", err
	}
	files = append(files, dropins...)
	group, filename := "", ""
	for _, file := range files {
		data, readErr := os.ReadFile(file)
		if readErr != nil {
			if os.IsNotExist(readErr) {
				continue
			}
			return "", "", readErr
		}
		var document yaml.Node
		if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 {
			continue
		}
		server := yamlMappingValue(document.Content[0], "server")
		logs := yamlMappingValue(server, "logs")
		audit := yamlMappingValue(logs, "audit")
		if value := yamlMappingValue(audit, "group"); value != nil {
			group = strings.TrimSpace(value.Value)
		}
		if value := yamlMappingValue(audit, "filename"); value != nil {
			filename = strings.TrimSpace(value.Value)
		}
	}
	return group, filename, nil
}

func yamlMappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

// IsDebug returns true when debug mode is active (--debug flag or DEBUG=true env var).
// Debug state is controlled exclusively by the --debug flag / DEBUG env var per AI.md PART 6.
// The application mode string ("production", "development") never activates debug mode.
func (c *AppConfig) IsDebug() bool {
	return IsTruthy(os.Getenv("DEBUG"))
}

// GetAppModeString returns the configured application mode with the active
// debug state appended for status output per AI.md PART 6.
func (c *AppConfig) GetAppModeString() string {
	if c == nil {
		return "production"
	}
	mode := strings.TrimSpace(c.Server.Mode)
	if mode == "" {
		mode = "production"
	}
	if c.IsDebug() {
		mode += " [debugging]"
	}
	return mode
}

// Sanitized returns a copy of the config with all sensitive values redacted.
// Used by the /debug/config endpoint to safely expose config state.
// Returns a value (not a pointer) so callers cannot modify the original.
func (c *AppConfig) Sanitized() AppConfig {
	sanitized := *c
	sanitized.Server.SSL.LetsEncrypt.DNSCredentials.Values = make(map[string]string, len(c.Server.SSL.LetsEncrypt.DNSCredentials.Values))
	for name, value := range c.Server.SSL.LetsEncrypt.DNSCredentials.Values {
		if value != "" {
			sanitized.Server.SSL.LetsEncrypt.DNSCredentials.Values[name] = "********"
		}
	}
	if sanitized.Server.Token != "" {
		sanitized.Server.Token = "xxxxx"
	}
	if sanitized.Server.Metrics.Auth.Tokens.Prometheus != "" {
		sanitized.Server.Metrics.Auth.Tokens.Prometheus = "xxxxx"
	}
	if sanitized.Server.Metrics.Auth.Tokens.Grafana != "" {
		sanitized.Server.Metrics.Auth.Tokens.Grafana = "xxxxx"
	}
	if sanitized.Server.Metrics.Auth.Tokens.Loki != "" {
		sanitized.Server.Metrics.Auth.Tokens.Loki = "xxxxx"
	}
	if sanitized.Server.Database.Token != "" {
		sanitized.Server.Database.Token = "xxxxx"
	}
	if sanitized.Server.Database.URL != "" {
		sanitized.Server.Database.URL = RedactConnectionURL(sanitized.Server.Database.URL)
	}
	if sanitized.Cache.Password != "" {
		sanitized.Cache.Password = "xxxxx"
	}
	if sanitized.Cache.URL != "" {
		sanitized.Cache.URL = RedactConnectionURL(sanitized.Cache.URL)
	}
	if sanitized.Server.Security.EncryptionKey != "" {
		sanitized.Server.Security.EncryptionKey = "xxxxx"
	}
	if sanitized.Server.Security.PreviousEncryptionKey != "" {
		sanitized.Server.Security.PreviousEncryptionKey = "xxxxx"
	}
	if sanitized.Backup.Encryption.Password != "" {
		sanitized.Backup.Encryption.Password = "xxxxx"
	}
	if sanitized.Server.Pages.Contact.CaptchaSecretKey != "" {
		sanitized.Server.Pages.Contact.CaptchaSecretKey = "xxxxx"
	}
	if sanitized.Server.SSL.LetsEncrypt.DNSCredentials.CredentialsEncrypted != "" {
		sanitized.Server.SSL.LetsEncrypt.DNSCredentials.CredentialsEncrypted = "xxxxx"
	}
	return sanitized
}

// Get is an alias for getCurrentConfig; returns the current in-memory configuration.
func Get() *AppConfig {
	return getCurrentConfig()
}
