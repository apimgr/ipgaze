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
const brandingDefaultTitle = "IPGaze"

// AppConfig is the root of server.yml — the sole source of truth for all
// operator configuration, grouping server, token, web, scheduler, data, cache,
// GeoIP, and proxy sections.
type AppConfig struct {
	Lang                 string                          `yaml:"lang,omitempty"`
	Server               ServerConfig                    `yaml:"server"`
	Security             SecurityConfig                  `yaml:"security"`
	Database             DatabaseConfig                  `yaml:"db"`
	Update               UpdateConfig                    `yaml:"update"`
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

// UnmarshalYAML accepts the canonical root-level settings while retaining the
// current runtime grouping used by the server implementation.
func (cfg *AppConfig) UnmarshalYAML(node *yaml.Node) error {
	type appConfigAlias AppConfig
	decoded := appConfigAlias(*cfg)
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	*cfg = AppConfig(decoded)
	if node.Kind != yaml.MappingNode {
		return nil
	}
	rootValue := func(key string) *yaml.Node {
		for index := 0; index+1 < len(node.Content); index += 2 {
			if node.Content[index].Value == key {
				return node.Content[index+1]
			}
		}
		return nil
	}
	canonicalSections := []struct {
		key    string
		target any
	}{
		{"metrics", &cfg.Server.Metrics},
		{"ssl", &cfg.Server.SSL},
		{"contact", &cfg.Server.Contact},
		{"maintenance", &cfg.Server.Maintenance},
		{"tor", &cfg.Server.Tor},
		{"i2p", &cfg.Server.I2P},
		{"i18n", &cfg.Server.I18n},
		{"branding", &cfg.Server.Branding},
		{"seo", &cfg.Server.SEO},
		{"page", &cfg.Server.Pages},
		{"debug", &cfg.Server.Debug},
		{"compression", &cfg.Server.Compression},
		{"url_detection", &cfg.Server.URLDetection},
		{"restore", &cfg.Server.Restore},
		{"cli", &cfg.Server.CLI},
	}
	for _, section := range canonicalSections {
		if value := rootValue(section.key); value != nil {
			if err := value.Decode(section.target); err != nil {
				return fmt.Errorf("decode canonical %s settings: %w", section.key, err)
			}
		}
	}
	if metrics := rootValue("metrics"); metrics != nil {
		var canonical struct {
			Enabled              *bool `yaml:"enabled"`
			AllowUnauthenticated *bool `yaml:"allow_unauthenticated"`
			Prometheus           struct {
				Token string `yaml:"token"`
			} `yaml:"prometheus"`
			Grafana struct {
				Token string `yaml:"token"`
			} `yaml:"grafana"`
			Loki struct {
				Enabled     *bool  `yaml:"enabled"`
				URL         string `yaml:"url"`
				Debug       *bool  `yaml:"debug"`
				Tenant      string `yaml:"tenant"`
				Username    string `yaml:"username"`
				Password    string `yaml:"password"`
				Environment string `yaml:"environment"`
				Token       struct {
					Push string `yaml:"push"`
					Pull string `yaml:"pull"`
				} `yaml:"token"`
			} `yaml:"loki"`
		}
		if err := metrics.Decode(&canonical); err != nil {
			return fmt.Errorf("decode canonical metrics settings: %w", err)
		}
		if canonical.Enabled != nil {
			cfg.Server.Metrics.Enabled = *canonical.Enabled
		}
		if canonical.AllowUnauthenticated != nil {
			cfg.Server.Metrics.Auth.AllowUnauthenticated = *canonical.AllowUnauthenticated
		}
		if canonical.Prometheus.Token != "" {
			cfg.Server.Metrics.Auth.Tokens.Prometheus = canonical.Prometheus.Token
		}
		if canonical.Grafana.Token != "" {
			cfg.Server.Metrics.Auth.Tokens.Grafana = canonical.Grafana.Token
		}
		if canonical.Loki.Token.Pull != "" {
			cfg.Server.Metrics.Auth.Tokens.Loki = canonical.Loki.Token.Pull
		}
		loki := &cfg.Server.Logging.Remote.Loki
		if canonical.Loki.Enabled != nil {
			loki.Enabled = *canonical.Loki.Enabled
		}
		if canonical.Loki.Debug != nil {
			cfg.Server.Metrics.Loki.Debug = *canonical.Loki.Debug
		}
		if canonical.Loki.URL != "" {
			loki.PushURL = canonical.Loki.URL
		}
		if canonical.Loki.Tenant != "" {
			loki.TenantID = canonical.Loki.Tenant
		}
		if canonical.Loki.Username != "" {
			loki.Auth.Type = "basic"
			loki.Auth.Username = canonical.Loki.Username
		}
		if canonical.Loki.Password != "" {
			loki.Auth.Type = "basic"
			loki.Auth.Password = canonical.Loki.Password
		}
		if canonical.Loki.Token.Push != "" {
			loki.Auth.Type = "bearer"
			loki.Auth.BearerToken = canonical.Loki.Token.Push
		}
		if canonical.Loki.Environment != "" {
			loki.Labels.Environment = canonical.Loki.Environment
		}
	}
	if web := rootValue("web"); web != nil && web.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(web.Content); index += 2 {
			if web.Content[index].Value == "cors" {
				cfg.Server.CORS.AllowedOrigins = nil
				break
			}
		}
	}
	if cfg.Server.CORS.AllowedOrigins != nil {
		cfg.Web.CORS = strings.Join(cfg.Server.CORS.AllowedOrigins, ",")
		cfg.Server.CORS.AllowedOrigins = nil
	}
	if value := rootValue("log"); value != nil {
		logging := &cfg.Server.Logging
		logConfig := canonicalLogConfig{
			Dir: cfg.Log.Dir, Level: logging.Level, Access: logging.Access, Server: logging.Server,
			Error: logging.Error, App: logging.App, Auth: logging.Auth, Audit: logging.Audit,
			Security: logging.Security, Debug: logging.Debug,
			Protocol: logging.Protocol,
			Custom:   logging.Defaults.Custom, Rotate: logging.Defaults.Rotate, Keep: logging.Defaults.Keep,
			IncludeDebug: logging.Remote.IncludeDebug,
			Syslog: CanonicalSyslogConfig{
				Enabled: logging.Remote.Syslog.Enabled, ForwardDebug: logging.Remote.Syslog.ForwardDebug,
				Address: logging.Remote.Syslog.Address, Transport: logging.Remote.Syslog.Transport,
				AppName: logging.Remote.Syslog.AppName, Facility: logging.Remote.Syslog.Facility,
				TLSVerifyPeer:     logging.Remote.Syslog.TLS.VerifyPeer,
				TLSCAFile:         logging.Remote.Syslog.TLS.CAFile,
				TLSClientCertFile: logging.Remote.Syslog.TLS.ClientCertFile,
				TLSClientKeyFile:  logging.Remote.Syslog.TLS.ClientKeyFile,
			},
		}
		if err := value.Decode(&logConfig); err != nil {
			return fmt.Errorf("decode canonical log settings: %w", err)
		}
		cfg.Log.Dir = logConfig.Dir
		cfg.Log.Level = logConfig.Level
		logging.Level = logConfig.Level
		logging.Access, logging.Server, logging.Error = logConfig.Access, logConfig.Server, logConfig.Error
		logging.App, logging.Auth, logging.Audit = logConfig.App, logConfig.Auth, logConfig.Audit
		logging.Security, logging.Debug = logConfig.Security, logConfig.Debug
		logging.Protocol = logConfig.Protocol
		logging.Defaults = LoggingDefaultsConfig{Custom: logConfig.Custom, Rotate: logConfig.Rotate, Keep: logConfig.Keep}
		logging.Remote.IncludeDebug = logConfig.IncludeDebug
		logging.Remote.Syslog = SyslogRemoteConfig{
			Enabled: logConfig.Syslog.Enabled, ForwardDebug: logConfig.Syslog.ForwardDebug,
			Address: logConfig.Syslog.Address, Transport: logConfig.Syslog.Transport,
			AppName: logConfig.Syslog.AppName, Facility: logConfig.Syslog.Facility,
			TLS: SyslogTLSConfig{
				VerifyPeer: logConfig.Syslog.TLSVerifyPeer, CAFile: logConfig.Syslog.TLSCAFile,
				ClientCertFile: logConfig.Syslog.TLSClientCertFile,
				ClientKeyFile:  logConfig.Syslog.TLSClientKeyFile,
			},
		}
	}
	return nil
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
// under geoip / security.blocklists respectively.
type DataConfig struct {
	Dir   string          `yaml:"dir"`
	CVE   CVEDataConfig   `yaml:"cve"`
	Trivy TrivyDataConfig `yaml:"trivy"`
}

// LogConfig contains the log directory selected before logger initialization.
type LogConfig struct {
	Dir   string `yaml:"dir"`
	Level string `yaml:"level"`
}

type canonicalLogConfig struct {
	Dir          string                                  `yaml:"dir"`
	Level        string                                  `yaml:"level"`
	Access       LogFileConfig                           `yaml:"access"`
	Server       LogFileConfig                           `yaml:"server"`
	Error        LogFileConfig                           `yaml:"error"`
	App          LogFileConfig                           `yaml:"app"`
	Auth         LogFileConfig                           `yaml:"auth"`
	Audit        AuditLogFileConfig                      `yaml:"audit"`
	Security     LogFileConfig                           `yaml:"security"`
	Debug        LogFileConfig                           `yaml:"debug"`
	Protocol     map[string]map[string]ProtocolLogConfig `yaml:"protocol"`
	Custom       string                                  `yaml:"custom"`
	Rotate       string                                  `yaml:"rotate"`
	Keep         string                                  `yaml:"keep"`
	IncludeDebug bool                                    `yaml:"include_debug"`
	Syslog       CanonicalSyslogConfig                   `yaml:"syslog"`
}

type CanonicalSyslogConfig struct {
	Enabled           bool   `yaml:"enabled"`
	ForwardDebug      bool   `yaml:"forward_debug"`
	Address           string `yaml:"address"`
	Transport         string `yaml:"transport"`
	AppName           string `yaml:"app_name"`
	Facility          string `yaml:"facility"`
	TLSVerifyPeer     bool   `yaml:"tls_verify_peer"`
	TLSCAFile         string `yaml:"tls_ca_file"`
	TLSClientCertFile string `yaml:"tls_client_cert_file"`
	TLSClientKeyFile  string `yaml:"tls_client_key_file"`
}

// CVEDataConfig configures the CVE (NVD) feed per AI.md PART 20.
type CVEDataConfig struct {
	// Source is the CVE feed URL. Empty means use the compiled-in
	// NVD CVE API 2.0 default (cve.NVDAPIURL).
	Source string `yaml:"source"`
	APIKey string `yaml:"api_key,omitempty"`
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
	CSRF             CSRFConfig        `yaml:"csrf"`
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
	// ClearSiteDataOnTokenRevocation controls cache and storage clearing after token revocation.
	ClearSiteDataOnTokenRevocation bool `yaml:"clear_site_data_on_token_revocation"`
	// ClearSiteDataOnConsentWithdrawal controls cache and storage clearing after consent withdrawal.
	ClearSiteDataOnConsentWithdrawal bool `yaml:"clear_site_data_on_consent_withdrawal"`
	// ClearSiteDataExecutionContexts also reloads open SPA tabs on token revocation.
	ClearSiteDataExecutionContexts bool `yaml:"clear_site_data_execution_contexts"`
	// NELEnabled emits the Network Error Logging header.
	NELEnabled bool `yaml:"nel_enabled"`
	// NELMaxAgeSeconds defaults to 2592000 (30 days).
	NELMaxAgeSeconds int `yaml:"nel_max_age_seconds"`
	// NELIncludeSubdomains applies the policy to subdomains too.
	NELIncludeSubdomains bool `yaml:"nel_include_subdomains"`
	// NELSampleRate is 0.0..1.0 — sample failures to control report volume.
	NELSampleRate float64 `yaml:"nel_sample_rate"`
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
		ContentTypeOptions:               "nosniff",
		FrameOptions:                     "SAMEORIGIN",
		XSSProtection:                    "1; mode=block",
		ReferrerPolicy:                   "strict-origin-when-cross-origin",
		COOP:                             "unsafe-none",
		COEP:                             "unsafe-none",
		CORP:                             "cross-origin",
		OriginAgentCluster:               true,
		CrossDomainPolicies:              "none",
		DNSPrefetchControl:               "",
		HonorSecGPC:                      true,
		HonorDNT:                         false,
		SecFetchValidation:               true,
		ServerTimingInDebugOnly:          true,
		ClearSiteDataOnTokenRevocation:   true,
		ClearSiteDataOnConsentWithdrawal: true,
		ClearSiteDataExecutionContexts:   false,
		NELEnabled:                       true,
		NELMaxAgeSeconds:                 2592000,
		NELIncludeSubdomains:             true,
		NELSampleRate:                    1.0,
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
	Token     string           `yaml:"token"`
	Port      string           `yaml:"port"`
	PIDFile   bool             `yaml:"pid"`
	CORS      ServerCORSConfig `yaml:"cors"`
	AdminPath string           `yaml:"admin_path"`
	FQDN      string           `yaml:"fqdn"`
	BaseURL   string           `yaml:"baseurl"`
	Address   string           `yaml:"address"`
	Mode      string           `yaml:"mode"`
	// APIVersion is the live version prefix for API routes under /api/.
	APIVersion string `yaml:"api_version"`
	// Daemonize forks the process and detaches from the terminal on startup.
	// Default false — modern service managers (systemd, launchd, runit) prefer foreground.
	// Ignored when started via --service start (service manager controls daemonization).
	Daemonize    bool               `yaml:"daemonize"`
	Metrics      MetricsConfig      `yaml:"metrics"`
	Logging      LoggingConfig      `yaml:"logs"`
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
	Webhooks WebhooksConfig `yaml:"-"`
}

// UnmarshalYAML accepts only the canonical flat webhook keys defined by PART 12.
func (c *ContactEntry) UnmarshalYAML(node *yaml.Node) error {
	type contactFields struct {
		Email string `yaml:"email"`
	}
	var fields contactFields
	if err := node.Decode(&fields); err != nil {
		return err
	}
	c.Email = fields.Email
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index].Value, node.Content[index+1]
		if !strings.HasPrefix(key, "webhooks_") {
			continue
		}
		name := strings.TrimPrefix(key, "webhooks_")
		secret := strings.HasSuffix(name, "_secret")
		if secret {
			name = strings.TrimSuffix(name, "_secret")
		}
		if name == "" || !knownWebhookTransport(name) {
			continue
		}
		var text string
		if err := value.Decode(&text); err != nil {
			return fmt.Errorf("contact webhook %q must be a string: %w", key, err)
		}
		setWebhook(&c.Webhooks, name, text, secret)
	}
	return nil
}

func knownWebhookTransport(name string) bool {
	switch strings.ToLower(name) {
	case "telegram", "discord", "slack", "mattermost", "pushover", "gotify", "generic":
		return true
	default:
		return false
	}
}

func setWebhook(webhooks *WebhooksConfig, name, value string, secret bool) {
	var target *string
	switch name {
	case "telegram":
		if secret {
			target = &webhooks.TelegramSecret
		} else {
			target = &webhooks.Telegram
		}
	case "discord":
		if secret {
			target = &webhooks.DiscordSecret
		} else {
			target = &webhooks.Discord
		}
	case "slack":
		if secret {
			target = &webhooks.SlackSecret
		} else {
			target = &webhooks.Slack
		}
	case "mattermost":
		if secret {
			target = &webhooks.MattermostSecret
		} else {
			target = &webhooks.Mattermost
		}
	case "pushover":
		if secret {
			target = &webhooks.PushoverSecret
		} else {
			target = &webhooks.Pushover
		}
	case "gotify":
		if secret {
			target = &webhooks.GotifySecret
		} else {
			target = &webhooks.Gotify
		}
	case "generic":
		if secret {
			target = &webhooks.GenericSecret
		} else {
			target = &webhooks.Generic
		}
	default:
		if webhooks.Custom == nil {
			webhooks.Custom = make(map[string]WebhookTransport)
		}
		custom := webhooks.Custom[name]
		if secret {
			custom.Secret = value
		} else {
			custom.URL = value
		}
		webhooks.Custom[name] = custom
	}
	if target != nil {
		*target = value
	}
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

// ResolveContactRoleForFQDN resolves a contact role and expands its canonical
// admin or security mailbox default with the effective public hostname.
func ResolveContactRoleForFQDN(cfg *AppConfig, role, fqdn string) ResolvedContact {
	resolved := ResolveContactRole(cfg, role)
	fqdn = strings.TrimSpace(fqdn)
	if net.ParseIP(fqdn) != nil {
		fqdn = ""
	}
	if resolved.Email == "" {
		if fqdn != "" && cfg != nil && (role == "admin" || role == "security" || role == "abuse" || role == "general") {
			resolved.Email = "webmaster@" + fqdn
		}
		return resolved
	}
	if resolved.Email != "security@{fqdn}" && resolved.Email != "webmaster@{fqdn}" {
		return resolved
	}
	if fqdn != "" {
		resolved.Email = strings.ReplaceAll(resolved.Email, "{fqdn}", fqdn)
		return resolved
	}
	if cfg == nil {
		return resolved
	}
	copy := *cfg
	copy.Server.Contact.Security.Email = ""
	copy.Server.Contact.Admin.Email = ""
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

// GetRetentionPeriod resolves the configured localized statement or its
// translated built-in default.
func (p *PrivacyConfig) GetRetentionPeriod(language string) string {
	if p != nil {
		if text := p.Retention.Period.ForLanguage(language); text != "" {
			return text
		}
	}
	return i18n.Translate(language, "privacy.retention.period")
}

// GetAnalyticsDescription returns the localized analytics text and the
// not-sold or sold suffix selected by the privacy data policy.
func (p *PrivacyConfig) GetAnalyticsDescription(lang string) string {
	suffix := "privacy.cookies.analytics_suffix_not_sold"
	if p.Data.Sold {
		suffix = "privacy.cookies.analytics_suffix_sold"
	}
	return i18n.Translate(lang, "privacy.cookies.analytics") + " " + i18n.Translate(lang, suffix)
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
	Period            LocalizedText `yaml:"period"`
	ExportAvailable   bool          `yaml:"export_available"`
	DeletionAvailable bool          `yaml:"deletion_available"`
}

// LocalizedText accepts one string for every language or a locale-to-string
// map with an optional default entry.
type LocalizedText struct {
	Text   string            `yaml:"-"`
	Values map[string]string `yaml:"-"`
}

func (value *LocalizedText) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		return node.Decode(&value.Text)
	}
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("localized text must be a string or mapping")
	}
	value.Values = make(map[string]string, len(node.Content)/2)
	for index := 0; index+1 < len(node.Content); index += 2 {
		var text string
		if err := node.Content[index+1].Decode(&text); err != nil {
			return fmt.Errorf("localized text %s must be a string: %w", node.Content[index].Value, err)
		}
		value.Values[node.Content[index].Value] = text
	}
	return nil
}

func (value LocalizedText) MarshalYAML() (any, error) {
	if value.Values == nil {
		return value.Text, nil
	}
	return value.Values, nil
}

// ForLanguage selects the request language, then the explicit default entry.
func (value LocalizedText) ForLanguage(language string) string {
	if value.Values == nil {
		return value.Text
	}
	if text := value.Values[language]; text != "" {
		return text
	}
	return value.Values["default"]
}

// ForLanguageWithFallback resolves localized text by request language,
// configured default, English, then the first locale in sorted order.
func (value LocalizedText) ForLanguageWithFallback(language, defaultLanguage string) string {
	if value.Values == nil {
		return value.Text
	}
	for _, candidate := range []string{language, defaultLanguage, "en"} {
		if text := value.Values[candidate]; text != "" {
			return text
		}
	}
	keys := make([]string, 0, len(value.Values))
	for language := range value.Values {
		if language != "default" {
			keys = append(keys, language)
		}
	}
	sort.Strings(keys)
	if len(keys) > 0 {
		return value.Values[keys[0]]
	}
	return ""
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
	Title       string                 `yaml:"title"`
	Tagline     LocalizedText          `yaml:"tagline"`
	Description LocalizedText          `yaml:"description"`
	LogoURL     string                 `yaml:"logo"`
	FaviconURL  string                 `yaml:"favicon"`
	Content     BrandingContentConfigs `yaml:"content"`
}

type BrandingContentConfigs map[string]BrandingContentConfig

func (contents *BrandingContentConfigs) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("branding.content must be a mapping")
	}
	parsed := make(BrandingContentConfigs)
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index].Value, node.Content[index+1]
		if strings.HasSuffix(key, "_format") {
			name := strings.TrimSuffix(key, "_format")
			entry := parsed[name]
			if err := value.Decode(&entry.Format); err != nil {
				return fmt.Errorf("branding.content.%s must be a string: %w", key, err)
			}
			parsed[name] = entry
			continue
		}
		marker := strings.LastIndex(key, "_body_")
		language := "default"
		if marker < 0 && strings.HasSuffix(key, "_body") {
			marker = len(key) - len("_body")
		} else if marker > 0 {
			language = key[marker+len("_body_"):]
		}
		if marker > 0 {
			name := key[:marker]
			if language == "" {
				return fmt.Errorf("branding.content.%s has an empty language suffix", key)
			}
			entry := parsed[name]
			mergeBrandingBody(&entry.Body, language, value)
			parsed[name] = entry
			continue
		}
		var legacy BrandingContentConfig
		if err := value.Decode(&legacy); err != nil {
			return fmt.Errorf("branding.content.%s: %w", key, err)
		}
		parsed[key] = legacy
	}
	*contents = parsed
	return nil
}

func mergeBrandingBody(body *yaml.Node, language string, value *yaml.Node) {
	if value.Kind == yaml.MappingNode {
		if body.Kind != yaml.MappingNode {
			*body = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		}
		mergeMissingConfigNodes(body, value)
		return
	}
	if body.Kind != yaml.MappingNode {
		*body = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	}
	setConfigNode(body, language, cloneYAMLNode(value))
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
		warnConfigReplaced("seo.verification."+provider, code, "(dropped: invalid format)")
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
			warnConfigReplaced("seo.verification.custom", attribute, "(dropped: needs exactly one of name/property)")
		case content == "" || len(content) > 256:
			warnConfigReplaced("seo.verification.custom", attribute, "(dropped: content empty or over 256 chars)")
		case !seoCustomTagNamePattern.MatchString(attribute):
			warnConfigReplaced("seo.verification.custom", attribute, "(dropped: invalid attribute name)")
		default:
			valid = append(valid, SEOCustomVerificationTag{Name: name, Property: property, Content: content})
		}
	}
	return valid
}

// TorConfig contains Tor hidden service settings per AI.md PART 31.
// The hidden service is auto-enabled when the Tor binary is found.
type TorConfig struct {
	// Enabled activates the hidden service when a Tor binary is available.
	Enabled bool `yaml:"enabled"`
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
	// SAMAddress is the explicitly configured SAMv3 bridge address for Model B,
	// used only when no i2pd binary is found. Empty disables Model B.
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
// Supported drivers are SQLite, libSQL, PostgreSQL, MySQL/MariaDB, and MSSQL.
type DatabaseConfig struct {
	// Driver selects the database backend.
	// Accepted values are the aliases listed in AI.md PART 10 Database Drivers.
	Driver string `yaml:"driver"`
	// Host, Port, Name, Username, Password, and SSLMode are alternate remote
	// connection settings used when URL is empty.
	Host     string `yaml:"host"`
	Port     string `yaml:"port"`
	Name     string `yaml:"name"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	SSLMode  string `yaml:"sslmode"`
	// URL is the complete connection string; credentials are stored in secrets.yml.
	URL     string `yaml:"url"`
	SSLCA   string `yaml:"ssl_ca"`
	SSLCert string `yaml:"ssl_cert"`
	SSLKey  string `yaml:"ssl_key"`
	// Token is the libsql auth token when URL does not embed authToken.
	// It is stored in secrets.yml.
	Token string `yaml:"token"`
	// Pool holds the connection pool settings applied by src/db.
	Pool DatabasePoolConfig `yaml:"pool"`
	// Cache controls the required local SQLite mirror for remote databases.
	Cache DatabaseCacheConfig `yaml:"cache"`
	// SlowQueryThreshold is the minimum query duration, as a Go duration
	// string, that triggers a slow-query warning log. Applies regardless of
	// debug.log_queries. Empty or unparseable falls back to 1s.
	SlowQueryThreshold string `yaml:"-"`
}

// DatabaseCacheConfig describes the always-on local SQLite mirror for a remote
// database.
type DatabaseCacheConfig struct {
	Path         string `yaml:"path"`
	SyncInterval string `yaml:"sync_interval"`
	MaxAge       string `yaml:"max_age"`
}

func DefaultDatabaseCacheConfig() DatabaseCacheConfig {
	return DatabaseCacheConfig{Path: "{data_dir}/db/cache.db", SyncInterval: "30s", MaxAge: "1h"}
}

func resolveDatabaseDriverFromURL(cfg *AppConfig, root *yaml.Node) {
	connection := strings.TrimSpace(cfg.Database.URL)
	if connection == "" {
		return
	}
	selected := databaseDriverFromURL(connection)
	driverNode := findConfigNode(root, "db.driver")
	if driverNode != nil && cfg.Database.NormalizedDriver() != selected {
		slog.Warn("db.url scheme overrides db.driver")
	}
	cfg.Database.Driver = selected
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
	switch strings.ToLower(strings.TrimSpace(d.Driver)) {
	case "sqlite", "sqlite2", "sqlite3", "":
		return "sqlite"
	case "libsql", "turso":
		return "libsql"
	case "postgres", "pgsql", "postgresql":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "mssql", "sqlserver":
		return "mssql"
	default:
		return strings.ToLower(strings.TrimSpace(d.Driver))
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
	CookieKeyRotation    TaskScheduleConfig `yaml:"cookie_key_rotation"`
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
	HealthProbe          TaskScheduleConfig `yaml:"health_probe"`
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
	Enabled bool              `yaml:"enabled"`
	Loki    MetricsLokiConfig `yaml:"loki"`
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

type MetricsLokiConfig struct {
	Debug bool `yaml:"debug"`
}

type canonicalMetricsConfig struct {
	Enabled              bool                        `yaml:"enabled"`
	Root                 MetricsRootConfig           `yaml:"root"`
	AllowUnauthenticated bool                        `yaml:"allow_unauthenticated"`
	Prometheus           CanonicalMetricsTokenConfig `yaml:"prometheus"`
	Grafana              CanonicalMetricsTokenConfig `yaml:"grafana"`
	Loki                 CanonicalMetricsLokiConfig  `yaml:"loki"`
	IncludeSystem        bool                        `yaml:"include_system"`
	IncludeRuntime       bool                        `yaml:"include_runtime"`
	DurationBuckets      []float64                   `yaml:"duration_buckets"`
	SizeBuckets          []float64                   `yaml:"size_buckets"`
}

type CanonicalMetricsTokenConfig struct {
	Token string `yaml:"token"`
}

type CanonicalMetricsLokiConfig struct {
	URL         string                     `yaml:"url"`
	Token       CanonicalMetricsLokiTokens `yaml:"token"`
	Enabled     bool                       `yaml:"enabled"`
	Debug       bool                       `yaml:"debug"`
	Tenant      string                     `yaml:"tenant"`
	Username    string                     `yaml:"username"`
	Password    string                     `yaml:"password"`
	Environment string                     `yaml:"environment"`
}

type CanonicalMetricsLokiTokens struct {
	Push string `yaml:"push"`
	Pull string `yaml:"pull"`
}

// LogFileConfig configures a single log file per AI.md PART 11.
type LogFileConfig struct {
	// Enabled controls whether this log file is written (true by default).
	Enabled bool `yaml:"enabled"`
	// Filename is the base file name (e.g. "access.log").
	Filename string `yaml:"file"`
	// Format is the output format (varies by log type).
	Format string `yaml:"type"`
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
	Access   LogFileConfig                           `yaml:"access"`
	Server   LogFileConfig                           `yaml:"server"`
	Error    LogFileConfig                           `yaml:"error"`
	App      LogFileConfig                           `yaml:"app"`
	Auth     LogFileConfig                           `yaml:"auth"`
	Audit    AuditLogFileConfig                      `yaml:"audit"`
	Security LogFileConfig                           `yaml:"security"`
	Debug    LogFileConfig                           `yaml:"debug"`
	Protocol map[string]map[string]ProtocolLogConfig `yaml:"protocol"`
	Remote   RemoteLoggingConfig                     `yaml:"remote"`
}

// ProtocolLogConfig selects the conventional file and format for one
// declared protocol service stream.
type ProtocolLogConfig struct {
	Filename string `yaml:"file"`
	Format   string `yaml:"type"`
}

type RemoteLoggingConfig struct {
	IncludeDebug bool               `yaml:"include_debug"`
	Loki         LokiRemoteConfig   `yaml:"loki"`
	Syslog       SyslogRemoteConfig `yaml:"syslog"`
}

type LokiRemoteConfig struct {
	Enabled  bool                 `yaml:"enabled"`
	PushURL  string               `yaml:"push_url"`
	TenantID string               `yaml:"tenant_id"`
	Auth     LokiRemoteAuthConfig `yaml:"auth"`
	Labels   LokiRemoteLabels     `yaml:"labels"`
}

type LokiRemoteAuthConfig struct {
	Type        string `yaml:"type"`
	BearerToken string `yaml:"bearer_token"`
	Username    string `yaml:"username"`
	Password    string `yaml:"password"`
}

type LokiRemoteLabels struct {
	Environment string `yaml:"environment"`
}

type SyslogRemoteConfig struct {
	Enabled      bool            `yaml:"enabled"`
	ForwardDebug bool            `yaml:"forward_debug"`
	Address      string          `yaml:"address"`
	Transport    string          `yaml:"transport"`
	AppName      string          `yaml:"app_name"`
	Facility     string          `yaml:"facility"`
	TLS          SyslogTLSConfig `yaml:"tls"`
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

// SecurityConfig contains root security settings and the secrets.yml encryption key.
type SecurityConfig struct {
	Allowlist      []AllowlistEntry      `yaml:"allowlist"`
	BlockedIPs     []BlockedIPEntry      `yaml:"blocked_ips"`
	AbuseDetection AbuseDetectionConfig  `yaml:"-"`
	Blocklists     BlocklistsConfig      `yaml:"blocklists"`
	Reports        SecurityReportsConfig `yaml:"reports"`
	// EncryptionKey is the base64-encoded 32-byte AES-256-GCM key used to encrypt
	// sensitive at-rest data, per AI.md PART 11.
	// Auto-generated via crypto/rand on first run and persisted to secrets.yml.
	EncryptionKey        string `yaml:"encryption_key"`
	EncryptionKeyVersion string `yaml:"encryption_key_version"`
	// PreviousEncryptionKey is the pre-rotation encryption key, kept for the
	// 30-day grace period described in AI.md PART 11 "Secret Rotation" so any
	// at-rest data not yet re-encrypted under the new key remains decryptable.
	PreviousEncryptionKey string `yaml:"-"`
	// PreviousEncryptionKeyUntil is the Unix timestamp the grace period above ends.
	PreviousEncryptionKeyUntil int64 `yaml:"-"`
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
	// MinSamples is the per-host request threshold before a learned host counts toward wildcard inference.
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
	MaxPathLength   int    `yaml:"max_path_length"`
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

// MinimumAuditRetentionMonths returns the strictest audit retention floor
// required by the enabled standards, or zero when no standard sets one.
func (c ComplianceConfig) MinimumAuditRetentionMonths() int {
	months := 0
	if c.GDPR || c.CCPA || c.SOC2 || c.PCIDSS {
		months = 12
	}
	if c.ISO27001 && months < 36 {
		months = 36
	}
	if c.HIPAA && months < 72 {
		months = 72
	}
	return months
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
	current                                *AppConfig
	mu                                     sync.RWMutex
	configPath                             string
	configurationMigrationDegraded         atomic.Bool
	configurationCredentialMigrationFailed atomic.Bool
	configurationAliasConflict             atomic.Bool
	secretsUnreadable                      atomic.Bool
	secretsParseFailed                     atomic.Bool
)

// ConfigurationMigrationDegraded reports whether a recoverable encrypted
// credential migration was preserved for operator repair.
func ConfigurationMigrationDegraded() bool {
	return configurationMigrationDegraded.Load()
}

// DefaultConfig returns the default configuration
func DefaultConfig() *AppConfig {
	hostname := ""
	if detectedHostname, err := os.Hostname(); err == nil {
		hostname = detectedHostname
	}
	return &AppConfig{
		Lang:     "auto",
		Database: DatabaseConfig{Driver: "sqlite", Host: "localhost", Name: "ipgaze", Username: "ipgaze", Pool: DefaultDatabasePoolConfig(), Cache: DefaultDatabaseCacheConfig(), SlowQueryThreshold: "1s"},
		Update:   UpdateConfig{Branch: "stable"},
		Tokens:   OwnerTokensConfig{MaxLinked: 25, CookieMaxAge: "1y", IdlePurgeDays: 0},
		Notify:   defaultServerNotificationsConfig(),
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
				Help: HelpPageConfig{},
			},
			Port:    "",
			PIDFile: true,
			Restore: RestoreConfig{
				MaxArchiveSize: "20GB", MaxExpandedSize: "50GB", MaxFiles: 1000000,
				MaxPathLength: 4096,
			},
			FQDN:       hostname,
			Address:    "[::]",
			Mode:       "production",
			APIVersion: "v1",
			Tor: TorConfig{
				Enabled:                   true,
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
				SAMAddress:       "",
				VirtualPort:      80,
				InboundLength:    3,
				OutboundLength:   3,
				InboundQuantity:  5,
				OutboundQuantity: 5,
				SignatureType:    7,
				BootstrapTimeout: 300,
			},
			Metrics: MetricsConfig{
				Enabled:         true,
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
				Protocol: map[string]map[string]ProtocolLogConfig{
					"smtp": {"delivery": {Filename: "maillog", Format: "text"}},
				},
				Remote: RemoteLoggingConfig{
					Loki: LokiRemoteConfig{
						Auth: LokiRemoteAuthConfig{Type: "none"},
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
				AvailableLanguages: append([]string(nil), i18n.SupportedLocales...),
			},
			Contact: ContactConfig{
				Admin:    ContactEntry{Email: "webmaster@{fqdn}"},
				Security: ContactEntry{Email: "security@{fqdn}"},
			},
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
		Security: SecurityConfig{Blocklists: BlocklistsConfig{Enabled: true}, Reports: SecurityReportsConfig{RetentionDays: 365}, AbuseDetection: AbuseDetectionConfig{
			RequestFlood: RequestFloodConfig{Multiplier: 10, Window: "60s", BlockDuration: "1h"},
		}},
		Privacy: PrivacyConfig{
			Content: builtinPrivacy,
			Data: DataPolicy{
				Sold:           false,
				StoredOnServer: true,
				Sharing: []SharingCondition{
					{Condition: "analytics", When: "Tracking configured (tracking.type set) AND user consents", Data: "Anonymized: page views, browser type, country"},
					{Condition: "email", When: "SMTP configured for sending emails", Data: "Email address, message content"},
					{Condition: "user_initiated", When: "User explicitly shares content (social buttons, exports)", Data: "Whatever user chooses to share"},
				},
			},
			Retention: RetentionPolicy{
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
			CSRF: CSRFConfig{Enabled: true, Secure: "auto", ExemptPaths: []string{}},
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
				Source: "https://services.nvd.nist.gov/rest/json/cves/2.0",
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
	configurationCredentialMigrationFailed.Store(false)
	configurationAliasConflict.Store(false)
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
	var primaryDocument yaml.Node
	primaryParseErr := yaml.Unmarshal(data, &primaryDocument)
	primaryIsMapping := primaryParseErr == nil && len(primaryDocument.Content) > 0 && primaryDocument.Content[0].Kind == yaml.MappingNode
	primaryMigrationValid := primaryIsMapping
	if migrationWritable {
		if primaryIsMapping {
			preserveDNSAliases := legacyDNSProviderAliasesConflictAcrossFiles(path, data)
			if preserveDNSAliases {
				configurationMigrationDegraded.Store(true)
			}
			data = migrateLegacyKeysMode(path, data, true, preserveDNSAliases)
			migrateLegacyDropInKeys(path, preserveDNSAliases)
			data, err = migrateLegacySecrets(path, data)
			if err != nil {
				var typeErr *yaml.TypeError
				if !errors.As(err, &typeErr) {
					return nil, err
				}
				slog.Error("configuration contains invalid field types; skipping legacy migration", "file", path)
				primaryMigrationValid = false
			}
		} else {
			slog.Error("configuration file is unparseable; skipping this layer", "file", path, "line", configParseErrorLine(primaryParseErr))
			data = []byte("{}\n")
		}
		if primaryMigrationValid {
			data = migrateConfiguredSecrets(path, data)
		}
	} else {
		slog.Warn("configuration directory is read-only; automatic migration skipped for this start", "directory", filepath.Dir(path))
		if !primaryIsMapping {
			slog.Error("configuration file is unparseable; skipping this layer", "file", path, "line", configParseErrorLine(primaryParseErr))
			data = []byte("{}\n")
		}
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
		Security struct {
			EncryptionKey string `yaml:"encryption_key"`
		} `yaml:"security"`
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
	secretKey := findConfigNode(root, "security.encryption_key")
	if secretKey == nil {
		secretKey = findConfigNode(root, "server.security.encryption_key")
	}
	legacyEncryptionKey := legacy.Security.EncryptionKey
	if legacyEncryptionKey == "" {
		legacyEncryptionKey = legacy.Server.Security.EncryptionKey
	}
	missing := func(node *yaml.Node) bool {
		return node == nil || node.Tag == "!!null" || node.Value == ""
	}
	migrateToken := legacy.Server.Token != "" && missing(secretToken)
	migrateKey := legacyEncryptionKey != "" && missing(secretKey)
	if !migrateToken && !migrateKey {
		return content, nil
	}
	updates := make([]yamlPathValue, 0, 3)
	if migrateToken {
		updates = append(updates, yamlPathValue{key: "server.token", value: legacy.Server.Token})
	}
	if migrateKey {
		updates = append(updates,
			yamlPathValue{key: "security.encryption_key", value: legacyEncryptionKey},
			yamlPathValue{key: "security.encryption_key_version", value: "1"},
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

func marshalConfigYAMLNode(node *yaml.Node) ([]byte, error) {
	var output bytes.Buffer
	encoder := yaml.NewEncoder(&output)
	encoder.SetIndent(2)
	if err := encoder.Encode(node); err != nil {
		return nil, err
	}
	if err := encoder.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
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
		encoded, err := marshalConfigYAMLNode(value)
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
	encoded, err := marshalConfigYAMLNode(entry)
	if err != nil {
		return nil, err
	}
	indent := 0
	if parentPath != "" {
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
		for _, line := range lines {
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
	if prefix == "" {
		additions := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for index := 0; index+1 < len(updated.Content); index += 2 {
			name, next := updated.Content[index].Value, updated.Content[index+1]
			if configNodeEntry(original, name) == nil {
				additions.Content = append(additions.Content, cloneYAMLNode(updated.Content[index]), cloneYAMLNode(next))
			}
		}
		if len(additions.Content) > 0 {
			resetYAMLNodePositions(additions)
			encoded, err := marshalConfigYAMLNode(additions)
			if err != nil {
				return nil, err
			}
			if len(content) == 0 {
				return encoded, nil
			}
			var document yaml.Node
			if err := yaml.Unmarshal(content, &document); err != nil {
				return nil, fmt.Errorf("parse YAML source while adding migrated root keys")
			}
			if len(document.Content) == 0 {
				insertAt := 0
				if lineEnd := bytes.IndexByte(content, '\n'); lineEnd >= 0 && bytes.HasPrefix(bytes.TrimSpace(content[:lineEnd]), []byte("#")) {
					insertAt = lineEnd + 1
				}
				updatedContent := make([]byte, 0, len(content)+len(encoded))
				updatedContent = append(updatedContent, content[:insertAt]...)
				updatedContent = append(updatedContent, encoded...)
				updatedContent = append(updatedContent, content[insertAt:]...)
				if len(updatedContent) > 0 && updatedContent[len(updatedContent)-1] != '\n' {
					updatedContent = append(updatedContent, '\n')
				}
				return updatedContent, nil
			}
			if document.Content[0].Kind != yaml.MappingNode {
				return nil, fmt.Errorf("configuration root must be a YAML mapping")
			}
			lastLine := configNodeLastLine(document.Content[0])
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
			block := bytes.TrimSuffix(encoded, []byte("\n"))
			updatedContent := make([]byte, 0, len(content)+len(block)+1)
			updatedContent = append(updatedContent, content[:insertAt]...)
			updatedContent = append(updatedContent, block...)
			updatedContent = append(updatedContent, '\n')
			updatedContent = append(updatedContent, content[insertAt:]...)
			content = updatedContent
		}
	}
	for index := 0; index+1 < len(updated.Content); index += 2 {
		name, next := updated.Content[index].Value, updated.Content[index+1]
		path := pathFor(name)
		previous := configNodeEntry(original, name)
		if previous == nil {
			if prefix == "" {
				continue
			}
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

func resetYAMLNodePositions(node *yaml.Node) {
	if node == nil {
		return
	}
	node.Line = 0
	node.Column = 0
	for _, child := range node.Content {
		resetYAMLNodePositions(child)
	}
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
	dbPort := strings.TrimSpace(os.Getenv("DB_PORT"))
	dbName := strings.TrimSpace(os.Getenv("DB_NAME"))
	dbUser := strings.TrimSpace(os.Getenv("DB_USER"))
	dbPassword := os.Getenv("DB_PASSWORD")
	dbFieldsSet := dbType != "" || legacyDBType != "" || dbHost != "" || dbPort != "" || dbName != "" || dbUser != "" || dbPassword != "" || dbToken != ""
	if databaseURL != "" {
		if dbFieldsSet {
			slog.Warn("DATABASE_URL overrides separate database environment variables", "variables", "DB_TYPE, DB_HOST, DB_PORT, DB_NAME, DB_USER, DB_PASSWORD, DB_TOKEN")
		}
		cfg.Database.URL = databaseURL
		cfg.Database.Driver = databaseDriverFromURL(databaseURL)
		if dbType != "" && normalizeDatabaseDriver(dbType) != cfg.Database.NormalizedDriver() || legacyDBType != "" && normalizeDatabaseDriver(legacyDBType) != cfg.Database.NormalizedDriver() {
			slog.Warn("database connection string scheme overrides DB_TYPE or DATABASE_DRIVER")
		}
	} else {
		if dbType == "" {
			dbType = legacyDBType
		}
		if dbType != "" {
			cfg.Database.Driver = normalizeDatabaseDriver(dbType)
		}
		if dbHost != "" {
			switch {
			case strings.HasPrefix(strings.ToLower(dbHost), "file:") || filepath.IsAbs(dbHost):
				cfg.Database.URL = dbHost
				cfg.Database.Driver = "sqlite"
			case cfg.Database.NormalizedDriver() == "libsql":
				if strings.Contains(dbHost, "://") {
					cfg.Database.URL = dbHost
				} else {
					cfg.Database.URL = "libsql://" + dbHost
				}
			case cfg.Database.NormalizedDriver() == "postgres" || cfg.Database.NormalizedDriver() == "mysql" || cfg.Database.NormalizedDriver() == "mssql":
				cfg.Database.Host = dbHost
			default:
				cfg.Database.Driver = "invalid-url"
				slog.Error("DB_TYPE is required when DB_HOST is a remote host; database URL was rejected", "variable", "DB_TYPE")
			}
		}
		cfg.Database.Port = dbPort
		if dbName != "" {
			cfg.Database.Name = dbName
		}
		if dbUser != "" {
			cfg.Database.Username = dbUser
		}
		if dbPassword != "" {
			cfg.Database.Password = dbPassword
		}
		if dbToken != "" {
			cfg.Database.Token = dbToken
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
	case "postgres", "pgsql", "postgresql":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "mssql":
		return "mssql"
	default:
		return strings.ToLower(strings.TrimSpace(driver))
	}
}

func databaseDriverFromURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if !strings.Contains(lower, "://") && !strings.HasPrefix(lower, "file:") {
		if strings.Contains(lower, ";") && (strings.Contains(lower, "server=") || strings.Contains(lower, "data source=")) {
			return "mssql"
		}
		if strings.Contains(lower, "host=") && !strings.Contains(lower, ";") {
			return "postgres"
		}
		if strings.Contains(lower, "=") || strings.Contains(lower, ";") {
			return "invalid-url"
		}
		return "sqlite"
	}
	scheme := strings.ToLower(strings.SplitN(trimmed, ":", 2)[0])
	switch scheme {
	case "sqlite", "file", "":
		return "sqlite"
	case "libsql", "turso", "http", "https":
		return "libsql"
	case "postgres", "postgresql", "postgresql+pgx":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "sqlserver", "mssql":
		return "mssql"
	default:
		return scheme
	}
}

func seedFirstRunEnvironment(cfg *AppConfig) {
	if value := strings.TrimSpace(os.Getenv("APPLICATION_NAME")); value != "" {
		cfg.Server.Branding.Title = value
	}
	if value := strings.TrimSpace(os.Getenv("APPLICATION_TAGLINE")); value != "" {
		cfg.Server.Branding.Tagline = LocalizedText{Text: value}
	}
	if value := strings.TrimSpace(os.Getenv("I2P_ENABLED")); value != "" {
		cfg.Server.I2P.Enabled = ParseBoolOrDefault("I2P_ENABLED", value, cfg.Server.I2P.Enabled)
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
	if value := os.Getenv("DATABASE_URL"); value != "" && value != cfg.Database.URL {
		slog.Warn("DATABASE_URL differs from the saved connection and is ignored; update db.url to change it")
	}
	if value := os.Getenv("CACHE_URL"); value != "" && value != cfg.Cache.URL {
		slog.Warn("CACHE_URL differs from the saved connection and is ignored; update cache.url to change it")
	}
	if value := os.Getenv("DATABASE_DRIVER"); value != "" && normalizeDatabaseDriver(value) != cfg.Database.NormalizedDriver() {
		slog.Warn("DATABASE_DRIVER differs from the saved connection and is ignored; update db.driver to change it")
	}
	if value := strings.TrimSpace(os.Getenv("DB_TYPE")); value != "" && normalizeDatabaseDriver(value) != cfg.Database.NormalizedDriver() {
		slog.Warn("init-only connection environment variable differs from saved config and is ignored", "variable", "DB_TYPE")
	}
	if value := strings.TrimSpace(os.Getenv("DB_HOST")); value != "" {
		saved := value
		if cfg.Database.NormalizedDriver() == "libsql" && !strings.Contains(value, "://") {
			saved = "libsql://" + value
		}
		mismatch := saved != cfg.Database.URL
		if cfg.Database.NormalizedDriver() != "sqlite" && cfg.Database.NormalizedDriver() != "libsql" {
			mismatch = value != cfg.Database.Host
		}
		if mismatch {
			slog.Warn("init-only connection environment variable differs from saved config and is ignored", "variable", "DB_HOST")
		}
	}
	for _, item := range []struct{ name, value, saved string }{
		{"DB_PORT", os.Getenv("DB_PORT"), cfg.Database.Port},
		{"DB_NAME", os.Getenv("DB_NAME"), cfg.Database.Name},
		{"DB_USER", os.Getenv("DB_USER"), cfg.Database.Username},
		{"DB_PASSWORD", os.Getenv("DB_PASSWORD"), cfg.Database.Password},
		{"DB_TOKEN", os.Getenv("DB_TOKEN"), cfg.Database.Token},
	} {
		if value := strings.TrimSpace(item.value); value != "" && value != item.saved {
			slog.Warn("init-only connection environment variable differs from saved config and is ignored", "variable", item.name)
		}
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
		{key: "cookie_key_rotation", task: &tasks.CookieKeyRotation},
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
		{key: "health_probe", task: &tasks.HealthProbe},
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
	if version := strings.TrimSpace(cfg.Server.APIVersion); !validAPIVersion(version) {
		warnConfigReplaced("server.api_version", cfg.Server.APIVersion, def.Server.APIVersion)
		cfg.Server.APIVersion = def.Server.APIVersion
	} else {
		cfg.Server.APIVersion = version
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
	validateBrandingLocalizedText("server.branding.tagline", &cfg.Server.Branding.Tagline, cfg.Server.I18n.AvailableLanguages)
	validateBrandingLocalizedText("server.branding.description", &cfg.Server.Branding.Description, cfg.Server.I18n.AvailableLanguages)
	validateRestoreConfig(&cfg.Server.Restore, def.Server.Restore)
	validateGeoIPConfig(&cfg.GeoIP, def.GeoIP)
	validateContactWebhookURLs(cfg)
	validateLetsEncryptDomains(&cfg.Server.SSL.LetsEncrypt, def.Server.SSL.LetsEncrypt)
	validateLetsEncryptChallenge(&cfg.Server.SSL.LetsEncrypt, def.Server.SSL.LetsEncrypt)
	if cfg.Server.Logging.Audit.Filename != "" && !auditFilenamePattern.MatchString(cfg.Server.Logging.Audit.Filename) {
		warnConfigReplaced("log.audit.file", cfg.Server.Logging.Audit.Filename, def.Server.Logging.Audit.Filename)
		cfg.Server.Logging.Audit.Filename = def.Server.Logging.Audit.Filename
	}
	if cfg.Server.Logging.Audit.Group != "" && !auditGroupPattern.MatchString(cfg.Server.Logging.Audit.Group) {
		warnConfigReplaced("log.audit.group", cfg.Server.Logging.Audit.Group, "")
		cfg.Server.Logging.Audit.Group = ""
	}
	validateProtocolLogging(&cfg.Server.Logging, def.Server.Logging)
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
		warnConfigReplaced("compression.level", compression.Level, def.Server.Compression.Level)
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
		warnConfigReplaced("ssl.min_version", cfg.Server.SSL.MinVersion, def.Server.SSL.MinVersion)
		cfg.Server.SSL.MinVersion = def.Server.SSL.MinVersion
	}
	branch := cfg.Update.Branch
	if strings.TrimSpace(branch) == "" {
		branch = "stable"
	}
	canonicalBranch, validBranch := updatechannel.Normalize(branch)
	if !validBranch {
		warnConfigReplaced("update.branch", branch, "stable")
		canonicalBranch = "stable"
	}
	cfg.Update.Branch = canonicalBranch
	if cfg.Update.DeferDays < 0 || cfg.Update.DeferDays > 365 {
		warnConfigReplaced("update.defer_days", cfg.Update.DeferDays, def.Update.DeferDays)
		cfg.Update.DeferDays = def.Update.DeferDays
	}
	if cfg.Tokens.IdlePurgeDays < 0 {
		warnConfigReplaced("token.idle_purge_days", cfg.Tokens.IdlePurgeDays, def.Tokens.IdlePurgeDays)
		cfg.Tokens.IdlePurgeDays = def.Tokens.IdlePurgeDays
	}
	if cfg.Security.Reports.RetentionDays < 1 {
		warnConfigReplaced("security.reports.retention_days", cfg.Security.Reports.RetentionDays, def.Security.Reports.RetentionDays)
		cfg.Security.Reports.RetentionDays = def.Security.Reports.RetentionDays
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Web.CSRF.Secure)) {
	case "auto", "true", "false":
		cfg.Web.CSRF.Secure = strings.ToLower(strings.TrimSpace(cfg.Web.CSRF.Secure))
	default:
		warnConfigReplaced("web.csrf.secure", cfg.Web.CSRF.Secure, def.Web.CSRF.Secure)
		cfg.Web.CSRF.Secure = def.Web.CSRF.Secure
	}
	if err := ValidateTracking(&cfg.Tracking); err != nil {
		warnConfigReplaced("tracking", err.Error(), "disabled")
		cfg.Tracking = def.Tracking
	}
	if cfg.Server.Tor.StartupTimeout < 10 || cfg.Server.Tor.StartupTimeout > 300 {
		warnConfigReplaced("tor.startup_timeout", cfg.Server.Tor.StartupTimeout, def.Server.Tor.StartupTimeout)
		cfg.Server.Tor.StartupTimeout = def.Server.Tor.StartupTimeout
	}
	if cfg.Server.Tor.NumIntroPoints < 3 || cfg.Server.Tor.NumIntroPoints > 10 {
		warnConfigReplaced("tor.num_intro_points", cfg.Server.Tor.NumIntroPoints, def.Server.Tor.NumIntroPoints)
		cfg.Server.Tor.NumIntroPoints = def.Server.Tor.NumIntroPoints
	}
	if cfg.Server.I2P.BootstrapTimeout < 30 || cfg.Server.I2P.BootstrapTimeout > 600 {
		warnConfigReplaced("i2p.bootstrap_timeout", cfg.Server.I2P.BootstrapTimeout, def.Server.I2P.BootstrapTimeout)
		cfg.Server.I2P.BootstrapTimeout = def.Server.I2P.BootstrapTimeout
	}
	flood := &cfg.Security.AbuseDetection.RequestFlood
	defaultFlood := def.Security.AbuseDetection.RequestFlood
	if flood.Multiplier < 1 {
		warnConfigReplaced("security.abuse_detection.request_flood.multiplier", flood.Multiplier, defaultFlood.Multiplier)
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
			warnConfigReplaced("security.abuse_detection.request_flood."+item.key, *item.value, item.def)
			*item.value = item.def
		}
	}
	if cfg.Server.Pages.Contact.Captcha == "" {
		cfg.Server.Pages.Contact.Captcha = def.Server.Pages.Contact.Captcha
	}
	if strings.TrimSpace(cfg.Server.Pages.Contact.SuccessMessage) == "" {
		cfg.Server.Pages.Contact.SuccessMessage = def.Server.Pages.Contact.SuccessMessage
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
		warnConfigReplaced("seo.title_separator", cfg.Server.SEO.TitleSeparator, def.Server.SEO.TitleSeparator)
		cfg.Server.SEO.TitleSeparator = def.Server.SEO.TitleSeparator
	}

	// The sitemap protocol caps a single file at 50000 URLs; anything outside
	// 1..50000 is meaningless (AI.md PART 24 "Sitemap Configuration").
	if cfg.Server.SEO.Sitemap.MaxURLs <= 0 || cfg.Server.SEO.Sitemap.MaxURLs > 50000 {
		warnConfigReplaced("seo.sitemap.max_urls", cfg.Server.SEO.Sitemap.MaxURLs,
			def.Server.SEO.Sitemap.MaxURLs)
		cfg.Server.SEO.Sitemap.MaxURLs = def.Server.SEO.Sitemap.MaxURLs
	}
	if cfg.Server.SEO.Feed.MaxItems < 1 || cfg.Server.SEO.Feed.MaxItems > 200 {
		warnConfigReplaced("seo.feed.max_items", cfg.Server.SEO.Feed.MaxItems, def.Server.SEO.Feed.MaxItems)
		cfg.Server.SEO.Feed.MaxItems = def.Server.SEO.Feed.MaxItems
	}

	// Verification codes are validated on startup so operators see the error in
	// the log rather than silently missing meta tags (AI.md PART 24).
	cfg.Server.SEO.Verification.ValidVerificationCodes()
	cfg.Server.SEO.Verification.ValidCustomTags()

	if cfg.Cache.URL != "" && !validCacheConnectionURL(cfg.Cache.URL) {
		warnConfigReplaced("cache.url", "invalid connection URL", def.Cache.URL)
		cfg.Cache.URL = def.Cache.URL
	} else if cfg.Cache.URL != "" {
		_ = resolveCacheTypeFromURL(cfg, nil)
	}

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
		warnConfigReplaced("maintenance.cleanup.disk_threshold",
			cfg.Server.Maintenance.Cleanup.DiskThreshold, def.Server.Maintenance.Cleanup.DiskThreshold)
		cfg.Server.Maintenance.Cleanup.DiskThreshold = def.Server.Maintenance.Cleanup.DiskThreshold
	}

	// Log retention days must be positive.
	if cfg.Server.Maintenance.Cleanup.LogRetentionDays < 1 {
		warnConfigReplaced("maintenance.cleanup.log_retention_days",
			cfg.Server.Maintenance.Cleanup.LogRetentionDays, def.Server.Maintenance.Cleanup.LogRetentionDays)
		cfg.Server.Maintenance.Cleanup.LogRetentionDays = def.Server.Maintenance.Cleanup.LogRetentionDays
	}

	// Database driver must be recognised.
	switch cfg.Database.NormalizedDriver() {
	case "sqlite", "libsql", "postgres", "mysql", "mssql", "invalid-url":
	default:
		warnConfigReplaced("db.driver", cfg.Database.Driver, def.Database.Driver)
		cfg.Database.Driver = def.Database.Driver
	}
	if cfg.Database.Port != "" {
		port, err := strconv.Atoi(strings.TrimSpace(cfg.Database.Port))
		if err != nil || port < 1 || port > 65535 {
			warnConfigReplaced("db.port", cfg.Database.Port, def.Database.Port)
			cfg.Database.Port = def.Database.Port
		}
	}
	cfg.Database.SSLMode = strings.ToLower(strings.TrimSpace(cfg.Database.SSLMode))
	switch cfg.Database.SSLMode {
	case "", "disable", "prefer", "require", "verify-ca", "verify-full":
	default:
		warnConfigReplaced("db.sslmode", cfg.Database.SSLMode, def.Database.SSLMode)
		cfg.Database.SSLMode = def.Database.SSLMode
	}

	// Database pool sizes must be positive and max_idle must not exceed max_open.
	if cfg.Database.Pool.MaxOpen < 1 {
		warnConfigReplaced("db.pool.max_open",
			cfg.Database.Pool.MaxOpen, def.Database.Pool.MaxOpen)
		cfg.Database.Pool.MaxOpen = def.Database.Pool.MaxOpen
	}
	if cfg.Database.Pool.MaxIdle < 1 || cfg.Database.Pool.MaxIdle > cfg.Database.Pool.MaxOpen {
		warnConfigReplaced("db.pool.max_idle",
			cfg.Database.Pool.MaxIdle, def.Database.Pool.MaxIdle)
		cfg.Database.Pool.MaxIdle = def.Database.Pool.MaxIdle
	}
	for _, item := range []struct {
		key   string
		value *string
		def   string
	}{
		{key: "db.pool.max_lifetime", value: &cfg.Database.Pool.MaxLifetime, def: def.Database.Pool.MaxLifetime},
		{key: "db.pool.max_idle_time", value: &cfg.Database.Pool.MaxIdleTime, def: def.Database.Pool.MaxIdleTime},
		{key: "db.cache.sync_interval", value: &cfg.Database.Cache.SyncInterval, def: def.Database.Cache.SyncInterval},
		{key: "db.cache.max_age", value: &cfg.Database.Cache.MaxAge, def: def.Database.Cache.MaxAge},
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
		warnConfigReplaced("log.level", cfg.Server.Logging.Level, def.Server.Logging.Level)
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
	if cfg.Web.Headers.NELMaxAgeSeconds < 1 {
		warnConfigReplaced("web.headers.nel_max_age_seconds",
			cfg.Web.Headers.NELMaxAgeSeconds, def.Web.Headers.NELMaxAgeSeconds)
		cfg.Web.Headers.NELMaxAgeSeconds = def.Web.Headers.NELMaxAgeSeconds
	}
	if !cfg.Web.Headers.OriginAgentCluster {
		warnConfigReplaced("web.headers.origin_agent_cluster", false, true)
		cfg.Web.Headers.OriginAgentCluster = true
	}

	// Sample rates are fractions in the 0.0..1.0 range.
	if cfg.Web.Headers.NELSampleRate < 0 || cfg.Web.Headers.NELSampleRate > 1 {
		warnConfigReplaced("web.headers.nel_sample_rate",
			cfg.Web.Headers.NELSampleRate, def.Web.Headers.NELSampleRate)
		cfg.Web.Headers.NELSampleRate = def.Web.Headers.NELSampleRate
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
	cfg.Security.Allowlist = validateAllowlist(cfg.Security.Allowlist)
}

func validateProtocolLogging(logging *LoggingConfig, defaults LoggingConfig) {
	if logging.Protocol == nil {
		logging.Protocol = map[string]map[string]ProtocolLogConfig{}
	}
	defaultSMTP := defaults.Protocol["smtp"]["delivery"]
	streams, exists := logging.Protocol["smtp"]
	if !exists || streams == nil {
		streams = map[string]ProtocolLogConfig{}
		logging.Protocol["smtp"] = streams
	}
	for service, serviceStreams := range logging.Protocol {
		if service != "smtp" {
			warnConfigReplaced("log.protocol."+service, "unsupported protocol service", "")
			delete(logging.Protocol, service)
			continue
		}
		for stream := range serviceStreams {
			if stream != "delivery" {
				warnConfigReplaced("log.protocol."+service+"."+stream, "unsupported protocol stream", "")
				delete(serviceStreams, stream)
			}
		}
	}
	stream, ok := logging.Protocol["smtp"]["delivery"]
	if !ok {
		stream = defaultSMTP
	}
	validFilename := func(filename string) bool {
		if filename == "" || filename == "." || filename == ".." || strings.ContainsAny(filename, `/\\`) {
			return false
		}
		for _, char := range filename {
			if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '.' || char == '_' || char == '-') {
				return false
			}
		}
		return true
	}
	if !validFilename(stream.Filename) {
		warnConfigReplaced("log.protocol.smtp.delivery.file", stream.Filename, defaultSMTP.Filename)
		stream.Filename = defaultSMTP.Filename
	}
	if stream.Format != "text" && stream.Format != "json" {
		warnConfigReplaced("log.protocol.smtp.delivery.type", stream.Format, defaultSMTP.Format)
		stream.Format = defaultSMTP.Format
	}
	logging.Protocol["smtp"]["delivery"] = stream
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
		if normalized != "allow" && normalized != "block" && normalized != "deny" {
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

var apiVersionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
var auditFilenamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
var auditGroupPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,31}$`)

func validAPIVersion(version string) bool {
	if !apiVersionPattern.MatchString(version) {
		return false
	}
	switch version {
	case "autodiscover", "graphql", "healthz", "mcp", "metrics", "swagger":
		return false
	default:
		return true
	}
}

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
			warnConfigReplaced("ssl.letsencrypt.domains", cfg.Domains, defaults.Domains)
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
		warnConfigReplaced("ssl.letsencrypt.challenge", cfg.Challenge, defaults.Challenge)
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
		warnConfigReplaced("i18n.default_language", value.DefaultLanguage, defaults.DefaultLanguage)
		defaultLanguage = defaults.DefaultLanguage
	}
	value.DefaultLanguage = defaultLanguage

	if len(value.AvailableLanguages) == 0 {
		warnConfigReplaced("i18n.available_languages", value.AvailableLanguages, defaults.AvailableLanguages)
		value.AvailableLanguages = append([]string(nil), defaults.AvailableLanguages...)
		return
	}
	available := make([]string, 0, len(value.AvailableLanguages))
	seen := make(map[string]struct{}, len(value.AvailableLanguages))
	for _, language := range value.AvailableLanguages {
		canonical := strings.ToLower(strings.TrimSpace(language))
		if !i18n.IsSupported(canonical) {
			warnConfigEntrySkipped("i18n.available_languages", fmt.Sprintf("unsupported language %q", language))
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

func validateBrandingLocalizedText(path string, value *LocalizedText, availableLanguages []string) {
	if value == nil || value.Values == nil {
		return
	}
	available := make(map[string]struct{}, len(availableLanguages))
	for _, language := range availableLanguages {
		available[language] = struct{}{}
	}
	keys := make([]string, 0, len(value.Values))
	for language := range value.Values {
		keys = append(keys, language)
	}
	sort.Strings(keys)
	for _, language := range keys {
		if _, exists := available[language]; exists {
			continue
		}
		warnConfigEntrySkipped(path, fmt.Sprintf("unsupported language %q", language))
		delete(value.Values, language)
	}
}

func validateRestoreConfig(value *RestoreConfig, defaults RestoreConfig) {
	if size, err := ParseByteSize(value.MaxArchiveSize); err != nil || size <= 0 {
		warnConfigReplaced("restore.max_archive_size", value.MaxArchiveSize, defaults.MaxArchiveSize)
		value.MaxArchiveSize = defaults.MaxArchiveSize
	}
	if size, err := ParseByteSize(value.MaxExpandedSize); err != nil || size <= 0 {
		warnConfigReplaced("restore.max_expanded_size", value.MaxExpandedSize, defaults.MaxExpandedSize)
		value.MaxExpandedSize = defaults.MaxExpandedSize
	}
	if value.MaxFiles < 1 {
		warnConfigReplaced("restore.max_files", value.MaxFiles, defaults.MaxFiles)
		value.MaxFiles = defaults.MaxFiles
	}
	if value.MaxPathLength < 1 {
		warnConfigReplaced("restore.max_path_length", value.MaxPathLength, defaults.MaxPathLength)
		value.MaxPathLength = defaults.MaxPathLength
	}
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
	return false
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
	checkLocalizedText := func(key string, target *LocalizedText, max int) {
		invalid := false
		if target.Values == nil {
			invalid = len([]rune(target.Text)) > max
		} else {
			for language, text := range target.Values {
				if language != "default" && !i18n.IsSupported(language) || len([]rune(text)) > max {
					invalid = true
					break
				}
			}
		}
		if invalid {
			warnConfigReplaced(key, "invalid localized text", defaults.Retention.Period)
			*target = defaults.Retention.Period
		}
	}
	checkLocalizedText("privacy.retention.period", &value.Retention.Period, 2000)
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
				warnConfigReplaced("contact."+role.name+".webhooks_"+field.name, "invalid HTTPS URL", "")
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
				warnConfigReplaced("contact."+role.name+".webhooks_"+name, "invalid HTTPS URL", "")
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
	if loki.Enabled {
		pushURL, err := url.Parse(loki.PushURL)
		validURL := err == nil && strings.EqualFold(pushURL.Scheme, "https") && pushURL.Host != "" &&
			pushURL.User == nil && strings.HasSuffix(strings.TrimSuffix(pushURL.Path, "/"), "/loki/api/v1/push")
		validAuth := loki.Auth.Type == "none" || loki.Auth.Type == "bearer" && loki.Auth.BearerToken != "" ||
			loki.Auth.Type == "basic" && loki.Auth.Username != "" && loki.Auth.Password != ""
		if !validURL || !validAuth {
			warnConfigReplaced("metrics.loki.enabled", true, false)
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
		warnConfigReplaced("log.syslog.transport", syslog.Transport, defaults.Syslog.Transport)
		syslog.Transport = defaults.Syslog.Transport
	}
	if syslog.AppName == "" {
		syslog.AppName = defaults.Syslog.AppName
	}
	if syslog.Facility == "" {
		syslog.Facility = defaults.Syslog.Facility
	}
	if syslog.Enabled && (strings.TrimSpace(syslog.Address) == "" || strings.ContainsAny(syslog.Address, "/\\@ \t\r\n")) {
		warnConfigReplaced("log.syslog.enabled", true, false)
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
	path = configStructFallbackPath(path)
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

func configStructFallbackPath(path string) string {
	for _, section := range []string{
		"metrics", "ssl", "contact", "maintenance", "tor", "i2p", "i18n", "branding", "seo", "page", "debug", "compression", "url_detection", "restore", "cli",
	} {
		if strings.HasPrefix(path, section+".") {
			return "server." + path
		}
	}
	if strings.HasPrefix(path, "log.") {
		if path == "log.dir" {
			return path
		}
		if path == "log.custom" || path == "log.rotate" || path == "log.keep" {
			return "server.logs.defaults." + strings.TrimPrefix(path, "log.")
		}
		switch {
		case strings.HasPrefix(path, "log.remote.loki."):
			return "server.logs.remote.loki." + strings.TrimPrefix(path, "log.remote.loki.")
		case strings.HasPrefix(path, "log.remote.syslog."):
			return "server.logs.remote.syslog." + strings.TrimPrefix(path, "log.remote.syslog.")
		case strings.HasPrefix(path, "log."):
			for _, kind := range []string{"access", "server", "error", "app", "auth", "audit", "security", "debug"} {
				if strings.HasPrefix(path, "log."+kind+".") {
					tail := strings.TrimPrefix(path, "log."+kind+".")
					return "server.logs." + kind + "." + tail
				}
			}
			return "server.logs." + strings.TrimPrefix(path, "log.")
		}
	}
	return path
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
		key := fmt.Sprintf("security.allowlist.%d.cidr", index)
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

// UpdateDNSCredentials applies imported DNS values to the in-memory config and
// persists them through the encrypted credentials store. It returns changed
// key names in stable order without exposing their values.
func UpdateDNSCredentials(values map[string]string) ([]string, error) {
	mu.Lock()
	defer mu.Unlock()
	if current == nil || configPath == "" {
		return nil, fmt.Errorf("no configuration loaded")
	}
	credentials := current.Server.SSL.LetsEncrypt.DNSCredentials.Values
	if credentials == nil {
		credentials = make(map[string]string)
	}
	previous := make(map[string]string, len(credentials))
	for name, value := range credentials {
		previous[name] = value
	}
	changed := make([]string, 0, len(values))
	for name, value := range values {
		old, exists := credentials[name]
		if exists && strings.HasPrefix(old, "enc:v1:") {
			key, decodeErr := base64.StdEncoding.DecodeString(strings.TrimSpace(current.Security.EncryptionKey))
			if decodeErr != nil {
				return nil, fmt.Errorf("decode encryption key for DNS credential %s", name)
			}
			ciphertext, decodeErr := base64.StdEncoding.DecodeString(strings.TrimPrefix(old, "enc:v1:"))
			if decodeErr != nil {
				return nil, fmt.Errorf("decode existing DNS credential %s", name)
			}
			plaintext, decryptErr := cryptoutil.DecryptWithSecret(key, ciphertext, "dns_credentials:"+name)
			if decryptErr != nil {
				return nil, fmt.Errorf("decrypt existing DNS credential %s", name)
			}
			old = string(plaintext)
		}
		if !exists || old != value {
			changed = append(changed, name)
		}
		if !exists || old != value {
			credentials[name] = value
		}
	}
	pathRemoved := false
	for _, name := range []string{"DNSUPDATE_TSIG_FILE", "RFC2136_TSIG_FILE"} {
		if _, exists := credentials[name]; exists {
			delete(credentials, name)
			pathRemoved = true
		}
	}
	if len(changed) == 0 && !pathRemoved {
		return nil, nil
	}
	sort.Strings(changed)
	current.Server.SSL.LetsEncrypt.DNSCredentials.Values = credentials
	if err := saveConfig(current, configPath); err != nil {
		current.Server.SSL.LetsEncrypt.DNSCredentials.Values = previous
		return nil, err
	}
	return changed, nil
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
	if key == "server.port" && bytes.HasPrefix(content, []byte(initialConfigHeader)) {
		updated, err = reorderGeneratedInitialConfig(updated)
		if err != nil {
			return fmt.Errorf("order generated configuration source %s: %w", path, err)
		}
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
		{key: "security.encryption_key", value: key},
		{key: "security.encryption_key_version", value: version},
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
				key:   "ssl.letsencrypt.dns_credentials." + name,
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
	keyNode := findConfigNode(doc.Content[0], "security.encryption_key")
	versionNode := findConfigNode(doc.Content[0], "security.encryption_key_version")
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
	if err := secureConfigPermissions(configPath); err != nil {
		return fmt.Errorf("configuration permissions rejected: %w", err)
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
	blocked, err := NormalizeBlockedIPs(cfg.Security.BlockedIPs)
	if err != nil {
		return err
	}
	cfg.Security.BlockedIPs = blocked
	seen := map[string]bool{"firehol_level1": true}
	for _, source := range cfg.Security.Blocklists.ExtraSources {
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
	var reasons []string
	if secretsUnreadable.Load() {
		reasons = append(reasons, "secrets_unreadable")
	}
	if configurationAliasConflict.Load() {
		reasons = append(reasons, "config_conflict")
	}
	if configurationCredentialMigrationFailed.Load() {
		reasons = append(reasons, "config_migration_failed")
	}
	cfg := getCurrentConfig()
	if cfg != nil && cfg.Server.Token != "" && !validOperatorToken(cfg.Server.Token) {
		reasons = append(reasons, "server_token_invalid")
	}
	return reasons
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
			warnConfigEntrySkipped(fmt.Sprintf("security.blocked_ips.%d.cidr", index), err.Error())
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
		{"database password", persistDatabasePasswordSecret},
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

const initialConfigHeader = "# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.\n"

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
	if cfg.Server.FQDN != "" {
		if err := setInitial("server.fqdn", cfg.Server.FQDN); err != nil {
			return fmt.Errorf("encode detected server hostname: %w", err)
		}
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
		{"DATABASE_URL", "db.url", initialConfigConnectionURL(cfg.Database.URL)},
		{"CACHE_URL", "cache.url", initialConfigConnectionURL(cfg.Cache.URL)},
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
	if host := strings.TrimSpace(os.Getenv("DB_HOST")); host != "" && strings.TrimSpace(os.Getenv("DATABASE_URL")) == "" {
		path, value := "db.host", cfg.Database.Host
		if cfg.Database.NormalizedDriver() == "libsql" || cfg.Database.NormalizedDriver() == "sqlite" {
			path, value = "db.url", cfg.Database.URL
		}
		if err := setInitial(path, value); err != nil {
			return fmt.Errorf("encode init-only setting DB_HOST: %w", err)
		}
	}
	if strings.TrimSpace(os.Getenv("DATABASE_URL")) == "" {
		for _, seed := range []struct {
			variable string
			path     string
			value    any
		}{
			{"DB_TYPE", "db.driver", cfg.Database.Driver},
			{"DATABASE_DRIVER", "db.driver", cfg.Database.Driver},
			{"DB_PORT", "db.port", cfg.Database.Port},
			{"DB_NAME", "db.name", cfg.Database.Name},
			{"DB_USER", "db.username", cfg.Database.Username},
			{"DB_PASSWORD", "db.password", cfg.Database.Password},
			{"DB_TOKEN", "db.token", cfg.Database.Token},
		} {
			if err := setWhenPresent(seed.variable, seed.path, seed.value); err != nil {
				return fmt.Errorf("encode init-only setting %s: %w", seed.variable, err)
			}
		}
	}
	if strings.TrimSpace(os.Getenv("DATABASE_URL")) == "" && strings.TrimSpace(os.Getenv("DB_HOST")) != "" {
		if err := setInitial("db.driver", cfg.Database.Driver); err != nil {
			return fmt.Errorf("encode init-only database driver: %w", err)
		}
	}
	if strings.TrimSpace(os.Getenv("CACHE_URL")) == "" && strings.TrimSpace(os.Getenv("CACHE_HOST")) != "" {
		if err := setInitial("cache.type", cfg.Cache.Type); err != nil {
			return fmt.Errorf("encode init-only cache type: %w", err)
		}
	}
	stripSecretConfigNodes(root, "")
	orderInitialConfig(root)
	doc := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}}
	encoded, err := yaml.Marshal(doc)
	if err != nil {
		return fmt.Errorf("encode initial configuration: %w", err)
	}
	content := initialConfigHeader
	if len(root.Content) == 0 {
		content += "{}\n"
	} else {
		content += string(encoded)
	}
	return atomicPrivateWrite(path, []byte(content))
}

func initialConfigConnectionURL(raw string) string {
	if raw == "" {
		return raw
	}
	if result, changed := normalizeLibSQLURL(raw, ""); changed {
		return result.URL
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	parsed.User = nil
	query := parsed.Query()
	for key := range query {
		switch strings.ToLower(key) {
		case "password", "pwd", "token", "authtoken", "auth_token", "jwt":
			query.Del(key)
		}
	}
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func reorderGeneratedInitialConfig(content []byte) ([]byte, error) {
	if !bytes.HasPrefix(content, []byte(initialConfigHeader)) {
		return content, nil
	}
	var document yaml.Node
	if err := yaml.Unmarshal(content[len(initialConfigHeader):], &document); err != nil {
		return nil, err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("generated configuration root must be a mapping")
	}
	orderInitialConfig(document.Content[0])
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return nil, err
	}
	return append([]byte(initialConfigHeader), encoded...), nil
}

func orderInitialConfig(root *yaml.Node) {
	orders := map[string][]string{
		"":             {"server", "config", "data", "cache", "db", "log", "output", "metrics", "ssl", "limit", "compression", "web", "security", "import", "restore", "proxy", "url_detection", "token", "notify", "contact", "scheduler", "maintenance", "backup", "cli", "update", "tor", "i2p", "geoip", "privacy", "compliance", "tracking", "third_party", "branding", "seo", "page", "i18n", "debug", "healthz"},
		"server":       {"port", "address", "mode", "fqdn", "api_version", "pid", "daemonize", "baseurl", "token"},
		"db":           {"driver", "url", "host", "port", "name", "username", "password", "sslmode", "ssl_ca", "ssl_cert", "ssl_key", "token", "cache", "pool"},
		"cache":        {"dir", "type", "url", "host", "port", "username", "password", "db", "tls", "tls_skip_verify", "tls_ca", "tls_cert", "tls_key", "pool_size", "min_idle", "timeout", "prefix", "ttl"},
		"notify":       {"webui", "database_error", "disk_low", "email"},
		"notify.email": {"smtp_host", "smtp_port", "smtp_username", "smtp_password", "smtp_tls", "from_name", "from_email", "reply_to", "events_startup", "events_shutdown", "events_backup_complete", "events_backup_failed", "events_ssl_expiring", "events_ssl_renewed", "events_ssl_renewal_failed", "events_security_alert", "events_scheduler_error", "events_update_available", "events_update_installed", "events_update_failed", "events_update_staged", "events_ip_blocked"},
		"i2p":          {"enabled", "expose", "binary", "sam_address", "virtual_port", "inbound_length", "outbound_length", "inbound_quantity", "outbound_quantity", "signature_type", "bootstrap_timeout"},
		"branding":     {"title", "tagline", "description", "favicon", "logo", "content"},
	}
	var reorder func(*yaml.Node, string)
	reorder = func(node *yaml.Node, path string) {
		if node == nil || node.Kind != yaml.MappingNode {
			return
		}
		if keys := orders[path]; len(keys) > 0 {
			rank := make(map[string]int, len(keys))
			for index, key := range keys {
				rank[key] = index
			}
			type entry struct{ key, value *yaml.Node }
			entries := make([]entry, 0, len(node.Content)/2)
			for index := 0; index+1 < len(node.Content); index += 2 {
				entries = append(entries, entry{key: node.Content[index], value: node.Content[index+1]})
			}
			sort.SliceStable(entries, func(left, right int) bool {
				leftRank, leftKnown := rank[entries[left].key.Value]
				rightRank, rightKnown := rank[entries[right].key.Value]
				if !leftKnown {
					leftRank = len(keys)
				}
				if !rightKnown {
					rightRank = len(keys)
				}
				return leftRank < rightRank
			})
			node.Content = node.Content[:0]
			for _, item := range entries {
				node.Content = append(node.Content, item.key, item.value)
			}
		}
		for index := 0; index+1 < len(node.Content); index += 2 {
			childPath := node.Content[index].Value
			if path != "" {
				childPath = path + "." + childPath
			}
			reorder(node.Content[index+1], childPath)
		}
	}
	reorder(root, "")
}

func persistDatabaseTokenSecret(cfg *AppConfig, configFile string) error {
	return persistConfigSecret(filepath.Join(filepath.Dir(configFile), "secrets.yml"), "db.token", cfg.Database.Token)
}

func persistDatabasePasswordSecret(cfg *AppConfig, configFile string) error {
	return persistConfigSecret(filepath.Join(filepath.Dir(configFile), "secrets.yml"), "db.password", cfg.Database.Password)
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
	if saveEncryptionKey && cfg.Security.EncryptionKey != "" {
		version := cfg.Security.EncryptionKeyVersion
		if version == "" {
			version = "1"
		}
		updates = append(updates,
			yamlPathValue{key: "security.encryption_key", value: cfg.Security.EncryptionKey},
			yamlPathValue{key: "security.encryption_key_version", value: version},
		)
	}
	metricTokens := []yamlPathValue{
		{key: "metrics.prometheus.token", value: cfg.Server.Metrics.Auth.Tokens.Prometheus},
		{key: "metrics.grafana.token", value: cfg.Server.Metrics.Auth.Tokens.Grafana},
		{key: "metrics.loki.token.pull", value: cfg.Server.Metrics.Auth.Tokens.Loki},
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
					key:   "contact." + role.name + ".webhooks_" + field.key,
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
	if strings.HasSuffix(path, ".api_key") || strings.HasSuffix(path, "_secret_key") {
		return true
	}
	if path == "server.ssl.dns01.credentials_encrypted" || path == "server.ssl.letsencrypt.credentials_encrypted" || path == "ssl.dns01.credentials_encrypted" || path == "ssl.letsencrypt.credentials_encrypted" {
		return true
	}
	if path == "server.token" || path == "security.encryption_key" || path == "security.encryption_key_version" ||
		path == "notify.email.smtp_password" || path == "server.notifications.email.smtp.password" || path == "cache.password" ||
		path == "db.token" || path == "db.password" || path == "server.database.password" || path == "server.database.token" || path == "database.token" || path == "server.pages.contact.captcha_secret_key" ||
		path == "data.cve.api_key" || path == "backup.encryption.password" ||
		path == "server.backup.encryption_password" || path == "server.backup.encryption.password" || path == "server.backup.encryption.encryption_password" ||
		path == "server.logs.remote.loki.auth.bearer_token" || path == "server.logs.remote.loki.auth.username" || path == "server.logs.remote.loki.auth.password" ||
		path == "metrics.loki.token.push" || path == "metrics.loki.token.pull" || path == "metrics.loki.username" || path == "metrics.loki.password" ||
		path == "metrics.prometheus.token" || path == "metrics.grafana.token" {
		return true
	}
	if strings.HasPrefix(path, "server.ssl.letsencrypt.dns_credentials.") || strings.HasPrefix(path, "ssl.letsencrypt.dns_credentials.") {
		return !strings.HasSuffix(path, ".DNSUPDATE_TSIG_FILE") && !strings.HasSuffix(path, ".RFC2136_TSIG_FILE")
	}
	if strings.HasPrefix(path, "server.metrics.auth.tokens.") || path == "server.metrics.auth.tokens" || strings.HasPrefix(path, "metrics.auth.tokens.") || path == "metrics.auth.tokens" {
		return true
	}
	if strings.Contains(path, ".webhooks.") || strings.Contains(path, ".webhooks_") {
		return true
	}
	return strings.Contains(path, ".providers.") && (strings.HasSuffix(path, ".bind_password") || strings.HasSuffix(path, ".client_secret"))
}

func isSecretConfigValue(path string, value *yaml.Node) bool {
	if isSecretConfigKey(path) {
		return true
	}
	if path != "db.url" && path != "server.database.url" && path != "database.url" && path != "cache.url" {
		return false
	}
	return connectionURLHasCredential(path, value.Value)
}

func connectionURLHasCredential(path, raw string) bool {
	if raw == "" {
		return false
	}
	if path == "db.url" || path == "server.database.url" || path == "database.url" {
		if nativeDatabasePasswordPattern.MatchString(raw) {
			return true
		}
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
	if !strings.Contains(raw, "://") && strings.Contains(raw, "=") {
		return nativeDatabasePasswordPattern.ReplaceAllString(raw, "${1}********")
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

var nativeDatabasePasswordPattern = regexp.MustCompile(`(?i)((?:^|[;\s])(?:password|pwd)\s*=\s*)(?:\{[^}]*\}|'[^']*'|"[^"]*"|[^;\s]+)`)

func persistDNSCredentialSecrets(cfg *AppConfig, configFile string) error {
	secretPath := filepath.Join(filepath.Dir(configFile), "secrets.yml")
	credentials := make(map[string]string, len(cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values))
	for name, value := range cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values {
		if name == "DNSUPDATE_TSIG_FILE" || name == "RFC2136_TSIG_FILE" {
			continue
		}
		credentials[name] = value
	}
	content, err := os.ReadFile(secretPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	updates := make([]yamlPathValue, 0, len(credentials))
	removals := make([]string, 0)
	if len(credentials) == 0 {
		removals = append(removals, "ssl.letsencrypt.dns_credentials")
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
			existing = findConfigNode(doc.Content[0], "ssl.letsencrypt.dns_credentials")
		}
		if existing != nil && existing.Kind == yaml.MappingNode {
			for index := 0; index+1 < len(existing.Content); index += 2 {
				name := existing.Content[index].Value
				if _, ok := credentials[name]; !ok {
					removals = append(removals, "ssl.letsencrypt.dns_credentials."+name)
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
				key:   "ssl.letsencrypt.dns_credentials." + name,
				value: credentials[name],
			})
		}
	}
	return writeYAMLPathUpdates(secretPath, updates, removals)
}

func persistConnectionURLSecrets(cfg *AppConfig, configFile string) error {
	secretPath := filepath.Join(filepath.Dir(configFile), "secrets.yml")
	connections := []struct{ path, value string }{
		{"db.url", cfg.Database.URL},
		{"cache.url", cfg.Cache.URL},
	}
	updates := make([]yamlPathValue, 0, len(connections))
	removals := make([]string, 0, len(connections))
	for _, connection := range connections {
		if configValueUsesEnvironmentReference(configFile, connection.path) {
			continue
		}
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
		path := "metrics.loki." + secret.key
		if secret.key == "bearer_token" {
			path = "metrics.loki.token.push"
		}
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
			if (full == "ssl.letsencrypt.dns_credentials" || full == "server.ssl.letsencrypt.dns_credentials") && value.Kind == yaml.MappingNode {
				filtered := make([]*yaml.Node, 0, len(value.Content))
				for child := 0; child+1 < len(value.Content); child += 2 {
					name := value.Content[child].Value
					if name == "DNSUPDATE_TSIG_FILE" || name == "RFC2136_TSIG_FILE" {
						filtered = append(filtered, value.Content[child], value.Content[child+1])
					}
				}
				value.Content = filtered
				if len(filtered) == 0 {
					node.Content = append(node.Content[:index], node.Content[index+2:]...)
					continue
				}
				index += 2
				continue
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
				if full == "server.ssl.letsencrypt.dns_credentials" || full == "ssl.letsencrypt.dns_credentials" || full == "db.url" || full == "db.password" || full == "server.database.url" || full == "cache.url" {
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
		keyText := strings.TrimSpace(cfg.Security.EncryptionKey)
		if keyText == "" {
			return false, fmt.Errorf("legacy DNS credentials require security.encryption_key")
		}
		key, err := base64.StdEncoding.DecodeString(keyText)
		if err != nil {
			return false, fmt.Errorf("decode security.encryption_key for legacy DNS credential migration: %w", err)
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
	credentialCount := 0
	for name := range credentials.Values {
		if name != "DNSUPDATE_TSIG_FILE" && name != "RFC2136_TSIG_FILE" {
			credentialCount++
		}
	}
	if credentialCount == 0 {
		return changed, nil
	}
	keyText := strings.TrimSpace(cfg.Security.EncryptionKey)
	if keyText == "" {
		for _, value := range credentials.Values {
			if strings.HasPrefix(value, "enc:v1:") {
				return false, fmt.Errorf("security.encryption_key is required to decrypt DNS credentials")
			}
		}
		key := make([]byte, 32)
		if _, err := cryptorand.Read(key); err != nil {
			return false, fmt.Errorf("generate encryption key for DNS credentials: %w", err)
		}
		cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString(key)
		keyText = cfg.Security.EncryptionKey
		changed = true
	}
	key, err := base64.StdEncoding.DecodeString(keyText)
	if err != nil {
		return false, fmt.Errorf("decode security.encryption_key for DNS credentials: %w", err)
	}
	for name, value := range credentials.Values {
		if !regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`).MatchString(name) {
			return false, fmt.Errorf("DNS credential name %q is not a valid environment variable name", name)
		}
		if name == "DNSUPDATE_TSIG_FILE" || name == "RFC2136_TSIG_FILE" {
			continue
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
	keyText := strings.TrimSpace(cfg.Security.EncryptionKey)
	if keyText == "" {
		key := make([]byte, 32)
		if _, err := cryptorand.Read(key); err != nil {
			return false, fmt.Errorf("generate key for backup password encryption: %w", err)
		}
		cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString(key)
		if cfg.Security.EncryptionKeyVersion == "" {
			cfg.Security.EncryptionKeyVersion = "1"
		}
		keyText = cfg.Security.EncryptionKey
	}
	key, err := base64.StdEncoding.DecodeString(keyText)
	if err != nil || len(key) != 32 {
		return false, errors.New("security.encryption_key is invalid for backup password encryption")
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
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cfg.Security.EncryptionKey))
	if err != nil || len(key) != 32 {
		return "", fmt.Errorf("%w: security.encryption_key is invalid", ErrBackupPasswordUnreadable)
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

// SetBackupEncryptionPasswordSecret writes a scheduled-backup password to the
// selected configuration's secrets.yml using its encryption key.
func SetBackupEncryptionPasswordSecret(configDir, password, encryptionKey string) error {
	return SetBackupEncryptionPasswordSecretFile(filepath.Join(configDir, "secrets.yml"), password, encryptionKey)
}

func SetBackupEncryptionPasswordSecretFile(secretPath, password, encryptionKey string) error {
	if strings.TrimSpace(password) == "" {
		return errors.New("backup encryption password must not be empty")
	}
	cfg := DefaultConfig()
	cfg.Security.EncryptionKey = encryptionKey
	cfg.Backup.Encryption.Password = password
	if _, err := normalizeBackupEncryptionPassword(cfg); err != nil {
		return err
	}
	return persistConfigSecret(secretPath, "backup.encryption.password", cfg.Backup.Encryption.Password)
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
		return "", fmt.Errorf("decode security.encryption_key: %w", err)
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

func formatRootSecurity(cfg SecurityConfig) string {
	var out strings.Builder
	fmt.Fprintf(&out, "security:\n  blocklists:\n    enabled: %t\n    extra_sources:", cfg.Blocklists.Enabled)
	if len(cfg.Blocklists.ExtraSources) == 0 {
		out.WriteString(" []\n")
	} else {
		out.WriteByte('\n')
		for _, source := range cfg.Blocklists.ExtraSources {
			enabled := source.Enabled == nil || *source.Enabled
			format := source.Format
			if format == "" {
				format = "auto"
			}
			fmt.Fprintf(&out, "      - id: %q\n        type: %q\n        url: %q\n        format: %q\n        enabled: %t\n", source.ID, source.Type, source.URL, format, enabled)
		}
	}
	fmt.Fprintf(&out, "  reports:\n    retention_days: %d\n", cfg.Reports.RetentionDays)
	if len(cfg.Allowlist) == 0 {
		out.WriteString("  allowlist: []\n")
	} else {
		out.WriteString("  allowlist:\n")
		for _, entry := range cfg.Allowlist {
			fmt.Fprintf(&out, "    - cidr: %q\n      description: %q\n", entry.CIDR, entry.Description)
		}
	}
	if len(cfg.BlockedIPs) == 0 {
		out.WriteString("  blocked_ips: []\n")
	} else {
		out.WriteString("  blocked_ips:\n")
		for _, entry := range cfg.BlockedIPs {
			fmt.Fprintf(&out, "    - cidr: %q\n", entry.CIDR)
			if entry.Reason != "" {
				fmt.Fprintf(&out, "      reason: %q\n", entry.Reason)
			}
		}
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
	b.WriteString(formatTaskOverride("cookie_key_rotation", t.CookieKeyRotation))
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
	b.WriteString(formatTaskOverride("health_probe", t.HealthProbe))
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

// formatLoggingFiles renders runtime log settings before canonical root-key normalization.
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
	fmt.Fprintf(&b, "        labels:\n          environment: %q\n", remote.Loki.Labels.Environment)
	fmt.Fprintf(&b, "      syslog:\n        enabled: %t\n        forward_debug: %t\n        address: %q\n        transport: %q\n        app_name: %q\n        facility: %q\n", remote.Syslog.Enabled, remote.Syslog.ForwardDebug, remote.Syslog.Address, remote.Syslog.Transport, remote.Syslog.AppName, remote.Syslog.Facility)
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
  # Versioned API route prefix; defaults to v1.
  api_version: %q
  # PID checks are enabled by default; containers and Windows ignore this setting.
  pid: %t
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

  restore:
    max_archive_size: %q
    max_expanded_size: %q
    max_files: %d
    max_path_length: %d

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
    enabled: %t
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

db:
  driver: "%s"
  url: "%s"
  token: "%s"
  cache:
    path: %q
    sync_interval: %q
    max_age: %q
  pool:
    max_open: %d
    max_idle: %d
    max_lifetime: "%s"
    max_idle_time: "%s"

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
    # true: only in debug mode; false: never emitted; never in production either way
    server_timing_in_debug_only: %t
    clear_site_data_on_token_revocation: %t
    clear_site_data_on_consent_withdrawal: %t
    # set true to also reload SPA tabs on token revocation
    clear_site_data_execution_contexts: %t
    # Network Error Logging
    nel_enabled: %t
    # 2592000 = 30 days
    nel_max_age_seconds: %d
    nel_include_subdomains: %t
    # 0.0 .. 1.0 — sample failures to control report volume
    nel_sample_rate: %g
  # Public browser-report endpoints (/api/v1/server/reports/*)
  reports:
    # max reports/min/IP across all report types
    rate_limit_per_minute: %d
    # short-burst allowance
    rate_limit_per_ip_burst: %d

  csrf:
    enabled: %t
    secure: %q
    exempt_paths: %s

%s

data:
  dir: %q
  cve:
    # NVD (NIST National Vulnerability Database) CVE API 2.0 endpoint
    source: "%s"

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

update:
  branch: "%s"
  auto_install: %t
  defer_days: %d
  cli_min_version: "%s"

`,
		cfg.Lang,
		cfg.Server.Token,
		cfg.Server.Port,
		cfg.Server.APIVersion,
		cfg.Server.PIDFile,
		formatStringSlice(effectiveCORSOrigins(cfg)),
		GetCORSAllowCredentialsFor(cfg),
		GetCORSMaxAgeFor(cfg),
		cfg.Server.FQDN,
		cfg.Server.BaseURL,
		cfg.Server.Address,
		cfg.Server.I18n.DefaultLanguage,
		formatStringSlice(cfg.Server.I18n.AvailableLanguages),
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
		cfg.Server.Restore.MaxArchiveSize,
		cfg.Server.Restore.MaxExpandedSize,
		cfg.Server.Restore.MaxFiles,
		cfg.Server.Restore.MaxPathLength,
		cfg.Server.URLDetection.Learning,
		cfg.Server.URLDetection.MinSamples,
		cfg.Server.URLDetection.SampleWindow,
		cfg.Server.URLDetection.LogChanges,
		cfg.Server.URLDetection.LiveReload,
		cfg.Server.Logging.Level,
		formatLoggingFiles(cfg.Server.Logging),
		cfg.Server.Tor.Enabled,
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
		cfg.Database.Driver,
		cfg.Database.URL,
		cfg.Database.Token,
		cfg.Database.Cache.Path,
		cfg.Database.Cache.SyncInterval,
		cfg.Database.Cache.MaxAge,
		cfg.Database.Pool.MaxOpen,
		cfg.Database.Pool.MaxIdle,
		cfg.Database.Pool.MaxLifetime,
		cfg.Database.Pool.MaxIdleTime,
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
		cfg.Web.Headers.ClearSiteDataOnTokenRevocation,
		cfg.Web.Headers.ClearSiteDataOnConsentWithdrawal,
		cfg.Web.Headers.ClearSiteDataExecutionContexts,
		cfg.Web.Headers.NELEnabled,
		cfg.Web.Headers.NELMaxAgeSeconds,
		cfg.Web.Headers.NELIncludeSubdomains,
		cfg.Web.Headers.NELSampleRate,
		cfg.Web.Reports.RateLimitPerMinute,
		cfg.Web.Reports.RateLimitPerIPBurst,
		cfg.Web.CSRF.Enabled,
		cfg.Web.CSRF.Secure,
		formatStringSlice(cfg.Web.CSRF.ExemptPaths),
		formatRootSecurity(cfg.Security),
		cfg.Data.Dir,
		cfg.Data.CVE.Source,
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
		cfg.Update.Branch,
		cfg.Update.AutoInstall,
		cfg.Update.DeferDays,
		cfg.Update.CLIMinVersion,
	)
	generated = strings.Replace(generated, "\nweb:\n", "\n"+formatLimitYAML(cfg.Limit)+fmt.Sprintf("\nhealthz:\n  root:\n    enabled: %t\n", cfg.Healthz.Root.Enabled)+"\nweb:\n", 1)
	return canonicalizeGeneratedConfigYAML(generated, cfg)
}

func canonicalizeGeneratedConfigYAML(generated string, cfg *AppConfig) string {
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(generated), &document); err != nil || len(document.Content) == 0 {
		return strings.TrimRight(generated, "\n") + "\n"
	}
	root := document.Content[0]
	move := func(source, destination string) {
		sourceNode := findConfigNode(root, source)
		if sourceNode == nil {
			return
		}
		destinationNode := findConfigNode(root, destination)
		if destinationNode == nil {
			setConfigNode(root, destination, cloneYAMLNode(sourceNode))
		} else if destinationNode.Kind == yaml.MappingNode && sourceNode.Kind == yaml.MappingNode {
			mergeMissingConfigNodes(destinationNode, sourceNode)
		}
		removeLegacyNode(root, source)
	}
	for _, section := range []struct{ source, destination string }{
		{"server.metrics", "metrics"},
		{"server.compression", "compression"},
		{"server.url_detection", "url_detection"},
		{"server.logs", "log"},
		{"server.tor", "tor"},
		{"server.i2p", "i2p"},
		{"server.contact", "contact"},
		{"server.ssl", "ssl"},
		{"server.maintenance", "maintenance"},
		{"server.branding", "branding"},
		{"server.seo", "seo"},
		{"server.cli", "cli"},
		{"server.debug", "debug"},
		{"server.restore", "restore"},
		{"server.pages", "page"},
		{"server.i18n", "i18n"},
		{"server.update", "update"},
	} {
		move(section.source, section.destination)
	}
	canonicalizeGeneratedLogging(root)
	canonicalizeGeneratedMetrics(root, cfg)
	flattenGeneratedContactWebhooks(root)
	removeLegacyNode(root, "lang")
	removeLegacyNode(root, "server.cors")
	web := findConfigNode(root, "web")
	if web == nil {
		setConfigNode(root, "web", &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"})
	}
	corsPolicy := cfg.Web.CORS
	if cfg.Server.CORS.AllowedOrigins != nil {
		corsPolicy = strings.Join(cfg.Server.CORS.AllowedOrigins, ",")
	}
	setConfigNode(root, "web.cors", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: corsPolicy})
	stripSecretConfigNodes(root, "")
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return strings.TrimRight(generated, "\n") + "\n"
	}
	return strings.TrimRight(string(encoded), "\n") + "\n"
}

func canonicalizeGeneratedLogging(root *yaml.Node) {
	for _, kind := range []string{"access", "server", "error", "app", "auth", "audit", "security", "debug"} {
		moveLegacyNode(root, "log."+kind+".filename", "log."+kind+".file")
		moveLegacyNode(root, "log."+kind+".format", "log."+kind+".type")
	}
	for _, field := range []string{"custom", "rotate", "keep"} {
		moveLegacyNode(root, "log.defaults."+field, "log."+field)
	}
	removeEmptyConfigNode(root, "log.defaults")
	moveLegacyNode(root, "log.remote.include_debug", "log.include_debug")
	for _, field := range []string{"enabled", "forward_debug", "address", "transport", "app_name", "facility"} {
		moveLegacyNode(root, "log.remote.syslog."+field, "log.syslog."+field)
	}
	for _, field := range []string{"verify_peer", "ca_file", "client_cert_file", "client_key_file"} {
		moveLegacyNode(root, "log.remote.syslog.tls."+field, "log.syslog.tls_"+field)
	}
	for _, mapping := range [][2]string{
		{"log.remote.loki.enabled", "metrics.loki.enabled"},
		{"log.remote.loki.push_url", "metrics.loki.url"},
		{"log.remote.loki.tenant_id", "metrics.loki.tenant"},
		{"log.remote.loki.auth.bearer_token", "metrics.loki.token.push"},
		{"log.remote.loki.debug", "metrics.loki.debug"},
		{"log.remote.loki.auth.username", "metrics.loki.username"},
		{"log.remote.loki.auth.password", "metrics.loki.password"},
		{"log.remote.loki.labels.environment", "metrics.loki.environment"},
	} {
		moveLegacyNode(root, mapping[0], mapping[1])
	}
	removeLegacyNode(root, "log.remote")
}

func canonicalizeGeneratedMetrics(root *yaml.Node, cfg *AppConfig) {
	for _, service := range []string{"prometheus", "grafana"} {
		moveLegacyNode(root, "metrics.auth.tokens."+service, "metrics."+service+".token")
	}
	moveLegacyNode(root, "metrics.auth.tokens.loki", "metrics.loki.token.pull")
	moveLegacyNode(root, "metrics.auth.allow_unauthenticated", "metrics.allow_unauthenticated")
	setConfigNode(root, "metrics.loki.debug", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(cfg.Server.Metrics.Loki.Debug)})
}

func flattenGeneratedContactWebhooks(root *yaml.Node) {
	for _, role := range []string{"admin", "security", "abuse", "general"} {
		path := "contact." + role + ".webhooks"
		webhooks := findConfigNode(root, path)
		if webhooks == nil || webhooks.Kind != yaml.MappingNode {
			continue
		}
		for index := 0; index+1 < len(webhooks.Content); index += 2 {
			key := webhooks.Content[index].Value
			setConfigNode(root, "contact."+role+".webhooks_"+key, cloneYAMLNode(webhooks.Content[index+1]))
		}
		removeLegacyNode(root, path)
	}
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

// PeekServerPort reads only server.port from the base config and ordered drop-ins.
func PeekServerPort(path string) (string, error) {
	value, found, err := peekConfigScalarWhere(path, func(value *yaml.Node) bool {
		if value.Tag != "!!str" && value.Tag != "!!int" {
			return false
		}
		return validServerPortSpec(strings.TrimSpace(value.Value))
	}, "server", "port")
	if err != nil || !found {
		return "", err
	}
	return strings.TrimSpace(value.Value), nil
}

// PeekServerAddress reads only server.address from the base config and drop-ins.
func PeekServerAddress(path string) (string, bool, error) {
	value, found, err := peekConfigScalarWhere(path, func(value *yaml.Node) bool {
		if value.Tag != "!!str" || strings.TrimSpace(value.Value) == "" {
			return false
		}
		address := strings.TrimSpace(value.Value)
		if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
			address = strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")
		}
		return net.ParseIP(address) != nil
	}, "server", "address")
	if err != nil || !found {
		return "", false, err
	}
	return strings.TrimSpace(value.Value), true, nil
}

// PeekServerDaemonize reads only server.daemonize from the base config and drop-ins.
func PeekServerDaemonize(path string) (bool, bool, error) {
	value, found, err := peekConfigScalarWhere(path, func(value *yaml.Node) bool {
		_, parseErr := ParseBool(value.Value, false)
		return parseErr == nil
	}, "server", "daemonize")
	if err != nil || !found {
		return false, false, err
	}
	parsed, parseErr := ParseBool(value.Value, false)
	if parseErr != nil {
		return false, false, nil
	}
	return parsed, true, nil
}

// PeekDNSUpdateTSIGFile reads only the RFC 2136 key-file path from the merged
// base configuration and ordered drop-ins.
func PeekDNSUpdateTSIGFile(path string) (string, bool, error) {
	value, found, err := peekConfigScalarWhere(path, func(value *yaml.Node) bool {
		return value.Tag == "!!str" && strings.TrimSpace(value.Value) != ""
	}, "ssl", "letsencrypt", "dns_credentials", "DNSUPDATE_TSIG_FILE")
	if err != nil || !found {
		return "", found, err
	}
	return strings.TrimSpace(value.Value), true, nil
}

// PeekUpdateBranch reads only update.branch from the base config and drop-ins.
func PeekUpdateBranch(path string) (string, bool, error) {
	value, found, err := peekConfigScalarWhere(path, func(value *yaml.Node) bool {
		if value.Tag != "!!str" {
			return false
		}
		_, ok := updatechannel.Normalize(strings.TrimSpace(value.Value))
		return ok
	}, "update", "branch")
	if err != nil || !found {
		return "", false, err
	}
	branch, _ := updatechannel.Normalize(strings.TrimSpace(value.Value))
	return branch, true, nil
}

func peekConfigScalarWhere(path string, valid func(*yaml.Node) bool, keys ...string) (*yaml.Node, bool, error) {
	files := []string{path}
	dropins, err := configDropInPaths(configDropInDirectory(filepath.Dir(path)))
	if err != nil {
		return nil, false, err
	}
	files = append(files, dropins...)
	var selected *yaml.Node
	for _, file := range files {
		data, readErr := os.ReadFile(file)
		if readErr != nil {
			if os.IsNotExist(readErr) {
				continue
			}
			return nil, false, readErr
		}
		var document yaml.Node
		if yaml.Unmarshal(data, &document) != nil || len(document.Content) != 1 {
			continue
		}
		current := document.Content[0]
		pathValid := true
		for _, key := range keys {
			if current.Kind != yaml.MappingNode {
				pathValid = false
				break
			}
			var child *yaml.Node
			matches := 0
			for index := 0; index+1 < len(current.Content); index += 2 {
				if current.Content[index].Value == key {
					matches++
					child = current.Content[index+1]
				}
			}
			if matches != 1 || child == nil {
				pathValid = false
				break
			}
			current = child
		}
		if pathValid && current.Kind == yaml.ScalarNode && valid(current) {
			selected = current
		}
	}
	return selected, selected != nil, nil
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

// PeekServerPIDFile reads only server.pid from the base config and ordered
// drop-ins. It accepts server.pidfile as a legacy fallback until migration.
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
		var legacyValue *yaml.Node
		matches := 0
		legacyMatches := 0
		for i := 0; i+1 < len(server.Content); i += 2 {
			switch server.Content[i].Value {
			case "pid":
				matches++
				value = server.Content[i+1]
			case "pidfile":
				legacyMatches++
				legacyValue = server.Content[i+1]
			}
		}
		if matches > 0 {
			if matches != 1 {
				continue
			}
		} else if legacyMatches > 0 {
			if legacyMatches != 1 {
				continue
			}
			value = legacyValue
		} else {
			continue
		}
		if value == nil || value.Tag == "!!null" || strings.TrimSpace(value.Value) == "" {
			continue
		}
		var candidate bool
		if value.Decode(&candidate) == nil {
			enabled = candidate
		}
	}
	return enabled, nil
}

// PeekAuditLogPermissions reads only the audit group and file scalars from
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
		if value := yamlMappingValue(audit, "file"); value != nil {
			filename = strings.TrimSpace(value.Value)
		}
	}
	return group, filename, nil
}

// PeekAuditLogFile reads only log.audit.file from the merged startup config.
func PeekAuditLogFile(path string) (string, error) {
	files := []string{path}
	dropins, err := configDropInPaths(configDropInDirectory(filepath.Dir(path)))
	if err != nil {
		return "", err
	}
	files = append(files, dropins...)
	filename := ""
	for _, file := range files {
		data, readErr := os.ReadFile(file)
		if readErr != nil {
			if os.IsNotExist(readErr) {
				continue
			}
			return "", readErr
		}
		var document yaml.Node
		if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 {
			continue
		}
		server := yamlMappingValue(document.Content[0], "server")
		logs := yamlMappingValue(server, "logs")
		audit := yamlMappingValue(logs, "audit")
		if value := yamlMappingValue(audit, "file"); value != nil && value.Tag == "!!str" {
			filename = strings.TrimSpace(value.Value)
		}
	}
	return filename, nil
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
	if sanitized.Database.Token != "" {
		sanitized.Database.Token = "xxxxx"
	}
	if sanitized.Database.Password != "" {
		sanitized.Database.Password = "xxxxx"
	}
	if sanitized.Database.URL != "" {
		sanitized.Database.URL = RedactConnectionURL(sanitized.Database.URL)
	}
	if sanitized.Cache.Password != "" {
		sanitized.Cache.Password = "xxxxx"
	}
	if sanitized.Cache.URL != "" {
		sanitized.Cache.URL = RedactConnectionURL(sanitized.Cache.URL)
	}
	if sanitized.Security.EncryptionKey != "" {
		sanitized.Security.EncryptionKey = "xxxxx"
	}
	if sanitized.Security.PreviousEncryptionKey != "" {
		sanitized.Security.PreviousEncryptionKey = "xxxxx"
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

// ConfigSource reports the winning configuration layer and source path for a YAML key.
func (c *AppConfig) ConfigSource(key string) (string, string) {
	if c == nil {
		return "default", ""
	}
	key = strings.ToLower(strings.TrimSpace(key))
	if _, overridden := c.sourceOverrides[key]; overridden {
		return "override", ""
	}
	location, found := c.sourceLocations[key]
	if !found || location.file == "" {
		return "default", ""
	}
	if filepath.Base(filepath.Dir(location.file)) == "server.d" || filepath.Base(filepath.Dir(location.file)) == "yaml.d" {
		return "drop-in", location.file
	}
	return "file", location.file
}

// Get is an alias for getCurrentConfig; returns the current in-memory configuration.
func Get() *AppConfig {
	return getCurrentConfig()
}
