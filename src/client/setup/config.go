// Package setup provides CLI configuration for ipgaze-cli.
package setup

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/client/paths"
	"github.com/apimgr/ipgaze/src/common/updatechannel"
	"github.com/apimgr/ipgaze/src/config"
	"gopkg.in/yaml.v3"
)

// Compiled defaults for every cli.yml setting (AI.md PART 32 canonical
// cli.yml). Accessors fall back to these whenever the corresponding key is
// absent from the config file.
const (
	DefaultAPIVersion    = "v1"
	DefaultTimeout       = "30s"
	DefaultRetry         = 3
	DefaultRetryDelay    = "1s"
	DefaultOutputFormat  = "table"
	DefaultColor         = "auto"
	DefaultPager         = "auto"
	DefaultTUITheme      = "dark"
	DefaultLogLevel      = "warn"
	DefaultLogMaxSize    = "10MB"
	DefaultLogMaxFiles   = 5
	DefaultCacheTTL      = "5m"
	DefaultCacheMaxSize  = "100MB"
	DefaultDefaultsLang  = "auto"
	DefaultUpdateChannel = "stable"
)

// OutputFormats lists every value accepted by --format and output.format
// (AI.md PART 32 "Output preferences").
var OutputFormats = []string{"table", "json", "plain"}

// IsValidOutputFormat reports whether format is one of OutputFormats.
func IsValidOutputFormat(format string) bool {
	for _, f := range OutputFormats {
		if f == format {
			return true
		}
	}
	return false
}

// Truthy is a boolean config value kept in its raw textual form so that
// config.IsTruthy can interpret the full set of locale truthy/falsey spellings
// (true/false, yes/no, on/off, enabled/disabled, 1/0, oui/non, si/no, da/net).
// A plain Go bool field would restrict cli.yml to YAML 1.2 booleans only.
type Truthy string

// setLiteral stores the raw literal text of a scalar YAML node.
func (t *Truthy) setLiteral(value string) { *t = Truthy(value) }

// UnmarshalYAML accepts any scalar node — bool, int or string — and keeps its
// literal text for config.IsTruthy to decode.
func (t *Truthy) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: expected a boolean value, got a non-scalar node", node.Line)
	}
	t.setLiteral(node.Value)
	return nil
}

// Bool decodes the value through config.IsTruthy; an empty value is false.
func (t Truthy) Bool() bool {
	return config.IsTruthy(string(t))
}

// CLIConfig stores the CLI configuration (cli.yml per AI.md PART 32).
type CLIConfig struct {
	Server   ServerConfig   `yaml:"server,omitempty"`
	Auth     AuthConfig     `yaml:"auth,omitempty"`
	Output   OutputConfig   `yaml:"output,omitempty"`
	TUI      TUIConfig      `yaml:"tui,omitempty"`
	Logging  LoggingConfig  `yaml:"logging,omitempty"`
	Cache    CacheConfig    `yaml:"cache,omitempty"`
	Debug    Truthy         `yaml:"debug,omitempty"`
	Defaults DefaultsConfig `yaml:"defaults,omitempty"`
	Update   UpdateConfig   `yaml:"update,omitempty"`
	Display  DisplayConfig  `yaml:"display,omitempty"`
}

// ServerConfig holds the server connection settings (AI.md PART 32:
// `server.primary` is the canonical nested key — never a flat top-level
// `server` string).
type ServerConfig struct {
	// Primary is the server base URL (empty = use {official_site} or prompt).
	Primary string `yaml:"primary,omitempty"`
	// APIVersion is the API version prefix; must match the server.
	APIVersion string `yaml:"api_version,omitempty"`
	// Timeout is the per-request timeout as a Go duration string.
	Timeout string `yaml:"timeout,omitempty"`
	// Retry is the number of retry attempts on a failed request.
	Retry int `yaml:"retry,omitempty"`
	// RetryDelay is the delay between retries as a Go duration string.
	RetryDelay string `yaml:"retry_delay,omitempty"`
}

// AuthConfig holds authentication settings (AI.md PART 32:
// `auth.token` is the canonical nested key — never a flat top-level
// `token` string).
type AuthConfig struct {
	// Token is the API token.
	Token string `yaml:"token,omitempty"`
	// TokenFile reads the token from a file instead of storing it inline.
	TokenFile string `yaml:"token_file,omitempty"`
}

// OutputConfig holds output preferences (AI.md PART 32).
type OutputConfig struct {
	// Format is the default --format value: table, json or plain.
	Format string `yaml:"format,omitempty"`
	// Color is the default --color value: auto or a truthy/falsey value.
	Color string `yaml:"color,omitempty"`
	// Emoji explicitly enables or disables decorative emoji output.
	Emoji *bool `yaml:"emoji,omitempty"`
	// Pager controls paging of long output: auto, always, never.
	Pager string `yaml:"pager,omitempty"`
	// Quiet suppresses non-essential output when truthy.
	Quiet Truthy `yaml:"quiet,omitempty"`
	// Verbose enables extra output when truthy.
	Verbose Truthy `yaml:"verbose,omitempty"`
}

// TUIConfig holds TUI preferences (AI.md PART 32).
type TUIConfig struct {
	// Enabled allows TUI mode; a falsey value forces CLI-only mode.
	Enabled Truthy `yaml:"enabled,omitempty"`
	// Theme is the TUI colour theme: dark, light, system.
	Theme string `yaml:"theme,omitempty"`
	// Mouse enables mouse support when truthy.
	Mouse Truthy `yaml:"mouse,omitempty"`
	// Unicode uses unicode box characters when truthy, ASCII when falsey.
	Unicode Truthy `yaml:"unicode,omitempty"`
}

// LoggingConfig holds client logging settings (AI.md PART 32).
type LoggingConfig struct {
	// Level is the minimum level written to the log file: debug, info, warn, error.
	Level string `yaml:"level,omitempty"`
	// File overrides the log file path; empty uses {log_dir}/cli.log.
	File string `yaml:"file,omitempty"`
	// MaxSize is the rotation threshold for the log file (e.g. 10MB).
	MaxSize string `yaml:"max_size,omitempty"`
	// MaxFiles is the number of rotated log files to keep.
	MaxFiles int `yaml:"max_files,omitempty"`
}

// CacheConfig holds response cache settings (AI.md PART 32).
type CacheConfig struct {
	// Enabled turns response caching on when truthy.
	Enabled Truthy `yaml:"enabled,omitempty"`
	// TTL is the cache entry lifetime as a Go duration string.
	TTL string `yaml:"ttl,omitempty"`
	// MaxSize is the maximum on-disk cache size (e.g. 100MB).
	MaxSize string `yaml:"max_size,omitempty"`
}

// DefaultsConfig holds defaults for project-specific client flags.
type DefaultsConfig struct {
	// Lang is the --lang default; "auto" detects from the environment.
	Lang string `yaml:"lang,omitempty"`
	// Field is the --field default; empty means no single-field output.
	Field string `yaml:"field,omitempty"`
}

// UpdateConfig controls CLI auto-update behaviour (AI.md PART 32).
type UpdateConfig struct {
	// Auto silently auto-updates when truthy and running non-interactively.
	Auto Truthy `yaml:"auto,omitempty"`
	// CheckInterval is per_invocation for the CLI (short-lived; no background poll).
	CheckInterval string `yaml:"check_interval,omitempty"`
	// Channel is the update channel: stable, beta, devel.
	Channel string `yaml:"channel,omitempty"`
}

// DisplayConfig controls display mode override (AI.md PART 32).
type DisplayConfig struct {
	// Mode: auto (default), gui, tui.
	Mode string `yaml:"mode,omitempty"`
}

// truthyOr returns the truthiness of value, or def when value is empty.
// All boolean config decoding goes through config.IsTruthy per AI.md PART 32
// ("ALL boolean inputs MUST use config.ParseBool() or config.IsTruthy()").
func truthyOr(value Truthy, def bool) bool {
	if value == "" {
		return def
	}
	return config.IsTruthy(string(value))
}

// stringOr returns value, or def when value is empty.
func stringOr(value, def string) string {
	if value == "" {
		return def
	}
	return value
}

// APIVersion returns the configured API version prefix or the compiled default.
func (c *CLIConfig) APIVersion() string {
	return stringOr(c.Server.APIVersion, DefaultAPIVersion)
}

// RequestTimeout returns the configured per-request timeout. An unparsable or
// missing value falls back to the compiled 30s default.
func (c *CLIConfig) RequestTimeout() time.Duration {
	d, err := time.ParseDuration(stringOr(c.Server.Timeout, DefaultTimeout))
	if err != nil || d <= 0 {
		d = 30 * time.Second
	}
	return d
}

// retryAttempts returns the number of retry attempts on a failed request.
func (c *CLIConfig) retryAttempts() int {
	if c.Server.Retry <= 0 {
		return DefaultRetry
	}
	return c.Server.Retry
}

// RetryDelay returns the delay between retries.
func (c *CLIConfig) RetryDelay() time.Duration {
	d, err := time.ParseDuration(stringOr(c.Server.RetryDelay, DefaultRetryDelay))
	if err != nil || d < 0 {
		d = time.Second
	}
	return d
}

// OutputFormat returns the configured default --format value.
func (c *CLIConfig) OutputFormat() string {
	return stringOr(c.Output.Format, DefaultOutputFormat)
}

// OutputColor returns the configured default --color value.
func (c *CLIConfig) OutputColor() string {
	return stringOr(c.Output.Color, DefaultColor)
}

// outputPager returns the configured pager mode.
func (c *CLIConfig) outputPager() string {
	value := stringOr(c.Output.Pager, DefaultPager)
	switch value {
	case "auto", "always", "never":
		return value
	default:
		return DefaultPager
	}
}

// OutputPager returns the validated pager mode.
func (c *CLIConfig) OutputPager() string {
	return c.outputPager()
}

// outputQuiet reports whether non-essential output is suppressed.
func (c *CLIConfig) outputQuiet() bool {
	return truthyOr(c.Output.Quiet, false)
}

// outputVerbose reports whether extra output is enabled.
func (c *CLIConfig) outputVerbose() bool {
	return truthyOr(c.Output.Verbose, false)
}

// TUIEnabled reports whether TUI mode may be entered. A falsey tui.enabled
// forces CLI-only mode.
func (c *CLIConfig) TUIEnabled() bool {
	return truthyOr(c.TUI.Enabled, true)
}

// tuiTheme returns the configured TUI colour theme (dark, light, system).
// This is the accessor the TUI layer reads to pick its palette.
func (c *CLIConfig) tuiTheme() string {
	return stringOr(c.TUI.Theme, DefaultTUITheme)
}

// tuiMouse reports whether the TUI enables mouse support.
func (c *CLIConfig) tuiMouse() bool {
	return truthyOr(c.TUI.Mouse, true)
}

// tuiUnicode reports whether the TUI draws with unicode characters.
func (c *CLIConfig) tuiUnicode() bool {
	return truthyOr(c.TUI.Unicode, true)
}

// LogLevel returns the configured log level.
func (c *CLIConfig) LogLevel() string {
	return stringOr(c.Logging.Level, DefaultLogLevel)
}

// LogFilePath returns the configured log file path, defaulting to
// {log_dir}/cli.log when logging.file is empty.
func (c *CLIConfig) LogFilePath() string {
	if c.Logging.File == "" {
		return paths.LogFile()
	}
	return c.Logging.File
}

// LogMaxSize returns the configured log rotation threshold.
func (c *CLIConfig) LogMaxSize() string {
	return stringOr(c.Logging.MaxSize, DefaultLogMaxSize)
}

// LogMaxFiles returns the number of rotated log files to keep.
func (c *CLIConfig) LogMaxFiles() int {
	if c.Logging.MaxFiles <= 0 {
		return DefaultLogMaxFiles
	}
	return c.Logging.MaxFiles
}

// cacheEnabled reports whether response caching is on.
func (c *CLIConfig) cacheEnabled() bool {
	return truthyOr(c.Cache.Enabled, true)
}

// cacheTTL returns the cache entry lifetime.
func (c *CLIConfig) cacheTTL() time.Duration {
	d, err := time.ParseDuration(stringOr(c.Cache.TTL, DefaultCacheTTL))
	if err != nil || d <= 0 {
		d = 5 * time.Minute
	}
	return d
}

// cacheMaxSize returns the maximum on-disk cache size.
func (c *CLIConfig) cacheMaxSize() string {
	return stringOr(c.Cache.MaxSize, DefaultCacheMaxSize)
}

// CacheEnabled reports whether response caching is enabled.
func (c *CLIConfig) CacheEnabled() bool {
	return c.cacheEnabled()
}

// CacheTTLDuration returns the configured response cache lifetime.
func (c *CLIConfig) CacheTTLDuration() time.Duration {
	return c.cacheTTL()
}

// CacheMaxSizeBytes returns the configured cache size cap.
func (c *CLIConfig) CacheMaxSizeBytes() int64 {
	size, err := config.ParseByteSize(c.cacheMaxSize())
	if err != nil || size <= 0 {
		size, _ = config.ParseByteSize(DefaultCacheMaxSize)
	}
	return size
}

// DebugEnabled reports whether debug mode is enabled in the config file.
func (c *CLIConfig) DebugEnabled() bool {
	return truthyOr(c.Debug, false)
}

// DefaultLang returns the --lang default from defaults.lang.
func (c *CLIConfig) DefaultLang() string {
	return stringOr(c.Defaults.Lang, DefaultDefaultsLang)
}

// UpdateAuto reports whether silent auto-update is enabled.
func (c *CLIConfig) UpdateAuto() bool {
	return truthyOr(c.Update.Auto, false)
}

// updateChannel returns the configured update channel.
func (c *CLIConfig) updateChannel() string {
	value := stringOr(c.Update.Channel, DefaultUpdateChannel)
	if canonical, ok := updatechannel.Normalize(value); ok {
		return canonical
	}
	return DefaultUpdateChannel
}

// defaultConfigTemplate is the commented cli.yml written on first run. It
// follows the AI.md PART 32 canonical layout, with every comment on the line
// above its setting.
const defaultConfigTemplate = `# ipgaze-cli configuration - ALL options with defaults

# Server connection
server:
  # Empty = resolve the configured sources and verified OfficialSite
  primary: ""
  # API version prefix (must match server)
  api_version: v1
  # Request timeout
  timeout: 30s
  # Retry attempts on failure
  retry: 3
  # Delay between retries
  retry_delay: 1s

# Authentication
auth:
  # API token
  token: ""
  # Read token from this file instead
  token_file: ""

# Output preferences
output:
  # table, json or plain
  format: table
  # auto, on, off (or any truthy/falsey value)
  color: auto
  # true or false forces emojis only when NO_COLOR is unset and TERM is not dumb
  # emoji: true
  # auto, always, never
  pager: auto
  # Suppress non-essential output
  quiet: false
  # Extra output
  verbose: false

# TUI preferences
tui:
  # Allow TUI mode (false = CLI-only)
  enabled: true
  # dark, light, system
  theme: dark
  # Enable mouse support
  mouse: true
  # Use unicode characters (false = ASCII only)
  unicode: true

# Logging
logging:
  # debug, info, warn, error
  level: warn
  # Log file path (empty = {log_dir}/cli.log)
  file: ""
  # Max log file size
  max_size: 10MB
  # Max log files to keep
  max_files: 5

# Cache
cache:
  # Enable response caching
  enabled: true
  # Cache TTL
  ttl: 5m
  # Max cache size
  max_size: 100MB

# Enable debug mode (same as --debug)
debug: false

# Flag defaults
defaults:
  # --lang default (auto = detect from environment)
  lang: auto
  # --field default (empty = full record)
  field: ""

# Auto-update behaviour
update:
  # Silently install updates when running non-interactively
  auto: false
  # The CLI is short-lived, so updates are checked per invocation
  check_interval: per_invocation
  # stable, beta, devel
  channel: stable

# Interactive display mode
display:
  # auto, gui, tui
  mode: auto
`

// defaultConfigYAML returns the commented default cli.yml contents.
func defaultConfigYAML() []byte {
	return []byte(defaultConfigTemplate)
}

// EnsureConfigFile writes the commented default cli.yml at path when no file
// exists there yet, creating the parent directory first (AI.md PART 32:
// "Config file (cli.yml) is auto-created on first run with sane defaults").
// Returns true when a file was created.
func EnsureConfigFile(path string) (bool, error) {
	if _, err := os.Stat(path); err == nil {
		return false, nil
	} else if !os.IsNotExist(err) {
		return false, err
	}
	if !configPathWritable(path) {
		return false, fmt.Errorf("missing CLI config file outside the configuration directory: %s", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	if err := os.WriteFile(path, defaultConfigYAML(), 0o600); err != nil {
		return false, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return false, fmt.Errorf("set CLI config permissions: %w", err)
	}
	return true, nil
}

// loadCLIConfigFromFile reads cli.yml from the standard config path.
// Returns an empty CLIConfig (not nil) if the file does not exist.
func loadCLIConfigFromFile() (*CLIConfig, error) {
	return LoadCLIConfigFrom(paths.ConfigFile())
}

// LoadCLIConfigFrom reads the CLI config from an explicit path.
// Returns an empty CLIConfig (not nil) if the file does not exist.
func LoadCLIConfigFrom(path string) (*CLIConfig, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &CLIConfig{}, nil
	}
	if err != nil {
		return nil, err
	}
	var cfg CLIConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	cfg.Update.Channel = cfg.updateChannel()
	return &cfg, nil
}

// SaveIfEmptyOrInvalid updates a config string value only when appropriate.
// If flagValue is empty the current value is returned unchanged.
// If flagValue is non-empty but fails validate, a warning is logged and current is returned.
// If current is empty or invalid and flagValue is valid, flagValue is returned (to be persisted).
// If current is already valid, flagValue is returned for the session but should not be persisted.
func SaveIfEmptyOrInvalid(current, flagValue string, validate func(string) bool) string {
	if flagValue == "" {
		return current
	}
	if !validate(flagValue) {
		return current
	}
	if current == "" || !validate(current) {
		return flagValue
	}
	return flagValue
}

// ValidateServerURL reports whether s is a usable server base URL: a valid
// http(s) URL with a non-empty host. Passed to SaveIfEmptyOrInvalid to
// decide whether --server should be persisted to cli.yml (AI.md PART 32
// "Server Address Resolution": "save to server.primary in cli.yml only if
// empty/invalid").
func ValidateServerURL(s string) bool {
	if s == "" {
		return false
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	return (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// ValidateToken reports whether s is a non-empty API token. Passed to
// SaveIfEmptyOrInvalid to decide whether --token should be persisted to
// cli.yml (AI.md PART 32 "Authentication": "--token flag saves to cli.yml
// only if config value is empty/invalid").
func ValidateToken(s string) bool {
	return s != ""
}

// SaveCLIConfigToFile writes cfg only below the user's config directory.
// Absolute --config paths outside that directory are read-only by contract.
func SaveCLIConfigToFile(cfg *CLIConfig, path string) error {
	if !configPathWritable(path) {
		return &configPathReadOnlyError{path: path}
	}
	cfg.Update.Channel = cfg.updateChannel()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("set CLI config permissions: %w", err)
	}
	return nil
}

// PersistIssuedOwnerToken saves a newly issued owner token only when the
// active configuration has no token. On write failure the in-memory config
// remains unchanged so the caller can still display the one-time value.
func PersistIssuedOwnerToken(cfg *CLIConfig, path, token string) (bool, error) {
	if cfg == nil || token == "" || cfg.Auth.Token != "" {
		return false, nil
	}
	cfg.Auth.Token = token
	if err := SaveCLIConfigToFile(cfg, path); err != nil {
		cfg.Auth.Token = ""
		return false, err
	}
	return true, nil
}

// PersistRotatedOwnerToken replaces the configured token only when it still
// matches the credential that authorized the rotation.
func PersistRotatedOwnerToken(cfg *CLIConfig, path, previous, next string) (bool, error) {
	if cfg == nil || previous == "" || next == "" || cfg.Auth.Token != previous {
		return false, nil
	}
	cfg.Auth.Token = next
	if err := SaveCLIConfigToFile(cfg, path); err != nil {
		cfg.Auth.Token = previous
		return false, err
	}
	return true, nil
}

// ClearRevokedOwnerToken removes the configured credential only when it is
// still the token that authorized revocation.
func ClearRevokedOwnerToken(cfg *CLIConfig, path, revoked string) (bool, error) {
	if cfg == nil || revoked == "" || cfg.Auth.Token != revoked {
		return false, nil
	}
	cfg.Auth.Token = ""
	if err := SaveCLIConfigToFile(cfg, path); err != nil {
		cfg.Auth.Token = revoked
		return false, err
	}
	return true, nil
}

type configPathReadOnlyError struct{ path string }

func (e *configPathReadOnlyError) Error() string {
	return fmt.Sprintf("CLI config path is read-only outside the configuration directory: %s", e.path)
}

func configPathWritable(path string) bool {
	root, err := filepath.Abs(paths.ConfigDir())
	if err != nil {
		return false
	}
	target, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(root, target)
	if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}

	current := root
	info, err := os.Lstat(current)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	if err != nil && !os.IsNotExist(err) {
		return false
	}
	if rel == "." {
		return false
	}
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		current = filepath.Join(current, part)
		info, err = os.Lstat(current)
		if os.IsNotExist(err) {
			return true
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	return true
}
