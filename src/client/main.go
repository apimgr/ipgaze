package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/client/api"
	cliout "github.com/apimgr/ipgaze/src/client/cli"
	"github.com/apimgr/ipgaze/src/client/gui"
	"github.com/apimgr/ipgaze/src/client/paths"
	"github.com/apimgr/ipgaze/src/client/setup"
	"github.com/apimgr/ipgaze/src/client/updater"
	"github.com/apimgr/ipgaze/src/common/display"
	"github.com/apimgr/ipgaze/src/common/i18n"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/config"
)

// Build info - BuildEpoch is set via -ldflags at build time; BuildDate is derived from it
var (
	Version  = "devel"
	CommitID = "N/A"
	// BuildDate is derived from BuildEpoch in init(); "N/A" when BuildEpoch is unset
	BuildDate = "N/A"
	// BuildEpoch is the Unix build timestamp (seconds, UTC) set via -ldflags; "0" when unset
	BuildEpoch = "0"
	// When set, this public URL is used only after its project identity is verified.
	OfficialSite = ""
)

// buildEpoch parses the embedded BuildEpoch ldflag; 0 when unset or invalid.
func buildEpoch() int64 {
	n, err := strconv.ParseInt(BuildEpoch, 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// init derives BuildDate (RFC 3339 UTC) from the embedded BuildEpoch
func init() {
	if n := buildEpoch(); n > 0 {
		BuildDate = time.Unix(n, 0).UTC().Format("2006-01-02T15:04:05Z")
	}
}

// Project constants (hardcoded per AI.md PART 32).
const (
	projectName            = "ipgaze"
	projectOrg             = "apimgr"
	clientCommandPortCheck = "port-check"
)

// Exit codes (AI.md PART 32 "Exit Codes" table).
const (
	// exitSuccess signals a completed operation.
	exitSuccess = 0
	// exitGeneral is any failure with no more specific code.
	exitGeneral = 1
	// exitData is invalid request data returned by the API.
	exitData = 65
	// exitConfig is a configuration error (missing or invalid settings).
	exitConfig = 78
	// exitConnection is a transport failure reaching the server.
	exitConnection = 69
	// exitAuth is an authentication or authorization failure.
	exitAuth = 77
	// exitNotFound is a missing resource.
	exitNotFound = 66
	// exitUsage is a bad command line (sysexits EX_USAGE).
	exitUsage = 2
	// exitIOErr is a failed write to standard output or another I/O failure.
	exitIOErr = 74
)

// supportedShells lists shells with programmable completion support.
const supportedShells = "bash, zsh, fish, powershell, pwsh"

// truthyFlag is a boolean command-line flag whose value is decoded with
// config.ParseBool, so locale forms (yes/no, oui/non, si/no, da/net) are
// accepted alongside true/false (AI.md PART 32: "ALL boolean inputs MUST use
// config.ParseBool() or config.IsTruthy()").
type truthyFlag struct {
	set   bool
	value bool
	raw   string
}

// String renders the raw text the user supplied.
func (f *truthyFlag) String() string {
	if f == nil || f.raw == "" {
		return "false"
	}
	return f.raw
}

// Set decodes the flag value through config.ParseBool.
func (f *truthyFlag) Set(s string) error {
	v, err := config.ParseBool(s, true)
	if err != nil {
		return err
	}
	f.raw = s
	f.value = v
	f.set = true
	return nil
}

// IsBoolFlag lets the flag package accept the bare form (--debug) as well as
// an explicit value (--debug=yes).
func (f *truthyFlag) IsBoolFlag() bool { return true }

// Bool reports the decoded value.
func (f *truthyFlag) Bool() bool { return f != nil && f.value }

// envOr returns value when non-empty, otherwise the named environment
// variable. It implements the flag > env > config tier order of AI.md PART 32.
func envOr(value, envName string) string {
	if value != "" {
		return value
	}
	return os.Getenv(envName)
}

func resolveOutputColor(flagValue string, cfg *setup.CLIConfig) string {
	return stringOrDefault(envOr(flagValue, "IPGAZE_OUTPUT_COLOR"), cfg.OutputColor())
}

func resolveOutputEmoji(cfg *setup.CLIConfig) (*bool, error) {
	if raw, exists := os.LookupEnv("IPGAZE_OUTPUT_EMOJI"); exists && strings.TrimSpace(raw) != "" {
		value, err := config.ParseBool(raw, false)
		if err != nil {
			return cfg.Output.Emoji, err
		}
		return &value, nil
	}
	return cfg.Output.Emoji, nil
}

// stdinIsTerminal reports whether stdin is an interactive terminal.
func validClientColorMode(value string) bool {
	if value == "auto" {
		return true
	}
	if strings.TrimSpace(value) == "" {
		return false
	}
	_, err := config.ParseBool(value, false)
	return err == nil
}

func stdinIsTerminal() bool {
	info, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// exitCodeForError maps an API error to the PART 32 exit-code taxonomy.
func exitCodeForError(err error) int {
	switch {
	case isExplicitServerResolutionError(err):
		return exitConnection
	case api.IsConnectionError(err):
		return exitConnection
	case api.IsUnauthorized(err):
		return exitAuth
	case api.IsNotFound(err):
		return exitNotFound
	case api.IsInvalidData(err):
		return exitData
	}
	return exitGeneral
}

func main() {
	commonversion.Version = Version
	// Get actual binary name for display.
	binaryName := GetBinaryName()

	// lang is resolved after flag.Parse; flag.Usage reads it at call time.
	lang := ""

	// Define flags.
	var (
		showHelp      truthyFlag
		showVersion   truthyFlag
		debugFlag     truthyFlag
		serverURL     string
		formatFlag    string
		field         string
		langFlag      string
		colorFlag     string
		shellCmd      string
		tokenFlag     string
		tokenFileFlag string
		configFlag    string
		updateCmd     string
	)

	flag.Var(&showHelp, "h", tr(&lang, "client.help_flag"))
	flag.Var(&showHelp, "help", tr(&lang, "client.help_flag"))
	flag.Var(&showVersion, "v", tr(&lang, "client.version_flag"))
	flag.Var(&showVersion, "version", tr(&lang, "client.version_flag"))
	flag.Var(&debugFlag, "debug", tr(&lang, "client.debug_flag"))
	flag.StringVar(&serverURL, "server", "", tr(&lang, "client.server_flag"))
	flag.StringVar(&formatFlag, "format", "", tr(&lang, "client.format_flag"))
	flag.StringVar(&field, "field", "", tr(&lang, "client.field_flag"))
	flag.StringVar(&langFlag, "lang", "", tr(&lang, "client.lang_flag"))
	flag.StringVar(&colorFlag, "color", "", tr(&lang, "client.color_flag"))
	flag.StringVar(&shellCmd, "shell", "", tr(&lang, "client.shell_flag"))
	flag.StringVar(&tokenFlag, "token", "", tr(&lang, "client.token_flag"))
	flag.StringVar(&tokenFileFlag, "token-file", "", tr(&lang, "client.token_file_flag"))
	flag.StringVar(&configFlag, "config", "", tr(&lang, "client.config_flag"))
	flag.StringVar(&updateCmd, "update", "", tr(&lang, "client.update_flag"))

	var usageErr error
	flag.Usage = func() {
		usageErr = printUsage(os.Stderr, binaryName, lang)
	}

	flag.Parse()
	if usageErr != nil {
		os.Exit(exitGeneral)
	}
	lang = getLanguage(langFlag)
	if showVersion.Bool() {
		printVersionHeader(binaryName, lang)
		serverURL := resolveVersionServerURL(context.Background(), serverURL, configFlag, lang)
		printVersionServerDetails(serverURL, lang)
		return
	}

	// Capture the raw --server/--token flag values before the priority
	// fallback chain below overwrites serverURL with env/config/default
	// values — persistCLIFlags needs to know specifically whether the FLAG
	// (not env or config) was used, since only the flag triggers a cli.yml
	// save (AI.md PART 32).
	flagServerURL := serverURL

	// Resolve the config file the whole run reads and writes (--config NAME,
	// --config /abs/path.yml, or the platform default).
	configPath, err := paths.ResolveConfigPath(configFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "client.err_config_path", "error", err.Error()))
		os.Exit(exitConfig)
	}

	// Auto-create cli.yml with commented defaults on first run (AI.md PART 32).
	if _, ensureErr := setup.EnsureConfigFile(configPath); ensureErr != nil {
		fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "client.warn_create_config", "error", ensureErr.Error()))
	}

	cfg, cfgErr := loadConfig(configPath, getLanguage(langFlag))
	if cfgErr != nil {
		cfg = &setup.CLIConfig{}
	}

	// Resolve output language: --lang flag > defaults.lang > environment.
	langFlag = stringOrDefault(langFlag, configLangDefault(cfg))
	lang = getLanguage(langFlag)

	if err := ensureDirectories(); err != nil {
		fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "client.warn_create_dirs", "error", err.Error()))
	}

	// Debug: --debug flag > IPGAZE_DEBUG env > cli.yml debug.
	debug := resolveDebug(cfg.DebugEnabled(), os.Getenv("IPGAZE_DEBUG"))
	if debugFlag.set {
		debug = debugFlag.Bool()
	}

	logger := newClientLogger(cfg, debug)

	// Color: --color flag > output.color.
	colorFlag = resolveOutputColor(colorFlag, cfg)
	if !validClientColorMode(colorFlag) {
		fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "client.err_invalid_color", "value", colorFlag))
		os.Exit(exitUsage)
	}
	out := cliout.NewOutput(colorFlag, lang)
	out.SetPager(cfg.OutputPager())
	emojiPreference, emojiErr := resolveOutputEmoji(cfg)
	if emojiErr != nil {
		fmt.Fprintln(os.Stderr, tr(&lang, "client.warn_invalid_output_emoji"))
	}
	var colorPreference *bool
	if colorFlag != "auto" {
		value, _ := config.ParseBool(colorFlag, false)
		colorPreference = &value
	}
	display.SetOutputPreferences(colorPreference, emojiPreference)

	// Output format: --format flag > IPGAZE_OUTPUT_FORMAT env > output.format.
	outputFormat := envOr(formatFlag, "IPGAZE_OUTPUT_FORMAT")
	outputFormat = stringOrDefault(outputFormat, cfg.OutputFormat())
	if !setup.IsValidOutputFormat(outputFormat) {
		fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "client.err_invalid_output",
			"format", outputFormat, "formats", strings.Join(setup.OutputFormats, ", ")))
		os.Exit(exitUsage)
	}

	if debug {
		fmt.Fprintf(os.Stderr, "debug: config=%s server=%s args=%v\n", configPath, serverURL, flag.Args())
	}
	logger.Debug("start config=%s output=%s args=%v", configPath, outputFormat, flag.Args())

	// Handle --shell completions/init/help.
	// Pass flag.Args() so an explicit SHELL arg (e.g. --shell completions bash) is respected.
	if shellCmd != "" {
		os.Exit(handleClientShellCommand(shellCmd, binaryName, lang, flag.Args()))
	}

	// Handle help (exits immediately, never TUI).
	if showHelp.Bool() {
		if err := printUsage(os.Stdout, binaryName, lang); err != nil {
			os.Exit(exitGeneral)
		}
		os.Exit(exitSuccess)
	}

	args := flag.Args()
	mode := detectMode(os.Args, cfg.Display.Mode)
	if mode == "headless" {
		fmt.Fprintf(os.Stderr, "%s\n", tr(&lang, "client.err_headless"))
		if err := printUsage(os.Stderr, binaryName, lang); err != nil {
			os.Exit(exitGeneral)
		}
		os.Exit(exitConfig)
	}
	if mode == "gui" && !gui.IsGUIAvailable() {
		fmt.Fprintf(os.Stderr, "%s\n", tr(&lang, "gui.err_unavailable"))
		os.Exit(exitConfig)
	}
	if mode == "tui" && cfg.Display.Mode == "tui" {
		env := display.DetectDisplayEnv()
		if !env.IsTerminal || env.IsDumbTerminal() {
			fmt.Fprintf(os.Stderr, "%s\n", tr(&lang, "client.err_tui_unavailable"))
			os.Exit(exitConfig)
		}
	}
	serverURL, _, resolveErr := resolveServerAddress(context.Background(), flagServerURL, cfg, OfficialSite, clientServerEnvironment())
	if resolveErr != nil {
		if isExplicitServerResolutionError(resolveErr) {
			fmt.Fprintf(os.Stderr, "%s\n", resolveErr)
			os.Exit(exitCodeForError(resolveErr))
		}
		if err := setup.RunSetupWizardFor(cfg, configPath, lang); err != nil {
			fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "gui.err_setup", "error", setup.LocalizedErrorMessage(lang, err)))
			fmt.Fprintf(os.Stderr, "%s\n", resolveErr)
			os.Exit(exitConfig)
		}
		serverURL = cfg.Server.Primary
		if err := checkServerCandidate(context.Background(), serverCandidate{source: "setup wizard", url: serverURL}, cfg.Server.Timeout); err != nil {
			fmt.Fprintf(os.Stderr, "%s\n", (&serverResolutionError{source: "setup wizard", url: serverURL, explicit: true, err: err}).Error())
			os.Exit(exitConnection)
		}
	}

	// API token resolution per AI.md PART 32:
	// --token > --token-file > IPGAZE_TOKEN > TOKEN > auth.token > auth.token_file.
	token := resolveToken(tokenFlag, tokenFileFlag, cfg, lang)

	// Persist --server/--token to cli.yml, but only if the flag was passed
	// and the existing stored value is empty or invalid (AI.md PART 32:
	// "save to cli.yml only if empty/invalid"; never overwrites an
	// already-valid stored value). Env vars and defaults never persist.
	persistCLIFlags(cfg, flagServerURL, tokenFlag, configPath, serverURL, resolveTimeout(cfg), lang)

	// Build API client.
	userAgent := commonversion.UserAgent()
	client := api.NewAPIClient(serverURL, token, userAgent, lang)
	client.SetRetryPolicy(cfg.Server.Retry, cfg.RetryDelay())
	client.SetTimeout(resolveTimeout(cfg))
	client.ConfigureCache(cfg.CacheEnabled(), paths.CacheDir(), cfg.CacheTTLDuration(), cfg.CacheMaxSizeBytes())
	ctx := context.Background()
	externalToken := tokenFlag != "" || tokenFileFlag != "" || os.Getenv("IPGAZE_TOKEN") != "" || os.Getenv("TOKEN") != "" || cfg.Auth.TokenFile != ""

	// Handle --update (check or install) — runs before the version-gate check.
	if updateCmd != "" {
		os.Exit(handleUpdate(ctx, client, cfg, updateCmd, lang, logger))
	}

	// cli_min_version enforcement plus the update.auto decision on every start
	// (AI.md PART 32 step 1/2). Skipped for unversioned development builds.
	if Version != "devel" {
		enforceVersionPolicy(ctx, client, cfg, lang, logger)
	}

	// Determine display mode per AI.md PART 32 auto-detection rules,
	// honoring the cli.yml display.mode override when set.
	if mode == "gui" {
		if err := gui.LaunchGUI(client, binaryName, Version, serverURL, lang, "auto", ownerTokenPersistenceCallback(client, cfg, configPath, lang, externalToken)); err != nil {
			fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "gui.err_launch", "error", err.Error()))
			os.Exit(exitGeneral)
		}
		return
	}
	if !cfg.TUIEnabled() && mode == "tui" {
		mode = "cli"
	}

	if mode == "tui" {
		// Interactive terminal + no command → TUI mode.
		runTUI(ctx, client, out, cfg, binaryName, Version, serverURL, lang, configPath, externalToken)
		return
	}
	if len(args) > 0 && args[0] == "token" {
		os.Exit(runTokenCLI(ctx, client, out, args[1:], lang, cfg, configPath, token, externalToken))
	}

	os.Exit(runCLI(ctx, client, out, args, outputFormat, field, lang))
}

func ownerTokenPersistenceCallback(client *api.APIClient, cfg *setup.CLIConfig, configPath, lang string, externalToken bool) func(string, string, string) error {
	return func(action, previous, next string) error {
		var err error
		if !externalToken {
			switch action {
			case "issued":
				var saved bool
				saved, err = setup.PersistIssuedOwnerToken(cfg, configPath, next)
				if saved {
					fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "cli.token_saved", "path", configPath))
				}
			case "rotated":
				if previous == "" && cfg != nil {
					previous = cfg.Auth.Token
				}
				_, err = setup.PersistRotatedOwnerToken(cfg, configPath, previous, next)
			case "revoked":
				if previous == "" && cfg != nil {
					previous = cfg.Auth.Token
				}
				_, err = setup.ClearRevokedOwnerToken(cfg, configPath, previous)
			default:
				return fmt.Errorf("unsupported owner token update %q", action)
			}
		}
		switch action {
		case "issued", "rotated":
			client.SetBearerToken(next)
		case "revoked":
			client.SetBearerToken("")
		default:
			return fmt.Errorf("unsupported owner token update %q", action)
		}
		return err
	}
}

// GetBinaryName returns the executable name used for user-facing CLI output.
func GetBinaryName() string {
	return filepath.Base(os.Args[0])
}

// stringOrDefault returns value when non-empty, otherwise def.
func stringOrDefault(value, def string) string {
	if value != "" {
		return value
	}
	return def
}

// configLangDefault returns the defaults.lang setting, treating "auto" as unset
// so the environment chain still applies.
func configLangDefault(cfg *setup.CLIConfig) string {
	l := cfg.DefaultLang()
	if l == "auto" {
		return ""
	}
	return l
}

// resolveTimeout returns the HTTP timeout: IPGAZE_SERVER_TIMEOUT env overrides
// the server.timeout config value (AI.md PART 32 environment variable table).
func resolveTimeout(cfg *setup.CLIConfig) time.Duration {
	if raw := os.Getenv("IPGAZE_SERVER_TIMEOUT"); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			return d
		}
		if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
			return time.Duration(secs) * time.Second
		}
	}
	return cfg.RequestTimeout()
}

func resolveDebug(configDebug bool, raw string) bool {
	return config.ParseBoolOrDefault("IPGAZE_DEBUG", raw, configDebug)
}

// tr translates key in the language lang currently points at. The pointer
// indirection lets the flag descriptions, built before flag.Parse runs, pick up
// the resolved language when they are finally rendered.
func tr(lang *string, key string) string {
	locale := "en"
	if lang != nil && *lang != "" {
		locale = *lang
	}
	return i18n.Translate(locale, key)
}

// trf translates key and substitutes {name} placeholders from key/value pairs.
func trf(lang, key string, args ...string) string {
	if lang == "" {
		lang = "en"
	}
	return i18n.TranslateFormat(lang, key, args...)
}

// printUsage writes the translated help screen.
func printUsage(w *os.File, binaryName, lang string) error {
	var resultErr error
	write := func(format string, args ...any) {
		_, err := fmt.Fprintf(w, format, args...)
		resultErr = errors.Join(resultErr, err)
	}
	write("%s\n\n", trf(lang, "client.usage_line", "binary", binaryName))
	write("%s\n\n", trf(lang, "client.description"))
	write("%s\n\n", trf(lang, "client.screen_reader_help"))
	write("%s\n", trf(lang, "client.options_header"))

	options := [][2]string{
		{"-h, --help", "client.help_flag"},
		{"-v, --version", "client.version_flag"},
		{"--config NAME", "client.config_flag"},
		{"--server URL", "client.server_flag"},
		{"--token TOKEN", "client.token_flag"},
		{"--token-file FILE", "client.token_file_flag"},
		{"--format FORMAT", "client.format_flag"},
		{"--field NAME", "client.field_flag"},
		{"--lang CODE", "client.lang_flag"},
		{"--color MODE", "client.color_flag"},
		{"--debug", "client.debug_flag"},
		{"--shell completions [SHELL]", "client.shell_flag"},
		{"--shell init [SHELL]", "client.shell_flag"},
		{"--shell --help", "client.shell_flag"},
		{"--update [check|yes]", "client.update_flag"},
	}
	for _, opt := range options {
		optionText := trf(lang, opt[1])
		if opt[0] == "--server URL" && OfficialSite != "" {
			optionText += " (default: " + OfficialSite + ")"
		}
		write("  %-20s %s\n", opt[0], optionText)
	}

	write("\n%s\n", trf(lang, "client.formats_header",
		"formats", strings.Join(setup.OutputFormats, ", ")))
	write("%s\n", trf(lang, "client.fields_header",
		"fields", strings.Join(api.FieldNames, ", ")))
	write("%s\n", trf(lang, "client.shells_header", "shells", supportedShells))

	write("\n%s\n", trf(lang, "client.examples_header"))
	examples := [][2]string{
		{binaryName, "client.example_own_ip"},
		{binaryName + " 8.8.8.8", "client.example_lookup_ip"},
		{binaryName + " " + clientCommandPortCheck + " 443", "client.example_port_check"},
		{binaryName + " --format json", "client.example_json"},
		{binaryName + " --field country 8.8.8.8", "client.example_field"},
		{binaryName + " --server https://ifcfg.us", "client.example_server"},
		{binaryName + " --config work", "client.example_config"},
		{binaryName + " --update check", "client.example_update_check"},
		{binaryName + " --update yes", "client.example_update_install"},
	}
	for _, ex := range examples {
		write("  %-34s # %s\n", ex[0], trf(lang, ex[1]))
	}
	write("\nToken commands:\n")
	write("  %s token issue\n", binaryName)
	write("  %s token list\n", binaryName)
	write("  %s token primary reveal|rotate|revoke [LAST4]\n", binaryName)
	write("  %s token linked create|reveal|rotate|update|revoke ...\n", binaryName)
	write("\nExit Codes (0 success, 1 error, 2 usage):\n")
	write("65  invalid input data             66  requested resource not found\n")
	write("69  server unreachable\n")
	write("74  I/O error\n")
	write("77  permission denied or invalid token\n")
	write("78  configuration cannot be used\n")
	return resultErr
}

func resolveVersionServerURL(ctx context.Context, flagURL, configFlag, lang string) string {
	var cfg *setup.CLIConfig
	configPath, err := paths.ResolveConfigPath(configFlag)
	if err == nil {
		if _, statErr := os.Stat(configPath); statErr == nil {
			cfg, _ = loadConfig(configPath, lang)
		}
	}
	serverURL, _, err := resolveServerAddress(ctx, flagURL, cfg, OfficialSite, clientServerEnvironment())
	if err != nil {
		return ""
	}
	return serverURL
}

func printVersionHeader(binaryName, lang string) {
	shortCommit := strings.TrimSpace(CommitID)
	if len(shortCommit) > 7 {
		shortCommit = shortCommit[:7]
	}
	fmt.Printf("%s %s (%s)\n", binaryName, Version, shortCommit)
	fmt.Println(trf(lang, "version.built", "build_date", BuildDate))
	fmt.Println(trf(lang, "version.go", "go_version", runtime.Version()))
	fmt.Println(trf(lang, "version.os_arch", "goos", runtime.GOOS, "goarch", runtime.GOARCH))
}

// printVersion writes the PART 32 server-format version block and optional
// server details.
func printVersion(binaryName, serverURL, lang string) {
	printVersionHeader(binaryName, lang)
	printVersionServerDetails(serverURL, lang)
}

func printVersionServerDetails(serverURL, lang string) {

	if serverURL == "" {
		return
	}

	userAgent := commonversion.UserAgent()
	client := api.NewAPIClient(serverURL, "", userAgent, lang)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	info, err := client.Autodiscover(ctx)
	if err != nil || info.Name != projectName {
		return
	}

	fmt.Println()
	fmt.Printf("%s: %s\n", trf(lang, "client.version_server_label"), serverURL)
	fmt.Printf("%s: %s\n", trf(lang, "client.version_server_version_label"), info.Version)
	printVersionCompatibilityWarning(lang, Version, info.Version)
	fmt.Println()
	fmt.Printf("%s:\n", trf(lang, "client.version_build_info_label"))
	fmt.Printf("  %s\n", trf(lang, "version.go", "go_version", runtime.Version()))
	fmt.Printf("  %s\n", trf(lang, "version.os_arch", "goos", runtime.GOOS, "goarch", runtime.GOARCH))
}

func printVersionCompatibilityWarning(lang, clientVersion, serverVersion string) {
	clientMajor, clientOK := versionMajor(clientVersion)
	serverMajor, serverOK := versionMajor(serverVersion)
	if !clientOK || !serverOK || clientMajor == serverMajor {
		return
	}
	fmt.Println(trf(lang, "client.warn_version_major_mismatch", "client", clientVersion, "server", serverVersion))
}

func versionMajor(value string) (string, bool) {
	if _, valid := commonversion.FormatOf(value); !valid {
		return "", false
	}
	major, _, ok := strings.Cut(value, ".")
	return major, ok
}

// handleUpdate runs --update check or --update yes and returns the exit code.
func handleUpdate(ctx context.Context, client *api.APIClient, cfg *setup.CLIConfig, cmd, lang string, logger *clientLogger) int {
	switch cmd {
	case "check":
		result, err := updater.CheckForUpdates(ctx, client, Version, logger.Audit)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "client.err_update_check", "error", err.Error()))
			return exitCodeForError(err)
		}
		if result.BelowMin {
			fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "client.err_cli_too_old",
				"version", result.MinVersion, "binary", filepath.Base(os.Args[0])))
		}
		if !result.NeedsUpdate() {
			fmt.Println(trf(lang, "client.update_up_to_date"))
			return exitSuccess
		}
		return offerUpdate(ctx, client, cfg, result, lang, logger)

	case "yes", "":
		if err := updater.DoWithLanguage(ctx, client, projectName, "", Version, lang, logger.Audit); err != nil {
			fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "client.err_update_failed", "error", err.Error()))
			return exitCodeForError(err)
		}
		return exitSuccess

	default:
		fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "client.err_unknown_update", "command", cmd))
		return exitUsage
	}
}

// offerUpdate applies the PART 32 step-2 decision: auto-update silently when
// update.auto is truthy and the session is non-interactive, otherwise prompt.
func offerUpdate(ctx context.Context, client *api.APIClient, cfg *setup.CLIConfig, result *updater.CheckResult, lang string, logger *clientLogger) int {
	if !result.NeedsUpdate() {
		return exitSuccess
	}

	interactive := stdinIsTerminal()

	if cfg.UpdateAuto() && !interactive {
		return runUpdate(ctx, client, lang, logger)
	}
	fmt.Println(trf(lang, "client.update_available",
		"current", result.Current, "available", result.Available))

	if !interactive {
		return exitSuccess
	}

	fmt.Print(trf(lang, "client.update_prompt") + " ")
	answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil || !config.IsTruthy(strings.TrimSpace(answer)) {
		return exitSuccess
	}
	return runUpdate(ctx, client, lang, logger)
}

// runUpdate performs the download-and-replace update and reports the exit code.
func runUpdate(ctx context.Context, client *api.APIClient, lang string, logger *clientLogger) int {
	if err := updater.DoWithLanguage(ctx, client, projectName, "", Version, lang, logger.Audit); err != nil {
		fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "client.err_update_failed", "error", err.Error()))
		return exitCodeForError(err)
	}
	return exitSuccess
}

// enforceVersionPolicy refuses to continue when the CLI is below the server's
// cli_min_version, and otherwise applies the update.auto decision.
func enforceVersionPolicy(ctx context.Context, client *api.APIClient, cfg *setup.CLIConfig, lang string, logger *clientLogger) {
	result, err := updater.CheckForUpdates(ctx, client, Version, logger.Audit)
	if err != nil {
		// Non-fatal: autodiscover unreachable, continue with the request.
		return
	}
	if result.BelowMin {
		fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "client.err_cli_too_old",
			"version", result.MinVersion, "binary", filepath.Base(os.Args[0])))
		os.Exit(exitGeneral)
	}
	if result.NeedsUpdate() {
		offerUpdate(ctx, client, cfg, result, lang, logger)
	}
}

// runCLI handles command-line (non-TUI) output and returns the process exit code.
func runCLI(ctx context.Context, client *api.APIClient, out *cliout.Output, args []string, outputFormat, field, lang string) int {
	if len(args) > 0 && args[0] == clientCommandPortCheck {
		if field != "" || len(args) != 2 {
			out.PrintError("%s", tr(&lang, "client.err_port_usage"))
			return exitUsage
		}
		port, err := strconv.ParseUint(args[1], 10, 16)
		if err != nil || port == 0 {
			out.PrintError("%s", tr(&lang, "client.err_invalid_port"))
			return exitData
		}
		response, err := client.CheckPort(ctx, port)
		if err != nil {
			out.PrintError("%v", err)
			return exitCodeForError(err)
		}
		var rendered bytes.Buffer
		if renderErr := renderPortCheck(&rendered, outputFormat, response, lang); renderErr != nil {
			out.PrintError("%v", renderErr)
			return exitGeneral
		}
		if writeErr := out.WriteLong(rendered.Bytes()); writeErr != nil {
			out.PrintError("%s", trf(lang, "client.err_stdout_write", "reason", writeErr.Error()))
			return exitIOErr
		}
		return exitSuccess
	}
	if field != "" {
		var (
			value string
			err   error
		)
		if len(args) > 0 {
			value, err = client.GetIPField(ctx, args[0], field)
		} else {
			value, err = client.GetField(ctx, field)
		}
		if err != nil {
			out.PrintError("%v", err)
			return exitCodeForError(err)
		}
		if writeErr := out.WriteLong([]byte(value + "\n")); writeErr != nil {
			out.PrintError("%s", trf(lang, "client.err_stdout_write", "reason", writeErr.Error()))
			return exitIOErr
		}
		return exitSuccess
	}

	var (
		ipResp *api.IPResponse
		err    error
	)
	if len(args) > 0 {
		ipResp, err = client.GetIPJSON(ctx, args[0])
	} else {
		ipResp, err = client.GetMyIPJSON(ctx)
	}
	if err != nil {
		out.PrintError("%v", err)
		return exitCodeForError(err)
	}

	var rendered bytes.Buffer
	if renderErr := renderRecord(&rendered, outputFormat, ipResp); renderErr != nil {
		out.PrintError("%v", renderErr)
		return exitGeneral
	}
	if writeErr := out.WriteLong(rendered.Bytes()); writeErr != nil {
		out.PrintError("%s", trf(lang, "client.err_stdout_write", "reason", writeErr.Error()))
		return exitIOErr
	}
	return exitSuccess
}

type tokenIssueOutput struct {
	OwnerToken string `json:"owner_token"`
	Saved      bool   `json:"saved"`
}

type tokenSecretOutput struct {
	Token string `json:"token"`
}

func runTokenCLI(ctx context.Context, client *api.APIClient, out *cliout.Output, args []string, lang string, cfg *setup.CLIConfig, configPath, effectiveToken string, externalToken bool) int {
	tokenUsageMessage := trf(lang, "cli.token_usage", "binary", filepath.Base(os.Args[0]))
	if len(args) == 0 {
		out.PrintError("%s", tokenUsageMessage)
		return exitUsage
	}
	var data any
	var saveErr error
	switch args[0] {
	case "issue":
		if len(args) != 1 {
			out.PrintError("%s", tokenUsageMessage)
			return exitUsage
		}
		issued, err := client.IssueOwnerToken(ctx)
		if err != nil {
			out.PrintError("%v", err)
			return exitCodeForError(err)
		}
		saved := false
		if effectiveToken == "" && !externalToken && (cfg == nil || cfg.Auth.Token == "") {
			saved, saveErr = setup.PersistIssuedOwnerToken(cfg, configPath, issued)
			if saved {
				fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "cli.token_saved", "path", configPath))
			}
		}
		data = tokenIssueOutput{OwnerToken: issued, Saved: saved}
	case "list":
		if len(args) != 1 {
			out.PrintError("%s", tokenUsageMessage)
			return exitUsage
		}
		response, err := client.ListOwnerTokens(ctx)
		if err != nil {
			out.PrintError("%v", err)
			return exitCodeForError(err)
		}
		data = response
	case "primary":
		if len(args) < 2 {
			out.PrintError("%s", tokenUsageMessage)
			return exitUsage
		}
		switch args[1] {
		case "reveal", "rotate":
			if len(args) != 2 {
				out.PrintError("usage: token primary %s", args[1])
				return exitUsage
			}
			secret, err := client.PrimaryTokenAction(ctx, args[1])
			if err != nil {
				out.PrintError("%v", err)
				return exitCodeForError(err)
			}
			if args[1] == "rotate" && !externalToken && effectiveToken != "" {
				_, saveErr = setup.PersistRotatedOwnerToken(cfg, configPath, effectiveToken, secret)
			}
			data = tokenSecretOutput{Token: secret}
		case "revoke":
			if len(args) != 3 {
				out.PrintError("%s", tokenUsageMessage)
				return exitUsage
			}
			response, err := client.RevokePrimaryToken(ctx, args[2])
			if err != nil {
				out.PrintError("%v", err)
				return exitCodeForError(err)
			}
			if !externalToken {
				_, saveErr = setup.ClearRevokedOwnerToken(cfg, configPath, effectiveToken)
			}
			data = response
		default:
			out.PrintError("%s", tokenUsageMessage)
			return exitUsage
		}
	case "linked":
		if len(args) < 2 {
			out.PrintError("%s", tokenUsageMessage)
			return exitUsage
		}
		switch args[1] {
		case "create":
			if len(args) < 3 || len(args) > 5 {
				out.PrintError("%s", tokenUsageMessage)
				return exitUsage
			}
			input := api.LinkedTokenCreateRequest{Name: args[2], Scope: "read-write", Expires: "never"}
			if len(args) > 3 {
				input.Scope = args[3]
			}
			if len(args) > 4 {
				input.Expires = args[4]
			}
			response, err := client.CreateLinkedToken(ctx, input)
			if err != nil {
				out.PrintError("%v", err)
				return exitCodeForError(err)
			}
			data = response
		case "reveal", "rotate":
			if len(args) != 3 {
				out.PrintError("usage: token linked %s ID", args[1])
				return exitUsage
			}
			var secret string
			var err error
			if args[1] == "reveal" {
				secret, err = client.RevealLinkedToken(ctx, args[2])
			} else {
				secret, err = client.RotateLinkedToken(ctx, args[2])
			}
			if err != nil {
				out.PrintError("%v", err)
				return exitCodeForError(err)
			}
			data = tokenSecretOutput{Token: secret}
		case "update":
			if len(args) != 5 {
				out.PrintError("%s", tokenUsageMessage)
				return exitUsage
			}
			response, err := client.UpdateLinkedToken(ctx, args[2], api.LinkedTokenCreateRequest{Name: args[3], Expires: args[4]})
			if err != nil {
				out.PrintError("%v", err)
				return exitCodeForError(err)
			}
			data = response
		case "revoke":
			if len(args) != 3 {
				out.PrintError("%s", tokenUsageMessage)
				return exitUsage
			}
			if err := client.RevokeLinkedToken(ctx, args[2]); err != nil {
				out.PrintError("%v", err)
				return exitCodeForError(err)
			}
			data = map[string]string{"id": args[2], "status": "revoked"}
		default:
			out.PrintError("%s", tokenUsageMessage)
			return exitUsage
		}
	default:
		out.PrintError("%s", tokenUsageMessage)
		return exitUsage
	}
	encoded, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		out.PrintError("%v", err)
		return exitGeneral
	}
	if err := out.WriteLong(append(encoded, '\n')); err != nil {
		out.PrintError("%s", trf(lang, "client.err_stdout_write", "reason", err.Error()))
		return exitIOErr
	}
	if saveErr != nil {
		out.PrintError("%s", trf(lang, "cli.token_save_failed", "reason", saveErr.Error()))
		return exitIOErr
	}
	return exitSuccess
}

// detectMode returns "gui", "tui", "cli", or "headless" based on environment and args (AI.md PART 32).
// TUI auto-detection uses display.DetectDisplayEnv() per AI.md PART 32.
// override is the cli.yml display.mode value ("auto"/"gui"/"tui"); explicit
// modes are returned so the caller can report unavailable modes before setup.
func detectMode(args []string, override string) string {
	return detectModeFor(args, override, display.DetectDisplayEnv(), gui.IsGUIAvailable())
}

func detectModeFor(args []string, override string, denv display.DisplayEnv, guiAvailable bool) string {
	// Exit-immediately flags — never TUI.
	for _, arg := range args[1:] {
		switch arg {
		case "-h", "--help", "-v", "--version":
			return "cli"
		}
	}

	// Use display.DetectDisplayEnv() for TUI auto-detection per AI.md PART 32.
	// Config-only flags do not prevent TUI.
	configFlags := map[string]bool{
		"--config": true, "--server": true, "--token": true, "--debug": true,
	}

	// valueFlags take a separate argument in the space form (--server URL);
	// that value must be skipped so it is not mistaken for a positional
	// argument (AI.md PART 32 TUI-detection loop).
	valueFlags := map[string]bool{
		"--config": true, "--server": true, "--token": true,
	}

	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		if !strings.HasPrefix(arg, "-") {
			// Positional argument / command → CLI mode.
			return "cli"
		}
		name := strings.Split(arg, "=")[0]
		if !configFlags[name] {
			// Action flag → CLI mode.
			return "cli"
		}
		if valueFlags[name] && !strings.Contains(arg, "=") {
			i++
		}
	}

	// Forced interactive mode wins over auto-detection once no command was given.
	if override == "gui" {
		return "gui"
	}
	if override == "tui" {
		return "tui"
	}

	// Local display takes precedence; remote sessions always use the terminal.
	if denv.IsAutoDetectDisplayModeGUI() {
		if guiAvailable {
			return "gui"
		}
		if denv.IsTerminal {
			return "tui"
		}
		return "headless"
	}
	// No args or config-only flags use the auto-detected interactive mode;
	// headless environments without a command return the usage-error mode below.
	if denv.IsAutoDetectDisplayModeTUI() {
		return "tui"
	}
	if denv.IsAutoDetectDisplayModeHeadless() || denv.IsAutoDetectDisplayModeGUI() {
		return "headless"
	}
	return "cli"
}

// readTokenFile reads a token from a file after verifying its permissions.
func readTokenFile(path string, lang string) string {
	if path == "" {
		return ""
	}
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, path[2:])
		}
	}
	if err := checkFilePermissions(path); err != nil {
		fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "client.warn_file_permissions", "error", err.Error()))
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// resolveToken returns the API token following the PART 32 priority chain:
// --token > --token-file > IPGAZE_TOKEN > TOKEN > auth.token > auth.token_file.
func resolveToken(tokenFlag, tokenFileFlag string, cfg *setup.CLIConfig, language ...string) string {
	lang := "en"
	if len(language) > 0 {
		lang = language[0]
	}
	if tokenFlag != "" {
		return tokenFlag
	}
	if t := readTokenFile(tokenFileFlag, lang); t != "" {
		return t
	}
	if t := os.Getenv("IPGAZE_TOKEN"); t != "" {
		return t
	}
	if t := os.Getenv("TOKEN"); t != "" {
		return t
	}
	if cfg == nil {
		return ""
	}
	if cfg.Auth.Token != "" {
		return cfg.Auth.Token
	}
	return readTokenFile(cfg.Auth.TokenFile, lang)
}

// persistCLIFlags saves --server/--token to cli.yml when the flag was
// passed and the corresponding stored value is empty or invalid (AI.md
// PART 32 "Server Address Resolution" / "Authentication": both flags "save
// to cli.yml only if config value is empty/invalid"). An already-valid
// stored value is never overwritten, and env vars / compiled defaults never
// persist — only an explicit flag does.
func persistCLIFlags(cfg *setup.CLIConfig, flagServer, flagToken, configPath, serverURL string, timeout time.Duration, language ...string) {
	lang := "en"
	if len(language) > 0 {
		lang = language[0]
	}
	if cfg == nil {
		return
	}
	changed := false
	if flagServer != "" && setup.ValidateServerURL(flagServer) && !setup.ValidateServerURL(cfg.Server.Primary) {
		cfg.Server.Primary = setup.SaveIfEmptyOrInvalid(cfg.Server.Primary, flagServer, setup.ValidateServerURL)
		changed = true
	}
	if flagToken != "" && setup.ValidateToken(flagToken) {
		replaceToken := cfg.Auth.Token == "" || !setup.ValidateToken(cfg.Auth.Token)
		if !replaceToken {
			status, err := checkCLIToken(context.Background(), serverURL, cfg.Auth.Token, timeout, lang)
			replaceToken = err == nil && status == http.StatusUnauthorized
		}
		if replaceToken {
			status, err := checkCLIToken(context.Background(), serverURL, flagToken, timeout, lang)
			if err == nil && status == http.StatusOK {
				cfg.Auth.Token = flagToken
				changed = true
			}
		}
	}
	if !changed {
		return
	}
	if err := setup.SaveCLIConfigToFile(cfg, configPath); err != nil {
		fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "client.warn_save_config", "error", err.Error()))
	}
}

func checkCLIToken(ctx context.Context, serverURL, token string, timeout time.Duration, language string) (int, error) {
	client := api.NewAPIClient(serverURL, token, commonversion.UserAgent(), language)
	client.SetTimeout(timeout)
	discovery, err := client.Autodiscover(ctx)
	if err != nil {
		return 0, err
	}
	endpoint := strings.TrimRight(serverURL, "/") + api.VersionedAPIPath(discovery.APIVersion, "server/auth/check")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", commonversion.UserAgent())
	req.Header.Set("Accept-Language", language)
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

// loadConfig loads the CLI config from the resolved config path.
// Validates file permissions before reading.
func loadConfig(configPath string, language ...string) (*setup.CLIConfig, error) {
	lang := "en"
	if len(language) > 0 {
		lang = language[0]
	}
	if err := checkFilePermissions(configPath); err != nil {
		fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "client.warn_file_permissions", "error", err.Error()))
		return nil, fmt.Errorf("insecure config file permissions")
	}
	return setup.LoadCLIConfigFrom(configPath)
}

// handleClientShellCommand handles --shell completions/init/help for ipgaze-cli
// and returns the process exit code. args is the list of remaining positional
// arguments from flag.Args(); the first element, if present, is the explicit
// shell name (e.g. "bash"). When absent, the shell is auto-detected from the
// $SHELL environment variable per AI.md PART 32.
func handleClientShellCommand(cmd, binaryName, lang string, args []string) int {
	// Determine target shell: explicit first arg, then auto-detect from $SHELL.
	shell := ""
	if len(args) > 0 {
		shell = strings.ToLower(args[0])
	}
	if shell == "" {
		shell = filepath.Base(os.Getenv("SHELL"))
	}
	if shell == "" {
		shell = "bash"
	}

	switch cmd {
	case "completions":
		return printClientCompletions(shell, binaryName, lang)
	case "init":
		return printClientInit(shell, binaryName, lang)
	case "help", "--help":
		fmt.Println(trf(lang, "client.shell_help_usage", "binary", binaryName))
		fmt.Println(trf(lang, "client.shells_header", "shells", supportedShells))
		return exitSuccess
	default:
		fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "client.err_unknown_shell_command", "command", cmd))
		return exitUsage
	}
}

// completionFlags is the flag list every completion generator offers.
const completionFlags = "--help --version --config --server --token --token-file " +
	"--format --field --lang --color --debug --shell --update"

// completionCommands lists every positional client command.
var completionCommands = []string{clientCommandPortCheck, "token"}

// printClientCompletions outputs the completion script for the requested shell
// and returns the process exit code.
func printClientCompletions(shell, binaryName, lang string) int {
	formats := strings.Join(setup.OutputFormats, " ")
	fields := strings.Join(api.FieldNames, " ")
	languages := strings.Join(i18n.SupportedLocales, " ")
	commands := strings.Join(completionCommands, " ")
	completionWords := completionFlags + " " + commands

	switch shell {
	case "bash":
		fmt.Printf(`_%s_completions() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local opts="%s"
    COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
}
complete -F _%s_completions %s
`, binaryName, completionWords, binaryName, binaryName)
	case "zsh":
		fmt.Printf(`#compdef %s
_arguments \
    '-h' '--help' \
    '-v' '--version' \
    '--config:name:' \
    '--server:URL:' \
    '--token:token:' \
    '--token-file:file:_files' \
    '--format:format:(%s)' \
    '--field:field:(%s)' \
    '--lang:lang:(%s)' \
    '--color:mode:(auto on off)' \
    '--debug' \
    '--shell:cmd:(completions init help)' \
    '--update:cmd:(check yes)' \\
    '*:command:(%s)'
`, binaryName, formats, fields, languages, commands)
	case "fish":
		fmt.Printf(`complete -c %s -s h -l help
complete -c %s -s v -l version
complete -c %s -l config -r
complete -c %s -l server -r
complete -c %s -l token -r
complete -c %s -l token-file -r -F
complete -c %s -l format -r -a '%s'
complete -c %s -l field -r -a '%s'
complete -c %s -l lang -r -a '%s'
complete -c %s -l color -r -a 'auto on off'
complete -c %s -l debug
complete -c %s -l shell -r -a 'completions init help'
complete -c %s -l update -r -a 'check yes'
complete -c %s -f -a '%s'
`, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName,
			binaryName, formats, binaryName, fields, binaryName, languages,
			binaryName, binaryName, binaryName, binaryName, binaryName, commands)
	case "sh", "dash", "ksh":
		fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "cli.error_no_completion_shell", "shell", shell))
		return 2
	case "powershell", "pwsh":
		// PowerShell/pwsh Register-ArgumentCompleter.
		fmt.Printf(`Register-ArgumentCompleter -Native -CommandName '%s' -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $options = '%s' -split ' '
    $options | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new(
            $_, $_, 'ParameterValue', $_
        )
    }
}
`, binaryName, completionWords)
	default:
		fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "client.err_unsupported_shell",
			"shell", shell, "shells", supportedShells))
		return exitUsage
	}
	return exitSuccess
}

// printClientInit outputs the shell rc snippet that loads completions at shell
// startup and returns the process exit code.
func printClientInit(shell, binaryName, lang string) int {
	switch shell {
	case "bash":
		fmt.Printf("source <(%s --shell completions bash)\n", binaryName)
	case "zsh":
		fmt.Printf("source <(%s --shell completions zsh)\n", binaryName)
	case "fish":
		fmt.Printf("%s --shell completions fish | source\n", binaryName)
	case "sh", "dash", "ksh":
		fmt.Printf("# %s\n", trf(lang, "client.shell_init_no_completion", "shell", shell))
	case "powershell", "pwsh":
		fmt.Printf("Invoke-Expression (& '%s' --shell completions powershell)\n", binaryName)
	default:
		fmt.Fprintf(os.Stderr, "%s\n", trf(lang, "client.err_unsupported_shell",
			"shell", shell, "shells", supportedShells))
		return exitUsage
	}
	return exitSuccess
}

// getLanguage resolves the output language using the priority chain from AI.md PART 30:
// 1. --lang flag  2. LC_ALL env  3. LANG env  4. default "en"
func getLanguage(flagLang string) string {
	if flagLang != "" {
		return validateLang(flagLang)
	}
	if lang := os.Getenv("LC_ALL"); lang != "" {
		return validateLang(strings.Split(lang, "_")[0])
	}
	if lang := os.Getenv("LANG"); lang != "" {
		return validateLang(strings.Split(lang, "_")[0])
	}
	return "en"
}

// validateLang returns lang if it is a supported locale, otherwise "en".
func validateLang(lang string) string {
	lang = strings.ToLower(strings.TrimSpace(lang))
	if i18n.IsSupported(lang) {
		return lang
	}
	return "en"
}
