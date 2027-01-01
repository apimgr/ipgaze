package run

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/updatechannel"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/config"
	appmode "github.com/apimgr/ipgaze/src/mode"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/apimgr/ipgaze/src/paths"
	serversignal "github.com/apimgr/ipgaze/src/signal"
	"github.com/apimgr/ipgaze/src/svcmgr"
	"github.com/apimgr/ipgaze/src/updater"
	"gopkg.in/yaml.v3"
)

var (
	activeOutputLanguage string
	standardOutput       = func() io.Writer { return os.Stdout }
	Version              = "devel"
	CommitID             = "N/A"
	BuildDate            = "N/A"
	BuildEpoch           = "0"
	OfficialSite         = ""
	ProjectSpecVersion   = ""
	AppResetEnabled      = false
	AppResetCutoff       = ""
	AppResetBaseCutoff   = ""
	AppResetFloor        = ""
)

// ServerRuntimeConfig is the immutable application configuration plus the run-time seams
// needed by the server lifecycle. A nil Listener means the production bind
// address is used; tests can inject a listener on 127.0.0.1:0.
type ServerRuntimeConfig struct {
	App                *config.AppConfig
	Version            string
	CommitID           string
	BuildDate          string
	BuildEpoch         string
	OfficialSite       string
	Listener           net.Listener
	Ready              chan struct{}
	runtime            *serverRuntime
	deferStartupConfig bool
	startup            *startupState
}

type serverRuntime struct {
	httpServer         *http.Server
	httpsServer        *http.Server
	currentHTTPServer  func() *http.Server
	currentHTTPSServer func() *http.Server
	httpHub            *netutil.ListenerHub
	httpsHub           *netutil.ListenerHub
	errChan            <-chan error
	onReady            func()
	onLogReopen        func()
	onStatusDump       func()
	onShutdown         func(error)
	markShuttingDown   func()
	cleanup            func(context.Context) error
	restartRequested   <-chan struct{}
	startupObserver    func(string)
}

func (r *serverRuntime) activeHTTPServer() *http.Server {
	if r.currentHTTPServer != nil {
		return r.currentHTTPServer()
	}
	return r.httpServer
}

func (r *serverRuntime) activeHTTPSServer() *http.Server {
	if r.currentHTTPSServer != nil {
		return r.currentHTTPSServer()
	}
	return r.httpsServer
}

// ExitCodeError carries a command exit status through the run lifecycle.
type ExitCodeError struct {
	Code int
	Err  error
}

func (e *ExitCodeError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("process requested exit status %d", e.Code)
}

func (e *ExitCodeError) Unwrap() error { return e.Err }

// ResolveExitCode returns the status carried by a run error, or fallback.
func ResolveExitCode(err error, fallback int) int {
	var exitErr *ExitCodeError
	if errors.As(err, &exitErr) {
		return exitErr.Code
	}
	return fallback
}

// ConfigureBuildInfo installs the build metadata embedded by the binary linker.
func ConfigureBuildInfo(version, commitID, buildDate, buildEpochValue, officialSite, specVersion, appReset, appResetCutoff, appResetBaseCutoff, appResetFloor string) {
	Version = version
	commonversion.Version = version
	CommitID = commitID
	BuildDate = buildDate
	BuildEpoch = buildEpochValue
	OfficialSite = officialSite
	ProjectSpecVersion = specVersion
	AppResetEnabled, _ = config.ParseBool(appReset, false)
	AppResetCutoff = appResetCutoff
	AppResetBaseCutoff = appResetBaseCutoff
	AppResetFloor = appResetFloor
	if epoch := buildEpoch(); epoch > 0 {
		BuildDate = time.Unix(epoch, 0).UTC().Format(time.RFC3339)
	}
}

// BuildConfig loads the operator configuration after main has parsed flags.
func BuildConfig() (*ServerRuntimeConfig, error) {
	if isServerStartupCommand() {
		return &ServerRuntimeConfig{
			App:                config.DefaultConfig(),
			Version:            Version,
			CommitID:           CommitID,
			BuildDate:          BuildDate,
			BuildEpoch:         BuildEpoch,
			OfficialSite:       OfficialSite,
			deferStartupConfig: true,
		}, nil
	}
	dirs, err := prepareStartupDirectories(configuredDirectories)
	if err != nil {
		return nil, err
	}
	if err := checkEarlyPIDFile(filepath.Join(dirs.Config, "server.yml"), dirs.PID, isServerStartupCommand(), runtime.GOOS, paths.IsRunningInContainer()); err != nil {
		return nil, &ExitCodeError{Code: exGeneral, Err: err}
	}
	appConfig, err := config.LoadConfigFromFileWithOverridesAndBackupDefault(filepath.Join(dirs.Config, "server.yml"), dirs.Data, shadowedConfigPaths()...)
	if err != nil {
		if !config.IsRecoverableConfigParseError(err) {
			return nil, fmt.Errorf("load configuration: %w", err)
		}
		log.Printf("Warning: ignoring unparseable config %s/server.yml and using defaults: %v", dirs.Config, err)
		appConfig = config.DefaultConfig()
		appConfig.Backup.Dir = dirs.Backup
	}
	warnMissingAdminEmail(appConfig)
	return &ServerRuntimeConfig{
		App:          appConfig,
		Version:      Version,
		CommitID:     CommitID,
		BuildDate:    BuildDate,
		BuildEpoch:   BuildEpoch,
		OfficialSite: OfficialSite,
	}, nil
}

func shadowedConfigPaths() []string {
	flagSet := make(map[string]bool)
	flag.CommandLine.Visit(func(item *flag.Flag) { flagSet[item.Name] = true })
	return shadowedConfigPathsForFlags(flagSet)
}

func shadowedConfigPathsForFlags(flagSet map[string]bool) []string {
	paths := make(map[string]struct{})
	if strings.TrimSpace(os.Getenv("DATA_DIR")) != "" ||
		(flagSet["data"] && dataDir != nil && strings.TrimSpace(*dataDir) != "") {
		paths["data.dir"] = struct{}{}
	}
	if strings.TrimSpace(os.Getenv("LOG_DIR")) != "" ||
		(flagSet["log"] && logDirFlag != nil && strings.TrimSpace(*logDirFlag) != "") {
		paths["logging.dir"] = struct{}{}
	}
	if strings.TrimSpace(os.Getenv("CACHE_DIR")) != "" ||
		(flagSet["cache"] && cacheDirFlag != nil && strings.TrimSpace(*cacheDirFlag) != "") {
		paths["cache.dir"] = struct{}{}
	}
	if strings.TrimSpace(os.Getenv("BACKUP_DIR")) != "" ||
		(flagSet["backup"] && backupDirFlag != nil && strings.TrimSpace(*backupDirFlag) != "") {
		paths["backup.dir"] = struct{}{}
	}
	if strings.TrimSpace(os.Getenv("PORT")) != "" || (port != nil && strings.TrimSpace(*port) != "") {
		paths["server.port"] = struct{}{}
	}
	if strings.TrimSpace(os.Getenv("LISTEN")) != "" || (address != nil && strings.TrimSpace(*address) != "") {
		paths["server.address"] = struct{}{}
	}
	mode := ""
	if envMode := strings.TrimSpace(os.Getenv("MODE")); envMode != "" {
		if _, _, err := appmode.ParseModeWithDebugAlias(envMode); err == nil {
			mode = envMode
		}
	}
	if flagSet["mode"] && modeFlag != nil && strings.TrimSpace(*modeFlag) != "" {
		paths["server.mode"] = struct{}{}
	} else if mode != "" {
		paths["server.mode"] = struct{}{}
	}
	if flagSet["i2p"] {
		paths["server.i2p.enabled"] = struct{}{}
	}
	if flagSet["baseurl"] && baseurlFlag != nil {
		if _, err := config.NormalizeBaseURLPath(*baseurlFlag); err == nil {
			paths["server.base_path"] = struct{}{}
		}
	}
	if flagSet["daemon"] {
		paths["server.daemonize"] = struct{}{}
	}
	result := make([]string, 0, len(paths))
	for key := range paths {
		result = append(result, key)
	}
	sort.Strings(result)
	return result
}

func applyBaseURLOverride(cfg *config.AppConfig, explicit bool, value string) {
	if cfg == nil || !explicit {
		return
	}
	if normalized, err := config.NormalizeBaseURLPath(value); err == nil {
		cfg.Server.BasePath = normalized
	}
}

func warnMissingAdminEmail(cfg *config.AppConfig) {
	if cfg != nil && strings.TrimSpace(config.ResolveContactRoleForFQDN(cfg, "admin", netutil.GetFQDN()).Email) == "" {
		log.Print("INFO: no operator email recipient is available because the FQDN could not be resolved")
	}
}

// HandleEarlyFlags handles commands that must not load or create configuration.
func HandleEarlyFlags(binaryName string) bool {
	if showHelp != nil && (*showHelp || *showHelpShort) {
		if err := printHelp(binaryName, OutputLanguage()); err != nil {
			writeStdoutFailure(os.Stderr, err)
			os.Exit(exIoErr)
		}
		return true
	}
	if showVersion != nil && (*showVersion || *showVersionShort) {
		if err := printVersion(binaryName, OutputLanguage()); err != nil {
			writeStdoutFailure(os.Stderr, err)
			os.Exit(exIoErr)
		}
		return true
	}
	if shellCmd != nil && *shellCmd != "" {
		if err := handleShellCommand(*shellCmd, binaryName, OutputLanguage()); err != nil {
			if ResolveExitCode(err, 0) == exIoErr {
				writeStdoutFailure(os.Stderr, err)
				os.Exit(exIoErr)
			}
			fmt.Fprintln(os.Stderr, earlyUsageErrorMessage(binaryName, OutputLanguage(), err))
			os.Exit(ResolveExitCode(err, 1))
		}
		return true
	}
	return false
}

func earlyUsageErrorMessage(binaryName, language string, err error) string {
	message := fmt.Sprintf("%s: %v", binaryName, err)
	if ResolveExitCode(err, 1) == exUsage {
		message += "\n" + i18n.TranslateFormat(language, "cli.usage_hint", "binary", binaryName)
	}
	return message
}

func localizedRuntimeError(message string) string {
	binaryName := filepath.Base(os.Args[0])
	return i18n.TranslateFormat(activeOutputLanguage, "cli.error_runtime", "binary", binaryName, "error", message)
}

func versionHeader(binaryName, version, commitID string) string {
	shortCommit := strings.TrimSpace(commitID)
	if len(shortCommit) > 7 {
		shortCommit = shortCommit[:7]
	}
	return fmt.Sprintf("%s %s (%s)", binaryName, version, shortCommit)
}

func versionInfoLines(language, buildDate, goVersion, goos, goarch string) []string {
	return []string{
		i18n.TranslateFormat(language, "version.built", "build_date", buildDate),
		i18n.TranslateFormat(language, "version.go", "go_version", goVersion),
		i18n.TranslateFormat(language, "version.os_arch", "goos", goos, "goarch", goarch),
	}
}

// HandleCommandHelp prints command-specific help without loading configuration
// or executing a command action.
func HandleCommandHelp(args []string, binaryName string) bool {
	command, ok := CommandHelp(args)
	if !ok {
		return false
	}
	lang := OutputLanguage()
	err := writeCommandHelp(command, binaryName, lang)
	if err == nil {
		err = printExitCodeHelp(lang, commandExitCodeHelp(command))
	}
	if err != nil {
		writeStdoutFailure(os.Stderr, err)
		os.Exit(exIoErr)
	}
	return true
}

func writeCommandHelp(command, binaryName, lang string) error {
	switch command {
	case "shell":
		return writeStandardOutput("%s\n", i18n.TranslateFormat(lang, "cli.shell_help", "binary", binaryName))
	case "service":
		if err := writeStandardOutput("%s\n", serviceHelpCommands(lang)); err != nil {
			return err
		}
		status, statusErr := svcmgr.NewSystemServiceManager().GetSystemServiceStatusDetails()
		if statusErr != nil {
			status = svcmgr.SystemServiceStatusInfo{}
		}
		return writeStandardOutput("%s\n", formatServiceHelpStatus(lang, status))
	case "maintenance":
		return writeMaintenanceHelp(lang, binaryName)
	case "update":
		return printUpdateCommandHelp(lang)
	default:
		return nil
	}
}

func writeUpdateHelp(lang string) error {
	return writeUpdateHelpText(lang, updateCommandHelp(lang))
}

func writeUpdateHelpText(lang, help string) error {
	if err := writeStandardOutput("%s", help); err != nil {
		return err
	}
	return printExitCodeHelp(lang, commandExitCodeHelp("update"))
}

func printUpdateCommandHelp(lang string) error {
	return writeStandardOutput("%s", updateCommandHelp(lang))
}

func updateCommandHelp(lang string) string {
	branch := "stable"
	if dirs, err := configuredDirectories(); err == nil {
		if data, err := os.ReadFile(filepath.Join(dirs.Config, "server.yml")); err == nil {
			var updateConfig struct {
				Update struct {
					Branch string `yaml:"branch"`
				} `yaml:"update"`
			}
			if yaml.Unmarshal(data, &updateConfig) == nil && updateConfig.Update.Branch != "" {
				if normalized, ok := updatechannel.Normalize(updateConfig.Update.Branch); ok {
					branch = normalized
				}
			}
		}
	}
	release, err := updater.CheckForUpdate(context.Background(), Version, branch, buildEpoch())
	return formatUpdateCommandHelp(lang, branch, release, err)
}

func formatUpdateCommandHelp(lang, branch string, release *updater.Release, err error) string {
	var output strings.Builder
	fmt.Fprintln(&output, i18n.Translate(lang, "cli.update_help"))
	fmt.Fprintf(&output, "\n%s\n  %s %s\n  %s %s\n", i18n.Translate(lang, "cli.update_current"), i18n.Translate(lang, "cli.update_version"), Version, i18n.Translate(lang, "cli.update_branch"), branch)
	switch {
	case err != nil:
		fmt.Fprintf(&output, "  %s %s\n", i18n.Translate(lang, "cli.update_latest"), i18n.TranslateFormat(lang, "cli.update_unavailable", "error", err.Error()))
	case release == nil:
		fmt.Fprintf(&output, "  %s %s\n", i18n.Translate(lang, "cli.update_latest"), strings.TrimPrefix(Version, "v"))
	default:
		fmt.Fprintf(&output, "  %s %s\n", i18n.Translate(lang, "cli.update_latest"), strings.TrimPrefix(release.TagName, "v"))
	}
	return output.String()
}

type exitCodeHelpEntry struct {
	code int
	key  string
}

func commandExitCodeHelp(command string) []exitCodeHelpEntry {
	all := []exitCodeHelpEntry{
		{code: 65, key: "cli.exit_code_invalid_input"},
		{code: 66, key: "cli.exit_code_input_not_found"},
		{code: 69, key: "cli.exit_code_service_unavailable"},
		{code: 74, key: "cli.exit_code_io_error"},
		{code: 75, key: "cli.exit_code_temporary_failure"},
		{code: 77, key: "cli.exit_code_permission_denied"},
		{code: 78, key: "cli.exit_code_config_invalid"},
	}
	switch command {
	case "binary", "maintenance":
		return all
	case "service":
		return []exitCodeHelpEntry{all[2], all[5]}
	case "shell":
		return []exitCodeHelpEntry{{code: 74, key: "cli.exit_code_stdout_failed"}}
	case "update":
		return []exitCodeHelpEntry{all[3], all[4]}
	default:
		return nil
	}
}

func printExitCodeHelp(lang string, entries []exitCodeHelpEntry) error {
	if len(entries) == 0 {
		return nil
	}
	if err := writeStandardOutput("\n%s\n", i18n.Translate(lang, "cli.exit_codes_heading")); err != nil {
		return err
	}
	for i := 0; i < len(entries); i += 2 {
		line := fmt.Sprintf("%-2d  %-32s", entries[i].code, i18n.Translate(lang, entries[i].key))
		if i+1 < len(entries) {
			line += fmt.Sprintf("%-2d  %s", entries[i+1].code, i18n.Translate(lang, entries[i+1].key))
		}
		if err := writeStandardOutput("%s\n", line); err != nil {
			return err
		}
	}
	return nil
}

func serviceHelpCommands(lang string) string {
	help := i18n.Translate(lang, "cli.service_help")
	separator := "\n\n" + i18n.Translate(lang, "cli.service_status_heading")
	return strings.TrimSuffix(help, separator)
}

func formatServiceHelpStatus(lang string, status svcmgr.SystemServiceStatusInfo) string {
	installed, state, autoStart := "service_status_unknown", "service_status_unknown", "service_status_unknown"
	if status.Available {
		installed = "service_status_not_installed"
		if status.Installed {
			installed = "service_status_installed"
		}
		state = serviceStatusKey(status.State)
		autoStart = serviceStatusKey(status.AutoStart)
	}
	var output strings.Builder
	fmt.Fprintln(&output, i18n.Translate(lang, "cli.service_status_heading"))
	fmt.Fprintf(&output, "  %s: %s\n", i18n.Translate(lang, "cli.service_status_service"), i18n.Translate(lang, "cli."+installed))
	fmt.Fprintf(&output, "  %s: %s\n", i18n.Translate(lang, "cli.service_status_state"), i18n.Translate(lang, "cli."+state))
	fmt.Fprintf(&output, "  %s: %s\n", i18n.Translate(lang, "cli.service_status_auto_start"), i18n.Translate(lang, "cli."+autoStart))
	if status.PID != "" {
		fmt.Fprintf(&output, "  %s: %s\n", i18n.Translate(lang, "cli.service_status_pid"), status.PID)
	}
	return strings.TrimRight(output.String(), "\n")
}

func serviceStatusKey(value string) string {
	switch value {
	case "running":
		return "service_status_running"
	case "stopped":
		return "service_status_stopped"
	case "disabled":
		return "service_status_disabled"
	case "enabled":
		return "service_status_enabled"
	default:
		return "service_status_unknown"
	}
}

func readConfiguredServerLanguage() string {
	configDir, err := configuredConfigDirectory()
	if err != nil {
		return ""
	}
	configPath := filepath.Join(configDir, "server.yml")
	if err := config.SecureExistingConfigForRead(configPath); err != nil {
		return ""
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return ""
	}
	var languageConfig struct {
		Lang string `yaml:"lang"`
	}
	if err := yaml.Unmarshal(data, &languageConfig); err != nil {
		return ""
	}
	return languageConfig.Lang
}

func prepareStartupDirectories(resolve func() (paths.Directories, error)) (paths.Directories, error) {
	configDir, err := configuredConfigDirectory()
	if err != nil {
		return paths.Directories{}, err
	}
	if err := config.PrepareConfigForRead(filepath.Join(configDir, "server.yml")); err != nil {
		return paths.Directories{}, fmt.Errorf("enforce private configuration paths: %w", err)
	}
	dirs, err := resolve()
	if err != nil {
		return paths.Directories{}, err
	}
	if err := paths.EnforcePrivate(dirs.Config, dirs.Data); err != nil {
		return paths.Directories{}, fmt.Errorf("enforce private paths: %w", err)
	}
	return dirs, nil
}

func configuredConfigDirectory() (string, error) {
	configDir := paths.GetDirectories().Config
	if configDirFlag != nil && strings.TrimSpace(*configDirFlag) != "" {
		configDir = *configDirFlag
	} else if envDir := os.Getenv("CONFIG_DIR"); envDir != "" {
		configDir = envDir
	}
	safeDir, err := paths.SafeDirPath(configDir)
	if err != nil {
		return "", fmt.Errorf("invalid config directory: %w", err)
	}
	dirs, err := paths.ResolveDirectories(paths.Directories{Config: safeDir})
	if err != nil {
		return "", err
	}
	return dirs.Config, nil
}

func configuredDirectories() (paths.Directories, error) {
	dirs := paths.GetDirectories()
	flagValue := func(value *string) string {
		if value == nil {
			return ""
		}
		return *value
	}
	selectPath := func(flagValue, envName, fallback string) string {
		if flagValue != "" {
			return flagValue
		}
		if envValue := os.Getenv(envName); envValue != "" {
			return envValue
		}
		return fallback
	}
	dirs.Config = selectPath(flagValue(configDirFlag), "CONFIG_DIR", dirs.Config)
	dataOverride := selectPath(flagValue(dataDir), "DATA_DIR", "")
	if dataOverride != "" {
		dirs.Data = dataOverride
	} else {
		configuredDataDir, found, peekErr := config.PeekDataDir(filepath.Join(dirs.Config, "server.yml"))
		if peekErr != nil {
			return paths.Directories{}, fmt.Errorf("read data.dir configuration: %w", peekErr)
		}
		if found {
			dirs.Data = configuredDataDir
		}
	}
	cacheOverride := selectPath(flagValue(cacheDirFlag), "CACHE_DIR", "")
	if cacheOverride != "" {
		dirs.Cache = cacheOverride
	} else {
		cacheDir, found, peekErr := config.PeekCacheDir(filepath.Join(dirs.Config, "server.yml"))
		if peekErr != nil {
			return paths.Directories{}, fmt.Errorf("read cache.dir configuration: %w", peekErr)
		}
		if found {
			dirs.Cache = cacheDir
		}
	}
	logOverride := selectPath(flagValue(logDirFlag), "LOG_DIR", "")
	if logOverride != "" {
		dirs.Logs = logOverride
	} else {
		configuredLogDir, found, peekErr := config.PeekLogDir(filepath.Join(dirs.Config, "server.yml"))
		if peekErr != nil {
			return paths.Directories{}, fmt.Errorf("read logging.dir configuration: %w", peekErr)
		}
		if found {
			dirs.Logs = configuredLogDir
		}
	}
	backupOverride := selectPath(flagValue(backupDirFlag), "BACKUP_DIR", "")
	if backupOverride != "" {
		dirs.Backup = backupOverride
	} else {
		configuredBackupDir, found, peekErr := config.PeekBackupDir(filepath.Join(dirs.Config, "server.yml"))
		if peekErr != nil {
			return paths.Directories{}, fmt.Errorf("read backup.dir configuration: %w", peekErr)
		}
		if found {
			dirs.Backup = configuredBackupDir
		} else {
			dirs.Backup = paths.GetDefaultBackupDir(dirs.Data)
		}
	}
	dirs.PID = resolvePIDFilePath(flagValue(pidFileFlag), dirs.PID)
	dirs.SSL = filepath.Join(dirs.Config, "ssl")
	dirs.Security = filepath.Join(dirs.Data, "security")
	dirs.DB = selectPath("", "DATABASE_DIR", filepath.Join(dirs.Data, "db"))
	for _, item := range []struct {
		name  string
		value *string
	}{
		{"config", &dirs.Config}, {"data", &dirs.Data}, {"logs", &dirs.Logs},
		{"cache", &dirs.Cache}, {"ssl", &dirs.SSL}, {"security", &dirs.Security},
		{"database", &dirs.DB}, {"backup", &dirs.Backup},
	} {
		safe, err := paths.SafeDirPath(*item.value)
		if err != nil {
			return paths.Directories{}, fmt.Errorf("invalid %s directory: %w", item.name, err)
		}
		*item.value = safe
	}
	resolved, err := paths.ResolveDirectories(dirs)
	if err != nil {
		return paths.Directories{}, err
	}
	return resolved, nil
}

// OutputLanguage resolves the operator CLI language before configuration errors
// are reported by the executable entry point.
func OutputLanguage() string {
	if langFlag == nil {
		activeOutputLanguage = getLanguage("", readConfiguredServerLanguage())
		return activeOutputLanguage
	}
	activeOutputLanguage = getLanguage(*langFlag, readConfiguredServerLanguage())
	return activeOutputLanguage
}

// RunIPGazeServer executes startup and the production server lifecycle.
func RunIPGazeServer(ctx context.Context, cfg *ServerRuntimeConfig) error {
	if cfg == nil || cfg.App == nil {
		return fmt.Errorf("missing application configuration")
	}
	return runPlatform(ctx, cfg)
}

// run starts the same production HTTP servers prepared by startup and owns the
// cancellable serve and graceful-shutdown lifecycle.
func run(ctx context.Context, cfg *ServerRuntimeConfig) error {
	if ctx == nil {
		return fmt.Errorf("missing run context")
	}
	if cfg == nil || cfg.runtime == nil || cfg.runtime.httpServer == nil && cfg.runtime.httpsServer == nil {
		return fmt.Errorf("missing server runtime")
	}
	runtime := cfg.runtime
	httpListener := cfg.Listener
	if runtime.httpHub != nil {
		httpListener = runtime.httpHub.Listener()
	}
	if runtime.httpServer != nil && httpListener == nil {
		return fmt.Errorf("missing HTTP listener")
	}
	var signalHandler *serversignal.SignalHandler
	var stopListening func()
	if err := runStartupOperation(ctx, startupStepSignals, runtime.startupObserver, func(context.Context) error {
		signalHandler = serversignal.NewSignalHandler()
		stopListening = signalHandler.Setup(ctx)
		return nil
	}); err != nil {
		return err
	}
	defer stopListening()
	serveErrors := make(chan error, 2)
	if err := runStartupOperation(ctx, startupStepHTTPServing, runtime.startupObserver, func(context.Context) error {
		if runtime.httpServer != nil {
			go serveHTTP(runtime.httpServer, httpListener, serveErrors, false)
		}
		if runtime.httpsServer != nil {
			if runtime.httpsHub == nil {
				return fmt.Errorf("missing HTTPS listener hub")
			}
			go serveHTTP(runtime.httpsServer, runtime.httpsHub.Listener(), serveErrors, true)
		}
		return nil
	}); err != nil {
		return err
	}
	if err := runStartupOperation(ctx, startupStepReadiness, runtime.startupObserver, func(context.Context) error {
		if runtime.onReady != nil {
			runtime.onReady()
		}
		if cfg.Ready != nil {
			close(cfg.Ready)
		}
		return nil
	}); err != nil {
		return err
	}

	shutdown := func(cause error) error {
		shutdownErr := runStartupOperation(context.Background(), startupStepShutdown, runtime.startupObserver, func(context.Context) error {
			if runtime.markShuttingDown != nil {
				runtime.markShuttingDown()
			}
			if runtime.onShutdown != nil {
				runtime.onShutdown(cause)
			}
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			var cleanupErr error
			if activeServer := runtime.activeHTTPSServer(); activeServer != nil {
				if err := activeServer.Shutdown(shutdownCtx); err != nil {
					cleanupErr = errors.Join(cleanupErr, fmt.Errorf("shutdown HTTPS server: %w", err))
				}
			}
			if activeServer := runtime.activeHTTPServer(); activeServer != nil {
				if err := activeServer.Shutdown(shutdownCtx); err != nil {
					cleanupErr = errors.Join(cleanupErr, fmt.Errorf("shutdown HTTP server: %w", err))
				}
			}
			for _, hub := range []*netutil.ListenerHub{runtime.httpsHub, runtime.httpHub} {
				if hub != nil {
					if err := hub.Close(); err != nil && err != net.ErrClosed {
						cleanupErr = errors.Join(cleanupErr, err)
					}
				}
			}
			if runtime.httpHub == nil && httpListener != nil {
				if err := httpListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
					cleanupErr = errors.Join(cleanupErr, err)
				}
			}
			if runtime.cleanup != nil {
				cleanupErr = errors.Join(cleanupErr, runtime.cleanup(shutdownCtx))
			}
			return cleanupErr
		})
		return errors.Join(cause, shutdownErr)
	}

	for {
		select {
		case err := <-serveErrors:
			if err != nil {
				return shutdown(fmt.Errorf("serve HTTP: %w", err))
			}
		case err := <-runtime.errChan:
			if err != nil {
				return shutdown(fmt.Errorf("server runtime: %w", err))
			}
		case <-ctx.Done():
			return shutdown(nil)
		case <-runtime.restartRequested:
			return shutdown(nil)
		case <-signalHandler.LogRotateCh():
			if runtime.onLogReopen != nil {
				runtime.onLogReopen()
			}
		case <-signalHandler.StatusDumpCh():
			if runtime.onStatusDump != nil {
				runtime.onStatusDump()
			}
		case <-signalHandler.ShutdownCh():
			return shutdown(nil)
		}
	}
}

func serveHTTP(server *http.Server, listener net.Listener, serveErrors chan<- error, tlsEnabled bool) {
	var err error
	if tlsEnabled {
		err = server.ServeTLS(listener, "", "")
	} else {
		err = server.Serve(listener)
	}
	if err != nil && err != http.ErrServerClosed && err != net.ErrClosed {
		serveErrors <- err
	}
}

// buildEpoch returns the embedded Unix build timestamp, or zero when unset or invalid.
func buildEpoch() int64 {
	epoch, err := strconv.ParseInt(BuildEpoch, 10, 64)
	if err != nil {
		return 0
	}
	return epoch
}
