package run

import (
	"context"
	"errors"
	"flag"
	"fmt"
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
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/config"
	appmode "github.com/apimgr/ipgaze/src/mode"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/apimgr/ipgaze/src/paths"
	serversignal "github.com/apimgr/ipgaze/src/signal"
	"gopkg.in/yaml.v3"
)

var (
	activeOutputLanguage string
	Version              = "devel"
	CommitID             = "N/A"
	BuildDate            = "N/A"
	BuildEpoch           = "0"
	OfficialSite         = ""
)

// Config is the immutable application configuration plus the run-time seams
// needed by the server lifecycle. A nil Listener means the production bind
// address is used; tests can inject a listener on 127.0.0.1:0.
type Config struct {
	App          *config.AppConfig
	Version      string
	CommitID     string
	BuildDate    string
	BuildEpoch   string
	OfficialSite string
	Listener     net.Listener
	Ready        chan struct{}
	runtime      *serverRuntime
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

// ExitCode returns an explicit status carried by a run error, or fallback.
func ExitCode(err error, fallback int) int {
	var exitErr *ExitCodeError
	if errors.As(err, &exitErr) {
		return exitErr.Code
	}
	return fallback
}

// ConfigureBuildInfo installs the build metadata embedded by the binary linker.
func ConfigureBuildInfo(version, commitID, buildDate, buildEpochValue, officialSite string) {
	Version = version
	commonversion.Version = version
	CommitID = commitID
	BuildDate = buildDate
	BuildEpoch = buildEpochValue
	OfficialSite = officialSite
	if epoch := buildEpoch(); epoch > 0 {
		BuildDate = time.Unix(epoch, 0).UTC().Format(time.RFC3339)
	}
}

// BuildConfig loads the operator configuration after main has parsed flags.
func BuildConfig() (*Config, error) {
	dirs, err := configuredDirectories()
	if err != nil {
		return nil, err
	}
	if err := paths.EnforcePrivate(dirs.Config, dirs.Data); err != nil {
		return nil, fmt.Errorf("enforce private paths: %w", err)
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
	return &Config{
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
		paths["log.dir"] = struct{}{}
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
			paths["server.baseurl"] = struct{}{}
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
		cfg.Server.BaseURL = normalized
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
		printHelp(binaryName, OutputLanguage())
		return true
	}
	if showVersion != nil && (*showVersion || *showVersionShort) {
		fmt.Printf("%s\n", versionHeader(binaryName, Version, CommitID))
		fmt.Printf("Built: %s\n", BuildDate)
		fmt.Printf("Go: %s\n", runtime.Version())
		fmt.Printf("OS/Arch: %s/%s\n", runtime.GOOS, runtime.GOARCH)
		return true
	}
	if shellCmd != nil && *shellCmd != "" {
		if err := handleShellCommand(*shellCmd, binaryName, OutputLanguage()); err != nil {
			fmt.Fprintln(os.Stderr, earlyUsageErrorMessage(binaryName, OutputLanguage(), err))
			os.Exit(ExitCode(err, 1))
		}
		return true
	}
	return false
}

func earlyUsageErrorMessage(binaryName, language string, err error) string {
	message := fmt.Sprintf("%s: %v", binaryName, err)
	if ExitCode(err, 1) == exUsage {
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

// HandleCommandHelp prints command-specific help without loading configuration
// or executing the command's normal status and update actions.
func HandleCommandHelp(args []string, binaryName string) bool {
	command, ok := CommandHelp(args)
	if !ok {
		return false
	}
	lang := OutputLanguage()
	switch command {
	case "shell":
		fmt.Println(i18n.TranslateFormat(lang, "cli.shell_help", "binary", binaryName))
	case "service":
		help := i18n.Translate(lang, "cli.service_help")
		help = strings.TrimSuffix(help, "\n\nCurrent status:")
		fmt.Println(help)
	case "maintenance":
		fmt.Println(i18n.TranslateFormat(lang, "cli.maintenance_help", "binary", binaryName))
	case "update":
		fmt.Println(i18n.Translate(lang, "cli.update_help"))
	}
	printExitCodeHelp()
	return true
}

func printExitCodeHelp() {
	fmt.Println("\nExit Codes (0 success, 1 error, 2 usage):")
	fmt.Println("65  invalid input data              66  input not found")
	fmt.Println("69  service unavailable             74  I/O error")
	fmt.Println("75  temporary failure, retry        77  permission denied")
	fmt.Println("78  configuration cannot be used")
}

func readConfiguredServerLanguage() string {
	configDir, _, err := configuredPrivateDirectories()
	if err != nil {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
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

func configuredPrivateDirectories() (string, string, error) {
	dirs, err := configuredDirectories()
	if err != nil {
		return "", "", err
	}
	if err := paths.EnforcePrivate(dirs.Config, dirs.Data); err != nil {
		return "", "", fmt.Errorf("enforce private paths: %w", err)
	}
	return dirs.Config, dirs.Data, nil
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
			return paths.Directories{}, fmt.Errorf("read log.dir configuration: %w", peekErr)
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

// Run executes startup and the production server lifecycle.
func Run(ctx context.Context, cfg *Config) error {
	if cfg == nil || cfg.App == nil {
		return fmt.Errorf("missing application configuration")
	}
	return runPlatform(ctx, cfg)
}

// run starts the same production HTTP servers prepared by startup and owns the
// cancellable serve and graceful-shutdown lifecycle.
func run(ctx context.Context, cfg *Config) error {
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
	signalHandler := serversignal.NewSignalHandler()
	stopListening := signalHandler.Setup(ctx)
	defer stopListening()
	serveErrors := make(chan error, 2)
	if runtime.httpServer != nil {
		go serveHTTP(runtime.httpServer, httpListener, serveErrors, false)
	}
	if runtime.httpsServer != nil {
		if runtime.httpsHub == nil {
			return fmt.Errorf("missing HTTPS listener hub")
		}
		go serveHTTP(runtime.httpsServer, runtime.httpsHub.Listener(), serveErrors, true)
	}
	if runtime.onReady != nil {
		runtime.onReady()
	}
	if cfg.Ready != nil {
		close(cfg.Ready)
	}

	shutdown := func(cause error) error {
		if runtime.onShutdown != nil {
			runtime.onShutdown(cause)
		}
		if runtime.markShuttingDown != nil {
			runtime.markShuttingDown()
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		var shutdownErr error
		if activeServer := runtime.activeHTTPSServer(); activeServer != nil {
			if err := activeServer.Shutdown(shutdownCtx); err != nil {
				shutdownErr = errors.Join(shutdownErr, fmt.Errorf("shutdown HTTPS server: %w", err))
			}
		}
		if activeServer := runtime.activeHTTPServer(); activeServer != nil {
			if err := activeServer.Shutdown(shutdownCtx); err != nil {
				shutdownErr = errors.Join(shutdownErr, fmt.Errorf("shutdown HTTP server: %w", err))
			}
		}
		for _, hub := range []*netutil.ListenerHub{runtime.httpsHub, runtime.httpHub} {
			if hub != nil {
				if err := hub.Close(); err != nil && err != net.ErrClosed {
					shutdownErr = errors.Join(shutdownErr, err)
				}
			}
		}
		if runtime.httpHub == nil && httpListener != nil {
			if err := httpListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				shutdownErr = errors.Join(shutdownErr, err)
			}
		}
		if runtime.cleanup != nil {
			shutdownErr = errors.Join(shutdownErr, runtime.cleanup(shutdownCtx))
		}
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
