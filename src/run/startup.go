package run

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/db"
	"github.com/apimgr/ipgaze/src/geoip"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/paths"
	"github.com/apimgr/ipgaze/src/security"
	"github.com/apimgr/ipgaze/src/ssl"
	"github.com/apimgr/ipgaze/src/svcmgr"
	"github.com/apimgr/ipgaze/src/threat"
	"github.com/apimgr/ipgaze/src/updater"
)

type startupState struct {
	dirs                 paths.Directories
	configPath           string
	port                 string
	address              string
	pidFile              string
	pidWritten           bool
	completed            bool
	prebound             map[string]net.Listener
	listenersTransferred bool
	earlyLog             *os.File
	serviceUID           int
	serviceGID           int
	systemMode           bool
	ownershipDirs        []string
	updateAttempt        bool
	stopUpdateWatchdog   func()
	startupUpdateErr     error
	startupUpdateVersion string
	dnsImportValues      map[string]string
	dnsImportKeys        []string
	portSelectedAtStart  bool
	resetResult          startupResetResult
	instanceLock         *instanceFileLock
}

type startupStep struct {
	name string
	run  func(context.Context) (continueSequence bool, err error)
}

type startupStepDefinition struct {
	name string
	run  func(context.Context, string, func(string), func(context.Context) error) error
}

const (
	startupStepDeferred         = "deferred lock, reset, update recovery, and privileged setup"
	startupStepReset            = "stale-install reset"
	startupStepRuntime          = "configuration through HTTP, signals, and banner lifecycle"
	startupStepPaths            = "service identity, runtime paths, ownership, and permissions"
	startupStepConfig           = "configuration and runtime resolution"
	startupStepRuntimeConfig    = "loaded configuration and startup runtime resolution"
	startupStepLogging          = "logging initialization"
	startupStepSecrets          = "generated encryption and operator secrets"
	startupStepSources          = "GeoIP and threat source initialization"
	startupStepDatabase         = "database, schema, encryption recovery, and startup secrets"
	startupStepTLS              = "TLS manager initialization"
	startupStepEmail            = "email transport initialization and detection"
	startupStepScheduler        = "initialize persistent scheduler"
	startupStepOverlays         = "overlay network startup"
	startupStepSignals          = "signal registration and runtime watchers"
	startupStepWatchers         = "configuration hot-reload watcher preparation"
	startupStepListeners        = "privileged HTTP and HTTPS listener binding"
	startupStepTaskSetup        = "cache, metrics, and scheduler task registration"
	startupStepTaskRegistration = "persistent scheduler task registration"
	startupStepTrust            = "trusted proxy resolver and overlay address registration"
	startupStepRoutes           = "request resolver, middleware, and route construction"
	startupStepHTTPServing      = "listener, HTTP server, readiness, and startup banner"
	startupStepBanner           = "startup event and console banner"
	startupStepReadiness        = "HTTP readiness notification"
	startupStepShutdown         = "signal-driven graceful shutdown and cleanup"
)

var productionStartupStepDefinitions = []startupStepDefinition{
	{name: startupStepDeferred, run: executeNamedStartupOperation},
	{name: startupStepReset, run: executeNamedStartupOperation},
	{name: startupStepConfig, run: executeNamedStartupOperation},
	{name: startupStepRuntime, run: executeNamedStartupOperation},
	{name: startupStepRuntimeConfig, run: executeNamedStartupOperation},
	{name: startupStepPaths, run: executeNamedStartupOperation},
	{name: startupStepLogging, run: executeNamedStartupOperation},
	{name: startupStepSecrets, run: executeNamedStartupOperation},
	{name: startupStepListeners, run: executeNamedStartupOperation},
	{name: startupStepSources, run: executeNamedStartupOperation},
	{name: startupStepDatabase, run: executeNamedStartupOperation},
	{name: startupStepTLS, run: executeNamedStartupOperation},
	{name: startupStepEmail, run: executeNamedStartupOperation},
	{name: startupStepScheduler, run: executeNamedStartupOperation},
	{name: startupStepTaskRegistration, run: executeNamedStartupOperation},
	{name: startupStepWatchers, run: executeNamedStartupOperation},
	{name: startupStepTaskSetup, run: executeNamedStartupOperation},
	{name: startupStepTrust, run: executeNamedStartupOperation},
	{name: startupStepRoutes, run: executeNamedStartupOperation},
	{name: startupStepOverlays, run: executeNamedStartupOperation},
	{name: startupStepSignals, run: executeNamedStartupOperation},
	{name: startupStepHTTPServing, run: executeNamedStartupOperation},
	{name: startupStepReadiness, run: executeNamedStartupOperation},
	{name: startupStepBanner, run: executeNamedStartupOperation},
	{name: startupStepShutdown, run: executeNamedStartupOperation},
}

func startupStepNames() []string {
	names := make([]string, len(productionStartupStepDefinitions))
	for index, definition := range productionStartupStepDefinitions {
		names[index] = definition.name
	}
	return names
}

func startupRuntimeStepNames() []string {
	names := startupStepNames()
	return append([]string(nil), names[4:]...)
}

func runStartupStepTable(ctx context.Context, names []string, observe func(string), operations map[string]func(context.Context) error) error {
	for _, name := range names {
		operation := operations[name]
		if operation == nil {
			return fmt.Errorf("startup operation %q is missing", name)
		}
		var definition *startupStepDefinition
		for index := range productionStartupStepDefinitions {
			if productionStartupStepDefinitions[index].name == name {
				definition = &productionStartupStepDefinitions[index]
				break
			}
		}
		if definition == nil {
			return fmt.Errorf("unknown production startup step %q", name)
		}
		if err := definition.run(ctx, name, observe, operation); err != nil {
			return err
		}
	}
	return nil
}

type startupExecution struct {
	ctx             context.Context
	runtimeCfg      *ServerRuntimeConfig
	prepared        *startupState
	completed       bool
	observe         func(string)
	prepareDeferred func(context.Context, *ServerRuntimeConfig, func(string)) (*startupState, error)
	runRuntime      func(context.Context, *ServerRuntimeConfig, *startupState, func(string)) error
}

type startupDatabaseState struct {
	store  *db.Store
	active atomic.Pointer[db.Store]
	err    error
	config config.DatabaseConfig
	driver string
}

type startupPathState struct {
	serviceUID    int
	serviceGID    int
	ownershipDirs []string
	systemMode    bool
}

func initializeStartupTLSManager(
	cfg *config.AppConfig,
	configDir string,
	sslEnabled bool,
	httpChallenge func() (net.Listener, func(), error),
	tlsALPNChallenge func() (net.Listener, func(), error),
	onDNSCertificateIssued func(string),
) *ssl.SSLManager {
	return ssl.NewSSLManager(ssl.SSLManagerConfig{
		Enabled:                  sslEnabled,
		CertPath:                 filepath.Join(configDir, "ssl"),
		CertFile:                 cfg.Server.SSL.Cert,
		KeyFile:                  cfg.Server.SSL.Key,
		MinVersion:               cfg.Server.SSL.MinVersion,
		EncryptionKey:            cfg.Security.EncryptionKey,
		HTTPChallengeListener:    httpChallenge,
		TLSALPNChallengeListener: tlsALPNChallenge,
		LetsEncrypt: ssl.LetsEncryptConfig{
			Enabled:        sslEnabled && cfg.Server.SSL.LetsEncrypt.Enabled,
			Email:          cfg.Server.SSL.LetsEncrypt.Email,
			Staging:        cfg.Server.SSL.LetsEncrypt.Staging,
			Challenge:      cfg.Server.SSL.LetsEncrypt.Challenge,
			DNSProvider:    cfg.Server.SSL.LetsEncrypt.DNS.Provider,
			DNSCredentials: cfg.Server.SSL.LetsEncrypt.DNS.Credentials.Values,
		},
		OnDNSCertificateIssued: onDNSCertificateIssued,
	})
}

func prepareRuntimePathState(
	dirs paths.Directories,
	configPath, databaseFile, cacheDatabaseFile string,
	cfg *config.AppConfig,
	lang string,
	serviceUID, serviceGID int,
) (startupPathState, error) {
	state := startupPathState{serviceUID: serviceUID, serviceGID: serviceGID}
	state.ownershipDirs = []string{dirs.Config, dirs.Data, dirs.Cache, dirs.Logs, dirs.SSL, dirs.Security, dirs.DB}
	state.ownershipDirs = append(state.ownershipDirs,
		filepath.Join(dirs.Config, "tor"), filepath.Join(dirs.Config, "i2p"),
		filepath.Join(dirs.Data, "assets"), filepath.Join(dirs.Data, "tor"),
	)
	state.ownershipDirs = append(state.ownershipDirs, paths.PrivateSubdirectories(dirs.Data)...)
	if dirs.PID != "" {
		state.ownershipDirs = append(state.ownershipDirs, filepath.Dir(dirs.PID))
	}
	if isElevated() {
		uid, gid, userErr := ensureSystemUser(projectName, dirs.Data)
		if userErr != nil {
			return startupPathState{}, &ExitCodeError{Code: exNoPerm, Err: fmt.Errorf("create system user %s: %w", projectName, userErr)}
		}
		state.serviceUID, state.serviceGID = uid, gid
	}
	if err := paths.EnsureDirectories(dirs); err != nil {
		return startupPathState{}, &ExitCodeError{Code: exCantCreat, Err: fmt.Errorf("create runtime directories: %w", err)}
	}
	if err := svcmgr.NewSystemServiceManager().RefreshSystemServiceDefinition(dirs); err != nil {
		log.Printf("WARN: could not refresh installed service definition: %v", err)
	}
	if isElevated() {
		for _, dir := range state.ownershipDirs {
			if err := chownRecursive(dir, state.serviceUID, state.serviceGID); err != nil {
				return startupPathState{}, &ExitCodeError{Code: exNoPerm, Err: fmt.Errorf("set ownership on %s: %w", dir, err)}
			}
		}
		if err := chownDirectory(dirs.Backup, state.serviceUID, state.serviceGID); err != nil {
			log.Printf("Warning: Failed to set ownership on backup directory %s: %v", dirs.Backup, err)
		}
	}
	if err := paths.RepairModes(dirs, paths.StartedElevated()); err != nil {
		return startupPathState{}, &ExitCodeError{Code: exNoPerm, Err: fmt.Errorf("repair application path permissions: %w", err)}
	}
	state.systemMode = effectiveSystemMode(paths.StartedElevated(), isElevated())
	auditPermissionsSystemMode.Store(state.systemMode)
	if err := configureAuditLogPermissions(configPath, dirs.Logs, state.systemMode, state.serviceUID, cfg.Server.Logging.Audit.Group); err != nil {
		log.Printf("Warning: could not apply audit log permissions: %v", err)
	}
	if err := repairSQLiteTarget(databaseFile, isElevated(), state.serviceUID, state.serviceGID); err != nil {
		log.Printf("WARN: could not repair SQLite target %s: %v", databaseFile, err)
	}
	if err := repairSQLiteTargetModes(cacheDatabaseFile, isElevated(), state.serviceUID, state.serviceGID, 0o700, 0o600); err != nil {
		log.Printf("WARN: could not repair SQLite cache target %s: %v", cacheDatabaseFile, err)
	}
	if strings.TrimSpace(*port) == "" && strings.TrimSpace(os.Getenv("PORT")) == "" {
		if earlyPort, peekErr := config.PeekServerPort(configPath); peekErr == nil {
			if earlyPort != "" {
				cfg.Server.Port = earlyPort
			}
		} else if !os.IsNotExist(peekErr) {
			log.Printf("Warning: could not read early server.port setting: %v", peekErr)
		}
	}
	if shouldDaemonizeManualStart(paths.IsRunningInContainer(), svcmgr.IsRunningAsService(), *daemonMode, cfg.Server.Daemonize) {
		if err := svcmgr.Daemonize(lang); err != nil {
			return startupPathState{}, &ExitCodeError{Code: exOsErr, Err: fmt.Errorf("daemonize: %w", err)}
		}
	}
	return state, nil
}

func initializeStartupLogManager(logDir string, cfg *config.AppConfig) *applog.Manager {
	manager, err := applog.NewManager(logDir, buildLogConfig(cfg))
	if err != nil {
		log.Printf("Warning: Failed to open log files in %s: %v", logDir, err)
		return nil
	}
	return manager
}

func generateInitialStartupSecrets(cfg *config.AppConfig, logMgr *applog.Manager) (string, error) {
	if cfg.Security.EncryptionKey == "" && !config.SecretsUnreadable() {
		newKey, keyErr := generateEncryptionKey()
		if keyErr != nil {
			return "", &ExitCodeError{Code: exSoftware, Err: fmt.Errorf("generate encryption key: %w", keyErr)}
		}
		cfg.Security.EncryptionKey = newKey
		if saveErr := config.SaveGeneratedEncryptionKey(); saveErr != nil {
			return "", &ExitCodeError{Code: exSoftware, Err: fmt.Errorf("persist generated encryption key: %w", saveErr)}
		}
		if auditErr := writeGeneratedSecretAudit(logMgr, "security.encryption_key"); auditErr != nil {
			return "", &ExitCodeError{Code: exSoftware, Err: fmt.Errorf("audit generated encryption key: %w", auditErr)}
		}
		log.Printf("Generated server encryption key")
	}
	if !config.SecretsUnreadable() {
		if err := generateRuntimeSecrets(cfg, logMgr); err != nil {
			return "", &ExitCodeError{Code: exSoftware, Err: fmt.Errorf("generate runtime secrets: %w", err)}
		}
	}
	if cfg.Server.OperatorToken == "" && !config.SecretsUnreadable() {
		newToken, tokenErr := generateOperatorToken()
		if tokenErr != nil {
			return "", &ExitCodeError{Code: exSoftware, Err: fmt.Errorf("generate operator token: %w", tokenErr)}
		}
		cfg.Server.OperatorToken = newToken
		if saveErr := config.SaveGeneratedOperatorToken(); saveErr != nil {
			return "", &ExitCodeError{Code: exSoftware, Err: fmt.Errorf("persist generated operator token: %w", saveErr)}
		}
		if auditErr := writeGeneratedSecretAudit(logMgr, "server.operator_token"); auditErr != nil {
			return "", &ExitCodeError{Code: exSoftware, Err: fmt.Errorf("audit generated operator token: %w", auditErr)}
		}
		return newToken, nil
	}
	return "", nil
}

func initializeStartupDataSources(dataDir string, resolvePrivateDir func(string) string) (*geoip.GeoIPManager, *threat.Manager, *threat.Lookup) {
	geoManager := geoip.NewGeoIPManagerAtPath(resolvePrivateDir(filepath.Join(dataDir, "security", "geoip")))
	if err := geoManager.Initialize(); err != nil {
		log.Printf("Warning: Failed to initialize GeoIP: %v", err)
		log.Println("Server will continue without GeoIP support")
	} else {
		log.Println("GeoIP databases loaded (4 files, ~103MB)")
	}
	threatManager := threat.NewManager(resolvePrivateDir(filepath.Join(dataDir, "security", "threat")), nil)
	threatLookup, err := threatManager.Initialize()
	if err != nil {
		log.Printf("Warning: threat intelligence init error (detection will be best-effort): %v", err)
	} else {
		log.Println("Threat intelligence lists loaded (VPN/proxy/Tor)")
	}
	return geoManager, threatManager, threatLookup
}

func (state *startupDatabaseState) markFailure(err error) {
	if err == nil {
		return
	}
	if state.err == nil {
		state.err = err
	}
	if state.store != nil {
		if closeErr := state.store.Close(); closeErr != nil {
			log.Printf("Warning: close unavailable startup database: %v", closeErr)
		}
		state.store = nil
	}
	state.active.Store(nil)
}

func (state *startupDatabaseState) close() {
	if active := state.active.Load(); active != nil {
		if err := active.Close(); err != nil {
			log.Printf("Warning: close server database: %v", err)
		}
	}
}

func initializeStartupDatabase(
	ctx context.Context,
	state *startupDatabaseState,
	cfg *config.AppConfig,
	dirs paths.Directories,
	configDir string,
	stagedStartup *startupState,
	logMgr *applog.Manager,
	firstStartToken string,
) {
	dbDriver := cfg.Database.NormalizedDriver()
	dbCfg := cfg.Database
	if dbDriver == "libsql" {
		if valErr := cfg.Database.ValidateLibSQL(); valErr != nil {
			log.Printf("Warning: libsql config invalid, falling back to sqlite: %v", valErr)
			dbDriver = "sqlite"
			dbCfg.Driver = "sqlite"
		}
	}
	state.config = dbCfg
	state.driver = dbDriver
	if dbConn, dbErr := db.NewDBWithEncryptionKey(&dbCfg, dirs.DB, cfg.Security.EncryptionKey); dbErr != nil {
		state.markFailure(fmt.Errorf("open %s database: %w", dbDriver, dbErr))
	} else {
		state.store = dbConn
		state.active.Store(dbConn)
		if stagedStartup != nil {
			migratedVersion, migrationErr := db.RunMigrations(ctx, dbConn, cfg.Server.SpecVersion)
			if migrationErr != nil {
				state.markFailure(migrationErr)
			} else if migratedVersion != cfg.Server.SpecVersion {
				if stateErr := config.SetConfigValue(configDir, "server.spec_version", migratedVersion); stateErr != nil {
					state.markFailure(fmt.Errorf("write migrated server.spec_version: %w", stateErr))
				} else {
					cfg.Server.SpecVersion = migratedVersion
				}
			}
			if state.store != nil {
				if stateErr := persistSpecVersion(ctx, dbConn, configDir, cfg, stagedStartup.resetResult); stateErr != nil {
					state.markFailure(stateErr)
				}
			}
		}
	}
	stagedKey, stagedVersion, staged, stageErr := config.LoadStagedEncryptionKey()
	if stageErr != nil {
		state.markFailure(fmt.Errorf("inspect staged encryption key rotation: %w", stageErr))
	} else if staged {
		if state.store == nil || state.store.OfflineReadOnly() {
			state.markFailure(errors.New("staged encryption key rotation requires a writable database"))
		} else if finishErr := finishStagedEncryptionKeyRotation(state.store, cfg, stagedKey, stagedVersion, logMgr); finishErr != nil {
			state.markFailure(fmt.Errorf("resume staged encryption key rotation: %w", finishErr))
		} else {
			log.Printf("Resumed staged encryption key rotation")
		}
	}
	if state.store != nil && !state.store.OfflineReadOnly() {
		if _, err := security.HasPreviousEncryptionKey(state.store); err != nil {
			state.markFailure(fmt.Errorf("retire expired encryption key grace rows: %w", err))
		}
	}
	if state.store != nil && !state.store.OfflineReadOnly() {
		for _, secretName := range []security.SecretName{security.SecretInstallationSecret, security.SecretCookieSigningKey, security.SecretCSRFTokenSecret} {
			if _, secretErr := security.GetOrCreateSecret(state.store, secretName); secretErr != nil {
				state.markFailure(fmt.Errorf("initialize %s: %w", secretName, secretErr))
				break
			}
		}
		if state.store != nil {
			if recoveryErr := recoverInstallationSecretRotation(state.store, configDir, logMgr); recoveryErr != nil {
				state.markFailure(fmt.Errorf("recover installation-secret rotation: %w", recoveryErr))
			}
			if recoveryErr := recoverPGPRotation(state.store, configDir, logMgr, cfg.Web.Security.Keyservers); recoveryErr != nil {
				state.markFailure(fmt.Errorf("recover PGP rotation: %w", recoveryErr))
			}
		}
		if state.store != nil && firstStartToken != "" {
			if _, rotationErr := security.RotateSecretIfDueContext(context.Background(), state.store, security.SecretCSRFTokenSecret, 0, time.Now()); rotationErr != nil {
				log.Printf("WARN: CSRF secret rotation after server.operator_token generation failed: %v", rotationErr)
			}
		} else if state.store != nil {
			if rotated, rotationErr := security.RotateSecretIfDueContext(context.Background(), state.store, security.SecretCSRFTokenSecret, 180*24*time.Hour, time.Now()); rotationErr != nil {
				state.markFailure(fmt.Errorf("check automatic secret rotation for %s: %w", security.SecretCSRFTokenSecret, rotationErr))
			} else if rotated {
				log.Printf("Automatically rotated %s", security.SecretCSRFTokenSecret)
			}
		}
	}
	if state.store != nil && !state.store.OfflineReadOnly() {
		if err := syncDNSCredentialState(state.store, cfg); err != nil {
			log.Printf("Warning: could not synchronize DNS credential state: %v", err)
		}
	}
	if err := validateStartupDNSCredentials(cfg); err != nil {
		log.Printf("ERROR: DNS-01 credential validation failed for provider %q: %v", cfg.Server.SSL.LetsEncrypt.DNS.Provider, err)
	}
}

func (execution *startupExecution) run() error {
	prepare := execution.prepareDeferred
	if prepare == nil {
		prepare = prepareDeferredStartup
	}
	runRuntime := execution.runRuntime
	if runRuntime == nil {
		runRuntime = runMainRuntime
	}
	steps := []startupStep{
		{
			name: startupStepDeferred,
			run: func(ctx context.Context) (bool, error) {
				if execution.runtimeCfg == nil || !execution.runtimeCfg.deferStartupConfig {
					return true, nil
				}
				prepared, err := prepare(ctx, execution.runtimeCfg, execution.observe)
				if err != nil {
					return false, err
				}
				if prepared.completed {
					prepared.close()
					execution.completed = true
					return false, nil
				}
				execution.prepared = prepared
				return true, nil
			},
		},
		{
			name: startupStepRuntime,
			run: func(ctx context.Context) (bool, error) {
				if execution.completed {
					return false, nil
				}
				return false, runRuntime(ctx, execution.runtimeCfg, execution.prepared, execution.observe)
			},
		},
	}
	return runStartupSteps(execution.ctx, steps, execution.observe)
}

func runStartupSteps(ctx context.Context, steps []startupStep, observe func(string)) error {
	if ctx == nil {
		ctx = context.Background()
	}
	for _, step := range steps {
		if strings.TrimSpace(step.name) == "" {
			return errors.New("startup sequence contains an unnamed step")
		}
		if observe != nil {
			observe(step.name)
		}
		if step.run == nil {
			return fmt.Errorf("startup step %q has no operation", step.name)
		}
		continueSequence, err := step.run(ctx)
		if err != nil {
			return err
		}
		if !continueSequence {
			return nil
		}
	}
	return nil
}

func runStartupOperation(ctx context.Context, name string, observe func(string), operation func(context.Context) error) error {
	for _, definition := range productionStartupStepDefinitions {
		if definition.name == name {
			return definition.run(ctx, name, observe, operation)
		}
	}
	return fmt.Errorf("unknown production startup step %q", name)
}

func executeNamedStartupOperation(ctx context.Context, name string, observe func(string), operation func(context.Context) error) error {
	if operation == nil {
		return errors.New("startup step operation is missing")
	}
	return executeStartupOperation(ctx, name, observe, operation)
}

func executeStartupOperation(ctx context.Context, name string, observe func(string), operation func(context.Context) error) error {
	return runStartupSteps(ctx, []startupStep{{
		name: name,
		run: func(ctx context.Context) (bool, error) {
			if err := operation(ctx); err != nil {
				return false, err
			}
			return false, nil
		},
	}}, observe)
}

func prepareDeferredStartup(ctx context.Context, runtimeCfg *ServerRuntimeConfig, observe func(string)) (prepared *startupState, startupErr error) {
	state := &startupState{prebound: make(map[string]net.Listener), serviceUID: -1, serviceGID: -1}
	defer func() {
		if startupErr != nil {
			state.close()
		}
	}()
	configDir, err := configuredConfigDirectory()
	if err != nil {
		return nil, &ExitCodeError{Code: exConfig, Err: err}
	}
	state.configPath = filepath.Join(configDir, "server.yml")
	state.stopUpdateWatchdog = func() {}
	state.systemMode = isElevated()
	if isServerStartupCommand() {
		state.instanceLock, err = acquireInstanceFileLock(filepath.Join(configDir, "instance.lock"))
		if err != nil {
			if errors.Is(err, errInstanceAlreadyRunning) {
				return nil, &ExitCodeError{Code: exGeneral, Err: err}
			}
			return nil, &ExitCodeError{Code: exNoPerm, Err: err}
		}
		pidFileOverride := ""
		if pidFileFlag != nil {
			pidFileOverride = *pidFileFlag
		}
		pidPath := resolvePIDFilePath(pidFileOverride, paths.GetDirectories().PID)
		if shouldUsePIDFileSetting(true, runtime.GOOS, paths.IsRunningInContainer()) {
			if err := checkPIDFile(pidPath); err != nil {
				return nil, &ExitCodeError{Code: exGeneral, Err: err}
			}
		}
	}
	if err := config.PrepareConfigForRead(state.configPath); err != nil {
		return nil, &ExitCodeError{Code: exConfig, Err: fmt.Errorf("enforce private configuration paths: %w", err)}
	}
	dirs, err := configuredDirectories()
	if err != nil {
		return nil, &ExitCodeError{Code: exConfig, Err: err}
	}
	state.dirs = dirs
	state.configPath = filepath.Join(dirs.Config, "server.yml")

	portSetting := strings.TrimSpace(*port)
	if portSetting == "" {
		portSetting = strings.TrimSpace(os.Getenv("PORT"))
	}
	state.port = portSetting
	addressSetting := ""
	if envAddress := strings.TrimSpace(os.Getenv("LISTEN")); envAddress != "" {
		addressSetting = envAddress
	}
	if *address != "" {
		addressSetting = *address
	}
	if addressSetting == "" {
		addressSetting = "[::]"
	}
	state.address = addressSetting
	if pidFileFlag != nil && strings.TrimSpace(*pidFileFlag) != "" {
		state.pidFile = *pidFileFlag
	} else {
		state.pidFile = dirs.PID
	}
	if isServerStartupCommand() {
		resetResult, resetErr := runStartupResetStep(ctx, observe, func(ctx context.Context) (startupResetResult, error) {
			return prepareStartupReset(ctx, dirs, state.configPath, state.instanceLock)
		})
		if resetErr != nil {
			if errors.Is(resetErr, errInstanceAlreadyRunning) {
				return nil, &ExitCodeError{Code: exGeneral, Err: resetErr}
			}
			return nil, &ExitCodeError{Code: exSoftware, Err: resetErr}
		}
		state.resetResult = resetResult
	}
	if err := paths.EnforcePrivate(dirs.Config, dirs.Data); err != nil {
		return nil, &ExitCodeError{Code: exConfig, Err: fmt.Errorf("enforce private paths: %w", err)}
	}

	if serverStartup := isServerStartupCommand(); serverStartup {
		if updateRecoveryWorkExists(dirs.Data) {
			filename, peekErr := config.PeekAuditLogFile(state.configPath)
			if peekErr != nil && !os.IsNotExist(peekErr) {
				return nil, &ExitCodeError{Code: exNoPerm, Err: fmt.Errorf("read audit log filename for update recovery: %w", peekErr)}
			}
			if !config.AuditFilenameValid(filename) {
				filename = "audit.log"
			}
			auditPath := filepath.Join(dirs.Logs, filename)
			if err := updater.VerifyExistingRegularFileAppendNoFollow(auditPath); err != nil {
				return nil, &ExitCodeError{Code: exNoPerm, Err: fmt.Errorf("update recovery requires an existing safely appendable audit file %s: %w", auditPath, err)}
			}
		}
		attemptConsumed, attemptErr := updater.ConsumePendingUpdateAttempt(dirs.Data, Version)
		if attemptErr != nil {
			return nil, &ExitCodeError{Code: exSoftware, Err: fmt.Errorf("consume pending update attempt: %w", attemptErr)}
		}
		windowsService := runtime.GOOS == "windows" && svcmgr.IsRunningAsService()
		if windowsService {
			if err := updater.ValidateWindowsServiceUpdateStartup(dirs.Data, Version, attemptConsumed); err != nil {
				return nil, &ExitCodeError{Code: exSoftware, Err: fmt.Errorf("validate pending Windows service update: %w", err)}
			}
		} else {
			recovered, recoveryErr := updater.RecoverPendingUpdate(dirs.Data, Version)
			if recoveryErr != nil {
				return nil, &ExitCodeError{Code: exSoftware, Err: errors.New("pending update recovery failed; startup stopped for manual recovery")}
			}
			if recovered {
				state.completed = true
				return state, nil
			}
		}
		if mayApplyStagedUpdate(paths.StartedElevated(), windowsService) {
			branch := "stable"
			if configured, found, peekErr := config.PeekUpdateBranch(state.configPath); peekErr == nil && found {
				branch = configured
			}
			stagedVersion := updater.StagedVersion(dirs.Data)
			state.startupUpdateVersion = stagedVersion
			applied, applyErr := updater.ApplyStagedUpdateWithAutoInstall(dirs.Data, Version, buildEpoch(), true, branch)
			if applyErr != nil {
				state.startupUpdateErr = applyErr
				if !applied {
					if cleanupErr := os.RemoveAll(filepath.Join(dirs.Data, "update")); cleanupErr != nil {
						log.Printf("failed to remove staged update after apply failure: %v", cleanupErr)
					}
				}
				if stagedVersion != "" {
					writeUpdateNotifiedVersion(filepath.Join(dirs.Data, "update_failed_version"), stagedVersion)
				}
			}
			if applied {
				if applyErr != nil {
					return nil, &ExitCodeError{Code: exTempFail, Err: fmt.Errorf("restart after staged update: %w", applyErr)}
				}
				state.completed = true
				return state, nil
			}
		}
		state.updateAttempt = updater.UpdateAttemptMatches(Version)
		state.stopUpdateWatchdog = updater.BeginUpdateAttempt(dirs.Data, Version)
	}
	if err := prepareRestoreRecovery(dirs, *maintenanceCmd == "restore"); err != nil {
		return nil, &ExitCodeError{Code: exIoErr, Err: err}
	}

	state.ownershipDirs = []string{dirs.Config, dirs.Data, dirs.Cache, dirs.Logs, dirs.SSL, dirs.Security, dirs.DB}
	state.ownershipDirs = append(state.ownershipDirs,
		filepath.Join(dirs.Config, "tor"), filepath.Join(dirs.Config, "i2p"),
		filepath.Join(dirs.Data, "assets"), filepath.Join(dirs.Data, "tor"),
	)
	state.ownershipDirs = append(state.ownershipDirs, paths.PrivateSubdirectories(dirs.Data)...)
	if dirs.PID != "" {
		state.ownershipDirs = append(state.ownershipDirs, filepath.Dir(dirs.PID))
	}
	if isElevated() {
		uid, gid, userErr := ensureSystemUser(projectName, dirs.Data)
		if userErr != nil {
			return nil, &ExitCodeError{Code: exNoPerm, Err: fmt.Errorf("create system user %s: %w", projectName, userErr)}
		}
		state.serviceUID, state.serviceGID = uid, gid
	}
	if err := paths.EnsureDirectories(dirs); err != nil {
		return nil, &ExitCodeError{Code: exCantCreat, Err: fmt.Errorf("create runtime directories: %w", err)}
	}
	if err := svcmgr.NewSystemServiceManager().RefreshSystemServiceDefinition(dirs); err != nil {
		log.Printf("WARN: could not refresh installed service definition: %v", err)
	}
	if isElevated() {
		for _, dir := range state.ownershipDirs {
			if err := chownRecursive(dir, state.serviceUID, state.serviceGID); err != nil {
				return nil, &ExitCodeError{Code: exNoPerm, Err: fmt.Errorf("set ownership on %s: %w", dir, err)}
			}
		}
		if err := chownDirectory(dirs.Backup, state.serviceUID, state.serviceGID); err != nil {
			log.Printf("Warning: failed to set ownership on backup directory %s: %v", dirs.Backup, err)
		}
	}
	if err := paths.RepairModes(dirs, paths.StartedElevated()); err != nil {
		return nil, &ExitCodeError{Code: exNoPerm, Err: fmt.Errorf("repair application path permissions: %w", err)}
	}
	if state.systemMode {
		if err := configureAuditLogPermissions(state.configPath, dirs.Logs, true, state.serviceUID, ""); err != nil {
			return nil, &ExitCodeError{Code: exNoPerm, Err: fmt.Errorf("configure audit log permissions: %w", err)}
		}
	}
	if state.systemMode {
		configuredPath, found, peekErr := config.PeekDNSUpdateTSIGFile(state.configPath)
		if peekErr != nil {
			log.Printf("ERROR: DNSUPDATE_TSIG_FILE configuration path unavailable")
		} else if found {
			state.dnsImportValues = readStartupDNSImport(filepath.Dir(state.configPath), configuredPath)
		}
	}
	pidEnabled := true
	if configured, peekErr := config.PeekServerPIDFile(state.configPath); peekErr == nil {
		pidEnabled = configured
	} else if !os.IsNotExist(peekErr) {
		log.Printf("Warning: could not read early server.pid_file setting: %v", peekErr)
	}
	if isElevated() {
		if state.port == "" {
			if configured, peekErr := config.PeekServerPort(state.configPath); peekErr == nil {
				state.port = configured
			} else if !os.IsNotExist(peekErr) {
				log.Printf("Warning: could not read early server.port setting: %v", peekErr)
			}
		}
		if strings.TrimSpace(*address) == "" && strings.TrimSpace(os.Getenv("LISTEN")) == "" {
			if resolved, found, peekErr := config.PeekServerAddress(state.configPath); peekErr == nil && found {
				state.address = resolved
			} else if peekErr != nil && !os.IsNotExist(peekErr) {
				log.Printf("Warning: could not read early server.address setting: %v", peekErr)
			}
		}
	}

	daemonize := false
	if configured, found, peekErr := config.PeekServerDaemonize(state.configPath); peekErr == nil && found {
		daemonize = configured
	}
	daemonFlagSet := false
	flag.Visit(func(item *flag.Flag) {
		if item.Name == "daemon" {
			daemonFlagSet = true
		}
	})
	if daemonFlagSet {
		daemonize = *daemonMode
	}
	if state.systemMode && state.port == "" {
		state.port = defaultServerPortForMode(paths.IsRunningInContainer(), true)
		state.portSelectedAtStart = true
	}
	if shouldDaemonizeManualStart(paths.IsRunningInContainer(), svcmgr.IsRunningAsService(), *daemonMode, daemonize) {
		if err := svcmgr.Daemonize(OutputLanguage()); err != nil {
			return nil, &ExitCodeError{Code: exOsErr, Err: fmt.Errorf("daemonize: %w", err)}
		}
	}

	if isElevated() && runtime.GOOS != "windows" && state.port != "" {
		firstPort, secondPort := parsePortSpec(state.port)
		for _, candidate := range []string{firstPort, secondPort} {
			if candidate == "" {
				continue
			}
			number, parseErr := strconv.Atoi(candidate)
			if parseErr != nil || number >= 1024 {
				continue
			}
			listener, listenErr := net.Listen("tcp", listenAddress(state.address, candidate))
			if listenErr != nil {
				state.closeListeners()
				return nil, &ExitCodeError{Code: exUnavailable, Err: fmt.Errorf("bind privileged listener on %s: %w", listenAddress(state.address, candidate), listenErr)}
			}
			state.prebound[candidate] = listener
		}
	}

	if isElevated() {
		if err := dropPrivileges(projectName); err != nil {
			state.closeListeners()
			return nil, &ExitCodeError{Code: exNoPerm, Err: fmt.Errorf("drop privileges to user %s: %w", projectName, err)}
		}
	}
	if !state.systemMode {
		configuredPath, found, peekErr := config.PeekDNSUpdateTSIGFile(state.configPath)
		if peekErr != nil {
			log.Printf("ERROR: DNSUPDATE_TSIG_FILE configuration path unavailable")
		} else if found {
			state.dnsImportValues = readStartupDNSImport(filepath.Dir(state.configPath), configuredPath)
		}
	}
	backupUser := projectName
	if current, currentErr := user.Current(); currentErr == nil && strings.TrimSpace(current.Username) != "" {
		backupUser = current.Username
	}
	if err := checkBackupDirectoryWritable(dirs.Backup, backupUser); err != nil {
		log.Printf("ERROR: %v", err)
	}

	state.earlyLog, err = os.OpenFile(filepath.Join(dirs.Logs, "server.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		state.closeListeners()
		return nil, &ExitCodeError{Code: exIoErr, Err: fmt.Errorf("open startup log: %w", err)}
	}
	log.SetOutput(io.MultiWriter(os.Stderr, state.earlyLog))
	log.Printf("Server starting, version %s", Version)
	if shouldUsePIDFileSetting(pidEnabled, runtime.GOOS, paths.IsRunningInContainer()) {
		if err := checkStartupPIDFile(state.pidFile, pidEnabled, runtime.GOOS, paths.IsRunningInContainer()); err != nil {
			state.close()
			return nil, &ExitCodeError{Code: exGeneral, Err: err}
		}
		if err := writePIDFile(state.pidFile); err != nil {
			state.close()
			return nil, &ExitCodeError{Code: exGeneral, Err: err}
		}
		state.pidWritten = true
	}

	appConfig, err := runDeferredStartupConfigStep(ctx, observe, state.configPath, dirs.Data, dirs.Backup, loadDeferredStartupConfig)
	if err != nil {
		state.close()
		return nil, err
	}
	if state.portSelectedAtStart {
		appConfig.Server.Port = state.port
		if err := config.SetConfigValue(filepath.Dir(state.configPath), "server.port", state.port); err != nil {
			return nil, &ExitCodeError{Code: exNoPerm, Err: fmt.Errorf("persist selected server.port: %w", err)}
		}
	}
	if len(state.dnsImportValues) > 0 {
		updates := make(map[string]string, len(state.dnsImportValues))
		for name, value := range state.dnsImportValues {
			if name == "DNSUPDATE_NAMESERVER" && strings.TrimSpace(appConfig.Server.SSL.LetsEncrypt.DNS.Credentials.Values[name]) != "" {
				continue
			}
			updates[name] = value
		}
		changed, err := config.UpdateDNSCredentials(updates)
		if err != nil {
			log.Printf("ERROR: DNSUPDATE_TSIG_FILE import could not be persisted")
		} else {
			state.dnsImportKeys = changed
		}
	}
	runtimeCfg.App = appConfig
	return state, nil
}

func loadDeferredStartupConfig(configPath, dataDir, backupDir string) (*config.AppConfig, error) {
	appConfig, err := config.LoadConfigFromFileWithOverridesAndBackupDefault(configPath, dataDir, shadowedConfigPaths()...)
	if err == nil {
		return appConfig, nil
	}
	if !config.IsRecoverableConfigParseError(err) {
		return nil, fmt.Errorf("load configuration: %w", err)
	}
	log.Printf("Warning: ignoring unparseable config %s and using defaults: %v", configPath, err)
	appConfig = config.DefaultConfig()
	appConfig.Backup.Dir = backupDir
	return appConfig, nil
}

func runDeferredStartupConfigStep(
	ctx context.Context,
	observe func(string),
	configPath, dataDir, backupDir string,
	load func(string, string, string) (*config.AppConfig, error),
) (*config.AppConfig, error) {
	var appConfig *config.AppConfig
	err := runStartupSteps(ctx, []startupStep{{
		name: startupStepConfig,
		run: func(context.Context) (bool, error) {
			loaded, loadErr := load(configPath, dataDir, backupDir)
			if loadErr != nil {
				return false, loadErr
			}
			appConfig = loaded
			return false, nil
		},
	}}, observe)
	return appConfig, err
}

func runStartupResetStep(
	ctx context.Context,
	observe func(string),
	reset func(context.Context) (startupResetResult, error),
) (startupResetResult, error) {
	var result startupResetResult
	err := runStartupSteps(ctx, []startupStep{{
		name: startupStepReset,
		run: func(ctx context.Context) (bool, error) {
			resetResult, resetErr := reset(ctx)
			if resetErr != nil {
				return false, resetErr
			}
			result = resetResult
			return false, nil
		},
	}}, observe)
	return result, err
}

func prepareRestoreRecovery(dirs paths.Directories, allowResume bool) error {
	if err := checkRestorePending(filepath.Join(dirs.Cache, "restore.pending"), allowResume); err != nil {
		return err
	}
	for _, dir := range []string{dirs.Config, dirs.Data} {
		if err := recoverInterruptedRestoreDir(dir); err != nil {
			return fmt.Errorf("recover interrupted restore for %s: %w", dir, err)
		}
	}
	return nil
}

func readStartupDNSImport(configDir, configuredPath string) map[string]string {
	values, err := ssl.ReadRFC2136TSIGFile(configDir, configuredPath)
	if err != nil {
		log.Printf("ERROR: DNSUPDATE_TSIG_FILE %s: key file invalid or unreadable", configuredPath)
		return nil
	}
	return values
}

func updateRecoveryWorkExists(dataDir string) bool {
	executable, err := os.Executable()
	if err != nil {
		return true
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return true
	}
	for _, path := range []string{
		executable + ".update-pending.json",
		filepath.Join(dataDir, "update", "ipgaze.new"),
	} {
		if _, err := os.Lstat(path); err == nil {
			return true
		} else if !os.IsNotExist(err) {
			return true
		}
	}
	return false
}

func (state *startupState) closeListeners() {
	if state.listenersTransferred {
		return
	}
	for port, listener := range state.prebound {
		_ = listener.Close()
		delete(state.prebound, port)
	}
}

func (state *startupState) close() {
	state.closeListeners()
	if state.stopUpdateWatchdog != nil {
		state.stopUpdateWatchdog()
		state.stopUpdateWatchdog = nil
	}
	if state.pidWritten {
		removePIDFile(state.pidFile)
		state.pidWritten = false
	}
	if state.earlyLog != nil {
		_ = state.earlyLog.Close()
	}
	if state.instanceLock != nil {
		if err := state.instanceLock.close(); err != nil {
			log.Printf("Warning: failed to release instance lock: %v", err)
		}
		state.instanceLock = nil
	}
}

func (state *startupState) listenerForAddress(address string) net.Listener {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil
	}
	return state.prebound[port]
}
