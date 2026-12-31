package run

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/apimgr/ipgaze/src/blocklist"
	"github.com/apimgr/ipgaze/src/cache"
	commonbanner "github.com/apimgr/ipgaze/src/common/banner"
	"github.com/apimgr/ipgaze/src/common/domainutil"
	"github.com/apimgr/ipgaze/src/common/httpretry"
	"github.com/apimgr/ipgaze/src/common/i18n"
	commonterminal "github.com/apimgr/ipgaze/src/common/terminal"
	"github.com/apimgr/ipgaze/src/common/updatechannel"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/cve"
	"github.com/apimgr/ipgaze/src/db"
	"github.com/apimgr/ipgaze/src/email"
	"github.com/apimgr/ipgaze/src/geoip"
	gql "github.com/apimgr/ipgaze/src/graphql"
	"github.com/apimgr/ipgaze/src/i2p"
	"github.com/apimgr/ipgaze/src/iputil"
	applog "github.com/apimgr/ipgaze/src/log"
	appmode "github.com/apimgr/ipgaze/src/mode"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/apimgr/ipgaze/src/paths"
	"github.com/apimgr/ipgaze/src/pgp"
	"github.com/apimgr/ipgaze/src/scheduler"
	"github.com/apimgr/ipgaze/src/security"
	"github.com/apimgr/ipgaze/src/server"
	serverbanner "github.com/apimgr/ipgaze/src/server/banner"
	serverhandler "github.com/apimgr/ipgaze/src/server/handler"
	smetrics "github.com/apimgr/ipgaze/src/server/metrics"
	"github.com/apimgr/ipgaze/src/server/model"
	"github.com/apimgr/ipgaze/src/ssl"
	svc "github.com/apimgr/ipgaze/src/svcmgr"
	"github.com/apimgr/ipgaze/src/swagger"
	"github.com/apimgr/ipgaze/src/threat"
	"github.com/apimgr/ipgaze/src/tor"
	"github.com/apimgr/ipgaze/src/trivy"
	"github.com/apimgr/ipgaze/src/updater"
	"gopkg.in/yaml.v3"
	_ "modernc.org/sqlite"
)

func configuredBlocklistSources(cfg *config.AppConfig) []blocklist.Source {
	sources := append([]blocklist.Source(nil), blocklist.DefaultSources...)
	if cfg == nil || !cfg.Security.Blocklists.Enabled {
		if cfg != nil {
			return nil
		}
		return sources
	}
	for _, source := range cfg.Security.Blocklists.ExtraSources {
		if source.Enabled != nil && !*source.Enabled {
			continue
		}
		sources = append(sources, blocklist.Source{Name: source.ID, Type: source.Type, URL: source.URL, File: source.ID + ".txt", Format: source.Format})
	}
	return sources
}

func mayApplyStagedUpdate(startedElevated, windowsService bool) bool {
	return startedElevated && !windowsService
}

var auditPermissionsSystemMode atomic.Bool

func configuredBlocklistTypes(cfg *config.AppConfig) map[string]string {
	types := make(map[string]string)
	if cfg == nil || !cfg.Security.Blocklists.Enabled {
		return types
	}
	types["firehol_level1"] = "ip"
	for _, source := range cfg.Security.Blocklists.ExtraSources {
		if source.Enabled == nil || *source.Enabled {
			types[source.ID] = source.Type
		}
	}
	return types
}

func configuredBlocklistFormats(cfg *config.AppConfig) map[string]string {
	formats := make(map[string]string)
	if cfg == nil || !cfg.Security.Blocklists.Enabled {
		return formats
	}
	formats["firehol_level1"] = "plain"
	for _, source := range cfg.Security.Blocklists.ExtraSources {
		if source.Enabled != nil && !*source.Enabled {
			continue
		}
		format := source.Format
		if format == "" {
			format = "auto"
		}
		formats[source.ID] = format
	}
	return formats
}

func configuredBlocklistIDs(cfg *config.AppConfig) []string {
	if cfg == nil || !cfg.Security.Blocklists.Enabled {
		return nil
	}
	ids := make([]string, 0, len(cfg.Security.Blocklists.ExtraSources)+1)
	ids = append(ids, "firehol_level1")
	for _, source := range cfg.Security.Blocklists.ExtraSources {
		if source.Enabled == nil || *source.Enabled {
			ids = append(ids, source.ID)
		}
	}
	return ids
}

func cleanupSecurityData(ctx context.Context, conn *db.Store, configDir string, retentionDays int, cfg *config.AppConfig, now time.Time) error {
	if retentionDays <= 0 {
		retentionDays = 365
	}
	var cleanupErr error
	if conn != nil {
		cutoff := now.UTC().Add(-time.Duration(retentionDays) * 24 * time.Hour)
		if err := deleteExpiredSecurityReports(ctx, conn, cutoff); err != nil {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("delete expired security reports: %w", err))
		}
		if days, keepForever := auditMirrorRetentionDays(cfg); !keepForever {
			if err := deleteExpiredAuditMirrorRows(ctx, conn, now, days); err != nil {
				cleanupErr = errors.Join(cleanupErr, fmt.Errorf("delete expired audit mirror rows: %w", err))
			}
		}
	}
	if err := pgp.PruneArchivedKeypairs(configDir, now); err != nil {
		cleanupErr = errors.Join(cleanupErr, fmt.Errorf("prune retired PGP keys: %w", err))
	}
	oldKeyPath := filepath.Join(configDir, "security", "pgp.priv.old.asc.enc")
	if info, err := os.Lstat(oldKeyPath); err == nil {
		if info.Mode().IsRegular() && now.Sub(info.ModTime()) >= pgp.RotationGrace {
			if err := os.Remove(oldKeyPath); err != nil {
				cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove retired PGP key: %w", err))
			}
		}
	} else if !os.IsNotExist(err) {
		cleanupErr = errors.Join(cleanupErr, fmt.Errorf("inspect retired PGP key: %w", err))
	}
	return cleanupErr
}

func auditMirrorRetentionDays(cfg *config.AppConfig) (int, bool) {
	keep := ""
	minimumMonths := 0
	if cfg != nil {
		keep = strings.TrimSpace(cfg.Server.Logging.Audit.Keep)
		if keep == "" {
			keep = cfg.Server.Logging.Defaults.Keep
		}
		minimumMonths = cfg.Compliance.MinimumAuditRetentionMonths()
	}
	keep = strings.ToLower(strings.TrimSpace(keep))
	if keep == "forever" || keep == "always" {
		return 0, true
	}

	days := 90
	if len(keep) > 1 {
		amount, err := strconv.Atoi(keep[:len(keep)-1])
		if err == nil && amount > 0 {
			switch keep[len(keep)-1] {
			case 'd':
				days = amount
			case 'w':
				days = amount * 7
			case 'm':
				days = amount * 30
			}
		}
	}
	minimumDays := minimumMonths * 30
	if days < minimumDays {
		days = minimumDays
	}
	return days, false
}

func deleteExpiredAuditMirrorRows(ctx context.Context, conn *db.Store, now time.Time, retentionDays int) error {
	if conn == nil || retentionDays <= 0 {
		return nil
	}
	cutoff := now.UTC().Add(-time.Duration(retentionDays) * 24 * time.Hour).Unix()
	_, err := conn.ExecContext(ctx, `DELETE FROM audit_log WHERE timestamp < ?`, cutoff)
	return err
}

func deleteExpiredSecurityReports(ctx context.Context, conn *db.Store, cutoff time.Time) error {
	lastTrackingID := ""
	for {
		rows, err := conn.QueryContext(ctx, `SELECT tracking_id, closed_at FROM security_reports
			WHERE closed_at IS NOT NULL AND tracking_id > ? ORDER BY tracking_id LIMIT 500`, lastTrackingID)
		if err != nil {
			return err
		}
		var expired []string
		pageSize := 0
		for rows.Next() {
			var trackingID string
			var value any
			if err := rows.Scan(&trackingID, &value); err != nil {
				_ = rows.Close()
				return err
			}
			pageSize++
			lastTrackingID = trackingID
			closedAt, err := security.SecurityReportTimestamp(value)
			if err != nil {
				_ = rows.Close()
				return fmt.Errorf("parse closed_at for report %s: %w", trackingID, err)
			}
			if !closedAt.After(cutoff) {
				expired = append(expired, trackingID)
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if len(expired) > 0 {
			var statement strings.Builder
			statement.WriteString("DELETE FROM security_reports WHERE tracking_id IN (")
			args := make([]any, len(expired))
			for i, trackingID := range expired {
				if i > 0 {
					statement.WriteByte(',')
				}
				statement.WriteByte('?')
				args[i] = trackingID
			}
			statement.WriteByte(')')
			if _, err := conn.ExecContext(ctx, statement.String(), args...); err != nil {
				return err
			}
		}
		if pageSize < 500 {
			return nil
		}
	}
}

func deleteInBatches(ctx context.Context, store *db.Store, statement string, args ...any) error {
	for {
		result, err := store.ExecContext(ctx, statement, args...)
		if err != nil {
			return err
		}
		deleted, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if deleted < 500 {
			return nil
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}
}

// buildEpoch parses the embedded BuildEpoch ldflag; 0 when unset or invalid.
// Passed to updater.CheckForUpdate so the devel channel's rolling "devel" tag
// can be compared against this binary's own build time.
const projectName = "ipgaze"

// Query timeout budgets from AI.md PART 10 "Query Timeouts".
const (
	// simpleSelectTimeout bounds a single-table SELECT.
	simpleSelectTimeout = 5 * time.Second
	// writeQueryTimeout bounds an INSERT/UPDATE/DELETE.
	writeQueryTimeout = 10 * time.Second
	// ownerDeletionTimeout bounds the atomic privacy-deletion transaction.
	ownerDeletionTimeout = 5 * time.Minute
)

func maintenanceOwnerDeletionContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), ownerDeletionTimeout)
}

// sysexits — standard POSIX exit codes (from /usr/include/sysexits.h), except
// usage errors, which AI.md PART 8 assigns the stdlib flag convention of 2.
const (
	// command line usage error
	exUsage = 2
	// required service or capability unavailable, including a listener that cannot bind
	exUnavailable = 69
	// internal software error
	exSoftware = 1
	// system error (e.g., can't fork, mkdir failed)
	exOsErr = 1
	// can't create output file/directory
	exCantCreat = 74
	// input/output error
	exIoErr = 74
	// configuration error
	exConfig = 78
	// permission denied (sysexits.h EX_NOPERM convention)
	exNoPerm = 77
	// supervisor restart request after staged self-update
	exTempFail = 75
	// generic failure for immediate-exit commands (AI.md PART 30: --update and
	// --status report failure as 1, not a sysexits code)
	exGeneral = 1
)

func init() {
	log.SetPrefix("ipgaze: ")
	log.SetFlags(log.Lshortfile)
}

type torDirectoryPaths struct {
	configRoot string
	dataRoot   string
	config     string
	data       string
	site       string
	vanity     string
}

func resolveTorDirectoryPaths(configDir, dataDir string) (torDirectoryPaths, error) {
	pathsToResolve := []struct {
		name string
		path string
	}{
		{name: "config", path: filepath.Join(configDir, "tor")},
		{name: "data", path: filepath.Join(dataDir, "tor")},
		{name: "site", path: filepath.Join(dataDir, "tor", "site")},
		{name: "vanity", path: filepath.Join(dataDir, "tor", "vanity")},
	}
	resolved := torDirectoryPaths{configRoot: configDir, dataRoot: dataDir}
	for _, item := range pathsToResolve {
		target, err := paths.ResolveAppFile(item.path)
		if err != nil {
			return torDirectoryPaths{}, fmt.Errorf("resolve Tor %s directory: %w", item.name, err)
		}
		switch item.name {
		case "config":
			resolved.config = target
		case "data":
			resolved.data = target
		case "site":
			resolved.site = target
		case "vanity":
			resolved.vanity = target
		}
	}
	return resolved, nil
}

// resolvePIDFilePath applies the PID file precedence of AI.md PART 7:
// the --pid flag, then the PID_FILE environment variable, then the
// OS default. Both the server startup path and `ipgaze tor ...` use it so
// the CLI locates exactly the PID file the running server wrote.
func resolvePIDFilePath(flagValue, osDefault string) string {
	if flagValue != "" {
		return flagValue
	}
	if env := os.Getenv("PID_FILE"); env != "" {
		return env
	}
	return osDefault
}

// writePIDFile writes the current process PID to pidPath.
// Per AI.md PART 26 ("Drop the binary anywhere, run it, everything works" —
// no manual directory creation, no permission fixing): a PID directory that
// isn't writable (e.g. an unwritable bind-mounted /data in Docker) must
// degrade gracefully like config/log/token generation already do elsewhere
// in startup, not crash the whole process. --status/service stop lose PID
// tracking, but the server keeps running.
func shouldUsePIDFile(cfg *config.AppConfig, goos string, inContainer bool) bool {
	return cfg != nil && cfg.Server.PIDFile && goos != "windows" && !inContainer
}

func shouldUsePIDFileSetting(enabled bool, goos string, inContainer bool) bool {
	return enabled && goos != "windows" && !inContainer
}

func isServerStartupCommand() bool {
	return *updateCmd == "" && *serviceCmd == "" && *maintenanceCmd == "" && !*showStatus && len(flag.Args()) == 0
}

func rejectUnexpectedServerArgs(args []string, schedulerRun bool) error {
	if len(args) == 0 || schedulerRun {
		return nil
	}
	return &ExitCodeError{Code: exUsage, Err: fmt.Errorf("unexpected positional argument %q", args[0])}
}

func checkStartupPIDFile(pidPath string, enabled bool, goos string, inContainer bool) error {
	if !shouldUsePIDFileSetting(enabled, goos, inContainer) {
		return nil
	}
	return checkPIDFile(pidPath)
}

func checkEarlyPIDFile(configPath, pidPath string, serverStartup bool, goos string, inContainer bool) error {
	if !serverStartup || !shouldUsePIDFileSetting(true, goos, inContainer) {
		return nil
	}
	enabled, err := config.PeekServerPIDFile(configPath)
	if err != nil {
		log.Printf("Warning: could not read early server.pid setting: %v", err)
	}
	return checkStartupPIDFile(pidPath, enabled, goos, inContainer)
}

func checkPIDFile(pidPath string) error {
	running, pid, err := paths.CheckPIDFile(pidPath)
	if err != nil {
		return fmt.Errorf("check PID file: %w", err)
	}
	if running {
		return fmt.Errorf("%w (pid %d)", paths.ErrPIDFileAlreadyRunning, pid)
	}
	return nil
}

func checkStalePID(pidPath string) error {
	if paths.IsRunningInContainer() || runtime.GOOS == "windows" || pidPath == "" {
		return nil
	}
	_, _, err := paths.CheckPIDFile(pidPath)
	if err != nil {
		return fmt.Errorf("check stale PID file: %w", err)
	}
	return nil
}

func writePIDFile(pidPath string) error {
	if pidPath == "" || paths.IsRunningInContainer() || runtime.GOOS == "windows" {
		return nil
	}
	if err := paths.WritePIDFile(pidPath); err != nil {
		if errors.Is(err, paths.ErrPIDFileAlreadyRunning) {
			return err
		}
		log.Printf("Warning: Failed to write PID file %s: %v (continuing without PID tracking)", pidPath, err)
	}
	return nil
}

// removePIDFile removes the PID file if it belongs to the current process.
func removePIDFile(pidPath string) {
	if paths.IsRunningInContainer() || runtime.GOOS == "windows" || pidPath == "" {
		return
	}
	if err := paths.RemovePIDFile(pidPath); err != nil {
		log.Printf("Warning: Failed to remove PID file %s: %v", pidPath, err)
	}
}

func runMain(ctx context.Context, runtimeCfg *Config) error {
	var stagedStartup *startupState
	if runtimeCfg != nil && runtimeCfg.deferStartupConfig {
		prepared, err := prepareDeferredStartup(ctx, runtimeCfg)
		if err != nil {
			return err
		}
		if prepared.completed {
			return nil
		}
		stagedStartup = prepared
		runtimeCfg.startup = prepared
		defer prepared.close()
	}
	dirs := paths.GetDirectories()
	if stagedStartup != nil {
		dirs = stagedStartup.dirs
	}

	// Get binary name for user-facing output
	binaryName := filepath.Base(os.Args[0])
	configuredLang := ""
	if runtimeCfg != nil && runtimeCfg.App != nil {
		configuredLang = runtimeCfg.App.Lang
	}
	lang := getLanguage(*langFlag, configuredLang)
	activeOutputLanguage = lang

	// Handle -h/--help
	if *showHelp || *showHelpShort {
		if err := printHelp(binaryName, lang); err != nil {
			writeStdoutFailure(os.Stderr, err)
			os.Exit(exIoErr)
		}
		return nil
	}

	// Handle -v/--version with the stable first-line format required by AI.md PART 13.
	if *showVersion || *showVersionShort {
		if err := printVersion(binaryName, lang); err != nil {
			writeStdoutFailure(os.Stderr, err)
			os.Exit(exIoErr)
		}
		return nil
	}

	// Handle --shell command
	if *shellCmd != "" {
		err := handleShellCommand(*shellCmd, binaryName, lang)
		if ExitCode(err, 0) == exIoErr {
			writeStdoutFailure(os.Stderr, err)
			os.Exit(exIoErr)
		}
		return err
	}

	// Resolve the debug flag precedence once through the PART 6 mode package.
	debugFlagSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "debug" {
			debugFlagSet = true
		}
	})
	debugEnvValue, debugEnvSet := os.LookupEnv("DEBUG")
	if *debugMode {
		if err := os.Setenv("DEBUG", "true"); err != nil {
			log.Printf("Warning: cannot set DEBUG environment: %v", err)
		}
		log.Println("Debug mode enabled")
	} else if debugFlagSet {
		if err := os.Setenv("DEBUG", "false"); err != nil {
			log.Printf("Warning: cannot set DEBUG environment: %v", err)
		}
	}

	var err error
	if stagedStartup == nil {
		dirs, err = configuredDirectories()
		if err != nil {
			return &ExitCodeError{Code: exUsage, Err: err}
		}
	}
	privateDirTargets := make(map[string]string)
	for _, appPath := range paths.PrivateSubdirectories(dirs.Data) {
		target, resolveErr := paths.ResolveAppFile(appPath)
		if resolveErr != nil {
			return &ExitCodeError{Code: exCantCreat, Err: fmt.Errorf("resolve private app path %s: %w", appPath, resolveErr)}
		}
		privateDirTargets[filepath.Clean(appPath)] = target
	}
	resolvePrivateDir := func(path string) string {
		if target, ok := privateDirTargets[filepath.Clean(path)]; ok {
			return target
		}
		return path
	}
	torDirs, err := resolveTorDirectoryPaths(dirs.Config, dirs.Data)
	if err != nil {
		return &ExitCodeError{Code: exCantCreat, Err: err}
	}
	dataDirPath := dirs.Data
	resolvedDataDir := dataDirPath
	dataDir := &resolvedDataDir
	serverStartup := isServerStartupCommand()
	updateAttempt := false
	stopUpdateWatchdog := func() {}
	if serverStartup && stagedStartup == nil {
		attemptConsumed, attemptErr := updater.ConsumePendingUpdateAttempt(dataDirPath, Version)
		if attemptErr != nil {
			return &ExitCodeError{Code: exSoftware, Err: fmt.Errorf("consume pending update attempt: %w", attemptErr)}
		}
		windowsService := runtime.GOOS == "windows" && svc.IsRunningAsService()
		if windowsService {
			if err := updater.ValidateWindowsServiceUpdateStartup(dataDirPath, Version, attemptConsumed); err != nil {
				return &ExitCodeError{Code: exSoftware, Err: fmt.Errorf("validate pending Windows service update: %w", err)}
			}
		} else {
			recoveredUpdate, recoveryErr := updater.RecoverPendingUpdate(dataDirPath, Version)
			if recoveryErr != nil {
				reportStartupUpdateRecoveryFailure(dirs.Logs, dirs.Config, dataDirPath, runtimeCfg.App, recoveryErr)
				return &ExitCodeError{Code: exSoftware, Err: errors.New("pending update recovery failed; server startup stopped for manual recovery")}
			} else if recoveredUpdate {
				return nil
			}
		}
		updateAttempt = updater.UpdateAttemptMatches(Version)
		stopUpdateWatchdog = updater.BeginUpdateAttempt(dataDirPath, Version)
	} else if stagedStartup != nil {
		updateAttempt = stagedStartup.updateAttempt
		stopUpdateWatchdog = stagedStartup.stopUpdateWatchdog
	}

	configDir := dirs.Config
	resolvedLogDir := dirs.Logs
	resolvedBackupDir := dirs.Backup

	// Load configuration
	configPath := filepath.Join(configDir, "server.yml")
	cfg := runtimeCfg.App
	if cfg == nil {
		return fmt.Errorf("missing application configuration")
	}
	_, configuredBackupDir, backupPeekErr := config.PeekBackupDir(configPath)
	if backupPeekErr != nil {
		return &ExitCodeError{Code: exConfig, Err: fmt.Errorf("read backup.dir: %w", backupPeekErr)}
	}
	backupDirIsExplicit := configuredBackupDir || os.Getenv("BACKUP_DIR") != "" || backupDirFlag != nil && strings.TrimSpace(*backupDirFlag) != ""
	backupTargets, backupLocationErr := loadBackupLocations(dirs.Backup, dataDirPath, filepath.Join(dataDirPath, "backup.state"), !backupDirIsExplicit)
	if backupLocationErr != nil {
		return &ExitCodeError{Code: exConfig, Err: backupLocationErr}
	}
	dirs.Backup = backupTargets.Primary
	resolvedBackupDir = backupTargets.Primary
	if serverStartup && stagedStartup == nil {
		if err := checkStartupPIDFile(dirs.PID, cfg.Server.PIDFile, runtime.GOOS, paths.IsRunningInContainer()); err != nil {
			return &ExitCodeError{Code: exGeneral, Err: err}
		}
	}
	// Config-file tier of the NO_COLOR priority table (AI.md PART 8): the
	// --color flag still wins, but output.color / output.emoji rank above
	// the NO_COLOR env var and autodetection.
	config.ApplyOutputPreferences(cfg)

	// Resolve MODE env var per AI.md PART 5 (Runtime env vars re-checked
	// every start, MODE listed explicitly) and PART 6 mode priority
	// (--mode flag > MODE env > default production). MODE must override
	// any persisted server.yml mode on every start, not just first run;
	// the --mode flag block below runs after this and still wins.
	if envMode := os.Getenv("MODE"); envMode != "" {
		if modeErr := applyModeString(cfg, envMode); modeErr != nil {
			log.Printf("Warning: invalid MODE env value %q, ignoring: %v", envMode, modeErr)
		}
	}
	// Handle --mode before configuring debug-only diagnostics so the highest-
	// priority mode determines whether debug mode implies diagnostics.
	if *modeFlag != "" {
		if modeErr := applyModeString(cfg, *modeFlag); modeErr != nil {
			return &ExitCodeError{Code: exUsage, Err: fmt.Errorf("invalid mode %q: %w", *modeFlag, modeErr)}
		}
	}
	if err := applyResolvedDebugMode(cfg.Server.Mode, debugFlagSet, *debugMode, debugEnvValue, debugEnvSet); err != nil {
		return fmt.Errorf("resolve debug mode: %w", err)
	}

	// Block/mutex profiling rates per AI.md PART 6 debug.* — gated by
	// the debug flag (--debug/DEBUG=true), never by mode alone. Always set
	// explicitly (including the disabled/0 case) so a prior --debug run in
	// the same process can never leave profiling enabled after a reload.
	if appmode.IsDebugEnabled() {
		runtime.SetBlockProfileRate(cfg.Server.Debug.BlockProfileRate)
		runtime.SetMutexProfileFraction(cfg.Server.Debug.MutexProfileFraction)
	} else {
		runtime.SetBlockProfileRate(0)
		runtime.SetMutexProfileFraction(0)
	}
	// SQL query logging per AI.md PART 6 debug.log_queries — gated by
	// the debug flag, never by mode alone. Must be set before any DB opens.
	db.SetQueryLogging(appmode.IsDebugEnabled() && cfg.Server.Debug.LogQueries)
	// Slow-query warning logging per AI.md PART 10 FINAL CHECKPOINT — runs
	// unconditionally (not gated by debug mode). Must be set before any DB
	// opens.
	db.SetSlowQueryThreshold(cfg.Database.ResolvedSlowQueryThreshold())

	// Immediate-exit commands run before any privileged startup work per AI.md
	// PART 8: they never serve traffic, so creating directories, provisioning
	// the system user, generating secrets, or daemonizing on their behalf is
	// both wasted work and an unnecessary privileged side effect.

	// Handle --status with the complete JSON health report. The endpoint's
	// persisted update-check field is returned as stored; this request never
	// initiates an update check.
	if *showStatus {
		checkPort, httpsPort := parsePortSpec(resolveServerPort(*port, cfg))
		if checkPort == "" {
			return &ExitCodeError{Code: exGeneral, Err: errors.New(i18n.Translate(lang, "cli.status_port_missing"))}
		}
		checkTLS := statusProbeUsesTLS(checkPort, httpsPort, cfg.Server.SSL.Enabled)
		report, body, err := fetchHealthReportWithTLS(checkPort, lang, checkTLS)
		if err != nil {
			return &ExitCodeError{Code: exGeneral, Err: errors.New(i18n.TranslateFormat(lang, "cli.status_failed", "error", err.Error()))}
		}
		body, err = addUpdateStatusToReport(body, cfg, dirs, Version)
		if err != nil {
			return &ExitCodeError{Code: exGeneral, Err: errors.New(i18n.TranslateFormat(lang, "cli.status_failed", "error", err.Error()))}
		}
		body, err = addPlatformServiceStatus(body)
		if err != nil {
			return &ExitCodeError{Code: exGeneral, Err: errors.New(i18n.TranslateFormat(lang, "cli.status_failed", "error", err.Error()))}
		}
		if _, err := os.Stdout.Write(body); err != nil {
			return &ExitCodeError{Code: exIoErr, Err: errors.New(i18n.TranslateFormat(lang, "cli.status_failed", "error", err.Error()))}
		}
		switch report.Status {
		case "healthy", "restart_required":
			return nil
		case "degraded", "unhealthy", "maintenance", "shutting_down":
			reason := report.Status
			if report.PendingRestart && len(report.RestartReason) > 0 {
				reason = strings.Join(report.RestartReason, ", ")
			}
			return &ExitCodeError{Code: exGeneral, Err: errors.New(i18n.TranslateFormat(lang, "cli.status_unhealthy", "status", report.Status, "reason", reason))}
		default:
			return &ExitCodeError{Code: exGeneral, Err: errors.New(i18n.TranslateFormat(lang, "cli.status_failed", "error", "unknown health status"))}
		}
	}

	// Handle --update flag
	if *updateCmd != "" {
		handleUpdateCommand(*updateCmd, cfg, dirs.Data, dirs.Config, dirs.Logs)
		return nil
	}

	// Handle service commands
	if *serviceCmd != "" {
		handleServiceCommand(*serviceCmd, dirs)
		return nil
	}

	// A manual scheduler run builds the same task registry as the server, then
	// executes its task in this process under the persisted task lock.
	maintenanceArgs := flag.Args()
	schedulerRunInCLI := *maintenanceCmd == "scheduler" && len(maintenanceArgs) == 2 && strings.EqualFold(maintenanceArgs[0], "run")
	if schedulerRunInCLI && !requireOperatorAuth(cfg, i18n.Translate(lang, "cli.scheduler_auth_prompt")) {
		return &ExitCodeError{Code: exNoPerm, Err: errors.New(i18n.Translate(lang, "cli.scheduler_auth"))}
	}
	schedulerServerAlreadyRunning := schedulerRunInCLI && maintenanceServerRunning(dirs.PID, cfg, *port)
	// Handle maintenance commands
	if *maintenanceCmd != "" && !schedulerRunInCLI {
		handleMaintenanceCommand(*maintenanceCmd, configDir, dataDirPath, dirs.Logs, configPath, cfg, *includeSSLFlag, *includeDataFlag, lang, dirs.PID, *port, dirs, backupTargets)
		return nil
	}

	// Handle positional subcommands: `ipgaze tor <subcommand>` (AI.md PART 31.1).
	if args := flag.Args(); len(args) >= 1 && args[0] == "tor" {
		handleTorCommand(args[1:], torDirs, dirs.Logs, dirs.PID, cfg)
		return nil
	}

	// Handle positional subcommands: `ipgaze i2p <subcommand>` (AI.md PART 31.2).
	if args := flag.Args(); len(args) >= 1 && args[0] == "i2p" {
		handleI2PCommand(args[1:], configDir, dataDirPath, dirs.Logs, cfg)
		return nil
	}

	if err := rejectUnexpectedServerArgs(flag.Args(), schedulerRunInCLI); err != nil {
		return err
	}

	databaseFile, err := db.ResolveSQLiteDatabaseFile(&cfg.Database, dirs.DB)
	if err != nil {
		return &ExitCodeError{Code: exCantCreat, Err: fmt.Errorf("resolve SQLite database file: %w", err)}
	}
	cacheDatabaseFile := ""
	if cfg.Database.NormalizedDriver() != "sqlite" {
		cacheDatabaseFile, err = db.ResolveSQLiteCacheFile(&cfg.Database.Cache, dirs.DB)
		if err != nil {
			return &ExitCodeError{Code: exCantCreat, Err: fmt.Errorf("resolve SQLite cache file: %w", err)}
		}
	}

	// A root-started service applies a staged update before provisioning users,
	// directories, or any other root-only resources.
	var startupUpdateErr error
	var startupUpdateVersion string
	var dnsImportKeys []string
	serviceUID, serviceGID := -1, -1
	ownershipDirs := []string(nil)
	if stagedStartup != nil {
		startupUpdateErr = stagedStartup.startupUpdateErr
		startupUpdateVersion = stagedStartup.startupUpdateVersion
		serviceUID, serviceGID = stagedStartup.serviceUID, stagedStartup.serviceGID
		dnsImportKeys = append([]string(nil), stagedStartup.dnsImportKeys...)
	}
	if stagedStartup == nil && mayApplyStagedUpdate(paths.StartedElevated(), runtime.GOOS == "windows" && svc.IsRunningAsService()) {
		stagedVersion := updater.StagedVersion(dataDirPath)
		startupUpdateVersion = stagedVersion
		applied, applyErr := updater.ApplyStagedUpdateWithAutoInstall(dataDirPath, Version, buildEpoch(), cfg.Update.AutoInstall, cfg.Update.Branch)
		if applyErr != nil {
			startupUpdateErr = applyErr
			if !applied {
				if cleanupErr := os.RemoveAll(filepath.Join(dataDirPath, "update")); cleanupErr != nil {
					log.Printf("failed to remove staged update after apply failure: %v", cleanupErr)
				}
			}
			if stagedVersion != "" {
				writeUpdateNotifiedVersion(filepath.Join(dataDirPath, "update_failed_version"), stagedVersion)
			}
			if applied {
				log.Printf("staged update was installed but process restart failed: %v", applyErr)
			} else {
				log.Printf("staged update failed; continuing with current binary: %v", applyErr)
			}
		}
		if applied {
			if applyErr != nil {
				return &ExitCodeError{Code: exTempFail, Err: fmt.Errorf("restart after staged update: %w", applyErr)}
			}
			return nil
		}
	}

	if stagedStartup == nil {
		if err := prepareRestoreRecovery(dirs, *maintenanceCmd == "restore"); err != nil {
			return &ExitCodeError{Code: exIoErr, Err: err}
		}
	}
	// Phase 8a: create the dedicated system user before any runtime path, as
	// required by AI.md PART 23 Server Startup Sequence step 8a.
	ownershipDirs = []string{dirs.Config, dirs.Data, dirs.Cache, dirs.Logs, dirs.SSL, dirs.Security, dirs.DB}
	ownershipDirs = append(ownershipDirs,
		filepath.Join(dirs.Config, "tor"), filepath.Join(dirs.Config, "i2p"),
		filepath.Join(dirs.Data, "assets"), filepath.Join(dirs.Data, "tor"),
	)
	ownershipDirs = append(ownershipDirs, paths.PrivateSubdirectories(dirs.Data)...)
	if dirs.PID != "" {
		ownershipDirs = append(ownershipDirs, filepath.Dir(dirs.PID))
	}
	if isElevated() {
		uid, gid, userErr := ensureSystemUser(projectName, dirs.Data)
		if userErr != nil {
			return &ExitCodeError{Code: exNoPerm, Err: fmt.Errorf("create system user %s: %w", projectName, userErr)}
		}
		serviceUID, serviceGID = uid, gid
		if hasLegacyMacOSServiceUser(projectName) {
			log.Printf("WARN legacy macOS service account _%s remains; application directories are owned by %s; remove the legacy account manually when no longer needed", projectName, projectName)
		}
	}

	// Phase 8b: create runtime paths and refresh an installed service definition.
	if err := paths.EnsureDirectories(dirs); err != nil {
		return &ExitCodeError{Code: exCantCreat, Err: fmt.Errorf("create runtime directories: %w", err)}
	}
	if err := svc.NewSystemServiceManager().RefreshInstalledDefinition(dirs); err != nil {
		log.Printf("WARN: could not refresh installed service definition: %v", err)
	}
	if err := migrateLegacyBrandingAssets(configDir, dataDirPath); err != nil {
		return &ExitCodeError{Code: exIoErr, Err: err}
	}

	// Phase 8c: repair all core ownership while still root. Backup storage may
	// be a remote mount, so only its directory ownership is best effort.
	if isElevated() {
		for _, d := range ownershipDirs {
			if chownErr := chownRecursive(d, serviceUID, serviceGID); chownErr != nil {
				return &ExitCodeError{Code: exNoPerm, Err: fmt.Errorf("set ownership on %s: %w", d, chownErr)}
			}
		}
		if chownErr := chownDirectory(dirs.Backup, serviceUID, serviceGID); chownErr != nil {
			log.Printf("Warning: Failed to set ownership on backup directory %s: %v", dirs.Backup, chownErr)
		}
	}
	if err := paths.RepairModes(dirs, paths.StartedElevated()); err != nil {
		return &ExitCodeError{Code: exNoPerm, Err: fmt.Errorf("repair application path permissions: %w", err)}
	}
	systemMode := isElevated()
	auditPermissionsSystemMode.Store(systemMode)
	if err := configureAuditLogPermissions(configPath, dirs.Logs, systemMode, serviceUID, cfg.Server.Logging.Audit.Group); err != nil {
		log.Printf("Warning: could not apply audit log permissions: %v", err)
	}
	if err := repairSQLiteTarget(databaseFile, isElevated(), serviceUID, serviceGID); err != nil {
		log.Printf("WARN: could not repair SQLite target %s: %v", databaseFile, err)
	}
	if err := repairSQLiteTargetModes(cacheDatabaseFile, isElevated(), serviceUID, serviceGID, 0o700, 0o600); err != nil {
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
	// Daemonize only an actual manual server start, after directory setup and
	// the early port peek but before logging, secrets, or listener binding.
	// Immediate-exit commands, managed services, and application containers
	// stay in the foreground and never fork.
	if shouldDaemonizeManualStart(paths.IsRunningInContainer(), svc.IsRunningAsService(), *daemonMode, cfg.Server.Daemonize) {
		if err := svc.Daemonize(lang); err != nil {
			return &ExitCodeError{Code: exOsErr, Err: fmt.Errorf("daemonize: %w", err)}
		}
	}

	// Initialize file-based log manager per AI.md PART 11 early, so scheduled
	// tasks registered below (backups, retention, etc.) can write audit events.
	logMgr, logMgrErr := applog.NewManager(resolvedLogDir, buildLogConfig(cfg))
	if logMgrErr != nil {
		log.Printf("Warning: Failed to open log files in %s: %v", resolvedLogDir, logMgrErr)
		logMgr = nil
	} else {
		defer logMgr.Close()
	}
	if startupUpdateErr != nil && logMgr != nil {
		logMgr.WriteAuditEvent("", "update.failed", "update", "error", "failure", "", map[string]any{"version": Version, "error": startupUpdateErr.Error()})
	}
	if len(dnsImportKeys) > 0 && logMgr != nil {
		changedKeys := make([]string, 0, len(dnsImportKeys))
		for _, key := range dnsImportKeys {
			changedKeys = append(changedKeys, "ssl.letsencrypt.dns_credentials."+key)
		}
		logMgr.WriteAuditEvent("", "config.updated", "config", "info", "success", "", map[string]any{"keys": changedKeys, "source": "DNSUPDATE_TSIG_FILE"})
	}
	runtimeLogOutput := configureRuntimeLogOutput(cfg, logMgr)
	log.SetOutput(runtimeLogOutput)
	log.Printf("File-based logging active in %s", resolvedLogDir)

	// Auto-generate the AES-256-GCM at-rest encryption key on first run per AI.md
	// PART 11/PART 15. 32 raw bytes, base64-encoded, persisted to secrets.yml. Used
	// to encrypt sensitive at-rest data such as DNS-01 provider credentials.
	if cfg.Security.EncryptionKey == "" && !config.SecretsUnreadable() {
		newKey, keyErr := generateEncryptionKey()
		if keyErr != nil {
			return &ExitCodeError{Code: exSoftware, Err: fmt.Errorf("generate encryption key: %w", keyErr)}
		}
		cfg.Security.EncryptionKey = newKey
		if saveErr := config.SaveGeneratedEncryptionKey(); saveErr != nil {
			return &ExitCodeError{Code: exSoftware, Err: fmt.Errorf("persist generated encryption key: %w", saveErr)}
		}
		if auditErr := writeGeneratedSecretAudit(logMgr, "security.encryption_key"); auditErr != nil {
			return &ExitCodeError{Code: exSoftware, Err: fmt.Errorf("audit generated encryption key: %w", auditErr)}
		}
		log.Printf("Generated server encryption key")
	}
	if !config.SecretsUnreadable() {
		if err := generateRuntimeSecrets(cfg, logMgr); err != nil {
			return &ExitCodeError{Code: exSoftware, Err: fmt.Errorf("generate runtime secrets: %w", err)}
		}
	}

	firstStartToken := ""
	if cfg.Server.Token == "" && !config.SecretsUnreadable() {
		newToken, tokenErr := generateOperatorToken()
		if tokenErr != nil {
			return &ExitCodeError{Code: exSoftware, Err: fmt.Errorf("generate operator token: %w", tokenErr)}
		}
		cfg.Server.Token = newToken
		if saveErr := config.SaveGeneratedOperatorToken(); saveErr != nil {
			return &ExitCodeError{Code: exSoftware, Err: fmt.Errorf("persist generated operator token: %w", saveErr)}
		}
		if auditErr := writeGeneratedSecretAudit(logMgr, "server.token"); auditErr != nil {
			return &ExitCodeError{Code: exSoftware, Err: fmt.Errorf("audit generated operator token: %w", auditErr)}
		}
		firstStartToken = newToken
	}

	// Determine port (flag > persisted config > PORT env, see resolveServerPort).
	serverPort := resolveServerPort(*port, cfg)
	portWasConfigured := serverPort != ""
	if serverPort == "" {
		if schedulerRunInCLI {
			serverPort = "0"
		} else {
			serverPort = defaultServerPortForMode(paths.IsRunningInContainer(), isElevated())
		}
	}
	if err := validateUnprivilegedPortSelection(serverPort, runtime.GOOS, isElevated()); err != nil {
		return &ExitCodeError{Code: exUsage, Err: err}
	}

	// Determine address per AI.md PART 8: --address > LISTEN > merged config.
	serverAddress := cfg.Server.Address
	if envAddress := strings.TrimSpace(os.Getenv("LISTEN")); envAddress != "" {
		serverAddress = envAddress
	}
	if *address != "" {
		serverAddress = *address
	}
	if serverAddress == "" {
		serverAddress = "[::]"
	}

	// Split the port setting into its HTTP and HTTPS halves per AI.md PART 12
	// "Dual Port Support": "8090,8443" declares HTTP on 8090 and HTTPS on 8443.
	_, httpsPort := parsePortSpec(serverPort)

	// AI.md PART 12: once selected, the port persists in server.yml. Only the
	// first run picks one at random; every later start reuses the saved value.
	if !portWasConfigured && !schedulerRunInCLI {
		if saveErr := config.SetConfigValue(configDir, "server.port", serverPort); saveErr != nil {
			log.Printf("Warning: Failed to persist selected port %s: %v", serverPort, saveErr)
		} else {
			log.Printf("Selected port %s and saved it to %s", serverPort, configPath)
		}
	}
	if !schedulerRunInCLI {
		if err := persistRandomizedSchedulerSchedules(cfg, configDir); err != nil {
			return &ExitCodeError{Code: exNoPerm, Err: fmt.Errorf("persist randomized scheduler schedules: %w", err)}
		}
	}
	if !schedulerRunInCLI {
		cfg.Server.Port = serverPort
	}
	baseURLFlagExplicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "baseurl" {
			baseURLFlagExplicit = true
		}
	})
	if baseurlFlag != nil {
		applyBaseURLOverride(cfg, baseURLFlagExplicit, *baseurlFlag)
	}
	netutil.ConfigureURLResolver(cfg)
	netutil.WarnInvalidHostEnvironment(cfg)

	// Build listen address
	// Per AI.md: [::] binds to all interfaces IPv4/IPv6 (dual-stack)

	// Log startup information
	log.Printf("ipgaze %s (commit: %s, built: %s)", Version, CommitID, BuildDate)
	log.Println("IPv6 support enabled - server will accept both IPv4 and IPv6 connections")

	httpListenAddr, httpsListenAddr, sslEnabled := resolveListenerAddresses(serverAddress, serverPort, cfg.Server.SSL.Enabled)

	// AI.md PART 23 step 4/5: bind every listener while still root, then drop.
	// Binding after the drop makes any port below 1024 fail with EACCES, which
	// is exactly what `--port 80` used to hit.
	var httpListener net.Listener
	if stagedStartup != nil && httpListenAddr != "" {
		httpListener = stagedStartup.listenerForAddress(httpListenAddr)
	} else if httpListenAddr != "" {
		httpListener = runtimeCfg.Listener
	}
	var listenErr error
	if httpListenAddr != "" && httpListener == nil && !schedulerRunInCLI {
		httpListener, listenErr = net.Listen("tcp", httpListenAddr)
	}
	if listenErr != nil {
		log.Printf("Failed to bind HTTP listener on %s: %v", httpListenAddr, listenErr)
		return &ExitCodeError{Code: exUnavailable, Err: fmt.Errorf("bind HTTP listener on %s: %w", httpListenAddr, listenErr)}
	}
	var httpsListener net.Listener
	if stagedStartup != nil && httpsListenAddr != "" {
		httpsListener = stagedStartup.listenerForAddress(httpsListenAddr)
	}
	if httpsListenAddr != "" && httpsListener == nil && !schedulerRunInCLI {
		httpsListener, listenErr = net.Listen("tcp", httpsListenAddr)
		if listenErr != nil {
			if httpListener != nil {
				_ = httpListener.Close()
			}
			log.Printf("Failed to bind HTTPS listener on %s: %v", httpsListenAddr, listenErr)
			return &ExitCodeError{Code: exUnavailable, Err: fmt.Errorf("bind HTTPS listener on %s: %w", httpsListenAddr, listenErr)}
		}
	}
	var httpServer *http.Server
	var httpsServer *http.Server
	var httpHub *netutil.ListenerHub
	var httpsHub *netutil.ListenerHub
	var reloadHTTPTimeouts func(*config.AppConfig) error
	var challengeListenerMu sync.Mutex
	if httpListener != nil {
		httpHub = netutil.NewListenerHub(httpListener)
	}
	if httpsListener != nil {
		httpsHub = netutil.NewListenerHub(httpsListener)
	}
	acquireChallengeListener := func(hub *netutil.ListenerHub, activeServer func() *http.Server) (net.Listener, func(), error) {
		if hub == nil {
			return nil, nil, fmt.Errorf("server listener is unavailable")
		}
		challengeListenerMu.Lock()
		if current := activeServer(); current != nil {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := current.Shutdown(shutdownCtx); err != nil {
				_ = current.Close()
			}
			cancel()
		}
		listener := hub.Switch()
		var releaseOnce sync.Once
		release := func() {
			releaseOnce.Do(func() {
				_ = listener.Close()
				hub.Switch()
				challengeListenerMu.Unlock()
				if reloadHTTPTimeouts != nil {
					currentCfg := config.Get()
					if currentCfg == nil {
						currentCfg = cfg
					}
					if err := reloadHTTPTimeouts(currentCfg); err != nil {
						log.Printf("Warning: resume server after ACME challenge: %v", err)
					}
				}
			})
		}
		return listener, release, nil
	}

	// Staged startup writes its PID after the early logger is ready and before
	// the full configuration load. Other run paths retain this fallback.
	pidFile := ""
	if stagedStartup != nil && stagedStartup.pidWritten {
		pidFile = stagedStartup.pidFile
		stagedStartup.pidWritten = false
	} else if stagedStartup == nil && shouldUsePIDFile(cfg, runtime.GOOS, paths.IsRunningInContainer()) && !schedulerRunInCLI {
		pidFile = dirs.PID
		if err := writePIDFile(pidFile); err != nil {
			if httpListener != nil {
				_ = httpListener.Close()
			}
			if httpsListener != nil {
				_ = httpsListener.Close()
			}
			return &ExitCodeError{Code: exGeneral, Err: err}
		}
	}

	// Prepare Tor while privileged, but start no child process until after the
	// privilege drop. The health task is registered once the scheduler exists.
	torVirtualPort := cfg.Server.Tor.VirtualPort
	if torVirtualPort == 0 {
		torVirtualPort = 80
	}
	torMgr := tor.NewTorManager(tor.TorServiceConfig{
		ConfigDir:                 configDir,
		DataDir:                   dataDirPath,
		ConfigTorDir:              torDirs.config,
		DataTorDir:                torDirs.data,
		SiteDirectory:             torDirs.site,
		VanityDirectory:           torDirs.vanity,
		LogDir:                    resolvedLogDir,
		Binary:                    cfg.Server.Tor.Binary,
		UseNetwork:                cfg.Server.Tor.UseNetwork,
		MaxCircuits:               cfg.Server.Tor.MaxCircuits,
		CircuitTimeout:            cfg.Server.Tor.CircuitTimeout,
		StartupTimeout:            cfg.Server.Tor.StartupTimeout,
		BootstrapTimeout:          cfg.Server.Tor.BootstrapTimeout,
		SafeLogging:               cfg.Server.Tor.SafeLogging,
		MaxStreamsPerCircuit:      cfg.Server.Tor.MaxStreamsPerCircuit,
		CloseCircuitOnStreamLimit: cfg.Server.Tor.CloseCircuitOnStreamLimit,
		BandwidthRate:             cfg.Server.Tor.BandwidthRate,
		BandwidthBurst:            cfg.Server.Tor.BandwidthBurst,
		MaxMonthlyBandwidth:       cfg.Server.Tor.MaxMonthlyBandwidth,
		NumIntroPoints:            cfg.Server.Tor.NumIntroPoints,
		VirtualPort:               torVirtualPort,
	})
	torAvailable := cfg.Server.Tor.Enabled && torMgr.IsAvailable()
	if cfg.Server.Tor.UseNetwork {
		tor.SetOutboundHTTPClient(torMgr.GetHTTPClient(true))
	}

	// Configuration and generated secret files may have been written after
	// the initial directory ownership pass. Reapply the service ownership to
	// the complete runtime tree before the privilege drop so the service user
	// can read its private 0600 files and continue writing state.
	if isElevated() && serviceUID >= 0 && serviceGID >= 0 {
		for _, d := range ownershipDirs {
			if err := chownRecursive(d, serviceUID, serviceGID); err != nil {
				removePIDFile(pidFile)
				return &ExitCodeError{Code: exNoPerm, Err: fmt.Errorf("set final ownership on %s: %w", d, err)}
			}
		}
		if err := chownDirectory(dirs.Backup, serviceUID, serviceGID); err != nil {
			log.Printf("Warning: Failed to set ownership on backup directory %s: %v", dirs.Backup, err)
		}
	}

	// Phase 8g: Drop privileges (root → ipgaze user) per AI.md PART 23. This is
	// the final root-phase action: directories, listeners, and managed children
	// are all in place. A failed drop means the process would keep running as
	// root, so it fails secure rather than continuing.
	if isElevated() {
		if err := dropPrivileges(projectName); err != nil {
			removePIDFile(pidFile)
			return &ExitCodeError{Code: exNoPerm, Err: fmt.Errorf("drop privileges to user %s: %w", projectName, err)}
		}
		log.Printf("Dropped privileges to user %s", projectName)
	}
	backupServiceUser := projectName
	if current, err := user.Current(); err == nil && strings.TrimSpace(current.Username) != "" {
		backupServiceUser = current.Username
	}
	selectedBackupDir, primaryBackupErr, backupTargetErr := backupTargets.target(backupServiceUser)
	if backupTargetErr != nil {
		log.Printf("WARN backup directories unavailable: primary=%s fallback=%s; scheduled backups will retry: %v", backupTargets.Primary, backupTargets.Fallback, backupTargetErr)
	} else {
		resolvedBackupDir = selectedBackupDir
		if primaryBackupErr != nil {
			log.Printf("WARN backup directory unavailable: primary=%s fallback=%s; using fallback", backupTargets.Primary, backupTargets.Fallback)
		} else if syncErr := backupTargets.syncFallback(backupServiceUser); syncErr != nil {
			log.Printf("WARN backup fallback sync deferred: %v", syncErr)
		}
	}
	// Initialize GeoIP manager
	geoMgr := geoip.NewGeoIPManagerAtPath(resolvePrivateDir(filepath.Join(*dataDir, "security", "geoip")))
	if err := geoMgr.Initialize(); err != nil {
		log.Printf("Warning: Failed to initialize GeoIP: %v", err)
		log.Println("Server will continue without GeoIP support")
	} else {
		log.Println("GeoIP databases loaded (4 files, ~103MB)")
	}

	// Initialize threat intelligence manager (VPN, proxy, Tor exit-node detection).
	// Files are downloaded on first run; subsequent startups load from disk.
	threatMgr := threat.NewManager(resolvePrivateDir(filepath.Join(*dataDir, "security", "threat")), nil)
	threatLookup, err := threatMgr.Initialize()
	if err != nil {
		log.Printf("Warning: threat intelligence init error (detection will be best-effort): %v", err)
	} else {
		log.Println("Threat intelligence lists loaded (VPN/proxy/Tor)")
	}

	// Open server.db per AI.md PART 10: scheduler state persists across restarts.
	// Driver is selected from config: sqlite (default) or libsql/turso (remote).
	var serverDB *db.Store
	var activeServerDB atomic.Pointer[db.Store]
	defer func() {
		if active := activeServerDB.Load(); active != nil {
			if err := active.Close(); err != nil {
				log.Printf("Warning: close server database: %v", err)
			}
		}
	}()
	var startupDatabaseErr error
	markStartupDatabaseFailure := func(err error) {
		if err == nil {
			return
		}
		if startupDatabaseErr == nil {
			startupDatabaseErr = err
		}
		if serverDB != nil {
			if closeErr := serverDB.Close(); closeErr != nil {
				log.Printf("Warning: close unavailable startup database: %v", closeErr)
			}
			serverDB = nil
		}
		activeServerDB.Store(nil)
	}
	dbDriver := cfg.Database.NormalizedDriver()
	dbCfg := cfg.Database
	if dbDriver == "libsql" {
		// Validate libsql config before attempting connection.
		if valErr := cfg.Database.ValidateLibSQL(); valErr != nil {
			log.Printf("Warning: libsql config invalid, falling back to sqlite: %v", valErr)
			dbDriver = "sqlite"
			dbCfg.Driver = "sqlite"
		}
	}
	// Delegates driver selection, connection pooling, PRAGMA setup, and schema
	// application to db.NewDB so this logic has a single implementation.
	// dirs.DB (not dataDir) is authoritative per PART 4/12: it honors the
	// independently-relocatable DATABASE_DIR env var.
	if dbConn, dbErr := db.NewDBWithEncryptionKey(&dbCfg, dirs.DB, cfg.Security.EncryptionKey); dbErr != nil {
		markStartupDatabaseFailure(fmt.Errorf("open %s database: %w", dbDriver, dbErr))
	} else {
		serverDB = dbConn
		activeServerDB.Store(dbConn)
	}
	stagedKey, stagedVersion, staged, stageErr := config.LoadStagedEncryptionKey()
	if stageErr != nil {
		markStartupDatabaseFailure(fmt.Errorf("inspect staged encryption key rotation: %w", stageErr))
	} else if staged {
		if serverDB == nil || serverDB.OfflineReadOnly() {
			markStartupDatabaseFailure(errors.New("staged encryption key rotation requires a writable database"))
		} else {
			if finishErr := finishStagedEncryptionKeyRotation(serverDB, cfg, stagedKey, stagedVersion, logMgr); finishErr != nil {
				markStartupDatabaseFailure(fmt.Errorf("resume staged encryption key rotation: %w", finishErr))
			} else {
				log.Printf("Resumed staged encryption key rotation")
			}
		}
	}
	if serverDB != nil && !serverDB.OfflineReadOnly() {
		if _, err := security.HasPreviousEncryptionKey(serverDB); err != nil {
			markStartupDatabaseFailure(fmt.Errorf("retire expired encryption key grace rows: %w", err))
		}
	}
	if serverDB != nil && !serverDB.OfflineReadOnly() {
		if err := config.ImportLegacyDatabaseSecrets(serverDB, configPath); err != nil {
			markStartupDatabaseFailure(fmt.Errorf("import legacy database secrets: %w", err))
		} else if err := security.MigrateSecurityThanks(serverDB); err != nil {
			markStartupDatabaseFailure(fmt.Errorf("migrate security acknowledgments: %w", err))
		} else {
			for _, secretName := range []security.SecretName{security.SecretInstallationSecret, security.SecretCookieSigningKey, security.SecretCSRFTokenSecret} {
				if _, secretErr := security.GetOrCreateSecret(serverDB, secretName); secretErr != nil {
					markStartupDatabaseFailure(fmt.Errorf("initialize %s: %w", secretName, secretErr))
					break
				}
			}
			if serverDB != nil {
				if recoveryErr := recoverInstallationSecretRotation(serverDB, configDir, logMgr); recoveryErr != nil {
					markStartupDatabaseFailure(fmt.Errorf("recover installation-secret rotation: %w", recoveryErr))
				}
				appName := strings.TrimSpace(cfg.Server.Branding.Title)
				if appName == "" {
					appName = projectName
				}
				if recoveryErr := recoverPGPRotation(serverDB, configDir, logMgr, cfg.Web.Security.Keyservers, appName, cfg.Web.Security.Contact); recoveryErr != nil {
					markStartupDatabaseFailure(fmt.Errorf("recover PGP rotation: %w", recoveryErr))
				}
			}
		}
		if firstStartToken != "" {
			if _, rotationErr := security.RotateSecretIfDueContext(context.Background(), serverDB, security.SecretCSRFTokenSecret, 0, time.Now()); rotationErr != nil {
				log.Printf("WARN: CSRF secret rotation after server.token generation failed: %v", rotationErr)
			}
		} else if rotated, rotationErr := security.RotateSecretIfDueContext(context.Background(), serverDB, security.SecretCSRFTokenSecret, 180*24*time.Hour, time.Now()); rotationErr != nil {
			markStartupDatabaseFailure(fmt.Errorf("check automatic secret rotation for %s: %w", security.SecretCSRFTokenSecret, rotationErr))
		} else if rotated {
			log.Printf("Automatically rotated %s", security.SecretCSRFTokenSecret)
		}
	}

	if serverDB != nil && !serverDB.OfflineReadOnly() {
		if err := syncDNSCredentialState(serverDB, cfg); err != nil {
			log.Printf("Warning: could not synchronize DNS credential state: %v", err)
		}
	}
	if err := validateStartupDNSCredentials(cfg); err != nil {
		log.Printf("ERROR: DNS-01 credential validation failed for provider %q: %v", cfg.Server.SSL.LetsEncrypt.DNSProvider, err)
	}

	// Initialize SSL manager per AI.md PART 15.
	// Shared between scheduler renewal task and HTTPS server startup.
	// sslEnabled was resolved before the listeners were bound.
	sslMgr := ssl.NewSSLManager(ssl.SSLManagerConfig{
		Enabled:       sslEnabled,
		CertPath:      filepath.Join(configDir, "ssl"),
		CertFile:      cfg.Server.SSL.Cert,
		KeyFile:       cfg.Server.SSL.Key,
		MinVersion:    cfg.Server.SSL.MinVersion,
		EncryptionKey: cfg.Security.EncryptionKey,
		HTTPChallengeListener: func() (net.Listener, func(), error) {
			return acquireChallengeListener(httpHub, func() *http.Server { return httpServer })
		},
		TLSALPNChallengeListener: func() (net.Listener, func(), error) {
			return acquireChallengeListener(httpsHub, func() *http.Server { return httpsServer })
		},
		LetsEncrypt: ssl.LetsEncryptConfig{
			Enabled:        sslEnabled && cfg.Server.SSL.LetsEncrypt.Enabled,
			Email:          cfg.Server.SSL.LetsEncrypt.Email,
			Staging:        cfg.Server.SSL.LetsEncrypt.Staging,
			Challenge:      cfg.Server.SSL.LetsEncrypt.Challenge,
			DNSProvider:    cfg.Server.SSL.LetsEncrypt.DNSProvider,
			DNSCredentials: cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values,
		},
		OnDNSCertificateIssued: func(issuedAt string) {
			dbConn := activeServerDB.Load()
			if dbConn == nil {
				log.Printf("Warning: cannot store DNS certificate issuance timestamp because server.db is unavailable")
				return
			}
			if _, err := dbConn.Exec(`INSERT INTO app_secrets (name, value, updated_at) VALUES ('dns_validated_at', ?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, issuedAt, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
				log.Printf("Warning: failed to store DNS certificate issuance timestamp: %v", err)
			}
		},
	})
	sslDomainsMu := sync.RWMutex{}
	sslDomains := resolveCertificateDomains(cfg)
	getSSLDomains := func() []string {
		sslDomainsMu.RLock()
		defer sslDomainsMu.RUnlock()
		return append([]string(nil), sslDomains...)
	}
	setSSLDomains := func(domains []string) {
		sslDomainsMu.Lock()
		sslDomains = append([]string(nil), domains...)
		sslDomainsMu.Unlock()
	}
	sslDomainReissueMu := sync.Mutex{}
	sslDomainReissuePending := false
	var sslPreviousDomains []string
	var sslDomainReissueGeneration uint64
	queueSSLDomainReissue := func(previousDomains []string) {
		sslDomainReissueMu.Lock()
		defer sslDomainReissueMu.Unlock()
		if len(sslPreviousDomains) == 0 {
			sslPreviousDomains = append([]string(nil), previousDomains...)
		}
		sslDomainReissuePending = true
		sslDomainReissueGeneration++
	}
	takeSSLDomainReissue := func() (bool, []string, uint64) {
		sslDomainReissueMu.Lock()
		defer sslDomainReissueMu.Unlock()
		if !sslDomainReissuePending {
			return false, nil, 0
		}
		sslDomainReissuePending = false
		return true, append([]string(nil), sslPreviousDomains...), sslDomainReissueGeneration
	}
	finishSSLDomainReissue := func(generation uint64, err error) {
		sslDomainReissueMu.Lock()
		defer sslDomainReissueMu.Unlock()
		if generation != sslDomainReissueGeneration {
			return
		}
		if err != nil {
			sslDomainReissuePending = true
			return
		}
		sslPreviousDomains = nil
	}

	// Initialize email manager per AI.md PART 17.
	// Build SMTPConfig from notify.email; apply env var overrides; auto-detect if no host.
	var databaseStateMu sync.Mutex
	var databaseDegradedSince time.Time
	databaseLastError := "remote database is unreachable"
	databaseStateEvents := make(chan db.DatabaseStateEvent, 16)
	emailMgr, smtpCfg := configuredEmailManager(cfg, configDir, logMgr)
	applyDatabaseState := func(event db.DatabaseStateEvent) {
		currentCfg := config.Get()
		if currentCfg == nil {
			currentCfg = cfg
		}
		message := event.Error
		for _, secret := range []string{currentCfg.Database.URL, currentCfg.Database.Token} {
			if secret != "" {
				message = strings.ReplaceAll(message, secret, "********")
			}
		}
		databaseStateMu.Lock()
		defer databaseStateMu.Unlock()
		if event.Degraded {
			if message == "" {
				message = "remote database is unreachable"
			}
			databaseDegradedSince = event.Since
			if databaseDegradedSince.IsZero() {
				databaseDegradedSince = time.Now()
			}
			databaseLastError = message
			text := "Database degraded: the remote database is unreachable (" + message + "); running from the local SQLite mirror. Fix the remote database now: writes are kept locally and synced when it returns."
			log.Printf("ERROR %s", text)
			if logMgr != nil {
				logMgr.WriteServer("ERROR", text)
				logMgr.WriteAuditEvent("", "database.degraded", "database", "error", "failure", "", map[string]any{"error": message})
			}
			if currentCfg.Notify.DatabaseError.Enabled && emailMgr != nil && emailMgr.IsEnabled() {
				sendOperatorEmail(currentCfg, emailMgr, "database_error", map[string]string{"app_name": projectName, "app_url": currentCfg.Server.BaseURL, "since": databaseDegradedSince.Format(time.RFC3339), "error": message})
			}
			return
		}
		since := databaseDegradedSince
		databaseDegradedSince = time.Time{}
		log.Printf("INFO Database connection recovered, mirror synced")
		if logMgr != nil {
			logMgr.WriteServer("INFO", "Database connection recovered, mirror synced")
			logMgr.WriteAuditEvent("", "database.recovered", "database", "info", "success", "", map[string]any{"outage_seconds": time.Since(since).Seconds(), "replayed_writes": event.ReplayedWrites, "conflicts": event.Conflicts})
		}
		if currentCfg.Notify.DatabaseError.Enabled && emailMgr != nil && emailMgr.IsEnabled() {
			sendOperatorEmail(currentCfg, emailMgr, "database_recovered", databaseRecoveredEmailVars(since, time.Now(), event.ReplayedWrites, event.Conflicts))
		}
	}
	queueDatabaseState := func(event db.DatabaseStateEvent) {
		select {
		case databaseStateEvents <- event:
		case <-ctx.Done():
		}
	}
	resetRepeatTimer := func(timer *time.Timer, delay time.Duration) {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(delay)
	}
	degradedLogRepeat := time.NewTimer(time.Hour)
	if !degradedLogRepeat.Stop() {
		<-degradedLogRepeat.C
	}
	degradedEmailRepeat := time.NewTimer(time.Hour)
	if !degradedEmailRepeat.Stop() {
		<-degradedEmailRepeat.C
	}
	var degradedLogC, degradedEmailC <-chan time.Time
	writeDegradedRepeat := func() {
		databaseStateMu.Lock()
		text := "Database degraded: the remote database is unreachable (" + databaseLastError + "); running from the local SQLite mirror. Fix the remote database now: writes are kept locally and synced when it returns."
		databaseStateMu.Unlock()
		log.Printf("ERROR %s", text)
		if logMgr != nil {
			logMgr.WriteServer("ERROR", text)
		}
	}
	sendDegradedRepeat := func() {
		currentCfg := config.Get()
		if currentCfg == nil {
			currentCfg = cfg
		}
		databaseStateMu.Lock()
		since := databaseDegradedSince
		message := databaseLastError
		databaseStateMu.Unlock()
		if currentCfg.Notify.DatabaseError.Enabled && emailMgr != nil && emailMgr.IsEnabled() {
			sendOperatorEmail(currentCfg, emailMgr, "database_error", map[string]string{"app_name": projectName, "app_url": currentCfg.Server.BaseURL, "since": since.Format(time.RFC3339), "error": message})
		}
	}
	go func() {
		for {
			select {
			case event := <-databaseStateEvents:
				applyDatabaseState(event)
				if event.Degraded {
					resetRepeatTimer(degradedLogRepeat, 15*time.Minute)
					degradedLogC = degradedLogRepeat.C
					currentCfg := config.Get()
					if currentCfg == nil {
						currentCfg = cfg
					}
					repeat, err := time.ParseDuration(currentCfg.Notify.DatabaseError.Repeat)
					if err != nil || repeat <= 0 {
						repeat = 24 * time.Hour
					}
					resetRepeatTimer(degradedEmailRepeat, repeat)
					degradedEmailC = degradedEmailRepeat.C
				} else {
					degradedLogRepeat.Stop()
					degradedEmailRepeat.Stop()
					degradedLogC = nil
					degradedEmailC = nil
				}
			case <-degradedLogC:
				if dbConn := activeServerDB.Load(); dbConn != nil && dbConn.HasRemoteMirror() && dbConn.DatabaseFallback() {
					writeDegradedRepeat()
					resetRepeatTimer(degradedLogRepeat, 15*time.Minute)
					degradedLogC = degradedLogRepeat.C
				} else {
					degradedLogC = nil
				}
			case <-degradedEmailC:
				if dbConn := activeServerDB.Load(); dbConn != nil && dbConn.HasRemoteMirror() && dbConn.DatabaseFallback() {
					sendDegradedRepeat()
					currentCfg := config.Get()
					if currentCfg == nil {
						currentCfg = cfg
					}
					repeat, err := time.ParseDuration(currentCfg.Notify.DatabaseError.Repeat)
					if err != nil || repeat <= 0 {
						repeat = 24 * time.Hour
					}
					resetRepeatTimer(degradedEmailRepeat, repeat)
					degradedEmailC = degradedEmailRepeat.C
				} else {
					degradedEmailC = nil
				}
			case <-ctx.Done():
				degradedLogRepeat.Stop()
				degradedEmailRepeat.Stop()
				return
			}
		}
	}()
	if serverDB != nil {
		serverDB.SetDatabaseStateHandler(queueDatabaseState)
	}
	if runtime.GOOS == "windows" && svc.IsRunningAsService() {
		if rollback, rollbackErr := updater.ReadWindowsServiceRollbackMarker(dataDirPath); rollbackErr != nil {
			log.Printf("Warning: could not consume Windows update rollback notification: %v", rollbackErr)
		} else if rollback != nil {
			notifyUpdateRollback(rollback, cfg, emailMgr)
			if ackErr := updater.RemoveWindowsServiceRollbackMarker(dataDirPath, rollback.AttemptedVersion); ackErr != nil {
				log.Printf("Warning: could not remove attempted Windows update rollback notification: %v", ackErr)
			}
		}
	} else if rollback, rollbackErr := updater.TakeUpdateRollback(dataDirPath); rollbackErr != nil {
		log.Printf("Warning: could not read update rollback result: %v", rollbackErr)
	} else if rollback != nil {
		reportUpdateRollback(rollback, cfg, emailMgr, logMgr)
	}
	if installedUpdate, takeErr := updater.TakeInstalledUpdate(dataDirPath); takeErr != nil {
		log.Printf("Warning: could not read installed update notification: %v", takeErr)
	} else if installedUpdate != nil {
		reportInstalledUpdate(installedUpdate, cfg, emailMgr, logMgr)
	}
	if startupUpdateErr != nil && emailMgr != nil && emailMgr.IsEnabled() && cfg.Notify.Email.Events.UpdateFailed {
		sendOperatorEmail(cfg, emailMgr, "update_failed", updateFailureEmailVars(startupUpdateVersion, startupUpdateErr))
	}
	var updateRestartRequested atomic.Bool
	var gracefulShutdownRequested atomic.Bool
	restartRequests := make(chan struct{}, 1)
	// Initialize the built-in scheduler (AI.md PART 18: always-running, persistent state, catch-up).
	// Uses Go's standard-library ticker per AI.md PART 18.
	var blLookup *blocklist.Lookup
	var appCache cache.Cache
	var cveMgr *cve.CVEManager
	var trivyMgr *trivy.Manager
	var srv *server.Server
	var sched *scheduler.Scheduler
	var schedulerErr error
	cveMgr = cve.NewCVEManager(resolvePrivateDir(filepath.Join(*dataDir, "security", "cve")), cfg.Data.CVE.Source)
	cveMgr.SetAPIKey(cfg.Data.CVE.APIKey)
	trivyMgr = trivy.NewManager(resolvePrivateDir(filepath.Join(*dataDir, "security", "trivy")), cfg.Data.Trivy.Source, cfg.Data.Trivy.Enabled)
	sched, schedulerErr = newApplicationScheduler(serverDB, cfg.Scheduler)
	if schedulerErr != nil {
		log.Printf("Warning: Failed to initialize scheduler: %v", schedulerErr)
	} else if sched != nil {
		// AI.md PART 17/18: notify on any scheduled task failure.
		sched.OnSuccess = func(task *scheduler.Task) {
			resetScheduledTaskEmail(task.ID)
			resetDatasetUpdateFailureCount(task.ID)
		}
		sched.OnFailure = func(task *scheduler.Task, taskErr error) {
			writeSchedulerTaskFailureAudit(logMgr, task, taskErr)
			// AI.md PART 17: scheduler_error is suppressed when backup_failed
			// or ssl_renewal_failed already emailed for this same execution.
			alreadyNotified := consumeCriticalTaskEmail(task.ID)
			if !recordDatasetUpdateFailure(task.ID) {
				return
			}
			if emailMgr == nil || !emailMgr.IsEnabled() || !cfg.Notify.Email.Events.SchedulerError {
				return
			}
			if alreadyNotified {
				log.Printf("scheduler: %s failed — scheduler_error suppressed, a critical event email already went out", task.ID)
				return
			}
			// AI.md PART 17 requires {next_run} in the scheduler_error body so
			// the operator knows when the task retries without opening the UI.
			nextRun := "unknown"
			if state, ok := sched.Status()[task.ID]; ok && state.NextRun != nil {
				nextRun = state.NextRun.Format(time.RFC3339)
			}
			notifyScheduledTaskEmail(task.ID, func() bool {
				return sendOperatorEmail(cfg, emailMgr, "scheduler_error", map[string]string{
					"app_name":  projectName,
					"app_url":   applicationURL(cfg),
					"fqdn":      applicationFQDN(cfg),
					"task":      task.Name,
					"task_name": task.Name,
					"error":     taskErr.Error(),
					"next_run":  nextRun,
					"time":      time.Now().Format(time.RFC3339),
				})
			})
		}

		// geoip_update: weekly Sunday 03:00 (configurable via scheduler.geoip_update)
		if err := sched.AddTask(&scheduler.Task{
			ID:          "geoip_update",
			Name:        "GeoIP Database Update",
			Schedule:    scheduleFor("0 3 * * 0", cfg.Scheduler.GeoIPUpdate),
			Enabled:     enabledFor(true, cfg.Scheduler.GeoIPUpdate),
			Skippable:   true,
			Timeout:     taskTimeout("geoip_update", cfg.Scheduler.GeoIPUpdate),
			RetryOnFail: retryEnabled(true, cfg.Scheduler.GeoIPUpdate),
			RetryDelay:  retryDelay(time.Hour, cfg.Scheduler.GeoIPUpdate),
			Fn: func(ctx context.Context) error {
				log.Println("DEBUG scheduler: running geoip_update")
				err := geoMgr.UpdateContext(ctx)
				if err == nil {
					if srv != nil {
						srv.InvalidateIPLookupCache()
					}
					warmDerivedCache(ctx, appCache, blLookup, geoMgr)
				}
				if srv != nil && srv.HealthHandler != nil {
					srv.HealthHandler.RefreshHealthChecks()
				}
				return err
			},
		}); err != nil {
			log.Printf("Warning: Failed to add geoip_update task: %v", err)
		}
		sslFailureVars := map[string]string{
			"app_name":   projectName,
			"app_url":    applicationURL(cfg),
			"next_retry": "24h",
		}
		if err := sched.AddTask(&scheduler.Task{
			ID:          "ssl_renewal",
			Name:        "SSL Certificate Renewal",
			Schedule:    scheduleFor("0 3 * * *", cfg.Scheduler.SSLRenewal),
			Enabled:     true,
			Timeout:     taskTimeout("ssl_renewal", cfg.Scheduler.SSLRenewal),
			RetryOnFail: retryEnabled(false, cfg.Scheduler.SSLRenewal),
			RetryDelay:  retryDelay(5*time.Minute, cfg.Scheduler.SSLRenewal),
			OnFailure: func(taskErr error) {
				if emailMgr == nil || !emailMgr.IsEnabled() || !cfg.Notify.Email.Events.SSLRenewalFailed {
					return
				}
				vars := make(map[string]string, len(sslFailureVars)+1)
				for key, value := range sslFailureVars {
					vars[key] = value
				}
				vars["error"] = taskErr.Error()
				notifyCriticalTaskEmail("ssl_renewal", func() bool {
					return notifyScheduledTaskEmail("ssl_renewal", func() bool {
						return sendOperatorEmail(cfg, emailMgr, "ssl_renewal_failed", vars)
					})
				})
			},
			Fn: func(ctx context.Context) error {
				domains := getSSLDomains()
				if len(domains) == 0 {
					return nil
				}
				log.Println("DEBUG scheduler: running ssl_renewal")
				_, preNotAfter, preOK := sslMgr.CertExpiry(domains)
				preDaysLeft := 0
				if preOK {
					preDaysLeft = int(time.Until(preNotAfter).Hours() / 24)
					if preDaysLeft == 30 || preDaysLeft == 14 {
						log.Printf("WARN SSL certificate expiring: domain=%s expires_in=%d expiry_date=%s", domains[0], preDaysLeft, preNotAfter.Format("2006-01-02"))
					}
					if isSSLCertificateUrgentWarningDay(preDaysLeft) {
						log.Printf("WARN SSL certificate expiring: domain=%s expires_in=%d expiry_date=%s", domains[0], preDaysLeft, preNotAfter.Format("2006-01-02"))
					}
				}
				wasExpiring := preOK && preDaysLeft <= 30
				var renewErr error
				if reissue, previousDomains, generation := takeSSLDomainReissue(); reissue {
					domains = getSSLDomains()
					renewErr = sslMgr.IssueCertificateContext(ctx, previousDomains, domains)
					finishSSLDomainReissue(generation, renewErr)
				} else {
					renewErr = sslMgr.RenewIfExpiringContext(ctx, domains, 30)
				}
				if renewErr != nil {
					certificateDomain := domains[0]
					expiresIn, expiryDate := "unknown", "unknown"
					if preOK {
						expiresIn = fmt.Sprintf("%d", int(time.Until(preNotAfter).Hours()/24))
						expiryDate = preNotAfter.Format("2006-01-02")
					}
					sslFailureVars["certificate_domain"] = certificateDomain
					sslFailureVars["expires_in"] = expiresIn
					sslFailureVars["expiry_date"] = expiryDate
				}
				// AI.md PART 17: only report an expiry-state notification when the
				// cert was actually within the renewal threshold this run —
				// otherwise RenewIfExpiring was a no-op and there's nothing to
				// report. ssl_expiring fires when it's still within the threshold
				// after the attempt (no renewal happened); ssl_renewed fires when
				// it now expires further out (a renewal actually took place).
				if wasExpiring && renewErr == nil {
					if certificateDomain, notAfter, ok := sslMgr.CertExpiry(domains); ok {
						daysLeft := int(time.Until(notAfter).Hours() / 24)
						renewed := notAfter.After(preNotAfter.Add(24 * time.Hour))
						if renewed {
							log.Printf("INFO SSL certificate renewed: domain=%s valid_until=%s", certificateDomain, notAfter.Format("2006-01-02"))
						}
						vars := map[string]string{
							"app_name":           projectName,
							"app_url":            applicationURL(cfg),
							"certificate_domain": certificateDomain,
							"expires_in":         fmt.Sprintf("%d", daysLeft),
							"expiry_date":        notAfter.Format("2006-01-02"),
							"valid_until":        notAfter.Format("2006-01-02"),
						}
						if isSSLCertificateUrgentWarningDay(daysLeft) {
							if cfg.Notify.Email.Events.SSLExpiring {
								sendOperatorEmail(cfg, emailMgr, "ssl_expiring", vars)
							}
						}
						sendSSLRenewedNotification(cfg, renewed, emailMgr != nil && emailMgr.IsEnabled(), vars, func(template string, data map[string]string) bool {
							return sendOperatorEmail(cfg, emailMgr, template, data)
						})
					}
				}
				return renewErr
			},
		}); err != nil {
			log.Printf("Warning: Failed to add ssl_renewal task: %v", err)
		}

		// blocklist_update: daily 04:00 (configurable)
		updateBlocklists := func(ctx context.Context, force bool) error {
			currentCfg := config.Get()
			blDir := resolvePrivateDir(filepath.Join(*dataDir, "security", "blocklists"))
			var err error
			if currentCfg.Security.Blocklists.Enabled {
				blMgr := blocklist.NewBlocklistManager(blDir, configuredBlocklistSources(currentCfg))
				err = blMgr.UpdateContext(ctx, force)
			}
			if blLookup != nil {
				loadErr := blLookup.LoadDirWithConfig(blDir, configuredBlocklistTypes(currentCfg), configuredBlocklistFormats(currentCfg))
				if err == nil {
					err = loadErr
				}
				if loadErr == nil {
					warmDerivedCache(ctx, appCache, blLookup, geoMgr)
				}
			}
			if srv != nil && srv.HealthHandler != nil {
				srv.HealthHandler.RefreshHealthChecks()
			}
			return err
		}
		if err := sched.AddTask(&scheduler.Task{
			ID:          "blocklist_update",
			Name:        "IP Blocklist Update",
			Schedule:    scheduleFor("0 4 * * *", cfg.Scheduler.BlocklistUpdate),
			Enabled:     enabledFor(true, cfg.Scheduler.BlocklistUpdate),
			RetryOnFail: retryEnabled(true, cfg.Scheduler.BlocklistUpdate),
			RetryDelay:  retryDelay(time.Hour, cfg.Scheduler.BlocklistUpdate),
			Timeout:     taskTimeout("blocklist_update", cfg.Scheduler.BlocklistUpdate),
			Skippable:   true,
			Fn: func(ctx context.Context) error {
				log.Println("DEBUG scheduler: running blocklist_update")
				return updateBlocklists(ctx, false)
			},
			ManualFn: func(ctx context.Context) error {
				log.Println("DEBUG scheduler: manually forcing blocklist_update")
				return updateBlocklists(ctx, true)
			},
		}); err != nil {
			log.Printf("Warning: Failed to add blocklist_update task: %v", err)
		}

		if err := sched.AddTask(&scheduler.Task{
			ID:          "security_cleanup",
			Name:        "Security Data Cleanup",
			Schedule:    scheduleFor("30 3 * * *", cfg.Scheduler.SecurityCleanup),
			Enabled:     true,
			Timeout:     taskTimeout("security_cleanup", cfg.Scheduler.SecurityCleanup),
			RetryOnFail: retryEnabled(false, cfg.Scheduler.SecurityCleanup),
			RetryDelay:  retryDelay(5*time.Minute, cfg.Scheduler.SecurityCleanup),
			Fn: func(ctx context.Context) error {
				currentCfg := config.Get()
				if currentCfg == nil {
					currentCfg = cfg
				}
				return cleanupSecurityData(ctx, activeServerDB.Load(), configDir, currentCfg.Security.Reports.RetentionDays, currentCfg, time.Now())
			},
		}); err != nil {
			log.Printf("Warning: Failed to add security_cleanup task: %v", err)
		}

		if err := sched.AddTask(&scheduler.Task{
			ID:          "cookie_key_rotation",
			Name:        "Cookie Signing Key Rotation",
			Schedule:    scheduleFor("20 3 * * *", cfg.Scheduler.CookieKeyRotation),
			Enabled:     true,
			Timeout:     taskTimeout("cookie_key_rotation", cfg.Scheduler.CookieKeyRotation),
			RetryOnFail: false,
			RetryDelay:  retryDelay(5*time.Minute, cfg.Scheduler.CookieKeyRotation),
			Fn: func(ctx context.Context) error {
				currentDB := activeServerDB.Load()
				rotated, err := security.RotateSecretIfDueContext(ctx, currentDB, security.SecretCookieSigningKey, 90*24*time.Hour, time.Now())
				if err != nil {
					return err
				}
				if rotated && logMgr != nil {
					logMgr.WriteAudit(applog.AuditEvent{
						Event:    "security.cookie_signing_key_rotated",
						Source:   "scheduler",
						Category: "security",
						Severity: "info",
						Actor:    applog.AuditActor{Type: "system"},
						Details:  map[string]any{"recovered": false},
						Result:   "success",
						Reason:   "scheduled 90-day rotation",
					})
				}
				if _, err := security.RotateSecretIfDueContext(ctx, currentDB, security.SecretCSRFTokenSecret, 180*24*time.Hour, time.Now()); err != nil {
					return err
				}
				return nil
			},
		}); err != nil {
			log.Printf("Warning: Failed to add cookie_key_rotation task: %v", err)
		}

		// threat_update: daily 04:30 — VPN/proxy/Tor exit-node list refresh
		if err := sched.AddTask(&scheduler.Task{
			ID:          "threat_update",
			Name:        "Threat Intelligence Update",
			Schedule:    scheduleFor("30 4 * * *", cfg.Scheduler.ThreatUpdate),
			Enabled:     enabledFor(true, cfg.Scheduler.ThreatUpdate),
			Skippable:   true,
			Timeout:     taskTimeout("threat_update", cfg.Scheduler.ThreatUpdate),
			RetryOnFail: retryEnabled(false, cfg.Scheduler.ThreatUpdate),
			RetryDelay:  retryDelay(5*time.Minute, cfg.Scheduler.ThreatUpdate),
			Fn: func(ctx context.Context) error {
				log.Println("DEBUG scheduler: running threat_update")
				return runDatasetUpdateWithRefresh(ctx,
					func(updateCtx context.Context) error { return threatMgr.UpdateContext(updateCtx, threatLookup) },
					func() {
						if srv != nil {
							srv.InvalidateIPLookupCache()
						}
					},
					func() {
						if srv != nil && srv.HealthHandler != nil {
							srv.HealthHandler.RefreshHealthChecks()
						}
					},
				)
			},
		}); err != nil {
			log.Printf("Warning: Failed to add threat_update task: %v", err)
		}

		// cve_update: daily 05:00 (configurable)
		if err := sched.AddTask(&scheduler.Task{
			ID:          "cve_update",
			Name:        "CVE Database Update",
			Schedule:    scheduleFor("0 5 * * *", cfg.Scheduler.CVEUpdate),
			Enabled:     enabledFor(true, cfg.Scheduler.CVEUpdate),
			RetryOnFail: retryEnabled(true, cfg.Scheduler.CVEUpdate),
			RetryDelay:  retryDelay(5*time.Minute, cfg.Scheduler.CVEUpdate),
			Timeout:     taskTimeout("cve_update", cfg.Scheduler.CVEUpdate),
			Skippable:   true,
			Fn: func(ctx context.Context) error {
				log.Println("DEBUG scheduler: running cve_update")
				err := cveMgr.UpdateContext(ctx)
				if cfg.Data.Trivy.Enabled {
					err = errors.Join(err, trivyMgr.UpdateContext(ctx))
				}
				if srv != nil && srv.HealthHandler != nil {
					srv.HealthHandler.RefreshHealthChecks()
				}
				return err
			},
		}); err != nil {
			log.Printf("Warning: Failed to add cve_update task: %v", err)
		}

		// update_check: daily 06:00 — check for newer version (configurable)
		// Per AI.md PART 18 / PART 22: notify-only unless update.auto_install is true.
		if err := sched.AddTask(&scheduler.Task{
			ID:          "update_check",
			Name:        "Update Check",
			Schedule:    scheduleFor("0 6 * * *", cfg.Scheduler.UpdateCheck),
			Enabled:     enabledFor(true, cfg.Scheduler.UpdateCheck),
			Skippable:   true,
			Timeout:     taskTimeout("update_check", cfg.Scheduler.UpdateCheck),
			RetryOnFail: retryEnabled(false, cfg.Scheduler.UpdateCheck),
			RetryDelay:  retryDelay(5*time.Minute, cfg.Scheduler.UpdateCheck),
			Fn: func(ctx context.Context) error {
				log.Println("DEBUG scheduler: running update_check")
				updateNotifiedPath := filepath.Join(dataDirPath, "update_notified_version")
				branch := cfg.Update.Branch
				if branch == "" {
					branch = "stable"
				}
				release, err := updater.CheckForScheduledUpdate(ctx, Version, branch, buildEpoch(), cfg.Update.DeferDays)
				if err != nil {
					return fmt.Errorf("update_check: %w", err)
				}
				checkedVersion := Version
				available := release != nil
				if release != nil {
					checkedVersion = strings.TrimPrefix(release.TagName, "v")
				}
				if stateErr := persistUpdateCheckState(ctx, serverDB, branch, Version, checkedVersion, available); stateErr != nil {
					return fmt.Errorf("update_check: persist successful check: %w", stateErr)
				}
				if release == nil {
					log.Println("DEBUG scheduler: update_check — already up to date")
					return nil
				}
				latestVersion := strings.TrimPrefix(release.TagName, "v")
				failedVersionPath := filepath.Join(dataDirPath, "update_failed_version")
				// update_available is a state-change event, not a per-run report.
				// The last notified version is persisted so a pending update
				// does not re-notify on every daily run until it is installed.
				alreadyNotified := readUpdateNotifiedVersion(updateNotifiedPath) == latestVersion
				if !alreadyNotified {
					// AI.md PART 17 lists "Update available" at WARN, not INFO.
					log.Printf("WARN scheduler: update_check — update available: %s -> %s", Version, latestVersion)
				}
				// Per AI.md PART 22 (29592/29597): auto_install:false fires the
				// update_available event; the email is off by default and gated
				// by notify.email.events_update_available.
				if !alreadyNotified && emailMgr != nil && emailMgr.IsEnabled() && cfg.Notify.Email.Events.UpdateAvailable {
					sendOperatorEmail(cfg, emailMgr, "update_available", map[string]string{
						"app_name":        projectName,
						"app_url":         cfg.Server.BaseURL,
						"current_version": Version,
						"new_version":     latestVersion,
						"channel":         branch,
						"command":         projectName + " --update yes",
					})
				}
				if !alreadyNotified {
					writeUpdateNotifiedVersion(updateNotifiedPath, latestVersion)
				}
				if cfg.Update.AutoInstall {
					if readUpdateNotifiedVersion(failedVersionPath) == latestVersion {
						log.Printf("scheduler: update_check — %s previously failed; waiting for a newer release", latestVersion)
						return nil
					}
					if !paths.StartedElevated() || runtime.GOOS == "windows" && svc.IsRunningAsService() {
						if logMgr != nil {
							logMgr.WriteAuditEvent("", "update.install_skipped", "update", "warn", "success", "", map[string]any{"reason": "not_elevated", "version": latestVersion})
						}
						log.Printf("scheduler: update_check — auto-install skipped; install manually with %q", projectName+" --update yes")
						return nil
					}
					log.Printf("scheduler: update_check — staging update %s", latestVersion)
					stagedVersion, stageErr := updater.StageUpdate(ctx, release, dataDirPath, cfg.Cache.Dir)
					if stageErr != nil {
						if errors.Is(stageErr, updater.ErrUpdatePending) {
							log.Printf("scheduler: update_check — %s remains pending until readiness finalizes", latestVersion)
							return nil
						}
						writeUpdateNotifiedVersion(failedVersionPath, latestVersion)
						if logMgr != nil {
							logMgr.WriteAuditEvent("", "update.failed", "update", "error", "failure", "", map[string]any{"version": latestVersion, "error": stageErr.Error()})
						}
						if emailMgr != nil && emailMgr.IsEnabled() && cfg.Notify.Email.Events.UpdateFailed {
							sendOperatorEmail(cfg, emailMgr, "update_failed", updateFailureEmailVars(latestVersion, stageErr))
						}
						return fmt.Errorf("update staging failed: %w", stageErr)
					}
					if logMgr != nil {
						logMgr.WriteAuditEvent("", "update.staged", "update", "info", "success", "", map[string]any{"version": stagedVersion})
					}
					if emailMgr != nil && emailMgr.IsEnabled() && cfg.Notify.Email.Events.UpdateStaged {
						sendOperatorEmail(cfg, emailMgr, "update_staged", map[string]string{
							"app_name": projectName, "app_url": cfg.Server.BaseURL,
							"current_version": Version, "new_version": stagedVersion, "channel": branch,
						})
					}
					_ = os.Remove(failedVersionPath)
					manager := svc.DetectServiceManager()
					if !svc.IsRunningAsService() || manager == svc.ServiceOpenRC || manager == svc.ServiceSysVinit || manager == svc.ServiceBSDRC || manager == svc.ServiceContainer || manager == svc.ServiceUnknown {
						log.Printf("Update staged: restart to apply version %s", stagedVersion)
						return nil
					}
					updateRestartRequested.Store(true)
					select {
					case restartRequests <- struct{}{}:
					default:
					}
				}
				return nil
			},
		}); err != nil {
			log.Printf("Warning: Failed to add update_check task: %v", err)
		}

		// log_rotation: daily 00:00 — hand off to the log manager, which owns the
		// open file descriptors. Rotating behind its back (renaming or removing
		// the files directly) leaves every writer pointed at an unlinked inode.
		if err := sched.AddTask(&scheduler.Task{
			ID:          "log_rotation",
			Name:        "Log Rotation",
			Schedule:    scheduleFor("0 0 * * *", cfg.Scheduler.LogRotation),
			Timezone:    "UTC",
			Enabled:     true,
			Timeout:     taskTimeout("log_rotation", cfg.Scheduler.LogRotation),
			RetryOnFail: retryEnabled(false, cfg.Scheduler.LogRotation),
			RetryDelay:  retryDelay(5*time.Minute, cfg.Scheduler.LogRotation),
			Fn: func(ctx context.Context) error {
				log.Println("DEBUG scheduler: running log_rotation")
				return logMgr.Rotate()
			},
		}); err != nil {
			log.Printf("Warning: Failed to add log_rotation task: %v", err)
		}

		// backup_daily: daily 02:00 (configurable)
		if err := sched.AddTask(&scheduler.Task{
			ID:          "backup_daily",
			Name:        "Daily Backup",
			Schedule:    scheduleFor("0 2 * * *", cfg.Scheduler.BackupDaily),
			Enabled:     enabledFor(true, cfg.Scheduler.BackupDaily),
			Skippable:   true,
			Timeout:     taskTimeout("backup_daily", cfg.Scheduler.BackupDaily),
			RetryOnFail: retryEnabled(false, cfg.Scheduler.BackupDaily),
			RetryDelay:  retryDelay(5*time.Minute, cfg.Scheduler.BackupDaily),
			OnFailure: func(taskErr error) {
				currentCfg := config.Get()
				if currentCfg == nil {
					currentCfg = cfg
				}
				notifyCriticalTaskEmail("backup_daily", func() bool {
					return notifyScheduledTaskEmail("backup_daily", func() bool {
						return notifyBackupFailed(currentCfg, emailMgr, projectName, taskErr)
					})
				})
			},
			Fn: func(ctx context.Context) error {
				log.Println("INFO backup started: task=backup_daily")
				currentCfg := config.Get()
				if currentCfg == nil {
					currentCfg = cfg
				}

				// AI.md PART 21: scheduled backups skip (with an audit log
				// warning) when compliance mode blocks the encryption
				// password source rather than failing the scheduler run.
				backupPassword, pwErr := resolveBackupEncryptionPassword(currentCfg, false)
				if pwErr != nil {
					log.Printf("scheduler: backup_daily skipped: %v", pwErr)
					if logMgr != nil {
						if errors.Is(pwErr, config.ErrBackupPasswordUnreadable) {
							logMgr.WriteAuditEvent("", "backup.password_unreadable", "backup", "error", "failure", "", map[string]any{
								"reason": "configured backup password cannot be decrypted",
							})
						} else {
							logMgr.WriteAuditEvent("", "backup.skipped_compliance", "backup", "warn", "failure", "", map[string]any{
								"reason": pwErr.Error(),
							})
						}
					}
					return nil
				}

				backupDir, primaryErr, targetErr := backupTargets.target(backupServiceUser)
				if targetErr != nil {
					err := fmt.Errorf("backup directories unavailable: primary=%s fallback=%s: %w", backupTargets.Primary, backupTargets.Fallback, targetErr)
					return backupDailyFailure(logMgr, err)
				}
				if primaryErr != nil {
					log.Printf("WARN backup directory unavailable: primary=%s fallback=%s; using fallback", backupTargets.Primary, backupTargets.Fallback)
				} else if syncErr := backupTargets.syncFallback(backupServiceUser); syncErr != nil {
					log.Printf("WARN backup fallback sync deferred: %v", syncErr)
				}
				if err := os.MkdirAll(backupDir, backupDirectoryMode(paths.StartedElevated())); err != nil {
					probeErr := backupDirectoryDiagnostic(backupDir, backupServiceUser, nil, err)
					return backupDailyFailure(logMgr, probeErr)
				}
				if err := checkBackupDirectoryWritable(backupDir, backupServiceUser); err != nil {
					return backupDailyFailure(logMgr, err)
				}
				if err := removeUnverifiedBackupArtifacts(backupDir); err != nil {
					return backupDailyFailure(logMgr, fmt.Errorf("remove unverified artifacts: %w", err))
				}
				// AI.md PART 21 Backup Creation Flow step 2: check free disk
				// space before creating the backup; skip (with audit log) if
				// usage exceeds threshold or there isn't room for the backup.
				if skip, reason := backupDiskSpaceExceeded(backupDir, currentCfg.Server.Maintenance.Cleanup.DiskThreshold, logMgr); skip {
					log.Printf("scheduler: backup_daily skipped: %s", reason)
					return nil
				}

				t0 := time.Now().UTC()
				snapshotFiles, snapshotErr := prepareScheduledBackupSnapshot(currentCfg, configDir, *dataDir, dirs.DB, false, false)
				if snapshotErr != nil {
					return backupDailyFailure(logMgr, fmt.Errorf("capture snapshot: %w", snapshotErr))
				}
				ts := t0.Format("2006-01-02")
				backupFile := filepath.Join(backupDir, fmt.Sprintf("ipgaze_backup_%s.tar.gz", ts))
				if err := preserveExistingDailyFull(backupFile, t0); err != nil {
					return backupDailyFailure(logMgr, fmt.Errorf("preserve existing full: %w", err))
				}
				// AI.md PART 21 requires the daily cumulative incremental to be
				// captured against the previous full before today's new full.
				fulls, listErr := listFullBackups(backupDir)
				if listErr != nil {
					return backupDailyFailure(logMgr, fmt.Errorf("list full backups: %w", listErr))
				}
				dailyFile := filepath.Join(backupDir, "ipgaze-daily.tar.gz")
				dailyFinalFile := dailyFile
				if backupPassword != "" {
					dailyFinalFile += ".enc"
				}
				previousDaily, previousDailyErr := os.ReadFile(dailyFinalFile)
				previousDailyExists := previousDailyErr == nil
				if previousDailyErr != nil && !os.IsNotExist(previousDailyErr) {
					return backupDailyFailure(logMgr, fmt.Errorf("read existing incremental: %w", previousDailyErr))
				}
				dailyLayout := backupArchiveLayout{configDir: configDir, dataDir: *dataDir, dbDir: dirs.DB, cacheDir: currentCfg.Cache.Dir, cacheDBPath: configuredCacheDBPath(currentCfg, dirs.DB), sourceDriver: currentCfg.Database.NormalizedDriver()}
				baseCompatible := false
				baseReason := ""
				if len(fulls) > 0 {
					baseCompatible, baseReason = inspectBackupBaseForIncremental(fulls[0].path, backupPassword, dailyLayout)
				}
				pairErr := runDailyBackupPair(
					func() error {
						if len(fulls) == 0 {
							return nil
						}
						if !baseCompatible {
							switch baseReason {
							case "password_changed":
								log.Printf("INFO backup_daily: backup password changed; skipped daily incremental and will create a new full")
							case "corrupt_base":
								log.Printf("WARN backup_daily: latest full %s has a malformed or corrupt base; skipped daily incremental and will create a new full", fulls[0].name)
							default:
								log.Printf("scheduler: backup_daily incremental skipped: latest full %s is not compatible with the incremental format", fulls[0].name)
							}
							return nil
						}
						if err := maintenanceBackupAtWithSnapshot(currentCfg, configDir, *dataDir, dirs.DB, dailyFile, false, false, false, t0, fulls[0].path, snapshotFiles, logMgr, false); err != nil {
							return err
						}
						if logMgr != nil {
							logMgr.WriteAuditEvent("", "backup.daily_updated", "backup", "info", "success", "", map[string]any{
								"filename": filepath.Base(dailyFile),
								"since":    fulls[0].name,
							})
						}
						return nil
					},
					func() error {
						if err := maintenanceBackupAtWithSnapshot(currentCfg, configDir, *dataDir, dirs.DB, backupFile, false, false, false, t0, "", snapshotFiles, logMgr, false); err != nil {
							return err
						}
						return backupTargets.recordSuccess(backupDir)
					},
					func() error {
						return restoreBackupFile(dailyFinalFile, previousDaily, previousDailyExists)
					},
					func() {
						applyBackupRetention(backupDir, currentCfg.Backup.Retention, logMgr, backupPassword)
					},
				)
				if pairErr != nil {
					return backupDailyFailure(logMgr, pairErr)
				}
				log.Printf("INFO backup complete: task=backup_daily filename=%s", filepath.Base(backupFile))
				notifyBackupComplete(currentCfg, emailMgr, projectName, backupFile)
				return nil
			},
		}); err != nil {
			log.Printf("Warning: Failed to add backup_daily task: %v", err)
		}

		// backup_hourly: every hour — disabled by default (configurable)
		if err := sched.AddTask(&scheduler.Task{
			ID:          "backup_hourly",
			Name:        "Hourly Backup",
			Schedule:    scheduleFor("@hourly", cfg.Scheduler.BackupHourly),
			Enabled:     enabledFor(false, cfg.Scheduler.BackupHourly),
			Skippable:   true,
			Timeout:     taskTimeout("backup_hourly", cfg.Scheduler.BackupHourly),
			RetryOnFail: retryEnabled(false, cfg.Scheduler.BackupHourly),
			RetryDelay:  retryDelay(5*time.Minute, cfg.Scheduler.BackupHourly),
			OnFailure: func(taskErr error) {
				currentCfg := config.Get()
				if currentCfg == nil {
					currentCfg = cfg
				}
				notifyCriticalTaskEmail("backup_hourly", func() bool {
					return notifyScheduledTaskEmail("backup_hourly", func() bool {
						return notifyBackupFailed(currentCfg, emailMgr, projectName, taskErr)
					})
				})
			},
			Fn: func(ctx context.Context) error {
				log.Println("INFO backup started: task=backup_hourly")
				currentCfg := config.Get()
				if currentCfg == nil {
					currentCfg = cfg
				}

				backupPassword, pwErr := resolveBackupEncryptionPassword(currentCfg, false)
				if pwErr != nil {
					log.Printf("scheduler: backup_hourly skipped: %v", pwErr)
					if logMgr != nil {
						if errors.Is(pwErr, config.ErrBackupPasswordUnreadable) {
							logMgr.WriteAuditEvent("", "backup.password_unreadable", "backup", "error", "failure", "", map[string]any{
								"reason": "configured backup password cannot be decrypted",
							})
						} else {
							logMgr.WriteAuditEvent("", "backup.skipped_compliance", "backup", "warn", "failure", "", map[string]any{
								"reason": pwErr.Error(),
							})
						}
					}
					return nil
				}

				backupDir, primaryErr, targetErr := backupTargets.target(backupServiceUser)
				if targetErr != nil {
					return backupTaskFailure(logMgr, "backup_hourly", fmt.Errorf("backup directories unavailable: primary=%s fallback=%s: %w", backupTargets.Primary, backupTargets.Fallback, targetErr))
				}
				if primaryErr != nil {
					log.Printf("WARN backup directory unavailable: primary=%s fallback=%s; using fallback", backupTargets.Primary, backupTargets.Fallback)
				} else if syncErr := backupTargets.syncFallback(backupServiceUser); syncErr != nil {
					log.Printf("WARN backup fallback sync deferred: %v", syncErr)
				}
				if err := os.MkdirAll(backupDir, 0o755); err != nil {
					return backupTaskFailure(logMgr, "backup_hourly", fmt.Errorf("create dir: %w", err))
				}
				if skip, reason := backupDiskSpaceExceeded(backupDir, currentCfg.Server.Maintenance.Cleanup.DiskThreshold, logMgr); skip {
					log.Printf("scheduler: backup_hourly skipped: %s", reason)
					return nil
				}
				fulls, listErr := listFullBackups(backupDir)
				if listErr != nil {
					return backupTaskFailure(logMgr, "backup_hourly", fmt.Errorf("list full backups: %w", listErr))
				}
				hourlyLayout := backupArchiveLayout{configDir: configDir, dataDir: *dataDir, dbDir: dirs.DB, cacheDir: currentCfg.Cache.Dir, cacheDBPath: configuredCacheDBPath(currentCfg, dirs.DB), sourceDriver: currentCfg.Database.NormalizedDriver()}
				if len(fulls) == 0 || !backupBaseSupportsIncremental(fulls[0].path, currentCfg, hourlyLayout) {
					log.Println("scheduler: backup_hourly skipped: no compatible full backup exists yet")
					return nil
				}
				backupFile := filepath.Join(backupDir, "ipgaze-hourly.tar.gz")
				if err := maintenanceBackupAtWithSnapshot(currentCfg, configDir, *dataDir, dirs.DB, backupFile, false, false, false, time.Now().UTC(), fulls[0].path, nil, logMgr, false); err != nil {
					return backupTaskFailure(logMgr, "backup_hourly", err)
				}
				if err := backupTargets.recordSuccess(backupDir); err != nil {
					return backupTaskFailure(logMgr, "backup_hourly", fmt.Errorf("backup.state update: %w", err))
				}
				applyBackupRetention(backupDir, currentCfg.Backup.Retention, logMgr, backupPassword)
				log.Printf("INFO backup complete: task=backup_hourly filename=%s", filepath.Base(backupFile))
				notifyBackupComplete(currentCfg, emailMgr, projectName, backupFile)
				return nil
			},
		}); err != nil {
			log.Printf("Warning: Failed to add backup_hourly task: %v", err)
		}

	}

	// tor_health probes Tor without allowing an overlay failure to block,
	// restart, or fail the clearnet server.
	// Registered here rather than at spawn time because the scheduler is
	// created after the drop.
	if torAvailable && sched != nil {
		if err := sched.AddTask(&scheduler.Task{
			ID:          "tor_health",
			Name:        "Tor Health Check",
			Schedule:    scheduleFor("@every 10m", cfg.Scheduler.TorHealth),
			Enabled:     true,
			Timeout:     taskTimeout("tor_health", cfg.Scheduler.TorHealth),
			RetryOnFail: retryEnabled(false, cfg.Scheduler.TorHealth),
			RetryDelay:  retryDelay(5*time.Minute, cfg.Scheduler.TorHealth),
			Fn: func(ctx context.Context) error {
				if schedulerServerAlreadyRunning {
					return checkSchedulerFeatureHealth(ctx, *port, cfg, "tor")
				}
				return torMgr.HealthCheckContext(ctx)
			},
		}); err != nil {
			log.Printf("Warning: Failed to add tor_health task: %v", err)
		}
	}

	// Initialize I2P per AI.md PART 31.2. Its default is enabled in
	// containers and disabled elsewhere; initialization runs in the background.
	i2pLogDir := dirs.Logs
	if envLog := os.Getenv("LOG_DIR"); envLog != "" {
		i2pLogDir = envLog
	}
	i2pMgr := i2p.NewI2PManager(i2p.I2PServiceConfig{
		ConfigDir:        configDir,
		DataDir:          *dataDir,
		LogDir:           i2pLogDir,
		Enabled:          cfg.Server.I2P.Enabled,
		Binary:           cfg.Server.I2P.Binary,
		SAMAddress:       cfg.Server.I2P.SAMAddress,
		VirtualPort:      cfg.Server.I2P.VirtualPort,
		InboundLength:    cfg.Server.I2P.InboundLength,
		OutboundLength:   cfg.Server.I2P.OutboundLength,
		InboundQuantity:  cfg.Server.I2P.InboundQuantity,
		OutboundQuantity: cfg.Server.I2P.OutboundQuantity,
		SignatureType:    cfg.Server.I2P.SignatureType,
		BootstrapTimeout: cfg.Server.I2P.BootstrapTimeout,
	})
	if emailMgr != nil {
		setEmailNetworkAddress(emailMgr, "onion", torMgr.GetHostname())
		setEmailNetworkAddress(emailMgr, "i2p", i2pMgr.GetHostname())
		torMgr.AddAddressHandler(func(address string) { setEmailNetworkAddress(emailMgr, "onion", address) })
		i2pMgr.AddAddressHandler(func(address string) { setEmailNetworkAddress(emailMgr, "i2p", address) })
	}
	if cfg.Server.I2P.Enabled && !schedulerServerAlreadyRunning {
		if sched != nil {
			if err := sched.AddTask(&scheduler.Task{
				ID:          "i2p_health",
				Name:        "I2P Health Check",
				Schedule:    scheduleFor("@every 10m", cfg.Scheduler.I2PHealth),
				Enabled:     true,
				Timeout:     taskTimeout("i2p_health", cfg.Scheduler.I2PHealth),
				RetryOnFail: retryEnabled(false, cfg.Scheduler.I2PHealth),
				RetryDelay:  retryDelay(5*time.Minute, cfg.Scheduler.I2PHealth),
				Fn: func(ctx context.Context) error {
					if schedulerServerAlreadyRunning {
						return checkSchedulerFeatureHealth(ctx, *port, cfg, "i2p")
					}
					return i2pMgr.HealthCheckContext(ctx)
				},
			}); err != nil {
				log.Printf("Warning: Failed to add i2p_health task: %v", err)
			}
		}
	}

	// Setup signal handling
	// Per AI.md PART 8 signal table: SIGTERM, SIGINT, and SIGQUIT all trigger
	// a graceful shutdown; SIGRTMIN+3 (signal 37) is Docker's STOPSIGNAL.
	// The platform's signal set (and the SIGHUP ignore, which only exists on
	// Unix) lives behind a build tag per AI.md 11140 — Windows has no SIGHUP,
	// SIGUSR1, SIGUSR2 or SIGQUIT, so naming those constants here would break
	// the windows/amd64 and windows/arm64 release builds.
	// Watch server.yml for external edits and hot-reload or flag
	// restart-required settings per AI.md PART 12.
	configMgr := config.NewConfigManager(configPath)
	var stopConfigWatch func()

	r := geoMgr.Reader()
	// Initialize the cache backend from the persisted configuration.
	appCache, cacheErr := cache.NewCache(cfg.Cache)
	cacheStartupFailed := cacheErr != nil
	if cacheErr != nil {
		if cfg.Cache.URL != "" {
			log.Printf("warn: cache.url: cache backend initialization failed; using memory fallback")
		} else {
			log.Printf("warn: cache: cache backend initialization failed; using memory fallback")
		}
		appCache, _ = cache.NewCache(config.CacheConfig{Type: "memory"})
	}
	reloadableCache := cache.NewReloadable(appCache)
	appCache = reloadableCache
	// Cache operation logging per AI.md PART 6 debug.log_cache —
	// gated by the debug flag, never by mode alone.
	if appmode.IsDebugEnabled() && cfg.Server.Debug.LogCache {
		appCache = cache.NewLogging(appCache)
	}
	defer func() {
		if err := appCache.Close(); err != nil {
			log.Printf("Warning: close cache: %v", err)
		}
	}()
	// Legacy in-server response cache for GeoIP result caching; separate from appCache.
	httpCache := server.NewCache(0)
	// Profiling endpoints enabled only in debug mode, not via a separate flag
	srv = server.NewHTTPServer(r, httpCache)
	srv.HealthHandler = serverhandler.NewHealthHandler(Version, CommitID, BuildDate, appmode.GetAppModeString(), time.Now())
	srv.HealthHandler.DegradedReasons = config.HealthDegradedReasons
	srv.HealthHandler.DBRequired = true
	srv.HealthHandler.SchedulerRequired = true
	srv.HealthHandler.DiskRequired = true
	for _, datasetKey := range []string{"geoip_asn", "geoip_country", "geoip_city_ipv4", "geoip_city_ipv6"} {
		key := datasetKey
		srv.HealthHandler.RegisterHealthCheck(key, false, func() string { return geoMgr.HealthChecks()[key] })
	}
	for _, source := range threat.DefaultSources {
		id := source.Name
		srv.HealthHandler.RegisterHealthCheck("threat_"+id, false, func() string { return threatMgr.HealthStatus(id) })
	}
	srv.HealthHandler.RegisterHealthCheck("public_ip", false, netutil.PublicIPHealthStatus)
	srv.HealthHandler.RegisterHealthCheck("configuration_migration", false, func() string {
		if config.ConfigurationMigrationDegraded() {
			return "degraded"
		}
		return "ok"
	})
	if cveMgr != nil {
		srv.HealthHandler.RegisterHealthCheck("cve_nvd", false, cveMgr.HealthStatus)
	}
	srv.HealthHandler.RegisterHealthCheck("updater_github_releases", false, updater.HealthStatus)
	if cfg.Data.Trivy.Enabled {
		srv.HealthHandler.RegisterHealthCheck("trivy_db", false, trivyMgr.HealthStatus)
	}
	srv.SetConfigManager(configMgr)
	srv.SetConfig(cfg)
	srv.SetEmailManager(emailMgr)
	srv.SetAbuseAlertHandler(func(string) {
		currentCfg := config.Get()
		if emailMgr == nil || !emailMgr.IsEnabled() || currentCfg == nil {
			return
		}
		sendAbuseDetectionEmail(currentCfg, func(template string, vars map[string]string) bool {
			return sendOperatorEmail(currentCfg, emailMgr, template, vars)
		})
	})
	srv.SetAPIAbuseAlertHandler(func() {
		currentCfg := config.Get()
		if emailMgr == nil || !emailMgr.IsEnabled() || currentCfg == nil {
			return
		}
		sendOperatorEmail(currentCfg, emailMgr, "security_alert", map[string]string{
			"app_name": projectName,
			"app_url":  currentCfg.Server.BaseURL,
			"event":    "Abuse Detection",
			"details":  "A valid API token exceeded the abuse threshold; normal token-scoped rate limiting remains active.",
			"ip":       "",
			"time":     time.Now().UTC().Format(time.RFC3339),
		})
	})
	srv.SetIPBlockedAlertHandler(func(clientIP string) {
		currentCfg := config.Get()
		if emailMgr == nil || !emailMgr.IsEnabled() || currentCfg == nil {
			return
		}
		sendConfiguredIPBlockedEmail(currentCfg, clientIP, func(template string, vars map[string]string) bool {
			return sendOperatorEmail(currentCfg, emailMgr, template, vars)
		})
	})
	// Cache SHA-256 of operator token in memory per AI.md PART 11.
	// Hash is never written to DB; raw token is stored only in secrets.yml.
	if config.IsValidOperatorToken(cfg.Server.Token) {
		srv.SetOperatorToken(cfg.Server.Token)
	}
	srv.DataDir = *dataDir
	srv.ConfigDir = configDir
	srv.Version = Version
	srv.CommitID = CommitID
	srv.BuildDate = BuildDate
	srv.SetTorStatus(torMgr)
	// Live Tor manager behind the INTERNAL /server/tor/* control channel that
	// `ipgaze tor ...` drives over loopback (AI.md PART 31.1).
	srv.SetTorControl(torMgr)
	srv.SetI2PStatus(i2pMgr)
	// Health and maintenance expose the resolved runtime mode, including the
	// debug suffix required by AI.md PART 6.
	srv.Mode = appmode.GetAppModeString()
	srv.HealthHandler.Mode = srv.Mode
	resolvedBaseURL := cfg.Server.BaseURL
	if baseURLFlagExplicit {
		resolvedBaseURL = *baseurlFlag
	}
	resolvedBaseURL, baseURLErr := config.NormalizeBaseURLPath(resolvedBaseURL)
	if baseURLErr != nil {
		log.Printf("Warning: invalid --baseurl; using configured server.baseurl")
		resolvedBaseURL, _ = config.NormalizeBaseURLPath(cfg.Server.BaseURL)
	}
	srv.BaseURL = resolvedBaseURL
	// Per AI.md PART 13: /healthz root alias is optional, gated by config.
	srv.HealthzRootEnabled = cfg.Healthz.Root.Enabled
	// Initialize metrics per AI.md PART 20
	// ctx is declared below for graceful shutdown; use a local stop channel here.
	metricsStop := make(chan struct{})
	var dbStatsUpdaterOnce sync.Once
	startDBStatsUpdater := func() {
		dbStatsUpdaterOnce.Do(func() {
			smetrics.StartDBStatsProvider(func() sql.DBStats {
				if dbConn := activeServerDB.Load(); dbConn != nil {
					return dbConn.Stats()
				}
				return sql.DBStats{}
			}, metricsStop)
		})
	}
	if cfg.Server.Metrics.Enabled {
		if err := smetrics.ConfigureHTTPHistogramBuckets(cfg.Server.Metrics.DurationBuckets, cfg.Server.Metrics.SizeBuckets); err != nil {
			log.Printf("Warning: invalid server.metrics histogram buckets; keeping defaults: %v", err)
		}
		if cfg.Server.Metrics.IncludeSystem {
			smetrics.RegisterSystemMetrics()
			systemCollector := smetrics.NewSystemCollector(*dataDir, 15*time.Second, metricsStop)
			systemCollector.Start()
		}
		if cfg.Server.Metrics.IncludeRuntime {
			smetrics.RegisterRuntimeMetrics()
		}
		smetrics.InitAppInfo(Version, CommitID, BuildDate)
		srv.SetMetricsConfig(cfg.Server.Metrics)
		if cfg.Server.Metrics.IncludeRuntime {
			rc := smetrics.NewRuntimeCollector()
			rc.Start()
			defer rc.Stop()
		}
		startDBStatsUpdater()
		smetrics.StartOwnerTokenMetricsUpdater(func() (int64, int64, error) {
			dbConn := activeServerDB.Load()
			if dbConn == nil {
				return 0, 0, nil
			}
			queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			var primary, linked int64
			err := dbConn.QueryRowContext(queryCtx, `
				SELECT
					COALESCE(SUM(CASE WHEN kind = 'primary' THEN 1 ELSE 0 END), 0),
					COALESCE(SUM(CASE WHEN kind = 'linked' THEN 1 ELSE 0 END), 0)
				FROM api_tokens
				WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)
			`, time.Now().Unix()).Scan(&primary, &linked)
			return primary, linked, err
		}, metricsStop)
		smetrics.StartUptimeUpdater(metricsStop)
	}

	// Register scheduler tasks.
	// Per AI.md PART 18: healthcheck_self runs on every node.
	if sched != nil {
		// healthcheck_self: every 5 minutes (configurable)
		if err := sched.AddTask(&scheduler.Task{
			ID:          "healthcheck_self",
			Name:        "Self Health Check",
			Schedule:    scheduleFor("@every 5m", cfg.Scheduler.HealthcheckSelf),
			Enabled:     true,
			Timeout:     taskTimeout("healthcheck_self", cfg.Scheduler.HealthcheckSelf),
			RetryOnFail: retryEnabled(false, cfg.Scheduler.HealthcheckSelf),
			RetryDelay:  retryDelay(5*time.Minute, cfg.Scheduler.HealthcheckSelf),
			Fn: func(ctx context.Context) error {
				listener := httpListener
				tlsEnabled := false
				if httpsListener != nil {
					listener = httpsListener
					tlsEnabled = true
				}
				return checkSchedulerSelfHealth(ctx, listener, tlsEnabled, cfg.Server.APIVersion)
			},
		}); err != nil {
			log.Printf("Warning: Failed to add healthcheck_self task: %v", err)
		}

		// token_cleanup: every 15 minutes — purge idle owners only when configured.
		if err := sched.AddTask(&scheduler.Task{
			ID:          "token_cleanup",
			Name:        "Token Cleanup",
			Schedule:    scheduleFor("@every 15m", cfg.Scheduler.TokenCleanup),
			Enabled:     true,
			Timeout:     taskTimeout("token_cleanup", cfg.Scheduler.TokenCleanup),
			RetryOnFail: retryEnabled(false, cfg.Scheduler.TokenCleanup),
			RetryDelay:  retryDelay(5*time.Minute, cfg.Scheduler.TokenCleanup),
			Fn: func(ctx context.Context) error {
				dbConn := activeServerDB.Load()
				if dbConn == nil {
					return nil
				}
				cleanupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				if err := deleteInBatches(cleanupCtx, dbConn, `DELETE FROM captcha_challenges WHERE id IN (SELECT id FROM captcha_challenges WHERE expires_at <= ? LIMIT 500)`, time.Now().Unix()); err != nil {
					return err
				}
				if err := deleteInBatches(cleanupCtx, dbConn, `DELETE FROM token_view_nonces WHERE nonce IN (SELECT nonce FROM token_view_nonces WHERE expires_at <= ? LIMIT 500)`, time.Now().Unix()); err != nil {
					return err
				}
				days := cfg.Tokens.IdlePurgeDays
				if days <= 0 {
					return nil
				}
				cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour).Unix()
				return deleteInBatches(cleanupCtx, dbConn, `DELETE FROM owners WHERE id IN (SELECT id FROM owners WHERE id <> 'system' AND last_seen_at < ? LIMIT 500)`, cutoff)
			},
		}); err != nil {
			log.Printf("Warning: Failed to add token_cleanup task: %v", err)
		}

		// ip_block_cleanup: lift expired temporary abuse blocks every minute.
		if err := sched.AddTask(&scheduler.Task{
			ID:          "ip_block_cleanup",
			Name:        "Expired IP Block Cleanup",
			Schedule:    scheduleFor("@every 1m", cfg.Scheduler.IPBlockCleanup),
			Enabled:     true,
			Timeout:     taskTimeout("ip_block_cleanup", cfg.Scheduler.IPBlockCleanup),
			RetryOnFail: retryEnabled(false, cfg.Scheduler.IPBlockCleanup),
			RetryDelay:  retryDelay(5*time.Minute, cfg.Scheduler.IPBlockCleanup),
			Fn: func(ctx context.Context) error {
				dbConn := activeServerDB.Load()
				if dbConn == nil {
					return nil
				}
				cleanupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				return server.CleanupExpiredIPBlocks(cleanupCtx, dbConn, logMgr, time.Now())
			},
		}); err != nil {
			log.Printf("Warning: Failed to add ip_block_cleanup task: %v", err)
		}

		var databaseNoticeMu sync.Mutex
		databaseFailures := 0
		var databaseSince, databaseLastNotice time.Time
		if err := sched.AddTask(&scheduler.Task{
			ID: "database_check", Name: "Database Connection Check", Schedule: scheduleFor("@every 1m", cfg.Scheduler.DatabaseCheck), Enabled: enabledFor(true, cfg.Scheduler.DatabaseCheck), Skippable: true, Timeout: taskTimeout("database_check", cfg.Scheduler.DatabaseCheck), RetryOnFail: retryEnabled(false, cfg.Scheduler.DatabaseCheck), RetryDelay: retryDelay(5*time.Minute, cfg.Scheduler.DatabaseCheck),
			Fn: func(ctx context.Context) error {
				dbConn := activeServerDB.Load()
				if dbConn == nil {
					return nil
				}
				currentCfg := config.Get()
				if currentCfg == nil {
					currentCfg = cfg
				}
				noticeConfig := currentCfg.Notify.DatabaseError
				probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
				probeErr := dbConn.ProbeContext(probeCtx)
				cancel()
				if dbConn.HasRemoteMirror() && dbConn.DatabaseFallback() {
					return nil
				}
				if probeErr == nil || db.IsDatabaseAnomaly(probeErr) {
					integrityCtx, integrityCancel := context.WithTimeout(ctx, 30*time.Second)
					integrityErr := dbConn.CheckIntegrityContext(integrityCtx)
					integrityCancel()
					if integrityErr != nil {
						return integrityErr
					}
				}
				if dbConn.HasRemoteMirror() {
					return nil
				}
				if !noticeConfig.Enabled {
					return nil
				}
				err := probeErr
				now := time.Now()
				databaseNoticeMu.Lock()
				defer databaseNoticeMu.Unlock()
				if err == nil {
					if databaseFailures > 0 {
						log.Printf("INFO Database connection recovered")
					}
					databaseFailures = 0
					databaseSince = time.Time{}
					databaseLastNotice = time.Time{}
					return nil
				}
				if databaseFailures == 0 {
					databaseSince = now
				}
				databaseFailures++
				repeat, parseErr := time.ParseDuration(noticeConfig.Repeat)
				if parseErr != nil || repeat <= 0 {
					repeat = 24 * time.Hour
				}
				if databaseFailures < noticeConfig.Failures || !databaseLastNotice.IsZero() && now.Sub(databaseLastNotice) < repeat {
					return nil
				}
				message := err.Error()
				for _, secret := range []string{currentCfg.Database.URL, currentCfg.Database.Token} {
					if secret != "" {
						message = strings.ReplaceAll(message, secret, "********")
					}
				}
				log.Printf("WARN database connection failed since %s: %s", databaseSince.Format(time.RFC3339), message)
				if emailMgr != nil && emailMgr.IsEnabled() {
					sendOperatorEmail(currentCfg, emailMgr, "database_error", map[string]string{
						"app_name": projectName, "app_url": currentCfg.Server.BaseURL,
						"since": databaseSince.Format(time.RFC3339), "error": message,
					})
				}
				databaseLastNotice = now
				return nil
			},
		}); err != nil {
			log.Printf("Warning: Failed to add database_check task: %v", err)
		}

		var diskNoticeMu sync.Mutex
		diskLastNotice := make(map[string]time.Time)
		diskAboveThreshold := make(map[string]bool)
		if err := sched.AddTask(&scheduler.Task{
			ID: "disk_check", Name: "Disk Space Check", Schedule: scheduleFor("@every 5m", cfg.Scheduler.DiskCheck), Enabled: enabledFor(true, cfg.Scheduler.DiskCheck), Skippable: true, Timeout: taskTimeout("disk_check", cfg.Scheduler.DiskCheck), RetryOnFail: retryEnabled(false, cfg.Scheduler.DiskCheck), RetryDelay: retryDelay(5*time.Minute, cfg.Scheduler.DiskCheck),
			Fn: func(ctx context.Context) error {
				currentCfg := config.Get()
				if currentCfg == nil {
					currentCfg = cfg
				}
				if _, primaryErr, targetErr := backupTargets.target(backupServiceUser); targetErr == nil && primaryErr == nil {
					fallbackFiles, fallbackListErr := listAllBackupFiles(backupTargets.Fallback)
					if fallbackListErr != nil {
						log.Printf("WARN backup fallback listing deferred: %v", fallbackListErr)
					} else if len(fallbackFiles) > 0 {
						if syncErr := backupTargets.syncFallback(backupServiceUser); syncErr != nil {
							log.Printf("WARN backup fallback sync deferred: %v", syncErr)
						} else if backupPassword, passwordErr := config.ResolveBackupEncryptionPassword(currentCfg); passwordErr != nil {
							log.Printf("WARN backup retention after fallback sync skipped: configured backup password cannot be decrypted")
						} else {
							applyBackupRetention(backupTargets.Primary, currentCfg.Backup.Retention, logMgr, backupPassword)
						}
					}
				}
				noticeConfig := currentCfg.Notify.DiskLow
				if !noticeConfig.Enabled {
					return nil
				}
				repeat, parseErr := time.ParseDuration(noticeConfig.Repeat)
				if parseErr != nil || repeat <= 0 {
					repeat = 24 * time.Hour
				}
				pathsToCheck := []string{*dataDir, dirs.Logs, resolvedBackupDir}
				seenVolumes := make(map[string]bool, len(pathsToCheck))
				for _, dir := range pathsToCheck {
					if dir == "" {
						continue
					}
					key := filepath.Clean(dir)
					free, used, err := diskFreeAndUsedPercent(key)
					if err != nil {
						log.Printf("WARN disk_check %s: %v", key, err)
						continue
					}
					volume, volumeErr := diskVolumeID(key)
					if volumeErr != nil {
						volume = key
					}
					if seenVolumes[volume] {
						continue
					}
					seenVolumes[volume] = true
					diskNoticeMu.Lock()
					now := time.Now()
					if used <= noticeConfig.ThresholdPercent-5 {
						if diskAboveThreshold[volume] {
							log.Printf("INFO Disk space recovered: %s (%d%% used)", key, used)
						}
						delete(diskAboveThreshold, volume)
						delete(diskLastNotice, volume)
						diskNoticeMu.Unlock()
						continue
					}
					if used < noticeConfig.ThresholdPercent || !diskLastNotice[volume].IsZero() && now.Sub(diskLastNotice[volume]) < repeat {
						diskNoticeMu.Unlock()
						continue
					}
					log.Printf("WARN disk space low: %s is %d%% used (%d bytes free)", key, used, free)
					diskAboveThreshold[volume] = true
					diskLastNotice[volume] = now
					diskNoticeMu.Unlock()
					if emailMgr != nil && emailMgr.IsEnabled() {
						sendOperatorEmail(currentCfg, emailMgr, "disk_low", map[string]string{
							"app_name": projectName, "app_url": currentCfg.Server.BaseURL, "path": key,
							"time": now.Format(time.RFC3339), "used_percent": fmt.Sprintf("%d", used),
							"free": formatHumanBytes(free), "threshold_percent": fmt.Sprintf("%d", noticeConfig.ThresholdPercent),
						})
					}
				}
				return nil
			},
		}); err != nil {
			log.Printf("Warning: Failed to add disk_check task: %v", err)
		}

		if err := sched.AddTask(&scheduler.Task{
			ID: "keyserver_retry", Name: "PGP Keyserver Retry", Schedule: scheduleFor("@every 15m", cfg.Scheduler.KeyserverRetry), Enabled: true, Timeout: taskTimeout("keyserver_retry", cfg.Scheduler.KeyserverRetry), RetryOnFail: retryEnabled(false, cfg.Scheduler.KeyserverRetry), RetryDelay: retryDelay(5*time.Minute, cfg.Scheduler.KeyserverRetry),
			Fn: func(ctx context.Context) error {
				dbConn := activeServerDB.Load()
				if dbConn == nil || len(cfg.Web.Security.Keyservers) == 0 {
					return nil
				}
				record, err := pgp.ActiveRecord(dbConn)
				if err != nil || record == nil {
					return err
				}
				due, err := pgp.DueKeyserverRetries(configDir, record.Fingerprint, time.Now())
				if err != nil {
					return err
				}
				if len(due) == 0 {
					return nil
				}
				publicKey, err := pgp.LoadPublic(configDir)
				if err != nil {
					return err
				}
				configured := make(map[string]bool, len(cfg.Web.Security.Keyservers))
				for _, host := range cfg.Web.Security.Keyservers {
					configured[host] = true
				}
				for host, retry := range due {
					if !configured[host] {
						if err := pgp.ClearKeyserverRetry(configDir, record.Fingerprint, host); err != nil {
							return err
						}
						continue
					}
					results := pgp.PublishContext(ctx, dbConn, record.Fingerprint, publicKey, []string{host})
					if len(results) == 0 || results[0].Err == nil {
						if err := pgp.ClearKeyserverRetry(configDir, record.Fingerprint, host); err != nil {
							return err
						}
						if updated, updateErr := pgp.ActiveRecord(dbConn); updateErr == nil && updated != nil {
							if err := pgp.WriteKeyserversState(configDir, updated.Fingerprint, updated.KeyserversPublished); err != nil {
								return err
							}
						}
						continue
					}
					publishErr := results[0].Err
					attempt := retry.AttemptCount + 1
					if isFinalKeyserverFailure(publishErr) || attempt >= 8 {
						if err := pgp.ClearKeyserverRetry(configDir, record.Fingerprint, host); err != nil {
							return err
						}
						log.Printf("WARN keyserver publish permanently failed for %s after %d attempts: %v", host, attempt, publishErr)
						continue
					}
					delay := time.Minute * time.Duration(1<<uint(attempt-1))
					if delay > 6*time.Hour {
						delay = 6 * time.Hour
					}
					if err := pgp.ScheduleKeyserverRetry(configDir, record.Fingerprint, host, pgp.KeyserverRetry{AttemptCount: attempt, NextAttempt: time.Now().Add(delay).UTC()}); err != nil {
						return err
					}
					log.Printf("WARN keyserver publish retry scheduled for %s at %s: %v", host, time.Now().Add(delay).UTC().Format(time.RFC3339), publishErr)
				}
				return nil
			},
		}); err != nil {
			log.Printf("Warning: Failed to add keyserver_retry task: %v", err)
		}

		// public_ip_refresh: every 12h — fetch this server's own external public IP.
		// Per AI.md PART 18: registered after srv is created so the closure can call srv.RefreshPublicIP().
		if err := sched.AddTask(&scheduler.Task{
			ID:          "public_ip_refresh",
			Name:        "Public IP Refresh",
			Schedule:    scheduleFor("@every 12h", cfg.Scheduler.PublicIPRefresh),
			Enabled:     enabledFor(true, cfg.Scheduler.PublicIPRefresh),
			Timeout:     taskTimeout("public_ip_refresh", cfg.Scheduler.PublicIPRefresh),
			RetryOnFail: retryEnabled(false, cfg.Scheduler.PublicIPRefresh),
			RetryDelay:  retryDelay(5*time.Minute, cfg.Scheduler.PublicIPRefresh),
			Fn: func(ctx context.Context) error {
				var refreshHealth func()
				if srv.HealthHandler != nil {
					refreshHealth = srv.HealthHandler.RefreshHealthChecks
				}
				if err := updateDependencyAndRefreshHealth(ctx, srv.RefreshPublicIPContext, refreshHealth); err != nil {
					log.Printf("scheduler: public_ip_refresh failed: %v", err)
					return err
				}
				log.Printf("DEBUG scheduler: public_ip_refresh: server public IPv4 is %s, IPv6 is %s", srv.PublicIP(), srv.PublicIPv6())
				return nil
			},
		}); err != nil {
			log.Printf("Warning: Failed to add public_ip_refresh task: %v", err)
		}
		// Run once immediately at startup so the cached IP is available on first request.
		if err := srv.RefreshPublicIP(); err != nil {
			log.Printf("Warning: public_ip_refresh at startup failed: %v", err)
		}
	}

	// Build the trusted-proxy resolver per AI.md PART 12.
	// Strip bracket notation from IPv6 wildcard — NewTrustResolver expects a bare IP or empty string.
	bareListenIP := serverAddress
	if bareListenIP == "[::]" {
		bareListenIP = "::"
	}
	trust := netutil.NewTrustResolver(cfg.Proxy, bareListenIP)
	// Wire the generated onion address at startup; it is runtime Tor state, never
	// an operator-supplied configuration value.
	if hostname := torMgr.GetHostname(); hostname != "" {
		trust.SetOnionAddress(hostname)
	}
	// Wire I2P eepsite address for priority-0 I2P request detection (AI.md
	// PART 31.2). No static server.yml equivalent exists — the .b32.i2p
	// address derives entirely from the persisted destination key.
	if hostname := i2pMgr.GetHostname(); hostname != "" {
		trust.SetI2PAddress(hostname)
	}
	torMgr.AddAddressHandler(trust.SetOnionAddress)
	i2pMgr.AddAddressHandler(trust.SetI2PAddress)
	// trustCtx governs terminal-size watching and is cancelled during graceful shutdown.
	trustCtx, trustCancel := context.WithCancel(context.Background())
	defer trustCancel()
	go commonbanner.WatchTerminalSize(trustCtx)
	srv.SetTrust(trust)

	// Configure middleware chain components per AI.md spec PART 5 / PART 9.
	// Rate limiter: per-class buckets from server.yml (AI.md PART 12 "Rate
	// Limiting"). Each bucket independently falls back to its
	// DefaultRateLimitConfig value when the configured requests/window is zero
	// or rate limiting is disabled entirely.
	rlCfg := server.DefaultRateLimitConfig()
	rlCfg.Read = resolveRateBucket(cfg.Limit.Read, rlCfg.Read)
	rlCfg.Write = resolveRateBucket(cfg.Limit.Write, rlCfg.Write)
	rlCfg.Health = resolveRateBucket(cfg.Limit.Health, rlCfg.Health)
	rlCfg.Strict = resolveRateBucket(cfg.Limit.Strict, rlCfg.Strict)
	rlCfg.AuthFailures = resolveRateBucket(cfg.Limit.AuthFailures, rlCfg.AuthFailures)
	rlCfg.AuthFailurePrefixRequests = cfg.Limit.AuthFailures.PrefixRequests
	rlCfg.AuthFailureGlobalRequests = cfg.Limit.AuthFailures.GlobalRequests
	if cfg.Limit.GlobalBurst > 0 {
		rlCfg.Global = server.RateLimitBucket{Limit: cfg.Limit.GlobalBurst, Window: time.Minute}
	}
	limiter := server.NewRateLimiter(rlCfg, trust)
	// AI.md PART 11: 429 rejections are security events and belong in security.log.
	if logMgr != nil {
		limiter.SetLogManager(logMgr)
	}
	// AI.md PART 17: rate-limit rejections are logged, never emailed.
	srv.SetRateLimiter(limiter)

	// Allowlist: trusted IPs that bypass blocklist/rate-limit/geoip (not auth)
	if len(cfg.Security.Allowlist) > 0 {
		entries := make([]server.AllowlistEntry, 0, len(cfg.Security.Allowlist))
		for _, e := range cfg.Security.Allowlist {
			entries = append(entries, server.AllowlistEntry{
				CIDR:        e.CIDR,
				Description: e.Description,
			})
		}
		srv.SetAllowlist(server.NewAllowlistLookup(entries))
	}

	// Blocklist: load only the currently enabled configured sources from disk.
	blDir := resolvePrivateDir(filepath.Join(*dataDir, "security", "blocklists"))
	blLookup = &blocklist.Lookup{}
	if err := blLookup.LoadDirWithConfig(blDir, configuredBlocklistTypes(cfg), configuredBlocklistFormats(cfg)); err != nil {
		log.Printf("Warning: failed to load blocklists from %s: %v", blDir, err)
	} else {
		srv.SetBlocklistLookup(blLookup)
	}
	warmDerivedCache(context.Background(), appCache, blLookup, geoMgr)
	blocklistHealthIDs := configuredBlocklistIDs(cfg)
	for _, listID := range blocklistHealthIDs {
		id := listID
		srv.HealthHandler.RegisterHealthCheck("blocklist_"+id, false, func() string { return blLookup.HealthStatus(id) })
	}

	// Threat intelligence: VPN, proxy, Tor exit-node detection in responses.
	srv.SetThreatLookup(threatLookup)

	// GeoIP country blocking (deny / allow lists from config)
	// Preset names (AI.md PART 19) must be expanded to country codes before the
	// server compares them against a resolved ISO code.
	srv.SetGeoIPCountries(cfg.GeoIP.ResolvedDenyCountries(), cfg.GeoIP.ResolvedAllowCountries())

	// Wire scheduler and DB to server for /debug/scheduler and /debug/db endpoints.
	if sched != nil {
		srv.SetScheduler(sched)
		if err := sched.AddTask(&scheduler.Task{
			ID: "health_probe", Name: "Health Probe Refresh", Schedule: scheduleFor("@every 30s", cfg.Scheduler.HealthProbe), Enabled: true, Timeout: taskTimeout("health_probe", cfg.Scheduler.HealthProbe),
			Fn: func(ctx context.Context) error { srv.HealthHandler.RefreshCoreChecksContext(ctx); return nil },
		}); err != nil {
			log.Printf("Warning: Failed to add health_probe task: %v", err)
		}
		if err := sched.AddTask(&scheduler.Task{
			ID: "health_dataset_refresh", Name: "Health Dataset Refresh", Schedule: scheduleFor("@every 1m", cfg.Scheduler.HealthDatasetRefresh), Enabled: true, Timeout: taskTimeout("health_dataset_refresh", cfg.Scheduler.HealthDatasetRefresh), RetryOnFail: retryEnabled(false, cfg.Scheduler.HealthDatasetRefresh), RetryDelay: retryDelay(5*time.Minute, cfg.Scheduler.HealthDatasetRefresh),
			Fn: func(ctx context.Context) error { srv.HealthHandler.RefreshHealthChecks(); return nil },
		}); err != nil {
			log.Printf("Warning: Failed to add health_dataset_refresh task: %v", err)
		}
	}
	if serverDB != nil {
		srv.SetDB(serverDB)
	}
	// Wire the app cache backend and disk-space helper for /server/healthz
	// checks.cache and checks.disk probes (AI.md PART 13).
	if appCache != nil {
		srv.SetCacheBackend(appCache)
	}
	srv.SetCacheStartupUnavailable(cacheStartupFailed)
	srv.SetDiskUsageFunc(diskFreeAndUsedPercent)
	srv.SetMaintenanceCleanup(func() (uint64, error) {
		currentCfg := config.Get()
		if currentCfg == nil {
			currentCfg = cfg
		}
		backupPassword, err := config.ResolveBackupEncryptionPassword(currentCfg)
		if err != nil {
			return 0, err
		}
		backupDir, primaryErr, targetErr := backupTargets.target(backupServiceUser)
		if targetErr != nil {
			return 0, fmt.Errorf("backup directories unavailable: primary=%s fallback=%s: %w", backupTargets.Primary, backupTargets.Fallback, targetErr)
		}
		if primaryErr != nil {
			log.Printf("WARN backup directory unavailable: primary=%s fallback=%s; using fallback", backupTargets.Primary, backupTargets.Fallback)
		} else if syncErr := backupTargets.syncFallback(backupServiceUser); syncErr != nil {
			log.Printf("WARN backup fallback sync deferred: %v", syncErr)
		}
		return cleanupDiskPressure(
			dirs.Logs,
			currentCfg.Cache.Dir,
			backupDir,
			currentCfg.Server.Maintenance.Cleanup.LogRetentionDays,
			currentCfg.Backup.Retention,
			backupPassword,
			logMgr,
			time.Now().UTC(),
		)
	})

	// Wire the log manager (opened earlier, before scheduler task registration)
	// into the HTTP server and emit the startup audit event.
	if logMgr != nil {
		srv.SetLogManager(logMgr)
	}
	srv.SetDatabaseRecovery(func() (*db.Store, error) {
		recovered, recoverErr := db.NewDBWithEncryptionKey(&dbCfg, dirs.DB, cfg.Security.EncryptionKey)
		if recoverErr != nil {
			return nil, fmt.Errorf("reopen %s database: %w", dbDriver, recoverErr)
		}
		recovered.SetDatabaseStateHandler(queueDatabaseState)
		closeOnError := true
		defer func() {
			if closeOnError {
				_ = recovered.Close()
			}
		}()
		if err := config.ImportLegacyDatabaseSecrets(recovered, configPath); err != nil {
			return nil, fmt.Errorf("import legacy database secrets: %w", err)
		}
		if err := security.MigrateSecurityThanks(recovered); err != nil {
			return nil, fmt.Errorf("migrate security acknowledgments: %w", err)
		}
		for _, secretName := range []security.SecretName{security.SecretInstallationSecret, security.SecretCookieSigningKey, security.SecretCSRFTokenSecret} {
			if _, err := security.GetOrCreateSecret(recovered, secretName); err != nil {
				return nil, fmt.Errorf("initialize %s: %w", secretName, err)
			}
		}
		if firstStartToken != "" {
			if _, err := security.RotateSecretIfDueContext(context.Background(), recovered, security.SecretCSRFTokenSecret, 0, time.Now()); err != nil {
				return nil, fmt.Errorf("rotate CSRF secret after server.token generation: %w", err)
			}
		} else if _, err := security.RotateSecretIfDueContext(context.Background(), recovered, security.SecretCSRFTokenSecret, 180*24*time.Hour, time.Now()); err != nil {
			return nil, fmt.Errorf("check automatic CSRF secret rotation: %w", err)
		}
		if err := syncDNSCredentialState(recovered, cfg); err != nil {
			return nil, fmt.Errorf("synchronize DNS credential state: %w", err)
		}
		activeServerDB.Store(recovered)
		if sched != nil {
			sched.SetDB(recovered)
		}
		if cfg.Server.Metrics.Enabled {
			startDBStatsUpdater()
		}
		closeOnError = false
		return recovered, nil
	})
	if schedulerRunInCLI {
		handleSchedulerMaintenanceWithScheduler(maintenanceArgs, configDir, dirs.Logs, pidFile, cfg, sched, *port, true, lang)
		if sched != nil {
			sched.Stop()
		}
		if !schedulerServerAlreadyRunning {
			if err := torMgr.Stop(); err != nil {
				log.Printf("Warning: stop Tor after scheduler CLI run: %v", err)
			}
			if err := i2pMgr.Stop(); err != nil {
				log.Printf("Warning: stop I2P after scheduler CLI run: %v", err)
			}
		}
		srv.StopRateLimiter()
		return nil
	}
	if startupDatabaseErr != nil {
		srv.EnterMaintenance(
			"database_connection",
			"database initialization failed: "+startupDatabaseErr.Error(),
			"Verify database availability and permissions; the server will retry the connection automatically.",
		)
	} else if db.SchemaMigrationDegraded() {
		srv.EnterMaintenance(
			"database_connection",
			"database schema migration failed",
			"Review the database migration error in the server logs and restart after resolving it.",
		)
	}
	if logMgr != nil {
		logMgr.WriteAuditEvent("", "server.started", "server", "info", "success", "", map[string]any{
			"version": Version,
			"commit":  CommitID,
			"port":    serverPort,
		})
		logMgr.WriteServer("info", fmt.Sprintf("%s %s (%s) starting on port %s", projectName, Version, CommitID, serverPort))
	}

	// AI.md PART 21: server log warning on startup when backup encryption is
	// not configured (dismissable after encryption is configured — since this
	// project has no admin web UI, "dismissable" means the warning stops once
	// a backup encryption password is configured in secrets.yml).
	if !cfg.Backup.Encryption.Enabled {
		log.Printf("Warning: backup encryption is not configured — backups will be stored unencrypted. Set backup.encryption.password in secrets.yml to secure backups.")
		if logMgr != nil {
			logMgr.WriteApp("warn", "backup encryption is not configured", "component", "backup")
			logMgr.WriteAuditEvent("", "backup.encryption_not_configured", "backup", "warn", "success", "", map[string]any{
				"message": "backup encryption is not configured; backups are stored unencrypted",
			})
		}
	}

	// Reverse hostname lookup and port reachability testing are always available —
	// AI.md "No feature gating: ALL features available to ALL users, ALWAYS" (line
	// 331) and the zero-config first-run rule both rule out an opt-in flag here.
	srv.LookupAddr = iputil.LookupAddr
	srv.LookupPort = iputil.LookupPort
	// Set up Swagger/OpenAPI handler
	srv.SwaggerHandler = swagger.Handler(swagger.SwaggerHandlerConfig{
		Version:          Version,
		CommitID:         CommitID,
		Trust:            trust,
		RegisteredRoutes: srv.RegisteredAPIRoutes,
		RenderUI: func(w http.ResponseWriter, r *http.Request, page string) error {
			if srv.PagesHandler == nil || srv.PagesHandler.Render == nil {
				err := errors.New("server page renderer is unavailable")
				log.Printf("Swagger page render failed: %v", err)
				serverhandler.WriteErrorHTML(w, r, http.StatusInternalServerError, i18n.T(r.Context(), "errors.server_error"), srv.AssetStamp())
				return nil
			}
			data := srv.PagesHandler.NewPageData(r)
			data.AssetStamp = srv.AssetStamp()
			baseURL := netutil.BuildURL(r, trust, "")
			data.SwaggerSpecURL = baseURL + "/api/" + data.APIVersion + "/server/swagger"
			spec, err := swagger.ServedSpec(swagger.SwaggerHandlerConfig{
				Version: Version, CommitID: CommitID, Trust: trust, RegisteredRoutes: srv.RegisteredAPIRoutes,
			}, baseURL, data.Lang)
			if err != nil {
				return err
			}
			for path, item := range spec.Paths {
				for _, operation := range []struct {
					method string
					value  *swagger.Operation
				}{{"DELETE", item.Delete}, {"GET", item.Get}, {"PATCH", item.Patch}, {"POST", item.Post}, {"PUT", item.Put}} {
					if operation.value != nil {
						data.SwaggerOperations = append(data.SwaggerOperations, serverhandler.DocumentedOperation{
							Method: operation.method, Path: path, Summary: operation.value.Summary,
						})
					}
				}
			}
			sort.Slice(data.SwaggerOperations, func(i, j int) bool {
				if data.SwaggerOperations[i].Path != data.SwaggerOperations[j].Path {
					return data.SwaggerOperations[i].Path < data.SwaggerOperations[j].Path
				}
				return data.SwaggerOperations[i].Method < data.SwaggerOperations[j].Method
			})
			if err := srv.PagesHandler.Render(w, r, page, data); err != nil {
				log.Printf("Swagger page render failed: %v", err)
				serverhandler.WriteErrorHTML(w, r, http.StatusInternalServerError, i18n.T(r.Context(), "errors.server_error"), srv.AssetStamp())
			}
			return nil
		},
	})
	// /api/swagger and /api/{api_version}/server/swagger are dedicated JSON
	// spec endpoints (AI.md PART 14/16) — always application/json, never the
	// interactive UI that the content-negotiating SwaggerHandler falls back to.
	srv.SwaggerJSONHandler = swagger.JSONHandler(swagger.SwaggerHandlerConfig{
		Version:          Version,
		CommitID:         CommitID,
		Trust:            trust,
		RegisteredRoutes: srv.RegisteredAPIRoutes,
	})

	// Set up GraphQL handler — shares IP/port lookup logic with the REST
	// handlers by wiring the same Server methods used there.
	srv.GraphQLHandler = gql.Handler(gql.GraphQLHandlerConfig{
		Version:          Version,
		CommitID:         CommitID,
		APIVersion:       cfg.Server.APIVersion,
		RegisteredRoutes: srv.RegisteredAPIRoutes,
		RenderUI: func(w http.ResponseWriter, r *http.Request, page string) error {
			if srv.PagesHandler == nil || srv.PagesHandler.Render == nil {
				err := errors.New("server page renderer is unavailable")
				log.Printf("GraphQL page render failed: %v", err)
				serverhandler.WriteErrorHTML(w, r, http.StatusInternalServerError, i18n.T(r.Context(), "errors.server_error"), srv.AssetStamp())
				return nil
			}
			data := srv.PagesHandler.NewPageData(r)
			data.AssetStamp = srv.AssetStamp()
			data.GraphQLEndpoint = netutil.BuildURL(r, trust, "") + "/api/" + data.APIVersion + "/server/graphql"
			if err := srv.PagesHandler.Render(w, r, page, data); err != nil {
				log.Printf("GraphQL page render failed: %v", err)
				serverhandler.WriteErrorHTML(w, r, http.StatusInternalServerError, i18n.T(r.Context(), "errors.server_error"), srv.AssetStamp())
			}
			return nil
		},
		ClientIP:  srv.RequestIP,
		LookupIP:  srv.LookupIP,
		CheckPort: srv.CheckPort,
		// Resolved lazily: HealthHandler is constructed during route setup, so a
		// method value taken here would bind a nil receiver permanently.
		Health: func() model.HealthResponse { return srv.HealthHandler.HealthSnapshot() },
		HealthForRequest: func(r *http.Request) model.HealthResponse {
			return srv.HealthHandler.HealthSnapshot(i18n.DetectLocale(r))
		},
		AuthCheck: func(r *http.Request) (string, error) {
			auth := r.Header.Get("Authorization")
			if !strings.HasPrefix(auth, "Bearer ") || !srv.ValidateOperatorToken(strings.TrimPrefix(auth, "Bearer ")) {
				return "", errors.New("unauthorized")
			}
			return "operator", nil
		},
		ContactForm: func(r *http.Request) (map[string]interface{}, error) {
			form := srv.PagesHandler.ContactFormDefinition(r)
			fields := make([]map[string]interface{}, 0, len(form.Fields))
			for _, field := range form.Fields {
				fields = append(fields, map[string]interface{}{"name": field.Name, "type": field.Type, "required": field.Required, "maxLength": field.MaxLength})
			}
			return map[string]interface{}{
				"fields":      fields,
				"captcha":     map[string]interface{}{"provider": form.Captcha.Provider, "siteKey": form.Captcha.SiteKey, "captchaId": form.Captcha.CaptchaID, "question": form.Captcha.Question, "fallback": form.Captcha.Fallback},
				"securityUrl": form.SecurityURL,
				"abuseEmail":  form.AbuseEmail,
			}, nil
		},
	})

	// Parse configurable HTTP timeouts from server.yml; fall back to spec defaults.
	readTimeout := parseDurationOrDefault(cfg.Limit.ReadTimeout, 30*time.Second)
	writeTimeout := parseDurationOrDefault(cfg.Limit.WriteTimeout, 30*time.Second)
	idleTimeout := parseDurationOrDefault(cfg.Limit.IdleTimeout, 120*time.Second)
	errChan := make(chan error, 4)
	var newHTTPServer func(time.Duration, time.Duration, time.Duration) *http.Server
	var newHTTPSServer func(time.Duration, time.Duration, time.Duration) *http.Server

	// Build one stable handler dispatcher. Config reloads atomically replace its
	// active router after in-flight requests complete.
	activeRequestLimiter := server.NewActiveRequestLimiter(srv.Handler(), cfg.Limit.MaxActiveRequests.Value)
	appHandler := srv.StatsMiddleware(activeRequestLimiter)
	activeAllowlistForAudit := append([]config.AllowlistEntry(nil), cfg.Security.Allowlist...)
	configMgr.SetReloadHandler(func(newCfg *config.AppConfig, changed []string) error {
		setRuntimeLogLevel(newCfg)
		if sched != nil && slicesContainPrefix(changed, "scheduler.") {
			if err := configureSchedulerTasks(sched, newCfg.Scheduler.ScheduleTasksConfig); err != nil {
				return err
			}
		}
		for _, path := range changed {
			if path == "scheduler.timezone" || path == "scheduler.catch_up_window" {
				if sched != nil {
					if err := sched.UpdateRunConfig(schedulerConfigFromConfig(newCfg.Scheduler)); err != nil {
						return fmt.Errorf("reload scheduler settings: %w", err)
					}
				}
				break
			}
		}
		if slicesContainPrefix(changed, "cache.") {
			newCache, err := cache.NewCache(newCfg.Cache)
			cacheUnavailable := err != nil
			if err != nil {
				if newCfg.Cache.URL != "" {
					log.Printf("warn: cache.url: cache backend initialization failed during reload; using memory fallback")
				} else {
					log.Printf("warn: cache: cache backend initialization failed during reload; using memory fallback")
				}
				newCache, err = cache.NewCache(config.CacheConfig{Type: "memory"})
				if err != nil {
					return fmt.Errorf("create cache fallback: %w", err)
				}
			}
			if err := reloadableCache.Replace(newCache); err != nil {
				log.Printf("Warning: closing previous cache backend after reload: %v", err)
			}
			srv.RefreshCacheRateLimitCounter()
			srv.SetCacheStartupUnavailable(cacheUnavailable)
			log.Println("cache: configuration reloaded")
		}
		smtpSettingsChanged := false
		for _, path := range changed {
			if strings.HasPrefix(path, "notify.email.") {
				smtpSettingsChanged = true
			}
		}
		if smtpSettingsChanged || smtpCfg.Host != "" || !smtpCfg.Enabled {
			newSMTPConfig := smtpConfigFromAppConfig(newCfg)
			if newSMTPConfig.From != "" && newSMTPConfig.Host == "" {
				fqdn := applicationFQDN(newCfg)
				globalIPv4, _ := netutil.FetchPublicIP()
				if detectSMTPForReload(&newSMTPConfig, netutil.DefaultGatewayIP(), fqdn, globalIPv4, email.AutoDetectSMTP) {
					log.Printf("email: auto-detected SMTP at %s:%d", newSMTPConfig.Host, newSMTPConfig.Port)
					logMgr.WriteSMTPDelivery(true, 0, "autodetect")
				} else {
					logMgr.WriteSMTPDelivery(false, 0, "autodetect")
				}
			}
			newSMTPConfig.Enabled = false
			if newSMTPConfig.From == "" {
				if strings.TrimSpace(newCfg.Notify.Email.From.Email) == "" && applicationFQDN(newCfg) == "" {
					log.Println("Warning: email.configured=false: FQDN unresolved; no email will be sent")
				} else {
					log.Println("Warning: email.configured=false: sender address is empty; no email will be sent")
				}
			} else if newSMTPConfig.Host != "" {
				if probeErr := email.TestConnection(newSMTPConfig); probeErr != nil {
					log.Printf("Warning: email.configured=false: SMTP test failed: %v", probeErr)
					logMgr.WriteSMTPDelivery(false, 0, "connection_test")
				} else {
					newSMTPConfig.Enabled = true
					log.Printf("email.configured=true smtp=%s:%d", newSMTPConfig.Host, newSMTPConfig.Port)
					logMgr.WriteSMTPDelivery(true, 0, "connection_test")
				}
			} else if smtpSettingsChanged {
				log.Println("Warning: email.configured=false: no SMTP server found")
			}
			smtpCfg = newSMTPConfig
			emailMgr.UpdateSMTPConfig(newSMTPConfig)
			emailMgr.SetTemplateGlobals(operatorEmailVars(newCfg, nil))
			setEmailNetworkAddress(emailMgr, "onion", torMgr.GetHostname())
			setEmailNetworkAddress(emailMgr, "i2p", i2pMgr.GetHostname())
		}
		var httpSettingsChanged bool
		for _, path := range changed {
			if strings.Contains(path, "timeout") || path == "limit.max_active_requests" {
				httpSettingsChanged = true
				break
			}
		}
		for _, path := range changed {
			if strings.HasPrefix(path, "server.ssl.letsencrypt.") || path == "security.encryption_key" {
				if err := syncReloadedDNSCredentialState(activeServerDB.Load(), newCfg); err != nil {
					return fmt.Errorf("synchronize DNS credential state after config reload: %w", err)
				}
				previousDomains := getSSLDomains()
				newDomains := resolveCertificateDomains(newCfg)
				sslMgr.UpdateLetsEncryptConfig(ssl.LetsEncryptConfig{
					Enabled:        newCfg.Server.SSL.Enabled && newCfg.Server.SSL.LetsEncrypt.Enabled,
					Email:          newCfg.Server.SSL.LetsEncrypt.Email,
					Staging:        newCfg.Server.SSL.LetsEncrypt.Staging,
					Challenge:      newCfg.Server.SSL.LetsEncrypt.Challenge,
					DNSProvider:    newCfg.Server.SSL.LetsEncrypt.DNSProvider,
					DNSCredentials: newCfg.Server.SSL.LetsEncrypt.DNSCredentials.Values,
				}, newCfg.Security.EncryptionKey)
				sslMgr.UpdateDomains(newDomains)
				setSSLDomains(newDomains)
				if newCfg.Server.SSL.Enabled && newCfg.Server.SSL.LetsEncrypt.Enabled && newCfg.Server.SSL.Cert == "" {
					for _, changedPath := range changed {
						if changedPath == "server.ssl.letsencrypt.domains" {
							queueSSLDomainReissue(previousDomains)
							break
						}
					}
				}
				break
			}
		}
		for _, path := range changed {
			if strings.HasPrefix(path, "server.logs.") && path != "server.logs.level" && logMgr != nil {
				if err := logMgr.Reconfigure(buildLogConfig(newCfg)); err != nil {
					return err
				}
				break
			}
		}
		if slicesContainPrefix(changed, "security.blocklists.") && blLookup != nil {
			blDir := resolvePrivateDir(filepath.Join(*dataDir, "security", "blocklists"))
			if err := blLookup.LoadDirWithConfig(blDir, configuredBlocklistTypes(newCfg), configuredBlocklistFormats(newCfg)); err != nil {
				return fmt.Errorf("reload blocklists: %w", err)
			}
			warmDerivedCache(context.Background(), appCache, blLookup, geoMgr)
			for _, id := range blocklistHealthIDs {
				srv.HealthHandler.UnregisterHealthCheck("blocklist_" + id)
			}
			blocklistHealthIDs = configuredBlocklistIDs(newCfg)
			for _, id := range blocklistHealthIDs {
				checkID := id
				srv.HealthHandler.RegisterHealthCheck("blocklist_"+checkID, false, func() string { return blLookup.HealthStatus(checkID) })
			}
			srv.HealthHandler.RefreshHealthChecks()
		}
		if slicesContainPrefix(changed, "limit.") {
			newRateConfig := server.DefaultRateLimitConfig()
			newRateConfig.Read = resolveRateBucket(newCfg.Limit.Read, newRateConfig.Read)
			newRateConfig.Write = resolveRateBucket(newCfg.Limit.Write, newRateConfig.Write)
			newRateConfig.Health = resolveRateBucket(newCfg.Limit.Health, newRateConfig.Health)
			newRateConfig.Strict = resolveRateBucket(newCfg.Limit.Strict, newRateConfig.Strict)
			newRateConfig.AuthFailures = resolveRateBucket(newCfg.Limit.AuthFailures, newRateConfig.AuthFailures)
			newRateConfig.AuthFailurePrefixRequests = newCfg.Limit.AuthFailures.PrefixRequests
			newRateConfig.AuthFailureGlobalRequests = newCfg.Limit.AuthFailures.GlobalRequests
			if newCfg.Limit.GlobalBurst > 0 {
				newRateConfig.Global = server.RateLimitBucket{Limit: newCfg.Limit.GlobalBurst, Window: time.Minute}
			}
			newLimiter := server.NewRateLimiter(newRateConfig, trust)
			if logMgr != nil {
				newLimiter.SetLogManager(logMgr)
			}
			srv.SetRateLimiter(newLimiter)
		}
		if slicesContainPrefix(changed, "server.tor.") || slicesContainPrefix(changed, "tor.") {
			torVirtualPort := newCfg.Server.Tor.VirtualPort
			if torVirtualPort == 0 {
				torVirtualPort = 80
			}
			torConfig := tor.TorServiceConfig{
				ConfigDir:                 configDir,
				DataDir:                   dataDirPath,
				LogDir:                    resolvedLogDir,
				Binary:                    newCfg.Server.Tor.Binary,
				UseNetwork:                newCfg.Server.Tor.UseNetwork,
				MaxCircuits:               newCfg.Server.Tor.MaxCircuits,
				CircuitTimeout:            newCfg.Server.Tor.CircuitTimeout,
				StartupTimeout:            newCfg.Server.Tor.StartupTimeout,
				BootstrapTimeout:          newCfg.Server.Tor.BootstrapTimeout,
				SafeLogging:               newCfg.Server.Tor.SafeLogging,
				MaxStreamsPerCircuit:      newCfg.Server.Tor.MaxStreamsPerCircuit,
				CloseCircuitOnStreamLimit: newCfg.Server.Tor.CloseCircuitOnStreamLimit,
				BandwidthRate:             newCfg.Server.Tor.BandwidthRate,
				BandwidthBurst:            newCfg.Server.Tor.BandwidthBurst,
				MaxMonthlyBandwidth:       newCfg.Server.Tor.MaxMonthlyBandwidth,
				NumIntroPoints:            newCfg.Server.Tor.NumIntroPoints,
				VirtualPort:               torVirtualPort,
			}
			if newCfg.Server.Tor.Enabled {
				if err := torMgr.UpdateConfig(torConfig); err != nil {
					return fmt.Errorf("reload Tor configuration: %w", err)
				}
			} else if err := torMgr.Stop(); err != nil {
				return fmt.Errorf("stop disabled Tor service: %w", err)
			}
			if newCfg.Server.Tor.Enabled && torConfig.UseNetwork {
				tor.SetOutboundHTTPClient(torMgr.GetHTTPClient(true))
			} else {
				tor.SetOutboundHTTPClient(nil)
			}
		}
		if slicesContainPrefix(changed, "server.i2p.") {
			i2pConfig := i2p.I2PServiceConfig{
				ConfigDir:        configDir,
				DataDir:          dataDirPath,
				LogDir:           i2pLogDir,
				Enabled:          newCfg.Server.I2P.Enabled,
				Binary:           newCfg.Server.I2P.Binary,
				SAMAddress:       newCfg.Server.I2P.SAMAddress,
				VirtualPort:      newCfg.Server.I2P.VirtualPort,
				InboundLength:    newCfg.Server.I2P.InboundLength,
				OutboundLength:   newCfg.Server.I2P.OutboundLength,
				InboundQuantity:  newCfg.Server.I2P.InboundQuantity,
				OutboundQuantity: newCfg.Server.I2P.OutboundQuantity,
				SignatureType:    newCfg.Server.I2P.SignatureType,
				BootstrapTimeout: newCfg.Server.I2P.BootstrapTimeout,
			}
			if err := i2pMgr.UpdateConfig(i2pConfig); err != nil {
				return fmt.Errorf("reload I2P configuration: %w", err)
			}
		}
		baseURL := newCfg.Server.BaseURL
		if baseURLFlagExplicit {
			baseURL = *baseurlFlag
		}
		baseURL, baseURLErr := config.NormalizeBaseURLPath(baseURL)
		if baseURLErr != nil {
			log.Printf("Warning: invalid --baseurl; using configured server.baseurl")
			baseURL, _ = config.NormalizeBaseURLPath(newCfg.Server.BaseURL)
		}
		srv.ReloadRuntimeConfig(newCfg, baseURL)
		if slicesContainPrefix(changed, "security.allowlist") {
			writeAllowlistConfigAudit(logMgr, activeAllowlistForAudit, newCfg.Security.Allowlist)
			activeAllowlistForAudit = append(activeAllowlistForAudit[:0], newCfg.Security.Allowlist...)
		}
		activeRequestLimiter.SetLimit(newCfg.Limit.MaxActiveRequests.Value)
		if httpSettingsChanged {
			if err := reloadHTTPTimeouts(newCfg); err != nil {
				return err
			}
		}
		return nil
	})
	// Wire the app handler into the Tor hidden-service backend listener now
	// that srv is fully configured. Per AI.md PART 31.1 the onion address
	// is served from a dedicated loopback backend port, never the clearnet
	// HTTP/HTTPS port. Safe to call even if Tor never started or is not
	// available (ServeBackend is a no-op until Start() has run).
	torMgr.ServeBackend(appHandler)

	// Wire the app handler into the I2P eepsite backend listener, mirroring
	// the Tor wiring above (AI.md PART 31.2). Safe to call even if I2P is
	// disabled or never started (ServeBackend is a no-op until Start() has run).
	i2pMgr.ServeBackend(appHandler)

	// Start HTTPS + HTTP-redirect when SSL is enabled, otherwise plain HTTP.
	// Both listeners were bound before privileges were dropped (AI.md PART 23),
	// so the servers here only ever call Serve on an already-open socket.
	if httpsListener != nil {
		// Resolve TLS config from an existing certificate or Let's Encrypt.
		tlsCfg, tlsErr := sslMgr.GetTLSConfig(getSSLDomains())
		if tlsErr != nil {
			if httpListener != nil {
				_ = httpListener.Close()
			}
			_ = httpsListener.Close()
			return &ExitCodeError{Code: exConfig, Err: fmt.Errorf("obtain TLS config: %w", tlsErr)}
		}

		newHTTPSServer = func(read, write, idle time.Duration) *http.Server {
			return &http.Server{
				Handler:      appHandler,
				TLSConfig:    tlsCfg,
				ReadTimeout:  read,
				WriteTimeout: write,
				IdleTimeout:  idle,
			}
		}
		httpsServer = newHTTPSServer(readTimeout, writeTimeout, idleTimeout)

		if httpListener != nil {
			// Dual-port HTTP serves the app and answers ACME HTTP-01 challenges.
			httpHandler := sslMgr.GetHTTPHandler(appHandler, redirectHTTPToHTTPS(trust, httpsPort, getSSLDomains))
			newHTTPServer = func(read, write, idle time.Duration) *http.Server {
				return &http.Server{
					Handler:      httpHandler,
					ReadTimeout:  read,
					WriteTimeout: write,
					IdleTimeout:  idle,
				}
			}
			httpServer = newHTTPServer(readTimeout, writeTimeout, idleTimeout)
		}
		if httpListenAddr == "" {
			if logMgr != nil {
				logMgr.WriteServer("info", fmt.Sprintf("listening on HTTPS %s", httpsListenAddr))
			}
		} else {
			if logMgr != nil {
				logMgr.WriteServer("info", fmt.Sprintf("listening on HTTPS %s (HTTP %s)", httpsListenAddr, httpListenAddr))
			}
		}
	} else {
		// Plain HTTP server on the listener bound while still privileged.
		if httpListener != nil {
			newHTTPServer = func(read, write, idle time.Duration) *http.Server {
				return &http.Server{
					Handler:      appHandler,
					ReadTimeout:  read,
					WriteTimeout: write,
					IdleTimeout:  idle,
				}
			}
			httpServer = newHTTPServer(readTimeout, writeTimeout, idleTimeout)
			if logMgr != nil {
				logMgr.WriteServer("info", fmt.Sprintf("listening on HTTP %s", httpListenAddr))
			}
		}
	}
	reloadHTTPTimeouts = func(newCfg *config.AppConfig) error {
		challengeListenerMu.Lock()
		defer challengeListenerMu.Unlock()
		read := parseDurationOrDefault(newCfg.Limit.ReadTimeout, 30*time.Second)
		write := parseDurationOrDefault(newCfg.Limit.WriteTimeout, 30*time.Second)
		idle := parseDurationOrDefault(newCfg.Limit.IdleTimeout, 120*time.Second)
		type retiringServer struct {
			name   string
			server *http.Server
		}
		var retiring []retiringServer
		if httpHub != nil && httpServer != nil {
			old := httpServer
			next := newHTTPServer(read, write, idle)
			listener := httpHub.Switch()
			httpServer = next
			go func() {
				if err := next.Serve(listener); err != nil && err != http.ErrServerClosed && err != net.ErrClosed {
					errChan <- err
				}
			}()
			retiring = append(retiring, retiringServer{name: "HTTP", server: old})
		}
		if httpsHub != nil && httpsServer != nil {
			old := httpsServer
			next := newHTTPSServer(read, write, idle)
			listener := httpsHub.Switch()
			httpsServer = next
			go func() {
				if err := next.ServeTLS(listener, "", ""); err != nil && err != http.ErrServerClosed && err != net.ErrClosed {
					errChan <- err
				}
			}()
			retiring = append(retiring, retiringServer{name: "HTTPS", server: old})
		}
		if len(retiring) > 0 {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			var drains sync.WaitGroup
			drains.Add(len(retiring))
			for _, retired := range retiring {
				go func(retired retiringServer) {
					defer drains.Done()
					if err := retired.server.Shutdown(ctx); err != nil {
						log.Printf("%s server timeout reload drain failed: %v", retired.name, err)
						_ = retired.server.Close()
					}
				}(retired)
			}
			drains.Wait()
			cancel()
		}
		return nil
	}
	if sched != nil {
		if err := configureSchedulerTasks(sched, cfg.Scheduler.ScheduleTasksConfig); err != nil {
			log.Printf("Warning: apply configured scheduler tasks: %v", err)
		}
		if err := sched.UpdateRunConfig(schedulerConfigFromConfig(cfg.Scheduler)); err != nil {
			log.Printf("Warning: apply scheduler settings: %v", err)
		}
		if err := sched.Start(); err != nil {
			log.Printf("Warning: start scheduler: %v", err)
		} else {
			if srv.HealthHandler != nil {
				srv.HealthHandler.RefreshCoreChecks()
			}
			trivyStatus := "ok"
			if cfg.Data.Trivy.Enabled {
				trivyStatus = trivyMgr.HealthStatus()
			}
			runInitialSecurityDataUpdate(sched, cveMgr.HealthStatus(), trivyStatus, cfg.Data.Trivy.Enabled)
		}
	}
	if torAvailable && !schedulerServerAlreadyRunning {
		torMgr.StartAsync()
		log.Println("Tor hidden service starting (bootstrap runs in the background)")
	} else if !cfg.Server.Tor.Enabled {
		log.Println("Tor hidden service disabled by configuration")
	} else if !torAvailable {
		log.Println("Tor binary not found, hidden service disabled")
	}
	if cfg.Server.I2P.Enabled && !schedulerServerAlreadyRunning {
		i2pMgr.StartAsync()
		log.Println("I2P eepsite starting (provider detection and tunnels run in the background)")
	}
	stopConfigWatch = configMgr.Start()
	runtimeCfg.runtime = &serverRuntime{
		httpServer:  httpServer,
		httpsServer: httpsServer,
		currentHTTPServer: func() *http.Server {
			challengeListenerMu.Lock()
			defer challengeListenerMu.Unlock()
			return httpServer
		},
		currentHTTPSServer: func() *http.Server {
			challengeListenerMu.Lock()
			defer challengeListenerMu.Unlock()
			return httpsServer
		},
		httpHub:          httpHub,
		httpsHub:         httpsHub,
		errChan:          errChan,
		restartRequested: restartRequests,
		onReady: func() {
			if updateAttempt {
				readinessListener := httpListener
				readinessTLS := false
				if sslEnabled && httpsPort == "" && httpsListener != nil {
					readinessListener = httpsListener
					readinessTLS = true
				}
				if err := waitForUpdateReadiness(readinessListener, readinessTLS); err != nil {
					log.Printf("update candidate readiness check failed: %v", err)
				} else if installedUpdate, err := updater.MarkUpdateReady(dataDirPath, Version); err != nil {
					log.Printf("could not write update readiness marker: %v", err)
				} else {
					stopUpdateWatchdog()
					if runtime.GOOS == "windows" && !svc.IsRunningAsService() {
						installedUpdate, err = updater.FinalizeReadyUpdate(dataDirPath, Version)
						if err != nil {
							log.Printf("could not finalize per-user Windows update: %v", err)
						}
					}
					if (runtime.GOOS != "windows" || !svc.IsRunningAsService()) && installedUpdate != nil && err == nil {
						reportInstalledUpdate(installedUpdate, cfg, emailMgr, logMgr)
					}
				}
			}
			hostname, _ := os.Hostname()
			fqdn := applicationFQDN(cfg)
			startupEvent := fmt.Sprintf("INFO: startup event version=%s mode=%s", Version, cfg.Server.Mode)
			log.Print(startupEvent)
			if emailMgr != nil && emailMgr.IsEnabled() && cfg.Notify.Email.Events.Startup {
				sendOperatorEmail(cfg, emailMgr, "startup", map[string]string{
					"app_name": projectName, "app_url": applicationURL(cfg), "fqdn": fqdn,
					"hostname": hostname, "version": Version, "mode": cfg.Server.Mode,
					"timestamp": time.Now().UTC().Format(time.RFC3339),
				})
			}
			// The banner follows successful Serve startup; overlay lookup never
			// delays binding or accepting normal HTTP traffic.
			bannerURLs := serverStartupBannerURLs(httpListener, httpsListener)
			if len(bannerURLs) == 0 {
				log.Printf("WARN: startup URL omitted because no host could be resolved")
			}
			addressWaitDeadline := time.Now().Add(5 * time.Second)
			torAddress := torMgr.WaitForAddress(time.Until(addressWaitDeadline))
			i2pAddress := i2pMgr.WaitForAddress(time.Until(addressWaitDeadline))
			torURL := ""
			i2pURL := ""
			if torAddress != "" {
				torURL = "http://" + torAddress
			} else {
				torMgr.AddAddressHandler(func(address string) {
					if address != "" {
						log.Printf("INFO: Tor hidden service address available: http://%s", address)
					}
				})
			}
			if i2pAddress != "" {
				i2pURL = "http://" + i2pAddress
			} else {
				i2pMgr.AddAddressHandler(func(address string) {
					if address != "" {
						log.Printf("INFO: I2P eepsite address available: http://%s", address)
					}
				})
			}
			runUser, runGroup := effectiveProcessIdentity()
			listenerPorts := serverListenerPorts(httpListener, httpsListener)
			startupTime := i18n.FormatTimeInZone(time.Now(), cfg.Server.I18n.DefaultLanguage, i18n.ServerTimeZone())
			startupBanner := serverbanner.ServerBannerInfo{
				AppName:         binaryName,
				Version:         Version,
				AppMode:         appmode.GetAppModeString(),
				StartupDatetime: startupTime,
				URLs:            bannerURLs,
				OnionURL:        torURL,
				I2PURL:          i2pURL,
				AdminToken:      firstStartToken,
				RunUser:         runUser,
				RunGroup:        runGroup,
				GlobalIP:        srv.PublicIP(),
				GlobalIPv6:      srv.PublicIPv6(),
				ListenerPorts:   listenerPorts,
				Lang:            cfg.Server.I18n.DefaultLanguage,
				ColorFlag:       *colorMode,
			}
			startupLines := make([]string, 0, 5)
			if httpListener != nil {
				line := fmt.Sprintf("Listening on %s", httpListenAddr)
				log.Print(line)
				startupLines = append(startupLines, line)
			}
			if httpsListener != nil {
				line := fmt.Sprintf("Listening on %s", httpsListenAddr)
				log.Print(line)
				startupLines = append(startupLines, line)
			}
			modeLine := fmt.Sprintf("Mode: %s", appmode.GetAppModeString())
			log.Print(modeLine)
			startupLines = append(startupLines, modeLine)
			if torURL != "" {
				line := "Tor: " + torURL
				log.Print(line)
				startupLines = append(startupLines, line)
			}
			if i2pURL != "" {
				line := "I2P: " + i2pURL
				log.Print(line)
				startupLines = append(startupLines, line)
			}
			if firstStartToken != "" {
				line := "Generated server.yml: " + configPath
				log.Print(line)
				startupLines = append(startupLines, line)
			}
			if outputErr := serverbanner.PrintServerStartupConsole(startupBanner, []string{startupEvent}, startupLines); outputErr != nil {
				errChan <- &ExitCodeError{Code: exIoErr, Err: fmt.Errorf("write startup output: %w", outputErr)}
			}
			_ = svc.CloseDaemonStartupOutput()
		},
		onLogReopen: func() {
			log.Println("Received SIGUSR1, reopening logs...")
			if logMgr != nil {
				if err := logMgr.Rotate(); err != nil {
					log.Printf("log reopen error: %v", err)
				}
				logMgr.WriteServer("info", "logs reopened (SIGUSR1)")
			}
		},
		onStatusDump: func() {
			log.Println("Received SIGUSR2, dumping status...")
			if srv.HealthHandler != nil {
				h := srv.HealthHandler.HealthSnapshot()
				log.Printf("status: status=%s mode=%s uptime=%s requests_total=%d",
					h.Status, h.Mode, h.Uptime, h.Stats.RequestsTotal)
				if logMgr != nil {
					logMgr.WriteServer("info", fmt.Sprintf(
						"status dump (SIGUSR2): status=%s mode=%s uptime=%s requests_total=%d",
						h.Status, h.Mode, h.Uptime, h.Stats.RequestsTotal))
				}
			}
		},
		onShutdown: func(cause error) {
			stopConfigWatch()
			gracefulShutdownRequested.Store(cause == nil)
			log.Println("Received shutdown signal or cancellation; draining server gracefully...")
			if logMgr != nil {
				logMgr.WriteServer("info", "received shutdown signal or cancellation")
			}
		},
		markShuttingDown: func() {
			if srv.HealthHandler != nil {
				srv.HealthHandler.MarkShuttingDown()
			}
		},
		cleanup: func(ctx context.Context) error {
			hostname, _ := os.Hostname()
			fqdn := applicationFQDN(cfg)
			reason := "signal"
			if updateRestartRequested.Load() {
				reason = "update restart"
			}
			if gracefulShutdownRequested.Load() {
				log.Printf("INFO: shutdown event reason=%s version=%s", reason, Version)
			}
			if gracefulShutdownRequested.Load() && emailMgr != nil && emailMgr.IsEnabled() && cfg.Notify.Email.Events.Shutdown {
				sendOperatorEmailWithTimeout(cfg, emailMgr, "shutdown", map[string]string{
					"app_name": projectName, "app_url": applicationURL(cfg), "fqdn": fqdn,
					"hostname": hostname, "version": Version, "mode": cfg.Server.Mode,
					"reason": reason, "timestamp": time.Now().UTC().Format(time.RFC3339),
				}, 5*time.Second)
			}
			stopConfigWatch()
			trustCancel()
			var cleanupErr error
			if stopErr := torMgr.Stop(); stopErr != nil {
				cleanupErr = errors.Join(cleanupErr, fmt.Errorf("stop Tor: %w", stopErr))
			}
			if stopErr := i2pMgr.Stop(); stopErr != nil {
				cleanupErr = errors.Join(cleanupErr, fmt.Errorf("stop I2P: %w", stopErr))
			}
			sched.Stop()
			databaseShutdownCtx, cancelDatabaseShutdown := context.WithTimeout(ctx, 5*time.Second)
			if stopErr := srv.StopRateLimiterWithContext(databaseShutdownCtx); stopErr != nil {
				cleanupErr = errors.Join(cleanupErr, fmt.Errorf("flush rate-limit counters: %w", stopErr))
			}
			if statsErr := srv.StopRequestStats(databaseShutdownCtx); statsErr != nil {
				cleanupErr = errors.Join(cleanupErr, fmt.Errorf("flush request statistics: %w", statsErr))
			}
			if active := activeServerDB.Load(); active != nil {
				if closeErr := active.CloseWithContext(databaseShutdownCtx); closeErr != nil {
					cleanupErr = errors.Join(cleanupErr, fmt.Errorf("close server database: %w", closeErr))
				}
				activeServerDB.CompareAndSwap(active, nil)
			}
			cancelDatabaseShutdown()
			close(metricsStop)
			log.Println("Graceful shutdown complete")
			if logMgr != nil {
				logMgr.WriteServer("info", "graceful shutdown complete")
				logMgr.Close()
			}
			removePIDFile(pidFile)
			if updateRestartRequested.Load() {
				return &ExitCodeError{Code: exTempFail}
			}
			return cleanupErr
		},
	}
	if stagedStartup != nil {
		stagedStartup.listenersTransferred = true
	}
	return run(ctx, runtimeCfg)
}

func generateRuntimeSecrets(cfg *config.AppConfig, logMgr *applog.Manager) error {
	if cfg == nil {
		return fmt.Errorf("missing configuration")
	}
	var generated []string
	for name, token := range map[string]*string{
		"prometheus": &cfg.Server.Metrics.Auth.Tokens.Prometheus,
		"grafana":    &cfg.Server.Metrics.Auth.Tokens.Grafana,
		"loki":       &cfg.Server.Metrics.Auth.Tokens.Loki,
	} {
		if *token != "" {
			continue
		}
		value, err := generateTokenWithPrefix("mtr")
		if err != nil {
			return fmt.Errorf("generate %s metrics token: %w", name, err)
		}
		*token = value
		generated = append(generated, "server.metrics.auth.tokens."+name)
	}
	for _, webhook := range contactWebhookSecrets(cfg) {
		if webhook.url != "" && webhook.secret == "" {
			generated = append(generated, webhook.key)
		}
	}
	config.EnsureContactWebhookSecrets(cfg)
	if len(generated) == 0 {
		return nil
	}
	if err := config.SaveGeneratedRuntimeSecrets(); err != nil {
		return fmt.Errorf("persist generated metrics tokens: %w", err)
	}
	for _, name := range generated {
		if err := writeGeneratedSecretAudit(logMgr, name); err != nil {
			return err
		}
	}
	return nil
}

func writeGeneratedSecretAudit(logMgr *applog.Manager, key string) error {
	if logMgr == nil {
		return fmt.Errorf("cannot audit generated secret %s without audit log manager", key)
	}
	logMgr.WriteAuditEvent("", "config.secret_generated", "config", "info", "success", "", map[string]any{"key": key})
	return nil
}

type contactWebhookSecret struct {
	key    string
	url    string
	secret string
}

func contactWebhookSecrets(cfg *config.AppConfig) []contactWebhookSecret {
	roles := []struct {
		name string
		cfg  config.ContactEntry
	}{
		{"admin", cfg.Server.Contact.Admin},
		{"security", cfg.Server.Contact.Security},
		{"abuse", cfg.Server.Contact.Abuse},
		{"general", cfg.Server.Contact.General},
	}
	var secrets []contactWebhookSecret
	for _, role := range roles {
		for channel, values := range map[string][2]string{
			"telegram":   {role.cfg.Webhooks.Telegram, role.cfg.Webhooks.TelegramSecret},
			"discord":    {role.cfg.Webhooks.Discord, role.cfg.Webhooks.DiscordSecret},
			"slack":      {role.cfg.Webhooks.Slack, role.cfg.Webhooks.SlackSecret},
			"mattermost": {role.cfg.Webhooks.Mattermost, role.cfg.Webhooks.MattermostSecret},
			"pushover":   {role.cfg.Webhooks.Pushover, role.cfg.Webhooks.PushoverSecret},
			"gotify":     {role.cfg.Webhooks.Gotify, role.cfg.Webhooks.GotifySecret},
			"generic":    {role.cfg.Webhooks.Generic, role.cfg.Webhooks.GenericSecret},
		} {
			secrets = append(secrets, contactWebhookSecret{
				key: "contact." + role.name + ".webhooks_" + channel + "_secret", url: values[0], secret: values[1],
			})
		}
		for channel, transport := range role.cfg.Webhooks.Custom {
			secrets = append(secrets, contactWebhookSecret{
				key: "contact." + role.name + ".webhooks_" + channel + "_secret",
				url: transport.URL, secret: transport.Secret,
			})
		}
	}
	return secrets
}

func syncDNSCredentialState(conn *db.Store, cfg *config.AppConfig) error {
	provider := cfg.Server.SSL.LetsEncrypt.DNSProvider
	values := cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values
	fingerprint := ""
	if len(values) > 0 || provider != "" {
		var err error
		fingerprint, err = config.DNSCredentialsFingerprint(provider, cfg.Security.EncryptionKey, values)
		if err != nil {
			return err
		}
	}
	var previous string
	err := conn.QueryRow(`SELECT value FROM app_secrets WHERE name = 'dns_credentials_fingerprint'`).Scan(&previous)
	if err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("read DNS credential fingerprint: %w", err)
	}
	if err == nil && previous != fingerprint {
		if _, err := conn.Exec(`DELETE FROM app_secrets WHERE name = 'dns_validated_at'`); err != nil {
			return fmt.Errorf("clear DNS validation timestamp: %w", err)
		}
	}
	if _, err := conn.Exec(`INSERT INTO app_secrets (name, value, updated_at) VALUES ('dns_credentials_fingerprint', ?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, fingerprint, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("store DNS credential fingerprint: %w", err)
	}
	return nil
}

func syncReloadedDNSCredentialState(conn *db.Store, cfg *config.AppConfig) error {
	if conn == nil {
		return nil
	}
	return syncDNSCredentialState(conn, cfg)
}

func validateStartupDNSCredentials(cfg *config.AppConfig) error {
	if cfg == nil || ssl.ParseChallenge(cfg.Server.SSL.LetsEncrypt.Challenge) != "dns-01" {
		return nil
	}
	manager := ssl.NewSSLManager(ssl.SSLManagerConfig{
		EncryptionKey: cfg.Security.EncryptionKey,
		LetsEncrypt: ssl.LetsEncryptConfig{
			DNSProvider:    cfg.Server.SSL.LetsEncrypt.DNSProvider,
			DNSCredentials: cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values,
		},
	})
	return manager.ValidateDNSCredentials()
}

// parseDurationOrDefault parses a duration string (e.g. "30s", "2m") and
// returns the fallback value when the string is empty or unparseable.
func parseDurationOrDefault(s string, fallback time.Duration) time.Duration {
	if s == "" {
		return fallback
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		log.Printf("Warning: invalid timeout %q, using default %s", s, fallback)
		return fallback
	}
	return d
}

func printHelp(binaryName, lang string) error {
	locales := i18n.DefaultLocales()
	if err := writeStandardOutput("%s\n", i18n.TranslateFormat(lang, "cli.main_help", "binary", binaryName, "version", Version, "locales", strings.Join(locales, ", "))); err != nil {
		return err
	}
	return printExitCodeHelp(lang, commandExitCodeHelp("binary"))
}

func printVersion(binaryName, lang string) error {
	if err := writeStandardOutput("%s\n", versionHeader(binaryName, Version, CommitID)); err != nil {
		return err
	}
	for _, line := range versionInfoLines(lang, BuildDate, runtime.Version(), runtime.GOOS, runtime.GOARCH) {
		if err := writeStandardOutput("%s\n", line); err != nil {
			return err
		}
	}
	return nil
}

func writeStandardOutput(format string, values ...any) error {
	output := standardOutput()
	_, err := fmt.Fprintf(output, format, values...)
	return err
}

func writeStdoutFailure(stderr io.Writer, err error) error {
	_, writeErr := fmt.Fprintf(stderr, "Error: cannot write to standard output: %v\n", err)
	return writeErr
}

// applyModeString parses a mode string (from the MODE env var or the --mode
// flag) via appmode.ParseModeWithDebugAlias and applies it to cfg.Server.Mode
// per AI.md PART 6. When the string is the "debug" alias, DEBUG is forced on
// unless it was already explicitly set — an explicit DEBUG env var or
// --debug flag always wins over the alias. Returns the parse error (if any)
// unchanged so callers can report it in their own format.
func applyModeString(cfg *config.AppConfig, modeStr string) error {
	resolvedMode, impliedDebug, err := appmode.ParseModeWithDebugAlias(modeStr)
	if err != nil {
		return err
	}
	cfg.Server.Mode = string(resolvedMode)
	appmode.SetAppMode(string(resolvedMode))
	if impliedDebug {
		if debugEnv, set := os.LookupEnv("DEBUG"); !set || debugEnv == "" {
			if err := os.Setenv("DEBUG", "true"); err != nil {
				return fmt.Errorf("set DEBUG for debug mode: %w", err)
			}
		}
	}
	return nil
}

func applyResolvedDebugMode(mode string, debugFlagSet, debugFlag bool, debugEnvValue string, debugEnvSet bool) error {
	switch {
	case debugFlagSet:
		appmode.SetAppMode(mode)
		appmode.SetDebugEnabled(debugFlag)
		return os.Setenv("DEBUG", strconv.FormatBool(debugFlag))
	case debugEnvSet && debugEnvValue != "":
		appmode.SetAppMode(mode)
		appmode.SetDebugEnabled(config.ParseBoolOrDefault("DEBUG", debugEnvValue, strings.EqualFold(strings.TrimSpace(mode), "debug")))
		return os.Setenv("DEBUG", debugEnvValue)
	case strings.EqualFold(strings.TrimSpace(mode), "debug"):
		appmode.SetAppMode(mode)
		appmode.SetDebugEnabled(true)
		return os.Setenv("DEBUG", "true")
	default:
		appmode.SetAppMode(mode)
		appmode.SetDebugEnabled(false)
		return os.Unsetenv("DEBUG")
	}
}

// getLanguage resolves the output language using the priority chain from AI.md PART 30.
func getLanguage(flagLang, configuredLang string) string {
	if flagLang != "" {
		return validateLang(flagLang)
	}
	if configuredLang != "" && !strings.EqualFold(strings.TrimSpace(configuredLang), "auto") {
		return validateLang(configuredLang)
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

// handleShellCommand handles --shell completions/init commands
func handleShellCommand(cmd, binaryName, lang string) error {
	args := flag.Args()
	shell := ""
	if len(args) > 0 {
		shell = args[0]
	}
	if shell == "" {
		// Auto-detect shell from SHELL env
		shell = filepath.Base(os.Getenv("SHELL"))
	}

	switch cmd {
	case "completions":
		if err := printShellCompletions(binaryName, shell, lang); err != nil {
			if ExitCode(err, 0) == exUsage {
				return err
			}
			return &ExitCodeError{Code: exIoErr, Err: err}
		}
		return nil
	case "init":
		if err := printShellInit(binaryName, shell, lang); err != nil {
			if ExitCode(err, 0) == exUsage {
				return err
			}
			return &ExitCodeError{Code: exIoErr, Err: err}
		}
		return nil
	case "--help", "-h", "help":
		if err := writeStandardOutput("%s\n", i18n.TranslateFormat(lang, "cli.shell_help", "binary", binaryName)); err != nil {
			return &ExitCodeError{Code: exIoErr, Err: err}
		}
		return nil
	default:
		return &ExitCodeError{Code: exUsage, Err: errors.New(i18n.TranslateFormat(lang, "cli.shell_unknown", "shell", cmd))}
	}
}

func printShellCompletions(binaryName, shell, lang string) error {
	switch shell {
	case "bash":
		if err := writeStandardOutput(`_%s_completions() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local opts="-h -v --help --version --status --config --data --cache --log --backup --pid --port --address --baseurl --mode --service --maintenance --update --shell --debug --color --lang --daemon"
    local index
    local next_index
    local arg
    local allow_backup_modifiers=1
    for ((index = 1; index + 1 < COMP_CWORD; index++)); do
        if [[ "${COMP_WORDS[index]}" == "--maintenance" || "${COMP_WORDS[index]}" == "-maintenance" ]]; then
            [[ "${COMP_WORDS[index + 1]}" == "backup" ]] || continue
            next_index=$((index + 2))
        elif [[ "${COMP_WORDS[index]}" == "--maintenance=backup" || "${COMP_WORDS[index]}" == "-maintenance=backup" ]]; then
            next_index=$((index + 1))
        else
            continue
        fi
            while (( next_index < COMP_CWORD )); do
                arg="${COMP_WORDS[next_index]}"
                case "$arg" in
                    --include-ssl|--include-data) next_index=$((next_index + 1));;
                    --address|--baseurl|--backup|--cache|--color|--config|--data|--lang|--log|--maintenance|--mode|--pid|--port|--service|--shell|--update|-address|-baseurl|-backup|-cache|-color|-config|-data|-lang|-log|-maintenance|-mode|-pid|-port|-service|-shell|-update) next_index=$((next_index + 2));;
                    -*) next_index=$((next_index + 1));;
                    *) [[ "$arg" == "test" ]] && allow_backup_modifiers=0; break;;
                esac
            done
            if (( allow_backup_modifiers )); then opts+=" --include-ssl --include-data"; fi
            break
    done
    COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
}
complete -F _%s_completions %s
`, binaryName, binaryName, binaryName); err != nil {
			return err
		}
	case "zsh":
		if err := writeStandardOutput(`#compdef %s
_arguments \
    '-h' \
    '--help' \
    '-v' \
    '--version' \
    '--status' \
    '--config:directory:_files -/' \
    '--data:directory:_files -/' \
    '--port:port:' \
    '--address:address:' \
    '--mode:(production development debug)' \
    '--debug' \
    '--daemon' \
    '--color:(auto on off)' \
		    '--service:(start stop restart reload --install --uninstall --disable --help)' \
		    '--maintenance:(backup restore update mode setup pgp secret security token data compliance scheduler config email tor --help)' \
    '--update:(check yes branch --help)' \
    '--shell:(completions init --help)' \
    '--cache:directory:_files -/' \
    '--log:directory:_files -/' \
    '--backup:directory:_files -/' \
    '--pid:file:_files' \
    '--baseurl:path:' \
    '--lang:code:'
for ((i=1; i<CURRENT; i++)); do
    if [[ ${words[i]} == '--maintenance' || ${words[i]} == '-maintenance' ]]; then
        [[ ${words[i+1]} == 'backup' ]] || continue
        local next_index=$((i + 2))
    elif [[ ${words[i]} == '--maintenance=backup' || ${words[i]} == '-maintenance=backup' ]]; then
        local next_index=$((i + 1))
    else
        continue
    fi
        local allow_backup_modifiers=1
        while (( next_index < CURRENT )); do
            case ${words[next_index]} in
                --include-ssl|--include-data) ((next_index+=1));;
                --address|--baseurl|--backup|--cache|--color|--config|--data|--lang|--log|--maintenance|--mode|--pid|--port|--service|--shell|--update|-address|-baseurl|-backup|-cache|-color|-config|-data|-lang|-log|-maintenance|-mode|-pid|-port|-service|-shell|-update) ((next_index+=2));;
                -*) ((next_index+=1));;
                *) [[ ${words[next_index]} == 'test' ]] && allow_backup_modifiers=0; break;;
            esac
        done
        if (( allow_backup_modifiers )); then
            _arguments '--include-ssl[Include SSL/TLS private keys in backup]' '--include-data[Include full data directory in backup]'
        fi
        break
done
`, binaryName); err != nil {
			return err
		}
	case "fish":
		if err := writeStandardOutput("%s", strings.ReplaceAll(`complete -c %s -l help
complete -c %s -l version
complete -c %s -l status
complete -c %s -l config -ra '(__fish_complete_directories)'
complete -c %s -l data -ra '(__fish_complete_directories)'
complete -c %s -l cache -ra '(__fish_complete_directories)'
complete -c %s -l log -ra '(__fish_complete_directories)'
complete -c %s -l backup -ra '(__fish_complete_directories)'
complete -c %s -l pid -r
complete -c %s -l port
complete -c %s -l address
complete -c %s -l baseurl -r
complete -c %s -l mode -xa 'production development debug'
complete -c %s -l debug
complete -c %s -l daemon
complete -c %s -l color -xa 'auto on off'
complete -c %s -l lang -r
complete -c %s -l service -xa 'start stop restart reload --install --uninstall --disable --help'
complete -c %s -l maintenance -xa 'backup restore update mode setup pgp secret security token data compliance scheduler config email tor --help'
complete -c %s -l update -xa 'check yes branch --help'
complete -c %s -l shell -xa 'completions init --help'
function __ipgaze_maintenance_backup_creation
    set -l args (commandline -opc)
    set -l arg_count (count $args)
    for i in (seq $arg_count)
        set -l command_index 0
        if test "$args[$i]" = '--maintenance' -o "$args[$i]" = '-maintenance'
            set command_index (math $i + 1)
            if test "$args[$command_index]" != 'backup'
                continue
            end
        else if test "$args[$i]" = '--maintenance=backup' -o "$args[$i]" = '-maintenance=backup'
            set command_index $i
        else
            continue
        end
        set -l next_index (math $command_index + 1)
        while test $next_index -le $arg_count
            if contains -- "$args[$next_index]" --include-data --include-ssl
                set next_index (math $next_index + 1)
                continue
            end
            if string match -q -- '-*' "$args[$next_index]"
                if contains -- "$args[$next_index]" --address --baseurl --backup --cache --color --config --data --lang --log --maintenance --mode --pid --port --service --shell --update -address -baseurl -backup -cache -color -config -data -lang -log -maintenance -mode -pid -port -service -shell -update
                    set next_index (math $next_index + 2)
                else
                    set next_index (math $next_index + 1)
                end
                continue
            end
            test "$args[$next_index]" != 'test'
            return $status
        end
        return 0
    end
    return 1
end
complete -c %s -n '__ipgaze_maintenance_backup_creation' -l include-ssl
complete -c %s -n '__ipgaze_maintenance_backup_creation' -l include-data
`, "%s", binaryName)); err != nil {
			return err
		}
	case "sh", "dash", "ksh":
		return &ExitCodeError{Code: 2, Err: errors.New(i18n.TranslateFormat(lang, "cli.error_no_completion_shell", "shell", shell))}
	case "powershell", "pwsh":
		if err := writeStandardOutput(`Register-ArgumentCompleter -Native -CommandName %s -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $options = @('-h','--help','-v','--version','--status','--config','--data','--cache','--log','--backup','--pid','--port','--address','--baseurl','--mode','--service','--maintenance','--update','--shell','--debug','--color','--lang','--daemon')
    $elements = @($commandAst.CommandElements | ForEach-Object { $_.ToString() })
    for ($index = 0; $index + 1 -lt $elements.Count; $index++) {
        if ($elements[$index] -in @('--maintenance','-maintenance') -and $elements[$index + 1] -eq 'backup') {
            $nextIndex = $index + 2
        } elseif ($elements[$index] -in @('--maintenance=backup','-maintenance=backup')) {
            $nextIndex = $index + 1
        } else { continue }
            $allowBackupModifiers = $true
            while ($nextIndex -lt $elements.Count) {
                $argument = $elements[$nextIndex]
                if ($argument -in @('--include-ssl','--include-data')) { $nextIndex++; continue }
                if ($argument -in @('--address','--baseurl','--backup','--cache','--color','--config','--data','--lang','--log','--maintenance','--mode','--pid','--port','--service','--shell','--update','-address','-baseurl','-backup','-cache','-color','-config','-data','-lang','-log','-maintenance','-mode','-pid','-port','-service','-shell','-update')) { $nextIndex += 2; continue }
                if ($argument.StartsWith('-')) { $nextIndex++; continue }
                if ($argument -eq 'test') { $allowBackupModifiers = $false }
                break
            }
            if ($allowBackupModifiers) { $options += @('--include-ssl','--include-data') }
            break
    }
    $options |
        Where-Object { $_ -like "$wordToComplete*" } |
        ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }
}
`, binaryName); err != nil {
			return err
		}
	default:
		return &ExitCodeError{Code: exUsage, Err: errors.New(i18n.TranslateFormat(lang, "cli.shell_unknown", "shell", shell))}
	}
	return nil
}

func printShellInit(binaryName, shell, lang string) error {
	switch shell {
	case "bash":
		return writeStandardOutput("source <(%s --shell completions bash)\n", binaryName)
	case "zsh":
		return writeStandardOutput("eval \"$(%s --shell completions zsh)\"\n", binaryName)
	case "fish":
		return writeStandardOutput("%s --shell completions fish | source\n", binaryName)
	case "sh", "dash", "ksh":
		return writeStandardOutput("# %s\n", i18n.TranslateFormat(lang, "cli.shell_init_no_completion", "shell", shell))
	case "powershell", "pwsh":
		return writeStandardOutput("Invoke-Expression (& %s --shell completions %s)\n", binaryName, shell)
	default:
		return &ExitCodeError{Code: exUsage, Err: errors.New(i18n.TranslateFormat(lang, "cli.shell_unknown", "shell", shell))}
	}
}

func fetchHealthReport(port, lang string) (model.HealthResponse, []byte, error) {
	return fetchHealthReportWithTLS(port, lang, false)
}

func fetchHealthReportWithTLS(port, lang string, useTLS bool) (model.HealthResponse, []byte, error) {
	scheme := "http"
	transport := &http.Transport{Proxy: nil}
	if useTLS {
		scheme = "https"
		transport.TLSClientConfig = loopbackTLSConfig()
	}
	url := fmt.Sprintf("%s://127.0.0.1:%s/server/healthz", scheme, port)
	request, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return model.HealthResponse{}, nil, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", lang)
	request.Header.Set("User-Agent", fmt.Sprintf("%s/%s", projectName, Version))
	client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
	response, err := httpretry.Do(context.Background(), client, request, 3, time.Second, true)
	if err != nil {
		return model.HealthResponse{}, nil, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return model.HealthResponse{}, nil, fmt.Errorf("read health report: %w", err)
	}
	var report model.HealthResponse
	if err := json.Unmarshal(body, &report); err != nil {
		return model.HealthResponse{}, nil, fmt.Errorf("decode health report: %w", err)
	}
	if report.Status == "" {
		return model.HealthResponse{}, nil, errors.New("health report has no status")
	}
	body = append(bytes.TrimSpace(body), '\n')
	if response.StatusCode != http.StatusOK && report.Status == "healthy" {
		return model.HealthResponse{}, nil, fmt.Errorf("health endpoint returned HTTP %d", response.StatusCode)
	}
	return report, body, nil
}

func checkHealth(port string) error {
	useTLS := localListenerUsesTLS(port)
	scheme := "http"
	transport := &http.Transport{Proxy: nil}
	if useTLS {
		scheme = "https"
		transport.TLSClientConfig = loopbackTLSConfig()
	}
	url := fmt.Sprintf("%s://127.0.0.1:%s/server/healthz", scheme, port)
	client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
	request, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	request.Header.Set("User-Agent", commonversion.ServerUserAgent())
	response, err := httpretry.Do(context.Background(), client, request, 3, time.Second, true)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("health check returned status %d", response.StatusCode)
	}
	return nil
}

func checkSchedulerSelfHealth(parent context.Context, listener net.Listener, tlsEnabled bool, apiVersion string) error {
	if listener == nil {
		return errors.New("healthcheck_self: server listener is unavailable")
	}
	host, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		return fmt.Errorf("healthcheck_self: resolve listener: %w", err)
	}
	if host == "" || host == "0.0.0.0" {
		host = "127.0.0.1"
	} else if host == "::" {
		host = "::1"
	}
	if apiVersion == "" {
		apiVersion = "v1"
	}
	scheme := "http"
	transport := &http.Transport{Proxy: nil}
	if tlsEnabled {
		scheme = "https"
		transport.TLSClientConfig = loopbackTLSConfig()
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	endpoint := fmt.Sprintf("%s://%s/api/%s/server/healthz", scheme, net.JoinHostPort(host, port), apiVersion)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	request.Header.Set("User-Agent", commonversion.ServerUserAgent())
	response, err := httpretry.Do(ctx, &http.Client{Transport: transport}, request, 3, time.Second, true)
	if err != nil {
		return fmt.Errorf("healthcheck_self: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusServiceUnavailable {
		return fmt.Errorf("healthcheck_self: HTTP %d", response.StatusCode)
	}
	return nil
}

func waitForUpdateReadiness(listener net.Listener, tlsEnabled bool) error {
	if listener == nil {
		return errors.New("readiness listener is unavailable")
	}
	host, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		return fmt.Errorf("resolve readiness listener: %w", err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	scheme := "http"
	transport := &http.Transport{Proxy: nil}
	if tlsEnabled {
		scheme = "https"
		// This probe is pinned to the listener's local socket; certificate
		// hostname validation is not meaningful for that loopback request.
		//nolint:gosec
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	endpoint := scheme + "://" + net.JoinHostPort(host, port) + "/server/healthz"
	deadline := time.Now().Add(55 * time.Second)
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	var lastErr error
	for time.Now().Before(deadline) {
		request, requestErr := http.NewRequest(http.MethodGet, endpoint, nil)
		if requestErr != nil {
			return requestErr
		}
		request.Header.Set("Accept", "application/json")
		request.Header.Set("User-Agent", commonversion.ServerUserAgent())
		response, requestErr := client.Do(request)
		if requestErr == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return nil
			}
			lastErr = fmt.Errorf("readiness endpoint returned HTTP %d", response.StatusCode)
		} else {
			lastErr = requestErr
		}
		time.Sleep(time.Second)
	}
	if lastErr == nil {
		lastErr = errors.New("readiness endpoint did not respond")
	}
	return fmt.Errorf("local readiness check timed out: %w", lastErr)
}

func handleServiceCommand(cmd string, dirs paths.Directories) {
	// Service install/uninstall require elevated privileges per AI.md PART 23.
	// Attempt escalation if needed and the user can escalate.
	if (cmd == "--install" || cmd == "--uninstall") && !isElevated() {
		if canEscalate() {
			if err := execElevated(os.Args); err != nil {
				fmt.Fprintln(os.Stderr, i18n.TranslateFormat(activeOutputLanguage, "cli.escalation_failed", "error", err.Error()))
				os.Exit(exNoPerm)
			}
			return
		}
		// The service manager selects a per-user unit or agent when the current
		// account cannot install a system service.
		if cmd == "--install" && !hasUserServiceInstallPath(runtime.GOOS, svc.DetectServiceManager()) {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(activeOutputLanguage, "cli.requires_privileges", "action", "install a service; no user-service manager is available on this platform"))
			os.Exit(exNoPerm)
		}
	}

	s := svc.NewSystemServiceManager()
	s.SetLanguage(activeOutputLanguage)
	var err error
	switch cmd {
	case "start":
		err = s.Start()
	case "stop":
		err = s.Stop()
	case "restart":
		err = s.Restart()
	case "reload":
		err = s.Reload()
	case "--install":
		if err = prepareSystemServiceInstall(dirs); err == nil {
			err = s.InstallWithDirectories(dirs)
		}
	case "--uninstall":
		// Confirmation prompt is handled inside Uninstall().
		err = s.UninstallWithDirectories(dirs)
	case "--disable":
		err = s.Disable()
	case "--help", "-h", "help":
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.service_help"))
		if statusErr := s.Status(); statusErr != nil {
			log.Printf("service status failed: %v", statusErr)
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(activeOutputLanguage, "cli.service_status_error", "error", i18n.Translate(activeOutputLanguage, "cli.service_error_detail")))
		}
	default:
		printMaintenanceUsageError(i18n.TranslateFormat(activeOutputLanguage, "cli.service_unknown", "command", cmd))
		os.Exit(exUsage)
	}
	if err != nil {
		if errors.Is(err, svc.ErrServiceReloadOutput) {
			writeStdoutFailure(os.Stderr, err)
			os.Exit(exIoErr)
		}
		if cmd == "reload" && errors.Is(err, svc.ErrServiceNotInstalled) {
			fmt.Fprintln(os.Stderr, i18n.Translate(activeOutputLanguage, "cli.service_reload_not_installed"))
			os.Exit(exGeneral)
		}
		log.Printf("service command %s failed: %v", cmd, err)
		fmt.Fprintln(os.Stderr, serviceCommandErrorOutput(activeOutputLanguage, cmd))
		os.Exit(exOsErr)
	}
}

func serviceCommandErrorOutput(language, command string) string {
	return i18n.TranslateFormat(language, "cli.service_failed", "command", command, "error", i18n.Translate(language, "cli.service_error_detail"))
}

// resolveRateBucket converts one server.yml rate-limit bucket into a runtime
// bucket, falling back to the supplied default when the configured values are
// missing or non-positive (AI.md PART 12 "Rate Limiting").
func resolveRateBucket(cfgBucket config.RateLimitBucketConfig, fallback server.RateLimitBucket) server.RateLimitBucket {
	bucket := fallback
	if cfgBucket.Requests > 0 {
		bucket.Limit = cfgBucket.Requests
	}
	if cfgBucket.Window > 0 {
		bucket.Window = time.Duration(cfgBucket.Window) * time.Second
	}
	return bucket
}

func slicesContainPrefix(values []string, prefix string) bool {
	for _, value := range values {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

// buildLogConfig converts cfg.Server.Logging into an applog.LoggerConfig, ready to
// pass to applog.NewManager. Shared by the normal server-start path and by
// maintenance subcommands (e.g. `--maintenance pgp`) that need their own
// audit-log manager before the main server's log manager exists.
func buildLogConfig(cfg *config.AppConfig) applog.LoggerConfig {
	logging := cfg.Server.Logging
	remote := logging.Remote
	redactValues := configuredRemoteRedactionValues(cfg)
	resolve := func(name string, file *config.LogFileConfig) {
		if file.Filename == "" {
			file.Filename = name + ".log"
		}
		if file.Custom == "" {
			file.Custom = logging.Defaults.Custom
		}
		if file.Rotate == "" {
			file.Rotate = logging.Defaults.Rotate
		}
		if file.Keep == "" {
			file.Keep = logging.Defaults.Keep
		}
	}
	resolve("access", &logging.Access)
	resolve("server", &logging.Server)
	resolve("error", &logging.Error)
	resolve("app", &logging.App)
	resolve("auth", &logging.Auth)
	resolve("audit", &logging.Audit.LogFileConfig)
	resolve("security", &logging.Security)
	resolve("debug", &logging.Debug)
	logging.Audit.Keep = auditKeepWithComplianceFloor(logging.Audit.Keep, cfg.Compliance.MinimumAuditRetentionMonths())
	protocols := make(map[string]map[string]applog.LogFileConfig, len(logging.Protocol))
	for service, streams := range logging.Protocol {
		protocols[service] = make(map[string]applog.LogFileConfig, len(streams))
		for stream, file := range streams {
			protocols[service][stream] = applog.LogFileConfig{
				Enabled: true, Filename: file.Filename, Format: file.Format,
				Rotate: logging.Defaults.Rotate, Keep: logging.Defaults.Keep,
			}
		}
	}
	auditMode := os.FileMode(0o600)
	if auditPermissionsSystemMode.Load() && strings.TrimSpace(logging.Audit.Group) != "" {
		if _, lookupErr := user.LookupGroup(logging.Audit.Group); lookupErr == nil {
			auditMode = 0o640
		}
	}
	return applog.LoggerConfig{
		Level: effectiveLogLevel(cfg),
		// Syslog and CEF lines carry the process identity (AI.md PART 11).
		Program: projectName,
		Version: Version,
		Access: applog.LogFileConfig{
			Enabled:  logging.Access.Enabled,
			Filename: logging.Access.Filename,
			Format:   logging.Access.Format,
			Custom:   logging.Access.Custom,
			Rotate:   logging.Access.Rotate,
			Keep:     logging.Access.Keep,
		},
		Server: applog.LogFileConfig{
			Enabled:  logging.Server.Enabled,
			Filename: logging.Server.Filename,
			Format:   logging.Server.Format,
			Custom:   logging.Server.Custom,
			Rotate:   logging.Server.Rotate,
			Keep:     logging.Server.Keep,
		},
		Error: applog.LogFileConfig{
			Enabled:  logging.Error.Enabled,
			Filename: logging.Error.Filename,
			Format:   logging.Error.Format,
			Custom:   logging.Error.Custom,
			Rotate:   logging.Error.Rotate,
			Keep:     logging.Error.Keep,
		},
		App: applog.LogFileConfig{
			Enabled:  logging.App.Enabled,
			Filename: logging.App.Filename,
			Format:   logging.App.Format,
			Custom:   logging.App.Custom,
			Rotate:   logging.App.Rotate,
			Keep:     logging.App.Keep,
		},
		Auth: applog.LogFileConfig{
			Enabled:  logging.Auth.Enabled,
			Filename: logging.Auth.Filename,
			Format:   logging.Auth.Format,
			Custom:   logging.Auth.Custom,
			Rotate:   logging.Auth.Rotate,
			Keep:     logging.Auth.Keep,
		},
		Audit: applog.AuditLogConfig{
			LogFileConfig: applog.LogFileConfig{
				Enabled:  logging.Audit.Enabled,
				Filename: logging.Audit.Filename,
				Format:   logging.Audit.Format,
				Custom:   logging.Audit.Custom,
				Rotate:   logging.Audit.Rotate,
				Keep:     logging.Audit.Keep,
				FileMode: auditMode,
			},
			Compress:         logging.Audit.Compress,
			IncludeUserAgent: logging.Audit.IncludeUserAgent,
			Events: applog.AuditEventFilter{
				Configuration: logging.Audit.Events.Configuration,
				Security:      logging.Audit.Events.Security,
				Backup:        logging.Audit.Events.Backup,
				Server:        logging.Audit.Events.Server,
			},
		},
		Security: applog.LogFileConfig{
			Enabled:  logging.Security.Enabled,
			Filename: logging.Security.Filename,
			Format:   logging.Security.Format,
			Custom:   logging.Security.Custom,
			Rotate:   logging.Security.Rotate,
			Keep:     logging.Security.Keep,
		},
		Debug: applog.LogFileConfig{
			Enabled:  logging.Debug.Enabled,
			Filename: logging.Debug.Filename,
			Format:   logging.Debug.Format,
			Custom:   logging.Debug.Custom,
			Rotate:   logging.Debug.Rotate,
			Keep:     logging.Debug.Keep,
		},
		Protocols: protocols,
		Remote: applog.RemoteConfig{
			ConfigDir: config.ConfigDirectory(), Program: projectName,
			IncludeDebug: remote.IncludeDebug, RedactValues: redactValues,
			Loki: applog.RemoteLokiConfig{
				Enabled: remote.Loki.Enabled, IncludeDebug: cfg.Server.Metrics.Loki.Debug, PushURL: remote.Loki.PushURL, TenantID: remote.Loki.TenantID,
				AuthType: remote.Loki.Auth.Type, BearerToken: remote.Loki.Auth.BearerToken,
				Username: remote.Loki.Auth.Username, Password: remote.Loki.Auth.Password,
				Service: projectName, Environment: remote.Loki.Labels.Environment,
			},
			Syslog: applog.RemoteSyslogConfig{
				Enabled: remote.Syslog.Enabled, IncludeDebug: remote.Syslog.ForwardDebug, Address: remote.Syslog.Address, Transport: remote.Syslog.Transport,
				AppName: remote.Syslog.AppName, Facility: remote.Syslog.Facility,
				VerifyPeer: remote.Syslog.TLS.VerifyPeer, CAFile: remote.Syslog.TLS.CAFile,
				ClientCertFile: remote.Syslog.TLS.ClientCertFile, ClientKeyFile: remote.Syslog.TLS.ClientKeyFile,
			},
		},
	}
}

func auditKeepWithComplianceFloor(configured string, minimumMonths int) string {
	if minimumMonths <= 0 {
		return configured
	}
	configured = strings.TrimSpace(strings.ToLower(configured))
	if configured == "forever" {
		return configured
	}
	keepDays := 0
	if len(configured) > 1 {
		amount, err := strconv.Atoi(configured[:len(configured)-1])
		if err == nil && amount > 0 {
			switch configured[len(configured)-1] {
			case 'd':
				keepDays = amount
			case 'w':
				keepDays = amount * 7
			case 'm':
				keepDays = amount * 30
			}
		}
	}
	minimumDays := minimumMonths * 30
	if keepDays >= minimumDays {
		return configured
	}
	return strconv.Itoa(minimumMonths) + "m"
}

func configureAuditLogPermissions(configPath, logDir string, systemMode bool, serviceUID int, configuredGroup string) (result error) {
	filename := "audit.log"
	groupName := configuredGroup
	if systemMode {
		var configuredFilename string
		var err error
		groupName, configuredFilename, err = config.PeekAuditLogPermissions(configPath)
		if err != nil && !os.IsNotExist(err) {
			log.Printf("Warning: could not read early audit log settings: %v", err)
		}
		if config.AuditFilenameValid(configuredFilename) {
			filename = configuredFilename
		}
	} else if strings.TrimSpace(groupName) != "" {
		log.Printf("Warning: server.logs.audit.group is ignored in user mode")
		groupName = ""
	}
	mode := os.FileMode(0o700)
	fileMode := os.FileMode(0o600)
	groupID := -1
	if systemMode {
		mode = 0o755
		if config.AuditGroupValid(groupName) {
			if group, err := user.LookupGroup(groupName); err == nil {
				if parsed, parseErr := strconv.Atoi(group.Gid); parseErr == nil {
					groupID = parsed
					mode = 0o2750
					fileMode = 0o640
				}
			} else {
				log.Printf("Warning: unknown audit log group %q; using private audit log permissions", groupName)
			}
		}
	}
	if systemMode && serviceUID >= 0 {
		if err := os.Chown(logDir, serviceUID, groupIDOr(groupID, -1)); err != nil {
			return fmt.Errorf("set log directory owner/group: %w", err)
		}
	}
	if err := os.Chmod(logDir, mode); err != nil {
		return fmt.Errorf("set log directory mode: %w", err)
	}
	path := filepath.Join(logDir, filename)
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("audit log path %s is a symlink", path)
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect audit log path: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, fileMode)
	if err != nil {
		return fmt.Errorf("create audit log: %w", err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			result = errors.Join(result, fmt.Errorf("close audit log: %w", closeErr))
		}
	}()
	if systemMode && serviceUID >= 0 {
		if err := file.Chown(serviceUID, groupIDOr(groupID, -1)); err != nil {
			return fmt.Errorf("set audit log owner/group: %w", err)
		}
	}
	if err := file.Chmod(fileMode); err != nil {
		return fmt.Errorf("set audit log mode: %w", err)
	}
	return nil
}

func groupIDOr(groupID, fallback int) int {
	if groupID < 0 {
		return fallback
	}
	return groupID
}

func configuredRemoteRedactionValues(cfg *config.AppConfig) []string {
	if cfg == nil {
		return nil
	}
	values := []string{
		cfg.Server.Token,
		cfg.Security.EncryptionKey,
		cfg.Security.PreviousEncryptionKey,
		cfg.Notify.Email.SMTP.Username,
		cfg.Notify.Email.SMTP.Password,
		cfg.Cache.URL,
		cfg.Cache.Username,
		cfg.Cache.Password,
		cfg.Database.URL,
		cfg.Database.Password,
		cfg.Database.Token,
		cfg.Server.Pages.Contact.CaptchaSecretKey,
		cfg.Data.CVE.APIKey,
		cfg.Backup.Encryption.Password,
		cfg.Server.Metrics.Auth.Tokens.Prometheus,
		cfg.Server.Metrics.Auth.Tokens.Grafana,
		cfg.Server.Metrics.Auth.Tokens.Loki,
		cfg.Server.Logging.Remote.Loki.Auth.BearerToken,
		cfg.Server.Logging.Remote.Loki.Auth.Username,
		cfg.Server.Logging.Remote.Loki.Auth.Password,
		cfg.Server.SSL.LetsEncrypt.DNSCredentials.CredentialsEncrypted,
	}
	for _, value := range cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values {
		values = append(values, value)
	}
	for _, contact := range []config.ContactEntry{
		cfg.Server.Contact.Admin, cfg.Server.Contact.Security,
		cfg.Server.Contact.Abuse, cfg.Server.Contact.General,
	} {
		webhooks := contact.Webhooks
		values = append(values,
			webhooks.Telegram, webhooks.TelegramSecret, webhooks.Discord, webhooks.DiscordSecret,
			webhooks.Slack, webhooks.SlackSecret, webhooks.Mattermost, webhooks.MattermostSecret,
			webhooks.Pushover, webhooks.PushoverSecret, webhooks.Gotify, webhooks.GotifySecret,
			webhooks.Generic, webhooks.GenericSecret,
		)
		for _, webhook := range webhooks.Custom {
			values = append(values, webhook.URL, webhook.Secret)
		}
	}
	return values
}

type runtimeLogWriter struct {
	manager *applog.Manager
	stderr  io.Writer
}

func (w runtimeLogWriter) Write(p []byte) (int, error) {
	message := strings.TrimSpace(string(p))
	level := runtimeLogMessageLevel(message)
	if runtimeSlogLevel(level) < runtimeMinimumLogLevel.Level() {
		return len(p), nil
	}
	if w.manager != nil {
		w.manager.WriteServer(level, message)
	}
	if (level == "WARN" || level == "ERROR") && w.stderr != nil && !runtimeLogIsSchedulerActivity(message) {
		applog.ConsoleMu.Lock()
		defer applog.ConsoleMu.Unlock()
		if _, err := fmt.Fprintln(w.stderr, message); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

var runtimeMinimumLogLevel slog.LevelVar

func effectiveLogLevel(cfg *config.AppConfig) string {
	if cfg == nil {
		return "info"
	}
	if level := strings.ToLower(strings.TrimSpace(cfg.Server.Logging.Level)); level != "" {
		return level
	}
	if appmode.IsDebugEnabled() || appmode.IsAppModeDev() {
		return "debug"
	}
	return "info"
}

func detectSMTPForReload(cfg *email.SMTPConfig, gatewayIP, fqdn, globalIPv4 string, detect func(string, string, string) (*email.ProbeResult, error)) bool {
	if cfg == nil || cfg.Host != "" || detect == nil {
		return false
	}
	probe, err := detect(gatewayIP, fqdn, globalIPv4)
	if err != nil || probe == nil {
		return false
	}
	cfg.Host = probe.Host
	cfg.Port = probe.Port
	return true
}

func runtimeSlogLevel(level string) slog.Level {
	switch strings.ToLower(level) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func setRuntimeLogLevel(cfg *config.AppConfig) {
	runtimeMinimumLogLevel.Set(runtimeSlogLevel(effectiveLogLevel(cfg)))
}

func configureRuntimeLogOutput(cfg *config.AppConfig, manager *applog.Manager) runtimeLogWriter {
	setRuntimeLogLevel(cfg)
	output := runtimeLogWriter{manager: manager, stderr: os.Stderr}
	slog.SetDefault(slog.New(slog.NewTextHandler(output, &slog.HandlerOptions{Level: &runtimeMinimumLogLevel})))
	return output
}

func runtimeLogMessageLevel(message string) string {
	lower := strings.ToLower(message)
	for _, level := range []string{"debug", "info", "warn", "error"} {
		if strings.Contains(lower, "level="+level) {
			return strings.ToUpper(level)
		}
	}
	trimmed := strings.TrimSpace(lower)
	if strings.HasPrefix(trimmed, "debug:") || strings.HasPrefix(trimmed, "debug ") || strings.Contains(lower, " debug:") || strings.Contains(lower, " debug ") {
		return "DEBUG"
	}
	for _, level := range []string{"debug", "info", "warn", "error"} {
		if strings.HasPrefix(trimmed, level+" ") || strings.HasPrefix(trimmed, level+":") || strings.Contains(lower, ": "+level+" ") || strings.Contains(lower, ": "+level+":") {
			return strings.ToUpper(level)
		}
	}
	if strings.Contains(lower, "error") || strings.Contains(lower, "failed") || strings.Contains(lower, "failure") {
		return "ERROR"
	}
	if strings.Contains(lower, "warning") || strings.Contains(lower, "warn:") || strings.Contains(lower, " warn ") {
		return "WARN"
	}
	return "INFO"
}

func runtimeLogIsSchedulerActivity(message string) bool {
	return strings.Contains(strings.ToLower(message), "scheduler")
}

// requireOperatorAuth implements the AI.md PART 5 "Sensitive Operations"
// authorization gate: root/elevated processes pass automatically; anyone
// else must supply the current server.token (constant-time compared).
func requireOperatorAuth(cfg *config.AppConfig, _ string) bool {
	if isElevated() {
		return true
	}
	if cfg.Server.Token == "" {
		return false
	}
	fmt.Print(i18n.Translate(activeOutputLanguage, "cli.operator_auth_prompt"))
	reader := bufio.NewReader(os.Stdin)
	entered, _ := reader.ReadString('\n')
	entered = strings.TrimSpace(entered)
	return subtle.ConstantTimeCompare([]byte(entered), []byte(cfg.Server.Token)) == 1
}

// requireTypedConfirmation prompts the operator to type an exact phrase
// back, used to gate irreversible/high-impact maintenance actions (PGP
// export private, import, delete).
func requireTypedConfirmation(expected, _ string) bool {
	fmt.Print(i18n.TranslateFormat(activeOutputLanguage, "cli.confirm_typed", "phrase", expected))
	reader := bufio.NewReader(os.Stdin)
	entered, _ := reader.ReadString('\n')
	return strings.TrimSpace(entered) == expected
}

func maintenanceOperatorIP() string {
	for _, variable := range []string{"SSH_CONNECTION", "SSH_CLIENT"} {
		fields := strings.Fields(os.Getenv(variable))
		if len(fields) > 0 {
			if ip := net.ParseIP(fields[0]); ip != nil {
				return ip.String()
			}
		}
	}
	return "127.0.0.1"
}

// openMaintenanceDB opens server.db independently of the main server
// startup path, for maintenance subcommands (e.g. `--maintenance pgp`)
// that run and exit before the server's own DB connection is created.
// Mirrors the driver-selection/schema logic in main().
func openMaintenanceDB(cfg *config.AppConfig, dirs paths.Directories) (*db.Store, error) {
	dbCfg := cfg.Database
	if dbCfg.NormalizedDriver() == "libsql" {
		if valErr := dbCfg.ValidateLibSQL(); valErr != nil {
			dbCfg.Driver = "sqlite"
		}
	}

	// Delegates driver selection, connection pooling, PRAGMA setup, and schema
	// application to db.NewDB so this logic has a single implementation
	// (mirrors the server's own DB open in main()). dirs.DB (not dirs.Data)
	// is authoritative per PART 4/12: it honors the independently-relocatable
	// DATABASE_DIR env var.
	conn, err := db.NewDBWithEncryptionKey(&dbCfg, dirs.DB, cfg.Security.EncryptionKey)
	if err != nil {
		return nil, fmt.Errorf("open %s database: %w", dbCfg.NormalizedDriver(), err)
	}
	return conn, nil
}

// pgpExportRateLimitWindow bounds `--maintenance pgp export private` to once
// per hour per AI.md PART 11 "Export private".
const pgpExportRateLimitWindow = time.Hour

// pgpExportMarkerPath returns the on-disk marker used to rate-limit private
// key exports (mtime/contents = unix timestamp of the last export).
func pgpExportMarkerPath(configDir string) string {
	return filepath.Join(configDir, "security", ".private_key_export_at")
}

// pgpExportRateLimitRemaining returns how much longer the operator must wait
// before another `pgp export private` is allowed, or 0 if allowed now.
func pgpExportRateLimitRemaining(configDir string) time.Duration {
	data, err := os.ReadFile(pgpExportMarkerPath(configDir))
	if err != nil {
		return 0
	}
	last, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0
	}
	elapsed := time.Since(time.Unix(last, 0))
	if elapsed >= pgpExportRateLimitWindow {
		return 0
	}
	return pgpExportRateLimitWindow - elapsed
}

// pgpMarkExportTimestamp records "now" as the last private-key export time.
func pgpMarkExportTimestamp(configDir string) {
	dir := filepath.Join(configDir, "security")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	_ = os.WriteFile(pgpExportMarkerPath(configDir), []byte(strconv.FormatInt(time.Now().Unix(), 10)), 0o600)
}

// handlePGPMaintenance dispatches `--maintenance pgp <action>` subcommands
// per AI.md PART 11 "GPG Keypair Management". Every action requires operator
// authorization (server.token OR root/elevated); export private, import, and
// delete additionally require typed confirmation and are audit-logged.
func maintenanceUsageErrorOutput(language, binary, message string, details ...string) string {
	lines := []string{strings.Split(strings.TrimSpace(message), "\n")[0]}
	lines = append(lines, details...)
	lines = append(lines, i18n.TranslateFormat(language, "cli.usage_hint", "binary", binary))
	return strings.Join(lines, "\n")
}

func printMaintenanceUsageError(message string, details ...string) {
	fmt.Fprintln(os.Stderr, maintenanceUsageErrorOutput(activeOutputLanguage, filepath.Base(os.Args[0]), message, details...))
}

func handlePGPMaintenance(args []string, configDir, logsDir string, cfg *config.AppConfig) {
	if len(args) == 0 {
		printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.pgp_usage"))
		os.Exit(exUsage)
	}

	if !requireOperatorAuth(cfg, "This is a sensitive PGP key operation. Enter operator token to confirm: ") {
		fmt.Fprintln(os.Stderr, i18n.Translate(activeOutputLanguage, "cli.scheduler_auth"))
		os.Exit(exNoPerm)
	}

	dirs := paths.GetDirectories()
	conn, err := openMaintenanceDB(cfg, dirs)
	if err != nil {
		log.Printf("pgp: failed to open database: %v", err)
		os.Exit(exIoErr)
	}
	defer func() { _ = conn.Close() }()

	logMgr, logMgrErr := applog.NewManager(logsDir, buildLogConfig(cfg))
	if logMgrErr != nil {
		log.Printf("Warning: pgp: failed to open audit log: %v", logMgrErr)
		logMgr = nil
	} else {
		defer logMgr.Close()
	}
	if err := pgp.AdoptPublicKeyMetadata(conn, configDir); err != nil {
		log.Printf("pgp: adopt active key metadata: %v", err)
		os.Exit(exSoftware)
	}

	appName := projectName
	securityContact := cfg.Web.Security.Contact
	if securityContact == "" {
		securityContact = "security@localhost"
	}

	action, rest := args[0], args[1:]
	switch action {
	case "generate":
		pgpGenerate(conn, configDir, appName, securityContact, cfg, logMgr)
	case "rotate":
		pgpRotate(conn, configDir, appName, securityContact, cfg, logMgr)
	case "publish":
		pgpPublishKeyservers(conn, configDir, cfg, logMgr)
	case "export":
		if len(rest) == 0 {
			printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.pgp_export_usage"))
			os.Exit(exUsage)
		}
		switch rest[0] {
		case "public":
			path := ""
			if len(rest) > 1 {
				path = rest[1]
			}
			pgpExportPublic(configDir, path)
		case "private":
			if len(rest) < 2 {
				printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.pgp_private_usage"))
				os.Exit(exUsage)
			}
			pgpExportPrivate(conn, configDir, rest[1], cfg, logMgr)
		default:
			printMaintenanceUsageError(i18n.TranslateFormat(activeOutputLanguage, "cli.pgp_unknown_export", "target", rest[0]))
			os.Exit(exUsage)
		}
	case "import":
		if len(rest) == 0 {
			printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.pgp_import_usage"))
			os.Exit(exUsage)
		}
		pgpImport(conn, configDir, rest[0], appName, securityContact, logMgr)
	case "delete":
		pgpDelete(conn, configDir, logMgr)
	default:
		printMaintenanceUsageError(i18n.TranslateFormat(activeOutputLanguage, "cli.pgp_unknown_command", "command", action), i18n.Translate(activeOutputLanguage, "cli.pgp_available"))
		os.Exit(exUsage)
	}
}

// pgpGenerate implements `--maintenance pgp generate` (AI.md PART 11 "Generate").
func pgpGenerate(conn *db.Store, configDir, appName, securityContact string, cfg *config.AppConfig, logMgr *applog.Manager) {
	active, err := pgp.ActiveRecord(conn)
	if err != nil {
		log.Printf("pgp generate: inspect active key: %v", err)
		os.Exit(exSoftware)
	}
	if active != nil || pgp.Exists(configDir) {
		log.Printf("pgp generate: a keypair already exists; use --maintenance pgp rotate")
		os.Exit(exConfig)
	}
	secret, err := security.GetOrCreateSecret(conn, security.SecretInstallationSecret)
	if err != nil {
		log.Printf("pgp generate: load installation secret: %v", err)
		os.Exit(exSoftware)
	}
	kp, err := pgp.Generate(appName, securityContact)
	if err != nil {
		log.Printf("pgp generate: %v", err)
		os.Exit(exSoftware)
	}
	if err := pgp.SaveKeypair(configDir, kp, secret); err != nil {
		log.Printf("pgp generate: save: %v", err)
		os.Exit(exIoErr)
	}
	if err := pgp.InsertRecord(conn, kp.Fingerprint, kp.CreatedAt, kp.ExpiresAt); err != nil {
		log.Printf("pgp generate: record: %v", err)
		os.Exit(exSoftware)
	}
	if logMgr != nil {
		logMgr.WriteAuditEvent("", "security.pgp_key_generated", "security", "info", "success", "", map[string]any{
			"fingerprint": kp.Fingerprint,
			"expires_at":  kp.ExpiresAt.Format(time.RFC3339),
		})
	}
	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.pgp_generated", "fingerprint", kp.Fingerprint))
	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.pgp_expires", "date", i18n.FormatClientDate(kp.ExpiresAt.Format("2006-01-02"), activeOutputLanguage)))

	if len(cfg.Web.Security.Keyservers) > 0 {
		publishToKeyservers(conn, configDir, kp.Fingerprint, kp.PublicArmor, cfg.Web.Security.Keyservers)
	}
}

// pgpRotate implements `--maintenance pgp rotate` (AI.md PART 11 "Rotate").
func pgpRotate(conn *db.Store, configDir, appName, securityContact string, cfg *config.AppConfig, logMgr *applog.Manager) {
	secret, err := security.GetOrCreateSecret(conn, security.SecretInstallationSecret)
	if err != nil {
		log.Printf("pgp rotate: load installation secret: %v", err)
		os.Exit(exSoftware)
	}
	if err := pgp.AdoptPublicKeyMetadata(conn, configDir); err != nil {
		log.Printf("pgp rotate: adopt active metadata: %v", err)
		os.Exit(exSoftware)
	}
	if _, err := pgp.RecoverRotation(conn, configDir, secret); err != nil {
		log.Printf("pgp rotate: recover previous rotation: %v", err)
		os.Exit(exSoftware)
	}

	oldRec, err := pgp.ActiveRecord(conn)
	if err != nil {
		log.Printf("pgp rotate: load active record: %v", err)
		os.Exit(exSoftware)
	}

	var oldEntity *openpgp.Entity
	oldFingerprint := ""
	if oldArmor, loadErr := pgp.LoadPrivateArmor(configDir, secret); loadErr == nil {
		oldEntity, err = pgp.ParsePrivate(oldArmor)
		if err != nil {
			log.Printf("pgp rotate: parse previous private key: %v", err)
			os.Exit(exSoftware)
		}
		oldFingerprint = pgp.Fingerprint(oldEntity)
	} else if oldRec != nil {
		log.Printf("pgp rotate: load previous private key: %v", loadErr)
		os.Exit(exSoftware)
	} else if !errors.Is(loadErr, os.ErrNotExist) {
		log.Printf("pgp rotate: inspect previous private key: %v", loadErr)
		os.Exit(exSoftware)
	}
	if oldRec != nil && !strings.EqualFold(oldFingerprint, oldRec.Fingerprint) {
		log.Printf("pgp rotate: active private key does not match database metadata")
		os.Exit(exSoftware)
	}
	if oldRec != nil {
		oldFingerprint = oldRec.Fingerprint
	}

	kp, err := pgp.Rotate(appName, securityContact, oldEntity)
	if err != nil {
		log.Printf("pgp rotate: %v", err)
		os.Exit(exSoftware)
	}
	if err := pgp.StageRotation(configDir, kp, secret); err != nil {
		_ = pgp.RemoveStagedRotation(configDir)
		log.Printf("pgp rotate: stage replacement keypair: %v", err)
		os.Exit(exIoErr)
	}
	commitErr := pgp.CommitRotation(context.Background(), conn, kp, oldFingerprint, oldEntity, time.Now())
	recovered, recoveryErr := pgp.RecoverRotation(conn, configDir, secret)
	if commitErr != nil && !recovered {
		if recoveryErr != nil {
			log.Printf("pgp rotate: commit outcome is uncertain; staged files retained for startup recovery: %v; recovery: %v", commitErr, recoveryErr)
			os.Exit(exSoftware)
		}
		log.Printf("pgp rotate: commit report re-encryption and metadata: %v", commitErr)
		os.Exit(exSoftware)
	}
	if commitErr != nil && recovered {
		log.Printf("pgp rotate: database commit reported an error but committed metadata confirmed recovery")
	}
	err = recoveryErr
	if err != nil || !recovered {
		log.Printf("pgp rotate: activate committed keypair: %v", err)
		os.Exit(exSoftware)
	}
	if logMgr != nil {
		logMgr.WriteAuditEvent("", "security.pgp_key_rotated", "security", "info", "success", "", map[string]any{
			"fingerprint":     kp.Fingerprint,
			"previous_key_fp": oldFingerprint,
		})
	}
	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.pgp_rotated", "fingerprint", kp.Fingerprint))
	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.pgp_expires", "date", i18n.FormatClientDate(kp.ExpiresAt.Format("2006-01-02"), activeOutputLanguage)))
	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.pgp_grace", "duration", pgp.RotationGrace.String()))

	if len(cfg.Web.Security.Keyservers) > 0 {
		publishToKeyservers(conn, configDir, kp.Fingerprint, kp.PublicArmor, cfg.Web.Security.Keyservers)
	}
}

func recoverPGPRotation(conn *db.Store, configDir string, logMgr *applog.Manager, keyservers []string, appName, securityContact string) error {
	secret, err := security.GetOrCreateSecret(conn, security.SecretInstallationSecret)
	if err != nil {
		return err
	}
	metadata, found, err := pgp.ReadRotationMetadata(conn)
	if err != nil {
		return err
	}
	migratedLegacyKey := false
	if !found {
		publicArmor, publicErr := pgp.LoadPublic(configDir)
		if publicErr == nil {
			fingerprint, fingerprintErr := pgp.FingerprintPublic(publicArmor)
			if fingerprintErr != nil {
				return fingerprintErr
			}
			if len(fingerprint) == 64 {
				privateArmor, privateErr := pgp.LoadPrivateArmor(configDir, secret)
				if privateErr != nil {
					return fmt.Errorf("load legacy v6 private key for migration: %w", privateErr)
				}
				oldPrivate, privateErr := pgp.ParsePrivate(privateArmor)
				if privateErr != nil || pgp.Fingerprint(oldPrivate) != fingerprint {
					return errors.New("legacy v6 PGP keypair does not match")
				}
				newKey, rotateErr := pgp.Rotate(appName, securityContact, oldPrivate)
				if rotateErr != nil {
					return fmt.Errorf("generate v4 replacement for legacy PGP key: %w", rotateErr)
				}
				if stageErr := pgp.StageRotation(configDir, newKey, secret); stageErr != nil {
					_ = pgp.RemoveStagedRotation(configDir)
					return fmt.Errorf("stage legacy PGP key migration: %w", stageErr)
				}
				commitErr := pgp.CommitRotation(context.Background(), conn, newKey, fingerprint, oldPrivate, time.Now())
				rotationRecovered, recoveryErr := pgp.RecoverRotation(conn, configDir, secret)
				if recoveryErr != nil {
					return errors.Join(fmt.Errorf("recover legacy PGP key migration: %w", recoveryErr), commitErr)
				}
				if commitErr != nil && !rotationRecovered {
					return fmt.Errorf("commit legacy PGP key migration: %w", commitErr)
				}
				metadata, found, err = pgp.ReadRotationMetadata(conn)
				if err != nil || !found || metadata.Fingerprint != newKey.Fingerprint {
					return errors.New("legacy PGP key migration did not persist v4 metadata")
				}
				migratedLegacyKey = rotationRecovered || commitErr == nil
			} else if err := pgp.AdoptPublicKeyMetadata(conn, configDir); err != nil {
				return err
			}
		} else if !errors.Is(publicErr, os.ErrNotExist) {
			return publicErr
		}
	}
	recovered, err := pgp.RecoverRotation(conn, configDir, secret)
	if err != nil {
		return err
	}
	recovered = recovered || migratedLegacyKey
	if !recovered {
		return nil
	}
	if logMgr == nil {
		return errors.New("PGP rotation recovery requires the audit log manager")
	}
	metadata, found, err = pgp.ReadRotationMetadata(conn)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("PGP rotation recovery metadata is unavailable")
	}
	logMgr.WriteAuditEvent("", "security.pgp_key_rotated", "security", "info", "success", "", map[string]any{
		"fingerprint": metadata.Fingerprint,
		"recovered":   true,
	})
	if len(keyservers) > 0 {
		publicArmor, err := pgp.LoadPublic(configDir)
		if err != nil {
			return fmt.Errorf("read recovered public key for publication: %w", err)
		}
		publishToKeyservers(conn, configDir, metadata.Fingerprint, publicArmor, keyservers)
	}
	return nil
}

// oldRecFingerprint safely extracts a fingerprint from a possibly-nil record.
func oldRecFingerprint(rec *pgp.Record) string {
	if rec == nil {
		return ""
	}
	return rec.Fingerprint
}

// publishToKeyservers submits the public key to every configured keyserver
// and prints per-host results.
func publishToKeyservers(conn *db.Store, configDir, fingerprint, publicArmor string, keyservers []string) {
	for _, r := range pgp.Publish(conn, fingerprint, publicArmor, keyservers) {
		if r.Err != nil {
			log.Printf("pgp publish: %s: %v", r.Host, r.Err)
			if !isFinalKeyserverFailure(r.Err) {
				if err := pgp.ScheduleKeyserverRetry(configDir, fingerprint, r.Host, pgp.KeyserverRetry{AttemptCount: 1, NextAttempt: time.Now().Add(time.Minute).UTC()}); err != nil {
					log.Printf("pgp publish: persist retry for %s: %v", r.Host, err)
				}
			}
		} else {
			fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.pgp_published", "host", r.Host))
			if err := pgp.ClearKeyserverRetry(configDir, fingerprint, r.Host); err != nil {
				log.Printf("pgp publish: clear retry for %s: %v", r.Host, err)
			}
		}
	}

	// Mirror the DB's keyservers_published map to {config_dir}/security/keyservers.state
	// (AI.md PART 11 "Backup Integration (PART 21)") so a backup taken after
	// this publish carries the state needed to avoid double-submitting on restore.
	if rec, err := pgp.ActiveRecord(conn); err == nil && rec != nil {
		if err := pgp.WriteKeyserversState(configDir, rec.Fingerprint, rec.KeyserversPublished); err != nil {
			log.Printf("pgp publish: write keyservers state: %v", err)
		}
	}
}

func isFinalKeyserverFailure(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	const marker = "unexpected status "
	index := strings.LastIndex(message, marker)
	if index < 0 {
		return false
	}
	var status int
	if _, scanErr := fmt.Sscanf(message[index+len(marker):], "%d", &status); scanErr != nil {
		return false
	}
	return status >= 400 && status < 500 && status != http.StatusTooManyRequests
}

// pgpPublishKeyservers implements `--maintenance pgp publish` (AI.md PART 11
// "Publish to keyservers"), republishing the active key on demand.
func pgpPublishKeyservers(conn *db.Store, configDir string, cfg *config.AppConfig, logMgr *applog.Manager) {
	rec, err := pgp.ActiveRecord(conn)
	if err != nil {
		log.Printf("pgp publish: %v", err)
		os.Exit(exSoftware)
	}
	if rec == nil {
		fmt.Fprintln(os.Stderr, i18n.Translate(activeOutputLanguage, "cli.pgp_missing_active"))
		os.Exit(exConfig)
	}
	if len(cfg.Web.Security.Keyservers) == 0 {
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.pgp_no_keyservers"))
		return
	}
	pubArmor, err := pgp.LoadPublic(configDir)
	if err != nil {
		log.Printf("pgp publish: load public key: %v", err)
		os.Exit(exIoErr)
	}
	publishToKeyservers(conn, configDir, rec.Fingerprint, pubArmor, cfg.Web.Security.Keyservers)
	if logMgr != nil {
		logMgr.WriteAuditEvent("", "security.pgp_key_published", "security", "info", "success", "", map[string]any{
			"fingerprint": rec.Fingerprint,
		})
	}
}

// pgpExportPublic implements `--maintenance pgp export public [path]`.
func pgpExportPublic(configDir, path string) {
	pubArmor, err := pgp.LoadPublic(configDir)
	if err != nil {
		log.Printf("pgp export public: %v", err)
		os.Exit(exIoErr)
	}
	if path == "" {
		fmt.Print(pubArmor)
		return
	}
	if err := os.WriteFile(path, []byte(pubArmor), 0o644); err != nil {
		log.Printf("pgp export public: write %s: %v", path, err)
		os.Exit(exIoErr)
	}
	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.pgp_public_exported", "path", path))
}

// pgpExportPrivate implements `--maintenance pgp export private <path>`
// (AI.md PART 11 "Export private"): typed confirmation, 1/hour/operator
// rate limit, a logged reason, mode-0600 output, and an audit event
// recording the operator's typed reason.
func pgpExportPrivate(conn *db.Store, configDir, path string, cfg *config.AppConfig, logMgr *applog.Manager) {
	if !requireTypedConfirmation("EXPORT PRIVATE KEY",
		i18n.Translate(activeOutputLanguage, "cli.pgp_warn_private_export")+"\n"+
			i18n.TranslateFormat(activeOutputLanguage, "cli.confirm_typed", "phrase", "EXPORT PRIVATE KEY")) {
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.pgp_export_cancelled"))
		return
	}

	if wait := pgpExportRateLimitRemaining(configDir); wait > 0 {
		fmt.Fprintln(os.Stderr, i18n.TranslateFormat(activeOutputLanguage, "cli.pgp_export_rate_limited", "duration", wait.Round(time.Second).String()))
		os.Exit(exNoPerm)
	}

	fmt.Print(i18n.Translate(activeOutputLanguage, "cli.pgp_export_reason_prompt"))
	reader := bufio.NewReader(os.Stdin)
	reason, _ := reader.ReadString('\n')
	reason = strings.TrimSpace(reason)
	if reason == "" {
		printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.pgp_reason_required"))
		os.Exit(exUsage)
	}
	if !requireOperatorAuth(cfg, "Re-enter the operator token to authorize private-key export: ") {
		fmt.Fprintln(os.Stderr, i18n.Translate(activeOutputLanguage, "cli.pgp_export_auth_failed"))
		os.Exit(exNoPerm)
	}

	secret, err := security.GetOrCreateSecret(conn, security.SecretInstallationSecret)
	if err != nil {
		log.Printf("pgp export private: load installation secret: %v", err)
		os.Exit(exSoftware)
	}
	privArmor, err := pgp.LoadPrivateArmor(configDir, secret)
	if err != nil {
		log.Printf("pgp export private: %v", err)
		os.Exit(exIoErr)
	}
	if err := os.WriteFile(path, []byte(privArmor), 0o600); err != nil {
		log.Printf("pgp export private: write %s: %v", path, err)
		os.Exit(exIoErr)
	}
	pgpMarkExportTimestamp(configDir)

	if logMgr != nil {
		operatorName := operatorUsername(user.Current)
		logMgr.WriteAudit(applog.AuditEvent{
			Event: "security.private_key_exported", Source: "cli", Category: "security", Severity: "warn", Result: "success",
			Actor: applog.AuditActor{Type: "operator", ID: operatorName},
			Details: map[string]any{
				"operator_username": operatorName,
				"reason":            reason,
			},
		})
	}
	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.pgp_private_exported", "path", path))
}

// pgpImport implements `--maintenance pgp import <file>` (AI.md PART 11
// "Import"): parses the armored private key, warns (with operator override)
// if its identity doesn't match the project's expected identity, then
// persists it as the active keypair.
func pgpImport(conn *db.Store, configDir, file, appName, securityContact string, logMgr *applog.Manager) {
	if !requireTypedConfirmation("IMPORT PRIVATE KEY",
		i18n.Translate(activeOutputLanguage, "cli.pgp_warn_import")+"\n"+
			i18n.TranslateFormat(activeOutputLanguage, "cli.confirm_typed", "phrase", "IMPORT PRIVATE KEY")) {
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.pgp_import_cancelled"))
		return
	}

	raw, err := os.ReadFile(file)
	if err != nil {
		log.Printf("pgp import: read %s: %v", file, err)
		os.Exit(exIoErr)
	}
	entity, err := pgp.ParsePrivate(string(raw))
	if err != nil {
		log.Printf("pgp import: %v", err)
		os.Exit(exSoftware)
	}

	expectedIdentity := pgp.Identity(appName, securityContact)
	matched := false
	for name := range entity.Identities {
		if name == expectedIdentity {
			matched = true
			break
		}
	}
	if !matched {
		fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.pgp_warn_identity", "identity", expectedIdentity))
		if !requireTypedConfirmation("OVERRIDE", i18n.TranslateFormat(activeOutputLanguage, "cli.confirm_typed", "phrase", "OVERRIDE")) {
			fmt.Println(i18n.Translate(activeOutputLanguage, "cli.pgp_import_cancelled"))
			return
		}
	}

	pubArmor, err := pgp.ArmorPublic(entity)
	if err != nil {
		log.Printf("pgp import: %v", err)
		os.Exit(exSoftware)
	}

	secret, err := security.GetOrCreateSecret(conn, security.SecretInstallationSecret)
	if err != nil {
		log.Printf("pgp import: load installation secret: %v", err)
		os.Exit(exSoftware)
	}

	fingerprint := pgp.Fingerprint(entity)
	if len(fingerprint) != 40 {
		log.Printf("pgp import: only OpenPGP v4 keys with 40-character fingerprints are supported; already-installed legacy v6 keys are migrated at startup")
		os.Exit(exConfig)
	}
	createdAt := entity.PrimaryKey.CreationTime
	kp := &pgp.Keypair{
		Entity:       entity,
		Fingerprint:  fingerprint,
		PublicArmor:  pubArmor,
		PrivateArmor: string(raw),
		CreatedAt:    createdAt,
		ExpiresAt:    createdAt.Add(pgp.KeyLifetime),
	}
	if err := pgp.SaveKeypair(configDir, kp, secret); err != nil {
		log.Printf("pgp import: save: %v", err)
		os.Exit(exIoErr)
	}
	if err := pgp.InsertRecord(conn, kp.Fingerprint, kp.CreatedAt, kp.ExpiresAt); err != nil {
		log.Printf("pgp import: record: %v", err)
		os.Exit(exSoftware)
	}
	if logMgr != nil {
		logMgr.WriteAuditEvent("", "security.pgp_key_imported", "security", "warn", "success", "", map[string]any{
			"fingerprint": kp.Fingerprint,
			"source_file": file,
		})
	}
	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.pgp_imported", "fingerprint", kp.Fingerprint))
}

// pgpDelete implements `--maintenance pgp delete` (AI.md PART 11 "Delete"):
// removes the key files and marks the database record revoked.
func pgpDelete(conn *db.Store, configDir string, logMgr *applog.Manager) {
	if !requireTypedConfirmation("DELETE PGP KEY",
		i18n.Translate(activeOutputLanguage, "cli.pgp_warn_delete")+"\n"+
			i18n.TranslateFormat(activeOutputLanguage, "cli.confirm_typed", "phrase", "DELETE PGP KEY")) {
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.pgp_import_cancelled"))
		return
	}

	rec, _ := pgp.ActiveRecord(conn)
	if err := pgp.DeleteKeypair(configDir); err != nil {
		log.Printf("pgp delete: %v", err)
		os.Exit(exIoErr)
	}
	if rec != nil {
		if err := pgp.MarkRevoked(conn, rec.Fingerprint); err != nil {
			log.Printf("Warning: pgp delete: mark revoked: %v", err)
		}
	}

	if logMgr != nil {
		logMgr.WriteAuditEvent("", "security.pgp_key_deleted", "security", "warn", "success", "", map[string]any{
			"fingerprint": oldRecFingerprint(rec),
		})
	}
	fmt.Println(i18n.Translate(activeOutputLanguage, "cli.pgp_deleted"))
}

// handleSecretMaintenance implements `--maintenance secret rotate <name>`
// (AI.md PART 5 "Sensitive Operations" table and PART 11 "Secret Rotation").
// Only installation_secret and encryption_key are operator-rotatable;
// cookie_signing_key and csrf_token_secret are auto-rotated only.
func handleSecretMaintenance(args []string, configDir, logsDir string, cfg *config.AppConfig) {
	if len(args) < 2 || args[0] != "rotate" {
		printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.secret_usage"))
		os.Exit(exUsage)
	}

	name := args[1]
	switch name {
	case "installation_secret", "encryption_key":
		// valid, handled below
	case "cookie_signing_key", "csrf_token_secret":
		printMaintenanceUsageError(i18n.TranslateFormat(activeOutputLanguage, "cli.secret_auto_only", "secret", name))
		os.Exit(exUsage)
	default:
		printMaintenanceUsageError(i18n.TranslateFormat(activeOutputLanguage, "cli.secret_unknown", "secret", name))
		os.Exit(exUsage)
	}

	if !requireOperatorAuth(cfg, "This is a sensitive secret-rotation operation. Enter operator token to confirm: ") {
		fmt.Fprintln(os.Stderr, i18n.Translate(activeOutputLanguage, "cli.scheduler_auth"))
		os.Exit(exNoPerm)
	}
	confirmPhrase := "ROTATE " + strings.ToUpper(name)
	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.secret_warning", "secret", name, "phrase", confirmPhrase))
	if !requireTypedConfirmation(confirmPhrase, "") {
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.secret_cancelled"))
		return
	}

	dirs := paths.GetDirectories()
	conn, err := openMaintenanceDB(cfg, dirs)
	if err != nil {
		log.Printf("secret rotate: failed to open database: %v", err)
		os.Exit(exIoErr)
	}
	defer func() { _ = conn.Close() }()
	if conn.OfflineReadOnly() {
		log.Printf("secret rotate: refusing rotation while the remote database is unreachable")
		os.Exit(exSoftware)
	}

	logMgr, logMgrErr := applog.NewManager(logsDir, buildLogConfig(cfg))
	if logMgrErr != nil {
		log.Printf("Warning: secret rotate: failed to open audit log: %v", logMgrErr)
		logMgr = nil
	} else {
		defer logMgr.Close()
	}

	switch name {
	case "installation_secret":
		rotateInstallationSecret(conn, configDir, logMgr)
	case "encryption_key":
		rotateEncryptionKey(conn, configDir, cfg, logMgr)
	}
}

// rotateInstallationSecret implements the installation_secret branch of
// `--maintenance secret rotate` (AI.md PART 11): rotates the app_secrets row,
// re-encrypts the PGP private key with the new value, and grants the old
// value a 7-day grace window for in-flight validation.
func rotateInstallationSecret(conn *db.Store, configDir string, logMgr *applog.Manager) {
	if logMgr == nil {
		log.Printf("secret rotate installation_secret: audit log manager is unavailable")
		os.Exit(exSoftware)
	}
	oldSecret, err := security.GetOrCreateSecret(conn, security.SecretInstallationSecret)
	if err != nil {
		log.Printf("secret rotate installation_secret: load current: %v", err)
		os.Exit(exSoftware)
	}
	if err := security.RotateSecret(conn, security.SecretInstallationSecret); err != nil {
		log.Printf("secret rotate installation_secret: rotate: %v", err)
		os.Exit(exSoftware)
	}
	newSecret, err := security.GetOrCreateSecret(conn, security.SecretInstallationSecret)
	if err != nil {
		log.Printf("secret rotate installation_secret: load new: %v", err)
		os.Exit(exSoftware)
	}

	if err := pgp.ReencryptPrivateKey(configDir, oldSecret, newSecret); err != nil {
		log.Printf("secret rotate installation_secret: re-encrypt PGP private key: %v", err)
		os.Exit(exSoftware)
	}

	logMgr.WriteAuditEvent("", "security.installation_secret_rotated", "security", "warn", "success", "", map[string]any{
		"grace_period": "7d",
		"reason":       "maintenance secret rotate installation_secret",
	})
	if err := security.CompleteInstallationSecretRotation(conn); err != nil {
		log.Printf("secret rotate installation_secret: clear recovery marker: %v", err)
		os.Exit(exSoftware)
	}
	fmt.Println(i18n.Translate(activeOutputLanguage, "cli.secret_installation_rotated"))
	fmt.Println(i18n.Translate(activeOutputLanguage, "cli.secret_pgp_reencrypted"))
	fmt.Println(i18n.Translate(activeOutputLanguage, "cli.secret_installation_grace"))
}

func recoverInstallationSecretRotation(conn *db.Store, configDir string, logMgr *applog.Manager) error {
	pending, err := security.InstallationSecretRotationPending(conn)
	if err != nil || !pending {
		return err
	}
	previous, err := security.InstallationSecretRotationPrevious(conn)
	if err != nil {
		return fmt.Errorf("read previous installation secret: %w", err)
	}
	if len(previous) != 32 {
		return errors.New("previous installation secret is unavailable during rotation recovery")
	}
	current, err := security.GetOrCreateSecret(conn, security.SecretInstallationSecret)
	if err != nil {
		return fmt.Errorf("read current installation secret: %w", err)
	}
	if err := pgp.ReencryptPrivateKey(configDir, previous, current); err != nil {
		return fmt.Errorf("re-encrypt PGP private keys: %w", err)
	}
	if logMgr == nil {
		return errors.New("audit log manager is unavailable during rotation recovery")
	}
	logMgr.WriteAuditEvent("", "security.installation_secret_rotated", "security", "warn", "success", "", map[string]any{
		"grace_period": "7d",
		"reason":       "recovered interrupted installation-secret rotation",
		"source":       "startup_recovery",
		"recovered":    true,
	})
	if err := security.CompleteInstallationSecretRotation(conn); err != nil {
		return err
	}
	return nil
}

// rotateEncryptionKey implements the encryption_key branch of
// `--maintenance secret rotate` (AI.md PART 11): generates a new at-rest
// encryption key, re-encrypts DNS-01 credentials and AES-encrypted security
// reports, keeps the previous key valid for a 30-day grace window, and saves
// the updated configuration.
func rotateEncryptionKey(conn *db.Store, configDir string, cfg *config.AppConfig, logMgr *applog.Manager) {
	if logMgr == nil {
		log.Printf("secret rotate encryption_key: audit log manager is unavailable")
		os.Exit(exSoftware)
	}
	newKeyB64, version, staged, err := config.LoadStagedEncryptionKey()
	if err != nil {
		log.Printf("secret rotate encryption_key: read staged key: %v", err)
		os.Exit(exIoErr)
	}
	if !staged {
		previousExists, previousErr := security.HasPreviousEncryptionKey(conn)
		if previousErr != nil {
			log.Printf("secret rotate encryption_key: inspect previous key: %v", previousErr)
			os.Exit(exSoftware)
		}
		if previousExists {
			log.Printf("secret rotate encryption_key: a previous key is still within its grace lifecycle")
			os.Exit(exSoftware)
		}
		currentVersion := cfg.Security.EncryptionKeyVersion
		if currentVersion == "" {
			currentVersion = "1"
		}
		versionNumber, versionErr := strconv.ParseUint(currentVersion, 10, 32)
		if versionErr != nil || versionNumber == uint64(^uint32(0)) {
			log.Printf("secret rotate encryption_key: invalid encryption key version")
			os.Exit(exSoftware)
		}
		version = strconv.FormatUint(versionNumber+1, 10)
		newKeyB64, err = generateEncryptionKey()
		if err != nil {
			log.Printf("secret rotate encryption_key: generate: %v", err)
			os.Exit(exSoftware)
		}
	}
	if err := finishStagedEncryptionKeyRotation(conn, cfg, newKeyB64, version, logMgr); err != nil {
		log.Printf("secret rotate encryption_key: finish rotation: %v", err)
		os.Exit(exIoErr)
	}
	fmt.Println(i18n.Translate(activeOutputLanguage, "cli.secret_encryption_rotated"))
	fmt.Println(i18n.Translate(activeOutputLanguage, "cli.secret_dns_reencrypted"))
	fmt.Println(i18n.Translate(activeOutputLanguage, "cli.secret_encryption_grace"))
}

func finishStagedEncryptionKeyRotation(conn *db.Store, cfg *config.AppConfig, newKeyB64, version string, logMgr *applog.Manager) error {
	if conn == nil || conn.OfflineReadOnly() {
		return errors.New("database is unavailable or read-only")
	}
	if logMgr == nil {
		return errors.New("audit log manager is unavailable")
	}
	oldKeyB64 := cfg.Security.EncryptionKey
	oldKey, err := base64.StdEncoding.DecodeString(oldKeyB64)
	if err != nil || len(oldKey) != 32 {
		return errors.New("current encryption key is invalid")
	}
	newKey, err := base64.StdEncoding.DecodeString(newKeyB64)
	if err != nil || len(newKey) != 32 || version == "" {
		return errors.New("staged encryption key is invalid")
	}
	if subtle.ConstantTimeCompare(oldKey, newKey) == 1 {
		return errors.New("staged encryption key matches the active key")
	}
	oldVersion := cfg.Security.EncryptionKeyVersion
	oldDNS := cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values
	oldBackupPassword := cfg.Backup.Encryption.Password
	reencryptedDNS, err := config.ReencryptDNSCredentials(oldDNS, oldKey, newKey)
	if err != nil {
		return fmt.Errorf("re-encrypt DNS credentials: %w", err)
	}
	reencryptedBackupPassword, err := config.ReencryptBackupEncryptionPassword(oldBackupPassword, oldKey, newKey)
	if err != nil {
		return fmt.Errorf("re-encrypt backup password: %w", err)
	}
	cfg.Security.EncryptionKey = newKeyB64
	cfg.Security.EncryptionKeyVersion = version
	cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values = reencryptedDNS
	cfg.Backup.Encryption.Password = reencryptedBackupPassword
	if err := config.StageEncryptionKeyRotation(newKeyB64, version); err != nil {
		cfg.Security.EncryptionKey = oldKeyB64
		cfg.Security.EncryptionKeyVersion = oldVersion
		cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values = oldDNS
		cfg.Backup.Encryption.Password = oldBackupPassword
		return fmt.Errorf("stage secrets file: %w", err)
	}
	if err := security.RotateEncryptionKeyData(conn, oldKey, newKey, time.Now()); err != nil {
		cfg.Security.EncryptionKey = oldKeyB64
		cfg.Security.EncryptionKeyVersion = oldVersion
		cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values = oldDNS
		cfg.Backup.Encryption.Password = oldBackupPassword
		return fmt.Errorf("re-encrypt database values: %w", err)
	}
	if err := config.ActivateStagedEncryptionKey(); err != nil {
		cfg.Security.EncryptionKey = oldKeyB64
		cfg.Security.EncryptionKeyVersion = oldVersion
		cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values = oldDNS
		cfg.Backup.Encryption.Password = oldBackupPassword
		return fmt.Errorf("activate staged secrets file: %w", err)
	}
	if err := conn.RotateMirrorEncryptionKey(newKey); err != nil {
		return fmt.Errorf("re-encrypt database mirror secrets: %w", err)
	}
	logMgr.WriteAuditEvent("", "security.encryption_key_rotated", "security", "warn", "success", "", map[string]any{
		"grace_period": "30d",
	})
	return nil
}

func handleSecurityMaintenance(args []string, configDir, logsDir string, cfg *config.AppConfig) {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.security_help"))
		return
	}
	if !requireOperatorAuth(cfg, "This is a sensitive security operation. Enter operator token to confirm: ") {
		fmt.Fprintln(os.Stderr, i18n.Translate(activeOutputLanguage, "cli.scheduler_auth"))
		os.Exit(exNoPerm)
	}
	dirs := paths.GetDirectories()
	if args[0] == "adopt-legacy" {
		if len(args) != 1 {
			printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.security_usage"))
			os.Exit(exUsage)
		}
		running, runningErr := restoreServiceIsRunning(dirs.PID, cfg, "")
		if runningErr != nil {
			log.Printf("security adoption: cannot verify that the service is stopped: %v", runningErr)
			os.Exit(exIoErr)
		}
		if running {
			fmt.Fprintln(os.Stderr, i18n.Translate(activeOutputLanguage, "cli.restore_service_running"))
			os.Exit(exConfig)
		}
		if !requireTypedConfirmation("BACKUP VERIFIED", "") {
			fmt.Fprintln(os.Stderr, i18n.Translate(activeOutputLanguage, "cli.security_adopt_cancelled"))
			os.Exit(exConfig)
		}
		adoptSecurityReports(cfg, dirs.DB)
		return
	}
	conn, err := openMaintenanceDB(cfg, dirs)
	if err != nil {
		log.Printf("security: failed to open database: %v", err)
		os.Exit(exIoErr)
	}
	defer func() { _ = conn.Close() }()
	switch args[0] {
	case "list":
		statusFilter, err := parseSecurityListArgs(args[1:])
		if err != nil {
			printMaintenanceUsageError(
				i18n.Translate(activeOutputLanguage, "cli.security_invalid_filter"),
				i18n.Translate(activeOutputLanguage, "cli.security_usage"),
			)
			os.Exit(exUsage)
		}
		if err := listSecurityReports(conn, os.Stdout, statusFilter); err != nil {
			log.Printf("security: list reports: %v", err)
			os.Exit(exIoErr)
		}
		return
	case "show":
		if len(args) != 2 {
			printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.security_show_usage"))
			os.Exit(exUsage)
		}
		if err := showSecurityReport(conn, os.Stdout, args[1]); err != nil {
			log.Printf("security: show report: %v", err)
			os.Exit(exIoErr)
		}
		return
	case "update":
		if len(args) < 2 {
			printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.security_update_usage"))
			os.Exit(exUsage)
		}
	case "export":
		if len(args) < 2 {
			printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.security_export_usage"))
			os.Exit(exUsage)
		}
		flags := flag.NewFlagSet("maintenance security export", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		output := flags.String("output", args[1]+".asc", "Encrypted payload output path, or - for stdout")
		if err := flags.Parse(args[2:]); err != nil || flags.NArg() != 0 {
			printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.security_export_usage"))
			os.Exit(exUsage)
		}
		payload, encryption, err := security.LoadSecurityReportPayload(conn, args[1])
		if err != nil {
			log.Printf("security: export report: %v", err)
			os.Exit(exIoErr)
		}
		if *output == "-" {
			if _, err := os.Stdout.Write(payload); err != nil {
				log.Printf("security: write encrypted report to stdout: %v", err)
				os.Exit(exIoErr)
			}
		} else {
			file, err := os.OpenFile(*output, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
			if err != nil {
				log.Printf("security: create encrypted report export: %v", err)
				os.Exit(exIoErr)
			}
			if chmodErr := file.Chmod(0600); chmodErr != nil {
				err = chmodErr
			} else {
				_, err = file.Write(payload)
			}
			closeErr := file.Close()
			if err != nil || closeErr != nil {
				log.Printf("security: write encrypted report export: %v", errors.Join(err, closeErr))
				os.Exit(exIoErr)
			}
		}
		logMgr, logErr := applog.NewManager(logsDir, buildLogConfig(cfg))
		if logErr == nil {
			logMgr.WriteAuditEvent("", "security.report_exported", "security", "warning", "success", maintenanceOperatorIP(), map[string]any{
				"tracking_id": args[1], "encryption": encryption,
			})
			logMgr.Close()
		}
		if *output != "-" {
			fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.security_exported", "encryption", encryption, "path", *output))
		}
		return
	default:
		printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.security_usage"))
		os.Exit(exUsage)
	}
	trackingID, status, comment, disclosureDate, cveID, severity, err := parseSecurityReportUpdateArgs(args[1:])
	if err != nil {
		printMaintenanceUsageError(
			i18n.Translate(activeOutputLanguage, "cli.security_invalid_update"),
			i18n.Translate(activeOutputLanguage, "cli.security_update_usage"),
		)
		os.Exit(exUsage)
	}
	var oldCVE string
	if err := conn.QueryRow(`SELECT COALESCE(cve_id, '') FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&oldCVE); err != nil {
		log.Printf("security: load report before update failed: %v", err)
		os.Exit(exSoftware)
	}
	oldStatus, newStatus, err := security.UpdateSecurityReport(conn, trackingID, status, comment, disclosureDate, time.Now(), cveID, severity)
	if err != nil {
		log.Printf("security: update failed: %v", err)
		os.Exit(exSoftware)
	}
	newCVE := oldCVE
	if cveID != nil {
		newCVE = *cveID
	}
	if oldStatus != newStatus || oldCVE != newCVE {
		notifySecurityReportStatus(conn, cfg, configDir, logsDir, trackingID, newStatus)
	}
	logMgr, logErr := applog.NewManager(logsDir, buildLogConfig(cfg))
	if logErr == nil {
		logMgr.WriteAuditEvent("", "security.report_updated", "security", "info", "success", "", map[string]any{
			"tracking_id": trackingID, "old_status": oldStatus, "new_status": newStatus,
		})
		logMgr.WriteSecurity(fmt.Sprintf("security.report_updated tracking_id=%s old_status=%s new_status=%s", safeSecurityLogField(trackingID), oldStatus, newStatus), "")
		logMgr.Close()
	}
	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.security_updated", "tracking_id", trackingID, "old_status", localizedSecurityReportStatus(oldStatus), "new_status", localizedSecurityReportStatus(newStatus)))
}

func adoptSecurityReports(cfg *config.AppConfig, dbDir string) {
	store, err := db.OpenExistingForAdoption(&cfg.Database, dbDir)
	if err != nil {
		log.Printf("security adoption: open existing database: %v", err)
		os.Exit(exIoErr)
	}
	defer func() { _ = store.Close() }()
	creditKey, _ := base64.StdEncoding.DecodeString(cfg.Security.EncryptionKey)
	decodeCredit := func(value string) (string, error) {
		return security.DecodeLegacySecurityCredit(creditKey, value)
	}
	if err := db.AdoptLegacySecurityReports(context.Background(), store, decodeCredit); err != nil {
		log.Printf("security adoption failed: %v", err)
		os.Exit(exIoErr)
	}
	fmt.Println(i18n.Translate(activeOutputLanguage, "cli.security_adopt_done"))
	if cfg.Database.NormalizedDriver() == "mysql" {
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.security_adopt_mysql_retained"))
	}
}

func safeSecurityLogField(value string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, value)
}

func notifySecurityReportStatus(conn *db.Store, cfg *config.AppConfig, configDir, logsDir, trackingID, status string) {
	if conn == nil || cfg == nil {
		return
	}
	key, err := base64.StdEncoding.DecodeString(cfg.Security.EncryptionKey)
	if err != nil || len(key) != 32 {
		return
	}
	contact, err := security.LoadSecurityReportContact(conn, trackingID, key)
	if err != nil || strings.TrimSpace(contact.Email) == "" {
		return
	}
	smtpCfg := smtpConfigFromAppConfig(cfg)
	if smtpCfg.From == "" {
		return
	}
	logMgr, logErr := applog.NewManager(logsDir, buildLogConfig(cfg))
	if logErr != nil {
		log.Printf("Warning: could not open SMTP protocol log for security report notification: %v", logErr)
	} else {
		defer logMgr.Close()
	}
	if smtpCfg.Host == "" {
		fqdn := applicationFQDN(cfg)
		globalIPv4, _ := netutil.FetchPublicIP()
		if probe, probeErr := email.AutoDetectSMTP(netutil.DefaultGatewayIP(), fqdn, globalIPv4); probeErr == nil {
			smtpCfg.Host, smtpCfg.Port = probe.Host, probe.Port
			logMgr.WriteSMTPDelivery(true, 0, "autodetect")
		} else {
			logMgr.WriteSMTPDelivery(false, 0, "autodetect")
		}
	}
	if smtpCfg.Host == "" {
		return
	}
	if email.TestConnection(smtpCfg) != nil {
		logMgr.WriteSMTPDelivery(false, 0, "connection_test")
		return
	}
	logMgr.WriteSMTPDelivery(true, 0, "connection_test")
	smtpCfg.Enabled = true
	manager := email.NewEmailManager(smtpCfg, configDir)
	manager.SetDeliveryRecorder(logMgr.WriteSMTPDelivery)
	manager.SetTemplateGlobals(operatorEmailVars(cfg, nil))
	var lang string
	if err := conn.QueryRow(`SELECT researcher_language FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&lang); err != nil || !i18n.IsSupported(lang) {
		lang = "en"
	}
	appName := strings.TrimSpace(cfg.Server.Branding.Title)
	if appName == "" {
		appName = "IPGaze"
	}
	var cveID string
	if err := conn.QueryRow(`SELECT cve_id FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&cveID); err != nil {
		log.Printf("security: load report CVE for status notification failed: %v", err)
		return
	}
	cveLine := ""
	if cveID != "" {
		cveLine = i18n.Translate(lang, "email.body.label_cve_id") + " " + cveID
	}
	subject, body, err := manager.RenderLocalizedTemplate("security_report_status", lang, map[string]string{
		"app_name": appName, "tracking_id": trackingID, "status": status, "cve_line": cveLine,
	})
	if err != nil {
		log.Printf("security: status notification template failed for %s: %v", trackingID, err)
		return
	}
	if contact.ResearcherGPG != "" {
		ciphertext, encryptErr := pgp.EncryptFor(contact.ResearcherGPG, []byte(body))
		if encryptErr != nil {
			log.Printf("security: status notification encryption failed for %s: %v", trackingID, encryptErr)
			return
		}
		body = string(ciphertext)
	}
	if err := manager.SendDirect(&email.Message{To: []string{contact.Email}, Subject: subject, Body: body, PlainTextOnly: true}); err != nil {
		log.Printf("security: status notification failed for %s: %v", trackingID, err)
	}
}

func listSecurityReports(conn *db.Store, out io.Writer, statusFilter string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	query := `SELECT tracking_id, status, severity, component, created_at, updated_at FROM security_reports`
	var rows *sql.Rows
	var err error
	if statusFilter == "" {
		rows, err = conn.QueryContext(ctx, query)
	} else {
		rows, err = conn.QueryContext(ctx, query+` WHERE status = ?`, statusFilter)
	}
	if err != nil {
		return err
	}
	type securityReportRow struct {
		trackingID, status, severity, component string
		created, updated                        time.Time
	}
	var reports []securityReportRow
	for rows.Next() {
		var report securityReportRow
		var createdValue, updatedValue any
		if err := rows.Scan(&report.trackingID, &report.status, &report.severity, &report.component, &createdValue, &updatedValue); err != nil {
			_ = rows.Close()
			return err
		}
		report.created, err = security.SecurityReportTimestamp(createdValue)
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("parse created_at for report %s: %w", report.trackingID, err)
		}
		report.updated, err = security.SecurityReportTimestamp(updatedValue)
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("parse updated_at for report %s: %w", report.trackingID, err)
		}
		reports = append(reports, report)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	sort.Slice(reports, func(i, j int) bool {
		if reports[i].created.Equal(reports[j].created) {
			return reports[i].trackingID > reports[j].trackingID
		}
		return reports[i].created.After(reports[j].created)
	})
	if _, err := fmt.Fprintln(out, i18n.Translate(activeOutputLanguage, "cli.security_list_header")); err != nil {
		return err
	}
	for _, report := range reports {
		if _, err := fmt.Fprintf(out, "%-22s %-12s %-14s %-24s %-32s %s\n", report.trackingID, localizedSecurityReportStatus(report.status), localizedSecurityReportSeverity(report.severity), report.component, i18n.FormatClientTime(report.created.UTC(), activeOutputLanguage), i18n.FormatClientTime(report.updated.UTC(), activeOutputLanguage)); err != nil {
			return err
		}
	}
	return nil
}

func parseSecurityListArgs(args []string) (string, error) {
	fs := flag.NewFlagSet("security list", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	status := fs.String("status", "", "Filter by status")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return "", fmt.Errorf("usage: --maintenance security list [--status STATUS]")
	}
	if *status != "" && !validMaintenanceSecurityStatus(*status) {
		return "", fmt.Errorf("invalid status %q", *status)
	}
	return *status, nil
}

func validMaintenanceSecurityStatus(status string) bool {
	switch status {
	case "received", "triaged", "confirmed", "patching", "disclosed", "wont_fix":
		return true
	default:
		return false
	}
}

func parseSecurityReportUpdateArgs(args []string) (string, *string, *string, *time.Time, *string, *string, error) {
	if len(args) < 1 || strings.TrimSpace(args[0]) == "" {
		return "", nil, nil, nil, nil, nil, fmt.Errorf("expected tracking ID")
	}
	trackingID := strings.TrimSpace(args[0])
	fs := flag.NewFlagSet("security update", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	status := fs.String("status", "", "New status")
	comment := fs.String("comment", "", "Researcher-visible maintainer comment")
	disclosure := fs.String("disclosure-date", "", "Expected disclosure date (YYYY-MM-DD)")
	cve := fs.String("cve", "", "Assigned CVE identifier")
	severity := fs.String("severity", "", "Maintainer-assessed severity")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return "", nil, nil, nil, nil, nil, fmt.Errorf("invalid security update flags")
	}
	statusSet, commentSet, dateSet, cveSet, severitySet := false, false, false, false, false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "status":
			statusSet = true
		case "comment":
			commentSet = true
		case "disclosure-date":
			dateSet = true
		case "cve":
			cveSet = true
		case "severity":
			severitySet = true
		}
	})
	if !statusSet && !commentSet && !dateSet && !cveSet && !severitySet {
		return "", nil, nil, nil, nil, nil, fmt.Errorf("provide at least one update flag")
	}
	var statusValue, commentValue *string
	if statusSet {
		if !validMaintenanceSecurityStatus(*status) {
			return "", nil, nil, nil, nil, nil, fmt.Errorf("invalid status %q", *status)
		}
		statusValue = status
	}
	if commentSet {
		commentValue = comment
	}
	var disclosureDate *time.Time
	if dateSet {
		parsed, err := time.Parse("2006-01-02", *disclosure)
		if err != nil {
			return "", nil, nil, nil, nil, nil, fmt.Errorf("invalid --disclosure-date: expected YYYY-MM-DD")
		}
		parsed = parsed.UTC()
		disclosureDate = &parsed
	}
	var cveValue *string
	if cveSet {
		if !security.ValidCVEID(*cve) {
			return "", nil, nil, nil, nil, nil, fmt.Errorf("invalid --cve: expected CVE-YYYY-NNNN")
		}
		cveValue = cve
	}
	var severityValue *string
	if severitySet {
		if !security.ValidSecuritySeverity(*severity) {
			return "", nil, nil, nil, nil, nil, fmt.Errorf("invalid --severity")
		}
		severityValue = severity
	}
	return trackingID, statusValue, commentValue, disclosureDate, cveValue, severityValue, nil
}

func showSecurityReport(conn *db.Store, out io.Writer, trackingID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var status, severity, component, comment string
	var createdValue, updatedValue any
	var disclosure sql.NullString
	err := conn.QueryRowContext(ctx, `SELECT status, severity, component, researcher_comment, strftime('%Y-%m-%d', disclosure_date), created_at, updated_at FROM security_reports WHERE tracking_id = ?`, trackingID).
		Scan(&status, &severity, &component, &comment, &disclosure, &createdValue, &updatedValue)
	if err != nil {
		return err
	}
	created, err := security.SecurityReportTimestamp(createdValue)
	if err != nil {
		return fmt.Errorf("parse created_at for report %s: %w", trackingID, err)
	}
	updated, err := security.SecurityReportTimestamp(updatedValue)
	if err != nil {
		return fmt.Errorf("parse updated_at for report %s: %w", trackingID, err)
	}
	if _, err := fmt.Fprintln(out, i18n.TranslateFormat(activeOutputLanguage, "cli.security_report_details",
		"tracking_id", trackingID, "status", localizedSecurityReportStatus(status), "severity", localizedSecurityReportSeverity(severity), "component", component,
		"created", i18n.FormatClientTime(created.UTC(), activeOutputLanguage), "updated", i18n.FormatClientTime(updated.UTC(), activeOutputLanguage), "comment", comment)); err != nil {
		return err
	}
	if disclosure.Valid {
		_, err = fmt.Fprintln(out, i18n.TranslateFormat(activeOutputLanguage, "cli.security_disclosure_date", "date", i18n.FormatClientDate(disclosure.String, activeOutputLanguage)))
	} else {
		_, err = fmt.Fprintln(out, i18n.Translate(activeOutputLanguage, "cli.security_disclosure_unset"))
	}
	return err
}

func localizedSecurityReportSeverity(severity string) string {
	key := "security.severity_" + strings.ToLower(severity)
	translated := i18n.Translate(activeOutputLanguage, key)
	if translated == key {
		return severity
	}
	return translated
}

func localizedSecurityReportStatus(status string) string {
	switch status {
	case "received", "triaged", "confirmed", "patching", "disclosed", "wont_fix":
		return i18n.Translate(activeOutputLanguage, "security.status_"+status)
	default:
		return status
	}
}

func handleMaintenanceCommand(cmd, configDir, dataDir, logsDir, configPath string, cfg *config.AppConfig, includeSSL, includeData bool, lang, pidFile, portFlag string, dirs paths.Directories, backupTargets *backupLocations) {
	args := flag.Args()

	switch cmd {
	case "--help", "-h", "help":
		if err := writeMaintenanceHelp(lang, projectName); err != nil {
			writeStdoutFailure(os.Stderr, err)
			os.Exit(exIoErr)
		}
		return
	case "backup":
		if len(args) > 0 && args[0] == "test" {
			archivePath := ""
			if len(args) > 1 {
				archivePath = args[1]
			}
			if err := maintenanceBackupTest(configDir, cfg, dirs, archivePath, backupTargets.Fallback); err != nil {
				log.Printf("Backup key test failed: %v", err)
				os.Exit(exIoErr)
			}
			return
		}
		backupFile := ""
		backupDir, primaryErr, targetErr := backupTargets.target(projectName)
		if targetErr != nil {
			log.Printf("ERROR backup directories unavailable: primary=%s fallback=%s; %v", backupTargets.Primary, backupTargets.Fallback, targetErr)
			os.Exit(exCantCreat)
		}
		if primaryErr != nil {
			log.Printf("WARN backup directory unavailable: primary=%s fallback=%s; using fallback", backupTargets.Primary, backupTargets.Fallback)
		} else if syncErr := backupTargets.syncFallback(projectName); syncErr != nil {
			log.Printf("WARN backup fallback sync deferred: %v", syncErr)
		}
		if len(args) > 0 {
			backupFile = args[0]
			if !filepath.IsAbs(backupFile) {
				backupFile = filepath.Join(backupDir, backupFile)
			}
		} else {
			timestamp := time.Now().Format("2006-01-02_150405")
			backupFile = filepath.Join(backupDir, fmt.Sprintf("ipgaze_backup_%s.tar.gz", timestamp))
		}
		if filepath.Clean(filepath.Dir(backupFile)) == backupTargets.Primary || filepath.Clean(filepath.Dir(backupFile)) == backupTargets.Fallback {
			if err := backupTargets.recordSuccess(filepath.Dir(backupFile)); err != nil {
				log.Printf("Backup location state could not be prepared: %v", err)
				os.Exit(exIoErr)
			}
		}
		cliLogMgr, cliLogErr := applog.NewManager(logsDir, buildLogConfig(cfg))
		if cliLogErr != nil {
			cliLogMgr = nil
		} else {
			defer cliLogMgr.Close()
		}
		if err := maintenanceBackup(cfg, configDir, dataDir, dirs.DB, backupFile, includeSSL, includeData, true, cliLogMgr); err != nil {
			log.Printf("Backup failed: %v", err)
			os.Exit(exIoErr)
		}
		if filepath.Clean(filepath.Dir(backupFile)) == backupTargets.Primary || filepath.Clean(filepath.Dir(backupFile)) == backupTargets.Fallback {
			if err := backupTargets.recordSuccess(filepath.Dir(backupFile)); err != nil {
				log.Printf("Backup succeeded but backup.state update failed: %v", err)
				os.Exit(exIoErr)
			}
		}
		backupPassword, passwordErr := config.ResolveBackupEncryptionPassword(cfg)
		if passwordErr != nil {
			log.Printf("Backup retention skipped because the configured backup password cannot be decrypted")
		} else {
			applyBackupRetention(backupDir, cfg.Backup.Retention, cliLogMgr, backupPassword)
		}
	case "restore":
		running, runningErr := restoreServiceIsRunning(pidFile, cfg, portFlag)
		if runningErr != nil {
			log.Printf("Restore: cannot verify that the service is stopped: %v", runningErr)
			os.Exit(exIoErr)
		}
		if running {
			fmt.Fprintln(os.Stderr, i18n.Translate(lang, "cli.restore_service_running"))
			os.Exit(exConfig)
		}
		backupFile := ""
		if len(args) > 0 {
			backupFile = args[0]
			resolvedArchive, resolveErr := resolveBackupArchiveInDirs(backupFile, backupTargets.Primary, backupTargets.Fallback)
			if resolveErr != nil {
				log.Printf("Restore: %v", resolveErr)
				os.Exit(exIoErr)
			}
			backupFile = resolvedArchive
		} else {
			var backupErr error
			backupFile, backupErr = newestFullBackupInDirs(backupTargets.Primary, backupTargets.Fallback)
			if backupErr != nil {
				log.Printf("Restore: %v", backupErr)
				os.Exit(exIoErr)
			}
		}
		restoreLogMgr, restoreLogErr := applog.NewManager(logsDir, buildLogConfig(cfg))
		if restoreLogErr != nil {
			restoreLogMgr = nil
		} else {
			defer restoreLogMgr.Close()
		}
		maintenanceRestore(backupFile, configDir, dataDir, dirs.DB, cfg, dirs, restoreLogMgr)
	case "update":
		// --maintenance update is an alias for --update yes per AI.md PART 22
		if cfg == nil {
			loaded, loadErr := config.LoadConfigFromFile(configPath)
			if loadErr != nil {
				log.Printf("Failed to load config from %s: %v", configPath, loadErr)
				os.Exit(exConfig)
			}
			cfg = loaded
		}
		handleUpdateCommand("yes", cfg, dataDir, configDir, logsDir)
	case "mode":
		maintenanceMode(args, cfg)
	case "setup":
		maintenanceSetup(configPath, cfg, dirs)
	case "pgp":
		handlePGPMaintenance(args, configDir, logsDir, cfg)
	case "secret":
		handleSecretMaintenance(args, configDir, logsDir, cfg)
	case "security":
		handleSecurityMaintenance(args, configDir, logsDir, cfg)
	case "token":
		maintenanceToken(args, cfg, configDir, logsDir, dirs)
	case "data":
		maintenanceData(args, cfg, logsDir, dirs)
	case "compliance":
		conn, err := openMaintenanceDB(cfg, dirs)
		if err != nil {
			log.Printf("compliance: failed to open database: %v", err)
			os.Exit(exIoErr)
		}
		defer func() { _ = conn.Close() }()
		maintenanceCompliance(args, cfg, logsDir, conn)
	case "scheduler":
		handleSchedulerMaintenance(args, configDir, logsDir, pidFile, cfg, portFlag, lang)
	case "config":
		if len(args) != 1 || args[0] != "show" {
			fmt.Fprintln(os.Stderr, "Usage: --maintenance config show")
			os.Exit(exUsage)
		}
		if err := writeMaintenanceConfig(args, cfg, dirs, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "Error: cannot write to standard output: %v\n", err)
			os.Exit(exIoErr)
		}
	case "email":
		handleEmailMaintenance(args, configDir, logsDir, cfg, lang)
	case "tor":
		torDirs, resolveErr := resolveTorDirectoryPaths(configDir, dataDir)
		if resolveErr != nil {
			log.Printf("Tor path resolution failed: %v", resolveErr)
			os.Exit(exCantCreat)
		}
		handleTorCommand(args, torDirs, logsDir, pidFile, cfg)
	default:
		printMaintenanceUsageError(
			i18n.TranslateFormat(lang, "cli.maintenance_unknown", "command", cmd),
			i18n.Translate(lang, "cli.maintenance_available"),
		)
		os.Exit(exUsage)
	}
}

func writeMaintenanceHelp(lang, binaryName string) error {
	return writeStandardOutput("%s\n", i18n.TranslateFormat(lang, "cli.maintenance_help", "binary", binaryName))
}

func writeMaintenanceConfig(args []string, cfg *config.AppConfig, dirs paths.Directories, output io.Writer) error {
	if len(args) != 1 || args[0] != "show" {
		return fmt.Errorf("usage: --maintenance config show")
	}
	if cfg == nil {
		return errors.New("configuration is unavailable")
	}
	data, err := yaml.Marshal(cfg.Sanitized())
	if err != nil {
		return fmt.Errorf("marshal sanitized configuration: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse sanitized configuration: %w", err)
	}
	if len(document.Content) == 0 {
		return errors.New("sanitized configuration is empty")
	}
	maskConfigShowSentinels(document.Content[0], "")
	annotateConfigSources(document.Content[0], "", cfg)
	appendRuntimeEnvironment(document.Content[0], dirs)
	encoder := yaml.NewEncoder(output)
	encoder.SetIndent(2)
	if err := encoder.Encode(&document); err != nil {
		return err
	}
	return encoder.Close()
}

func maskConfigShowSentinels(node *yaml.Node, prefix string) {
	if node.Kind != yaml.MappingNode {
		return
	}
	secretPaths := map[string]struct{}{
		"server.token":                          {},
		"server.metrics.auth.tokens.prometheus": {}, "server.metrics.auth.tokens.grafana": {}, "server.metrics.auth.tokens.loki": {},
		"db.token": {}, "db.password": {}, "db.url": {}, "cache.password": {}, "cache.url": {},
		"security.encryption_key": {}, "security.previous_encryption_key": {},
		"backup.encryption.password": {}, "server.pages.contact.captcha_secret_key": {},
		"server.ssl.letsencrypt.dns_credentials.credentials_encrypted": {},
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key := node.Content[index]
		value := node.Content[index+1]
		path := key.Value
		if prefix != "" {
			path = prefix + "." + path
		}
		if _, secret := secretPaths[path]; secret && value.Kind == yaml.ScalarNode && value.Tag == "!!str" {
			value.Value = strings.ReplaceAll(value.Value, "xxxxx", "********")
		}
		maskConfigShowSentinels(value, path)
	}
}

func annotateConfigSources(node *yaml.Node, prefix string, cfg *config.AppConfig) {
	if node.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key := node.Content[index]
		value := node.Content[index+1]
		path := key.Value
		if prefix != "" {
			path = prefix + "." + path
		}
		layer, source := configLayerForKey(cfg, path)
		if source != "" {
			key.HeadComment = fmt.Sprintf("source: %s (%s)", layer, source)
		} else {
			key.HeadComment = "source: " + layer
		}
		annotateConfigSources(value, path, cfg)
	}
}

func outputPreferenceEnvironment(path string) string {
	switch path {
	case "output.color":
		return "IPGAZE_OUTPUT_COLOR"
	case "output.emoji":
		return "IPGAZE_OUTPUT_EMOJI"
	default:
		return ""
	}
}

func configLayerForKey(cfg *config.AppConfig, path string) (string, string) {
	flags := map[string]string{
		"data.dir": "data", "log.dir": "log", "cache.dir": "cache", "backup.dir": "backup",
		"server.port": "port", "server.address": "address", "server.mode": "mode",
		"server.i2p.enabled": "i2p", "server.baseurl": "baseurl", "server.daemonize": "daemon",
		"output.color": "color",
	}
	if name := flags[path]; name != "" && commandFlagWasSet(name) {
		return "flag", name
	}
	if variable := configEnvironmentSource(path); variable != "" && strings.TrimSpace(os.Getenv(variable)) != "" {
		return "environment", variable
	}
	if cfg == nil {
		return "default", ""
	}
	layer, source := cfg.ConfigSource(path)
	if layer == "override" {
		return "flag", flags[path]
	}
	return layer, source
}

func commandFlagWasSet(name string) bool {
	if flag.CommandLine == nil {
		return false
	}
	found := false
	flag.CommandLine.Visit(func(item *flag.Flag) {
		if item.Name == name {
			found = true
		}
	})
	return found
}

func configEnvironmentSource(path string) string {
	if variable := outputPreferenceEnvironment(path); variable != "" {
		return variable
	}
	environment := map[string]string{
		"data.dir": "DATA_DIR", "log.dir": "LOG_DIR", "cache.dir": "CACHE_DIR",
		"backup.dir": "BACKUP_DIR", "server.port": "PORT", "server.address": "LISTEN",
		"server.mode": "MODE",
	}
	return environment[path]
}

func appendRuntimeEnvironment(root *yaml.Node, dirs paths.Directories) {
	values := map[string]string{}
	for _, name := range []string{"NO_COLOR", "TERM", "DOMAIN", "HOSTNAME", "TZ"} {
		if value, exists := os.LookupEnv(name); exists && value != "" {
			values[name] = value
		}
	}
	if value, exists := os.LookupEnv("CONFIG_DIR"); exists && value != "" && !commandFlagWasSet("config") {
		values["CONFIG_DIR"] = dirs.Config
	}
	if value, exists := os.LookupEnv("DATABASE_DIR"); exists && value != "" && dirs.DB != "" {
		values["DATABASE_DIR"] = dirs.DB
	}
	if len(values) == 0 {
		return
	}
	group := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		key := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: name, HeadComment: "source: environment"}
		value := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: values[name]}
		group.Content = append(group.Content, key, value)
	}
	root.Content = append(root.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "environment", HeadComment: "Environment values without configuration keys"},
		group,
	)
}

type emailTestOptions struct {
	recipient string
	dryRun    bool
}

func parseEmailTestArgs(args []string, defaultRecipient, lang string) (emailTestOptions, error) {
	if len(args) == 0 || args[0] != "test" {
		return emailTestOptions{}, fmt.Errorf("%s", i18n.Translate(lang, "cli.email_test_usage"))
	}
	flags := flag.NewFlagSet("maintenance email test", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	to := flags.String("to", defaultRecipient, "Test email recipient")
	dryRun := flags.Bool("dry-run", false, "Preview and validate templates without sending")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return emailTestOptions{}, fmt.Errorf("%s", i18n.Translate(lang, "cli.email_test_usage"))
	}
	recipient := strings.TrimSpace(*to)
	if recipient != "" {
		parsed, err := mail.ParseAddress(recipient)
		if err != nil || parsed.Address != recipient {
			return emailTestOptions{}, fmt.Errorf("%s", i18n.Translate(lang, "cli.email_invalid_recipient"))
		}
	}
	if !*dryRun && recipient == "" {
		return emailTestOptions{}, fmt.Errorf("%s", i18n.Translate(lang, "cli.email_recipient_required"))
	}
	return emailTestOptions{recipient: recipient, dryRun: *dryRun}, nil
}

func emailTestSampleVariables(cfg *config.AppConfig) map[string]string {
	appName := projectName
	fqdn := "localhost"
	appURL := "http://localhost"
	var replyTo string
	if cfg != nil {
		if title := strings.TrimSpace(cfg.Server.Branding.Title); title != "" {
			appName = title
		}
		fqdn = applicationFQDN(cfg)
		appURL = applicationURL(cfg)
		replyTo = cfg.Notify.Email.ReplyTo
	}
	variables := map[string]string{
		"action": "Review the application status.", "app_name": appName, "app_url": appURL,
		"channel": "stable", "current_version": Version,
		"certificate_domain": fqdn, "cause": "self_healing", "recovered_at": time.Now().UTC().Format(time.RFC3339),
		"details": "Sample details", "error": "Sample error", "event": "Test event",
		"expires_in": "7", "expiry_date": "2030-01-01", "filename": "backup.tar.gz", "fqdn": fqdn,
		"free": "1 GiB", "from_line": fmt.Sprintf("From: %s (%s)", appName, fqdn), "heading": "TEST EMAIL",
		"hostname": fqdn, "intro": "This is a test message.", "ip": "192.168.1.100",
		"i2p_address": "", "i2p_url": "", "label_channel": "Channel:", "label_current_version": "Current version:",
		"label_days_remaining": "Days remaining:", "label_days_until_expiry": "Days until expiry:", "label_domain": "Domain:",
		"label_error": "Error:", "label_event": "Event:", "label_expires": "Expires:", "label_filename": "Filename:",
		"label_ip": "IP:", "label_new_expiry": "New expiry:", "label_new_version": "New version:",
		"label_mode": "Mode:", "label_path": "Path:", "label_reason": "Reason:", "label_tracking_id": "Tracking ID:",
		"label_free_space": "Free space:", "label_threshold": "Threshold:", "label_used_percent": "Used:",
		"label_status_link": "Status link:", "label_cause": "Recovery cause:", "label_recovery_time": "Recovery time:", "label_status": "Status:",
		"label_next_retry": "Next retry:", "label_next_run": "Next run:", "label_previous_version": "Previous version:",
		"label_size": "Size:", "label_task": "Task:", "label_time": "Time:", "message": "Sample message",
		"mode": "production", "new_version": Version, "next_retry": "in one hour", "next_run": "in one hour",
		"notification_reply_to": replyTo, "onion_address": "", "onion_url": "", "path": "/data",
		"previous_version": Version, "reason": "signal", "size": "1 MiB", "since": "now",
		"staged_version": Version, "subject": "Test Email - " + appName, "task": "sample task", "task_name": "sample task",
		"threshold_percent": "90", "time": time.Now().UTC().Format(time.RFC3339), "timestamp": time.Now().UTC().Format(time.RFC3339),
		"used_percent": "10", "valid_until": "2030-01-01", "version": Version, "year": time.Now().UTC().Format("2006"),
	}
	return variables
}

func handleEmailMaintenance(args []string, configDir, logsDir string, cfg *config.AppConfig, lang string) {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		fmt.Println(i18n.Translate(lang, "cli.email_test_usage"))
		return
	}
	options, err := parseEmailTestArgs(args, cfg.Notify.Email.ReplyTo, lang)
	if err != nil {
		printMaintenanceUsageError(err.Error())
		os.Exit(exUsage)
	}
	if !requireOperatorAuth(cfg, "Email maintenance requires authorization. Enter operator token to confirm: ") {
		fmt.Fprintln(os.Stderr, i18n.Translate(lang, "cli.email_auth_required"))
		os.Exit(exNoPerm)
	}
	logManager, err := applog.NewManager(logsDir, buildLogConfig(cfg))
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.TranslateFormat(lang, "cli.email_audit_failed", "error", err.Error()))
		os.Exit(exIoErr)
	}
	defer logManager.Close()
	manager := email.NewEmailManager(email.SMTPConfig{}, configDir)
	variables := emailTestSampleVariables(cfg)
	if options.dryRun {
		previews, validationErrors := manager.PreviewTemplates(variables, lang)
		for _, preview := range previews {
			fmt.Printf("=== %s ===\n%s\n\n%s\n\n",
				i18n.TranslateFormat(lang, "cli.email_preview_template", "name", preview.Name),
				i18n.TranslateFormat(lang, "cli.email_preview_subject", "subject", preview.Subject), preview.Body)
			for _, warning := range preview.Warnings {
				fmt.Fprintln(os.Stderr, i18n.TranslateFormat(lang, "cli.email_template_warning", "name", preview.Name, "warning", warning))
			}
		}
		for _, validationErr := range validationErrors {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(lang, "cli.email_template_validation_failed", "error", validationErr.Error()))
		}
		if len(validationErrors) > 0 {
			os.Exit(65)
		}
		return
	}

	emailConfig := cfg.Notify.Email
	smtpConfig := smtpConfigFromAppConfig(cfg)
	if smtpConfig.From == "" {
		fmt.Fprintln(os.Stderr, i18n.Translate(lang, "cli.email_smtp_required"))
		os.Exit(exConfig)
	}
	if smtpConfig.Host == "" {
		fqdn := applicationFQDN(cfg)
		globalIPv4, _ := netutil.FetchPublicIP()
		if probe, probeErr := email.AutoDetectSMTP(netutil.DefaultGatewayIP(), fqdn, globalIPv4); probeErr == nil {
			smtpConfig.Host, smtpConfig.Port = probe.Host, probe.Port
			fmt.Println(i18n.TranslateFormat(lang, "cli.email_smtp_detected", "host", probe.Host, "port", strconv.Itoa(probe.Port)))
			logManager.WriteSMTPDelivery(true, 0, "autodetect")
		} else {
			logManager.WriteSMTPDelivery(false, 0, "autodetect")
			fmt.Fprintln(os.Stderr, i18n.Translate(lang, "cli.email_smtp_required"))
			os.Exit(exConfig)
		}
	}
	if err := email.TestConnection(smtpConfig); err != nil {
		logManager.WriteSMTPDelivery(false, 0, "connection_test")
		fmt.Fprintln(os.Stderr, i18n.TranslateFormat(lang, "cli.email_smtp_failed", "error", err.Error()))
		os.Exit(exIoErr)
	}
	logManager.WriteSMTPDelivery(true, 0, "connection_test")
	smtpConfig.Enabled = true
	manager = email.NewEmailManager(smtpConfig, configDir)
	manager.SetDeliveryRecorder(logManager.WriteSMTPDelivery)
	subject, body, err := manager.RenderLocalizedTemplate("test", lang, variables)
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.TranslateFormat(lang, "cli.email_render_failed", "error", err.Error()))
		os.Exit(exIoErr)
	}
	subject = "[TEST] " + subject
	fmt.Println(i18n.TranslateFormat(lang, "cli.email_sending", "recipient", options.recipient, "subject", subject))
	result := "success"
	sendErr := manager.SendDirect(&email.Message{To: []string{options.recipient}, ReplyTo: emailConfig.ReplyTo, Subject: subject, Body: body})
	if sendErr != nil {
		result = "failure"
	}
	logManager.WriteAuditEvent("", "email.test", "email", "info", result, maintenanceOperatorIP(), map[string]any{
		"recipient": options.recipient, "template": "test", "subject": subject,
	})
	if sendErr != nil {
		fmt.Fprintln(os.Stderr, i18n.TranslateFormat(lang, "cli.email_send_failed", "error", sendErr.Error()))
		os.Exit(exIoErr)
	}
	fmt.Println(i18n.Translate(lang, "cli.email_sent"))
}

// isDatabaseEmpty reports whether the database has user-owned resources.
func isDatabaseEmpty(conn *db.Store) bool {
	// AI.md PART 10 "Query Timeouts": simple SELECTs get a 5-second budget.
	ctx, cancel := context.WithTimeout(context.Background(), simpleSelectTimeout)
	defer cancel()
	for _, query := range []string{
		`SELECT COUNT(*) FROM api_tokens`,
		`SELECT COUNT(*) FROM owners WHERE id <> 'system'`,
		`SELECT COUNT(*) FROM security_reports`,
		`SELECT COUNT(*) FROM backups`,
		`SELECT COUNT(*) FROM security_thanks`,
	} {
		var count int
		if err := conn.QueryRowContext(ctx, query).Scan(&count); err != nil || count != 0 {
			return false
		}
	}
	return true
}

// maintenanceMode implements `--maintenance mode [production|development|debug]` per
// AI.md PART 5 "Mode change authorization flow": read-only when no argument is
// given; changing the mode requires `server.token` OR root (requireOperatorAuth).
func maintenanceMode(args []string, cfg *config.AppConfig) {
	if len(args) == 0 {
		mode := appmode.GetAppModeString()
		fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.mode_current", "mode", mode))
		return
	}

	if !requireOperatorAuth(cfg, "Changing the application mode requires authorization. Enter operator token to confirm: ") {
		fmt.Fprintln(os.Stderr, i18n.Translate(activeOutputLanguage, "cli.scheduler_auth"))
		os.Exit(exNoPerm)
	}

	newMode := args[0]
	if newMode != "production" && newMode != "development" && newMode != "debug" {
		printMaintenanceUsageError(
			i18n.TranslateFormat(activeOutputLanguage, "cli.mode_invalid", "mode", newMode),
			i18n.Translate(activeOutputLanguage, "cli.mode_valid"),
		)
		os.Exit(exUsage)
	}
	cfg.Server.Mode = newMode
	if err := config.SetConfigValue(config.ConfigDirectory(), "server.mode", newMode); err != nil {
		log.Printf("Failed to save config: %v", err)
		os.Exit(exIoErr)
	}
	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.mode_saved", "mode", newMode))
}

func maintenanceDatabaseEmptyReadOnly(cfg *config.AppConfig, dirs paths.Directories) bool {
	if cfg == nil {
		return false
	}
	if cfg.Database.NormalizedDriver() == "sqlite" && cfg.Database.URL == "" {
		if _, err := os.Stat(filepath.Join(dirs.DB, "server.db")); os.IsNotExist(err) {
			return true
		}
	}
	handle, err := db.ReadOnlyHandle(&cfg.Database, dirs.DB)
	if err != nil {
		return false
	}
	defer func() { _ = handle.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), simpleSelectTimeout)
	defer cancel()
	for _, query := range []string{
		`SELECT COUNT(*) FROM audit_log`,
		`SELECT COUNT(*) FROM api_tokens`,
		`SELECT COUNT(*) FROM owners WHERE id <> 'system'`,
		`SELECT COUNT(*) FROM security_reports`,
		`SELECT COUNT(*) FROM backups`,
	} {
		var count int
		if err := handle.QueryRowContext(ctx, query).Scan(&count); err != nil || count != 0 {
			return false
		}
	}
	return true
}

// maintenanceSetup implements the PART 5 first-run and root-only recovery
// behavior without changing existing configuration or runtime state.
func writeCLIStdoutLine(message string) {
	if _, err := fmt.Fprintln(os.Stdout, message); err != nil {
		os.Exit(exIoErr)
	}
}

func maintenanceSetup(configPath string, cfg *config.AppConfig, dirs paths.Directories) {
	_, statErr := os.Stat(configPath)
	configExists := statErr == nil
	if statErr != nil && !os.IsNotExist(statErr) {
		fmt.Fprintln(os.Stderr, i18n.TranslateFormat(activeOutputLanguage, "cli.setup_failed", "error", statErr.Error()))
		os.Exit(exIoErr)
	}
	firstRun := maintenanceDatabaseEmptyReadOnly(cfg, dirs)
	elevated := isElevated()
	if !elevated && !firstRun {
		fmt.Fprintln(os.Stderr, i18n.Translate(activeOutputLanguage, "cli.setup_denied"))
		os.Exit(exNoPerm)
	}
	if configExists {
		writeCLIStdoutLine(i18n.Translate(activeOutputLanguage, "cli.setup_recovery"))
		writeCLIStdoutLine(i18n.TranslateFormat(activeOutputLanguage, "cli.setup_present", "path", configPath))
		return
	}
	if elevated && !requireTypedConfirmation("CREATE CONFIG", i18n.TranslateFormat(activeOutputLanguage, "cli.setup_create_prompt", "phrase", "CREATE CONFIG")) {
		fmt.Fprintln(os.Stderr, i18n.Translate(activeOutputLanguage, "cli.setup_cancelled"))
		return
	}
	if cfg == nil {
		if _, err := config.LoadConfigFromFile(configPath); err != nil {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(activeOutputLanguage, "cli.setup_failed", "error", err.Error()))
			os.Exit(exIoErr)
		}
	} else if err := config.SaveInitialConfigToFile(); err != nil {
		fmt.Fprintln(os.Stderr, i18n.TranslateFormat(activeOutputLanguage, "cli.setup_failed", "error", err.Error()))
		os.Exit(exIoErr)
	}
	writeCLIStdoutLine(i18n.TranslateFormat(activeOutputLanguage, "cli.setup_created", "path", configPath))
}

// maintenanceToken implements `--maintenance token <list|revoke>` per AI.md
// PART 11 "Operator revocation" — operator-only via CLI (server.token OR root).
func maintenanceToken(args []string, cfg *config.AppConfig, configDir, logsDir string, dirs paths.Directories) {
	if len(args) == 0 {
		printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.token_usage"))
		os.Exit(exUsage)
	}
	if !requireOperatorAuth(cfg, "Token management requires authorization. Enter operator token to confirm: ") {
		fmt.Fprintln(os.Stderr, i18n.Translate(activeOutputLanguage, "cli.scheduler_auth"))
		os.Exit(exNoPerm)
	}

	conn, err := openMaintenanceDB(cfg, dirs)
	if err != nil {
		log.Printf("token: failed to open database: %v", err)
		os.Exit(exIoErr)
	}
	defer func() { _ = conn.Close() }()

	switch args[0] {
	case "list":
		maintenanceTokenList(conn)
	case "revoke":
		if len(args) < 2 {
			printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.token_revoke_usage"))
			os.Exit(exUsage)
		}
		maintenanceTokenRevoke(conn, args[1], logsDir, cfg)
	default:
		printMaintenanceUsageError(i18n.TranslateFormat(activeOutputLanguage, "cli.token_unknown", "command", args[0]))
		os.Exit(exUsage)
	}
}

// maintenanceTokenList prints active/expired/revoked api_tokens rows.
func maintenanceTokenList(conn *db.Store) {
	ctx, cancel := context.WithTimeout(context.Background(), simpleSelectTimeout)
	defer cancel()
	rows, err := conn.QueryContext(ctx, `SELECT token_prefix, kind, COALESCE(name, ''), owner_id, created_at, expires_at, revoked_at
		FROM api_tokens ORDER BY created_at DESC`)
	if err != nil {
		log.Printf("token list: query failed: %v", err)
		os.Exit(exIoErr)
	}
	defer func() { _ = rows.Close() }()

	fmt.Println(i18n.Translate(activeOutputLanguage, "cli.token_list_header"))
	count := 0
	for rows.Next() {
		var prefix, kind, name, ownerID string
		var createdAt int64
		var expiresAt, revokedAt sql.NullInt64
		if err := rows.Scan(&prefix, &kind, &name, &ownerID, &createdAt, &expiresAt, &revokedAt); err != nil {
			continue
		}
		statusKey := "cli.token_status_active"
		if revokedAt.Valid {
			statusKey = "cli.token_status_revoked"
		} else if expiresAt.Valid && expiresAt.Int64 <= time.Now().Unix() {
			statusKey = "cli.token_status_expired"
		}
		status := i18n.Translate(activeOutputLanguage, statusKey)
		kindKey := "cli.token_kind_" + strings.ToLower(kind)
		localizedKind := i18n.Translate(activeOutputLanguage, kindKey)
		if localizedKind == kindKey {
			localizedKind = kind
		}
		fmt.Printf("%-14s %-9s %-18s %-36s %-20s %-10s\n",
			prefix, localizedKind, name, ownerID, i18n.FormatClientTime(time.Unix(createdAt, 0), activeOutputLanguage), status)
		count++
	}
	if count == 0 {
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.token_empty"))
	}
}

// maintenanceTokenRevoke revokes every active api_tokens row matching prefix.
func maintenanceTokenRevoke(conn *db.Store, prefix, logsDir string, cfg *config.AppConfig) {
	ctx, cancel := context.WithTimeout(context.Background(), writeQueryTimeout)
	defer cancel()
	rows, err := conn.QueryContext(ctx, `SELECT `+conn.APITokenIDColumn()+`, owner_id, kind, token_hash FROM api_tokens WHERE token_prefix LIKE ? AND revoked_at IS NULL`, prefix+"%")
	if err != nil {
		log.Printf("token revoke: lookup failed: %v", err)
		os.Exit(exIoErr)
	}
	type tokenMatch struct {
		id, ownerID, kind, tokenHash string
	}
	var matches []tokenMatch
	for rows.Next() {
		var match tokenMatch
		if err := rows.Scan(&match.id, &match.ownerID, &match.kind, &match.tokenHash); err != nil {
			_ = rows.Close()
			log.Printf("token revoke: lookup failed: %v", err)
			os.Exit(exIoErr)
		}
		matches = append(matches, match)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		log.Printf("token revoke: lookup failed: %v", err)
		os.Exit(exIoErr)
	}
	_ = rows.Close()
	if len(matches) == 0 {
		fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.token_none_active", "prefix", prefix))
		return
	}
	if len(matches) > 1 {
		printMaintenanceUsageError(i18n.TranslateFormat(activeOutputLanguage, "cli.token_ambiguous", "prefix", prefix))
		os.Exit(exUsage)
	}
	match := matches[0]
	now := time.Now().Unix()
	tokenHashes := []string{match.tokenHash}
	if match.kind == "primary" {
		tokenRows, queryErr := conn.QueryContext(ctx, `SELECT token_hash FROM api_tokens WHERE owner_id = ? AND revoked_at IS NULL`, match.ownerID)
		if queryErr != nil {
			log.Printf("token revoke: owner token lookup failed: %v", queryErr)
			os.Exit(exIoErr)
		}
		tokenHashes = tokenHashes[:0]
		for tokenRows.Next() {
			var tokenHash string
			if scanErr := tokenRows.Scan(&tokenHash); scanErr != nil {
				_ = tokenRows.Close()
				log.Printf("token revoke: owner token lookup failed: %v", scanErr)
				os.Exit(exIoErr)
			}
			tokenHashes = append(tokenHashes, tokenHash)
		}
		if queryErr := tokenRows.Err(); queryErr != nil {
			_ = tokenRows.Close()
			log.Printf("token revoke: owner token lookup failed: %v", queryErr)
			os.Exit(exIoErr)
		}
		_ = tokenRows.Close()
		_, err = conn.ExecContext(ctx, `UPDATE api_tokens SET revoked_at = ?, revoked_reason = ? WHERE owner_id = ? AND revoked_at IS NULL`, now, "owner revoked via --maintenance token revoke", match.ownerID)
	} else {
		_, err = conn.ExecContext(ctx, `UPDATE api_tokens SET revoked_at = ?, revoked_reason = ? WHERE `+conn.APITokenIDColumn()+` = ? AND revoked_at IS NULL`, now, "revoked via --maintenance token revoke", match.id)
	}
	if err != nil {
		log.Printf("token revoke: update failed: %v", err)
		os.Exit(exIoErr)
	}
	invalidateMaintenanceOwnerTokenCache(cfg, tokenHashes)
	logMgr, logMgrErr := applog.NewManager(logsDir, buildLogConfig(cfg))
	if logMgrErr == nil {
		logMgr.WriteAuditEvent(match.ownerID, "token.revoked", "security", "warn", "success", "", map[string]any{
			"token_prefix": prefix,
			"source":       "cli",
		})
		logMgr.Close()
	}
	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.token_revoked", "prefix", prefix))
}

func deleteOwnerTokenCacheEntries(ctx context.Context, ownerCache cache.Cache, tokenHashes []string) error {
	if ownerCache == nil {
		return nil
	}
	for _, tokenHash := range tokenHashes {
		if tokenHash == "" {
			continue
		}
		if err := ownerCache.Delete(ctx, "owner-token:"+tokenHash); err != nil {
			return err
		}
	}
	return nil
}

func invalidateMaintenanceOwnerTokenCache(cfg *config.AppConfig, tokenHashes []string) {
	if cfg == nil || len(tokenHashes) == 0 {
		return
	}
	ownerCache, err := cache.NewCache(cfg.Cache)
	if err != nil {
		log.Printf("WARN: owner token lookup cache invalidation unavailable")
		return
	}
	defer func() { _ = ownerCache.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	if err := deleteOwnerTokenCacheEntries(ctx, ownerCache, tokenHashes); err != nil {
		log.Printf("WARN: owner token lookup cache invalidation failed")
	}
}

// maintenanceData implements owner-scoped data subject export and deletion.
func maintenanceData(args []string, cfg *config.AppConfig, logsDir string, dirs paths.Directories) {
	if len(args) == 0 {
		printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.data_usage"))
		os.Exit(exUsage)
	}
	if !requireOperatorAuth(cfg, "Data operations require authorization. Enter operator token to confirm: ") {
		fmt.Fprintln(os.Stderr, i18n.Translate(activeOutputLanguage, "cli.scheduler_auth"))
		os.Exit(exNoPerm)
	}

	conn, err := openMaintenanceDB(cfg, dirs)
	if err != nil {
		log.Printf("data: failed to open database: %v", err)
		os.Exit(exIoErr)
	}
	defer func() { _ = conn.Close() }()

	command := args[0]
	var ownerPrefix, output string
	yes := false
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--owner", "--output":
			if i+1 >= len(args) {
				printMaintenanceUsageError(i18n.TranslateFormat(activeOutputLanguage, "cli.data_option_value", "option", args[i]))
				os.Exit(exUsage)
			}
			value := args[i+1]
			i++
			if args[i-1] == "--owner" {
				ownerPrefix = value
			} else {
				output = value
			}
		case "--yes":
			yes = true
		default:
			printMaintenanceUsageError(i18n.TranslateFormat(activeOutputLanguage, "cli.data_unknown_option", "option", args[i]))
			os.Exit(exUsage)
		}
	}
	if (command != "export" && command != "delete") || ownerPrefix == "" || (command == "delete" && output != "") || (command == "export" && yes) {
		printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.data_owner_required"))
		os.Exit(exUsage)
	}
	ownerID, err := resolveDataOwner(conn, ownerPrefix)
	if err != nil {
		printMaintenanceUsageError(i18n.TranslateFormat(activeOutputLanguage, "cli.data_owner_resolution_failed", "prefix", ownerPrefix))
		os.Exit(exUsage)
	}
	switch command {
	case "export":
		if err := maintenanceDataExport(conn, ownerID, output, logsDir, cfg); err != nil {
			log.Printf("data export: %v", err)
			os.Exit(exIoErr)
		}
	case "delete":
		if !yes && !requireTypedConfirmation(ownerID, fmt.Sprintf("Delete owner %s and its tokens? Type the owner id to confirm: ", ownerID)) {
			fmt.Fprintln(os.Stderr, i18n.Translate(activeOutputLanguage, "cli.data_cancelled"))
			return
		}
		if err := maintenanceDataDelete(conn, ownerID, logsDir, cfg); err != nil {
			log.Printf("data delete: %v", err)
			os.Exit(exIoErr)
		}
	default:
		printMaintenanceUsageError(i18n.TranslateFormat(activeOutputLanguage, "cli.data_unknown_command", "command", args[0]))
		os.Exit(exUsage)
	}
}

func resolveDataOwner(conn *db.Store, prefix string) (string, error) {
	rows, err := conn.Query(`SELECT DISTINCT owner_id FROM api_tokens WHERE substr(token_prefix, 1, length(?)) = ? ORDER BY owner_id`, prefix, prefix)
	if err != nil {
		return "", err
	}
	defer func() { _ = rows.Close() }()
	var matches []string
	for rows.Next() {
		var ownerID string
		if err := rows.Scan(&ownerID); err != nil {
			return "", err
		}
		matches = append(matches, ownerID)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("no owner found for token prefix %q", prefix)
	}
	if len(matches) != 1 {
		return "", fmt.Errorf("token prefix %q is ambiguous; provide a longer prefix", prefix)
	}
	return matches[0], nil
}

func maintenanceDataExport(conn *db.Store, ownerID, outputPath, logsDir string, cfg *config.AppConfig) error {
	ctx, cancel := context.WithTimeout(context.Background(), simpleSelectTimeout)
	defer cancel()
	var createdAt, lastSeenAt int64
	if err := conn.QueryRowContext(ctx, `SELECT created_at, last_seen_at FROM owners WHERE id = ?`, ownerID).Scan(&createdAt, &lastSeenAt); err != nil {
		return err
	}
	rows, err := conn.QueryContext(ctx, `SELECT token_prefix, kind, COALESCE(name,''), created_at, last_used_at, expires_at, revoked_at FROM api_tokens WHERE owner_id = ? ORDER BY created_at, `+conn.APITokenIDColumn()+``, ownerID)
	if err != nil {
		return err
	}
	tokens := make([]map[string]any, 0)
	for rows.Next() {
		var prefix, kind, name string
		var created int64
		var lastUsed, expires, revoked sql.NullInt64
		if err := rows.Scan(&prefix, &kind, &name, &created, &lastUsed, &expires, &revoked); err != nil {
			_ = rows.Close()
			return err
		}
		status := "active"
		if revoked.Valid {
			status = "revoked"
		} else if expires.Valid && expires.Int64 <= time.Now().Unix() {
			status = "expired"
		}
		tokens = append(tokens, map[string]any{"prefix": prefix, "kind": kind, "name": name, "created": created, "last_used": nullableInt64Value(lastUsed), "expires": nullableInt64Value(expires), "status": status})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	report := map[string]any{"format": 1, "owner": map[string]any{"id": ownerID, "created": createdAt, "last_seen": lastSeenAt}, "tokens": tokens, "resources": []any{}}
	out, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	var requestBytes [16]byte
	if _, err := cryptorand.Read(requestBytes[:]); err != nil {
		return err
	}
	requestID := fmt.Sprintf("%x", requestBytes[:])
	logMgr, logErr := applog.NewManager(logsDir, buildLogConfig(cfg))
	if logErr != nil {
		return fmt.Errorf("open audit log: %w", logErr)
	}
	defer logMgr.Close()
	logMgr.WriteOwnerAuditEvent(ownerID, "compliance.data_export_requested", "compliance", "info", "success", map[string]any{"request_id": requestID})
	if outputPath == "" {
		outputPath = fmt.Sprintf("%s-export-%s-%s.json", projectName, ownerID, time.Now().UTC().Format("20060102"))
	}
	if outputPath == "-" {
		if _, err := fmt.Fprintln(os.Stdout, string(out)); err != nil {
			return err
		}
	} else {
		file, err := os.OpenFile(outputPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if err := file.Chmod(0600); err != nil {
			_ = file.Close()
			return err
		}
		if _, err := file.Write(append(out, '\n')); err != nil {
			_ = file.Close()
			return err
		}
		if err := file.Close(); err != nil {
			return err
		}
		fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.data_exported", "path", outputPath))
	}
	logMgr.WriteOwnerAuditEvent(ownerID, "compliance.data_export_completed", "compliance", "info", "success", map[string]any{"request_id": requestID, "file_size": len(out) + 1})
	return nil
}

func nullableInt64Value(value sql.NullInt64) any {
	if !value.Valid {
		return nil
	}
	return value.Int64
}

func maintenanceDataDelete(conn *db.Store, ownerID, logsDir string, cfg *config.AppConfig) error {
	logMgr, err := applog.NewManager(logsDir, buildLogConfig(cfg))
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer logMgr.Close()
	var tokenCount int64
	var tokenHashes []string
	writeCtx, writeCancel := maintenanceOwnerDeletionContext()
	defer writeCancel()
	if err := conn.WriteWithTimeout(writeCtx, ownerDeletionTimeout, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(writeCtx, `SELECT COUNT(*) FROM api_tokens WHERE owner_id = ?`, ownerID).Scan(&tokenCount); err != nil {
			return err
		}
		rows, err := tx.QueryContext(writeCtx, `SELECT token_hash FROM api_tokens WHERE owner_id = ? AND revoked_at IS NULL`, ownerID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var tokenHash string
			if err := rows.Scan(&tokenHash); err != nil {
				_ = rows.Close()
				return err
			}
			tokenHashes = append(tokenHashes, tokenHash)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if _, err := tx.ExecContext(writeCtx, `DELETE FROM api_tokens WHERE owner_id = ?`, ownerID); err != nil {
			return err
		}
		result, err := tx.ExecContext(writeCtx, `DELETE FROM owners WHERE id = ? AND id <> 'system'`, ownerID)
		if err != nil {
			return err
		}
		deleted, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if deleted == 0 {
			return fmt.Errorf("owner %q no longer exists or is reserved", ownerID)
		}
		return nil
	}); err != nil {
		return err
	}
	invalidateMaintenanceOwnerTokenCache(cfg, tokenHashes)
	logMgr.WriteOwnerAuditEvent(ownerID, "compliance.data_deletion_completed", "compliance", "info", "success", map[string]any{"deleted": tokenCount + 1, "anonymized": 0, "tokens": tokenCount, "resources": 0})
	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.data_deleted", "count", fmt.Sprint(tokenCount+1)))
	return nil
}

// maintenanceCompliance implements `--maintenance compliance report` per
// AI.md PART 11: a read-only summary of configured standards and controls.
func localizedCLIBoolean(value bool) string {
	if value {
		return i18n.Translate(activeOutputLanguage, "cli.boolean_true")
	}
	return i18n.Translate(activeOutputLanguage, "cli.boolean_false")
}

func maintenanceCompliance(args []string, cfg *config.AppConfig, logsDir string, conn *db.Store) {
	if len(args) > 0 && args[0] != "report" {
		printMaintenanceUsageError(
			i18n.TranslateFormat(activeOutputLanguage, "cli.compliance_unknown", "command", args[0]),
			i18n.Translate(activeOutputLanguage, "cli.compliance_usage"),
		)
		os.Exit(exUsage)
	}
	if logMgr, err := applog.NewManager(logsDir, buildLogConfig(cfg)); err == nil {
		logMgr.WriteAuditEvent("", "compliance.report_generated", "compliance", "info", "success", "", map[string]any{
			"standards": cfg.Compliance.EnabledStandards(),
		})
		logMgr.Close()
	}

	standards := cfg.Compliance.EnabledStandards()
	standardsText := strings.Join(standards, ", ")
	if len(standards) == 0 {
		standardsText = i18n.Translate(activeOutputLanguage, "cli.compliance_none")
	}
	owners, activeTokens, openReports, err := complianceCounts(conn)
	if err != nil {
		log.Printf("compliance report counts: %v", err)
	}
	events, eventErr := recentComplianceEvents(filepath.Join(logsDir, configuredAuditFilename(cfg)), time.Now().UTC().Add(-30*24*time.Hour))
	if eventErr != nil {
		log.Printf("compliance report events: %v", eventErr)
	}
	var eventLines []string
	if len(events) == 0 {
		eventLines = append(eventLines, i18n.Translate(activeOutputLanguage, "cli.compliance_none"))
	} else {
		names := make([]string, 0, len(events))
		for name := range events {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			eventLines = append(eventLines, fmt.Sprintf("  %s: %d", name, events[name]))
		}
	}
	backupText := i18n.Translate(activeOutputLanguage, "cli.compliance_backup_unavailable")
	if conn != nil {
		var lastBackup sql.NullInt64
		if err := conn.QueryRow(`SELECT MAX(created_at) FROM backups`).Scan(&lastBackup); err != nil {
			log.Printf("compliance report last backup: %v", err)
		}
		if lastBackup.Valid {
			backupText = i18n.FormatClientTime(time.Unix(lastBackup.Int64, 0), activeOutputLanguage)
		} else {
			backupText = i18n.Translate(activeOutputLanguage, "cli.compliance_backup_none")
		}
	}
	entries, brokenLine, integrityErr := verifyAuditLogIntegrity(filepath.Join(logsDir, configuredAuditFilename(cfg)))
	if integrityErr != nil {
		brokenLine = 1
		log.Printf("compliance report audit verification failed: %v", integrityErr)
	}
	integrityText := i18n.TranslateFormat(activeOutputLanguage, "cli.compliance_integrity_intact", "entries", strconv.Itoa(entries))
	if brokenLine > 0 {
		integrityText = i18n.TranslateFormat(activeOutputLanguage, "cli.compliance_integrity_broken", "file", configuredAuditFilename(cfg), "line", strconv.Itoa(brokenLine))
	}
	retentionText := cfg.Privacy.GetRetentionPeriod(activeOutputLanguage)
	if months := cfg.Compliance.MinimumAuditRetentionMonths(); months > 0 {
		retentionText += fmt.Sprintf(" (audit log minimum: %dm)", months)
	}
	report := i18n.TranslateFormat(activeOutputLanguage, "cli.compliance_report",
		"enabled", localizedCLIBoolean(cfg.Compliance.IsEnabled()), "standards", standardsText,
		"sold", localizedCLIBoolean(cfg.Privacy.Data.Sold),
		"stored", localizedCLIBoolean(cfg.Privacy.Data.StoredOnServer),
		"retention", retentionText,
		"export", localizedCLIBoolean(cfg.Privacy.Retention.ExportAvailable),
		"deletion", localizedCLIBoolean(cfg.Privacy.Retention.DeletionAvailable),
		"consent", localizedCLIBoolean(cfg.Privacy.Consent.ShowUntilAcknowledged),
		"tls", localizedCLIBoolean(cfg.Server.SSL.Enabled),
		"letsencrypt", localizedCLIBoolean(cfg.Server.SSL.LetsEncrypt.Enabled),
		"keyservers", localizedCLIBoolean(len(cfg.Web.Security.Keyservers) > 0), "log_level", effectiveLogLevel(cfg),
		"owners", strconv.FormatInt(owners, 10), "tokens", strconv.FormatInt(activeTokens, 10), "reports", strconv.FormatInt(openReports, 10),
		"events", strings.Join(eventLines, "\n"), "backup", backupText, "integrity", integrityText)
	writeCLIStdoutLine(report)
}

func complianceCounts(conn *db.Store) (owners, activeTokens, openReports int64, err error) {
	if conn == nil {
		return 0, 0, 0, nil
	}
	queries := []struct {
		query  string
		target *int64
	}{
		{`SELECT COUNT(*) FROM owners WHERE id <> 'system'`, &owners},
		{`SELECT COUNT(*) FROM api_tokens WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > strftime('%s','now'))`, &activeTokens},
		{`SELECT COUNT(*) FROM security_reports WHERE closed_at IS NULL`, &openReports},
	}
	for _, item := range queries {
		if err := conn.QueryRow(item.query).Scan(item.target); err != nil {
			return owners, activeTokens, openReports, err
		}
	}
	return owners, activeTokens, openReports, nil
}

func configuredAuditFilename(cfg *config.AppConfig) string {
	filename := strings.TrimSpace(cfg.Server.Logging.Audit.Filename)
	if !config.AuditFilenameValid(filename) {
		return "audit.log"
	}
	return filename
}

func recentComplianceEvents(path string, since time.Time) (map[string]int, error) {
	events := make(map[string]int)
	paths := []string{path}
	archives, err := filepath.Glob(path + ".*")
	if err != nil {
		return nil, err
	}
	paths = append(paths, archives...)
	for _, entryPath := range paths {
		file, err := os.Open(entryPath)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		var input io.Reader = file
		var zipped *gzip.Reader
		if strings.HasSuffix(entryPath, ".gz") {
			zipped, err = gzip.NewReader(file)
			if err != nil {
				_ = file.Close()
				return nil, err
			}
			input = zipped
		}
		scanner := bufio.NewScanner(input)
		scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for scanner.Scan() {
			var event struct {
				Time     string `json:"time"`
				Event    string `json:"event"`
				Category string `json:"category"`
			}
			if json.Unmarshal(scanner.Bytes(), &event) != nil || event.Category != "compliance" {
				continue
			}
			at, err := time.Parse(time.RFC3339Nano, event.Time)
			if err == nil && !at.Before(since) {
				events[event.Event]++
			}
		}
		scanErr := scanner.Err()
		if zipped != nil {
			_ = zipped.Close()
		}
		_ = file.Close()
		if scanErr != nil {
			return nil, scanErr
		}
	}
	return events, nil
}

func verifyAuditLogIntegrity(path string) (entries int, brokenLine int, err error) {
	file, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, 0, nil
		}
		return 0, 0, err
	}
	defer func() {
		if closeErr := file.Close(); err == nil && closeErr != nil {
			err = closeErr
		}
	}()
	filename := filepath.Base(path)
	stem := strings.TrimSuffix(filename, filepath.Ext(filename))
	anchorPath := filepath.Join(filepath.Dir(path), stem+".anchor")
	anchor := strings.Repeat("0", 64)
	if data, readErr := os.ReadFile(anchorPath); readErr == nil {
		anchor = strings.TrimSpace(string(data))
	} else if !os.IsNotExist(readErr) {
		return 0, 0, readErr
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	previous := anchor
	for scanner.Scan() {
		entries++
		line := append([]byte(nil), scanner.Bytes()...)
		var entry struct {
			Prev string `json:"prev"`
		}
		if json.Unmarshal(line, &entry) != nil || entry.Prev != previous {
			return entries, entries, nil
		}
		digest := sha256.Sum256(line)
		previous = fmt.Sprintf("%x", digest)
	}
	if err := scanner.Err(); err != nil {
		return entries, 0, err
	}
	return entries, 0, nil
}

// scheduleFor returns the configured schedule override if non-empty, otherwise the default.
func scheduleFor(defaultSched string, taskCfg config.TaskScheduleConfig) string {
	if taskCfg.Schedule != "" {
		return taskCfg.Schedule
	}
	return defaultSched
}

type schedulerTaskDefinition struct {
	id                string
	defaultSchedule   string
	defaultEnabled    bool
	defaultRetry      bool
	defaultRetryDelay time.Duration
	settings          func(config.ScheduleTasksConfig) config.TaskScheduleConfig
}

func runDatasetUpdateWithRefresh(ctx context.Context, update func(context.Context) error, onSuccess, refresh func()) error {
	err := update(ctx)
	if err == nil && onSuccess != nil {
		onSuccess()
	}
	if refresh != nil {
		refresh()
	}
	return err
}

func schedulerTaskDefinitions() []schedulerTaskDefinition {
	return []schedulerTaskDefinition{
		{id: "ssl_renewal", defaultSchedule: "0 3 * * *", defaultEnabled: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.SSLRenewal }},
		{id: "geoip_update", defaultSchedule: "0 3 * * 0", defaultEnabled: true, defaultRetry: true, defaultRetryDelay: time.Hour, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.GeoIPUpdate }},
		{id: "blocklist_update", defaultSchedule: "0 4 * * *", defaultEnabled: true, defaultRetry: true, defaultRetryDelay: time.Hour, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.BlocklistUpdate }},
		{id: "security_cleanup", defaultSchedule: "30 3 * * *", defaultEnabled: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.SecurityCleanup }},
		{id: "cookie_key_rotation", defaultSchedule: "20 3 * * *", defaultEnabled: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.CookieKeyRotation }},
		{id: "keyserver_retry", defaultSchedule: "@every 15m", defaultEnabled: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.KeyserverRetry }},
		{id: "token_cleanup", defaultSchedule: "@every 15m", defaultEnabled: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.TokenCleanup }},
		{id: "ip_block_cleanup", defaultSchedule: "@every 1m", defaultEnabled: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.IPBlockCleanup }},
		{id: "threat_update", defaultSchedule: "30 4 * * *", defaultEnabled: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.ThreatUpdate }},
		{id: "cve_update", defaultSchedule: "0 5 * * *", defaultEnabled: true, defaultRetry: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.CVEUpdate }},
		{id: "update_check", defaultSchedule: "0 6 * * *", defaultEnabled: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.UpdateCheck }},
		{id: "log_rotation", defaultSchedule: "0 0 * * *", defaultEnabled: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.LogRotation }},
		{id: "backup_daily", defaultSchedule: "0 2 * * *", defaultEnabled: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.BackupDaily }},
		{id: "backup_hourly", defaultSchedule: "@hourly", defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.BackupHourly }},
		{id: "disk_check", defaultSchedule: "@every 5m", defaultEnabled: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.DiskCheck }},
		{id: "database_check", defaultSchedule: "@every 1m", defaultEnabled: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.DatabaseCheck }},
		{id: "healthcheck_self", defaultSchedule: "@every 5m", defaultEnabled: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.HealthcheckSelf }},
		{id: "health_probe", defaultSchedule: "@every 30s", defaultEnabled: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.HealthProbe }},
		{id: "tor_health", defaultSchedule: "@every 10m", defaultEnabled: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.TorHealth }},
		{id: "i2p_health", defaultSchedule: "@every 10m", defaultEnabled: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.I2PHealth }},
		{id: "public_ip_refresh", defaultSchedule: "@every 12h", defaultEnabled: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.PublicIPRefresh }},
		{id: "health_dataset_refresh", defaultSchedule: "@every 1m", defaultEnabled: true, defaultRetryDelay: 5 * time.Minute, settings: func(c config.ScheduleTasksConfig) config.TaskScheduleConfig { return c.HealthDatasetRefresh }},
	}
}

func configureSchedulerTasks(sched *scheduler.Scheduler, tasks config.ScheduleTasksConfig) error {
	if sched == nil {
		return nil
	}
	for _, definition := range schedulerTaskDefinitions() {
		settings := definition.settings(tasks)
		enabled := enabledFor(definition.defaultEnabled, settings)
		if !schedulerCLITaskSkippable(definition.id) {
			enabled = true
		}
		_, err := sched.ConfigureTask(
			definition.id,
			scheduleFor(definition.defaultSchedule, settings),
			enabled,
			taskTimeout(definition.id, settings),
			retryEnabled(definition.defaultRetry, settings),
			retryDelay(definition.defaultRetryDelay, settings),
		)
		if err != nil {
			return fmt.Errorf("configure scheduler task %s: %w", definition.id, err)
		}
	}
	return nil
}

// enabledFor returns the configured enabled override if set, otherwise the default.
func enabledFor(defaultEnabled bool, taskCfg config.TaskScheduleConfig) bool {
	if taskCfg.Enabled != nil {
		return *taskCfg.Enabled
	}
	return defaultEnabled
}

func retryEnabled(defaultEnabled bool, taskCfg config.TaskScheduleConfig) bool {
	if taskCfg.RetryOnFail != nil {
		return *taskCfg.RetryOnFail
	}
	return defaultEnabled
}

func retryDelay(defaultDelay time.Duration, taskCfg config.TaskScheduleConfig) time.Duration {
	if taskCfg.RetryDelay == "" {
		return defaultDelay
	}
	delay, err := time.ParseDuration(taskCfg.RetryDelay)
	if err != nil || delay <= 0 {
		log.Printf("WARN config: invalid scheduler task retry_delay %q; using default %s", taskCfg.RetryDelay, defaultDelay)
		return defaultDelay
	}
	return delay
}

func taskTimeout(taskID string, taskCfg config.TaskScheduleConfig) time.Duration {
	schedule := taskCfg.Schedule
	if schedule == "" {
		schedule = defaultTaskSchedule(taskID)
	}
	if taskCfg.Timeout == "" {
		return scheduler.DefaultTaskTimeoutInLocation(schedule, taskScheduleLocation())
	}
	timeout, err := time.ParseDuration(taskCfg.Timeout)
	if err != nil || timeout <= 0 {
		log.Printf("WARN config: invalid scheduler.%s.timeout %q; using the schedule-derived default", taskID, taskCfg.Timeout)
		return scheduler.DefaultTaskTimeoutInLocation(schedule, taskScheduleLocation())
	}
	return timeout
}

func taskScheduleLocation() *time.Location {
	if current := config.Get(); current != nil && current.Scheduler.Timezone != "" {
		return taskScheduleLocationFor(current.Scheduler.Timezone)
	}
	return time.Local
}

func taskScheduleLocationFor(timezone string) *time.Location {
	if timezone == "" {
		return time.Local
	}
	location, err := time.LoadLocation(timezone)
	if err != nil {
		return time.Local
	}
	return location
}

func defaultTaskSchedule(taskID string) string {
	switch taskID {
	case "geoip_update":
		return "@weekly"
	case "tor_health", "i2p_health":
		return "@every 10m"
	case "health_probe":
		return "@every 30s"
	case "token_cleanup", "keyserver_retry":
		return "@every 15m"
	case "healthcheck_self", "disk_check":
		return "@every 5m"
	case "database_check", "ip_block_cleanup", "health_dataset_refresh":
		return "@every 1m"
	case "backup_hourly":
		return "@hourly"
	case "public_ip_refresh":
		return "@every 12h"
	case "cookie_key_rotation":
		return "20 3 * * *"
	default:
		return "@daily"
	}
}

func persistRandomizedSchedulerSchedules(cfg *config.AppConfig, configDir string) error {
	return initializeRandomizedSchedulerSchedules(cfg, func(key, value string) error {
		return config.SetConfigValue(configDir, key, value)
	})
}

func initializeRandomizedSchedulerSchedules(cfg *config.AppConfig, persist func(string, string) error) error {
	if cfg == nil {
		return errors.New("configuration is unavailable")
	}
	if persist == nil {
		return errors.New("scheduler schedule persistence is unavailable")
	}
	tasks := []struct {
		key      string
		legacy   string
		weekly   bool
		schedule *string
	}{
		{key: "scheduler.geoip_update.schedule", legacy: "0 3 * * 0", weekly: true, schedule: &cfg.Scheduler.GeoIPUpdate.Schedule},
		{key: "scheduler.blocklist_update.schedule", legacy: "0 4 * * *", schedule: &cfg.Scheduler.BlocklistUpdate.Schedule},
		{key: "scheduler.cve_update.schedule", legacy: "0 5 * * *", schedule: &cfg.Scheduler.CVEUpdate.Schedule},
		{key: "scheduler.update_check.schedule", legacy: "0 6 * * *", schedule: &cfg.Scheduler.UpdateCheck.Schedule},
	}
	for _, task := range tasks {
		if *task.schedule != "" && *task.schedule != task.legacy {
			continue
		}
		schedule, err := randomizedThirdPartySchedule(task.weekly)
		if err != nil {
			return fmt.Errorf("choose %s: %w", task.key, err)
		}
		if err := persist(task.key, schedule); err != nil {
			return fmt.Errorf("save %s: %w", task.key, err)
		}
		*task.schedule = schedule
	}
	return nil
}

func randomizedThirdPartySchedule(weekly bool) (string, error) {
	minute, err := cryptorand.Int(cryptorand.Reader, big.NewInt(180))
	if err != nil {
		return "", err
	}
	minuteOfDay := int(minute.Int64()) + 180
	weekday := "*"
	if weekly {
		weekday = "0"
	}
	return fmt.Sprintf("%d %d * * %s", minuteOfDay%60, minuteOfDay/60, weekday), nil
}

func schedulerConfigFromConfig(cfg config.ScheduleConfig) scheduler.SchedulerRunConfig {
	runConfig := scheduler.DefaultConfig()
	if cfg.Timezone != "" {
		runConfig.Timezone = cfg.Timezone
	}
	if cfg.CatchUpWindow != "" {
		if catchUpWindow, err := time.ParseDuration(cfg.CatchUpWindow); err != nil || catchUpWindow <= 0 {
			log.Printf("WARN config: invalid scheduler.catch_up_window %q; using default %s", cfg.CatchUpWindow, runConfig.CatchUpWindow)
		} else {
			runConfig.CatchUpWindow = catchUpWindow
		}
	}
	return runConfig
}

func newApplicationScheduler(db *db.Store, cfg config.ScheduleConfig) (*scheduler.Scheduler, error) {
	return scheduler.NewScheduler(db, schedulerConfigFromConfig(cfg))
}

// Maintenance functions

// maintenanceBackup creates a verified backup archive per AI.md PART 21.
// It builds manifest.json and the tar.gz entirely in memory, encrypts it with
// AES-256-GCM when a backup password is configured (or required by compliance
// mode), writes the result to disk, then runs all 7 required verification
// checks. Returns an error on any failure; never calls log.Fatalf.
// interactive controls whether a password may be prompted for on the
// controlling terminal — scheduled/background backups must pass false.
func maintenanceBackup(cfg *config.AppConfig, configDir, dataDir, dbDir, backupFile string, includeSSL, includeData, interactive bool, logMgr *applog.Manager) (backupErr error) {
	return maintenanceBackupAt(cfg, configDir, dataDir, dbDir, backupFile, includeSSL, includeData, interactive, time.Now().UTC(), "", logMgr)
}

func runDailyBackupPair(createIncremental, createFull, restorePreviousIncremental func() error, retain func()) error {
	if err := createIncremental(); err != nil {
		return fmt.Errorf("daily incremental: %w", err)
	}
	if err := createFull(); err != nil {
		if restoreErr := restorePreviousIncremental(); restoreErr != nil {
			return errors.Join(fmt.Errorf("daily full: %w", err), fmt.Errorf("restore previous daily incremental: %w", restoreErr))
		}
		return fmt.Errorf("daily full: %w", err)
	}
	retain()
	return nil
}

func backupDailyFailure(logMgr *applog.Manager, err error) error {
	return backupTaskFailure(logMgr, "backup_daily", err)
}

type backupFailureAuditError struct {
	taskID string
	err    error
}

func (e *backupFailureAuditError) Error() string {
	return fmt.Sprintf("%s: %v", e.taskID, e.err)
}

func (e *backupFailureAuditError) Unwrap() error {
	return e.err
}

func backupTaskFailure(logMgr *applog.Manager, taskID string, err error) error {
	if err == nil {
		return nil
	}
	if logMgr != nil {
		logMgr.WriteAuditEvent("", "backup.failed", "backup", "error", "failure", "", map[string]any{
			"error": sanitizeAuditError(config.Get(), err),
		})
		return &backupFailureAuditError{taskID: taskID, err: err}
	}
	return fmt.Errorf("%s: %w", taskID, err)
}

func sanitizeAuditError(cfg *config.AppConfig, err error) string {
	if err == nil {
		return ""
	}
	message := err.Error()
	for _, secret := range configuredRemoteRedactionValues(cfg) {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "xxxxx")
		}
	}
	return strings.Join(strings.Fields(message), " ")
}

// restoreBackupFile restores the previous incremental if the subsequent full
// backup in the same scheduled run fails verification.
func restoreBackupFile(path string, contents []byte, existed bool) error {
	if !existed {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".ipgaze-backup-restore-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) //nolint:errcheck
	if _, err := tmp.Write(contents); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err := tmp.Chmod(0o600); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err := tmp.Sync(); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return replaceVerifiedBackup(tmpPath, path)
}

// maintenanceBackupAt creates either a full backup or a differential
// incremental relative to baseBackupFile. snapshotAt is shared by the daily
// incremental and full created in the same scheduled run.
func maintenanceBackupAt(cfg *config.AppConfig, configDir, dataDir, dbDir, backupFile string, includeSSL, includeData, interactive bool, snapshotAt time.Time, baseBackupFile string, logMgr *applog.Manager) (backupErr error) {
	return maintenanceBackupAtWithSnapshot(cfg, configDir, dataDir, dbDir, backupFile, includeSSL, includeData, interactive, snapshotAt, baseBackupFile, nil, logMgr, true)
}

func maintenanceBackupAtWithSnapshot(cfg *config.AppConfig, configDir, dataDir, dbDir, backupFile string, includeSSL, includeData, interactive bool, snapshotAt time.Time, baseBackupFile string, snapshotFiles []backupFileRecord, logMgr *applog.Manager, auditFailure bool) (backupErr error) {
	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.backup_creating", "path", backupFile))
	// AI.md PART 21 requires a backup.failed audit event for every failed backup.
	// Emit from a defer so no error path can skip it.
	defer func() {
		if !auditFailure || backupErr == nil || logMgr == nil {
			return
		}
		logMgr.WriteAuditEvent("", "backup.failed", "backup", "error", "failure", "", map[string]any{
			"filename": filepath.Base(backupFile),
			"error":    sanitizeAuditError(config.Get(), backupErr),
		})
	}()
	if snapshotFiles == nil {
		var err error
		snapshotFiles, err = prepareScheduledBackupSnapshot(cfg, configDir, dataDir, dbDir, includeSSL, includeData)
		if err != nil {
			return fmt.Errorf("backup: capture snapshot: %w", err)
		}
	}

	password, err := resolveBackupEncryptionPassword(cfg, interactive)
	if err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	encrypted := password != ""

	layout := backupArchiveLayout{
		configDir:    configDir,
		dataDir:      dataDir,
		dbDir:        dbDir,
		cacheDir:     cfg.Cache.Dir,
		cacheDBPath:  configuredCacheDBPath(cfg, dbDir),
		sourceDriver: cfg.Database.NormalizedDriver(),
		includeSSL:   includeSSL,
		includeData:  includeData,
	}

	// Build manifest before archiving. checksum and contents are filled in by
	// buildBackupArchive from what this layout actually includes.
	now := snapshotAt.UTC()
	manifest := map[string]interface{}{
		"version":       Version,
		"created_at":    now.Format(time.RFC3339),
		"snapshot_at":   now.Format(time.RFC3339Nano),
		"created_by":    "scheduler",
		"app_version":   Version,
		"encrypted":     encrypted,
		"source_driver": strings.ToLower(cfg.Database.NormalizedDriver()),
		"required_secrets": []string{
			string(security.SecretInstallationSecret),
			string(security.SecretCookieSigningKey),
			string(security.SecretCSRFTokenSecret),
			"security.encryption_key",
		},
	}
	if sourceDriver := strings.ToLower(cfg.Database.NormalizedDriver()); sourceDriver != "sqlite" {
		log.Printf("INFO backup: database driver %s is backed up by its provider; local mirror excluded", sourceDriver)
	}
	if interactive {
		manifest["created_by"] = "operator"
	}
	if encrypted {
		manifest["encryption_method"] = "AES-256-GCM"
	}

	// Build the tar.gz archive entirely in memory. Incrementals compare against
	// the named full backup and never chain from an earlier incremental.
	var archive []byte
	if baseBackupFile != "" {
		baseRaw, readErr := os.ReadFile(baseBackupFile)
		if readErr != nil {
			return fmt.Errorf("backup: read incremental base: %w", readErr)
		}
		baseArchive, decErr := decryptBackupPayload(baseBackupFile, baseRaw, password)
		if decErr != nil {
			return fmt.Errorf("backup: decrypt incremental base: %w", decErr)
		}
		baseManifest, readErr := readBackupManifest(baseArchive)
		if readErr != nil {
			return fmt.Errorf("backup: read incremental base manifest: %w", readErr)
		}
		baseDigest, ok := baseManifest["sha256"].(string)
		if !ok || len(baseDigest) != 64 {
			return errors.New("backup: incremental base manifest has no valid sha256")
		}
		if kind, _ := baseManifest["type"].(string); kind != "full" {
			return fmt.Errorf("backup: incremental base %s is not a full archive", filepath.Base(baseBackupFile))
		}
		archive, err = buildIncrementalBackupArchiveFromFiles(manifest, snapshotFiles, baseArchive, filepath.Base(baseBackupFile), baseDigest, layout)
	} else {
		archive, err = buildBackupArchiveFromFiles(manifest, layout, snapshotFiles)
	}
	if err != nil {
		return fmt.Errorf("backup: build archive: %w", err)
	}

	finalFile := backupFile
	payload := archive
	if encrypted {
		// The unencrypted archive never touches disk — encrypt in memory
		// before the first write.
		enc, encErr := encryptBackupArchive(archive, password, func() string {
			if baseBackupFile != "" {
				return filepath.Base(baseBackupFile)
			}
			return ""
		}())
		if encErr != nil {
			return fmt.Errorf("backup: encrypt: %w", encErr)
		}
		payload = enc
		if !strings.HasSuffix(finalFile, ".enc") {
			finalFile += ".enc"
		}
	}

	// Write and verify beside the destination so an invalid replacement never
	// damages the last known-good daily or hourly archive.
	if err := os.MkdirAll(filepath.Dir(finalFile), 0o700); err != nil {
		return fmt.Errorf("backup: create archive directory: %w", err)
	}
	candidate, err := os.CreateTemp(filepath.Dir(finalFile), ".ipgaze-backup-*.tar.gz")
	if err != nil {
		return fmt.Errorf("backup: create candidate archive: %w", err)
	}
	candidatePath := candidate.Name()
	if encrypted {
		candidatePath += ".enc"
	}
	defer func() {
		if removeErr := os.Remove(candidatePath); removeErr != nil && !os.IsNotExist(removeErr) {
			log.Printf("backup: remove candidate %s: %v", candidatePath, removeErr)
		}
	}()
	if _, err := candidate.Write(payload); err != nil {
		return fmt.Errorf("backup: write candidate archive: %w", errors.Join(err, candidate.Close()))
	}
	if err := candidate.Chmod(0o600); err != nil {
		return fmt.Errorf("backup: secure candidate archive: %w", errors.Join(err, candidate.Close()))
	}
	if err := candidate.Sync(); err != nil {
		return fmt.Errorf("backup: sync candidate archive: %w", errors.Join(err, candidate.Close()))
	}
	if err := candidate.Close(); err != nil {
		return fmt.Errorf("backup: close candidate archive: %w", err)
	}
	if encrypted {
		if err := os.Rename(candidate.Name(), candidatePath); err != nil {
			return fmt.Errorf("backup: name encrypted candidate: %w", err)
		}
	}

	// 7 required verification checks per AI.md PART 21.
	// If any check fails: delete the new backup file, write an audit log
	// entry (level=error), and return an error.
	if verifyErr := verifyBackup(candidatePath, password, layout); verifyErr != nil {
		// Best-effort cleanup of the failed backup; verification failure is the real error.
		if logMgr != nil {
			logMgr.WriteAuditEvent("", "backup.verification_failed", "backup", "error", "failure", "", map[string]any{
				"filename": filepath.Base(finalFile),
				"error":    verifyErr.Error(),
			})
		}
		return fmt.Errorf("backup verification failed: %w", verifyErr)
	}
	if err := replaceVerifiedBackup(candidatePath, finalFile); err != nil {
		return fmt.Errorf("backup: install verified archive: %w", err)
	}

	info, statErr := os.Stat(finalFile)
	var size int64
	if statErr == nil {
		size = info.Size()
	}
	if logMgr != nil {
		logMgr.WriteAuditEvent("", "backup.created", "backup", "info", "success", "", map[string]any{
			"filename":  filepath.Base(finalFile),
			"size":      size,
			"encrypted": encrypted,
			"verified":  true,
		})
	}

	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.backup_done", "path", finalFile))
	return nil
}

func replaceVerifiedBackup(candidatePath, finalPath string) error {
	if _, err := os.Lstat(finalPath); os.IsNotExist(err) {
		return os.Rename(candidatePath, finalPath)
	} else if err != nil {
		return err
	}
	previous := finalPath + ".previous"
	for suffix := 1; ; suffix++ {
		if _, err := os.Lstat(previous); os.IsNotExist(err) {
			break
		} else if err != nil {
			return err
		}
		previous = fmt.Sprintf("%s.previous-%d", finalPath, suffix)
	}
	if err := os.Rename(finalPath, previous); err != nil {
		return err
	}
	if err := os.Rename(candidatePath, finalPath); err != nil {
		if restoreErr := os.Rename(previous, finalPath); restoreErr != nil {
			return fmt.Errorf("install candidate: %v; restore previous backup: %w", err, restoreErr)
		}
		return err
	}
	if err := os.Remove(previous); err != nil {
		log.Printf("backup: remove replaced archive %s: %v", previous, err)
	}
	return nil
}

func prepareScheduledBackupSnapshot(cfg *config.AppConfig, configDir, dataDir, dbDir string, includeSSL, includeData bool) ([]backupFileRecord, error) {
	tmpDir, err := createBackupTempDir(cfg.Cache.Dir)
	if err != nil {
		return nil, fmt.Errorf("create snapshot temp directory: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(tmpDir); err != nil {
			log.Printf("backup snapshot: remove temp directory: %v", err)
		}
	}()
	conn, err := openMaintenanceDB(cfg, paths.Directories{DB: dbDir})
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if err := initializeBackupSecrets(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("initialize backup secrets: %w", err)
	}
	appSecrets, err := exportAppSecrets(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("export app secrets: %w", err)
	}
	if err := conn.Close(); err != nil {
		return nil, fmt.Errorf("close database after secret initialization: %w", err)
	}
	layout := backupArchiveLayout{configDir: configDir, dataDir: dataDir, dbDir: dbDir, cacheDir: cfg.Cache.Dir, cacheDBPath: configuredCacheDBPath(cfg, dbDir), sourceDriver: cfg.Database.NormalizedDriver(), includeSSL: includeSSL, includeData: includeData}
	if cfg.Database.NormalizedDriver() == "sqlite" {
		dbSnapshotDir := filepath.Join(tmpDir, "db")
		if err := os.MkdirAll(dbSnapshotDir, 0o700); err != nil {
			return nil, fmt.Errorf("create database snapshot directory: %w", err)
		}
		conn, err := db.OpenSQLite(filepath.Join(dbDir, "server.db"))
		if err != nil {
			return nil, fmt.Errorf("open SQLite source for snapshot: %w", err)
		}
		snapshotDB := filepath.Join(dbSnapshotDir, "ipgaze-server.db")
		snapshotCtx, cancelSnapshot := context.WithTimeout(context.Background(), 60*time.Second)
		err = conn.VacuumInto(snapshotCtx, snapshotDB)
		cancelSnapshot()
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("create SQLite online snapshot: %w", err)
		}
		sourceInfo, statErr := os.Stat(filepath.Join(dbDir, "server.db"))
		if statErr != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("stat SQLite source after snapshot: %w", statErr)
		}
		if err := os.Chtimes(snapshotDB, sourceInfo.ModTime(), sourceInfo.ModTime()); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("set SQLite snapshot mtime: %w", err)
		}
		if err := conn.Close(); err != nil {
			return nil, fmt.Errorf("close SQLite snapshot source: %w", err)
		}
		snapshotStore, err := db.OpenSQLite(snapshotDB)
		if err != nil {
			return nil, fmt.Errorf("open SQLite snapshot for app secrets: %w", err)
		}
		appSecrets, err = exportAppSecrets(snapshotStore)
		closeErr := snapshotStore.Close()
		if err != nil {
			return nil, fmt.Errorf("export snapshot app secrets: %w", err)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close SQLite snapshot after app secrets export: %w", closeErr)
		}
		layout.dbDir = dbSnapshotDir
		layout.dbSnapshotPath = snapshotDB
	}
	files, err := collectBackupFiles(layout)
	if err != nil {
		return nil, fmt.Errorf("capture backup snapshot: %w", err)
	}
	files = append(files, backupRecord("app_secrets.json", appSecrets))
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

func createBackupTempDir(cacheDir string) (string, error) {
	if strings.TrimSpace(cacheDir) == "" {
		return "", errors.New("cache directory is empty")
	}
	tmpRoot := filepath.Join(cacheDir, "tmp")
	if err := os.MkdirAll(tmpRoot, 0o700); err != nil {
		return "", fmt.Errorf("create cache temporary directory: %w", err)
	}
	if err := os.Chmod(tmpRoot, 0o700); err != nil {
		return "", fmt.Errorf("secure cache temporary directory: %w", err)
	}
	dir, err := os.MkdirTemp(tmpRoot, ".ipgaze-backup-")
	if err != nil {
		return "", fmt.Errorf("create backup temporary directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", errors.Join(err, os.RemoveAll(dir))
	}
	return dir, nil
}

func configuredCacheDBPath(cfg *config.AppConfig, dbDir string) string {
	if cfg == nil || cfg.Database.NormalizedDriver() == "sqlite" {
		return ""
	}
	path := strings.TrimSpace(cfg.Database.Cache.Path)
	if path == "" || path == "{data_dir}/db/cache.db" {
		return filepath.Join(dbDir, "cache.db")
	}
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(dbDir, path)
}

type backupSecretRecord struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	UpdatedAt string `json:"updated_at"`
}

func exportAppSecrets(store *db.Store) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := store.QueryContext(ctx, `SELECT name, value, updated_at FROM app_secrets ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	secrets := make([]backupSecretRecord, 0)
	for rows.Next() {
		var secret backupSecretRecord
		if err := rows.Scan(&secret.Name, &secret.Value, &secret.UpdatedAt); err != nil {
			return nil, err
		}
		secrets = append(secrets, secret)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return json.Marshal(secrets)
}

func backupRecord(path string, data []byte) backupFileRecord {
	digest := sha256.Sum256(data)
	return backupFileRecord{Path: path, Size: int64(len(data)), ModTime: time.Now().UTC().Unix(), SHA256: hex.EncodeToString(digest[:]), data: data}
}

// verifyBackup runs all 7 required backup verification checks per AI.md PART 21.
// password is required when backupFile ends in .enc; ignored otherwise.
// Returns the first failing check as an error.
func verifyBackup(backupFile, password string, layout backupArchiveLayout) error {
	return verifyBackupWithLimits(backupFile, password, layout, defaultBackupRestoreLimits())
}

func verifyBackupWithLimits(backupFile, password string, layout backupArchiveLayout, limits BackupRestoreLimits) error {
	// Check 1: file exists
	info, err := os.Stat(backupFile)
	if err != nil {
		return fmt.Errorf("check 1 (file exists): %w", err)
	}

	// Check 2: size > 0
	if info.Size() == 0 {
		return fmt.Errorf("check 2 (size > 0): backup file is empty")
	}

	raw, err := os.ReadFile(backupFile)
	if err != nil {
		return fmt.Errorf("check 3 (checksum): cannot read: %w", err)
	}

	// Check 4: decrypt test — required whenever the file is encrypted.
	archiveBytes := raw
	if strings.HasSuffix(backupFile, ".enc") {
		if password == "" {
			return fmt.Errorf("check 4 (decrypt test): encrypted backup but no password provided")
		}
		decrypted, decErr := decryptBackupArchive(raw, password)
		if decErr != nil {
			return fmt.Errorf("check 4 (decrypt test): %w", decErr)
		}
		archiveBytes = decrypted
	}

	// Check 5: manifest readable.
	manifest, manifestErr := readBackupManifest(archiveBytes)
	if manifestErr != nil {
		return fmt.Errorf("check 5 (manifest readable): %w", manifestErr)
	}
	manifestChecksum, checksumPresent := manifest["sha256"].(string)
	if !checksumPresent || len(manifestChecksum) != 64 {
		return fmt.Errorf("check 3 (sha256): manifest SHA-256 checksum is missing or invalid")
	}
	if _, err := hex.DecodeString(manifestChecksum); err != nil {
		return fmt.Errorf("check 3 (sha256): manifest SHA-256 checksum is invalid")
	}
	backupType, _ := manifest["type"].(string)
	if backupType == "full" || backupType == "incremental" {
		snapshotAt, ok := manifest["snapshot_at"].(string)
		if !ok {
			return fmt.Errorf("check 5 (manifest readable): snapshot_at is missing")
		}
		if _, err := time.Parse(time.RFC3339Nano, snapshotAt); err != nil {
			return fmt.Errorf("check 5 (manifest readable): invalid snapshot_at: %w", err)
		}
	}
	if err := validateRequiredSecretManifest(manifest["required_secrets"]); err != nil {
		return fmt.Errorf("check 5 (manifest readable): %w", err)
	}

	// Check 6: content extraction test — extract to temp dir and verify non-empty
	tmpDir, err := paths.CreateCacheTempDir(layout.cacheDir)
	if err != nil {
		return fmt.Errorf("check 6 (extraction): create temp dir: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(tmpDir); err != nil {
			log.Printf("backup verification: remove temp dir: %v", err)
		}
	}()
	archivesToExtract := [][]byte{archiveBytes}
	if backupType == "incremental" {
		baseName, _ := manifest["base_backup"].(string)
		baseDigest, _ := manifest["base_sha256"].(string)
		if !validBackupArchivePath(baseName) || filepath.Base(baseName) != baseName {
			return fmt.Errorf("check 6 (base): invalid base_backup %q", baseName)
		}
		basePath := filepath.Join(filepath.Dir(backupFile), baseName)
		baseRaw, readErr := os.ReadFile(basePath)
		if readErr != nil {
			return fmt.Errorf("check 6 (base): %w: %v", errors.New("ERR_BASE_MISSING"), readErr)
		}
		baseArchive, decErr := decryptBackupPayload(basePath, baseRaw, password)
		if decErr != nil {
			return fmt.Errorf("check 6 (base): decrypt: %w", decErr)
		}
		baseManifest, readErr := readBackupManifest(baseArchive)
		if readErr != nil {
			return fmt.Errorf("check 6 (base): read manifest: %w", readErr)
		}
		if got, _ := baseManifest["sha256"].(string); got != baseDigest {
			return fmt.Errorf("check 6 (base): %w", errors.New("ERR_BASE_CORRUPT"))
		}
		if kind, _ := baseManifest["type"].(string); kind != "full" {
			return fmt.Errorf("check 6 (base): %q is not a full backup", baseName)
		}
		if err := verifyBackupWithLimits(basePath, password, layout, limits); err != nil {
			return fmt.Errorf("check 6 (base verification): %w", err)
		}
		archivesToExtract = [][]byte{baseArchive, archiveBytes}
	}
	if err := validateCombinedBackupLimits(archivesToExtract, limits); err != nil {
		return fmt.Errorf("check 6 (restore limits): %w", err)
	}
	for _, archive := range archivesToExtract {
		if extractErr := extractBackupArchiveWithLimits(archive, tmpDir, limits); extractErr != nil {
			return fmt.Errorf("check 6 (extraction): %w", extractErr)
		}
	}
	if backupType == "incremental" {
		if err := applyBackupDeletions(tmpDir, manifest["deleted"]); err != nil {
			return fmt.Errorf("check 6 (incremental deletions): %w", err)
		}
	}
	if err := validateRestoredBackupSecrets(filepath.Join(tmpDir, filepath.Base(layout.configDir)), filepath.Join(tmpDir, "db"), nil); err != nil {
		return fmt.Errorf("check 6 (required secrets): %w", err)
	}
	entries, err := os.ReadDir(tmpDir)
	if err != nil || len(entries) == 0 {
		return fmt.Errorf("check 6 (extraction): extracted dir is empty")
	}

	// Check 3: SHA-256 checksum over this archive's data entries. An
	// incremental checksum covers only its changed/new files.
	archiveFiles, cksErr := readBackupArchiveFiles(archiveBytes)
	if cksErr != nil {
		return fmt.Errorf("check 3 (checksum): read archive contents: %w", cksErr)
	}
	if backupType == "full" || backupType == "incremental" {
		if err := validateBackupManifestFiles(manifest, archiveFiles); err != nil {
			return fmt.Errorf("check 5 (manifest file list): %w", err)
		}
	}
	if manifestChecksum != "" {
		actualChecksum := checksumBackupFiles(archiveFiles)
		if actualChecksum != manifestChecksum {
			return fmt.Errorf("check 3 (checksum): mismatch: manifest=%s actual=%s", manifestChecksum, actualChecksum)
		}
	}

	// Check 7: database integrity — check every archived SQLite file, when present.
	if err := verifyBackupDatabaseIntegrity(tmpDir, manifest); err != nil {
		return err
	}

	return nil
}

func verifyBackupDatabaseIntegrity(root string, manifest map[string]interface{}) error {
	var dbFiles []string
	err := filepath.Walk(root, func(p string, fi os.FileInfo, e error) error {
		if e != nil {
			return e
		}
		if strings.HasSuffix(p, ".db") {
			dbFiles = append(dbFiles, p)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("check 7 (db integrity): walk error: %w", err)
	}
	if len(dbFiles) == 0 && backupManifestListsContent(manifest, "server.db") {
		return fmt.Errorf("check 7 (db integrity): backup contains no database file")
	}
	for _, dbFile := range dbFiles {
		integrityDB, openErr := db.OpenSQLite(dbFile)
		if openErr != nil {
			return fmt.Errorf("check 7 (db integrity): open %s: %w", filepath.Base(dbFile), openErr)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		var integrity string
		queryErr := integrityDB.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity)
		cancel()
		closeErr := integrityDB.Close()
		if queryErr != nil {
			return fmt.Errorf("check 7 (db integrity): query %s: %w", filepath.Base(dbFile), queryErr)
		}
		if closeErr != nil {
			return fmt.Errorf("check 7 (db integrity): close %s: %w", filepath.Base(dbFile), closeErr)
		}
		if integrity != "ok" {
			return fmt.Errorf("check 7 (db integrity): %s: %s", filepath.Base(dbFile), integrity)
		}
	}

	return nil
}

func backupManifestListsContent(manifest map[string]interface{}, expected string) bool {
	contents, ok := manifest["contents"].([]interface{})
	if !ok {
		return false
	}
	for _, content := range contents {
		if content == expected {
			return true
		}
	}
	return false
}

func decryptBackupPayload(backupFile string, raw []byte, password string) ([]byte, error) {
	if !strings.HasSuffix(backupFile, ".enc") {
		return raw, nil
	}
	if password == "" {
		return nil, errors.New("encrypted backup requires a password")
	}
	header, err := readBackupEncryptionHeader(raw)
	if err != nil {
		return nil, err
	}
	archive, err := decryptBackupArchive(raw, password)
	if err != nil {
		return nil, err
	}
	manifest, err := readBackupManifest(archive)
	if err != nil {
		return nil, err
	}
	kind, _ := manifest["type"].(string)
	base, _ := manifest["base_backup"].(string)
	if kind == "incremental" {
		if filepath.Base(base) != header.baseName || header.baseName == "" {
			return nil, errors.New("encrypted backup header base does not match its manifest")
		}
	} else if header.baseName != "" {
		return nil, errors.New("full encrypted backup unexpectedly names an incremental base")
	}
	return archive, nil
}

func backupBaseSupportsIncremental(backupFile string, cfg *config.AppConfig, layout backupArchiveLayout) bool {
	password, err := config.ResolveBackupEncryptionPassword(cfg)
	if err != nil {
		return false
	}
	supported, _ := inspectBackupBaseForIncremental(backupFile, password, layout)
	return supported
}

func inspectBackupBaseForIncremental(backupFile, password string, layout backupArchiveLayout) (bool, string) {
	raw, err := os.ReadFile(backupFile)
	if err != nil {
		return false, "corrupt_base"
	}
	if strings.HasSuffix(backupFile, ".enc") {
		header, headerErr := readBackupEncryptionHeader(raw)
		if headerErr != nil {
			return false, "corrupt_base"
		}
		key := deriveBackupKeyWithParams(password, header.salt, header.memory, header.iterations, header.threads)
		if subtle.ConstantTimeCompare([]byte(backupKeyID(key)), []byte(header.keyID)) != 1 {
			return false, "password_changed"
		}
	}
	archive, err := decryptBackupPayload(backupFile, raw, password)
	if err != nil {
		return false, "corrupt_base"
	}
	manifest, err := readBackupManifest(archive)
	if err != nil {
		return false, "corrupt_base"
	}
	if kind, _ := manifest["type"].(string); kind != "full" {
		return false, "incompatible"
	}
	if !backupManifestContentsCompatible(manifest, layout) {
		return false, "incompatible"
	}
	_, err = parseBackupFileManifest(manifest["files"])
	if err != nil {
		return false, "corrupt_base"
	}
	return true, ""
}

func initializeBackupSecrets(conn *db.Store) error {
	for _, name := range []security.SecretName{security.SecretInstallationSecret, security.SecretCookieSigningKey, security.SecretCSRFTokenSecret} {
		if _, err := security.GetOrCreateSecret(conn, name); err != nil {
			return fmt.Errorf("initialize %s: %w", name, err)
		}
	}
	return nil
}

func validateRequiredSecretManifest(value interface{}) error {
	entries, ok := value.([]interface{})
	if !ok {
		return errors.New("required_secrets list is missing")
	}
	present := make(map[string]bool, len(entries))
	for _, entry := range entries {
		if name, ok := entry.(string); ok {
			present[name] = true
		}
	}
	for _, required := range []string{
		string(security.SecretInstallationSecret),
		string(security.SecretCookieSigningKey),
		string(security.SecretCSRFTokenSecret),
		"security.encryption_key",
	} {
		if !present[required] {
			return fmt.Errorf("manifest does not declare required secret %q", required)
		}
	}
	return nil
}

func readBackupManifest(archiveBytes []byte) (map[string]interface{}, error) {
	gr, err := gzip.NewReader(bytes.NewReader(archiveBytes))
	if err != nil {
		return nil, fmt.Errorf("open archive: %w", err)
	}
	defer func() { _ = gr.Close() }()
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read archive: %w", err)
		}
		if hdr.Name != "manifest.json" {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, 1<<20))
		if err != nil {
			return nil, fmt.Errorf("read manifest: %w", err)
		}
		var manifest map[string]interface{}
		if err := json.Unmarshal(data, &manifest); err != nil {
			return nil, fmt.Errorf("parse manifest: %w", err)
		}
		return manifest, nil
	}
	return nil, errors.New("manifest.json is missing")
}

func restoreBackupType(manifest map[string]interface{}) string {
	backupType, _ := manifest["type"].(string)
	if backupType == "" {
		return "full"
	}
	return backupType
}

func backupManifestSourceDriver(manifest map[string]interface{}) string {
	if value, exists := manifest["source_driver"]; exists {
		driver, ok := value.(string)
		if !ok {
			return ""
		}
		switch strings.ToLower(strings.TrimSpace(driver)) {
		case "sqlite", "postgres", "mysql", "mariadb", "libsql", "mssql":
			return strings.ToLower(strings.TrimSpace(driver))
		default:
			return ""
		}
	}
	contents, ok := manifest["contents"].([]interface{})
	if !ok {
		return ""
	}
	for _, entry := range contents {
		if entry == "server.db" {
			return "sqlite"
		}
	}
	return ""
}

func validateRestoredBackupSecrets(configDir, dbDir string, cfg *config.AppConfig) error {
	if cfg == nil {
		serverPath, pathErr := backupTempPath(configDir, "server.yml")
		if pathErr != nil {
			return pathErr
		}
		loaded, err := config.LoadConfigFromFile(serverPath)
		if err != nil {
			return fmt.Errorf("load restored server.yml: %w", err)
		}
		cfg = loaded
	}
	encryptionKey, err := base64.StdEncoding.DecodeString(cfg.Security.EncryptionKey)
	if err != nil || len(encryptionKey) != 32 {
		return errors.New("restored security.encryption_key is missing or invalid")
	}
	secretFile, err := backupTempPath(filepath.Dir(configDir), "app_secrets.json")
	if err != nil {
		return err
	}
	secrets, err := readBackupAppSecrets(secretFile)
	if err != nil {
		return err
	}
	secretNames := make(map[string]bool, len(secrets))
	for _, secret := range secrets {
		secretNames[secret.Name] = true
	}
	for _, required := range []string{string(security.SecretInstallationSecret), string(security.SecretCookieSigningKey), string(security.SecretCSRFTokenSecret)} {
		if !secretNames[required] {
			return fmt.Errorf("app_secrets.json is missing %s", required)
		}
	}
	dbPath, err := backupTempPath(dbDir, "server.db")
	if err != nil {
		return err
	}
	if _, statErr := os.Stat(dbPath); os.IsNotExist(statErr) {
		return nil
	} else if statErr != nil {
		return fmt.Errorf("inspect restored server.db: %w", statErr)
	}
	conn, err := db.OpenSQLite(dbPath)
	if err != nil {
		return fmt.Errorf("open restored server.db: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if err := importBackupAppSecrets(conn, secrets); err != nil {
		return fmt.Errorf("restore app_secrets.json into server.db: %w", err)
	}
	for _, name := range []security.SecretName{security.SecretInstallationSecret, security.SecretCookieSigningKey, security.SecretCSRFTokenSecret} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		var encoded string
		queryErr := conn.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, string(name)).Scan(&encoded)
		cancel()
		if queryErr != nil {
			return fmt.Errorf("restored database is missing %s: %w", name, queryErr)
		}
		secret, decodeErr := base64.StdEncoding.DecodeString(encoded)
		if decodeErr != nil || len(secret) != 32 {
			return fmt.Errorf("restored %s is invalid", name)
		}
	}
	return nil
}

func readBackupAppSecrets(path string) ([]backupSecretRecord, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read app_secrets.json: %w", err)
	}
	var secrets []backupSecretRecord
	if err := json.Unmarshal(data, &secrets); err != nil {
		return nil, fmt.Errorf("parse app_secrets.json: %w", err)
	}
	if len(secrets) == 0 {
		return nil, errors.New("app_secrets.json is empty")
	}
	seen := make(map[string]bool, len(secrets))
	for _, secret := range secrets {
		if secret.Name == "" || secret.Value == "" || secret.UpdatedAt == "" || seen[secret.Name] {
			return nil, errors.New("app_secrets.json contains an invalid or duplicate row")
		}
		seen[secret.Name] = true
	}
	return secrets, nil
}

func importBackupAppSecrets(store *db.Store, secrets []backupSecretRecord) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return store.Write(ctx, func(tx *sql.Tx) error {
		for _, secret := range secrets {
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name, value, updated_at) VALUES(?, ?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, secret.Name, secret.Value, secret.UpdatedAt); err != nil {
				return err
			}
		}
		return nil
	})
}

func importBackupAppSecretsIfAbsent(store *db.Store, secrets []backupSecretRecord) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	imported := false
	err := store.Write(ctx, func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets`).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return nil
		}
		for _, secret := range secrets {
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name, value, updated_at) VALUES(?, ?, ?) ON CONFLICT(name) DO NOTHING`, secret.Name, secret.Value, secret.UpdatedAt); err != nil {
				return err
			}
		}
		imported = true
		return nil
	})
	return imported, err
}

func restoreRemoteBackupState(store *db.Store, sourceDriver, sqliteBackupPath, secretsPath string, preserveKeyMaterial bool) error {
	if store == nil {
		return errors.New("remote restore target is unavailable")
	}
	if sourceDriver == "sqlite" && regularDatabaseFile(sqliteBackupPath) {
		hasData, err := remoteDatabaseHasData(store)
		if err != nil {
			return fmt.Errorf("inspect remote database before seeding: %w", err)
		}
		if !hasData {
			seedCtx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
			seedErr := store.SeedFromSQLite(seedCtx, sqliteBackupPath)
			cancel()
			if seedErr != nil {
				return fmt.Errorf("seed empty remote database from SQLite-source archive: %w", seedErr)
			}
		}
	}
	secrets, err := readBackupAppSecrets(secretsPath)
	if err != nil {
		return fmt.Errorf("read app_secrets.json: %w", err)
	}
	if preserveKeyMaterial {
		return nil
	}
	if _, err := importBackupAppSecretsIfAbsent(store, secrets); err != nil {
		return fmt.Errorf("import app_secrets.json: %w", err)
	}
	return nil
}

type restorePendingState struct {
	ArchiveSHA256 string `json:"archive_sha256"`
}

func checkRestorePending(path string, allowResume bool) error {
	state, exists, err := readRestorePending(path)
	if err != nil {
		return err
	}
	if !exists || allowResume {
		return nil
	}
	if state.ArchiveSHA256 == "" {
		return errors.New("an interrupted restore must be resumed with --maintenance restore")
	}
	return errors.New("an interrupted restore must be resumed with the same backup using --maintenance restore")
}

func beginRestorePending(path, archivePath string) error {
	digest, err := backupFileSHA256(archivePath)
	if err != nil {
		return fmt.Errorf("hash restore archive: %w", err)
	}
	if state, exists, err := readRestorePending(path); err != nil {
		return err
	} else if exists {
		if state.ArchiveSHA256 != digest {
			return errors.New("a different backup has an interrupted restore in progress")
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create restore marker directory: %w", err)
	}
	data, err := json.Marshal(restorePendingState{ArchiveSHA256: digest})
	if err != nil {
		return fmt.Errorf("encode restore marker: %w", err)
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".restore-pending-*")
	if err != nil {
		return fmt.Errorf("stage restore marker: %w", err)
	}
	temporary := file.Name()
	defer func() {
		if err := os.Remove(temporary); err != nil && !os.IsNotExist(err) {
			log.Printf("Restore: remove staged restore marker: %v", err)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return errors.Join(fmt.Errorf("write restore marker: %w", err), file.Close())
	}
	if err := file.Chmod(0o600); err != nil {
		return errors.Join(fmt.Errorf("secure restore marker: %w", err), file.Close())
	}
	if err := file.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync restore marker: %w", err), file.Close())
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close restore marker: %w", err)
	}
	if err := os.Rename(temporary, path); err != nil {
		return fmt.Errorf("install restore marker: %w", err)
	}
	return syncRestoreParent(path)
}

func readRestorePending(path string) (restorePendingState, bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return restorePendingState{}, false, nil
	}
	if err != nil {
		return restorePendingState{}, false, fmt.Errorf("inspect interrupted restore marker: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return restorePendingState{}, true, errors.New("interrupted restore marker must be a private regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return restorePendingState{}, true, fmt.Errorf("read interrupted restore marker: %w", err)
	}
	var state restorePendingState
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return restorePendingState{}, true, fmt.Errorf("parse interrupted restore marker: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return restorePendingState{}, true, errors.New("interrupted restore marker has trailing data")
	}
	if len(state.ArchiveSHA256) != sha256.Size*2 {
		return restorePendingState{}, true, errors.New("interrupted restore marker has invalid archive checksum")
	}
	if _, err := hex.DecodeString(state.ArchiveSHA256); err != nil {
		return restorePendingState{}, true, errors.New("interrupted restore marker has invalid archive checksum")
	}
	return state, true, nil
}

func completeRestorePending(path string) error {
	if _, exists, err := readRestorePending(path); err != nil {
		return err
	} else if !exists {
		return nil
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove interrupted restore marker: %w", err)
	}
	return syncRestoreParent(path)
}

// maintenanceRestore unpacks a backup archive and replaces configDir, dbDir,
// and (if present in the archive) dataDir. Per AI.md PART 21: restore is
// destructive, requires confirmation, and MUST NOT extract to the filesystem
// root (path traversal risk). Archives created without --include-ssl or
// --include-data are partial by design (PART 21 Backup Contents) — restoring
// one must NOT fail or error; the corresponding existing on-disk content
// (ssl/, data/) is simply left untouched, and the operator is told what was
// and wasn't restored.
func maintenanceRestore(backupFile, configDir, dataDir, dbDir string, cfg *config.AppConfig, dirs paths.Directories, logMgr *applog.Manager) {
	restoreLimits := backupRestoreLimits(cfg)
	targetOperatorToken := cfg.Server.Token
	generatedTargetOperatorToken := false
	// Authorization per AI.md PART 5 "Restore authorization flow": allowed on
	// first-run (nothing to protect), otherwise requires server.token OR root
	// (requireOperatorAuth already grants root a bypass via isElevated()).
	firstRun := false
	if conn, err := openMaintenanceDB(cfg, dirs); err == nil {
		firstRun = isDatabaseEmpty(conn)
		if err := conn.Close(); err != nil {
			log.Printf("restore: close maintenance database: %v", err)
		}
	}
	if !firstRun && !requireOperatorAuth(cfg, "This will OVERWRITE all data. Enter operator token to confirm: ") {
		fmt.Fprintln(os.Stderr, i18n.Translate(activeOutputLanguage, "cli.restore_auth"))
		os.Exit(exNoPerm)
	}

	backupInfo, statErr := os.Stat(backupFile)
	if os.IsNotExist(statErr) {
		log.Printf("Backup file not found: %s", backupFile)
		os.Exit(exIoErr)
	}
	if statErr != nil {
		log.Printf("Restore: cannot stat backup file: %v", statErr)
		os.Exit(exIoErr)
	}
	if backupInfo.Size() > restoreLimits.MaxArchiveSize {
		log.Printf("Restore: archive size %d exceeds configured limit %d", backupInfo.Size(), restoreLimits.MaxArchiveSize)
		os.Exit(exIoErr)
	}

	raw, err := os.ReadFile(backupFile)
	if err != nil {
		log.Printf("Restore: cannot read backup file: %v", err)
		os.Exit(exIoErr)
	}

	// Decrypt first if the archive was encrypted per AI.md PART 21.
	// Password is always prompted interactively — there is no password flag.
	archiveBytes := raw
	backupPassword := ""
	newBackupPassword := ""
	if strings.HasSuffix(backupFile, ".enc") {
		password, pwErr := backupPasswordFromEnvOrPrompt("IPGAZE_BACKUP_PASSWORD", i18n.Translate(activeOutputLanguage, "cli.backup_password_prompt"))
		if pwErr != nil {
			log.Printf("Restore: %v", pwErr)
			os.Exit(exIoErr)
		}
		backupPassword = password
		decrypted, decErr := decryptBackupArchive(raw, password)
		if decErr != nil {
			log.Printf("Restore: decrypt failed: %v", decErr)
			os.Exit(exIoErr)
		}
		archiveBytes = decrypted
		newBackupPassword, pwErr = newBackupPasswordFromEnvOrPrompt("IPGAZE_BACKUP_PASSWORD_NEW", promptBackupPassword)
		if pwErr != nil {
			log.Printf("Restore: %v", pwErr)
			os.Exit(exIoErr)
		}
	}

	// Pre-restore verification: confirm archive is readable before destructive step.
	if gr, gzErr := gzip.NewReader(bytes.NewReader(archiveBytes)); gzErr != nil {
		log.Printf("Restore: archive verification failed: %v", gzErr)
		os.Exit(exIoErr)
	} else {
		_ = gr.Close()
	}
	manifest, manifestErr := readBackupManifest(archiveBytes)
	if manifestErr != nil {
		log.Printf("Restore: invalid manifest: %v", manifestErr)
		os.Exit(exIoErr)
	}
	if err := validateRequiredSecretManifest(manifest["required_secrets"]); err != nil {
		log.Printf("Restore: manifest secret check failed: %v", err)
		os.Exit(exIoErr)
	}
	if archivedVersion, mismatch := backupVersionMismatch(manifest, Version); mismatch {
		log.Printf("WARN Restore: backup version %s differs from running version %s; schema updates will be applied if needed", archivedVersion, Version)
	}
	backupType := restoreBackupType(manifest)
	if backupType != "full" && backupType != "incremental" {
		log.Printf("Restore: unsupported backup type %q", backupType)
		os.Exit(exIoErr)
	}
	var baseArchiveBytes []byte
	if backupType == "incremental" {
		baseName, _ := manifest["base_backup"].(string)
		baseDigest, _ := manifest["base_sha256"].(string)
		if !validBackupArchivePath(baseName) || filepath.Base(baseName) != baseName {
			log.Printf("Restore: invalid incremental base filename %q", baseName)
			os.Exit(exIoErr)
		}
		basePath := filepath.Join(filepath.Dir(backupFile), baseName)
		baseRaw, readErr := os.ReadFile(basePath)
		if readErr != nil {
			log.Printf("Restore: ERR_BASE_MISSING: %v", readErr)
			os.Exit(exIoErr)
		}
		baseArchiveBytes, err = decryptBackupPayload(basePath, baseRaw, backupPassword)
		if err != nil {
			log.Printf("Restore: incremental base decrypt failed: %v", err)
			os.Exit(exIoErr)
		}
		baseManifest, readErr := readBackupManifest(baseArchiveBytes)
		if readErr != nil {
			log.Printf("Restore: incremental base manifest invalid: %v", readErr)
			os.Exit(exIoErr)
		}
		if got, _ := baseManifest["sha256"].(string); got != baseDigest {
			log.Printf("Restore: ERR_BASE_CORRUPT: base manifest SHA-256 mismatch")
			os.Exit(exIoErr)
		}
		if kind, _ := baseManifest["type"].(string); kind != "full" {
			log.Printf("Restore: incremental base %s is not a full backup", baseName)
			os.Exit(exIoErr)
		}
		if _, fileErr := parseBackupFileManifest(baseManifest["files"]); fileErr != nil {
			log.Printf("Restore: incremental base file manifest invalid: %v", fileErr)
			os.Exit(exIoErr)
		}
		baseLayout := backupArchiveLayout{configDir: configDir, dataDir: dataDir, dbDir: dbDir, cacheDir: cfg.Cache.Dir, cacheDBPath: configuredCacheDBPath(cfg, dbDir), sourceDriver: cfg.Database.NormalizedDriver(), includeSSL: true, includeData: true}
		if verifyErr := verifyBackupWithLimits(basePath, backupPassword, baseLayout, restoreLimits); verifyErr != nil {
			log.Printf("Restore: incremental base verification failed: %v", verifyErr)
			os.Exit(exIoErr)
		}
	}
	sourceDriver := backupManifestSourceDriver(manifest)
	if sourceDriver == "" && backupType == "incremental" {
		if baseManifest, readErr := readBackupManifest(baseArchiveBytes); readErr == nil {
			sourceDriver = backupManifestSourceDriver(baseManifest)
		}
	}
	if backupType == "full" || backupType == "incremental" {
		layout := backupArchiveLayout{configDir: configDir, dataDir: dataDir, dbDir: dbDir, cacheDir: cfg.Cache.Dir, cacheDBPath: configuredCacheDBPath(cfg, dbDir), sourceDriver: cfg.Database.NormalizedDriver(), includeSSL: true, includeData: true}
		if verifyErr := verifyBackupWithLimits(backupFile, backupPassword, layout, restoreLimits); verifyErr != nil {
			log.Printf("Restore: backup verification failed: %v", verifyErr)
			os.Exit(exIoErr)
		}
	}

	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.restore_warning", "path", backupFile))
	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.restore_config", "config", configDir))
	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.restore_data", "data", dataDir))
	confirmed, confirmErr := commonterminal.PromptBoolean(
		bufio.NewReader(os.Stdin), os.Stdout,
		i18n.Translate(activeOutputLanguage, "cli.restore_prompt"),
		i18n.Translate(activeOutputLanguage, "errors.invalid_format"), config.ParseBool,
	)
	if confirmErr != nil || !confirmed {
		fmt.Fprintln(os.Stderr, i18n.Translate(activeOutputLanguage, "cli.restore_cancelled"))
		return
	}
	restorePendingPath := filepath.Join(dirs.Cache, "restore.pending")
	if err := beginRestorePending(restorePendingPath, backupFile); err != nil {
		log.Printf("Restore: cannot start or resume pending restore: %v", err)
		os.Exit(exIoErr)
	}
	if targetOperatorToken == "" {
		var tokenErr error
		targetOperatorToken, tokenErr = generateOperatorToken()
		if tokenErr != nil {
			log.Printf("Restore: generate target operator token: %v", tokenErr)
			os.Exit(exIoErr)
		}
		generatedTargetOperatorToken = true
		cfg.Server.Token = targetOperatorToken
		if err := config.SaveGeneratedOperatorToken(); err != nil {
			log.Printf("Restore: persist target operator token: %v", err)
			os.Exit(exIoErr)
		}
		if err := writeGeneratedSecretAudit(logMgr, "server.token"); err != nil {
			log.Printf("Restore: audit generated target operator token: %v", err)
			os.Exit(exIoErr)
		}
	}

	// Extract to a controlled temp directory — NEVER to the filesystem root.
	tmpDir, err := paths.CreateCacheTempDir(cfg.Cache.Dir)
	if err != nil {
		log.Printf("Restore: failed to create temp directory: %v", err)
		os.Exit(exOsErr)
	}
	cleanupTempDir := func() {
		if err := os.RemoveAll(tmpDir); err != nil {
			log.Printf("Restore: failed to remove temp directory: %v", err)
		}
	}
	defer cleanupTempDir()

	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.restore_progress", "path", backupFile))
	archives := [][]byte{archiveBytes}
	if backupType == "incremental" {
		archives = [][]byte{baseArchiveBytes, archiveBytes}
	}
	if limitsErr := validateCombinedBackupLimits(archives, restoreLimits); limitsErr != nil {
		log.Printf("Restore: combined archive limits failed: %v", limitsErr)
		cleanupTempDir()
		os.Exit(exIoErr)
	}
	for _, archive := range archives {
		if extractErr := extractBackupArchiveWithLimits(archive, tmpDir, restoreLimits); extractErr != nil {
			log.Printf("Restore: extraction failed: %v", extractErr)
			cleanupTempDir()
			os.Exit(exIoErr)
		}
	}
	if backupType == "incremental" {
		if deleteErr := applyBackupDeletions(tmpDir, manifest["deleted"]); deleteErr != nil {
			log.Printf("Restore: incremental deletion failed: %v", deleteErr)
			cleanupTempDir()
			os.Exit(exIoErr)
		}
	}
	extractedConfig := filepath.Join(tmpDir, filepath.Base(configDir))
	extractedData := filepath.Join(tmpDir, filepath.Base(dataDir))
	extractedDB, legacyDatabase := restoredDatabaseSource(tmpDir, dataDir)
	appSecretsPath, pathErr := backupTempPath(tmpDir, "app_secrets.json")
	if pathErr != nil {
		log.Printf("Restore: resolve app_secrets.json: %v", pathErr)
		cleanupTempDir()
		os.Exit(exIoErr)
	}
	if err := validateRestoredBackupSecrets(extractedConfig, extractedDB, nil); err != nil {
		log.Printf("Restore: %v", err)
		cleanupTempDir()
		os.Exit(exIoErr)
	}
	if err := restoreExternalTLSFiles(extractedConfig, configDir); err != nil {
		log.Printf("Restore: restore external TLS files: %v", err)
		cleanupTempDir()
		os.Exit(exIoErr)
	}
	restoredServerPath, pathErr := backupTempPath(extractedConfig, "server.yml")
	if pathErr != nil {
		log.Printf("Restore: resolve restored server.yml: %v", pathErr)
		cleanupTempDir()
		os.Exit(exIoErr)
	}
	restoredConfig, loadErr := config.LoadConfigFromFile(restoredServerPath)
	if loadErr != nil {
		log.Printf("Restore: load restored server.yml: %v", loadErr)
		cleanupTempDir()
		os.Exit(exIoErr)
	}
	if newBackupPassword != "" {
		secretsPath, pathErr := backupTempPath(extractedConfig, "secrets.yml")
		if pathErr != nil {
			log.Printf("Restore: resolve extracted secrets.yml: %v", pathErr)
			cleanupTempDir()
			os.Exit(exIoErr)
		}
		if err := config.SetBackupEncryptionPasswordSecretFile(secretsPath, newBackupPassword, restoredConfig.Security.EncryptionKey); err != nil {
			log.Printf("Restore: set scheduled-backup password: %v", err)
			cleanupTempDir()
			os.Exit(exIoErr)
		}
	}
	remoteTarget := restoredConfig.Database.NormalizedDriver() != "sqlite"
	keepRemoteKeyMaterial := false
	if remoteTarget {
		liveRemoteDB, openErr := openMaintenanceDB(restoredConfig, dirs)
		if openErr != nil {
			log.Printf("Restore: inspect remote key material: %v", openErr)
			cleanupTempDir()
			os.Exit(exIoErr)
		}
		mismatches, _, compareErr := remoteBackupKeyMaterialMismatches(liveRemoteDB, extractedConfig, appSecretsPath)
		if compareErr != nil {
			log.Printf("Restore: compare remote key material: %v", compareErr)
			_ = liveRemoteDB.Close()
			cleanupTempDir()
			os.Exit(exIoErr)
		}
		if len(mismatches) > 0 {
			keepRemoteKeyMaterial = true
			log.Printf("WARN: restore.key_material_kept: mismatch=%s; reports encrypted under the archived key remain unreadable unless that key is imported with --maintenance pgp import", strings.Join(mismatches, ","))
		}
		if closeErr := liveRemoteDB.Close(); closeErr != nil {
			log.Printf("Restore: close remote key material inspection: %v", closeErr)
		}
	}
	if _, err := os.Stat(extractedConfig); err == nil {
		if err := restoreBackupOperatorToken(extractedConfig, targetOperatorToken); err != nil {
			log.Printf("Restore: preserve target operator token: %v", err)
			cleanupTempDir()
			os.Exit(exIoErr)
		}
	}
	if keepRemoteKeyMaterial {
		if err := preserveRemoteBackupKeyMaterial(configDir, extractedConfig); err != nil {
			log.Printf("Restore: preserve live remote key material: %v", err)
			cleanupTempDir()
			os.Exit(exIoErr)
		}
	}
	archiveDatabasePath, pathErr := backupTempPath(extractedDB, "server.db")
	if pathErr != nil {
		log.Printf("Restore: resolve archived database: %v", pathErr)
		cleanupTempDir()
		os.Exit(exIoErr)
	}
	if remoteTarget {
		remoteDB, openErr := openMaintenanceDB(restoredConfig, dirs)
		if openErr != nil {
			log.Printf("Restore: open remote provider before file replacement: %v", openErr)
			cleanupTempDir()
			os.Exit(exIoErr)
		}
		providerErr := restoreRemoteBackupState(remoteDB, sourceDriver, archiveDatabasePath, appSecretsPath, keepRemoteKeyMaterial)
		closeErr := remoteDB.Close()
		if providerErr != nil || closeErr != nil {
			log.Printf("Restore: remote provider preparation failed: %v", errors.Join(providerErr, closeErr))
			cleanupTempDir()
			os.Exit(exIoErr)
		}
	}

	// Move extracted config dir to its canonical location. If the archive
	// omitted ssl/ (created without --include-ssl per AI.md PART 21), copy
	// the operator's existing SSL certs forward first so the atomic swap
	// below preserves rather than destroys them.
	sslRestored := false
	if _, err := os.Stat(extractedConfig); err == nil {
		extractedSSL := filepath.Join(extractedConfig, "ssl")
		if _, sslErr := os.Stat(extractedSSL); sslErr == nil {
			sslRestored = true
		}
		if err := restoreReplaceBackupDir(extractedConfig, configDir, filepath.Join(configDir, "ssl")); err != nil {
			log.Printf("Restore: failed to restore config: %v", err)
			cleanupTempDir()
			os.Exit(exIoErr)
		}
	}
	if sslRestored {
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.restore_ssl_restored"))
	} else {
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.restore_ssl_missing"))
	}
	fmt.Println(i18n.Translate(activeOutputLanguage, "cli.restore_token_preserved"))

	// New archives carry the database in a fixed top-level "db" entry. Older
	// archives nested server.db under data/db, so restore that one file through
	// the live database target before replacing the rest of data/.
	dbRestored := false
	if regularDatabaseFile(archiveDatabasePath) && remoteTarget && sourceDriver == "sqlite" {
		dbRestored = true
	} else if regularDatabaseFile(archiveDatabasePath) && !remoteTarget {
		var restoreErr error
		if legacyDatabase {
			restoreErr = restoreLegacyDatabaseFile(archiveDatabasePath, dbDir)
		} else {
			restoreErr = restoreBackupDatabaseDir(extractedDB, dbDir)
		}
		if restoreErr != nil {
			log.Printf("Restore: failed to restore database: %v", restoreErr)
			cleanupTempDir()
			os.Exit(exIoErr)
		}
		dbRestored = true
	}
	if dbRestored {
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.restore_db_restored"))
	} else {
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.restore_db_missing"))
	}

	// Move extracted data dir to its canonical location. Per AI.md PART 21,
	// data/ is only present when the archive was created with --include-data
	// — its absence is expected and must not be treated as an error.
	dataRestored := false
	if _, err := os.Stat(extractedData); err == nil {
		if legacyDatabase {
			legacyDatabaseFile := archiveDatabasePath
			if err := os.Remove(legacyDatabaseFile); err != nil && !os.IsNotExist(err) {
				log.Printf("Restore: failed to remove staged legacy database: %v", err)
				cleanupTempDir()
				os.Exit(exIoErr)
			}
		}
		if err := restoreBackupDataDirPreservingDatabase(extractedData, dataDir); err != nil {
			log.Printf("Restore: failed to restore data: %v", err)
			cleanupTempDir()
			os.Exit(exIoErr)
		}
		dataRestored = true
	}
	if dataRestored {
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.restore_data_restored"))
	} else {
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.restore_data_missing"))
	}
	if conn, openErr := openMaintenanceDB(restoredConfig, dirs); openErr == nil {
		if !remoteTarget {
			secrets, secretErr := readBackupAppSecrets(appSecretsPath)
			if secretErr != nil {
				log.Printf("Restore: read app_secrets.json: %v", secretErr)
				_ = conn.Close()
				os.Exit(exIoErr)
			}
			if secretErr = importBackupAppSecrets(conn, secrets); secretErr != nil {
				log.Printf("Restore: import app_secrets.json: %v", secretErr)
				_ = conn.Close()
				os.Exit(exIoErr)
			}
		}
		if generatedTargetOperatorToken {
			if _, rotationErr := security.RotateSecretIfDueContext(context.Background(), conn, security.SecretCSRFTokenSecret, 0, time.Now()); rotationErr != nil {
				log.Printf("WARN: CSRF secret rotation after server.token generation failed: %v", rotationErr)
			}
		}
		if rec, recErr := pgp.ActiveRecord(conn); recErr == nil && rec != nil {
			if published, stateErr := pgp.ReadKeyserversState(configDir, rec.Fingerprint); stateErr != nil {
				log.Printf("Restore: read keyserver publish state: %v", stateErr)
			} else {
				for host, unix := range published {
					if _, exists := rec.KeyserversPublished[host]; !exists {
						_ = pgp.RecordKeyserverPublish(conn, rec.Fingerprint, host, time.Unix(unix, 0))
					}
				}
				if len(restoredConfig.Web.Security.Keyservers) > 0 {
					if publicKey, keyErr := pgp.LoadPublic(configDir); keyErr == nil {
						publishToKeyservers(conn, configDir, rec.Fingerprint, publicKey, restoredConfig.Web.Security.Keyservers)
					} else {
						log.Printf("Restore: load public PGP key: %v", keyErr)
					}
				}
			}
		}
		if closeErr := conn.Close(); closeErr != nil {
			log.Printf("Restore: close restored database: %v", closeErr)
			os.Exit(exIoErr)
		}
	} else {
		log.Printf("Restore: open restored database: %v", openErr)
		os.Exit(exIoErr)
	}
	if err := completeRestorePending(restorePendingPath); err != nil {
		log.Printf("Restore: restore completed but pending marker cleanup failed: %v", err)
		os.Exit(exIoErr)
	}

	// AI.md PART 21 requires a backup.restored audit event on every successful
	// restore; only the filename is recorded.
	if logMgr != nil {
		logMgr.WriteAuditEvent("", "backup.restored", "backup", "warn", "success", "", map[string]any{
			"filename": filepath.Base(backupFile),
		})
	}
	if generatedTargetOperatorToken {
		fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.restore_token", "token", targetOperatorToken))
	}
	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.restore_start_command", "command", svc.StartCommand()))

	fmt.Println(i18n.Translate(activeOutputLanguage, "cli.restore_done"))
}

func backupVersionMismatch(manifest map[string]interface{}, currentVersion string) (string, bool) {
	archivedVersion, ok := manifest["app_version"].(string)
	if !ok || archivedVersion == "" || currentVersion == "" || archivedVersion == currentVersion {
		return "", false
	}
	return archivedVersion, true
}

func restoreServiceIsRunning(pidFile string, cfg *config.AppConfig, portFlag string) (bool, error) {
	running, _, err := paths.CheckPIDFile(pidFile)
	if err != nil {
		return false, err
	}
	if running {
		return true, nil
	}
	port, _ := parsePortSpec(resolveServerPort(portFlag, cfg))
	if port == "" {
		return false, nil
	}
	return checkHealth(port) == nil, nil
}

func remoteDatabaseHasData(store *db.Store) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var ownerCount int
	if err := store.QueryRowContext(ctx, `SELECT COUNT(*) FROM owners WHERE id <> 'system'`).Scan(&ownerCount); err != nil {
		return false, err
	}
	if ownerCount > 0 {
		return true, nil
	}
	for _, table := range []string{
		"server_state",
		"rate_limits",
		"audit_log",
		"scheduler_tasks",
		"scheduler_history",
		"update_check_state",
		"backups",
		"api_tokens",
		"token_view_nonces",
		"pgp_keypairs",
		"security_pgp_key_metadata",
		"ip_blocks",
		"security_reports",
		"security_thanks",
		"captcha_challenges",
	} {
		var count int
		if err := store.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count); err != nil {
			return false, fmt.Errorf("count %s: %w", table, err)
		}
		if count > 0 {
			return true, nil
		}
	}
	return false, nil
}

func remoteBackupKeyMaterialMismatches(store *db.Store, archiveConfigDir, archiveSecretsPath string) ([]string, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var liveSecret string
	secretErr := store.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, string(security.SecretInstallationSecret)).Scan(&liveSecret)
	if secretErr != nil && !errors.Is(secretErr, sql.ErrNoRows) {
		return nil, false, fmt.Errorf("read live installation_secret: %w", secretErr)
	}
	var liveSecretBytes []byte
	if secretErr == nil {
		var err error
		liveSecretBytes, err = base64.StdEncoding.DecodeString(liveSecret)
		if err != nil || len(liveSecretBytes) != 32 {
			return nil, false, errors.New("live installation_secret is invalid")
		}
	}
	liveRecord, err := pgp.ActiveRecord(store)
	if err != nil {
		return nil, false, fmt.Errorf("read live PGP fingerprint: %w", err)
	}
	hasLiveKeyMaterial := secretErr == nil || liveRecord != nil
	if !hasLiveKeyMaterial {
		return nil, false, nil
	}

	archiveSecrets, err := readBackupAppSecrets(archiveSecretsPath)
	if err != nil {
		return nil, true, err
	}
	var archiveSecret string
	for _, secret := range archiveSecrets {
		if secret.Name == string(security.SecretInstallationSecret) {
			archiveSecret = secret.Value
			break
		}
	}
	archiveSecretBytes, err := base64.StdEncoding.DecodeString(archiveSecret)
	if err != nil || len(archiveSecretBytes) != 32 {
		return nil, true, errors.New("archive installation_secret is missing or invalid")
	}
	archiveFingerprint, err := backupPGPFingerprint(archiveConfigDir)
	if err != nil {
		return nil, true, fmt.Errorf("read archived PGP fingerprint: %w", err)
	}
	liveFingerprint := ""
	if liveRecord != nil {
		liveFingerprint = liveRecord.Fingerprint
	}

	return backupKeyMaterialMismatches(archiveSecretBytes, liveSecretBytes, archiveFingerprint, liveFingerprint), true, nil
}

func backupPGPFingerprint(configDir string) (string, error) {
	path, err := backupTempPath(configDir, "security/pgp.pub.asc")
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	if len(entities) != 1 {
		return "", fmt.Errorf("expected one PGP public key, found %d", len(entities))
	}
	return pgp.Fingerprint(entities[0]), nil
}

func backupKeyMaterialMismatches(archiveSecret, liveSecret []byte, archiveFingerprint, liveFingerprint string) []string {
	var mismatches []string
	if len(archiveSecret) != 32 || len(liveSecret) != 32 || subtle.ConstantTimeCompare(archiveSecret, liveSecret) != 1 {
		mismatches = append(mismatches, "installation_secret")
	}
	if !strings.EqualFold(archiveFingerprint, liveFingerprint) {
		mismatches = append(mismatches, "pgp_fingerprint")
	}
	return mismatches
}

func preserveRemoteBackupKeyMaterial(liveConfigDir, extractedConfigDir string) error {
	liveSecrets := filepath.Join(liveConfigDir, "secrets.yml")
	extractedSecrets, err := backupTempPath(extractedConfigDir, "secrets.yml")
	if err != nil {
		return err
	}
	if _, err := os.Stat(liveSecrets); err == nil {
		if err := restoreCopyFile(liveSecrets, extractedSecrets, 0o600); err != nil {
			return fmt.Errorf("preserve secrets.yml: %w", err)
		}
	} else if os.IsNotExist(err) {
		if err := os.Remove(extractedSecrets); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove archived secrets.yml: %w", err)
		}
	} else {
		return fmt.Errorf("inspect live secrets.yml: %w", err)
	}

	liveSecurity := filepath.Join(liveConfigDir, "security")
	extractedSecurity := filepath.Join(extractedConfigDir, "security")
	if err := os.MkdirAll(extractedSecurity, 0o700); err != nil {
		return fmt.Errorf("create staged security directory: %w", err)
	}
	err = filepath.Walk(extractedSecurity, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() || !strings.HasPrefix(info.Name(), "ipgaze-") {
			return fmt.Errorf("staged security entry %q is not a prefixed regular file", path)
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove archived security file %s: %w", path, err)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("remove staged security files: %w", err)
	}
	if _, err := os.Stat(liveSecurity); err == nil {
		if err := filepath.Walk(liveSecurity, func(source string, info os.FileInfo, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if info.IsDir() {
				return nil
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("live security entry %s is not a regular file", source)
			}
			relative, err := filepath.Rel(liveSecurity, source)
			if err != nil {
				return err
			}
			logical := filepath.ToSlash(filepath.Join("security", relative))
			target, err := backupTempPath(extractedConfigDir, logical)
			if err != nil {
				return err
			}
			return restoreCopyFile(source, target, info.Mode().Perm())
		}); err != nil {
			return fmt.Errorf("preserve live security directory: %w", err)
		}
	} else if os.IsNotExist(err) {
		// Archived regular files were removed above; empty directories carry no key material.
	} else {
		return fmt.Errorf("inspect live security directory: %w", err)
	}
	return nil
}

func backupRestoreLimits(cfg *config.AppConfig) BackupRestoreLimits {
	limits := defaultBackupRestoreLimits()
	if cfg == nil {
		return limits
	}
	setting := cfg.Server.Restore
	if size, err := parseByteSize(setting.MaxArchiveSize); err == nil && size > 0 {
		limits.MaxArchiveSize = size
	}
	if size, err := parseByteSize(setting.MaxExpandedSize); err == nil && size > 0 {
		limits.MaxExpandedSize = size
	}
	if setting.MaxFiles > 0 {
		limits.MaxFiles = setting.MaxFiles
	}
	if setting.MaxPathLength > 0 {
		limits.MaxPathLength = setting.MaxPathLength
	}
	return limits
}

// reportBackupTestSkipped reports every dependent check that could not run,
// so an operator receives a complete result list even when an earlier stage fails.
func reportBackupTestSkipped(reason string, checks ...string) {
	log.Printf("backup test checks skipped: %s", reason)
	for _, check := range checks {
		printBackupTestResult(check, "not_checked", errors.New(reason))
	}
}

func printBackupTestResult(check, status string, resultErr error) {
	checkKeys := map[string]string{
		"Archive exists": "archive_exists", "Archive size": "archive_size",
		"Archive integrity, manifest, checksum, and extraction": "archive_integrity",
		"Manifest": "manifest", "Manifest checksums": "manifest_checksums",
		"Archive extraction": "archive_extraction", "Restored database integrity": "restored_database_integrity",
		"Installation secret": "installation_secret", "Encrypted PGP private key": "encrypted_pgp_private",
		"PGP public key": "pgp_public", "PGP fingerprint match": "pgp_fingerprint_match",
		"Incremental base": "incremental_base", "Incremental base decrypt": "incremental_base_decrypt",
		"Incremental base extraction": "incremental_base_extraction",
	}
	if key := checkKeys[check]; key != "" {
		check = i18n.Translate(activeOutputLanguage, "cli.backup_check_"+key)
	}
	status = i18n.Translate(activeOutputLanguage, "cli.backup_status_"+status)
	if resultErr != nil {
		fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.backup_test_error", "check", check, "status", status, "error", resultErr.Error()))
		return
	}
	fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.backup_test_status", "check", check, "status", status))
}

var backupTestAfterDecryptChecks = []string{"Manifest", "Manifest checksums", "Archive extraction", "Restored database integrity", "Installation secret", "Encrypted PGP private key", "PGP public key", "PGP fingerprint match"}

// maintenanceBackupTest verifies a real archive without modifying live data.
func maintenanceBackupTest(configDir string, cfg *config.AppConfig, dirs paths.Directories, archivePath string, fallbackDirs ...string) error {
	var err error
	var archivePaths []string
	if len(fallbackDirs) > 0 {
		archivePaths, err = backupTestArchivePathsInDirs(dirs.Backup, fallbackDirs[0], archivePath)
	} else {
		archivePaths, err = backupTestArchivePaths(dirs.Backup, archivePath)
	}
	if err != nil {
		return err
	}
	password := ""
	for _, candidate := range archivePaths {
		if strings.HasSuffix(candidate, ".enc") {
			password, err = backupPasswordFromEnvOrPrompt("IPGAZE_BACKUP_PASSWORD", i18n.Translate(activeOutputLanguage, "cli.backup_password_prompt"))
			if err != nil {
				return err
			}
			break
		}
	}
	var failures []error
	for _, candidate := range archivePaths {
		if err := maintenanceBackupTestArchive(configDir, cfg, dirs, candidate, password); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", filepath.Base(candidate), err))
		}
	}
	return errors.Join(failures...)
}

func maintenanceBackupTestArchive(configDir string, cfg *config.AppConfig, dirs paths.Directories, archivePath, password string) error {
	var err error
	info, statErr := os.Stat(archivePath)
	if statErr != nil {
		printBackupTestResult("Archive exists", "fail", statErr)
		return statErr
	}
	printBackupTestResult("Archive exists", "pass", nil)
	if info.Size() <= 0 {
		err := errors.New("backup archive is empty")
		printBackupTestResult("Archive size", "fail", err)
		return err
	}
	printBackupTestResult("Archive size", "pass", nil)
	liveLayout := backupArchiveLayout{configDir: configDir, dataDir: dirs.Data, dbDir: dirs.DB, cacheDir: cfg.Cache.Dir, cacheDBPath: configuredCacheDBPath(cfg, dirs.DB), sourceDriver: cfg.Database.NormalizedDriver(), includeSSL: true, includeData: true}
	failures := make([]error, 0, 4)
	if verifyErr := verifyBackup(archivePath, password, liveLayout); verifyErr != nil {
		if errors.Is(verifyErr, errBackupPasswordMismatch) {
			verifyErr = fmt.Errorf("password_mismatch: %w", verifyErr)
		}
		printBackupTestResult("Archive integrity, manifest, checksum, and extraction", "fail", verifyErr)
		failures = append(failures, verifyErr)
	} else {
		printBackupTestResult("Archive integrity, manifest, checksum, and extraction", "pass", nil)
	}
	raw, err := os.ReadFile(archivePath)
	if err != nil {
		return fmt.Errorf("read backup: %w", err)
	}
	archive, err := decryptBackupPayload(archivePath, raw, password)
	if err != nil {
		if errors.Is(err, errBackupPasswordMismatch) {
			err = fmt.Errorf("password_mismatch: %w", err)
		}
		reportBackupTestSkipped("archive decryption failed", backupTestAfterDecryptChecks...)
		return fmt.Errorf("decrypt backup: %w", err)
	}
	manifest, err := readBackupManifest(archive)
	if err != nil {
		printBackupTestResult("Manifest", "fail", err)
		reportBackupTestSkipped("manifest could not be read", backupTestAfterDecryptChecks[1:]...)
		return errors.Join(append(failures, err)...)
	}
	printBackupTestResult("Manifest", "pass", nil)
	tmpDir, err := paths.CreateCacheTempDir(cfg.Cache.Dir)
	if err != nil {
		reportBackupTestSkipped("temporary restore directory unavailable", "Archive extraction", "Restored database integrity", "Installation secret", "Encrypted PGP private key", "PGP public key", "PGP fingerprint match")
		return fmt.Errorf("create temporary restore directory: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(tmpDir); err != nil {
			log.Printf("backup test: remove temporary restore directory: %v", err)
		}
	}()
	backupType, _ := manifest["type"].(string)
	if backupType == "incremental" {
		baseName, _ := manifest["base_backup"].(string)
		baseRaw, err := os.ReadFile(filepath.Join(filepath.Dir(archivePath), baseName))
		if err != nil {
			printBackupTestResult("Incremental base", "fail", err)
			reportBackupTestSkipped("incremental base is unavailable", "Incremental base decrypt", "Incremental base extraction", "Archive extraction", "Restored database integrity", "Installation secret", "Encrypted PGP private key", "PGP public key", "PGP fingerprint match")
			return errors.Join(append(failures, err)...)
		}
		baseArchive, err := decryptBackupPayload(baseName, baseRaw, password)
		if err != nil {
			if errors.Is(err, errBackupPasswordMismatch) {
				err = fmt.Errorf("password_mismatch: %w", err)
			}
			printBackupTestResult("Incremental base decrypt", "fail", err)
			reportBackupTestSkipped("incremental base decryption failed", "Incremental base extraction", "Archive extraction", "Restored database integrity", "Installation secret", "Encrypted PGP private key", "PGP public key", "PGP fingerprint match")
			return errors.Join(append(failures, err)...)
		}
		if err := extractBackupArchiveWithLimits(baseArchive, tmpDir, backupRestoreLimits(cfg)); err != nil {
			printBackupTestResult("Incremental base extraction", "fail", err)
			reportBackupTestSkipped("incremental base extraction failed", "Archive extraction", "Restored database integrity", "Installation secret", "Encrypted PGP private key", "PGP public key", "PGP fingerprint match")
			return errors.Join(append(failures, err)...)
		}
		printBackupTestResult("Incremental base", "pass", nil)
	}
	if err := extractBackupArchiveWithLimits(archive, tmpDir, backupRestoreLimits(cfg)); err != nil {
		printBackupTestResult("Archive extraction", "fail", err)
		reportBackupTestSkipped("archive extraction failed", "Restored database integrity", "Installation secret", "Encrypted PGP private key", "PGP public key", "PGP fingerprint match")
		return errors.Join(append(failures, err)...)
	}
	if backupType == "incremental" {
		if err := applyBackupDeletions(tmpDir, manifest["deleted"]); err != nil {
			printBackupTestResult("Archive extraction", "fail", err)
			return errors.Join(append(failures, err)...)
		}
	}
	printBackupTestResult("Archive extraction", "pass", nil)
	restoredDBDir, _ := restoredDatabaseSource(tmpDir, dirs.Data)
	databaseRelativeDir, pathErr := filepath.Rel(tmpDir, restoredDBDir)
	if pathErr != nil {
		return fmt.Errorf("resolve restored database: %w", pathErr)
	}
	databaseLogicalPath := filepath.ToSlash(filepath.Join(databaseRelativeDir, "server.db"))
	restoredDBPath, pathErr := backupTempPath(tmpDir, databaseLogicalPath)
	if pathErr != nil {
		return fmt.Errorf("resolve restored database: %w", pathErr)
	}
	if !regularDatabaseFile(restoredDBPath) {
		restoredDBPath = ":memory:"
	}
	restoredDB, err := db.OpenSQLite(restoredDBPath)
	if err != nil {
		reportBackupTestSkipped("restored database could not be opened", "Installation secret", "Encrypted PGP private key", "PGP public key", "PGP fingerprint match")
		return fmt.Errorf("open restored database: %w", err)
	}
	defer func() { _ = restoredDB.Close() }()
	backupSecretsPath, pathErr := backupTempPath(tmpDir, "app_secrets.json")
	if pathErr != nil {
		return fmt.Errorf("resolve app_secrets.json: %w", pathErr)
	}
	backupSecrets, err := readBackupAppSecrets(backupSecretsPath)
	if err != nil {
		printBackupTestResult("Installation secret", "fail", err)
		failures = append(failures, err)
		return errors.Join(failures...)
	}
	if err := importBackupAppSecrets(restoredDB, backupSecrets); err != nil {
		wrapped := fmt.Errorf("restore app_secrets.json into verification database: %w", err)
		printBackupTestResult("Installation secret", "fail", wrapped)
		failures = append(failures, wrapped)
		return errors.Join(failures...)
	}
	restoredConfigDir := filepath.Join(tmpDir, filepath.Base(configDir))
	publicPath, pathErr := backupTempPath(restoredConfigDir, "security/pgp.pub.asc")
	if pathErr != nil {
		return fmt.Errorf("resolve archived PGP public key: %w", pathErr)
	}
	publicArmor, publicErr := pgp.LoadPublicFile(publicPath)
	if publicErr != nil {
		printBackupTestResult("PGP public key", "fail", publicErr)
		failures = append(failures, publicErr)
	} else {
		printBackupTestResult("PGP public key", "pass", nil)
	}
	secret, secretErr := security.GetOrCreateSecret(restoredDB, security.SecretInstallationSecret)
	if secretErr != nil {
		printBackupTestResult("Installation secret", "fail", secretErr)
		failures = append(failures, secretErr)
		printBackupTestResult("Encrypted PGP private key", "not_checked", nil)
		printBackupTestResult("PGP fingerprint match", "not_checked", nil)
		return errors.Join(failures...)
	}
	printBackupTestResult("Installation secret", "pass", nil)
	privatePath, pathErr := backupTempPath(restoredConfigDir, "security/pgp.priv.asc.enc")
	if pathErr != nil {
		return fmt.Errorf("resolve archived PGP private key: %w", pathErr)
	}
	armor, privateErr := pgp.LoadPrivateArmorFile(privatePath, secret)
	if errors.Is(privateErr, os.ErrNotExist) {
		printBackupTestResult("Encrypted PGP private key", "not_present", nil)
		printBackupTestResult("PGP fingerprint match", "not_applicable", nil)
		return errors.Join(failures...)
	}
	if privateErr != nil {
		printBackupTestResult("Encrypted PGP private key", "fail", privateErr)
		failures = append(failures, privateErr)
		printBackupTestResult("PGP fingerprint match", "not_checked", nil)
		return errors.Join(failures...)
	}
	if strings.TrimSpace(armor) == "" {
		privateErr = errors.New("decrypted PGP private key is empty")
		printBackupTestResult("Encrypted PGP private key", "fail", privateErr)
		failures = append(failures, privateErr)
		printBackupTestResult("PGP fingerprint match", "not_checked", nil)
		return errors.Join(failures...)
	}
	printBackupTestResult("Encrypted PGP private key", "pass", nil)
	if publicErr != nil {
		printBackupTestResult("PGP fingerprint match", "not_checked", nil)
		return errors.Join(failures...)
	}
	privateKeys, privateParseErr := openpgp.ReadArmoredKeyRing(strings.NewReader(armor))
	publicKeys, publicParseErr := openpgp.ReadArmoredKeyRing(strings.NewReader(publicArmor))
	if privateParseErr != nil || publicParseErr != nil || len(privateKeys) == 0 || len(publicKeys) == 0 || pgp.Fingerprint(privateKeys[0]) != pgp.Fingerprint(publicKeys[0]) {
		matchErr := errors.Join(privateParseErr, publicParseErr)
		if matchErr == nil {
			matchErr = errors.New("private and public PGP fingerprints do not match")
		}
		printBackupTestResult("PGP fingerprint match", "fail", matchErr)
		failures = append(failures, matchErr)
	} else {
		printBackupTestResult("PGP fingerprint match", "pass", nil)
	}
	return errors.Join(failures...)
}

// dirOrFileExists reports whether p exists on disk (any type).
func dirOrFileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// restoreReplaceDir atomically replaces dst with src without a window where dst
// is gone. The live dst is renamed aside first; only after the new content
// lands successfully is the old copy deleted. If the move fails, the live copy
// is rolled back so a partial restore never loses existing data (AI.md PART 21:
// keep existing valid data if a restore does not complete).
func restoreReplaceDir(src, dst string) (retErr error) {
	resolvedDst, err := paths.ResolveAppFile(dst)
	if err != nil {
		return fmt.Errorf("resolve restore destination: %w", err)
	}
	dst = resolvedDst
	if err := recoverInterruptedRestoreDir(dst); err != nil {
		return err
	}
	if err := syncRestoreTree(src); err != nil {
		return fmt.Errorf("sync restore staging directory: %w", err)
	}
	oldDir := dst + ".restore-old"
	markerPath := dst + ".restore-in-progress"
	if err := createRestoreMarker(markerPath); err != nil {
		return err
	}
	markerPending := true
	defer func() {
		if markerPending {
			if recoverErr := recoverInterruptedRestoreDir(dst); recoverErr != nil {
				retErr = errors.Join(retErr, fmt.Errorf("recover failed directory restore: %w", recoverErr))
			}
		}
	}()
	if _, err := os.Lstat(oldDir); err == nil {
		if _, dstErr := os.Lstat(dst); os.IsNotExist(dstErr) {
			if err := os.Rename(oldDir, dst); err != nil {
				return fmt.Errorf("recover interrupted restore of %s: %w", dst, err)
			}
		} else if dstErr != nil {
			return fmt.Errorf("inspect restore destination %s: %w", dst, dstErr)
		} else if err := os.RemoveAll(oldDir); err != nil {
			return fmt.Errorf("remove completed restore backup %s: %w", oldDir, err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect restore backup %s: %w", oldDir, err)
	}

	haveOld := false
	if _, err := os.Stat(dst); err == nil {
		if err := os.Rename(dst, oldDir); err != nil {
			return fmt.Errorf("move existing %s aside: %w", dst, err)
		}
		haveOld = true
		if err := syncRestoreParent(dst); err != nil {
			return fmt.Errorf("sync restore backup rename: %w", err)
		}
	}

	if err := restoreMoveDir(src, dst); err != nil {
		// Roll back: put the live copy back where it was.
		if haveOld {
			if removeErr := os.RemoveAll(dst); removeErr != nil {
				return errors.Join(err, fmt.Errorf("remove partial restore destination %s: %w", dst, removeErr))
			}
			if rbErr := os.Rename(oldDir, dst); rbErr != nil {
				return fmt.Errorf("restore %s failed (%v) and rollback failed: %w", dst, err, rbErr)
			}
		}
		return err
	}
	if err := syncRestoreTree(dst); err != nil {
		return fmt.Errorf("sync installed restore directory: %w", err)
	}
	if err := syncRestoreParent(dst); err != nil {
		return fmt.Errorf("sync installed restore rename: %w", err)
	}
	if err := os.Remove(markerPath); err != nil {
		return fmt.Errorf("complete restore marker: %w", err)
	}
	markerPending = false
	if err := syncRestoreParent(dst); err != nil {
		return fmt.Errorf("sync completed restore directory: %w", err)
	}

	if haveOld {
		if err := os.RemoveAll(oldDir); err != nil {
			return fmt.Errorf("remove replaced restore backup %s: %w", oldDir, err)
		}
	}
	return nil
}

func restoreReplaceBackupDir(src, dst string, fallbackSSL ...string) error {
	stageDir, err := os.MkdirTemp(filepath.Dir(dst), ".ipgaze-restore-config-*")
	if err != nil {
		return fmt.Errorf("create config restore staging directory: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(stageDir); err != nil {
			log.Printf("Restore: remove staged config directory: %v", err)
		}
	}()
	if err := materializeBackupTree(src, stageDir); err != nil {
		return fmt.Errorf("stage restored config directory: %w", err)
	}
	sslDir := filepath.Join(stageDir, "ssl")
	if !dirOrFileExists(sslDir) && len(fallbackSSL) > 0 && dirOrFileExists(fallbackSSL[0]) {
		if err := restoreCopyDir(fallbackSSL[0], sslDir); err != nil {
			return fmt.Errorf("preserve existing SSL files: %w", err)
		}
	}
	if err := syncRestoreTree(stageDir); err != nil {
		return fmt.Errorf("sync staged config restore: %w", err)
	}
	return restoreReplaceDir(stageDir, dst)
}

func materializeBackupTree(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := dst
		if rel != "." {
			if info.IsDir() {
				target = filepath.Join(dst, rel)
			} else {
				name := filepath.Base(rel)
				if !info.Mode().IsRegular() || !strings.HasPrefix(name, "ipgaze-") {
					return fmt.Errorf("staged backup entry %s is not a prefixed regular file", rel)
				}
				target = filepath.Join(dst, filepath.Dir(rel), strings.TrimPrefix(name, "ipgaze-"))
			}
		}
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("staged backup entry %s is not a regular file", rel)
		}
		if _, err := os.Lstat(target); err == nil {
			return fmt.Errorf("staged backup entries collide at %s", target)
		} else if !os.IsNotExist(err) {
			return err
		}
		return restoreCopyFile(path, target, info.Mode().Perm())
	})
}

func recoverInterruptedRestoreDir(dst string) error {
	resolvedDst, err := paths.ResolveAppFile(dst)
	if err != nil {
		return fmt.Errorf("resolve restore destination: %w", err)
	}
	oldDir := resolvedDst + ".restore-old"
	markerPath := resolvedDst + ".restore-in-progress"
	markerInfo, markerErr := os.Lstat(markerPath)
	markerExists := markerErr == nil
	if markerErr != nil && !os.IsNotExist(markerErr) {
		return fmt.Errorf("inspect restore transaction marker: %w", markerErr)
	}
	if markerExists && (!markerInfo.Mode().IsRegular() || markerInfo.Mode().Perm()&0o077 != 0) {
		return errors.New("restore transaction marker is not a private regular file")
	}
	oldInfo, err := os.Lstat(oldDir)
	if os.IsNotExist(err) {
		if markerExists {
			if err := os.Remove(markerPath); err != nil {
				return fmt.Errorf("remove interrupted restore marker: %w", err)
			}
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect restore recovery directory: %w", err)
	}
	if oldInfo.Mode()&os.ModeSymlink != 0 || !oldInfo.IsDir() {
		return errors.New("restore recovery path is not a real directory")
	}
	_, dstErr := os.Lstat(resolvedDst)
	if os.IsNotExist(dstErr) {
		if err := os.Rename(oldDir, resolvedDst); err != nil {
			return fmt.Errorf("recover prior directory: %w", err)
		}
	} else if dstErr != nil {
		return fmt.Errorf("inspect restore destination: %w", dstErr)
	} else if markerExists {
		if err := os.RemoveAll(resolvedDst); err != nil {
			return fmt.Errorf("remove incomplete restore destination: %w", err)
		}
		if err := os.Rename(oldDir, resolvedDst); err != nil {
			return fmt.Errorf("restore prior directory after interrupted install: %w", err)
		}
	} else if err := os.RemoveAll(oldDir); err != nil {
		return fmt.Errorf("remove completed restore recovery directory: %w", err)
	}
	if markerExists {
		if err := os.Remove(markerPath); err != nil {
			return fmt.Errorf("remove interrupted restore marker: %w", err)
		}
	}
	return syncRestoreParent(resolvedDst)
}

func createRestoreMarker(path string) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create restore transaction marker: %w", err)
	}
	if _, err := file.Write([]byte("restore-in-progress\n")); err != nil {
		return errors.Join(fmt.Errorf("write restore transaction marker: %w", err), file.Close())
	}
	if err := file.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync restore transaction marker: %w", err), file.Close())
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close restore transaction marker: %w", err)
	}
	return syncRestoreParent(path)
}

func syncRestoreParent(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	return errors.Join(syncErr, closeErr)
}

func restoreDataDirPreservingDatabase(src, dst string) error {
	databasePath := filepath.Join(dst, "db")
	info, err := os.Lstat(databasePath)
	if os.IsNotExist(err) {
		return restoreReplaceDir(src, dst)
	}
	if err != nil {
		return fmt.Errorf("inspect data database path: %w", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		databasePath = filepath.Join(databasePath, "server.db")
		info, err = os.Lstat(databasePath)
		if os.IsNotExist(err) {
			return restoreReplaceDir(src, dst)
		}
		if err != nil {
			return fmt.Errorf("inspect data database file: %w", err)
		}
	}
	stageDir, err := os.MkdirTemp(filepath.Dir(dst), ".ipgaze-restore-data-*")
	if err != nil {
		return fmt.Errorf("create data restore staging directory: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(stageDir); err != nil {
			log.Printf("Restore: remove staged data directory: %v", err)
		}
	}()
	if err := restoreCopyDir(src, stageDir); err != nil {
		return fmt.Errorf("stage restored data directory: %w", err)
	}
	relativeDatabasePath, err := filepath.Rel(dst, databasePath)
	if err != nil || relativeDatabasePath == ".." || strings.HasPrefix(relativeDatabasePath, ".."+string(os.PathSeparator)) || filepath.IsAbs(relativeDatabasePath) {
		return fmt.Errorf("database restore path is outside data directory")
	}
	stagedDatabasePath := filepath.Join(stageDir, relativeDatabasePath)
	if err := os.RemoveAll(stagedDatabasePath); err != nil {
		return fmt.Errorf("remove archived database path from staged data: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(stagedDatabasePath), 0o700); err != nil {
		return fmt.Errorf("create staged database path parent: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(databasePath)
		if err != nil {
			return fmt.Errorf("read database symlink: %w", err)
		}
		if err := os.Symlink(target, stagedDatabasePath); err != nil {
			return fmt.Errorf("stage database symlink: %w", err)
		}
	} else if info.Mode().IsRegular() {
		if err := restoreCopyFile(databasePath, stagedDatabasePath, info.Mode().Perm()); err != nil {
			return fmt.Errorf("stage existing database: %w", err)
		}
	} else {
		return fmt.Errorf("existing database path is not a regular file or symlink")
	}
	if err := syncRestoreTree(stageDir); err != nil {
		return fmt.Errorf("sync staged data restore: %w", err)
	}
	return restoreReplaceDir(stageDir, dst)
}

func restoreBackupDataDirPreservingDatabase(src, dst string) error {
	databasePath := filepath.Join(dst, "db")
	info, err := os.Lstat(databasePath)
	if os.IsNotExist(err) {
		return restoreReplaceBackupDir(src, dst)
	}
	if err != nil {
		return fmt.Errorf("inspect data database path: %w", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		databasePath = filepath.Join(databasePath, "server.db")
		info, err = os.Lstat(databasePath)
		if os.IsNotExist(err) {
			return restoreReplaceBackupDir(src, dst)
		}
		if err != nil {
			return fmt.Errorf("inspect data database file: %w", err)
		}
	}
	stageDir, err := os.MkdirTemp(filepath.Dir(dst), ".ipgaze-restore-data-*")
	if err != nil {
		return fmt.Errorf("create data restore staging directory: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(stageDir); err != nil {
			log.Printf("Restore: remove staged data directory: %v", err)
		}
	}()
	if err := materializeBackupTree(src, stageDir); err != nil {
		return fmt.Errorf("stage restored data directory: %w", err)
	}
	relativeDatabasePath, err := filepath.Rel(dst, databasePath)
	if err != nil || relativeDatabasePath == ".." || strings.HasPrefix(relativeDatabasePath, ".."+string(os.PathSeparator)) || filepath.IsAbs(relativeDatabasePath) {
		return errors.New("database restore path is outside data directory")
	}
	stagedDatabasePath := filepath.Join(stageDir, relativeDatabasePath)
	if err := os.RemoveAll(stagedDatabasePath); err != nil {
		return fmt.Errorf("remove archived database path from staged data: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(stagedDatabasePath), 0o700); err != nil {
		return fmt.Errorf("create staged database path parent: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(databasePath)
		if err != nil {
			return fmt.Errorf("read database symlink: %w", err)
		}
		if err := os.Symlink(target, stagedDatabasePath); err != nil {
			return fmt.Errorf("stage database symlink: %w", err)
		}
	} else if info.Mode().IsRegular() {
		if err := restoreCopyFile(databasePath, stagedDatabasePath, info.Mode().Perm()); err != nil {
			return fmt.Errorf("stage existing database: %w", err)
		}
	} else {
		return errors.New("existing database path is not a regular file or symlink")
	}
	if err := syncRestoreTree(stageDir); err != nil {
		return fmt.Errorf("sync staged data restore: %w", err)
	}
	return restoreReplaceDir(stageDir, dst)
}

func syncRestoreTree(root string) error {
	var directories []string
	if err := filepath.Walk(root, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		if info.IsDir() {
			directories = append(directories, path)
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("staged restore entry %s is not a regular file", path)
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		syncErr := file.Sync()
		closeErr := file.Close()
		return errors.Join(syncErr, closeErr)
	}); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	for i := len(directories) - 1; i >= 0; i-- {
		dir, err := os.Open(directories[i])
		if err != nil {
			return err
		}
		syncErr := dir.Sync()
		closeErr := dir.Close()
		if err := errors.Join(syncErr, closeErr); err != nil {
			return err
		}
	}
	return nil
}

// restoreMoveDir moves src to dst using rename; falls back to a recursive copy
// when src and dst are on different filesystems (os.Rename returns an error).
func restoreMoveDir(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return fmt.Errorf("create parent of %s: %w", dst, err)
	}
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	return restoreCopyDir(src, dst)
}

// restoreCopyDir recursively copies src into dst using stdlib only.
func restoreCopyDir(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode())
		}
		return restoreCopyFile(path, target, info.Mode())
	})
}

// restoreCopyFile copies a single file preserving its permission bits.
func restoreCopyFile(src, dst string, mode os.FileMode) (retErr error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() {
		if err := in.Close(); err != nil {
			retErr = errors.Join(retErr, err)
		}
	}()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		return errors.Join(err, out.Close())
	}
	if err := out.Chmod(mode); err != nil {
		return errors.Join(err, out.Close())
	}
	if err := out.Sync(); err != nil {
		return errors.Join(err, out.Close())
	}
	return out.Close()
}

// randomPort generates a random port in the 64000-64999 range
// Per AI.md: default host port is random 64xxx
func randomPort() string {
	// Use crypto/rand for a seed, then pick a port in 64000-64999
	b := make([]byte, 2)
	if _, err := cryptorand.Read(b); err != nil {
		return "64000"
	}
	// combine both bytes (0-65535) before the modulus so the full
	// 0-999 offset is reachable; using only b[0] capped the range at 64255
	port := 64000 + (int(b[0])<<8|int(b[1]))%1000
	return strconv.Itoa(port)
}

// randomAvailablePort picks a random 64000-64999 port that is actually free.
// AI.md PART 12 requires the first-run port to be an unused port, so each
// candidate is probed with a real bind before it is accepted. After the
// attempt budget is exhausted the last candidate is returned so startup
// still surfaces a normal bind error rather than looping forever.
func randomAvailablePort() string {
	const attempts = 50
	candidate := randomPort()
	for i := 0; i < attempts; i++ {
		candidate = randomPort()
		ln, err := net.Listen("tcp", ":"+candidate)
		if err != nil {
			continue
		}
		ln.Close() //nolint:errcheck
		return candidate
	}
	return candidate
}

// parsePortSpec splits a port setting into its HTTP and HTTPS halves.
// AI.md PART 12 "Dual Port Support": a bare "8080" configures HTTP only,
// while "8090,8443" configures HTTP on 8090 and HTTPS on 8443.
func parsePortSpec(spec string) (string, string) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", ""
	}
	first, second, found := strings.Cut(spec, ",")
	first = strings.TrimSpace(first)
	if !found {
		return first, ""
	}
	return first, strings.TrimSpace(second)
}

func statusProbeUsesTLS(httpPort, httpsPort string, sslEnabled bool) bool {
	return httpPort != "" && httpsPort == "" && (sslEnabled || httpPort == "443")
}

func localListenerUsesTLS(listenerPort string) bool {
	cfg := config.Get()
	flagPort := ""
	if port != nil {
		flagPort = *port
	}
	if portSpec := resolveServerPort(flagPort, cfg); portSpec != "" {
		httpPort, httpsPort := parsePortSpec(portSpec)
		if listenerPort == httpPort {
			sslEnabled := cfg != nil && cfg.Server.SSL.Enabled
			return statusProbeUsesTLS(httpPort, httpsPort, sslEnabled)
		}
	}
	return statusProbeUsesTLS(listenerPort, "", listenerPort == "443")
}

func loopbackTLSConfig() *tls.Config {
	// This request is pinned to loopback; the public certificate name cannot
	// match 127.0.0.1. No remote peer can use this transport.
	//nolint:gosec
	return &tls.Config{InsecureSkipVerify: true}
}

func resolveListenerAddresses(address, portSpec string, configuredSSL bool) (httpAddr, httpsAddr string, sslEnabled bool) {
	httpPort, httpsPort := parsePortSpec(portSpec)
	if httpsPort != "" {
		return listenAddress(address, httpPort), listenAddress(address, httpsPort), true
	}
	if configuredSSL || httpPort == "443" {
		return "", listenAddress(address, httpPort), true
	}
	return listenAddress(address, httpPort), "", false
}

// resolveServerPort follows the startup precedence in AI.md PART 8: CLI flag,
// PORT environment variable, early server.yml peek, then an empty result.
func resolveServerPort(flagPort string, cfg *config.AppConfig) string {
	if strings.TrimSpace(flagPort) != "" {
		return strings.TrimSpace(flagPort)
	}
	if envPort := strings.TrimSpace(os.Getenv("PORT")); envPort != "" {
		return envPort
	}
	if cfg != nil {
		if persisted := strings.TrimSpace(cfg.Server.Port); persisted != "" {
			return persisted
		}
	}
	return ""
}

func defaultServerPort(inContainer bool) string {
	if inContainer {
		return "80"
	}
	// Hosts and system containers choose an available random port.
	return randomAvailablePort()
}

func defaultServerPortForMode(inContainer, systemMode bool) string {
	if inContainer && systemMode {
		return "80"
	}
	return randomAvailablePort()
}

func validateUnprivilegedPortSelection(portSpec, goos string, systemMode bool) error {
	if systemMode || goos == "windows" || strings.TrimSpace(portSpec) == "" {
		return nil
	}
	httpPort, httpsPort := parsePortSpec(portSpec)
	for _, candidate := range []string{httpPort, httpsPort} {
		if candidate == "" {
			continue
		}
		portNumber, err := strconv.Atoi(candidate)
		if err != nil {
			continue
		}
		if portNumber > 0 && portNumber < 1024 {
			return fmt.Errorf("port %s requires elevated privileges; choose a port >= 1024", candidate)
		}
	}
	return nil
}

func shouldDaemonizeManualStart(inContainer, managedService, daemonFlag, configDaemonize bool) bool {
	if inContainer || managedService {
		return false
	}
	return svc.ShouldDaemonize(false, daemonFlag, configDaemonize)
}

// operatorRecipients returns the address operator notifications are delivered
// to. AI.md PART 17 routes every operator event to the `admin` contact role;
// sending them to the no-reply From address delivered them nowhere. The
// No sender or public contact address is used as a fallback recipient.
func operatorRecipients(cfg *config.AppConfig) []string {
	if cfg == nil {
		return nil
	}
	if to := strings.TrimSpace(config.ResolveContactRoleForFQDN(cfg, "admin", applicationFQDN(cfg)).Email); to != "" {
		return []string{to}
	}
	return nil
}

func resolveCertificateDomains(cfg *config.AppConfig) []string {
	if cfg == nil {
		return nil
	}
	configured := cfg.Server.SSL.LetsEncrypt.Domains
	if len(configured) > 0 {
		return append([]string(nil), configured...)
	}
	domains := make([]string, 0, len(strings.Split(os.Getenv("DOMAIN"), ","))+1)
	if startupURL, ok := netutil.BuildStartupURL(""); ok {
		if parsed, err := url.Parse(startupURL); err == nil {
			domains = append(domains, parsed.Hostname())
		}
	}
	for _, domain := range domainutil.NormalizeDomainEntries(os.Getenv("DOMAIN")) {
		if validCertificateDomain(domain) {
			domains = append(domains, domain)
		}
	}
	seen := make(map[string]struct{}, len(domains))
	unique := domains[:0]
	for _, domain := range domains {
		key := strings.ToLower(domain)
		if domain == "" {
			continue
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		unique = append(unique, domain)
	}
	return unique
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

func applicationFQDN(_ *config.AppConfig) string {
	return netutil.GetFQDN()
}

func applicationURL(cfg *config.AppConfig) string {
	if cfg == nil {
		return ""
	}
	scheme := "http"
	if cfg.Server.SSL.Enabled {
		scheme = "https"
	}
	return formatApplicationURL(scheme, applicationFQDN(cfg), cfg.Server.BaseURL)
}

func formatApplicationURL(scheme, fqdn, configuredBaseURL string) string {
	if strings.TrimSpace(fqdn) == "" {
		return ""
	}
	if net.ParseIP(fqdn) != nil && strings.Contains(fqdn, ":") {
		fqdn = "[" + fqdn + "]"
	}
	baseURL := strings.TrimSpace(configuredBaseURL)
	if baseURL == "" || baseURL == "/" {
		baseURL = ""
	} else {
		baseURL = "/" + strings.Trim(baseURL, "/")
	}
	return scheme + "://" + fqdn + baseURL
}

func smtpFromDefaults(cfg *config.AppConfig) (string, string) {
	if cfg == nil {
		return "", ""
	}
	fromEmail := strings.TrimSpace(cfg.Notify.Email.From.Email)
	if fromEmail == "" {
		fromEmail = smtpDefaultFromAddress("", applicationFQDN(cfg))
	}
	fromName := strings.TrimSpace(cfg.Notify.Email.From.Name)
	if fromName == "" {
		fromName = strings.TrimSpace(cfg.Server.Branding.Title)
	}
	if fromName == "" {
		fromName = projectName
	}
	return fromEmail, fromName
}

func smtpConfigFromAppConfig(cfg *config.AppConfig) email.SMTPConfig {
	if cfg == nil {
		return email.SMTPConfig{}
	}
	fromEmail, fromName := smtpFromDefaults(cfg)
	smtpCfg := email.SMTPConfig{
		Host:     cfg.Notify.Email.SMTP.Host,
		Port:     cfg.Notify.Email.SMTP.Port,
		Username: cfg.Notify.Email.SMTP.Username,
		Password: cfg.Notify.Email.SMTP.Password,
		TLS:      cfg.Notify.Email.SMTP.TLS,
		From:     fromEmail,
		FromName: fromName,
		FQDN:     applicationFQDN(cfg),
	}
	return smtpCfg
}

func configuredEmailManager(cfg *config.AppConfig, configDir string, logManagers ...*applog.Manager) (*email.EmailManager, email.SMTPConfig) {
	if cfg == nil {
		return nil, email.SMTPConfig{}
	}
	var protocolLogs *applog.Manager
	if len(logManagers) > 0 {
		protocolLogs = logManagers[0]
	}
	smtpCfg := smtpConfigFromAppConfig(cfg)
	if smtpCfg.From == "" {
		if strings.TrimSpace(cfg.Notify.Email.From.Email) == "" && applicationFQDN(cfg) == "" {
			log.Println("Warning: email.configured=false: FQDN unresolved; no email will be sent")
		} else {
			log.Println("Warning: email.configured=false: sender address is empty; no email will be sent")
		}
	} else {
		if smtpCfg.Host == "" {
			fqdn := applicationFQDN(cfg)
			globalIPv4, _ := netutil.FetchPublicIP()
			if probe, probErr := email.AutoDetectSMTP(netutil.DefaultGatewayIP(), fqdn, globalIPv4); probErr == nil {
				smtpCfg.Host = probe.Host
				smtpCfg.Port = probe.Port
				log.Printf("email: auto-detected SMTP at %s:%d", probe.Host, probe.Port)
				protocolLogs.WriteSMTPDelivery(true, 0, "autodetect")
			} else {
				protocolLogs.WriteSMTPDelivery(false, 0, "autodetect")
			}
		}
		if smtpCfg.Host != "" {
			if connErr := email.TestConnection(smtpCfg); connErr == nil {
				smtpCfg.Enabled = true
				log.Printf("email.configured=true smtp=%s:%d", smtpCfg.Host, smtpCfg.Port)
				protocolLogs.WriteSMTPDelivery(true, 0, "connection_test")
			} else {
				log.Printf("Warning: email.configured=false: SMTP test failed: %v", connErr)
				protocolLogs.WriteSMTPDelivery(false, 0, "connection_test")
			}
		} else {
			log.Println("Warning: email.configured=false: no SMTP server found")
		}
	}
	emailMgr := email.NewEmailManager(smtpCfg, configDir)
	if protocolLogs != nil {
		emailMgr.SetDeliveryRecorder(protocolLogs.WriteSMTPDelivery)
	}
	emailMgr.SetTemplateGlobals(operatorEmailVars(cfg, nil))
	return emailMgr, smtpCfg
}

func smtpDefaultFromAddress(configured, fqdn string) string {
	if configured = strings.TrimSpace(configured); configured != "" {
		return configured
	}
	fqdn = strings.TrimSpace(fqdn)
	if fqdn == "" {
		return ""
	}
	return "no-reply@" + fqdn
}

// operatorLanguage returns the configured locale or English for operator
// notification emails (AI.md PART 30).
func operatorLanguage(cfg *config.AppConfig) string {
	if cfg != nil {
		if lang := strings.TrimSpace(cfg.Server.I18n.DefaultLanguage); lang != "" {
			return lang
		}
	}
	return "en"
}

// sendOperatorEmail dispatches a localized operator notification and reports
// whether it was delivered. A delivery failure is logged and never aborts the
// task that raised the notification.
func sendOperatorEmail(cfg *config.AppConfig, emailMgr *email.EmailManager, templateName string, vars map[string]string) bool {
	if emailMgr == nil {
		return false
	}
	recipients := operatorRecipients(cfg)
	if len(recipients) == 0 {
		return false
	}
	messageVars := operatorEmailVars(cfg, vars)
	messageVars = formatOperatorEmailTimestamps(messageVars, operatorLanguage(cfg), i18n.ServerTimeZone())
	if err := emailMgr.SendLocalizedTemplate(templateName, operatorLanguage(cfg), recipients, messageVars); err != nil {
		log.Printf("Warning: failed to send %s notification: %v", templateName, err)
		return false
	}
	return true
}

func writeSchedulerTaskFailureAudit(logMgr *applog.Manager, task *scheduler.Task, taskErr error) {
	if logMgr == nil || task == nil || taskErr == nil {
		return
	}
	var backupFailure *backupFailureAuditError
	if errors.As(taskErr, &backupFailure) && backupFailure.taskID == task.ID {
		return
	}
	logMgr.WriteAuditEvent("", "scheduler.task_failed", "scheduler", "error", "failure", "", map[string]any{
		"task_id":   task.ID,
		"task_name": task.Name,
		"error":     sanitizeAuditError(config.Get(), taskErr),
	})
}

func writeAllowlistConfigAudit(logMgr *applog.Manager, previous, current []config.AllowlistEntry) {
	if logMgr == nil {
		return
	}
	previousCIDRs := make(map[string]config.AllowlistEntry, len(previous))
	currentCIDRs := make(map[string]config.AllowlistEntry, len(current))
	for _, entry := range previous {
		previousCIDRs[entry.CIDR] = entry
	}
	for _, entry := range current {
		currentCIDRs[entry.CIDR] = entry
	}
	added := make([]string, 0, len(currentCIDRs))
	removed := make([]string, 0, len(previousCIDRs))
	for cidr := range currentCIDRs {
		if _, exists := previousCIDRs[cidr]; !exists {
			added = append(added, cidr)
		}
	}
	for cidr := range previousCIDRs {
		if _, exists := currentCIDRs[cidr]; !exists {
			removed = append(removed, cidr)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	for _, cidr := range added {
		entry := currentCIDRs[cidr]
		logMgr.WriteAudit(applog.AuditEvent{
			Event: "security.ip_allowlisted", Source: "config_file", Category: "security", Severity: "info", Result: "success",
			Actor:   applog.AuditActor{Type: "system"},
			Details: map[string]any{"cidr": entry.CIDR, "description": entry.Description},
		})
	}
	for _, cidr := range removed {
		logMgr.WriteAudit(applog.AuditEvent{
			Event: "security.ip_allowlist_removed", Source: "config_file", Category: "security", Severity: "info", Result: "success",
			Actor: applog.AuditActor{Type: "system"}, Details: map[string]any{"cidr": cidr},
		})
	}
}

func sendAbuseDetectionEmail(cfg *config.AppConfig, send func(string, map[string]string) bool) bool {
	if cfg == nil || send == nil {
		return false
	}
	return send("security_alert", map[string]string{
		"app_name": projectName,
		"app_url":  cfg.Server.BaseURL,
		"event":    "Abuse Detection",
		"details":  "The application detected and acted on abusive request activity.",
		"ip":       "",
		"time":     time.Now().UTC().Format(time.RFC3339),
	})
}

func sendConfiguredIPBlockedEmail(cfg *config.AppConfig, clientIP string, send func(string, map[string]string) bool) bool {
	if cfg == nil || !cfg.Notify.Email.Events.IPBlocked || clientIP == "" || send == nil {
		return false
	}
	return send("security_alert", map[string]string{
		"app_name": projectName,
		"app_url":  cfg.Server.BaseURL,
		"event":    "IP blocked",
		"details":  "A configured IP block prevented a request.",
		"ip":       clientIP,
		"time":     time.Now().UTC().Format(time.RFC3339),
	})
}

func formatOperatorEmailTimestamps(values map[string]string, lang string, zone *time.Location) map[string]string {
	formatted := make(map[string]string, len(values))
	for key, value := range values {
		if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
			value = i18n.FormatTimeInZone(parsed, lang, zone)
		} else if parsed, err := time.ParseInLocation(time.DateOnly, value, zone); err == nil {
			value = i18n.FormatDateInZone(parsed, lang, zone)
		}
		formatted[key] = value
	}
	return formatted
}

func reportInstalledUpdate(update *updater.InstalledUpdate, cfg *config.AppConfig, emailMgr *email.EmailManager, logMgr *applog.Manager) {
	if update == nil {
		return
	}
	log.Printf("Update installed: %s -> %s", update.PreviousVersion, update.NewVersion)
	if logMgr != nil {
		logMgr.WriteAuditEvent("", "update.installed", "update", "info", "success", "", map[string]any{
			"previous_version": update.PreviousVersion,
			"new_version":      update.NewVersion,
		})
	}
	if cfg != nil && emailMgr != nil && emailMgr.IsEnabled() && cfg.Notify.Email.Events.UpdateInstalled {
		sendOperatorEmail(cfg, emailMgr, "update_installed", map[string]string{
			"app_name":         projectName,
			"app_url":          cfg.Server.BaseURL,
			"previous_version": update.PreviousVersion,
			"new_version":      update.NewVersion,
			"time":             time.Now().Format(time.RFC3339),
		})
	}
}

func reportManualWindowsUpdate(cfg *config.AppConfig, configDir, logsDir string, installed *updater.InstalledUpdate, rollback *updater.UpdateRollback) {
	if cfg == nil {
		return
	}
	logMgr, err := applog.NewManager(logsDir, buildLogConfig(cfg))
	if err != nil {
		log.Printf("Warning: could not open logs for Windows update reporting: %v", err)
		logMgr = nil
	} else {
		defer logMgr.Close()
	}
	var emailMgr *email.EmailManager
	if installed != nil && cfg.Notify.Email.Events.UpdateInstalled || rollback != nil && cfg.Notify.Email.Events.UpdateFailed {
		emailMgr, _ = configuredEmailManager(cfg, configDir, logMgr)
	}
	if installed != nil {
		reportInstalledUpdate(installed, cfg, emailMgr, logMgr)
	}
	if rollback != nil {
		reportUpdateRollback(rollback, cfg, emailMgr, logMgr)
	}
}

func reportUpdateRollback(rollback *updater.UpdateRollback, cfg *config.AppConfig, emailMgr *email.EmailManager, logMgr *applog.Manager) {
	if rollback == nil {
		return
	}
	fields := map[string]any{
		"previous_version":  rollback.PreviousVersion,
		"attempted_version": rollback.AttemptedVersion,
		"failure_stage":     rollback.FailureStage,
		"reason":            rollback.Reason,
	}
	if logMgr != nil {
		logMgr.WriteAuditEvent("", "update.rollback_started", "update", "warn", "success", "", fields)
		resultEvent := "update.rolled_back"
		result := "success"
		if rollback.RollbackFailed {
			resultEvent = "update.rollback_failed"
			result = "failure"
		}
		logMgr.WriteAuditEvent("", resultEvent, "update", "error", result, "", fields)
	}
	notifyUpdateRollback(rollback, cfg, emailMgr)
}

func notifyUpdateRollback(rollback *updater.UpdateRollback, cfg *config.AppConfig, emailMgr *email.EmailManager) {
	if rollback != nil && cfg != nil && emailMgr != nil && emailMgr.IsEnabled() && cfg.Notify.Email.Events.UpdateFailed {
		sendOperatorEmail(cfg, emailMgr, "update_failed", updateRollbackEmailVars(rollback))
	}
}

func reportWindowsUpdateRollbackAudit(logsDir string, cfg *config.AppConfig, rollback updater.UpdateRollback) error {
	logMgr, err := applog.NewManager(logsDir, buildLogConfig(cfg))
	if err != nil {
		return err
	}
	defer logMgr.Close()
	fields := map[string]any{
		"previous_version":  rollback.PreviousVersion,
		"attempted_version": rollback.AttemptedVersion,
		"failure_stage":     rollback.FailureStage,
		"reason":            rollback.Reason,
	}
	logMgr.WriteAuditEvent("", "update.rollback_started", "update", "warn", "success", "", fields)
	resultEvent := "update.rollback_completed"
	result := "success"
	if rollback.RollbackFailed {
		resultEvent = "update.rollback_failed"
		result = "failure"
	}
	logMgr.WriteAuditEvent("", resultEvent, "update", "error", result, "", fields)
	return nil
}

func updateRollbackEmailVars(rollback *updater.UpdateRollback) map[string]string {
	if rollback == nil {
		return nil
	}
	return map[string]string{
		"version": rollback.AttemptedVersion,
		"stage":   "replace",
		"reason":  "previous_version=" + rollback.PreviousVersion + "; failure_stage=" + rollback.FailureStage + "; reason=" + rollback.Reason,
	}
}

func databaseRecoveredEmailVars(since, recoveredAt time.Time, replayed, conflicts int) map[string]string {
	return map[string]string{
		"since":     since.Format(time.RFC3339),
		"duration":  recoveredAt.Sub(since).Round(time.Second).String(),
		"replayed":  strconv.Itoa(replayed),
		"conflicts": strconv.Itoa(conflicts),
	}
}

func updateFailureEmailVars(version string, failure error) map[string]string {
	version = strings.TrimSpace(version)
	if version == "" {
		version = "unknown"
	}
	stage := "replace"
	reason := "staged update could not be installed"
	if failure != nil {
		description := strings.ToLower(failure.Error())
		if strings.Contains(description, "checksum") {
			stage = "checksum"
			reason = "release checksum verification failed"
		} else if strings.Contains(description, "download") || strings.Contains(description, "fetch") {
			stage = "checksum"
			reason = "release binary download or checksum retrieval failed"
		}
	}
	return map[string]string{"version": version, "stage": stage, "reason": reason}
}

func reportStartupUpdateRecoveryFailure(logDir, configDir, dataDir string, cfg *config.AppConfig, recoveryErr error) {
	log.Printf("pending update recovery failed; manual recovery is required: %v", recoveryErr)
	if cfg == nil {
		return
	}
	systemMode := paths.StartedElevated()
	auditPermissionsSystemMode.Store(systemMode)
	serviceUID := -1
	if systemMode {
		if serviceUser, lookupErr := user.Lookup(projectName); lookupErr == nil {
			serviceUID, _ = strconv.Atoi(serviceUser.Uid)
		}
	}
	if err := os.MkdirAll(logDir, 0o750); err != nil {
		log.Printf("Warning: could not create log directory for update recovery report: %v", err)
	}
	if err := configureAuditLogPermissions(filepath.Join(configDir, "server.yml"), logDir, systemMode, serviceUID, cfg.Server.Logging.Audit.Group); err != nil {
		log.Printf("Warning: could not apply audit log permissions for update recovery report: %v", err)
	}
	logMgr, logErr := applog.NewManager(logDir, buildLogConfig(cfg))
	if logErr != nil {
		log.Printf("Warning: could not open logs to report update rollback failure: %v", logErr)
	} else {
		defer logMgr.Close()
	}
	emailMgr, _ := configuredEmailManager(cfg, configDir, logMgr)
	rollback, rollbackErr := updater.TakeUpdateRollback(dataDir)
	if rollbackErr == nil && rollback != nil {
		reportUpdateRollback(rollback, cfg, emailMgr, logMgr)
		return
	}
	const reason = "pending update recovery failed; manual recovery is required"
	if logMgr != nil {
		logMgr.WriteAuditEvent("", "update.rollback_failed", "update", "error", "failure", "", map[string]any{
			"version":       Version,
			"failure_stage": "rollback",
			"reason":        reason,
		})
	}
	if emailMgr != nil && emailMgr.IsEnabled() && cfg.Notify.Email.Events.UpdateFailed {
		sendOperatorEmail(cfg, emailMgr, "update_failed", map[string]string{
			"version": Version,
			"stage":   "replace",
			"reason":  reason,
		})
	}
}

func isSSLCertificateUrgentWarningDay(days int) bool {
	return days == 7 || days == 3 || days == 1
}

func sendSSLRenewedNotification(cfg *config.AppConfig, renewed, smtpAvailable bool, vars map[string]string, send func(string, map[string]string) bool) bool {
	if !renewed || !smtpAvailable || cfg == nil || !cfg.Notify.Email.Events.SSLRenewed || send == nil {
		return false
	}
	return send("ssl_renewed", vars)
}

func operatorEmailVars(cfg *config.AppConfig, vars map[string]string) map[string]string {
	messageVars := make(map[string]string, len(vars)+10)
	for key, value := range vars {
		messageVars[key] = value
	}
	appName := projectName
	if cfg != nil && strings.TrimSpace(cfg.Server.Branding.Title) != "" {
		appName = strings.TrimSpace(cfg.Server.Branding.Title)
	}
	onionAddress := ""
	now := time.Now().UTC()
	messageVars["app_name"] = appName
	messageVars["app_url"] = applicationURL(cfg)
	messageVars["fqdn"] = applicationFQDN(cfg)
	messageVars["onion_address"] = onionAddress
	messageVars["onion_url"] = ""
	if onionAddress != "" {
		messageVars["onion_url"] = "http://" + onionAddress
	}
	messageVars["i2p_address"] = ""
	messageVars["i2p_url"] = ""
	messageVars["notification_reply_to"] = ""
	if cfg != nil {
		messageVars["notification_reply_to"] = cfg.Notify.Email.ReplyTo
	}
	messageVars["timestamp"] = now.Format(time.RFC3339)
	messageVars["year"] = strconv.Itoa(now.Year())
	return messageVars
}

func setEmailNetworkAddress(emailMgr *email.EmailManager, network, address string) {
	if emailMgr == nil {
		return
	}
	address = strings.TrimSpace(address)
	url := ""
	if address != "" {
		url = "http://" + address
	}
	switch network {
	case "onion":
		emailMgr.SetTemplateGlobals(map[string]string{"onion_address": address, "onion_url": url})
	case "i2p":
		emailMgr.SetTemplateGlobals(map[string]string{"i2p_address": address, "i2p_url": url})
	}
}

func sendOperatorEmailWithTimeout(cfg *config.AppConfig, emailMgr *email.EmailManager, templateName string, vars map[string]string, timeout time.Duration) bool {
	result := make(chan bool, 1)
	go func() { result <- sendOperatorEmail(cfg, emailMgr, templateName, vars) }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case sent := <-result:
		return sent
	case <-timer.C:
		log.Printf("Warning: %s notification exceeded %s send timeout", templateName, timeout)
		return false
	}
}

// readUpdateNotifiedVersion returns the version the update_available event was
// last raised for, or "" when no notification has been sent yet. A missing or
// unreadable file always reads as "" so a lost state file re-notifies rather
// than silently swallowing the alert.
func readUpdateNotifiedVersion(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// writeUpdateNotifiedVersion records the version the operator was told about so
// the next scheduled run does not repeat the same notification.
func writeUpdateNotifiedVersion(path, version string) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		log.Printf("Warning: Failed to create update state directory: %v", err)
		return
	}
	if err := os.WriteFile(path, []byte(version+"\n"), 0o640); err != nil {
		log.Printf("Warning: Failed to record notified update version: %v", err)
	}
}

// criticalTaskEmails records scheduled tasks that already sent their own
// critical operator email for the execution that is about to fail. AI.md
// PART 17 suppresses scheduler_error when backup_failed or ssl_renewal_failed
// fires for the same execution, so the OnFailure hook consumes the marker
// instead of sending a second email.
var criticalTaskEmails sync.Map

var datasetUpdateFailureCounts = struct {
	sync.Mutex
	tasks map[string]int
}{tasks: make(map[string]int)}

func recordDatasetUpdateFailure(taskID string) bool {
	switch taskID {
	case "geoip_update", "blocklist_update", "cve_update":
	default:
		return true
	}
	datasetUpdateFailureCounts.Lock()
	defer datasetUpdateFailureCounts.Unlock()
	datasetUpdateFailureCounts.tasks[taskID]++
	return datasetUpdateFailureCounts.tasks[taskID] >= 3
}

func resetDatasetUpdateFailureCount(taskID string) {
	datasetUpdateFailureCounts.Lock()
	delete(datasetUpdateFailureCounts.tasks, taskID)
	datasetUpdateFailureCounts.Unlock()
}

type scheduledTaskEmailState struct {
	mu       sync.Mutex
	lastSent time.Time
}

var scheduledTaskEmailStates = struct {
	sync.Mutex
	tasks map[string]*scheduledTaskEmailState
}{tasks: make(map[string]*scheduledTaskEmailState)}

func scheduledTaskEmailStateFor(taskID string) *scheduledTaskEmailState {
	scheduledTaskEmailStates.Lock()
	defer scheduledTaskEmailStates.Unlock()
	state := scheduledTaskEmailStates.tasks[taskID]
	if state == nil {
		state = &scheduledTaskEmailState{}
		scheduledTaskEmailStates.tasks[taskID] = state
	}
	return state
}

func notifyScheduledTaskEmail(taskID string, send func() bool) bool {
	state := scheduledTaskEmailStateFor(taskID)
	state.mu.Lock()
	defer state.mu.Unlock()
	if !state.lastSent.IsZero() && time.Since(state.lastSent) < 24*time.Hour {
		return false
	}
	if !send() {
		return false
	}
	state.lastSent = time.Now()
	return true
}

func resetScheduledTaskEmail(taskID string) {
	state := scheduledTaskEmailStateFor(taskID)
	state.mu.Lock()
	state.lastSent = time.Time{}
	state.mu.Unlock()
}

// markCriticalTaskEmail flags taskID as having already notified the operator.
func markCriticalTaskEmail(taskID string) {
	criticalTaskEmails.Store(taskID, true)
}

func notifyCriticalTaskEmail(taskID string, send func() bool) bool {
	if !send() {
		return false
	}
	markCriticalTaskEmail(taskID)
	return true
}

// consumeCriticalTaskEmail reports whether taskID notified the operator during
// this execution and clears the marker so the next run starts clean.
func consumeCriticalTaskEmail(taskID string) bool {
	_, found := criticalTaskEmails.LoadAndDelete(taskID)
	return found
}

// listenAddress builds the bind address for net.Listen from the configured
// address and port. Wildcard addresses collapse to ":port" so a single
// listener accepts both IPv4 and IPv6 connections.
func listenAddress(address, port string) string {
	switch address {
	case "", "*", "::", "[::]", "0.0.0.0":
		return ":" + port
	}
	return net.JoinHostPort(address, port)
}

// generateOperatorToken generates a new operator token per AI.md PART 11.
// Format: adm_ prefix + 32 URL-safe random base62 chars.
func generateOperatorToken() (string, error) {
	return generateTokenWithPrefix("adm")
}

func generateTokenWithPrefix(prefix string) (string, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	const tokenLen = 32
	if strings.TrimSpace(prefix) == "" {
		return "", errors.New("token prefix is required")
	}
	b := make([]byte, tokenLen)
	if _, err := cryptorand.Read(b); err != nil {
		return "", fmt.Errorf("generating operator token: %w", err)
	}
	out := make([]byte, tokenLen)
	for i, v := range b {
		out[i] = alphabet[int(v)%len(alphabet)]
	}
	return prefix + "_" + string(out), nil
}

// generateEncryptionKey generates a new 32-byte AES-256-GCM at-rest encryption
// key per AI.md PART 11, base64-encoded for storage in security.encryption_key.
func generateEncryptionKey() (string, error) {
	const keyLen = 32
	b := make([]byte, keyLen)
	if _, err := cryptorand.Read(b); err != nil {
		return "", fmt.Errorf("generating encryption key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func persistUpdateCheckState(ctx context.Context, store *db.Store, channel, currentVersion, latestVersion string, available bool) error {
	if store == nil {
		return errors.New("update-check state database is unavailable")
	}
	return db.SaveUpdateCheckState(ctx, store, db.UpdateCheckState{
		Channel: channel, CurrentVersion: currentVersion, LatestVersion: latestVersion,
		Available: available, CheckedAt: time.Now().UTC(),
	})
}

func persistManualUpdateCheck(cfg *config.AppConfig, channel, currentVersion, latestVersion string, available bool) error {
	conn, err := openMaintenanceDB(cfg, paths.GetDirectories())
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	return persistUpdateCheckState(context.Background(), conn, channel, currentVersion, latestVersion, available)
}

type cliUpdateStatus struct {
	Status         string `json:"status"`
	LastSuccessful string `json:"last_successful,omitempty"`
	Channel        string `json:"channel,omitempty"`
	CurrentVersion string `json:"current_version,omitempty"`
	LatestVersion  string `json:"latest_version,omitempty"`
	CheckedAt      string `json:"checked_at,omitempty"`
	TaskStatus     string `json:"task_status,omitempty"`
	TaskFailure    string `json:"task_failure,omitempty"`
}

func persistedCLIUpdateStatus(cfg *config.AppConfig, dirs paths.Directories, version string, now time.Time) cliUpdateStatus {
	result := cliUpdateStatus{Status: "unknown"}
	if cfg == nil {
		return result
	}
	handle, err := db.ReadOnlyHandle(&cfg.Database, dirs.DB)
	if err != nil {
		return result
	}
	defer func() { _ = handle.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), simpleSelectTimeout)
	defer cancel()
	state, err := db.LoadUpdateCheckState(ctx, func(ctx context.Context, query string, args ...any) db.RowScanner {
		return handle.QueryRowContext(ctx, query, args...)
	})
	if err == nil {
		result.Channel = state.Channel
		result.CurrentVersion = state.CurrentVersion
		result.LatestVersion = state.LatestVersion
		result.CheckedAt = state.CheckedAt.UTC().Format(time.RFC3339)
		if now.Sub(state.CheckedAt) <= 48*time.Hour && now.Sub(state.CheckedAt) >= 0 && state.CurrentVersion == version {
			if state.Available {
				result.Status = "available"
			} else {
				result.Status = "current"
			}
			result.LastSuccessful = result.Status
		} else if state.Available {
			result.LastSuccessful = "available"
		} else {
			result.LastSuccessful = "current"
		}
	}
	var lastStatus, lastError sql.NullString
	if err := handle.QueryRowContext(ctx, `SELECT last_status, last_error FROM scheduler_tasks WHERE id = 'update_check'`).Scan(&lastStatus, &lastError); err == nil {
		result.TaskStatus = lastStatus.String
		if strings.EqualFold(lastStatus.String, "failed") {
			result.TaskFailure = lastError.String
		}
	}
	return result
}

func addUpdateStatusToReport(body []byte, cfg *config.AppConfig, dirs paths.Directories, version string) ([]byte, error) {
	var report map[string]json.RawMessage
	if err := json.Unmarshal(body, &report); err != nil {
		return nil, err
	}
	if report == nil {
		return nil, errors.New("health report is not a JSON object")
	}
	update, err := json.Marshal(persistedCLIUpdateStatus(cfg, dirs, version, time.Now().UTC()))
	if err != nil {
		return nil, err
	}
	report["update"] = update
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

func handleUpdateCommand(cmd string, cfg *config.AppConfig, dataDir, configDir, logsDir string) {
	args := flag.Args()
	branch := cfg.Update.Branch
	if branch == "" {
		branch = "stable"
	}
	if canonical, ok := updatechannel.Normalize(branch); ok {
		branch = canonical
	} else {
		branch = "stable"
	}

	ctx := context.Background()

	switch cmd {
	case "--help", "-h", "help":
		if err := writeUpdateHelp(activeOutputLanguage); err != nil {
			writeStdoutFailure(os.Stderr, err)
			os.Exit(exIoErr)
		}
	case "check":
		release, err := updater.CheckForUpdate(ctx, Version, branch, buildEpoch())
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(activeOutputLanguage, "cli.update_check_failed", "error", err.Error()))
			os.Exit(exGeneral)
		}
		latestVersion := Version
		available := release != nil
		if release != nil {
			latestVersion = strings.TrimPrefix(release.TagName, "v")
		}
		if err := persistManualUpdateCheck(cfg, branch, Version, latestVersion, available); err != nil {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(activeOutputLanguage, "cli.update_check_failed", "error", err.Error()))
			os.Exit(exIoErr)
		}
		fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.update_current_version", "version", Version))
		fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.update_branch_label", "branch", branch))
		if release == nil {
			fmt.Println(i18n.Translate(activeOutputLanguage, "cli.update_uptodate"))
			return
		}
		fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.update_latest_version", "version", latestVersion))
		fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.update_available", "url", release.HTMLURL))
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.update_install_hint"))
	case "yes":
		release, err := updater.CheckForUpdate(ctx, Version, branch, buildEpoch())
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(activeOutputLanguage, "cli.update_check_failed", "error", err.Error()))
			os.Exit(exGeneral)
		}
		if release == nil {
			fmt.Println(i18n.Translate(activeOutputLanguage, "cli.update_uptodate"))
			return
		}
		latestVersion := strings.TrimPrefix(release.TagName, "v")
		fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.update_progress", "current", Version, "latest", latestVersion))
		manager := svc.NewSystemServiceManager()
		windowsServiceUpdate := runtime.GOOS == "windows" && svc.IsInstalled()
		var updateErr error
		rollbackAuditAttempted := false
		if windowsServiceUpdate {
			updateErr = updater.DoUpdateWithServiceReporting(ctx, release, dataDir, Version, manager.Stop, manager.Start, func(rollback updater.UpdateRollback) error {
				rollbackAuditAttempted = true
				return reportWindowsUpdateRollbackAudit(logsDir, cfg, rollback)
			}, cfg.Cache.Dir)
		} else {
			updateErr = updater.DoUpdate(ctx, release, dataDir, Version, cfg.Cache.Dir)
		}
		if updateErr != nil {
			if windowsServiceUpdate {
				rollback, rollbackErr := updater.TakeUpdateRollback(dataDir)
				if rollbackErr != nil {
					log.Printf("Warning: could not read Windows update rollback result: %v", rollbackErr)
				} else if rollback != nil && rollback.RollbackFailed {
					if rollbackAuditAttempted {
						notifyManualWindowsUpdateRollback(cfg, configDir, logsDir, rollback)
					} else {
						reportManualWindowsUpdate(cfg, configDir, logsDir, nil, rollback)
					}
				}
			}
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(activeOutputLanguage, "cli.update_failed", "error", updateErr.Error()))
			os.Exit(exGeneral)
		}
		if windowsServiceUpdate {
			reportManualWindowsUpdate(cfg, configDir, logsDir, &updater.InstalledUpdate{
				PreviousVersion: Version,
				NewVersion:      latestVersion,
			}, nil)
			fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.update_success", "version", latestVersion))
			return
		}
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.update_restarting"))
		restart := updater.RestartServer
		managedService := svc.IsRunningAsService() || svc.IsInstalled()
		if managedService {
			restart = manager.Restart
		}
		restartErr := restart()
		userManagedService := runtime.GOOS != "windows" && managedService && svc.IsUserServiceManager()
		if userManagedService {
			if err := updater.SuperviseManualUpdate(dataDir, latestVersion, manager.Stop, manager.Start); err != nil {
				fmt.Fprintln(os.Stderr, i18n.TranslateFormat(activeOutputLanguage, "cli.update_failed", "error", err.Error()))
				os.Exit(exGeneral)
			}
		} else if restartErr != nil {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(activeOutputLanguage, "cli.update_restart_failed", "error", restartErr.Error()))
			os.Exit(exGeneral)
		}
		fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.update_success", "version", latestVersion))
	case "branch":
		if len(args) == 0 {
			fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.update_current_branch", "branch", branch))
			return
		}
		canonical, ok := updatechannel.Normalize(args[0])
		if !ok {
			printMaintenanceUsageError(
				i18n.TranslateFormat(activeOutputLanguage, "cli.update_invalid_branch", "branch", args[0]),
				i18n.Translate(activeOutputLanguage, "cli.update_valid_branches"),
			)
			os.Exit(exUsage)
		}
		if err := persistUpdateBranch(configDir, cfg, canonical); err != nil {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(activeOutputLanguage, "cli.update_failed", "error", err.Error()))
			os.Exit(exIoErr)
		}
		fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.update_branch_set", "branch", canonical))
	default:
		printMaintenanceUsageError(
			i18n.TranslateFormat(activeOutputLanguage, "cli.update_unknown_command", "command", cmd),
			i18n.Translate(activeOutputLanguage, "cli.update_available_commands"),
		)
		os.Exit(exUsage)
	}
}

func persistUpdateBranch(configDir string, cfg *config.AppConfig, branch string) error {
	if err := config.SetConfigValue(configDir, "update.branch", branch); err != nil {
		return err
	}
	if cfg != nil {
		cfg.Update.Branch = branch
	}
	return nil
}

func notifyManualWindowsUpdateRollback(cfg *config.AppConfig, configDir, logsDir string, rollback *updater.UpdateRollback) {
	if cfg == nil || rollback == nil || !cfg.Notify.Email.Events.UpdateFailed {
		return
	}
	logMgr, err := applog.NewManager(logsDir, buildLogConfig(cfg))
	if err != nil {
		log.Printf("Warning: could not open SMTP protocol log for update rollback notification: %v", err)
	}
	if logMgr != nil {
		defer logMgr.Close()
	}
	emailMgr, _ := configuredEmailManager(cfg, configDir, logMgr)
	notifyUpdateRollback(rollback, cfg, emailMgr)
}

// torNoServerError is the exact message AI.md PART 31.1 mandates when a
// mutating tor subcommand cannot reach a running server.
const torNoServerError = "Error: no running server detected — start the server first"

// torControlTimeout bounds a control request. Restart, regenerate, and apply
// all wait on a Tor bootstrap, which routinely takes tens of seconds.
const torControlTimeout = 120 * time.Second

// torVanityData mirrors tor.VanityStatus as it appears on the wire.
type torVanityData struct {
	State          string   `json:"state"`
	Prefix         string   `json:"prefix"`
	Workers        int      `json:"workers"`
	Attempts       uint64   `json:"attempts"`
	Rate           float64  `json:"rate"`
	ElapsedSeconds float64  `json:"elapsed_seconds"`
	Candidates     []string `json:"candidates"`
	LastError      string   `json:"last_error"`
}

// torControlData is the union of every payload the /server/tor/* endpoints
// produce; each endpoint fills only the fields that apply to it.
type torControlData struct {
	Running            bool          `json:"running"`
	PID                *int          `json:"pid"`
	Version            string        `json:"version"`
	OnionAddress       string        `json:"onion_address"`
	BootstrapPercent   int           `json:"bootstrap_percent"`
	CircuitEstablished bool          `json:"circuit_established"`
	Valid              bool          `json:"valid"`
	Errors             []torError    `json:"errors"`
	Restarted          bool          `json:"restarted"`
	PreviousAddress    string        `json:"previous_address"`
	State              string        `json:"state"`
	Prefix             string        `json:"prefix"`
	Workers            int           `json:"workers"`
	Stopped            bool          `json:"stopped"`
	Candidates         []string      `json:"candidates"`
	Vanity             torVanityData `json:"vanity"`
}

type torError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// torControlEnvelope is the canonical API envelope of AI.md PART 14 as the
// Tor control endpoints return it.
type torControlEnvelope struct {
	OK      bool           `json:"ok"`
	Data    torControlData `json:"data"`
	Error   string         `json:"error"`
	Message string         `json:"message"`
	Details map[string]any `json:"details"`
}

// failure renders the envelope's error for the terminal, preferring the
// specific reason the server put in details over the generic message.
func (e *torControlEnvelope) failure() string {
	if reason, ok := e.Details["reason"].(string); ok && reason != "" {
		return reason
	}
	if prefix, ok := e.Details["prefix"].(string); ok && prefix != "" {
		return "a vanity search is already running for prefix " + prefix
	}
	if candidates, ok := e.Details["candidates"].([]any); ok && len(candidates) > 0 {
		values := make([]string, 0, len(candidates))
		for _, candidate := range candidates {
			if value, ok := candidate.(string); ok {
				values = append(values, value)
			}
		}
		if len(values) > 0 {
			return "ambiguous candidate prefix; matches: " + strings.Join(values, ", ")
		}
	}
	if e.Message != "" {
		return e.Message
	}
	return e.Error
}

// torServerPort resolves the loopback port of the running server exactly as
// --status does: the configured bind port, defaulting to 8080.
func torServerPort(cfg *config.AppConfig) string {
	if cfg != nil && cfg.Server.Port != "" {
		httpPort, _ := parsePortSpec(cfg.Server.Port)
		return httpPort
	}
	return "8080"
}

// torServerRunning reports whether a live server is reachable on loopback.
// Detection reuses the --status mechanism: the PID file the server wrote plus
// a health probe on the configured bind port. A dead PID file is a fast
// negative on a host, but containers deliberately write no PID file
// (AI.md PART 8), so the health probe is what ultimately decides.
func torServerRunning(pidFile, port string) bool {
	if running, _, err := paths.CheckPIDFile(pidFile); err == nil && !running && !paths.IsRunningInContainer() {
		return false
	}
	return checkHealth(port) == nil
}

// torControlCall issues one request to an internal /server/tor/* endpoint on
// loopback and decodes the canonical envelope. body may be nil for GET.
func torControlCall(port, method, endpoint string, body map[string]interface{}) (*torControlEnvelope, error) {
	var payload io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		payload = bytes.NewReader(encoded)
	}
	scheme := "http"
	transport := &http.Transport{Proxy: nil}
	if localListenerUsesTLS(port) {
		scheme = "https"
		transport.TLSClientConfig = loopbackTLSConfig()
	}
	url := fmt.Sprintf("%s://127.0.0.1:%s%s", scheme, port, endpoint)
	req, err := http.NewRequest(method, url, payload)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", commonversion.ServerUserAgent())
	if activeOutputLanguage != "" {
		req.Header.Set("Accept-Language", activeOutputLanguage)
	}
	client := &http.Client{Timeout: torControlTimeout, Transport: transport}
	resp, err := httpretry.Do(context.Background(), client, req, 3, time.Second, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var env torControlEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("unexpected response from server (HTTP %d)", resp.StatusCode)
	}
	return &env, nil
}

// torControlRequire performs a control call for a subcommand that cannot work
// without a running server, exiting with the mandated message on failure.
func torControlRequire(port, method, endpoint string, body map[string]interface{}) *torControlEnvelope {
	env, err := torControlCall(port, method, endpoint, body)
	if err != nil {
		fmt.Fprintln(os.Stderr, torNoServerError)
		os.Exit(1)
	}
	if !env.OK {
		fmt.Fprintln(os.Stderr, localizedRuntimeError(env.failure()))
		os.Exit(exOsErr)
	}
	return env
}

// torRequireServer aborts with the mandated message when no server is running.
func torRequireServer(pidFile, port string) {
	if !torServerRunning(pidFile, port) {
		fmt.Fprintln(os.Stderr, torNoServerError)
		os.Exit(1)
	}
}

// printTorUsage prints the `ipgaze tor` help text.
func printTorUsage() {
	fmt.Println(i18n.Translate(activeOutputLanguage, "cli.tor_usage"))
}

func cliOperatorStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "running", "started", "active":
		return i18n.Translate(activeOutputLanguage, "cli.scheduler_status_running")
	case "disabled", "stopped", "inactive":
		return i18n.Translate(activeOutputLanguage, "common.disabled")
	case "starting":
		return i18n.Translate(activeOutputLanguage, "cli.i2p_starting")
	default:
		return status
	}
}

// printTorVanityStatus renders the vanity search section of `tor status`.
// Per AI.md PART 31.1 the section appears whenever a search is running or a
// candidate is waiting on disk.
func printTorVanityStatus(v torVanityData) {
	running := v.State == "running"
	if !running && len(v.Candidates) == 0 && v.LastError == "" {
		return
	}
	fmt.Println("")
	fmt.Println(i18n.Translate(activeOutputLanguage, "cli.vanity_title"))
	fmt.Printf("  %s:    %s\n", i18n.Translate(activeOutputLanguage, "nav.status"), v.State)
	if running {
		fmt.Printf("  %s:   %s\n", i18n.Translate(activeOutputLanguage, "cli.vanity_prefix"), v.Prefix)
		fmt.Printf("  %s:  %d\n", i18n.Translate(activeOutputLanguage, "cli.vanity_workers"), v.Workers)
		fmt.Printf("  %s: %d\n", i18n.Translate(activeOutputLanguage, "cli.vanity_attempts"), v.Attempts)
		fmt.Printf("  %s:     %.2f/sec\n", i18n.Translate(activeOutputLanguage, "cli.vanity_rate"), v.Rate)
		fmt.Printf("  %s:  %.0fs\n", i18n.Translate(activeOutputLanguage, "cli.vanity_elapsed"), v.ElapsedSeconds)
	}
	for _, addr := range v.Candidates {
		fmt.Printf("  %s:    %s\n", i18n.Translate(activeOutputLanguage, "cli.vanity_found"), addr)
	}
	if v.LastError != "" {
		fmt.Printf("  %s:    %s\n", i18n.Translate(activeOutputLanguage, "common.error"), v.LastError)
	}
}

// torStatusFromDisk renders `tor status` from on-disk state, the read-only
// fallback AI.md PART 31.1 permits when no server is running.
func torStatusFromDisk(torDirs torDirectoryPaths, logDir string) {
	fmt.Println(i18n.Translate(activeOutputLanguage, "cli.tor_header"))
	fmt.Printf("  %s:   %s\n", i18n.Translate(activeOutputLanguage, "nav.status"), i18n.Translate(activeOutputLanguage, "cli.tor_offline"))
	hostnameFile := filepath.Join(torDirs.site, "hostname")
	if data, err := os.ReadFile(hostnameFile); err == nil {
		fmt.Printf("  %s:  %s\n", i18n.Translate(activeOutputLanguage, "cli.address_label"), strings.TrimSpace(string(data)))
	} else {
		fmt.Printf("  %s:  %s\n", i18n.Translate(activeOutputLanguage, "cli.address_label"), i18n.Translate(activeOutputLanguage, "cli.not_generated"))
	}
	fmt.Printf("  %s:   %s\n", i18n.Translate(activeOutputLanguage, "cli.config_label"), filepath.Join(torDirs.config, "torrc"))
	fmt.Printf("  %s:     %s\n", i18n.Translate(activeOutputLanguage, "cli.data_label"), torDirs.data)
	fmt.Printf("  %s:      %s\n", i18n.Translate(activeOutputLanguage, "cli.log_label"), filepath.Join(logDir, "tor.log"))
}

// torValidateFromDisk validates the on-disk Tor configuration without a
// running server, the second read-only fallback of AI.md PART 31.1.
func torValidateFromDisk(torDirs torDirectoryPaths, cfg *config.AppConfig) {
	mgr := tor.NewTorManager(tor.TorServiceConfig{
		ConfigDir:       torDirs.configRoot,
		DataDir:         torDirs.dataRoot,
		ConfigTorDir:    torDirs.config,
		DataTorDir:      torDirs.data,
		SiteDirectory:   torDirs.site,
		VanityDirectory: torDirs.vanity,
		Binary:          cfg.Server.Tor.Binary,
	})
	fmt.Printf("%s (%s)\n", i18n.Translate(activeOutputLanguage, "cli.tor_configuration"), i18n.Translate(activeOutputLanguage, "cli.tor_offline"))
	fmt.Printf("  %s:   %s\n", i18n.Translate(activeOutputLanguage, "cli.config_label"), mgr.TorrcPath())
	fmt.Printf("  %s:     %s\n", i18n.Translate(activeOutputLanguage, "cli.site_label"), mgr.SiteDir())
	if err := mgr.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, i18n.TranslateFormat(activeOutputLanguage, "cli.result_invalid", "error", err.Error()))
		os.Exit(exOsErr)
	}
	fmt.Println(i18n.Translate(activeOutputLanguage, "cli.result_valid"))
}

// torVanityStartArgs parses `vanity start <prefix> [-w N | --workers N]`.
func torVanityStartArgs(args []string) (string, int) {
	prefix := ""
	workers := 0
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-w", "--workers":
			if i+1 >= len(args) {
				printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.tor_usage"))
				os.Exit(exUsage)
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 1 {
				printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.tor_usage"))
				os.Exit(exUsage)
			}
			workers = n
			i++
		default:
			if prefix != "" {
				printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.tor_usage"))
				os.Exit(exUsage)
			}
			prefix = args[i]
		}
	}
	if prefix == "" {
		printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.tor_usage"))
		os.Exit(exUsage)
	}
	return prefix, workers
}

// torVanityCall performs a vanity control call, exiting 1 on any failure as
// AI.md PART 31.1 mandates for a busy search, an unresolvable candidate, or a
// post-apply hostname mismatch.
func torVanityCall(port, endpoint string, body map[string]interface{}) *torControlEnvelope {
	env, err := torControlCall(port, http.MethodPost, endpoint, body)
	if err != nil {
		fmt.Fprintln(os.Stderr, torNoServerError)
		os.Exit(1)
	}
	if !env.OK {
		fmt.Fprintln(os.Stderr, localizedRuntimeError(env.failure()))
		os.Exit(1)
	}
	return env
}

// handleTorVanityCommand dispatches `ipgaze tor vanity <start|stop|apply>`.
func handleTorVanityCommand(args []string, pidFile, port string) {
	if len(args) == 0 {
		printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.tor_usage"))
		os.Exit(exUsage)
	}
	switch args[0] {
	case "start":
		prefix, workers := torVanityStartArgs(args[1:])
		torRequireServer(pidFile, port)
		body := map[string]interface{}{"prefix": prefix}
		if workers > 0 {
			body["workers"] = workers
		}
		env := torVanityCall(port, "/server/tor/vanity/start", body)
		fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.vanity_started", "prefix", prefix))
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.vanity_progress_hint"))
		fmt.Printf("  %s: %d\n", i18n.Translate(activeOutputLanguage, "cli.vanity_workers"), env.Data.Workers)
	case "stop":
		if len(args) != 1 {
			printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.tor_usage"))
			os.Exit(exUsage)
		}
		torRequireServer(pidFile, port)
		env := torVanityCall(port, "/server/tor/vanity/stop", nil)
		if env.Data.Stopped {
			fmt.Println(i18n.Translate(activeOutputLanguage, "cli.operation_cancelled"))
		} else {
			fmt.Println(i18n.Translate(activeOutputLanguage, "cli.vanity_not_running"))
		}
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.vanity_candidates_kept"))
	case "apply":
		if len(args) > 2 {
			printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.tor_usage"))
			os.Exit(exUsage)
		}
		address := ""
		if len(args) > 1 {
			address = args[1]
		}
		torRequireServer(pidFile, port)
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.tor_warning_replace"))
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.tor_links_broken"))
		fmt.Print(i18n.TranslateFormat(activeOutputLanguage, "cli.confirm_typed", "phrase", "yes"))
		var confirm string
		fmt.Scanln(&confirm) //nolint:errcheck
		if confirm != "yes" {
			fmt.Println(i18n.Translate(activeOutputLanguage, "cli.operation_cancelled"))
			return
		}
		env := torVanityCall(port, "/server/tor/vanity/apply",
			map[string]interface{}{"address": address, "confirm": true})
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.vanity_applied"))
		fmt.Printf("  %s: %s\n", i18n.Translate(activeOutputLanguage, "cli.address_label"), env.Data.OnionAddress)
	default:
		printMaintenanceUsageError(i18n.TranslateFormat(activeOutputLanguage, "cli.vanity_unknown", "command", args[0]))
		os.Exit(exUsage)
	}
}

// handleTorCommand dispatches `ipgaze tor <subcommand>` per AI.md PART 31.1.
// The running server owns the embedded Tor process, so every subcommand is a
// request to the server's INTERNAL loopback control channel rather than a
// direct manipulation of Tor's files or process.
func handleTorCommand(args []string, torDirs torDirectoryPaths, logDir, pidFile string, cfg *config.AppConfig) {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		printTorUsage()
		return
	}
	if !requireOperatorAuth(cfg, "Tor maintenance requires authorization. Enter operator token to confirm: ") {
		fmt.Fprintln(os.Stderr, i18n.Translate(activeOutputLanguage, "cli.scheduler_auth"))
		os.Exit(exNoPerm)
	}

	sub := args[0]
	subArgs := args[1:]
	port := torServerPort(cfg)

	switch sub {
	case "status":
		if len(subArgs) != 0 {
			printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.tor_usage"))
			os.Exit(exUsage)
		}
		if !torServerRunning(pidFile, port) {
			torStatusFromDisk(torDirs, logDir)
			return
		}
		env := torControlRequire(port, http.MethodGet, "/server/tor/status", nil)
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.tor_header"))
		pid := "-"
		if env.Data.PID != nil {
			pid = strconv.Itoa(*env.Data.PID)
		}
		address := env.Data.OnionAddress
		if address == "" {
			address = i18n.Translate(activeOutputLanguage, "cli.not_generated")
		}
		runningLabel := i18n.Translate(activeOutputLanguage, "common.disabled")
		if env.Data.Running {
			runningLabel = i18n.Translate(activeOutputLanguage, "common.enabled")
		}
		circuitLabel := i18n.Translate(activeOutputLanguage, "common.no")
		if env.Data.CircuitEstablished {
			circuitLabel = i18n.Translate(activeOutputLanguage, "common.yes")
		}
		fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.tor_status_details", "running", runningLabel, "version", env.Data.Version, "pid", pid, "address", address, "bootstrap", strconv.Itoa(env.Data.BootstrapPercent), "circuit", circuitLabel))
		printTorVanityStatus(env.Data.Vanity)

	case "validate":
		if len(subArgs) != 0 {
			printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.tor_usage"))
			os.Exit(exUsage)
		}
		if !torServerRunning(pidFile, port) {
			torValidateFromDisk(torDirs, cfg)
			return
		}
		env := torControlRequire(port, http.MethodPost, "/server/tor/validate", nil)
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.tor_configuration"))
		if !env.Data.Valid {
			fmt.Fprintln(os.Stderr, i18n.Translate(activeOutputLanguage, "cli.tor_configuration"))
			for _, item := range env.Data.Errors {
				fmt.Fprintf(os.Stderr, "  %s: %s\n", item.Field, item.Message)
			}
			os.Exit(exOsErr)
		}
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.tor_configuration"))
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.result_valid"))

	case "restart":
		if len(subArgs) != 0 {
			printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.tor_usage"))
			os.Exit(exUsage)
		}
		torRequireServer(pidFile, port)
		env := torControlRequire(port, http.MethodPost, "/server/tor/restart", nil)
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.tor_restart_success"))
		fmt.Printf("  %s:  %s\n", i18n.Translate(activeOutputLanguage, "cli.address_label"), env.Data.OnionAddress)

	case "regenerate":
		if len(subArgs) != 0 {
			printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.tor_usage"))
			os.Exit(exUsage)
		}
		torRequireServer(pidFile, port)
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.tor_warning_regenerate"))
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.tor_links_broken"))
		fmt.Print(i18n.TranslateFormat(activeOutputLanguage, "cli.confirm_typed", "phrase", "yes"))
		var confirm string
		fmt.Scanln(&confirm) //nolint:errcheck
		if confirm != "yes" {
			fmt.Println(i18n.Translate(activeOutputLanguage, "cli.operation_cancelled"))
			return
		}
		env := torControlRequire(port, http.MethodPost, "/server/tor/regenerate", map[string]interface{}{"confirm": true})
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.tor_regenerate_success"))
		fmt.Printf("  %s:  %s\n", i18n.Translate(activeOutputLanguage, "cli.address_label"), env.Data.OnionAddress)

	case "vanity":
		handleTorVanityCommand(subArgs, pidFile, port)

	case "import-keys":
		if len(subArgs) != 1 {
			printMaintenanceUsageError(i18n.Translate(activeOutputLanguage, "cli.tor_usage"))
			os.Exit(exUsage)
		}
		srcDir, err := filepath.Abs(subArgs[0])
		if err != nil {
			printMaintenanceUsageError(localizedRuntimeError(err.Error()))
			os.Exit(exUsage)
		}
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.tor_warning_replace"))
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.tor_links_broken"))
		if !requireTypedConfirmation("yes", "Type 'yes' to confirm: ") {
			fmt.Println(i18n.Translate(activeOutputLanguage, "cli.operation_cancelled"))
			return
		}
		torRequireServer(pidFile, port)
		env := torControlRequire(port, http.MethodPost, "/server/tor/import-keys",
			map[string]interface{}{"path": srcDir, "confirm": true})
		fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.tor_import_success", "path", srcDir))
		fmt.Printf("  %s:  %s\n", i18n.Translate(activeOutputLanguage, "cli.address_label"), env.Data.OnionAddress)

	default:
		printMaintenanceUsageError(
			i18n.TranslateFormat(activeOutputLanguage, "cli.unknown_command", "command", sub),
			i18n.Translate(activeOutputLanguage, "cli.tor_usage"),
		)
		os.Exit(exUsage)
	}
}

// handleI2PCommand dispatches `ipgaze i2p <subcommand>` per AI.md PART 31.2.
// Subcommands: status, restart, regenerate
func handleI2PCommand(args []string, configDir, dataDir, logDir string, cfg *config.AppConfig) {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.i2p_usage"))
		return
	}

	sub := args[0]

	mgr := i2p.NewI2PManager(i2p.I2PServiceConfig{
		ConfigDir:        configDir,
		DataDir:          dataDir,
		LogDir:           logDir,
		Enabled:          cfg.Server.I2P.Enabled,
		Binary:           cfg.Server.I2P.Binary,
		SAMAddress:       cfg.Server.I2P.SAMAddress,
		VirtualPort:      cfg.Server.I2P.VirtualPort,
		InboundLength:    cfg.Server.I2P.InboundLength,
		OutboundLength:   cfg.Server.I2P.OutboundLength,
		InboundQuantity:  cfg.Server.I2P.InboundQuantity,
		OutboundQuantity: cfg.Server.I2P.OutboundQuantity,
		SignatureType:    cfg.Server.I2P.SignatureType,
		BootstrapTimeout: cfg.Server.I2P.BootstrapTimeout,
	})

	switch sub {
	case "status":
		if !cfg.Server.I2P.Enabled {
			fmt.Println(i18n.Translate(activeOutputLanguage, "cli.i2p_disabled"))
			return
		}
		if !mgr.IsAvailable() {
			fmt.Println(i18n.Translate(activeOutputLanguage, "cli.i2p_no_provider"))
			return
		}
		info := mgr.GetInfo()
		address := info.Hostname
		if address == "" {
			address = i18n.Translate(activeOutputLanguage, "cli.not_generated")
		}
		fmt.Println(i18n.TranslateFormat(activeOutputLanguage, "cli.i2p_status_details", "status", cliOperatorStatus(info.Status), "provider", info.Provider, "address", address, "config", filepath.Join(configDir, "i2p"), "data", filepath.Join(dataDir, "i2p")))

	case "restart":
		if !mgr.IsAvailable() {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(activeOutputLanguage, "cli.i2p_provider_missing", "action", i18n.Translate(activeOutputLanguage, "cli.action_restart")))
			os.Exit(exOsErr)
		}
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.i2p_stopping"))
		_ = mgr.Stop()
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.i2p_starting"))
		if err := mgr.Start(); err != nil {
			fmt.Fprintln(os.Stderr, localizedRuntimeError(err.Error()))
			os.Exit(exOsErr)
		}
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.i2p_restart_success"))
		fmt.Printf("  %s: %s\n", i18n.Translate(activeOutputLanguage, "cli.address_label"), mgr.GetHostname())

	case "regenerate":
		if !mgr.IsAvailable() {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(activeOutputLanguage, "cli.i2p_provider_missing", "action", i18n.Translate(activeOutputLanguage, "cli.action_regenerate")))
			os.Exit(exOsErr)
		}
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.tor_warning_regenerate"))
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.tor_links_broken"))
		fmt.Print(i18n.TranslateFormat(activeOutputLanguage, "cli.confirm_typed", "phrase", "yes"))
		var confirm string
		if _, err := fmt.Scanln(&confirm); err != nil {
			fmt.Println(i18n.Translate(activeOutputLanguage, "cli.operation_cancelled"))
			return
		}
		if confirm != "yes" {
			fmt.Println(i18n.Translate(activeOutputLanguage, "cli.operation_cancelled"))
			return
		}
		hostname, err := mgr.RegenerateAddress()
		if err != nil {
			fmt.Fprintln(os.Stderr, localizedRuntimeError(err.Error()))
			os.Exit(exIoErr)
		}
		fmt.Println(i18n.Translate(activeOutputLanguage, "cli.i2p_regenerate_success"))
		fmt.Printf("  %s: %s\n", i18n.Translate(activeOutputLanguage, "cli.address_label"), hostname)

	default:
		printMaintenanceUsageError(
			i18n.TranslateFormat(activeOutputLanguage, "cli.unknown_command", "command", sub),
			i18n.Translate(activeOutputLanguage, "cli.i2p_usage"),
		)
		os.Exit(exUsage)
	}
}
