package run

import (
	"context"
	"errors"
	"fmt"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/paths"
	"github.com/apimgr/ipgaze/src/ssl"
	"github.com/apimgr/ipgaze/src/svcmgr"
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
}

func prepareDeferredStartup(_ context.Context, runtimeCfg *Config) (prepared *startupState, startupErr error) {
	state := &startupState{prebound: make(map[string]net.Listener), serviceUID: -1, serviceGID: -1}
	defer func() {
		if startupErr != nil {
			state.close()
		}
	}()
	dirs, err := prepareStartupDirectories(configuredDirectories)
	if err != nil {
		return nil, &ExitCodeError{Code: exConfig, Err: err}
	}
	state.dirs = dirs
	state.configPath = filepath.Join(dirs.Config, "server.yml")
	state.stopUpdateWatchdog = func() {}
	state.systemMode = isElevated()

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
	if err := svcmgr.NewSystemServiceManager().RefreshInstalledDefinition(dirs); err != nil {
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
		log.Printf("Warning: could not read early server.pid setting: %v", peekErr)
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

	appConfig, err := config.LoadConfigFromFileWithOverridesAndBackupDefault(state.configPath, dirs.Data, shadowedConfigPaths()...)
	if err != nil {
		if !config.IsRecoverableConfigParseError(err) {
			state.close()
			return nil, fmt.Errorf("load configuration: %w", err)
		}
		log.Printf("Warning: ignoring unparseable config %s and using defaults: %v", state.configPath, err)
		appConfig = config.DefaultConfig()
		appConfig.Backup.Dir = dirs.Backup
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
			if name == "DNSUPDATE_NAMESERVER" && strings.TrimSpace(appConfig.Server.SSL.LetsEncrypt.DNSCredentials.Values[name]) != "" {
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
}

func (state *startupState) listenerForAddress(address string) net.Listener {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil
	}
	return state.prebound[port]
}
