package svcmgr

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/terminal"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/paths"
	"github.com/apimgr/ipgaze/src/serviceaccount"
)

const (
	appName = "ipgaze"
	orgName = "apimgr"
)

// ErrServiceNotInstalled reports that no service definition is installed.
var ErrServiceNotInstalled = errors.New("no service is installed")

// ErrServiceReloadOutput reports that a reload notice could not be written.
var ErrServiceReloadOutput = errors.New("write service reload notice")

func windowsServiceBinaryPath(path string) string { return `"` + path + `"` }

// ServiceType represents the type of service manager.
type ServiceType int

const (
	ServiceUnknown ServiceType = iota
	ServiceSystemd
	ServiceOpenRC
	ServiceSysVinit
	ServiceRunit
	ServiceS6
	ServiceLaunchd
	ServiceWindows
	ServiceBSDRC
	ServiceContainer
)

// SystemServiceManager provides operating-system service management operations.
type SystemServiceManager struct {
	language string
}

// NewSystemServiceManager returns a ready-to-use system service manager.
func NewSystemServiceManager() *SystemServiceManager { return &SystemServiceManager{} }

// SetOutputLanguage selects the locale used by service-manager CLI output.
func (s *SystemServiceManager) SetOutputLanguage(language string) { s.language = language }

func serviceText(language, key string, values ...string) string {
	return i18n.TranslateFormat(language, key, values...)
}

// StartCommand reports the command an operator can use to start this service.
func StartCommand() string {
	switch DetectServiceManager() {
	case ServiceSystemd:
		if shouldUseUserSystemd() {
			return "systemctl --user start ipgaze"
		}
		return "systemctl start ipgaze"
	case ServiceOpenRC:
		return "rc-service ipgaze start"
	case ServiceSysVinit, ServiceBSDRC:
		return "service ipgaze start"
	case ServiceRunit:
		return fmt.Sprintf("sv up %s", shellQuote(runitServiceLinkPath()))
	case ServiceS6:
		return fmt.Sprintf("s6-svc -u %s", shellQuote(filepath.Join(s6ScanDirectory(), appName)))
	case ServiceLaunchd:
		if shouldUseUserLaunchAgent() {
			return "launchctl kickstart -k gui/$(id -u)/org.apimgr.ipgaze"
		}
		return "launchctl kickstart -k system/org.apimgr.ipgaze"
	case ServiceWindows:
		return "sc start ipgaze"
	case ServiceContainer:
		return "docker compose up -d"
	default:
		return "ipgaze"
	}
}

type linuxServiceSignals struct {
	invocationID    string
	rcServiceName   string
	runitServiceDir string
	s6Logging       string
	pid1Comm        string
	systemdRuntime  bool
	openrcRuntime   bool
	openrcRun       bool
	runitDirectory  bool
	svAvailable     bool
	s6SvcAvailable  bool
	s6Supervisor    bool
	initDirectory   bool
	updateRC        bool
	chkconfig       bool
	rcSubr          bool
	container       bool
}

func detectLinuxServiceManager(signals linuxServiceSignals) ServiceType {
	if signals.invocationID != "" || signals.systemdRuntime {
		return ServiceSystemd
	}
	if signals.rcServiceName != "" || (signals.openrcRuntime && (signals.pid1Comm == "openrc-init" || signals.pid1Comm == "init")) {
		return ServiceOpenRC
	}
	if signals.runitServiceDir != "" {
		return ServiceRunit
	}
	if signals.s6Logging != "" && signals.s6SvcAvailable && signals.s6Supervisor {
		return ServiceS6
	}
	if signals.container {
		return ServiceContainer
	}
	if signals.openrcRun && signals.openrcRuntime {
		return ServiceOpenRC
	}
	if signals.runitDirectory || signals.svAvailable {
		return ServiceRunit
	}
	if signals.s6SvcAvailable && signals.s6Supervisor {
		return ServiceS6
	}
	if signals.initDirectory && (signals.updateRC || signals.chkconfig) {
		return ServiceSysVinit
	}
	if signals.rcSubr {
		return ServiceBSDRC
	}
	return ServiceUnknown
}

// DetectServiceManager detects the active init before classifying system containers as application containers.
func DetectServiceManager() ServiceType {
	ppid := os.Getppid()
	switch runtime.GOOS {
	case "linux":
		pid1Comm := processComm(1)
		signals := linuxServiceSignals{
			invocationID:    os.Getenv("INVOCATION_ID"),
			rcServiceName:   os.Getenv("RC_SVCNAME"),
			runitServiceDir: os.Getenv("SVDIR"),
			s6Logging:       os.Getenv("S6_LOGGING"),
			pid1Comm:        pid1Comm,
			systemdRuntime:  isStatOK("/run/systemd/system"),
			openrcRuntime:   isStatOK("/run/openrc"),
			openrcRun:       isStatOK("/sbin/openrc-run"),
			runitDirectory:  isStatOK("/etc/runit"),
			initDirectory:   isStatOK("/etc/init.d"),
			updateRC:        commandAvailable("update-rc.d"),
			chkconfig:       commandAvailable("chkconfig"),
			rcSubr:          isStatOK("/etc/rc.subr"),
			container:       paths.IsRunningInContainer(),
		}
		_, err := exec.LookPath("sv")
		signals.svAvailable = err == nil
		_, err = exec.LookPath("s6-svc")
		signals.s6SvcAvailable = err == nil
		signals.s6Supervisor = processNameRunning("s6-svscan")
		return detectLinuxServiceManager(signals)

	case "darwin":
		// launchd: macOS with PPID=1
		if ppid == 1 {
			return ServiceLaunchd
		}
		return ServiceLaunchd

	case "windows":
		return ServiceWindows

	case "freebsd", "openbsd", "netbsd":
		// rc.d: check for rc.subr
		if _, err := os.Stat("/etc/rc.subr"); err == nil {
			return ServiceBSDRC
		}
		return ServiceBSDRC

	default:
		return ServiceUnknown
	}
}

func commandAvailable(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func processComm(pid int) string {
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func processNameRunning(name string) bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		if processCommPath(filepath.Join("/proc", entry.Name(), "comm")) == name {
			return true
		}
	}
	return false
}

func processCommPath(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// IsUserServiceManager reports whether this process is running under a
// per-user systemd unit or LaunchAgent rather than a system-wide service.
func IsUserServiceManager() bool {
	return shouldUseUserSystemd() || shouldUseUserLaunchAgent()
}

// isStatOK returns true if the path exists.
func isStatOK(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func resolvedServiceDirectories(resolved []paths.Directories) paths.Directories {
	if len(resolved) > 0 {
		return resolved[0]
	}
	return paths.GetDirectories()
}

// InstallSystemService installs, enables, and starts the system service.
func (s *SystemServiceManager) InstallSystemService() error {
	return s.InstallSystemServiceWithDirectories(paths.GetDirectories())
}

// InstallSystemServiceWithDirectories installs and starts the service using resolved application paths.
func (s *SystemServiceManager) InstallSystemServiceWithDirectories(dirs paths.Directories) error {
	serviceType := DetectServiceManager()

	switch serviceType {
	case ServiceSystemd:
		if shouldUseUserSystemd() {
			return installSystemdUser(s.language, dirs)
		}
		return installSystemd(dirs, s.language)
	case ServiceOpenRC:
		return installOpenRC(s.language, dirs)
	case ServiceSysVinit:
		return installSysVinit(s.language)
	case ServiceRunit:
		return installRunit(s.language, dirs)
	case ServiceLaunchd:
		if shouldUseUserLaunchAgent() {
			return installLaunchAgent(s.language, dirs)
		}
		return installLaunchd(s.language)
	case ServiceS6:
		return installS6(s.language, dirs)
	case ServiceWindows:
		if !isWindowsProcessElevated() {
			return installWindowsUserTask(s.language, dirs)
		}
		return installWindows(s.language, dirs)
	case ServiceBSDRC:
		return installBSDRC(s.language)
	default:
		return fmt.Errorf("unsupported service manager")
	}
}

// RefreshSystemServiceDefinition updates an installed service definition without
// restarting its running process.
func (s *SystemServiceManager) RefreshSystemServiceDefinition(directories ...paths.Directories) error {
	dirs := paths.GetDirectories()
	if len(directories) > 0 {
		dirs = directories[0]
	}
	switch DetectServiceManager() {
	case ServiceS6:
		return refreshS6Definition(dirs)
	case ServiceOpenRC:
		return refreshScriptDefinition(fmt.Sprintf("/etc/init.d/%s", appName), openRCInitScriptContent(GetBinaryPath(), dirs))
	case ServiceSysVinit:
		return refreshSysVinitDefinitionAt(sysVInitScriptPath(), GetBinaryPath())
	case ServiceBSDRC:
		return refreshScriptDefinition(bsdRCPath(), bsdRCContent(GetBinaryPath()))
	case ServiceRunit:
		return refreshRunitDefinitionAt(runitServiceDir(), GetBinaryPath(), dirs.Logs)
	case ServiceWindows:
		return refreshWindowsDefinition()
	case ServiceSystemd:
	default:
		return nil
	}
	var path, content string
	var reloadArgs []string
	if shouldUseUserSystemd() {
		path = systemdUserUnitPath()
		if path == "" {
			return fmt.Errorf("cannot determine the current user's systemd unit path")
		}
		binaryPath, err := currentBinaryPath()
		if err != nil {
			return err
		}
		content = systemdUserUnitContent(binaryPath, dirs)
		reloadArgs = []string{"--user", "daemon-reload"}
	} else {
		path = filepath.Join("/etc/systemd/system", appName+".service")
		content = systemdSystemUnitContent(GetBinaryPath(), dirs)
		reloadArgs = []string{"daemon-reload"}
	}
	changed, err := writeDefinitionIfDifferent(path, content)
	if err != nil || !changed {
		return err
	}
	if err := exec.Command("systemctl", reloadArgs...).Run(); err != nil {
		return fmt.Errorf("reload systemd configuration: %w", err)
	}
	return nil
}

func writeDefinitionIfDifferent(path, content string) (bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect service definition %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, fmt.Errorf("service definition %s is not a regular file", path)
	}
	current, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("read service definition %s: %w", path, err)
	}
	if string(current) == content {
		return false, nil
	}
	if err := os.WriteFile(path, []byte(content), info.Mode().Perm()); err != nil {
		return false, fmt.Errorf("refresh service definition %s: %w", path, err)
	}
	return true, nil
}

func refreshScriptDefinition(path, content string) error {
	// SysVinit, OpenRC, and BSD rc read scripts for each service action and have
	// no separate definition cache; invoking an action here could interrupt service.
	if _, err := writeDefinitionIfDifferent(path, content); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect OpenRC service definition %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("OpenRC service definition %s is not a regular file", path)
	}
	if info.Mode().Perm() != 0o755 {
		if err := os.Chmod(path, 0o755); err != nil {
			return fmt.Errorf("set OpenRC service definition mode %s: %w", path, err)
		}
	}
	return nil
}

func sysVInitScriptPath() string { return filepath.Join("/etc/init.d", appName) }

func refreshSysVinitDefinitionAt(path, binaryPath string) error {
	return refreshScriptDefinition(path, sysVInitRefreshContent(binaryPath))
}

func sysVInitRefreshContent(binaryPath string) string {
	return fmt.Sprintf(`#!/bin/sh
### BEGIN INIT INFO
# Provides:          %s
# Required-Start:    $network $remote_fs $syslog
# Required-Stop:     $network $remote_fs $syslog
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: %s
# Description:       %s daemon
### END INIT INFO

NAME=%s
DAEMON=%s
DAEMON_USER=%s
PIDFILE=/var/run/%s-%s.pid
LOGFILE=/var/log/%s/%s/server.log

case "$1" in
    start)
        echo "Starting $NAME..."
        mkdir -p $(dirname $LOGFILE)
        chown -R $DAEMON_USER:$DAEMON_USER $(dirname $LOGFILE)
        start-stop-daemon --start --quiet --background --make-pidfile \\
            --pidfile $PIDFILE --exec $DAEMON \\
            --no-close >> $LOGFILE 2>&1
        ;;
    stop)
        echo "Stopping $NAME..."
        start-stop-daemon --stop --quiet --pidfile $PIDFILE --retry 30
        rm -f $PIDFILE
        ;;
    restart)
        $0 stop
        sleep 1
        $0 start
        ;;
    status)
        if [ -f $PIDFILE ] && kill -0 $(cat $PIDFILE) 2>/dev/null; then
            echo "$NAME is running (pid $(cat $PIDFILE))"
            exit 0
        else
            echo "$NAME is stopped"
            exit 3
        fi
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status}" >&2
        exit 2
        ;;
esac
exit 0
`, appName, appName, appName, appName, binaryPath, appName,
		orgName, appName, orgName, appName)
}

func runitServiceDir() string { return filepath.Join("/etc/sv", appName) }

func runitRunScript(binaryPath string) string {
	return "#!/bin/sh\nexec " + shellQuote(binaryPath) + " 2>&1\n"
}

func runitLogRunScript(logDir string) string {
	return "#!/bin/sh\nexec svlogd -tt " + shellQuote(logDir) + "\n"
}

func refreshRunitDefinitionAt(serviceDir, binaryPath, logDir string) error {
	info, err := os.Lstat(serviceDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect runit service definition: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("runit service definition %s is not a directory", serviceDir)
	}
	logServiceDir := filepath.Join(serviceDir, "log")
	if err := ensureS6Directory(logServiceDir); err != nil {
		return fmt.Errorf("inspect runit log definition: %w", err)
	}
	for _, file := range []struct {
		path    string
		content string
	}{{filepath.Join(serviceDir, "run"), runitRunScript(binaryPath)},
		{filepath.Join(logServiceDir, "run"), runitLogRunScript(logDir)}} {
		if _, err := writeServiceDefinitionFile(file.path, file.content, 0o755); err != nil {
			return err
		}
	}
	return nil
}

func bsdRCPath() string { return filepath.Join("/usr/local/etc/rc.d", appName) }

func bsdRCContent(binaryPath string) string {
	return fmt.Sprintf(`#!/bin/sh

# PROVIDE: %s
# REQUIRE: NETWORKING
# KEYWORD: shutdown

. /etc/rc.subr

name="%s"
rcvar="%s_enable"
pidfile="/var/run/%s-%s.pid"
command="/usr/sbin/daemon"
command_args="-P ${pidfile} -r -f %s"
start_precmd="%s_prestart"

%s_prestart()
{
    install -d -m 0755 /var/run/%s/%s /var/log/%s/%s
}

load_rc_config $name
run_rc_command "$1"
`, appName, appName, appName, orgName, appName, binaryPath, appName,
		appName, orgName, appName, orgName, appName)
}

// UninstallSystemService stops and removes the service and its application data.
// Confirmation is always required before proceeding.
func (s *SystemServiceManager) UninstallSystemService() error {
	return s.UninstallSystemServiceWithDirectories(paths.GetDirectories())
}

// UninstallSystemServiceWithDirectories removes the service and paths resolved for the
// current command invocation.
func (s *SystemServiceManager) UninstallSystemServiceWithDirectories(dirs paths.Directories) error {
	serviceType := DetectServiceManager()

	confirmed, err := terminal.PromptBoolean(
		bufio.NewReader(os.Stdin), os.Stdout,
		i18n.Translate(s.language, "cli.service_uninstall_confirm"),
		i18n.Translate(s.language, "errors.invalid_format"), config.ParseBool,
	)
	if err != nil {
		return fmt.Errorf("failed to read confirmation: %w", err)
	}
	if !confirmed {
		fmt.Println(i18n.Translate(s.language, "cli.service_operation_aborted"))
		return nil
	}
	status, err := s.GetSystemServiceStatusDetails()
	if err != nil {
		return fmt.Errorf("inspect service before uninstall: %w", err)
	}
	stop := s.StopSystemService
	if serviceType == ServiceLaunchd && !shouldUseUserLaunchAgent() {
		stop = func() error { return nil }
	}
	if err := prepareServiceUninstall(status, stop, s.DisableSystemService); err != nil {
		return fmt.Errorf("prepare service uninstall: %w", err)
	}

	switch serviceType {
	case ServiceSystemd:
		if shouldUseUserSystemd() {
			return uninstallSystemdUser(dirs, s.language)
		}
		return uninstallSystemd(dirs, s.language)
	case ServiceOpenRC:
		return uninstallOpenRC(dirs, s.language)
	case ServiceSysVinit:
		return uninstallSysVinit(dirs, s.language)
	case ServiceRunit:
		return uninstallRunit(dirs, s.language)
	case ServiceLaunchd:
		if shouldUseUserLaunchAgent() {
			return uninstallLaunchAgent(dirs, s.language)
		}
		return uninstallLaunchd(dirs, s.language)
	case ServiceS6:
		return uninstallS6(dirs, s.language)
	case ServiceWindows:
		return uninstallWindows(dirs, s.language)
	case ServiceBSDRC:
		return uninstallBSDRC(dirs, s.language)
	default:
		return fmt.Errorf("unsupported service manager")
	}
}

// DisableSystemService stops and disables the service, keeping all data and config.
func (s *SystemServiceManager) DisableSystemService() error {
	status, err := s.GetSystemServiceStatusDetails()
	if err != nil {
		return fmt.Errorf("inspect service before disable: %w", err)
	}
	serviceType := DetectServiceManager()
	if (serviceType != ServiceLaunchd && serviceType != ServiceRunit && serviceType != ServiceS6) ||
		(serviceType == ServiceLaunchd && shouldUseUserLaunchAgent()) {
		if err := stopRunningService(status, s.StopSystemService); err != nil {
			return fmt.Errorf("stop service before disable: %w", err)
		}
	}

	switch serviceType {
	case ServiceSystemd:
		if shouldUseUserSystemd() {
			return exec.Command("systemctl", "--user", "disable", appName).Run()
		}
		return exec.Command("systemctl", "disable", appName).Run()
	case ServiceOpenRC:
		return exec.Command("rc-update", "del", appName, "default").Run()
	case ServiceSysVinit:
		// Debian-style first; fall back to RHEL-style
		if err := exec.Command("update-rc.d", appName, "disable").Run(); err != nil {
			return exec.Command("chkconfig", appName, "off").Run()
		}
		return nil
	case ServiceRunit:
		return disableRunitService(runitServiceLinkPath(), func(args ...string) error {
			return exec.Command("sv", args...).Run()
		})
	case ServiceS6:
		return disableS6()
	case ServiceLaunchd:
		if !status.Installed {
			return ErrServiceNotInstalled
		}
		if shouldUseUserLaunchAgent() {
			return disableLaunchAgent()
		}
		if shouldUnloadLaunchd(status) {
			if err := exec.Command("launchctl", "unload", launchdPlistPath()).Run(); err != nil {
				return err
			}
		}
		return exec.Command("launchctl", "disable", "system/"+launchdLabel()).Run()
	case ServiceWindows:
		return disableWindowsService()
	case ServiceBSDRC:
		return exec.Command("sysrc", appName+"_enable=NO").Run()
	default:
		return fmt.Errorf("unsupported service manager")
	}
}

// StartSystemService starts the service through its detected service manager.
func (s *SystemServiceManager) StartSystemService() error {
	serviceType := DetectServiceManager()

	switch serviceType {
	case ServiceSystemd:
		if shouldUseUserSystemd() {
			return exec.Command("systemctl", "--user", "start", appName).Run()
		}
		return exec.Command("systemctl", "start", appName).Run()
	case ServiceOpenRC:
		return exec.Command("rc-service", appName, "start").Run()
	case ServiceSysVinit:
		return exec.Command("service", appName, "start").Run()
	case ServiceRunit:
		return exec.Command("sv", "up", runitServiceLinkPath()).Run()
	case ServiceS6:
		return exec.Command("s6-svc", "-u", filepath.Join(s6ScanDirectory(), appName)).Run()
	case ServiceLaunchd:
		if shouldUseUserLaunchAgent() {
			return startLaunchAgent()
		}
		return exec.Command("launchctl", "load", launchdPlistPath()).Run()
	case ServiceWindows:
		return startWindowsService()
	case ServiceBSDRC:
		return exec.Command("service", appName, "start").Run()
	default:
		return fmt.Errorf("unsupported service manager")
	}
}

// StopSystemService stops the service through its detected service manager.
func (s *SystemServiceManager) StopSystemService() error {
	serviceType := DetectServiceManager()

	switch serviceType {
	case ServiceSystemd:
		if shouldUseUserSystemd() {
			return exec.Command("systemctl", "--user", "stop", appName).Run()
		}
		return exec.Command("systemctl", "stop", appName).Run()
	case ServiceOpenRC:
		return exec.Command("rc-service", appName, "stop").Run()
	case ServiceSysVinit:
		return exec.Command("service", appName, "stop").Run()
	case ServiceRunit:
		return exec.Command("sv", "down", runitServiceLinkPath()).Run()
	case ServiceS6:
		return exec.Command("s6-svc", "-d", filepath.Join(s6ScanDirectory(), appName)).Run()
	case ServiceLaunchd:
		if shouldUseUserLaunchAgent() {
			return stopLaunchAgent()
		}
		return exec.Command("launchctl", "unload", launchdPlistPath()).Run()
	case ServiceWindows:
		return stopWindowsService()
	case ServiceBSDRC:
		return exec.Command("service", appName, "stop").Run()
	default:
		return fmt.Errorf("unsupported service manager")
	}
}

// RestartSystemService restarts the service.
func (s *SystemServiceManager) RestartSystemService() error {
	serviceType := DetectServiceManager()

	switch serviceType {
	case ServiceSystemd:
		if shouldUseUserSystemd() {
			return exec.Command("systemctl", "--user", "restart", appName).Run()
		}
		return exec.Command("systemctl", "restart", appName).Run()
	case ServiceOpenRC:
		return exec.Command("rc-service", appName, "restart").Run()
	case ServiceSysVinit:
		return exec.Command("service", appName, "restart").Run()
	case ServiceRunit:
		return exec.Command("sv", "restart", runitServiceLinkPath()).Run()
	case ServiceS6:
		return exec.Command("s6-svc", "-r", filepath.Join(s6ScanDirectory(), appName)).Run()
	case ServiceLaunchd:
		if shouldUseUserLaunchAgent() {
			return restartLaunchAgent()
		}
		return restartLaunchd(s.StopSystemService, s.StartSystemService)
	case ServiceWindows:
		return restartWindowsService()
	case ServiceBSDRC:
		return exec.Command("service", appName, "restart").Run()
	default:
		return fmt.Errorf("unsupported service manager")
	}
}

// ReloadSystemService reloads service configuration without a full restart.
func (s *SystemServiceManager) ReloadSystemService() error {
	serviceType := DetectServiceManager()
	installed := serviceInstalledFor(serviceType, isStatOK, func() bool {
		return runtime.GOOS == "windows" && exec.Command("sc.exe", "query", appName).Run() == nil
	})
	return reloadService(serviceType, shouldUseUserSystemd(), installed, s.language,
		func(command string, args ...string) error {
			return exec.Command(command, args...).Run()
		}, func(key string) error {
			_, err := fmt.Fprintln(os.Stdout, serviceText(s.language, key))
			if err != nil {
				return errors.Join(ErrServiceReloadOutput, err)
			}
			return nil
		})
}

func reloadService(serviceType ServiceType, userSystemd, installed bool, language string, runCommand func(string, ...string) error, writeNotice func(string) error) error {
	if !installed {
		return ErrServiceNotInstalled
	}
	switch serviceType {
	case ServiceSystemd:
		if userSystemd {
			return runCommand("systemctl", "--user", "daemon-reload")
		}
		return runCommand("systemctl", "daemon-reload")
	case ServiceOpenRC, ServiceSysVinit, ServiceRunit, ServiceS6, ServiceBSDRC:
		return writeNotice("cli.service_reload_noop")
	case ServiceLaunchd:
		return writeNotice("cli.service_reload_launchd")
	case ServiceWindows:
		return writeNotice("cli.service_reload_windows")
	default:
		return fmt.Errorf("unsupported service manager")
	}
}

// IsInstalled reports whether this project has a definition in the detected
// service manager.
func IsInstalled() bool {
	return serviceInstalledFor(DetectServiceManager(), isStatOK, func() bool {
		return runtime.GOOS == "windows" && exec.Command("sc.exe", "query", appName).Run() == nil
	})
}

// IsCurrentUserServiceInstalled reports whether the current unprivileged user
// owns an installed service definition that can be removed without elevation.
func IsCurrentUserServiceInstalled() bool {
	switch DetectServiceManager() {
	case ServiceSystemd:
		return shouldUseUserSystemd() && isStatOK(systemdUserUnitPath())
	case ServiceLaunchd:
		return shouldUseUserLaunchAgent() && isStatOK(launchAgentPlistPath())
	case ServiceWindows:
		return !isWindowsProcessElevated() && !windowsSystemServiceInstalled() && windowsUserTaskInstalled()
	default:
		return false
	}
}

func serviceInstalledFor(serviceType ServiceType, pathExists func(string) bool, windowsQuery func() bool) bool {
	var path string
	switch serviceType {
	case ServiceSystemd:
		if shouldUseUserSystemd() {
			path = systemdUserUnitPath()
		} else {
			path = fmt.Sprintf("/etc/systemd/system/%s.service", appName)
		}
	case ServiceOpenRC, ServiceSysVinit:
		path = filepath.Join("/etc/init.d", appName)
	case ServiceRunit:
		path = filepath.Join("/etc/sv", appName)
	case ServiceS6:
		path = s6ServiceDir()
	case ServiceLaunchd:
		if shouldUseUserLaunchAgent() {
			path = launchAgentPlistPath()
		} else {
			path = launchdPlistPath()
		}
	case ServiceWindows:
		return windowsQuery() || windowsUserTaskInstalled()
	case ServiceBSDRC:
		path = filepath.Join("/usr/local/etc/rc.d", appName)
	default:
		return false
	}
	return path != "" && pathExists(path)
}

// SystemServiceStatusInfo reports current service state without formatting it for a CLI.
type SystemServiceStatusInfo struct {
	Available bool
	Installed bool
	Loaded    bool
	State     string
	AutoStart string
	PID       string
}

// GetSystemServiceStatusDetails reads current service state for localized CLI output.
func (s *SystemServiceManager) GetSystemServiceStatusDetails() (SystemServiceStatusInfo, error) {
	serviceType := DetectServiceManager()

	var installed bool
	var loaded bool
	state := "stopped"
	autostart := "disabled"
	pid := ""

	switch serviceType {
	case ServiceSystemd:
		userMode := shouldUseUserSystemd()
		unitPath := fmt.Sprintf("/etc/systemd/system/%s.service", appName)
		prefix := []string(nil)
		if userMode {
			unitPath = systemdUserUnitPath()
			prefix = []string{"--user"}
		}
		installed = isStatOK(unitPath)
		if !installed {
			break
		}
		activeArgs := append(append([]string(nil), prefix...), "is-active", appName)
		active, err := serviceStatusQuery(activeArgs, "inactive")
		if err != nil {
			return SystemServiceStatusInfo{}, err
		}
		if strings.TrimSpace(string(active)) == "active" {
			state = "running"
		}
		enabledArgs := append(append([]string(nil), prefix...), "is-enabled", appName)
		enabled, err := serviceStatusQuery(enabledArgs, "disabled")
		if err != nil {
			return SystemServiceStatusInfo{}, err
		}
		if strings.TrimSpace(string(enabled)) == "enabled" {
			autostart = "enabled"
		}
		pidArgs := append(append([]string(nil), prefix...), "show", appName, "--property=MainPID", "--value")
		pidOutput, err := serviceStatusQuery(pidArgs)
		if err != nil {
			return SystemServiceStatusInfo{}, err
		}
		if value := strings.TrimSpace(string(pidOutput)); value != "" && value != "0" {
			pid = value
		}
	case ServiceOpenRC:
		installed = isStatOK(fmt.Sprintf("/etc/init.d/%s", appName))
		if !installed {
			break
		}
		statusOutput, err := serviceStatusQuery([]string{"rc-service", appName, "status"}, "stopped", "inactive")
		if err != nil {
			return SystemServiceStatusInfo{}, err
		}
		if status := strings.ToLower(string(statusOutput)); !strings.Contains(status, "stopped") && !strings.Contains(status, "inactive") {
			state = "running"
		}
		out, err := serviceStatusQuery([]string{"rc-update", "show", "default"})
		if err != nil {
			return SystemServiceStatusInfo{}, err
		}
		if strings.Contains(string(out), appName) {
			autostart = "enabled"
		}
		pid = readPIDFile(fmt.Sprintf("/var/run/%s/%s/%s.pid", orgName, appName, appName))
	case ServiceSysVinit:
		installed = isStatOK(fmt.Sprintf("/etc/init.d/%s", appName))
		if !installed {
			break
		}
		out, err := serviceStatusQuery([]string{"service", appName, "status"}, "is stopped", "not running")
		if err != nil {
			return SystemServiceStatusInfo{}, err
		}
		if !strings.Contains(strings.ToLower(string(out)), "stopped") && !strings.Contains(strings.ToLower(string(out)), "not running") {
			state = "running"
		}
		if _, err := exec.LookPath("update-rc.d"); err == nil {
			// update-rc.d has no direct query flag; presence of rc*.d symlinks implies enabled.
			if matches, _ := filepath.Glob("/etc/rc*.d/S??" + appName); len(matches) > 0 {
				autostart = "enabled"
			}
		}
		pid = readPIDFile(fmt.Sprintf("/var/run/%s/%s/%s.pid", orgName, appName, appName))
	case ServiceRunit:
		svDir := fmt.Sprintf("/etc/sv/%s", appName)
		installed = isStatOK(svDir)
		if !installed {
			break
		}
		out, err := serviceStatusQuery([]string{"sv", "status", runitServiceLinkPath()}, "down:")
		if err != nil {
			return SystemServiceStatusInfo{}, err
		}
		if strings.HasPrefix(strings.TrimSpace(string(out)), "run:") {
			state = "running"
			pid = parseServicePID(string(out))
		}
		if isStatOK(runitServiceLinkPath()) {
			autostart = "enabled"
		}
	case ServiceS6:
		installed = isStatOK(s6ServiceDir())
		if !installed {
			break
		}
		servicePath := filepath.Join(s6ScanDirectory(), appName)
		out, err := serviceStatusQuery([]string{"s6-svstat", servicePath})
		if err != nil {
			return SystemServiceStatusInfo{}, err
		}
		status := strings.ToLower(string(out))
		if strings.Contains(status, " up ") || strings.Contains(status, " (pid ") {
			state = "running"
			pid = parseServicePID(string(out))
		}
		if s6ServiceEnabled(servicePath) {
			autostart = "enabled"
		}
	case ServiceLaunchd:
		if shouldUseUserLaunchAgent() {
			plistPath := launchAgentPlistPath()
			installed = isStatOK(plistPath)
			if !installed {
				break
			}
			out, err := serviceStatusQuery([]string{"launchctl", "print", launchAgentDomain() + "/" + launchdLabel()}, "could not find service", "service not found")
			if err != nil {
				return SystemServiceStatusInfo{}, err
			}
			state, pid = launchAgentProcessStatus(string(out))
			loaded = true
			out, err = serviceStatusQuery([]string{"launchctl", "print-disabled", launchAgentDomain()})
			if err != nil {
				return SystemServiceStatusInfo{}, err
			}
			if launchAgentEnabled(string(out), launchdLabel()) {
				autostart = "enabled"
			}
			break
		}
		installed = isStatOK(launchdPlistPath())
		if !installed {
			break
		}
		out, queryErr := exec.Command("launchctl", "list", launchdLabel()).CombinedOutput()
		if queryErr != nil {
			lower := strings.ToLower(string(out))
			if !strings.Contains(lower, "could not find service") && !strings.Contains(lower, "service not found") {
				return SystemServiceStatusInfo{}, fmt.Errorf("launchctl status query failed: %w: %s", queryErr, strings.TrimSpace(string(out)))
			}
		} else {
			loaded = true
			state, pid = launchdProcessStatus(string(out))
		}
		out, err := serviceStatusQuery([]string{"launchctl", "print-disabled", "system"})
		if err != nil {
			return SystemServiceStatusInfo{}, err
		}
		if launchdServiceEnabled(string(out), launchdLabel()) {
			autostart = "enabled"
		}
	case ServiceWindows:
		if windowsSystemServiceInstalled() {
			out, err := serviceStatusQuery([]string{"sc.exe", "queryex", appName})
			if err != nil {
				return SystemServiceStatusInfo{}, err
			}
			installed = true
			if strings.Contains(string(out), "RUNNING") {
				state = "running"
				pid = parseServicePID(string(out))
			}
			cfgOut, err := serviceStatusQuery([]string{"sc.exe", "qc", appName})
			if err != nil {
				return SystemServiceStatusInfo{}, err
			}
			if strings.Contains(string(cfgOut), "AUTO_START") {
				autostart = "enabled"
			}
		} else {
			var running, enabled bool
			var err error
			installed, running, enabled, err = windowsUserTaskInfo()
			if err != nil {
				return SystemServiceStatusInfo{}, err
			}
			if running {
				state = "running"
				pid = windowsProcessIDForCurrentExecutable()
			}
			if installed && enabled {
				autostart = "enabled"
			}
		}
	case ServiceBSDRC:
		installed = isStatOK(fmt.Sprintf("/usr/local/etc/rc.d/%s", appName))
		if !installed {
			break
		}
		out, err := serviceStatusQuery([]string{"service", appName, "status"}, "not running", "is stopped")
		if err != nil {
			return SystemServiceStatusInfo{}, err
		}
		if !strings.Contains(strings.ToLower(string(out)), "not running") && !strings.Contains(strings.ToLower(string(out)), "stopped") {
			state = "running"
		}
		out, err = serviceStatusQuery([]string{"sysrc", "-n", appName + "_enable"})
		if err != nil {
			return SystemServiceStatusInfo{}, err
		}
		if strings.EqualFold(strings.TrimSpace(string(out)), "yes") {
			autostart = "enabled"
		}
		pid = readPIDFile(fmt.Sprintf("/var/run/%s/%s/%s.pid", orgName, appName, appName))
	default:
		return SystemServiceStatusInfo{}, fmt.Errorf("unsupported service manager")
	}
	return SystemServiceStatusInfo{Available: true, Installed: installed, Loaded: loaded, State: state, AutoStart: autostart, PID: pid}, nil
}

// PrintSystemServiceStatus prints current service status to stdout in the canonical format
// from AI.md PART 23 "Service Help Output": Service/State/Auto-start/PID.
func (s *SystemServiceManager) PrintSystemServiceStatus() error {
	status, err := s.GetSystemServiceStatusDetails()
	if err != nil {
		return err
	}
	fmt.Print(s.formatSystemServiceStatus(status))
	return nil
}

func (s *SystemServiceManager) formatSystemServiceStatus(status SystemServiceStatusInfo) string {
	installedText := i18n.Translate(s.language, "cli.service_status_not_installed")
	if status.Installed {
		installedText = i18n.Translate(s.language, "cli.service_status_installed")
	}
	stateKey := "cli.service_status_stopped"
	if status.State == "running" {
		stateKey = "cli.service_status_running"
	}
	autostartKey := "cli.service_status_disabled"
	if status.AutoStart == "enabled" {
		autostartKey = "cli.service_status_enabled"
	}
	var output strings.Builder
	fmt.Fprintf(&output, "%s: %s\n", i18n.Translate(s.language, "cli.service_status_service"), installedText)
	fmt.Fprintf(&output, "%s: %s\n", i18n.Translate(s.language, "cli.service_status_state"), i18n.Translate(s.language, stateKey))
	fmt.Fprintf(&output, "%s: %s\n", i18n.Translate(s.language, "cli.service_status_auto_start"), i18n.Translate(s.language, autostartKey))
	if status.PID != "" {
		fmt.Fprintf(&output, "%s: %s\n", i18n.Translate(s.language, "cli.service_status_pid"), status.PID)
	}
	return output.String()
}

// readPIDFile reads and trims a PID file's content, returning "" if the file
// is absent or unreadable.
func readPIDFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// GetBinaryPath returns the installation path for the binary.
func GetBinaryPath() string {
	switch runtime.GOOS {
	case "windows":
		return fmt.Sprintf(`C:\Program Files\%s\%s\%s.exe`, orgName, appName, appName)
	default:
		return fmt.Sprintf("/usr/local/bin/%s", appName)
	}
}

// deleteAllData removes the OS-specific config, data, cache, log, and backup
// directories plus the PID file resolved by the paths package. This follows
// AI.md PART 23 "Service Uninstall Logic".
func deleteAllData(dirs paths.Directories) error {
	dirsToRemove := []string{
		dirs.Config,
		dirs.Data,
		dirs.Cache,
		dirs.Logs,
		dirs.Backup,
	}
	return removeServiceData(dirsToRemove, dirs.PID, os.RemoveAll, os.Remove)
}

// removeSystemUser removes the OS user and group created during
// installation, per AI.md PART 23 "Service Uninstall Logic" step 5
// ("Delete system user and group").
func removeSystemUser() error {
	return removeOwnedSystemAccount(
		serviceaccount.MarkerPath(orgName, appName), appName, runtime.GOOS,
		lookupSystemAccount, runAccountRemovalCommand,
	)
}

// launchdLabel returns the launchd label for this service.
// Per AI.md the plist Bundle ID is always io.github.{project_org}.{internal_name}.
func launchdLabel() string {
	return fmt.Sprintf("io.github.%s.%s", orgName, appName)
}

// launchdPlistPath returns the full path of the launchd plist.
func launchdPlistPath() string {
	return fmt.Sprintf("/Library/LaunchDaemons/%s.plist", launchdLabel())
}

func isServiceElevated() bool {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return true
	}
	out, err := exec.Command("id", "-u").Output()
	return err == nil && strings.TrimSpace(string(out)) == "0"
}

func shouldUseUserSystemd() bool {
	return runtime.GOOS == "linux" && !isServiceElevated()
}

func systemdUserUnitPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "systemd", "user", appName+".service")
}

func installSystemdUser(language string, resolved ...paths.Directories) error {
	unitPath := systemdUserUnitPath()
	if unitPath == "" {
		return fmt.Errorf("cannot determine the current user's systemd unit directory")
	}
	binaryPath, err := currentBinaryPath()
	if err != nil {
		return err
	}
	dirs := paths.GetAllDirs(appName)
	if len(resolved) > 0 {
		dirs = resolved[0]
	}
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o700); err != nil {
		return fmt.Errorf("create user systemd directory: %w", err)
	}
	unit := systemdUserUnitContent(binaryPath, dirs)
	if err := os.WriteFile(unitPath, []byte(unit), 0o600); err != nil {
		return fmt.Errorf("write user systemd unit: %w", err)
	}
	if err := exec.Command("systemctl", "--user", "daemon-reload").Run(); err != nil {
		return fmt.Errorf("reload user systemd units: %w", err)
	}
	if err := exec.Command("systemctl", "--user", "enable", "--now", appName).Run(); err != nil {
		return fmt.Errorf("enable and start user service: %w", err)
	}
	fmt.Println(serviceText(language, "cli.service_user_installed", "path", unitPath))
	return nil
}

func systemdUserUnitContent(binaryPath string, dirs paths.Directories) string {
	readWritePaths := []string{
		systemdEscape(dirs.Config),
		systemdEscape(dirs.Data),
		systemdEscape(dirs.Cache),
		systemdEscape(dirs.Logs),
		systemdEscape(dirs.Backup),
	}
	if dirs.DB != "" {
		readWritePaths = append(readWritePaths, "-"+systemdEscape(dirs.DB))
	}
	return fmt.Sprintf(`[Unit]
Description=%s user service
Documentation=%s
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
ReadWritePaths=%s

[Install]
WantedBy=default.target
`, appName, commonversion.DocsURL, systemdEscape(binaryPath),
		strings.Join(readWritePaths, " "))
}

func systemdEscape(value string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", "", "\r", "").Replace(value) + `"`
}

func currentBinaryPath() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate current binary: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve current binary: %w", err)
	}
	return resolved, nil
}

func uninstallSystemdUser(dirs paths.Directories, language string) error {
	unitPath := systemdUserUnitPath()
	if unitPath != "" {
		if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove user systemd unit: %w", err)
		}
	}
	if err := exec.Command("systemctl", "--user", "daemon-reload").Run(); err != nil {
		return fmt.Errorf("reload user systemd units: %w", err)
	}
	if err := deleteAllData(dirs); err != nil {
		return err
	}
	fmt.Println(i18n.Translate(language, "cli.service_user_uninstalled"))
	return nil
}

func shouldUseUserLaunchAgent() bool {
	return runtime.GOOS == "darwin" && !isServiceElevated()
}

func launchAgentPlistPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, "Library", "LaunchAgents", launchdLabel()+".plist")
}

func launchAgentDomain() string {
	out, err := exec.Command("id", "-u").Output()
	if err != nil {
		return "gui/"
	}
	return "gui/" + strings.TrimSpace(string(out))
}

func installLaunchAgent(language string, resolved ...paths.Directories) error {
	plistPath := launchAgentPlistPath()
	if plistPath == "" {
		return fmt.Errorf("cannot determine the current user's LaunchAgents directory")
	}
	binaryPath, err := currentBinaryPath()
	if err != nil {
		return err
	}
	dirs := paths.GetAllDirs(appName)
	if len(resolved) > 0 {
		dirs = resolved[0]
	}
	for _, dir := range []string{filepath.Dir(plistPath), dirs.Logs} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create user service directory %s: %w", dir, err)
		}
	}
	plist := launchAgentPlistContent(binaryPath, dirs)
	if err := os.WriteFile(plistPath, []byte(plist), 0o600); err != nil {
		return fmt.Errorf("write user launch agent: %w", err)
	}
	if err := startLaunchAgent(); err != nil {
		return err
	}
	fmt.Println(serviceText(language, "cli.service_user_launch_agent_installed", "path", plistPath))
	return nil
}

func launchAgentPlistContent(binaryPath string, dirs paths.Directories) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>%s</string>
<key>ProgramArguments</key><array><string>%s</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>StandardOutPath</key><string>%s</string>
<key>StandardErrorPath</key><string>%s</string>
</dict></plist>
`, xmlEscape(launchdLabel()), xmlEscape(binaryPath),
		xmlEscape(filepath.Join(dirs.Logs, "stdout.log")), xmlEscape(filepath.Join(dirs.Logs, "stderr.log")))
}

func xmlEscape(value string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;").Replace(value)
}

func startLaunchAgent() error {
	domain := launchAgentDomain()
	label := domain + "/" + launchdLabel()
	if err := exec.Command("launchctl", "enable", label).Run(); err != nil {
		return fmt.Errorf("enable user launch agent: %w", err)
	}
	if _, err := exec.Command("launchctl", "print", label).Output(); err != nil {
		if err := exec.Command("launchctl", "bootstrap", domain, launchAgentPlistPath()).Run(); err != nil {
			return fmt.Errorf("bootstrap user launch agent: %w", err)
		}
	}
	if err := exec.Command("launchctl", "kickstart", "-k", label).Run(); err != nil {
		return fmt.Errorf("start user launch agent: %w", err)
	}
	return nil
}

func stopLaunchAgent() error {
	if err := exec.Command("launchctl", "bootout", launchAgentDomain(), launchAgentPlistPath()).Run(); err != nil {
		return fmt.Errorf("stop user launch agent: %w", err)
	}
	return nil
}

func disableLaunchAgent() error {
	if err := exec.Command("launchctl", "disable", launchAgentDomain()+"/"+launchdLabel()).Run(); err != nil {
		return fmt.Errorf("disable user launch agent: %w", err)
	}
	return nil
}

func restartLaunchAgent() error {
	return startLaunchAgent()
}

func launchAgentProcessStatus(output string) (string, string) {
	state := "stopped"
	pid := ""
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "state = running" {
			state = "running"
		}
		if strings.HasPrefix(line, "pid = ") {
			value := strings.TrimSpace(strings.TrimPrefix(line, "pid = "))
			if value != "0" {
				pid = value
			}
		}
	}
	return state, pid
}

func launchAgentEnabled(output, label string) bool {
	return launchdServiceEnabled(output, label)
}

func uninstallLaunchAgent(dirs paths.Directories, language string) error {
	plistPath := launchAgentPlistPath()
	if err := os.Remove(plistPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove user launch agent: %w", err)
	}
	if err := deleteAllData(dirs); err != nil {
		return err
	}
	fmt.Println(i18n.Translate(language, "cli.service_user_launch_agent_uninstalled"))
	return nil
}

const (
	s6ServiceRoot = "/etc/s6/sv"
)

func runitScanDirectory() string {
	entries, err := os.ReadDir("/proc")
	if err == nil {
		for _, entry := range entries {
			if !entry.IsDir() || !decimalString(entry.Name()) {
				continue
			}
			procDir := filepath.Join("/proc", entry.Name())
			comm, err := os.ReadFile(filepath.Join(procDir, "comm"))
			if err != nil || strings.TrimSpace(string(comm)) != "runsvdir" {
				continue
			}
			cmdline, err := os.ReadFile(filepath.Join(procDir, "cmdline"))
			if err == nil {
				if scanDir := runitScanDirectoryFromCommandLine(string(cmdline)); scanDir != "" {
					return scanDir
				}
			}
		}
	}
	for _, candidate := range []string{"/var/service", "/etc/service", "/service"} {
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
	}
	return "/var/service"
}

func runitScanDirectoryFromCommandLine(cmdline string) string {
	args := strings.Split(strings.TrimRight(cmdline, "\x00"), "\x00")
	if len(args) < 2 || filepath.Base(args[0]) != "runsvdir" {
		return ""
	}
	for _, arg := range args[1:] {
		if arg == "" || strings.HasPrefix(arg, "-") {
			continue
		}
		if info, err := os.Stat(arg); err == nil && info.IsDir() {
			return filepath.Clean(arg)
		}
	}
	return ""
}

func s6ServiceDir() string { return filepath.Join(s6ServiceRoot, appName) }

func s6ScanDirectory() string {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return "/run/service"
	}
	for _, entry := range entries {
		if !entry.IsDir() || !decimalString(entry.Name()) {
			continue
		}
		procDir := filepath.Join("/proc", entry.Name())
		comm, err := os.ReadFile(filepath.Join(procDir, "comm"))
		if err != nil || strings.TrimSpace(string(comm)) != "s6-svscan" {
			continue
		}
		cmdline, err := os.ReadFile(filepath.Join(procDir, "cmdline"))
		if err == nil {
			if scanDir := s6ScanDirectoryFromCommandLine(string(cmdline)); scanDir != "" {
				return scanDir
			}
		}
	}
	return "/run/service"
}

func s6ScanDirectoryFromCommandLine(cmdline string) string {
	args := strings.Split(strings.TrimRight(cmdline, "\x00"), "\x00")
	if len(args) < 2 || filepath.Base(args[0]) != "s6-svscan" {
		return ""
	}
	for index := len(args) - 1; index > 0; index-- {
		if args[index] != "" && !strings.HasPrefix(args[index], "-") {
			return args[index]
		}
	}
	return ""
}

func decimalString(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func s6ServiceEnabled(servicePath string) bool {
	return s6ServiceEnabledAt(servicePath, s6ServiceDir())
}

func s6ServiceEnabledAt(servicePath, serviceDir string) bool {
	info, err := os.Lstat(servicePath)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return false
	}
	target, err := os.Readlink(servicePath)
	if err != nil {
		return false
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(servicePath), target)
	}
	return filepath.Clean(target) == filepath.Clean(serviceDir)
}

func s6RunScript(binaryPath string) string {
	return "#!/bin/sh\nexec " + shellQuote(binaryPath) + " 2>&1\n"
}

func s6LogRunScript(logDir string) string {
	return "#!/bin/sh\nexec s6-log n10 s1000000 " + shellQuote(logDir) + "\n"
}

func refreshS6Definition(directories ...paths.Directories) error {
	dirs := paths.GetDirectories()
	if len(directories) > 0 {
		dirs = directories[0]
	}
	return refreshS6DefinitionAt(s6ServiceDir(), filepath.Join(s6ScanDirectory(), appName), GetBinaryPath(), dirs.Logs, func(scanDir string) error {
		return exec.Command("s6-svscanctl", "-a", scanDir).Run()
	})
}

func refreshS6DefinitionAt(serviceDir, serviceLink, binaryPath, logDir string, rescan func(string) error) error {
	info, err := os.Lstat(serviceDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect s6 service definition: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("s6 service definition %s is not a directory", serviceDir)
	}
	logServiceDir := filepath.Join(serviceDir, "log")
	if err := ensureS6Directory(logServiceDir); err != nil {
		return err
	}
	changed := false
	for _, file := range []struct {
		path    string
		content string
	}{
		{path: filepath.Join(serviceDir, "run"), content: s6RunScript(binaryPath)},
		{path: filepath.Join(logServiceDir, "run"), content: s6LogRunScript(logDir)},
	} {
		fileChanged, err := writeServiceDefinitionFile(file.path, file.content, 0o755)
		if err != nil {
			return err
		}
		changed = changed || fileChanged
	}
	if !changed || !s6ServiceEnabledAt(serviceLink, serviceDir) {
		return nil
	}
	if rescan == nil {
		return fmt.Errorf("cannot reload s6 configuration without a scan refresh operation")
	}
	if err := rescan(filepath.Dir(serviceLink)); err != nil {
		return fmt.Errorf("refresh s6 scan directory: %w", err)
	}
	return nil
}

func ensureS6Directory(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		if err := os.Mkdir(path, 0o755); err != nil {
			return fmt.Errorf("create s6 service directory %s: %w", path, err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect s6 service directory %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("s6 service directory %s is not a directory", path)
	}
	return nil
}

func writeServiceDefinitionFile(path, content string, mode os.FileMode) (bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return false, fmt.Errorf("create service definition %s: %w", path, err)
		}
		if _, err := file.WriteString(content); err != nil {
			_ = file.Close()
			return false, fmt.Errorf("write service definition %s: %w", path, err)
		}
		if err := file.Close(); err != nil {
			return false, fmt.Errorf("close service definition %s: %w", path, err)
		}
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect service definition %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, fmt.Errorf("service definition %s is not a regular file", path)
	}
	changed, err := writeDefinitionIfDifferent(path, content)
	if err != nil {
		return false, err
	}
	if info.Mode().Perm() != mode {
		if err := os.Chmod(path, mode); err != nil {
			return false, fmt.Errorf("set service definition mode %s: %w", path, err)
		}
		changed = true
	}
	return changed, nil
}

func installS6(language string, resolved ...paths.Directories) error {
	if err := ensureS6Directory(s6ServiceRoot); err != nil {
		return fmt.Errorf("prepare s6 service root: %w", err)
	}
	dirs := resolvedServiceDirectories(resolved)
	logDir := dirs.Logs
	if err := ensureS6Directory(s6ServiceDir()); err != nil {
		return fmt.Errorf("prepare s6 service definition: %w", err)
	}
	serviceLogDir := filepath.Join(s6ServiceDir(), "log")
	if err := ensureS6Directory(serviceLogDir); err != nil {
		return fmt.Errorf("prepare s6 log service definition: %w", err)
	}
	binaryPath := GetBinaryPath()
	if exePath, err := os.Executable(); err == nil && exePath != binaryPath {
		if err := copyBinary(exePath, binaryPath); err != nil {
			return fmt.Errorf("install binary for s6: %w", err)
		}
	}
	if _, err := writeServiceDefinitionFile(filepath.Join(s6ServiceDir(), "run"), s6RunScript(binaryPath), 0o755); err != nil {
		return fmt.Errorf("write s6 run script: %w", err)
	}
	if _, err := writeServiceDefinitionFile(filepath.Join(serviceLogDir, "run"), s6LogRunScript(logDir), 0o755); err != nil {
		return fmt.Errorf("write s6 log run script: %w", err)
	}
	scanDir := s6ScanDirectory()
	if err := ensureS6Directory(scanDir); err != nil {
		return fmt.Errorf("prepare s6 scan directory: %w", err)
	}
	serviceLink := filepath.Join(scanDir, appName)
	if info, err := os.Lstat(serviceLink); err == nil {
		if info.Mode()&os.ModeSymlink == 0 || !s6ServiceEnabled(serviceLink) {
			return fmt.Errorf("s6 service link %s is not the expected link", serviceLink)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect s6 service link: %w", err)
	} else if err := os.Symlink(s6ServiceDir(), serviceLink); err != nil {
		return fmt.Errorf("enable s6 service: %w", err)
	}
	if err := exec.Command("s6-svscanctl", "-a", scanDir).Run(); err != nil {
		return fmt.Errorf("refresh s6 scan directory: %w", err)
	}
	fmt.Println(serviceText(language, "cli.service_installed", "path", s6ServiceDir()))
	return nil
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func disableS6() error {
	scanDir := s6ScanDirectory()
	serviceLink := filepath.Join(scanDir, appName)
	if s6ServiceEnabled(serviceLink) {
		if err := exec.Command("s6-svc", "-d", serviceLink).Run(); err != nil {
			return fmt.Errorf("stop s6 service: %w", err)
		}
		if err := os.Remove(serviceLink); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("disable s6 service: %w", err)
		}
		if err := exec.Command("s6-svscanctl", "-a", scanDir).Run(); err != nil {
			return fmt.Errorf("refresh s6 scan directory: %w", err)
		}
	}
	return nil
}

func uninstallS6(dirs paths.Directories, language string) error {
	if err := os.RemoveAll(s6ServiceDir()); err != nil {
		return fmt.Errorf("remove s6 service definition: %w", err)
	}
	if err := deleteAllData(dirs); err != nil {
		return err
	}
	if err := removeSystemUser(); err != nil {
		return err
	}
	fmt.Println(serviceText(language, "cli.service_uninstalled_delete_binary", "command", "rm", "path", GetBinaryPath()))
	return nil
}

// installSystemd creates and activates a systemd service.
// Per AI.md PART 24: no User= directive — binary drops privileges after port binding.
func installSystemd(dirs paths.Directories, language string) error {
	binaryPath := GetBinaryPath()
	servicePath := fmt.Sprintf("/etc/systemd/system/%s.service", appName)
	serviceContent := systemdSystemUnitContent(binaryPath, dirs)

	if err := os.WriteFile(servicePath, []byte(serviceContent), 0o644); err != nil {
		return fmt.Errorf("failed to write service file: %w", err)
	}

	if exePath, err := os.Executable(); err == nil && exePath != binaryPath {
		if err := copyBinary(exePath, binaryPath); err != nil {
			return fmt.Errorf("failed to copy binary: %w", err)
		}
	}

	if err := exec.Command("systemctl", "daemon-reload").Run(); err != nil {
		return fmt.Errorf("failed to reload systemd: %w", err)
	}
	if err := exec.Command("systemctl", "enable", appName).Run(); err != nil {
		return fmt.Errorf("failed to enable service: %w", err)
	}
	if err := exec.Command("systemctl", "start", appName).Run(); err != nil {
		return fmt.Errorf("failed to start service: %w", err)
	}

	fmt.Println(serviceText(language, "cli.service_installed", "path", servicePath))
	fmt.Println(serviceText(language, "cli.service_binary_installed", "path", binaryPath))
	return nil
}

func systemdSystemUnitContent(binaryPath string, directories ...paths.Directories) string {
	dataDir := filepath.Join("/var/lib", orgName, appName)
	var additionalPaths []string
	if len(directories) > 0 {
		if directories[0].Data != "" {
			dataDir = directories[0].Data
		}
		additionalPaths = systemdAdditionalWritablePaths(directories[0])
	}
	var additionalLines string
	if len(additionalPaths) > 0 {
		arguments := make([]string, 0, len(additionalPaths))
		for _, directory := range additionalPaths {
			arguments = append(arguments, systemdEscape(directory))
		}
		additionalLines = "ExecStartPre=+/usr/bin/install -d -m 0755 " + strings.Join(arguments, " ") + "\n"
		for _, directory := range additionalPaths {
			additionalLines += "ReadWritePaths=-" + systemdEscape(directory) + "\n"
		}
	}
	return fmt.Sprintf(`[Unit]
Description=%s service
Documentation=%s
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
Environment=%s
# /etc remains writable for account creation and configuration updates.
# Do not tighten this to full or strict; both make /etc read-only.
ProtectSystem=true
ProtectHome=yes
PrivateTmp=yes
ExecStartPre=+/usr/bin/install -d -m 0755 /etc/%s/%s /var/lib/%s/%s /var/cache/%s/%s /var/log/%s/%s /var/run/%s/%s /mnt/Backups/%s/%s
ReadWritePaths=-/etc/%s/%s
ReadWritePaths=-/var/lib/%s/%s
ReadWritePaths=-/var/cache/%s/%s
ReadWritePaths=-/var/log/%s/%s
ReadWritePaths=-/var/run/%s/%s
ReadWritePaths=-/mnt/Backups/%s/%s
# The update flow replaces the binary in place
ReadWritePaths=-/usr/local/bin
%s

[Install]
WantedBy=multi-user.target
	`, appName,
		commonversion.DocsURL,
		binaryPath,
		systemdEscape("HOME="+dataDir),
		orgName, appName,
		orgName, appName,
		orgName, appName,
		orgName, appName,
		orgName, appName,
		orgName, appName,
		orgName, appName,
		orgName, appName,
		orgName, appName,
		orgName, appName,
		orgName, appName,
		orgName, appName,
		additionalLines)
}

func systemdAdditionalWritablePaths(dirs paths.Directories) []string {
	allowedRoots := []string{
		filepath.Join("/etc", orgName, appName),
		filepath.Join("/var/lib", orgName, appName),
		filepath.Join("/var/cache", orgName, appName),
		filepath.Join("/var/log", orgName, appName),
		filepath.Join("/var/run", orgName, appName),
		filepath.Join("/mnt/Backups", orgName, appName),
		"/usr/local/bin",
	}
	seen := make(map[string]struct{}, 2)
	var additional []string
	for _, candidate := range []string{dirs.DB, dirs.Backup} {
		if !filepath.IsAbs(candidate) {
			continue
		}
		candidate = filepath.Clean(candidate)
		if _, ok := seen[candidate]; ok {
			continue
		}
		seen[candidate] = struct{}{}
		covered := false
		for _, root := range allowedRoots {
			rel, err := filepath.Rel(root, candidate)
			if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				covered = true
				break
			}
		}
		if !covered {
			additional = append(additional, candidate)
		}
	}
	return additional
}

// uninstallSystemd stops, disables, removes the service file, deletes all data, and removes the OS user.
func uninstallSystemd(dirs paths.Directories, language string) error {
	servicePath := fmt.Sprintf("/etc/systemd/system/%s.service", appName)
	binaryPath := GetBinaryPath()

	if err := os.Remove(servicePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove service file: %w", err)
	}
	if err := exec.Command("systemctl", "daemon-reload").Run(); err != nil {
		return fmt.Errorf("reload systemd units after uninstall: %w", err)
	}

	if err := deleteAllData(dirs); err != nil {
		return err
	}
	if err := removeSystemUser(); err != nil {
		return err
	}

	fmt.Println(serviceText(language, "cli.service_uninstalled_delete_binary", "command", "rm", "path", binaryPath))
	return nil
}

// installOpenRC creates and enables an OpenRC service.
func installOpenRC(language string, resolved ...paths.Directories) error {
	dirs := resolvedServiceDirectories(resolved)
	binaryPath := GetBinaryPath()
	initPath := fmt.Sprintf("/etc/init.d/%s", appName)
	if _, err := writeServiceDefinitionFile(initPath, openRCInitScriptContent(binaryPath, dirs), 0o755); err != nil {
		return fmt.Errorf("failed to write OpenRC init script: %w", err)
	}

	if exePath, err := os.Executable(); err == nil && exePath != binaryPath {
		if err := copyBinary(exePath, binaryPath); err != nil {
			return fmt.Errorf("failed to copy binary: %w", err)
		}
	}

	if err := exec.Command("rc-update", "add", appName, "default").Run(); err != nil {
		return fmt.Errorf("failed to enable service: %w", err)
	}
	// Per spec: --install installs, enables, AND starts the service.
	if err := exec.Command("rc-service", appName, "start").Run(); err != nil {
		return fmt.Errorf("failed to start service: %w", err)
	}

	fmt.Println(serviceText(language, "cli.service_installed", "path", initPath))
	return nil
}

func openRCInitScriptContent(binaryPath string, resolved ...paths.Directories) string {
	dataDir := filepath.Join("/var/lib", orgName, appName)
	if len(resolved) > 0 && resolved[0].Data != "" {
		dataDir = resolved[0].Data
	}
	return fmt.Sprintf(`#!/sbin/openrc-run
name="%s"
description="%s"
command="%s"
command_args=""
export HOME=%s
pidfile="/var/run/%s-%s.pid"
command_background=true
output_log="/var/log/%s/%s/server.log"
error_log="/var/log/%s/%s/error.log"

depend() {
    need net
    after firewall
    use dns logger
}

start_pre() {
    checkpath -d -m 0755 /var/run/%s
    checkpath -d -m 0755 /var/log/%s
    checkpath -d -m 0755 -o %s:%s /var/run/%s/%s
    checkpath -d -m 0755 -o %s:%s /var/log/%s/%s
}
`,
		appName, appName, binaryPath,
		shellQuote(dataDir),
		orgName, appName,
		orgName, appName,
		orgName, appName,
		orgName, orgName,
		appName, appName,
		orgName, appName,
		appName, appName,
		orgName, appName,
	)
}

// uninstallOpenRC removes an OpenRC service and all its data.
func uninstallOpenRC(dirs paths.Directories, language string) error {
	initPath := fmt.Sprintf("/etc/init.d/%s", appName)
	binaryPath := GetBinaryPath()

	if err := os.Remove(initPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove init script: %w", err)
	}

	if err := deleteAllData(dirs); err != nil {
		return err
	}
	if err := removeSystemUser(); err != nil {
		return err
	}

	fmt.Println(serviceText(language, "cli.service_uninstalled_delete_binary", "command", "rm", "path", binaryPath))
	return nil
}

// installSysVinit creates and enables a SysVinit service.
func installSysVinit(language string) error {
	binaryPath := GetBinaryPath()
	initPath := fmt.Sprintf("/etc/init.d/%s", appName)

	initContent := sysVInitRefreshContent(binaryPath)
	if _, err := writeServiceDefinitionFile(initPath, initContent, 0o755); err != nil {
		return fmt.Errorf("failed to write SysVinit script: %w", err)
	}

	if exePath, err := os.Executable(); err == nil && exePath != binaryPath {
		if err := copyBinary(exePath, binaryPath); err != nil {
			return fmt.Errorf("failed to copy binary: %w", err)
		}
	}

	if err := enableSysVinitServiceWith(func(args ...string) error {
		return exec.Command(args[0], args[1:]...).Run()
	}); err != nil {
		return fmt.Errorf("failed to enable service: %w", err)
	}
	// Per spec: --install installs, enables, AND starts the service.
	if err := exec.Command("service", appName, "start").Run(); err != nil {
		return fmt.Errorf("failed to start service: %w", err)
	}

	fmt.Println(serviceText(language, "cli.service_installed", "path", initPath))
	return nil
}

func enableSysVinitServiceWith(run func(...string) error) error {
	if err := run("update-rc.d", appName, "defaults"); err == nil {
		return nil
	} else {
		updateErr := err
		addErr := run("chkconfig", "--add", appName)
		if err := run("chkconfig", appName, "on"); err != nil {
			failure := errors.Join(fmt.Errorf("update-rc.d: %w", updateErr), fmt.Errorf("chkconfig enable: %w", err))
			if addErr != nil {
				failure = errors.Join(failure, fmt.Errorf("chkconfig add: %w", addErr))
			}
			return failure
		}
	}
	return nil
}

// uninstallSysVinit removes a SysVinit service and all its data.
func uninstallSysVinit(dirs paths.Directories, language string) error {
	initPath := fmt.Sprintf("/etc/init.d/%s", appName)
	binaryPath := GetBinaryPath()
	if err := removeSysVinitAutostartWith(commandAvailable("update-rc.d"), commandAvailable("chkconfig"), func(args ...string) error {
		return exec.Command(args[0], args[1:]...).Run()
	}); err != nil {
		return fmt.Errorf("remove SysVinit autostart entries: %w", err)
	}

	if err := os.Remove(initPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove init script: %w", err)
	}

	if err := deleteAllData(dirs); err != nil {
		return err
	}
	if err := removeSystemUser(); err != nil {
		return err
	}

	fmt.Println(serviceText(language, "cli.service_uninstalled_delete_binary", "command", "rm", "path", binaryPath))
	return nil
}

func removeSysVinitAutostartWith(updateRC, chkconfig bool, run func(...string) error) error {
	var updateErr error
	if updateRC {
		updateErr = run("update-rc.d", "-f", appName, "remove")
		if updateErr == nil {
			return nil
		}
	}
	if chkconfig {
		if err := run("chkconfig", "--del", appName); err == nil {
			return nil
		} else if updateErr != nil {
			return errors.Join(fmt.Errorf("update-rc.d: %w", updateErr), fmt.Errorf("chkconfig: %w", err))
		} else {
			return err
		}
	}
	if updateErr != nil {
		return updateErr
	}
	return fmt.Errorf("no supported SysVinit autostart manager is available")
}

// installRunit creates a runit service directory.
func installRunit(language string, resolved ...paths.Directories) error {
	svDir := fmt.Sprintf("/etc/sv/%s", appName)
	binaryPath := GetBinaryPath()
	dirs := resolvedServiceDirectories(resolved)

	if err := os.MkdirAll(svDir, 0755); err != nil {
		return fmt.Errorf("failed to create service directory: %w", err)
	}

	if _, err := writeServiceDefinitionFile(filepath.Join(svDir, "run"), runitRunScript(binaryPath), 0o755); err != nil {
		return fmt.Errorf("failed to write run script: %w", err)
	}

	logDir := filepath.Join(svDir, "log")
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return fmt.Errorf("failed to create log directory: %w", err)
	}
	if _, err := writeServiceDefinitionFile(filepath.Join(logDir, "run"), runitLogRunScript(dirs.Logs), 0o755); err != nil {
		return fmt.Errorf("failed to write log run script: %w", err)
	}

	if exePath, err := os.Executable(); err == nil && exePath != binaryPath {
		if err := copyBinary(exePath, binaryPath); err != nil {
			return fmt.Errorf("failed to copy binary: %w", err)
		}
	}

	scanDir := runitScanDirectory()
	linkPath := filepath.Join(scanDir, appName)
	if info, err := os.Lstat(linkPath); os.IsNotExist(err) {
		if err := os.Symlink(svDir, linkPath); err != nil {
			return fmt.Errorf("enable runit service in %s: %w", scanDir, err)
		}
	} else if err != nil {
		return fmt.Errorf("inspect runit service link: %w", err)
	} else if info.Mode()&os.ModeSymlink == 0 {
		return fmt.Errorf("runit service path %s is not a symlink", linkPath)
	} else if target, err := os.Readlink(linkPath); err != nil || filepath.Clean(target) != filepath.Clean(svDir) {
		return fmt.Errorf("runit service path %s points to an unexpected target", linkPath)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(linkPath, "supervise", "ok")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("runit did not create supervise/ok in %s within 10 seconds", linkPath)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err := exec.Command("sv", "up", linkPath).Run(); err != nil {
		return fmt.Errorf("failed to start service: %w", err)
	}

	fmt.Println(serviceText(language, "cli.service_installed", "path", svDir))
	return nil
}

// uninstallRunit removes a runit service and all its data.
func uninstallRunit(dirs paths.Directories, language string) error {
	svDir := fmt.Sprintf("/etc/sv/%s", appName)
	binaryPath := GetBinaryPath()

	if err := os.RemoveAll(svDir); err != nil {
		return fmt.Errorf("remove runit service definition: %w", err)
	}

	if err := deleteAllData(dirs); err != nil {
		return err
	}
	if err := removeSystemUser(); err != nil {
		return err
	}

	fmt.Println(serviceText(language, "cli.service_uninstalled_delete_binary", "command", "rm", "path", binaryPath))
	return nil
}

// installLaunchd creates and loads a macOS launchd plist.
func installLaunchd(language string) error {
	binaryPath := GetBinaryPath()
	plistPath := launchdPlistPath()
	label := launchdLabel()
	supportDir := filepath.Join("/Library/Application Support", orgName, appName)
	logDir := filepath.Join("/Library/Logs", orgName, appName)

	plistContent := launchdSystemPlist(label, binaryPath, logDir)

	dirs := []string{
		supportDir,
		filepath.Join(supportDir, "data"),
		logDir,
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create directory %s: %w", dir, err)
		}
	}

	if err := os.WriteFile(plistPath, []byte(plistContent), 0644); err != nil {
		return fmt.Errorf("failed to write plist file: %w", err)
	}

	if exePath, err := os.Executable(); err == nil && exePath != binaryPath {
		if err := copyBinary(exePath, binaryPath); err != nil {
			return fmt.Errorf("failed to copy binary: %w", err)
		}
	}
	if err := exec.Command("launchctl", "enable", "system/"+label).Run(); err != nil {
		return fmt.Errorf("enable launchd service: %w", err)
	}

	// Per spec: --install installs, enables, AND starts the service.
	if err := exec.Command("launchctl", "load", plistPath).Run(); err != nil {
		return fmt.Errorf("failed to load service: %w", err)
	}

	fmt.Println(serviceText(language, "cli.service_installed", "path", plistPath))
	return nil
}

func launchdSystemPlist(label, binaryPath, logDir string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>%s</string>
    <key>ProgramArguments</key>
    <array>
        <string>%s</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>%s</string>
    <key>StandardErrorPath</key>
    <string>%s</string>
</dict>
</plist>
`, label, binaryPath, filepath.Join(logDir, "stdout.log"), filepath.Join(logDir, "stderr.log"))
}

// uninstallLaunchd removes a macOS launchd service and all its data.
func uninstallLaunchd(dirs paths.Directories, language string) error {
	plistPath := launchdPlistPath()
	binaryPath := GetBinaryPath()

	if err := os.Remove(plistPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove plist file: %w", err)
	}

	if err := deleteAllData(dirs); err != nil {
		return err
	}
	if err := removeSystemUser(); err != nil {
		return err
	}

	fmt.Println(serviceText(language, "cli.service_uninstalled_delete_binary", "command", "rm", "path", binaryPath))
	return nil
}

// installWindows creates and starts a Windows service.
func installWindows(language string, resolved ...paths.Directories) error {
	binaryPath := GetBinaryPath()
	dirs := resolvedServiceDirectories(resolved)

	binDir := filepath.Dir(binaryPath)
	if err := os.MkdirAll(binDir, 0755); err != nil {
		return fmt.Errorf("failed to create directory: %w", err)
	}

	if exePath, err := os.Executable(); err == nil && exePath != binaryPath {
		if err := copyBinary(exePath, binaryPath); err != nil {
			return fmt.Errorf("failed to copy binary: %w", err)
		}
	}
	// Use Virtual Service Account (NT SERVICE\{internal_name}) — no explicit user needed.
	cmd := exec.Command("sc.exe", "create", appName,
		"binPath=", windowsServiceBinaryPath(binaryPath),
		"DisplayName=", "IPGaze API",
		"start=", "auto",
		"obj=", fmt.Sprintf(`NT SERVICE\%s`, appName))
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to create Windows service: %w", err)
	}
	if err := grantWindowsServiceControl(); err != nil {
		_ = exec.Command("sc.exe", "delete", appName).Run()
		return fmt.Errorf("grant Windows service restart rights: %w", err)
	}
	if err := prepareServiceDirectories(dirs, binDir); err != nil {
		_ = exec.Command("sc.exe", "delete", appName).Run()
		return fmt.Errorf("prepare Windows service directories: %w", err)
	}

	// Per spec: --install installs, enables, AND starts the service.
	if err := exec.Command("sc.exe", "start", appName).Run(); err != nil {
		return fmt.Errorf("failed to start service: %w", err)
	}

	fmt.Println(serviceText(language, "cli.service_windows_installed", "name", appName))
	return nil
}

func installWindowsUserTask(language string, dirs paths.Directories) error {
	binaryPath, err := currentBinaryPath()
	if err != nil {
		return err
	}
	for _, directory := range []string{dirs.Config, dirs.Data, dirs.Cache, dirs.Logs, dirs.Backup} {
		if directory == "" {
			continue
		}
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return fmt.Errorf("create user service directory %s: %w", directory, err)
		}
	}
	if err := createWindowsUserTask(binaryPath); err != nil {
		return fmt.Errorf("create Windows user logon task: %w", err)
	}
	if err := startWindowsUserTask(); err != nil {
		startErr := fmt.Errorf("start Windows user logon task: %w", err)
		if cleanupErr := exec.Command("schtasks.exe", "/Delete", "/TN", appName, "/F").Run(); cleanupErr != nil {
			return errors.Join(startErr, fmt.Errorf("remove failed Windows user logon task: %w", cleanupErr))
		}
		return startErr
	}
	fmt.Println(serviceText(language, "cli.service_user_installed", "path", "Task Scheduler: "+appName))
	return nil
}

func createWindowsUserTask(binaryPath string) error {
	return exec.Command("schtasks.exe", windowsUserTaskCreateArgs(binaryPath)...).Run()
}

func grantWindowsServiceControl() error {
	sidOutput, err := exec.Command("sc.exe", "showsid", appName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("read service SID: %w: %s", err, strings.TrimSpace(string(sidOutput)))
	}
	serviceSID, err := parseWindowsServiceSID(string(sidOutput))
	if err != nil {
		return err
	}
	sddlOutput, err := exec.Command("sc.exe", "sdshow", appName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("read service security descriptor: %w: %s", err, strings.TrimSpace(string(sddlOutput)))
	}
	sddl := strings.TrimSpace(string(sddlOutput))
	for _, line := range strings.Split(sddl, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "D:") {
			sddl = line
			break
		}
	}
	updated, err := addWindowsServiceControlACE(sddl, serviceSID)
	if err != nil {
		return err
	}
	if updated == sddl {
		return nil
	}
	if output, err := exec.Command("sc.exe", "sdset", appName, updated).CombinedOutput(); err != nil {
		return fmt.Errorf("grant service start/stop/query rights: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func parseWindowsServiceSID(output string) (string, error) {
	for _, field := range strings.Fields(output) {
		if !strings.HasPrefix(field, "S-1-5-80-") {
			continue
		}
		parts := strings.Split(field, "-")
		if len(parts) != 9 {
			return "", fmt.Errorf("invalid service SID returned by sc.exe")
		}
		for _, part := range parts[1:] {
			if part == "" {
				return "", fmt.Errorf("invalid service SID returned by sc.exe")
			}
			for _, r := range part {
				if r < '0' || r > '9' {
					return "", fmt.Errorf("invalid service SID returned by sc.exe")
				}
			}
		}
		return field, nil
	}
	return "", fmt.Errorf("sc.exe did not return a service SID for %s", appName)
}

func addWindowsServiceControlACE(sddl, serviceSID string) (string, error) {
	if !strings.HasPrefix(sddl, "D:") {
		return "", fmt.Errorf("invalid service security descriptor")
	}
	if _, err := parseWindowsServiceSID(serviceSID); err != nil {
		return "", err
	}
	daclEnd := len(sddl)
	if sacl := strings.Index(sddl, "S:"); sacl >= 0 {
		daclEnd = sacl
	}
	dacl := sddl[:daclEnd]
	if strings.Contains(dacl, ";;LCRPWP;;;"+serviceSID+")") {
		return sddl, nil
	}
	ace := "(A;;LCRPWP;;;" + serviceSID + ")"
	return sddl[:daclEnd] + ace + sddl[daclEnd:], nil
}

// uninstallWindows removes a Windows service and all its data.
func uninstallWindows(dirs paths.Directories, language string) error {
	binaryPath := GetBinaryPath()
	if !windowsSystemServiceInstalled() {
		if !windowsUserTaskInstalled() {
			return ErrServiceNotInstalled
		}
		if err := exec.Command("schtasks.exe", "/Delete", "/TN", appName, "/F").Run(); err != nil {
			return fmt.Errorf("delete Windows user logon task: %w", err)
		}
		if err := deleteAllData(dirs); err != nil {
			return err
		}
		fmt.Println(serviceText(language, "cli.service_user_uninstalled"))
		return nil
	}
	if err := exec.Command("sc.exe", "delete", appName).Run(); err != nil {
		return fmt.Errorf("failed to delete Windows service: %w", err)
	}

	if err := deleteAllData(dirs); err != nil {
		return err
	}

	fmt.Println(serviceText(language, "cli.service_uninstalled_delete_binary", "command", "del", "path", `"`+binaryPath+`"`))
	return nil
}

// installBSDRC creates and enables a BSD rc.d service.
func installBSDRC(language string) error {
	binaryPath := GetBinaryPath()
	rcPath := bsdRCPath()
	if _, err := writeServiceDefinitionFile(rcPath, bsdRCContent(binaryPath), 0o755); err != nil {
		return fmt.Errorf("failed to write rc.d script: %w", err)
	}

	if exePath, err := os.Executable(); err == nil && exePath != binaryPath {
		if err := copyBinary(exePath, binaryPath); err != nil {
			return fmt.Errorf("failed to copy binary: %w", err)
		}
	}

	if err := exec.Command("sysrc", appName+"_enable=YES").Run(); err != nil {
		return fmt.Errorf("failed to enable service in rc.conf: %w", err)
	}

	// Per spec: --install installs, enables, AND starts the service.
	if err := exec.Command("service", appName, "start").Run(); err != nil {
		return fmt.Errorf("failed to start service: %w", err)
	}

	fmt.Println(serviceText(language, "cli.service_installed", "path", rcPath))
	return nil
}

// uninstallBSDRC removes a BSD rc.d service and all its data.
func uninstallBSDRC(dirs paths.Directories, language string) error {
	rcPath := fmt.Sprintf("/usr/local/etc/rc.d/%s", appName)
	binaryPath := GetBinaryPath()

	if err := os.Remove(rcPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove rc.d script: %w", err)
	}

	if err := deleteAllData(dirs); err != nil {
		return err
	}
	if err := removeSystemUser(); err != nil {
		return err
	}

	fmt.Println(serviceText(language, "cli.service_uninstalled_delete_binary", "command", "rm", "path", binaryPath))
	return nil
}

// copyBinary copies the binary from src to dst.
func copyBinary(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0755)
}
