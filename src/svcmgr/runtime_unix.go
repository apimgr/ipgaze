//go:build !windows

package svcmgr

import (
	"errors"
	"os"

	"github.com/apimgr/ipgaze/src/paths"
)

// IsRunningAsService reports whether the current process was launched by an
// OS service manager. It avoids treating containers and explicitly daemonized
// child processes as managed services.
func IsRunningAsService() bool {
	if paths.IsRunningInContainer() || os.Getenv("_DAEMON_CHILD") != "" {
		return false
	}
	if hasServiceManagerEnvironment(os.Getenv("INVOCATION_ID"), os.Getenv("SVDIR"), os.Getenv("S6_LOGGING"), os.Getenv("RC_SVCNAME")) {
		return true
	}
	return os.Getppid() == 1
}

func hasServiceManagerEnvironment(invocationID, serviceDir, s6Logging, rcServiceName string) bool {
	return invocationID != "" || serviceDir != "" || s6Logging != "" || rcServiceName != ""
}

func prepareServiceDirectories(paths.Directories, string) error { return nil }

func refreshWindowsDefinition() error { return nil }

func restartWindowsService() error {
	return errors.New("windows service restart is unavailable on this platform")
}

func startWindowsService() error {
	return errors.New("windows service start is unavailable on this platform")
}

func stopWindowsService() error {
	return errors.New("windows service stop is unavailable on this platform")
}

func disableWindowsService() error {
	return errors.New("windows service disable is unavailable on this platform")
}

func isWindowsProcessElevated() bool { return true }

func windowsSystemServiceInstalled() bool { return false }

func windowsUserTaskInstalled() bool { return false }

func windowsUserTaskCreateArgs(string) []string { return nil }

func windowsUserTaskInfo() (bool, bool, bool, error) {
	return false, false, false, errors.New("windows user service task status is unavailable on this platform")
}

func windowsProcessIDForCurrentExecutable() string { return "" }

func startWindowsUserTask() error {
	return errors.New("windows user service task is unavailable on this platform")
}
