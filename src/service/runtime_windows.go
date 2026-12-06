//go:build windows

package service

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/apimgr/ipgaze/src/paths"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const windowsServiceDisplayName = "IPGaze API"

// IsRunningAsService reports whether the current process is running under the
// Windows Service Control Manager.
func IsRunningAsService() bool {
	isService, err := svc.IsWindowsService()
	return err == nil && isService
}

func refreshWindowsDefinition() error {
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer manager.Disconnect()

	service, err := manager.OpenService(appName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open Windows service %s: %w", appName, err)
	}
	defer service.Close()

	current, err := service.Config()
	if err != nil {
		return fmt.Errorf("read Windows service %s configuration: %w", appName, err)
	}
	wanted := current
	wanted.BinaryPathName = windowsServiceBinaryPath(GetBinaryPath())
	wanted.DisplayName = windowsServiceDisplayName
	wanted.StartType = mgr.StartAutomatic
	wanted.ServiceStartName = fmt.Sprintf(`NT SERVICE\%s`, appName)
	if !windowsServiceConfigNeedsUpdate(current, wanted) {
		return nil
	}
	// UpdateConfig changes the SCM's stored definition; it does not send a
	// control to or restart the currently running service process.
	if err := service.UpdateConfig(wanted); err != nil {
		return fmt.Errorf("refresh Windows service %s configuration: %w", appName, err)
	}
	return nil
}

func windowsServiceConfigNeedsUpdate(current, wanted mgr.Config) bool {
	return current.BinaryPathName != wanted.BinaryPathName ||
		current.DisplayName != wanted.DisplayName ||
		current.StartType != wanted.StartType ||
		current.ServiceStartName != wanted.ServiceStartName
}

func prepareServiceDirectories(dirs paths.Directories, binDir string) error {
	serviceAccount := fmt.Sprintf(`NT SERVICE\%s`, appName)
	directories := []string{
		dirs.Config, dirs.Data, dirs.Logs, dirs.Cache, dirs.SSL,
		dirs.Security, dirs.DB, dirs.Backup, filepath.Dir(dirs.PID),
	}
	seen := make(map[string]struct{}, len(directories))
	for _, directory := range directories {
		if directory == "" {
			continue
		}
		clean := filepath.Clean(directory)
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		if err := os.MkdirAll(clean, 0o750); err != nil {
			return fmt.Errorf("create service directory %q: %w", clean, err)
		}
		grant := serviceAccount + `:(OI)(CI)F`
		if output, err := exec.Command("icacls.exe", clean, "/grant", grant, "/T", "/C").CombinedOutput(); err != nil {
			return fmt.Errorf("grant service account access to %q: %w: %s", clean, err, output)
		}
	}
	if output, err := exec.Command("icacls.exe", binDir, "/grant", serviceAccount+`:(OI)(CI)RX`, "/T", "/C").CombinedOutput(); err != nil {
		return fmt.Errorf("grant service account read access to %q: %w: %s", binDir, err, output)
	}
	return nil
}
