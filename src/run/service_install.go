package run

import (
	"fmt"
	"log"
	"path/filepath"
	"runtime"

	"github.com/apimgr/ipgaze/src/paths"
	"github.com/apimgr/ipgaze/src/svcmgr"
)

func hasUserServiceInstallPath(goos string, serviceType svcmgr.ServiceType) bool {
	switch goos {
	case "linux":
		return serviceType == svcmgr.ServiceSystemd
	case "darwin":
		return serviceType == svcmgr.ServiceLaunchd
	case "windows":
		return serviceType == svcmgr.ServiceWindows
	default:
		return false
	}
}

func requiresServiceElevation(command string, elevated, currentUserServiceInstalled bool) bool {
	if elevated {
		return false
	}
	switch command {
	case "--install":
		return true
	case "--uninstall":
		return !currentUserServiceInstalled
	default:
		return false
	}
}

func prepareSystemServiceInstall(dirs paths.Directories) error {
	return prepareSystemServiceInstallWith(
		dirs,
		runtime.GOOS != "windows" && isElevated(),
		ensureSystemUser,
		paths.EnsureDirectories,
		chownRecursive,
		chownDirectory,
		paths.RepairModes,
	)
}

func prepareSystemServiceInstallWith(
	dirs paths.Directories,
	systemMode bool,
	ensureUser func(string, string) (int, int, error),
	ensureDirectories func(paths.Directories) error,
	chownPath func(string, int, int) error,
	chownBackup func(string, int, int) error,
	repairModes func(paths.Directories, bool) error,
) error {
	if !systemMode {
		return nil
	}
	uid, gid, err := ensureUser(projectName, dirs.Data)
	if err != nil {
		return fmt.Errorf("prepare service account: %w", err)
	}
	if err := ensureDirectories(dirs); err != nil {
		return fmt.Errorf("prepare service directories: %w", err)
	}
	owned := []string{dirs.Config, dirs.Data, dirs.Cache, dirs.Logs, dirs.SSL, dirs.Security, dirs.DB}
	owned = append(owned,
		filepath.Join(dirs.Config, "tor"), filepath.Join(dirs.Config, "i2p"),
		filepath.Join(dirs.Data, "assets"), filepath.Join(dirs.Data, "tor"),
	)
	owned = append(owned, paths.PrivateSubdirectories(dirs.Data)...)
	if dirs.PID != "" {
		owned = append(owned, filepath.Dir(dirs.PID))
	}
	for _, directory := range owned {
		if err := chownPath(directory, uid, gid); err != nil {
			return fmt.Errorf("set ownership on %s: %w", directory, err)
		}
	}
	if err := chownBackup(dirs.Backup, uid, gid); err != nil {
		log.Printf("Warning: failed to set ownership on backup directory %s: %v", dirs.Backup, err)
	}
	if err := repairModes(dirs, true); err != nil {
		return fmt.Errorf("repair service directory permissions: %w", err)
	}
	return nil
}
