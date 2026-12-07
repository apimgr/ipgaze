//go:build !windows
// +build !windows

package updater

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func setWindowsServiceUpdateMarkerOwner(string) error {
	return nil
}

// replaceBinary atomically replaces the running binary on Unix.
// Unix allows renaming over a running executable; the in-memory image is
// unaffected until the process exits.
func replaceBinary(currentPath, newBinaryPath string) error {
	info, err := os.Stat(currentPath)
	if err != nil {
		return fmt.Errorf("failed to stat current binary: %w", err)
	}

	if err := os.Rename(newBinaryPath, currentPath); err != nil {
		return fmt.Errorf("failed to replace binary: %w", err)
	}

	if err := os.Chmod(currentPath, info.Mode()); err != nil {
		return fmt.Errorf("failed to restore permissions: %w", err)
	}

	return nil
}

func replaceBinaryWithService(currentPath, newBinaryPath string, _ bool) error {
	return replaceBinary(currentPath, newBinaryPath)
}

func validateManualUpdateTarget(currentPath string) error {
	return validateManualUpdateTargetAs(currentPath, uint32(os.Geteuid()))
}

func validateManualUpdateTargetWithService(currentPath string, _ bool) error {
	return validateManualUpdateTarget(currentPath)
}

func validateManualUpdateTargetAs(currentPath string, effectiveUID uint32) error {
	binaryInfo, err := os.Lstat(currentPath)
	if err != nil {
		return fmt.Errorf("cannot inspect installed executable: %w", err)
	}
	if !binaryInfo.Mode().IsRegular() || binaryInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("manual update requires a regular, non-symlink executable")
	}
	binaryOwner, ok := binaryInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot verify installed executable owner")
	}
	directoryInfo, err := os.Stat(filepath.Dir(currentPath))
	if err != nil {
		return fmt.Errorf("cannot inspect executable directory: %w", err)
	}
	directoryOwner, ok := directoryInfo.Sys().(*syscall.Stat_t)
	if !directoryInfo.IsDir() || !ok {
		return fmt.Errorf("cannot verify executable directory owner")
	}
	if effectiveUID == 0 {
		if binaryOwner.Uid != 0 || directoryOwner.Uid != 0 || directoryInfo.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("elevated manual update requires a root-owned executable in a protected directory")
		}
		return nil
	}
	if binaryOwner.Uid != effectiveUID || directoryOwner.Uid != effectiveUID || directoryInfo.Mode().Perm()&0o200 == 0 {
		return fmt.Errorf("per-user manual update requires an executable and owner-writable directory owned by the current user")
	}
	return nil
}

// createProtectedReplacementDir creates the verified update copy beside the
// installed binary so the final rename stays on one filesystem. Automatic
// replacement is allowed only in a root-owned, non-writable install directory.
func createProtectedReplacementDir(currentPath string) (string, error) {
	installDir := filepath.Dir(currentPath)
	info, err := os.Stat(installDir)
	if err != nil {
		return "", err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok || owner.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("automatic update requires a root-owned, non-writable install directory")
	}
	tempDir, err := os.MkdirTemp(installDir, ".ipgaze-update-")
	if err != nil {
		return "", err
	}
	return tempDir, nil
}

// restartSelf re-executes the current process via syscall.Exec (Unix).
// The current process image is replaced; no new PID is created.
func restartSelf() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(exe, os.Args, os.Environ())
}

func restartServer() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := serverRestartArgs(os.Args)
	if len(args) == 0 {
		args = []string{exe}
	} else {
		args[0] = exe
	}
	return syscall.Exec(exe, args, os.Environ())
}

func writeAttemptMarker(dataDir, version string) error {
	updateDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(updateDir, 0o700); err != nil {
		return fmt.Errorf("create update marker directory: %w", err)
	}
	if err := writePrivateMarker(filepath.Join(updateDir, version+".attempt"), version); err != nil {
		return fmt.Errorf("write update attempt marker: %w", err)
	}
	return nil
}

func replacePrivateFile(sourcePath, destinationPath string) error {
	if err := os.Rename(sourcePath, destinationPath); err != nil {
		return fmt.Errorf("atomically replace private file: %w", err)
	}
	return nil
}
