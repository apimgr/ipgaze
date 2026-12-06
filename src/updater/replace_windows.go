//go:build windows
// +build windows

package updater

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// replaceBinary replaces the running binary on Windows.
// Windows cannot rename over a running executable, so:
// 1. The current binary is renamed to <path>.old.
// 2. The new binary is moved into the original path.
// 3. The .old file is scheduled for deletion on next reboot.
func replaceBinary(currentPath, newBinaryPath string) error {
	oldPath := currentPath + ".old"

	os.Remove(oldPath)

	if err := os.Rename(currentPath, oldPath); err != nil {
		return fmt.Errorf("failed to rename current binary: %w", err)
	}

	if err := os.Rename(newBinaryPath, currentPath); err != nil {
		os.Rename(oldPath, currentPath)
		return fmt.Errorf("failed to move new binary: %w", err)
	}

	oldPathPtr, _ := windows.UTF16PtrFromString(oldPath)
	windows.MoveFileEx(oldPathPtr, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)

	return nil
}

func validateManualUpdateTarget(string) error {
	return fmt.Errorf("manual Windows updates require the Service Control Manager handoff")
}

func createProtectedReplacementDir(string) (string, error) {
	return "", fmt.Errorf("automatic updates are disabled on Windows")
}

// restartSelf starts a new instance of the binary and exits (Windows).
// Windows does not support exec(2)-style replacement, so the current process
// spawns a child and then exits.
func restartSelf() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}

	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start new process: %w", err)
	}

	time.Sleep(100 * time.Millisecond)
	os.Exit(0)
	return nil
}

func restartServer() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := serverRestartArgs(os.Args)
	if len(args) > 0 {
		args = args[1:]
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start updated server: %w", err)
	}
	time.Sleep(100 * time.Millisecond)
	os.Exit(0)
	return nil
}

func writeAttemptMarker(dataDir, version string) error {
	updateDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(updateDir, 0o700); err != nil {
		return fmt.Errorf("create update marker directory: %w", err)
	}
	path := filepath.Join(updateDir, version+".attempt")
	if err := writePrivateMarker(path, version); err != nil {
		return fmt.Errorf("write update attempt marker: %w", err)
	}
	owner, err := stagedUpdateOwnerSID()
	if err != nil {
		cleanupErr := os.Remove(path)
		if os.IsNotExist(cleanupErr) {
			cleanupErr = nil
		} else if cleanupErr != nil {
			cleanupErr = fmt.Errorf("remove failed update attempt marker: %w", cleanupErr)
		}
		return errors.Join(fmt.Errorf("resolve Windows update marker owner: %w", err), cleanupErr)
	}
	if owner == nil {
		return nil
	}
	output, err := exec.Command("icacls.exe", path, "/setowner", `NT SERVICE\ipgaze`).CombinedOutput()
	if err != nil {
		cleanupErr := os.Remove(path)
		if os.IsNotExist(cleanupErr) {
			cleanupErr = nil
		} else if cleanupErr != nil {
			cleanupErr = fmt.Errorf("remove failed update attempt marker: %w", cleanupErr)
		}
		return errors.Join(fmt.Errorf("set update attempt marker owner: %w: %s", err, strings.TrimSpace(string(output))), cleanupErr)
	}
	return nil
}

func replacePrivateFile(sourcePath, destinationPath string) error {
	source, err := windows.UTF16PtrFromString(sourcePath)
	if err != nil {
		return fmt.Errorf("encode private source path: %w", err)
	}
	destination, err := windows.UTF16PtrFromString(destinationPath)
	if err != nil {
		return fmt.Errorf("encode private destination path: %w", err)
	}
	if err := windows.MoveFileEx(source, destination, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return fmt.Errorf("atomically replace private file: %w", err)
	}
	return nil
}
