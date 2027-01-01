//go:build windows

package updater

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"time"

	"golang.org/x/sys/windows"
)

// replaceBinary replaces the running binary on Windows.
// Windows cannot delete/rename a running executable, so we rename
// the current binary to .old, move the new binary to the current path,
// and schedule the .old file for deletion on reboot.
func replaceBinary(currentPath, newBinaryPath string) error {
	oldPath := currentPath + ".old"

	// Clear a stale backup before replacing the currently installed binary.
	if err := os.Remove(oldPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove prior backup: %w", err)
	}

	// Rename running binary to .old (allowed on Windows)
	if err := os.Rename(currentPath, oldPath); err != nil {
		return fmt.Errorf("rename current binary: %w", err)
	}

	// Move new binary into place
	if err := os.Rename(newBinaryPath, currentPath); err != nil {
		// Attempt to restore the original
		if restoreErr := os.Rename(oldPath, currentPath); restoreErr != nil {
			return errors.Join(fmt.Errorf("move new binary: %w", err), fmt.Errorf("restore original binary: %w", restoreErr))
		}
		return fmt.Errorf("move new binary: %w", err)
	}
	if err := scheduleDeleteOnReboot(oldPath, windows.MoveFileEx); err != nil {
		log.Printf("WARN client updater: could not schedule prior binary deletion: %v", err)
	}

	return nil
}

func scheduleDeleteOnReboot(path string, moveFileEx func(*uint16, *uint16, uint32) error) error {
	pathPointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("encode prior binary path: %w", err)
	}
	if err := moveFileEx(pathPointer, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT); err != nil {
		return fmt.Errorf("schedule prior binary deletion: %w", err)
	}
	return nil
}

// restartSelf starts a new instance of the binary and exits (Windows).
// Windows does not support exec() replacement.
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
		return fmt.Errorf("start new process: %w", err)
	}

	// Give the new process a moment to start
	time.Sleep(100 * time.Millisecond)

	os.Exit(0)
	return nil
}
