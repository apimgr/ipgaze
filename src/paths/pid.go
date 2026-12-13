// Package paths PID file management — cross-platform process ID tracking.
package paths

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

var ErrPIDFileAlreadyRunning = errors.New("already running")

// CheckPIDFile checks if a PID file exists and if the process is still running.
// Returns: (isRunning bool, pid int, err error)
// Returns (false, 0, nil) when no PID file exists or the process is stale (stale file removed).
// Returns (true, pid, nil) when the process is running and is our binary.
// Returns (false, 0, err) on read errors.
func CheckPIDFile(pidPath string) (bool, int, error) {
	fileInfo, err := os.Lstat(pidPath)
	if os.IsNotExist(err) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, fmt.Errorf("checking pid file: %w", err)
	}
	data, err := os.ReadFile(pidPath)
	if os.IsNotExist(err) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, fmt.Errorf("reading pid file: %w", err)
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		// Corrupt PID file — remove it and continue
		if err := removeStalePIDFile(pidPath, fileInfo); err != nil {
			return false, 0, fmt.Errorf("remove corrupt pid file: %w", err)
		}
		return false, 0, nil
	}

	if !isProcessRunning(pid) {
		// Stale PID file — remove it
		if err := removeStalePIDFile(pidPath, fileInfo); err != nil {
			return false, 0, fmt.Errorf("remove stale pid file: %w", err)
		}
		return false, 0, nil
	}

	// Process exists — verify it is actually our binary (not PID reuse)
	if !isOurProcess(pid) {
		// PID was reused by another process — remove stale file
		if err := removeStalePIDFile(pidPath, fileInfo); err != nil {
			return false, 0, fmt.Errorf("remove stale pid file: %w", err)
		}
		return false, 0, nil
	}

	return true, pid, nil
}

func removeStalePIDFile(pidPath string, observed os.FileInfo) error {
	current, err := os.Lstat(pidPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if observed != nil && !os.SameFile(observed, current) {
		return nil
	}
	err = os.Remove(pidPath)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// WritePIDFile writes the current process PID to the given file.
// Returns an error if another instance is already running.
// Creates parent directories if they don't exist, using the permissions
// mandated by AI.md PART 8 for the locked-at-startup elevation state:
// 0755 dir / 0644 file in system mode, 0700 dir / 0600 file in user mode.
func WritePIDFile(pidPath string) error {
	isRoot := isElevated()
	pidDir := dirOf(pidPath)
	if err := EnsureDir(pidDir, isRoot); err != nil {
		return fmt.Errorf("create pid dir: %w", err)
	}

	file, err := os.CreateTemp(pidDir, ".pid-*")
	if err != nil {
		return fmt.Errorf("create temporary pid file: %w", err)
	}
	tempPath := file.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := file.Chmod(filePermFor(isRoot)); err != nil {
		_ = file.Close()
		return fmt.Errorf("set pid file permissions: %w", err)
	}
	if _, err := fmt.Fprintf(file, "%d\n", os.Getpid()); err != nil {
		_ = file.Close()
		return fmt.Errorf("write temporary pid file: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close temporary pid file: %w", err)
	}
	if err := os.Link(tempPath, pidPath); err != nil {
		if os.IsExist(err) {
			// The PID is published only after its complete contents are written.
			// Never inspect or remove a path created by a concurrent startup.
			return ErrPIDFileAlreadyRunning
		}
		return fmt.Errorf("publish pid file: %w", err)
	}
	return nil
}

// RemovePIDFile removes the PID file if it belongs to the current process.
func RemovePIDFile(pidPath string) error {
	data, err := os.ReadFile(pidPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid != os.Getpid() {
		return nil
	}
	return os.Remove(pidPath)
}

// dirOf returns the directory part of a file path.
func dirOf(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' || path[i] == '\\' {
			return path[:i]
		}
	}
	return "."
}
