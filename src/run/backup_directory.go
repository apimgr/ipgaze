package run

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

func backupDirectoryMode(systemMode bool) os.FileMode {
	if systemMode {
		return 0o755
	}
	return 0o700
}

func checkBackupDirectoryWritable(path, serviceUser string) error {
	if strings.TrimSpace(serviceUser) == "" {
		serviceUser = "unknown"
	}
	info, err := os.Stat(path)
	if err != nil {
		return backupDirectoryDiagnostic(path, serviceUser, nil, err)
	}
	probe, err := os.CreateTemp(path, ".ipgaze-backup-write-test-*")
	if err != nil {
		return backupDirectoryDiagnostic(path, serviceUser, info, err)
	}
	probePath := probe.Name()
	_, writeErr := probe.Write([]byte("probe"))
	closeErr := probe.Close()
	removeErr := os.Remove(probePath)
	if err := errors.Join(writeErr, closeErr, removeErr); err != nil {
		return backupDirectoryDiagnostic(path, serviceUser, info, err)
	}
	return nil
}

func backupDirectoryDiagnostic(path, serviceUser string, info os.FileInfo, cause error) error {
	owner := "unknown"
	mode := "unknown"
	if info == nil {
		var statErr error
		info, statErr = os.Stat(path)
		if statErr != nil {
			cause = errors.Join(cause, fmt.Errorf("inspect backup directory: %w", statErr))
		}
	}
	if info != nil {
		owner = backupDirectoryOwner(info)
		mode = fmt.Sprintf("%04o", info.Mode().Perm())
	}
	return fmt.Errorf("backup directory %s is not writable (owner %s, mode %s, service user %s): %w", path, owner, mode, serviceUser, cause)
}
