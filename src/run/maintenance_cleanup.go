package run

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/paths"
)

func cleanupDiskPressure(logDir, cacheDir, backupDir string, logRetentionDays int, retention config.BackupRetentionConfig, backupPassword string, logManager *applog.Manager, now time.Time) (uint64, error) {
	if logRetentionDays < 1 {
		return 0, fmt.Errorf("maintenance log retention must be positive")
	}
	cutoff := now.Add(-time.Duration(logRetentionDays) * 24 * time.Hour)
	freed, logErr := removeExpiredRotatedLogs(logDir, cutoff)
	tempFreed, tempErr := paths.CleanupCacheTempFiles(cacheDir, now, 24*time.Hour)
	freed += tempFreed

	backupBefore, backupErr := backupBytes(backupDir)
	if backupErr == nil {
		applyBackupRetention(backupDir, retention, logManager, backupPassword)
		backupAfter, afterErr := backupBytes(backupDir)
		if afterErr != nil {
			backupErr = afterErr
		} else if backupBefore > backupAfter {
			freed += backupBefore - backupAfter
		}
	}
	return freed, errors.Join(logErr, tempErr, backupErr)
}

func removeExpiredRotatedLogs(logDir string, cutoff time.Time) (uint64, error) {
	if logDir == "" {
		return 0, nil
	}
	entries, err := os.ReadDir(logDir)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read log directory: %w", err)
	}
	var freed uint64
	var failures []error
	for _, entry := range entries {
		name := entry.Name()
		if !isRotatedLogName(name) {
			continue
		}
		path := filepath.Join(logDir, name)
		info, err := os.Lstat(path)
		if err != nil {
			failures = append(failures, fmt.Errorf("inspect rotated log %q: %w", name, err))
			continue
		}
		if !info.Mode().IsRegular() || !info.ModTime().Before(cutoff) {
			continue
		}
		if err := os.Remove(path); err != nil {
			failures = append(failures, fmt.Errorf("remove expired rotated log %q: %w", name, err))
			continue
		}
		freed += uint64(info.Size())
	}
	return freed, errors.Join(failures...)
}

func isRotatedLogName(name string) bool {
	withoutCompression := strings.TrimSuffix(name, ".gz")
	if filepath.Ext(withoutCompression) != ".log" {
		return false
	}
	base := strings.TrimSuffix(withoutCompression, ".log")
	if len(base) < 16 || base[len(base)-16] != '-' {
		return false
	}
	_, err := time.Parse("20060102-150405", base[len(base)-15:])
	return err == nil
}

func backupBytes(backupDir string) (uint64, error) {
	if backupDir == "" {
		return 0, nil
	}
	files, err := listAllBackupFiles(backupDir)
	if err != nil {
		return 0, err
	}
	var total uint64
	for _, file := range files {
		if file.size > 0 {
			total += uint64(file.size)
		}
	}
	return total, nil
}
