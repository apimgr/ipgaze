package run

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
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
	archiveDir := filepath.Join(logDir, "old")
	entries, err := os.ReadDir(archiveDir)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read rotated log directory: %w", err)
	}
	var freed uint64
	var failures []error
	for _, entry := range entries {
		name := entry.Name()
		if !isRotatedLogName(name) {
			continue
		}
		path := filepath.Join(archiveDir, name)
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
	for index := 1; index+len("2006-01-02") <= len(withoutCompression); index++ {
		if withoutCompression[index] != '.' {
			continue
		}
		date := withoutCompression[index+1 : index+1+len("2006-01-02")]
		if _, err := time.Parse("2006-01-02", date); err != nil {
			continue
		}
		tail := withoutCompression[index+1+len("2006-01-02"):]
		if tail == "" {
			return true
		}
		if strings.HasPrefix(tail, ".") {
			suffix, err := strconv.Atoi(strings.TrimPrefix(tail, "."))
			if err == nil && suffix > 0 {
				return true
			}
		}
	}
	return false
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
