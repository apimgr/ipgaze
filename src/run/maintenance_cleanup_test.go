package run

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
)

func TestCleanupDiskPressureAppliesLogTempAndBackupRetention(t *testing.T) {
	now := time.Now().UTC()
	logDir := t.TempDir()
	backupDir := t.TempDir()
	t.Setenv("PROJECT_TMP_DIR", t.TempDir())

	writeFile := func(path, contents string, modified time.Time) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, modified, modified); err != nil {
			t.Fatal(err)
		}
	}

	oldLog := filepath.Join(logDir, "access-20260101-010101.log")
	activeLog := filepath.Join(logDir, "server.log")
	recentLog := filepath.Join(logDir, "server-20260101-010102.log.gz")
	writeFile(oldLog, "old-log", now.Add(-8*24*time.Hour))
	writeFile(activeLog, "active-log", now.Add(-30*24*time.Hour))
	writeFile(recentLog, "recent-log", now.Add(-time.Hour))

	oldBackup := filepath.Join(backupDir, "ipgaze_backup_2026-01-01.tar.gz")
	newBackup := filepath.Join(backupDir, "ipgaze_backup_2026-01-02.tar.gz")
	writeFile(oldBackup, "old-backup", now.Add(-48*time.Hour))
	writeFile(newBackup, "new-backup", now.Add(-24*time.Hour))

	tempRoot := filepath.Join(os.Getenv("PROJECT_TMP_DIR"), "runs", "ipgaze-old")
	if err := os.MkdirAll(tempRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	oldTemp := filepath.Join(tempRoot, "payload")
	writeFile(oldTemp, "old-temp", now.Add(-25*time.Hour))

	freed, err := cleanupDiskPressure(logDir, backupDir, 7, config.BackupRetentionConfig{MaxBackups: 1}, "", nil, now)
	if err != nil {
		t.Fatalf("cleanupDiskPressure: %v", err)
	}
	if freed < uint64(len("old-log")+len("old-backup")+len("old-temp")) {
		t.Fatalf("freed bytes = %d, want at least expired log/temp and pruned backup bytes", freed)
	}
	for _, path := range []string{oldLog, oldBackup, oldTemp} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("expired file %q remains; err=%v", path, err)
		}
	}
	for _, path := range []string{activeLog, recentLog, newBackup} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("retained file %q is missing: %v", path, err)
		}
	}
}

func TestIsRotatedLogName(t *testing.T) {
	for _, test := range []struct {
		name string
		want bool
	}{
		{name: "access-20260101-010101.log", want: true},
		{name: "audit-20260101-010101.log.gz", want: true},
		{name: "server.log", want: false},
		{name: "server-20260101.log", want: false},
		{name: "notes-20260101-010101.txt", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := isRotatedLogName(test.name); got != test.want {
				t.Fatalf("isRotatedLogName(%q) = %t, want %t", test.name, got, test.want)
			}
		})
	}
}
