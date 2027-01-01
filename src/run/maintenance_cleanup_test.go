package run

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/db"
)

func TestCleanupDiskPressureAppliesLogTempAndBackupRetention(t *testing.T) {
	now := time.Now().UTC()
	logDir := t.TempDir()
	oldDir := filepath.Join(logDir, "old")
	auditDir := filepath.Join(logDir, "audit")
	if err := os.MkdirAll(oldDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(auditDir, 0o700); err != nil {
		t.Fatal(err)
	}
	backupDir := t.TempDir()
	cacheDir := t.TempDir()

	writeFile := func(path, contents string, modified time.Time) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, modified, modified); err != nil {
			t.Fatal(err)
		}
	}

	oldLog := filepath.Join(oldDir, "access.log.2026-01-01")
	activeLog := filepath.Join(logDir, "server.log")
	recentLog := filepath.Join(oldDir, "server.log.2026-01-01.gz")
	auditArchive := filepath.Join(auditDir, "audit.log.2026-01-01.gz")
	writeFile(oldLog, "old-log", now.Add(-8*24*time.Hour))
	writeFile(activeLog, "active-log", now.Add(-30*24*time.Hour))
	writeFile(recentLog, "recent-log", now.Add(-time.Hour))
	writeFile(auditArchive, "audit-records", now.Add(-30*24*time.Hour))

	oldBackup := filepath.Join(backupDir, "ipgaze_backup_2026-01-01.tar.gz")
	newBackup := filepath.Join(backupDir, "ipgaze_backup_2026-01-02.tar.gz")
	writeFile(oldBackup, "old-backup", now.Add(-48*time.Hour))
	writeFile(newBackup, "new-backup", now.Add(-24*time.Hour))

	tempRoot := filepath.Join(cacheDir, "tmp", "ipgaze-old")
	if err := os.MkdirAll(tempRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	oldTemp := filepath.Join(tempRoot, "ipgaze-payload")
	writeFile(oldTemp, "old-temp", now.Add(-25*time.Hour))

	freed, err := cleanupDiskPressure(logDir, cacheDir, backupDir, 7, config.BackupRetentionConfig{Daily: 1}, "", nil, now)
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
	for _, path := range []string{activeLog, recentLog, auditArchive, newBackup} {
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
		{name: "access.log.2026-01-01", want: true},
		{name: "audit.log.2026-01-01.1.gz", want: true},
		{name: "maillog.2026-01-01.gz", want: true},
		{name: "server.log", want: false},
		{name: "server.log.2026-01-01.1", want: true},
		{name: "server.log.bad", want: false},
		{name: "notes-20260101-010101.txt", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := isRotatedLogName(test.name); got != test.want {
				t.Fatalf("isRotatedLogName(%q) = %t, want %t", test.name, got, test.want)
			}
		})
	}
}

func TestAuditMirrorRetentionDaysUsesAuditKeepAndComplianceFloor(t *testing.T) {
	for _, test := range []struct {
		name          string
		keep          string
		minimumMonths int
		wantDays      int
		wantForever   bool
	}{
		{name: "none uses ninety days", keep: "none", wantDays: 90},
		{name: "count uses ninety days", keep: "5", wantDays: 90},
		{name: "age days", keep: "14d", wantDays: 14},
		{name: "age weeks", keep: "8w", wantDays: 56},
		{name: "age minutes", keep: "30m", wantDays: 1},
		{name: "single m suffix is minutes, not months", keep: "6m", wantDays: 1},
		{name: "age months", keep: "6mo", wantDays: 180},
		{name: "age years", keep: "1y", wantDays: 365},
		{name: "compliance floor", keep: "14d", minimumMonths: 12, wantDays: 360},
		{name: "forever", keep: "forever", wantForever: true},
		{name: "legacy always is not an alias", keep: "always", wantDays: 90},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.Server.Logging.Audit.Keep = test.keep
			if test.minimumMonths == 12 {
				cfg.Compliance.GDPR = true
			}
			days, forever := auditMirrorRetentionDays(cfg)
			if days != test.wantDays || forever != test.wantForever {
				t.Fatalf("auditMirrorRetentionDays() = (%d, %t), want (%d, %t)", days, forever, test.wantDays, test.wantForever)
			}
		})
	}
}

func TestDeleteExpiredAuditMirrorRowsRespectsConfiguredRetention(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	conn, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if _, err := conn.Exec(`CREATE TABLE audit_log (timestamp INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for _, age := range []int{400, 200, 100} {
		if _, err := conn.Exec(`INSERT INTO audit_log (timestamp) VALUES (?)`, now.Add(-time.Duration(age)*24*time.Hour).Unix()); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.DefaultConfig()
	cfg.Server.Logging.Audit.Keep = "14d"
	cfg.Compliance.GDPR = true
	days, forever := auditMirrorRetentionDays(cfg)
	if forever {
		t.Fatal("audit mirror retention unexpectedly set to forever")
	}
	if err := deleteExpiredAuditMirrorRows(context.Background(), conn, now, days); err != nil {
		t.Fatal(err)
	}
	rows, err := conn.Query(`SELECT timestamp FROM audit_log ORDER BY timestamp`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var count int
	for rows.Next() {
		count++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("retained audit mirror rows = %d, want 2 rows inside 12-month compliance floor", count)
	}
}
