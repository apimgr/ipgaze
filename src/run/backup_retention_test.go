package run

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	commonformat "github.com/apimgr/ipgaze/src/common/format"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/email"
)

func writeBackupFile(t *testing.T, dir, name string, size int, mod time.Time) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, make([]byte, size), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	if err := os.Chtimes(path, mod, mod); err != nil {
		t.Fatalf("chtimes %s: %v", name, err)
	}
	return path
}

func TestListFullBackups(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeBackupFile(t, dir, "ipgaze_backup_2026-01-01.tar.gz", 10, now.Add(-48*time.Hour))
	writeBackupFile(t, dir, "ipgaze_backup_2026-01-02.tar.gz.enc", 20, now.Add(-72*time.Hour))
	writeBackupFile(t, dir, "ipgaze-daily.tar.gz", 5, now)
	writeBackupFile(t, dir, "notes.txt", 1, now)

	fulls, err := listFullBackups(dir)
	if err != nil {
		t.Fatalf("listFullBackups: %v", err)
	}
	if len(fulls) != 2 {
		t.Fatalf("expected 2 full backups, got %d", len(fulls))
	}
	if fulls[0].name != "ipgaze_backup_2026-01-02.tar.gz.enc" {
		t.Errorf("expected newest first, got %s", fulls[0].name)
	}
}

func TestListFullBackups_MissingDir(t *testing.T) {
	fulls, err := listFullBackups(filepath.Join(t.TempDir(), "missing"))
	if err != nil {
		t.Fatalf("expected nil error for missing dir, got %v", err)
	}
	if fulls != nil {
		t.Errorf("expected nil slice, got %v", fulls)
	}
}

func TestIsFalseyRetentionValue(t *testing.T) {
	truthy := []string{"0", "false", "No", "NONE", "disable", "Disabled", "off", ""}
	for _, v := range truthy {
		if !isFalseyRetentionValue(v) {
			t.Errorf("expected %q to be falsey", v)
		}
	}
	if isFalseyRetentionValue("50G") {
		t.Error("expected 50G to not be falsey")
	}
}

func TestParseByteSize(t *testing.T) {
	cases := map[string]int64{
		"1024": 1024,
		"1K":   1 << 10,
		"10M":  10 << 20,
		"2G":   2 << 30,
		"1T":   1 << 40,
		"500B": 500,
	}
	for in, want := range cases {
		got, err := parseByteSize(in)
		if err != nil {
			t.Errorf("parseByteSize(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("parseByteSize(%q) = %d, want %d", in, got, want)
		}
	}
	if _, err := parseByteSize("notanumber"); err == nil {
		t.Error("expected error for invalid size")
	}
}

func TestBackupDirSize(t *testing.T) {
	dir := t.TempDir()
	writeBackupFile(t, dir, "a.tar.gz", 100, time.Now())
	writeBackupFile(t, dir, "b.tar.gz", 200, time.Now())
	size, err := backupDirSize(dir)
	if err != nil {
		t.Fatalf("backupDirSize: %v", err)
	}
	if size != 300 {
		t.Errorf("backupDirSize = %d, want 300", size)
	}

	size, err = backupDirSize(filepath.Join(dir, "missing"))
	if err != nil {
		t.Fatalf("backupDirSize missing dir: %v", err)
	}
	if size != 0 {
		t.Errorf("expected 0 for missing dir, got %d", size)
	}
}

func TestParseBackupSizeCap(t *testing.T) {
	dir := t.TempDir()
	writeBackupFile(t, dir, "ipgaze_backup_2026-01-01.tar.gz", 100, time.Now())

	capBytes, ok, err := parseBackupSizeCap("0", dir)
	if err != nil || ok || capBytes != 0 {
		t.Errorf("expected disabled cap for falsey value, got cap=%d ok=%v err=%v", capBytes, ok, err)
	}

	capBytes, ok, err = parseBackupSizeCap("500M", dir)
	if err != nil {
		t.Fatalf("parseBackupSizeCap: %v", err)
	}
	if !ok || capBytes != 500<<20 {
		t.Errorf("expected cap=%d ok=true, got cap=%d ok=%v", 500<<20, capBytes, ok)
	}

	if _, _, err := parseBackupSizeCap("garbage", dir); err == nil {
		t.Error("expected error for invalid size")
	}
}

func TestKeepPeriodic(t *testing.T) {
	fulls := []backupFileInfo{
		{path: "a", mod: time.Date(2026, 1, 4, 0, 0, 0, 0, time.UTC)}, // Sunday
		{path: "b", mod: time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)}, // Saturday
		{path: "c", mod: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}, // Thursday, day 1
	}
	keep := make(map[string]bool)
	keepPeriodic(fulls, keep, 1, func(t time.Time) bool { return t.Weekday() == time.Sunday })
	if !keep["a"] || keep["b"] || keep["c"] {
		t.Errorf("expected only 'a' kept for weekly, got %v", keep)
	}

	keep = make(map[string]bool)
	keepPeriodic(fulls, keep, 0, func(t time.Time) bool { return true })
	if len(keep) != 0 {
		t.Errorf("expected no keeps when n=0, got %v", keep)
	}
}

func TestApplyBackupRetention_MaxBackups(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	names := []string{
		"ipgaze_backup_2026-01-01.tar.gz",
		"ipgaze_backup_2026-01-02.tar.gz",
		"ipgaze_backup_2026-01-03.tar.gz",
		"ipgaze_backup_2026-01-04.tar.gz",
	}
	for i, name := range names {
		writeBackupFile(t, dir, name, 10, now.Add(-time.Duration(len(names)-i)*24*time.Hour))
	}

	applyBackupRetention(dir, config.BackupRetentionConfig{MaxBackups: 2}, nil)

	fulls, err := listFullBackups(dir)
	if err != nil {
		t.Fatalf("listFullBackups: %v", err)
	}
	if len(fulls) != 2 {
		t.Fatalf("expected 2 backups remaining, got %d: %+v", len(fulls), fulls)
	}
	if fulls[0].name != "ipgaze_backup_2026-01-04.tar.gz" || fulls[1].name != "ipgaze_backup_2026-01-03.tar.gz" {
		t.Errorf("expected newest 2 kept, got %s, %s", fulls[0].name, fulls[1].name)
	}
}

func TestApplyBackupRetention_PreservesIncrementalBase(t *testing.T) {
	dir := t.TempDir()
	configDir := filepath.Join(dir, "config")
	dbDir := filepath.Join(dir, "db")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("version: one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dbDir, "server.db"), []byte("database\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	layout := backupArchiveLayout{configDir: configDir, dbDir: dbDir}
	baseArchive, err := buildBackupArchive(map[string]interface{}{}, layout)
	if err != nil {
		t.Fatal(err)
	}
	baseName := "ipgaze_backup_2026-01-01.tar.gz"
	basePath := filepath.Join(dir, baseName)
	if err := os.WriteFile(basePath, baseArchive, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(basePath, time.Now().Add(-48*time.Hour), time.Now().Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("version: two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	current, err := collectBackupFiles(layout)
	if err != nil {
		t.Fatal(err)
	}
	daily, err := buildIncrementalBackupArchiveFromFiles(
		map[string]interface{}{},
		current,
		baseArchive,
		baseName,
		backupBytesSHA256(baseArchive),
		layout,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ipgaze-daily.tar.gz"), daily, 0o600); err != nil {
		t.Fatal(err)
	}
	newest := writeBackupFile(t, dir, "ipgaze_backup_2026-01-02.tar.gz", 10, time.Now())

	applyBackupRetention(dir, config.BackupRetentionConfig{MaxBackups: 1}, nil)

	if _, err := os.Stat(basePath); err != nil {
		t.Fatalf("incremental base was deleted: %v", err)
	}
	if _, err := os.Stat(newest); err != nil {
		t.Fatalf("newest full was deleted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ipgaze-daily.tar.gz")); err != nil {
		t.Fatalf("daily incremental was deleted: %v", err)
	}
}

func TestPreserveExistingDailyFullMovesBothEncryptionVariants(t *testing.T) {
	dir := t.TempDir()
	daily := filepath.Join(dir, "ipgaze_backup_2026-11-07.tar.gz")
	encrypted := daily + ".enc"
	if err := os.WriteFile(daily, []byte("plain backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(encrypted, []byte("encrypted backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	snapshotAt := time.Date(2026, 11, 7, 12, 34, 56, 0, time.UTC)
	if err := preserveExistingDailyFull(daily, snapshotAt); err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct {
		pattern string
		content string
	}{
		{pattern: "ipgaze_backup_2026-11-07_123456.tar.gz", content: "plain backup"},
		{pattern: "ipgaze_backup_2026-11-07_123456-01.tar.gz.enc", content: "encrypted backup"},
	} {
		data, err := os.ReadFile(filepath.Join(dir, want.pattern))
		if err != nil || string(data) != want.content {
			t.Fatalf("preserved %s = %q, err=%v", want.pattern, data, err)
		}
	}
	if _, err := os.Stat(daily); !os.IsNotExist(err) {
		t.Fatalf("daily full still occupies destination: err=%v", err)
	}
	if _, err := os.Stat(encrypted); !os.IsNotExist(err) {
		t.Fatalf("encrypted daily full still occupies destination: err=%v", err)
	}
}

func TestApplyBackupRetention_EmptyDir(t *testing.T) {
	dir := t.TempDir()
	applyBackupRetention(dir, config.BackupRetentionConfig{MaxBackups: 1}, nil)
	fulls, err := listFullBackups(dir)
	if err != nil || len(fulls) != 0 {
		t.Fatalf("expected empty dir to remain empty, got %v err=%v", fulls, err)
	}
}

func TestApplyBackupRetention_CleansUnclassifiedAndCapsIncrementals(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeBackupFile(t, dir, "ipgaze_backup_2026-01-01.tar.gz", 10, now.Add(-4*time.Hour))
	writeBackupFile(t, dir, "ipgaze_backup_2026-01-02.tar.gz", 10, now.Add(-3*time.Hour))
	writeBackupFile(t, dir, "ipgaze_backup_unknown.tar.gz", 10, now.Add(-2*time.Hour))
	writeBackupFile(t, dir, "ipgaze-daily.tar.gz", 10, now.Add(-time.Hour))
	writeBackupFile(t, dir, "ipgaze-hourly.tar.gz", 10, now)

	applyBackupRetention(dir, config.BackupRetentionConfig{MaxBackups: 2, MaxTotalSize: "25"}, nil)
	files, err := listAllBackupFiles(dir)
	if err != nil {
		t.Fatalf("listAllBackupFiles: %v", err)
	}
	var total int64
	for _, file := range files {
		total += file.size
	}
	if total > 25 {
		t.Fatalf("backup total size = %d, want <= 25 including incrementals", total)
	}
	if _, err := os.Stat(filepath.Join(dir, "ipgaze_backup_unknown.tar.gz")); !os.IsNotExist(err) {
		t.Fatalf("unclassified backup file remains after count retention: err=%v", err)
	}
}

func TestBackupDiskSpaceExceeded_BelowThreshold(t *testing.T) {
	dir := t.TempDir()
	skip, reason := backupDiskSpaceExceededWithUsage(dir, 90, nil, func(string) (uint64, int, error) {
		return 1 << 30, 89, nil
	})
	if skip {
		t.Errorf("did not expect disk space to be exceeded below threshold: %s", reason)
	}
}

func TestBackupDiskSpaceExceeded_InvalidThresholdDefaultsTo90(t *testing.T) {
	dir := t.TempDir()
	skip, reason := backupDiskSpaceExceededWithUsage(dir, 0, nil, func(string) (uint64, int, error) {
		return 1 << 30, 91, nil
	})
	if !skip || !strings.Contains(reason, "threshold 90%") {
		t.Errorf("invalid threshold result = (%t, %q), want skipped at default threshold 90%%", skip, reason)
	}
}

func TestFormatSize(t *testing.T) {
	tests := []struct {
		n    uint64
		want string
	}{
		{0, "0 bytes"},
		{512, "512 bytes"},
		{1024, "1 kilobyte"},
		{1536, "1.5 kilobytes"},
		{1 << 20, "1 megabyte"},
		{1 << 30, "1 gigabyte"},
	}
	for _, tt := range tests {
		if got := commonformat.Size(tt.n, "en"); got != tt.want {
			t.Errorf("Size(%d, en) = %q, want %q", tt.n, got, tt.want)
		}
	}
}

func TestNotifyBackupComplete_NilEmailManager_NoPanic(t *testing.T) {
	dir := t.TempDir()
	f := writeBackupFile(t, dir, "ipgaze_backup_2026-01-01.tar.gz", 100, time.Now())
	cfg := &config.AppConfig{}
	notifyBackupComplete(cfg, nil, "ipgaze", f)
}

func TestNotifyBackupFailed_NilEmailManager_NoPanic(t *testing.T) {
	cfg := &config.AppConfig{}
	notifyBackupFailed(cfg, nil, "ipgaze", errors.New("boom"))
}

func TestNotifyBackupComplete_EventDisabled_DoesNotSend(t *testing.T) {
	dir := t.TempDir()
	f := writeBackupFile(t, dir, "ipgaze_backup_2026-01-01.tar.gz", 100, time.Now())
	m := email.NewEmailManager(email.SMTPConfig{Enabled: true, Host: "smtp.example.invalid", Port: 587}, t.TempDir())
	cfg := &config.AppConfig{}
	cfg.Server.Notifications.Email.Events.BackupComplete = false
	// Should return immediately without attempting to connect (would block/error otherwise).
	notifyBackupComplete(cfg, m, "ipgaze", f)
}

func TestNotifyBackupFailed_EventDisabled_DoesNotSend(t *testing.T) {
	m := email.NewEmailManager(email.SMTPConfig{Enabled: true, Host: "smtp.example.invalid", Port: 587}, t.TempDir())
	cfg := &config.AppConfig{}
	cfg.Server.Notifications.Email.Events.BackupFailed = false
	notifyBackupFailed(cfg, m, "ipgaze", errors.New("boom"))
}
