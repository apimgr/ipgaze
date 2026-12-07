package run

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupDirectoryMode(t *testing.T) {
	if got := backupDirectoryMode(true); got != 0o755 {
		t.Errorf("backupDirectoryMode(system) = %#o, want %#o", got, 0o755)
	}
	if got := backupDirectoryMode(false); got != 0o700 {
		t.Errorf("backupDirectoryMode(user) = %#o, want %#o", got, 0o700)
	}
}

func TestCheckBackupDirectoryWritableRemovesProbe(t *testing.T) {
	dir := t.TempDir()
	if err := checkBackupDirectoryWritable(dir, "ipgaze"); err != nil {
		t.Fatalf("checkBackupDirectoryWritable() error = %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read backup directory: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("backup directory contains probe artifacts: %v", entries)
	}
}

func TestCheckBackupDirectoryWritableReportsFailureDetails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(path, []byte("blocker"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := checkBackupDirectoryWritable(path, "service-user")
	if err == nil {
		t.Fatal("checkBackupDirectoryWritable() error = nil, want a probe error")
	}
	for _, want := range []string{path, "owner", "mode", "service user service-user"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
}
