package run

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRepairSQLiteTargetCreatesAndSecuresTargetDirectory(t *testing.T) {
	target := filepath.Join(t.TempDir(), "external", "nested", "server.db")
	if err := repairSQLiteTarget(target, false, -1, -1); err != nil {
		t.Fatalf("repairSQLiteTarget(): %v", err)
	}
	dirInfo, err := os.Stat(filepath.Dir(target))
	if err != nil {
		t.Fatalf("stat target directory: %v", err)
	}
	if got := dirInfo.Mode().Perm(); got != 0o700 {
		t.Errorf("target directory mode = %#o, want 0700", got)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Errorf("repair created database file before SQLite opened it: err = %v", err)
	}
}

func TestRepairSQLiteTargetSecuresExistingFile(t *testing.T) {
	target := filepath.Join(t.TempDir(), "server.db")
	if err := os.WriteFile(target, []byte("database"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := repairSQLiteTarget(target, false, -1, -1); err != nil {
		t.Fatalf("repairSQLiteTarget(): %v", err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("database file mode = %#o, want 0600", got)
	}
}
