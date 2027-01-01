package run

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestInstanceLockSharedAndExclusiveUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "instance.lock")
	first, err := acquireInstanceFileLock(path)
	if err != nil {
		t.Fatalf("acquire first shared lock: %v", err)
	}
	defer first.close()
	second, err := acquireInstanceFileLock(path)
	if err != nil {
		t.Fatalf("acquire second shared lock: %v", err)
	}
	if err := first.upgrade(); !errors.Is(err, errInstanceAlreadyRunning) {
		t.Fatalf("upgrade with a live peer = %v, want already-running error", err)
	}
	if err := second.close(); err != nil {
		t.Fatalf("release second shared lock: %v", err)
	}
	if err := first.upgrade(); err != nil {
		t.Fatalf("upgrade after peer exits: %v", err)
	}
	third, err := acquireInstanceFileLock(path)
	if !errors.Is(err, errInstanceAlreadyRunning) {
		if third != nil {
			_ = third.close()
		}
		t.Fatalf("shared lock while exclusive owner exists = %v, want already-running error", err)
	}
}

func TestInstanceLockCreatesPrivateRegularFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "instance.lock")
	lock, err := acquireInstanceFileLock(path)
	if err != nil {
		t.Fatalf("acquire lock: %v", err)
	}
	if err := lock.close(); err != nil {
		t.Fatalf("close lock: %v", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("stat lock file: %v", err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("lock file mode = %s, want regular file", info.Mode())
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("lock file permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestInstanceLockRejectsSymlinkPath(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, nil, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "instance.lock")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if lock, err := acquireInstanceFileLock(link); err == nil {
		_ = lock.close()
		t.Fatal("instance lock accepted a symlink path")
	}
}
