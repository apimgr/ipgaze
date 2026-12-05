//go:build !windows

package updater

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestValidateManualUpdateTarget(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "ipgaze")
	if err := os.WriteFile(binaryPath, []byte("executable"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(binaryPath)
	if err != nil {
		t.Fatal(err)
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("cannot inspect test executable owner")
	}
	if err := validateManualUpdateTargetAs(binaryPath, owner.Uid); err != nil {
		t.Fatalf("validate owned target: %v", err)
	}
	if err := validateManualUpdateTargetAs(binaryPath, owner.Uid+1); err == nil {
		t.Fatal("validateManualUpdateTargetAs() accepted an executable owned by another user")
	}
	linkPath := filepath.Join(dir, "ipgaze-link")
	if err := os.Symlink(binaryPath, linkPath); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	if err := validateManualUpdateTargetAs(linkPath, owner.Uid); err == nil {
		t.Fatal("validateManualUpdateTargetAs() accepted a symlink")
	}
	unsafeMode := os.FileMode(0o500)
	if owner.Uid == 0 {
		unsafeMode = 0o777
	}
	if err := os.Chmod(dir, unsafeMode); err != nil {
		t.Fatal(err)
	}
	if err := validateManualUpdateTargetAs(binaryPath, owner.Uid); err == nil {
		t.Fatal("validateManualUpdateTargetAs() accepted a directory with unsafe permissions")
	}
}
