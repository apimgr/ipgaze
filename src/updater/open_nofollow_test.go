package updater

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenRegularFileNoFollow(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("release"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := openRegularFileNoFollow(target)
	if err != nil {
		t.Fatalf("open regular file: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	if file, err := openRegularFileNoFollow(link); err == nil {
		_ = file.Close()
		t.Fatal("openRegularFileNoFollow() followed a symlink")
	}
	if _, err := openRegularFileNoFollow(dir); err == nil {
		t.Fatal("openRegularFileNoFollow() accepted a directory")
	}
	targetDir := filepath.Join(dir, "target-dir")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "child"), []byte("release"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(dir, "dir-link")
	if err := os.Symlink(targetDir, dirLink); err != nil {
		t.Skipf("directory symlink creation is unavailable: %v", err)
	}
	if file, err := openRegularFileNoFollow(filepath.Join(dirLink, "child")); err == nil {
		_ = file.Close()
		t.Fatal("openRegularFileNoFollow() traversed a symlinked parent directory")
	}
}

func TestVerifyExistingRegularFileAppendNoFollow(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(target, []byte("entry\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyExistingRegularFileAppendNoFollow(target); err != nil {
		t.Fatalf("append-open regular file: %v", err)
	}
	if err := VerifyExistingRegularFileAppendNoFollow(dir); err == nil {
		t.Fatal("append-open check accepted a directory")
	}
	link := filepath.Join(dir, "audit-link.log")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	if err := VerifyExistingRegularFileAppendNoFollow(link); err == nil {
		t.Fatal("append-open check followed an audit symlink")
	}
}
