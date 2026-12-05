package run

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRestoreDatabaseDirWritesThroughDatabaseFileLink(t *testing.T) {
	root := t.TempDir()
	sourceDir := filepath.Join(root, "archive", "db")
	targetDir := filepath.Join(root, "live", "db")
	if err := os.MkdirAll(sourceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(sourceDir, "server.db")
	if err := os.WriteFile(source, []byte("restored database"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "external", "server.db")
	if err := os.Mkdir(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("old database"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(targetDir, "server.db")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("create database symlink: %v", err)
	}
	if err := restoreDatabaseDir(sourceDir, targetDir); err != nil {
		t.Fatalf("restoreDatabaseDir(): %v", err)
	}
	if info, err := os.Lstat(link); err != nil {
		t.Fatal(err)
	} else if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("database symlink was replaced")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "restored database" {
		t.Errorf("restored target contents = %q", got)
	}
}

func TestRestoreDatabaseDirCreatesDanglingLinkTarget(t *testing.T) {
	root := t.TempDir()
	sourceDir := filepath.Join(root, "archive", "db")
	targetDir := filepath.Join(root, "live", "db")
	if err := os.MkdirAll(sourceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourceDir, "server.db"), []byte("restored database"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "external", "nested", "server.db")
	link := filepath.Join(targetDir, "server.db")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("create dangling database symlink: %v", err)
	}
	if err := restoreDatabaseDir(sourceDir, targetDir); err != nil {
		t.Fatalf("restoreDatabaseDir(): %v", err)
	}
	if info, err := os.Lstat(link); err != nil {
		t.Fatal(err)
	} else if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("dangling database symlink was replaced")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "restored database" {
		t.Errorf("restored target contents = %q", got)
	}
}
