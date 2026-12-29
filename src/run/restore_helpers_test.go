package run

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDirOrFileExists(t *testing.T) {
	dir := t.TempDir()

	t.Run("existing file returns true", func(t *testing.T) {
		f := filepath.Join(dir, "exists.txt")
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if !dirOrFileExists(f) {
			t.Error("expected true for existing file")
		}
	})

	t.Run("existing dir returns true", func(t *testing.T) {
		if !dirOrFileExists(dir) {
			t.Error("expected true for existing dir")
		}
	})

	t.Run("missing path returns false", func(t *testing.T) {
		if dirOrFileExists(filepath.Join(dir, "no-such-path")) {
			t.Error("expected false for missing path")
		}
	})
}

func TestRestoreCopyFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.txt")
	dst := filepath.Join(dir, "nested", "dst.txt")

	if err := os.WriteFile(src, []byte("hello world"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := restoreCopyFile(src, dst, 0o640); err != nil {
		t.Fatalf("restoreCopyFile: %v", err)
	}

	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read dst: %v", err)
	}
	if string(got) != "hello world" {
		t.Errorf("dst content = %q, want %q", got, "hello world")
	}

	t.Run("missing source returns error", func(t *testing.T) {
		if err := restoreCopyFile(filepath.Join(dir, "missing"), filepath.Join(dir, "out"), 0o600); err == nil {
			t.Error("expected error for missing source file")
		}
	})
}

func TestRestoreCopyDir(t *testing.T) {
	src := t.TempDir()
	dst := filepath.Join(t.TempDir(), "copied")

	if err := os.MkdirAll(filepath.Join(src, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "sub", "b.txt"), []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := restoreCopyDir(src, dst); err != nil {
		t.Fatalf("restoreCopyDir: %v", err)
	}

	for _, rel := range []string{"a.txt", filepath.Join("sub", "b.txt")} {
		if _, err := os.Stat(filepath.Join(dst, rel)); err != nil {
			t.Errorf("expected %s to exist in copy: %v", rel, err)
		}
	}
}

func TestRestoreMoveDir(t *testing.T) {
	t.Run("same filesystem rename", func(t *testing.T) {
		root := t.TempDir()
		src := filepath.Join(root, "src")
		dst := filepath.Join(root, "dst", "nested")
		if err := os.MkdirAll(src, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, "f.txt"), []byte("f"), 0o644); err != nil {
			t.Fatal(err)
		}

		if err := restoreMoveDir(src, dst); err != nil {
			t.Fatalf("restoreMoveDir: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dst, "f.txt")); err != nil {
			t.Errorf("expected file moved into dst: %v", err)
		}
		if _, err := os.Stat(src); !os.IsNotExist(err) {
			t.Error("expected src to no longer exist after move")
		}
	})
}

func TestRestoreReplaceDir(t *testing.T) {
	t.Run("no existing dst just moves src in", func(t *testing.T) {
		root := t.TempDir()
		src := filepath.Join(root, "src")
		dst := filepath.Join(root, "dst")
		if err := os.MkdirAll(src, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, "new.txt"), []byte("new"), 0o644); err != nil {
			t.Fatal(err)
		}

		if err := restoreReplaceDir(src, dst); err != nil {
			t.Fatalf("restoreReplaceDir: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dst, "new.txt")); err != nil {
			t.Errorf("expected new.txt in replaced dst: %v", err)
		}
	})

	t.Run("existing dst is replaced with new content", func(t *testing.T) {
		root := t.TempDir()
		src := filepath.Join(root, "src")
		dst := filepath.Join(root, "dst")
		if err := os.MkdirAll(src, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dst, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, "old.txt"), []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, "new.txt"), []byte("new"), 0o644); err != nil {
			t.Fatal(err)
		}

		if err := restoreReplaceDir(src, dst); err != nil {
			t.Fatalf("restoreReplaceDir: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dst, "new.txt")); err != nil {
			t.Errorf("expected new.txt in replaced dst: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dst, "old.txt")); !os.IsNotExist(err) {
			t.Error("expected old.txt to be gone after replace")
		}
		if _, err := os.Stat(dst + ".restore-old"); !os.IsNotExist(err) {
			t.Error("expected .restore-old cleanup after successful replace")
		}
	})
}

func TestRestoreReplaceDirRecoversInterruptedBackupBeforeReplacing(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	dst := filepath.Join(root, "dst")
	old := dst + ".restore-old"
	for _, dir := range []string{src, old} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(src, "new.txt"), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "live.txt"), []byte("live"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := restoreReplaceDir(src, dst); err != nil {
		t.Fatalf("restoreReplaceDir after interrupted old-directory move: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "new.txt")); err != nil {
		t.Errorf("restored content is missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "live.txt")); !os.IsNotExist(err) {
		t.Errorf("old content unexpectedly remains in completed restore: %v", err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Errorf("restore recovery directory remains: %v", err)
	}
}

func TestRestoreReplaceDirHandlesInterruptedInstallAndRollback(t *testing.T) {
	t.Run("new destination exists with old backup", func(t *testing.T) {
		root := t.TempDir()
		src := filepath.Join(root, "src")
		dst := filepath.Join(root, "dst")
		old := dst + ".restore-old"
		for _, dir := range []string{src, dst, old} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(src, "next.txt"), []byte("next"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, "installed.txt"), []byte("installed"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(old, "previous.txt"), []byte("previous"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := restoreReplaceDir(src, dst); err != nil {
			t.Fatalf("restoreReplaceDir after install interruption: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dst, "next.txt")); err != nil {
			t.Errorf("new restore content missing: %v", err)
		}
		if _, err := os.Stat(old); !os.IsNotExist(err) {
			t.Errorf("stale previous directory remains: %v", err)
		}
	})

	t.Run("failed new move restores live destination", func(t *testing.T) {
		root := t.TempDir()
		dst := filepath.Join(root, "dst")
		if err := os.MkdirAll(dst, 0o700); err != nil {
			t.Fatal(err)
		}
		live := filepath.Join(dst, "live.txt")
		if err := os.WriteFile(live, []byte("live"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := restoreReplaceDir(filepath.Join(root, "missing-src"), dst); err == nil {
			t.Fatal("restoreReplaceDir succeeded with missing source")
		}
		got, err := os.ReadFile(live)
		if err != nil || string(got) != "live" {
			t.Fatalf("live destination after rollback = %q, err=%v", got, err)
		}
		if _, err := os.Stat(dst + ".restore-old"); !os.IsNotExist(err) {
			t.Errorf("rollback backup remains: %v", err)
		}
	})
}

func TestRecoverInterruptedRestoreDirUsesTransactionMarker(t *testing.T) {
	root := t.TempDir()
	dst := filepath.Join(root, "dst")
	old := dst + ".restore-old"
	marker := dst + ".restore-in-progress"
	for _, dir := range []string{dst, old} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dst, "partial.txt"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "live.txt"), []byte("live"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte("restore-in-progress\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := recoverInterruptedRestoreDir(dst); err != nil {
		t.Fatalf("recoverInterruptedRestoreDir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "live.txt")); err != nil {
		t.Errorf("live directory was not restored: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "partial.txt")); !os.IsNotExist(err) {
		t.Errorf("partial restore content remains: %v", err)
	}
	for _, path := range []string{old, marker} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("recovery artifact %s remains: %v", filepath.Base(path), err)
		}
	}
}
