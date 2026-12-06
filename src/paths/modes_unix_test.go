//go:build !windows

package paths

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRepairModesRepairsGeneralTreesAndSkipsSpecialPaths(t *testing.T) {
	root := t.TempDir()
	dirs := Directories{
		Config: filepath.Join(root, "config"),
		Data:   filepath.Join(root, "data"),
		Cache:  filepath.Join(root, "cache"),
		Logs:   filepath.Join(root, "data", "logs"),
		DB:     filepath.Join(root, "db"),
	}
	dirs.Backup = filepath.Join(dirs.Data, "backup")
	paths := map[string]os.FileMode{
		filepath.Join(dirs.Config, "server.yml"):           0o644,
		filepath.Join(dirs.Config, "server.d", "site.yml"): 0o644,
		filepath.Join(dirs.Data, "public.txt"):             0o666,
		filepath.Join(dirs.Data, "security", "secret.db"):  0o644,
		filepath.Join(dirs.Backup, "archive.tar"):          0o666,
		filepath.Join(dirs.Logs, "unrelated.log"):          0o600,
	}
	for path, mode := range paths {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(root, "external.txt")
	if err := os.WriteFile(target, []byte("x"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dirs.Data, "linked.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := RepairModes(dirs, true); err != nil {
		t.Fatalf("RepairModes: %v", err)
	}
	for path, want := range map[string]os.FileMode{
		dirs.Config:                                        0o755,
		filepath.Join(dirs.Config, "server.d"):             0o755,
		filepath.Join(dirs.Data, "public.txt"):             0o644,
		filepath.Join(dirs.Config, "server.yml"):           0o644,
		filepath.Join(dirs.Config, "server.d", "site.yml"): 0o644,
		filepath.Join(dirs.Data, "security", "secret.db"):  0o644,
		filepath.Join(dirs.Backup, "archive.tar"):          0o666,
		filepath.Join(dirs.Logs, "unrelated.log"):          0o600,
		target: 0o666,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("mode %s = %04o, want %04o", path, got, want)
		}
	}
}

func TestRepairModesUsesUserModes(t *testing.T) {
	root := t.TempDir()
	dirs := Directories{Data: filepath.Join(root, "data")}
	if err := os.MkdirAll(dirs.Data, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dirs.Data, "state.db")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RepairModes(dirs, false); err != nil {
		t.Fatalf("RepairModes: %v", err)
	}
	info, err := os.Stat(dirs.Data)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Errorf("directory mode = %04o, want 0700", got)
	}
	info, err = os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("file mode = %04o, want 0600", got)
	}
}
