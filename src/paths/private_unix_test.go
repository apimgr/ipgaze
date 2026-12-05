//go:build !windows

package paths

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEnforcePrivateRepairsPrivateTrees(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	for _, dir := range []string{
		filepath.Join(configDir, "ssl"), filepath.Join(configDir, "tor", "site"),
		filepath.Join(configDir, "i2p"), filepath.Join(dataDir, "assets"), filepath.Join(dataDir, "security"), filepath.Join(dataDir, "tor"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := EnforcePrivate(configDir, dataDir); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(configDir, "ssl"), filepath.Join(configDir, "tor"),
		filepath.Join(configDir, "tor", "site"), filepath.Join(configDir, "i2p"), filepath.Join(dataDir, "assets"),
		filepath.Join(dataDir, "security"), filepath.Join(dataDir, "tor"),
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o700 {
			t.Errorf("directory %s mode = %#o, want 0700", path, got)
		}
	}
}

func TestEnforcePrivateRepairsSymlinkTargetsAndCreatesDanglingDirectory(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(t.TempDir(), "ssl-target")
	if err := os.Mkdir(external, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(configDir, "ssl")); err != nil {
		t.Fatal(err)
	}
	danglingTarget := filepath.Join(t.TempDir(), "missing", "assets-target")
	if err := os.Symlink(danglingTarget, filepath.Join(dataDir, "assets")); err != nil {
		t.Fatal(err)
	}
	if err := EnforcePrivate(configDir, dataDir); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{external, danglingTarget} {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o700 {
			t.Errorf("target %s mode = %#o, want 0700", target, got)
		}
	}
	for _, link := range []string{filepath.Join(configDir, "ssl"), filepath.Join(dataDir, "assets")} {
		info, err := os.Lstat(link)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("app path %s was replaced instead of preserved", link)
		}
	}
}

func TestEnforcePrivateDoesNotRepairNestedSymlinkTargets(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	assets := filepath.Join(dataDir, "assets")
	if err := os.MkdirAll(assets, 0o700); err != nil {
		t.Fatal(err)
	}
	regularAsset := filepath.Join(assets, "regular-image")
	if err := os.WriteFile(regularAsset, []byte("image"), 0o644); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(t.TempDir(), "linked-image")
	if err := os.WriteFile(external, []byte("image"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(assets, "linked-image")); err != nil {
		t.Fatal(err)
	}
	if err := EnforcePrivate(configDir, dataDir); err != nil {
		t.Fatal(err)
	}
	regularInfo, err := os.Stat(regularAsset)
	if err != nil {
		t.Fatal(err)
	}
	if got := regularInfo.Mode().Perm(); got != 0o600 {
		t.Errorf("regular private file mode = %#o, want 0600", got)
	}
	info, err := os.Stat(external)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o644 {
		t.Errorf("nested symlink target mode = %#o, want unchanged 0644", got)
	}
}
