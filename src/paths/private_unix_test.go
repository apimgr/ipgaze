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
		filepath.Join(configDir, "yaml.d"), filepath.Join(configDir, "assets"),
		filepath.Join(configDir, "ssl"), filepath.Join(configDir, "tor", "site"),
		filepath.Join(configDir, "i2p"), filepath.Join(dataDir, "security"), filepath.Join(dataDir, "tor"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(secret, []byte("server: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := EnforcePrivate(configDir, dataDir); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(configDir, "yaml.d"), filepath.Join(configDir, "assets"),
		filepath.Join(configDir, "ssl"), filepath.Join(configDir, "tor"),
		filepath.Join(configDir, "tor", "site"), filepath.Join(configDir, "i2p"),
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
	info, err := os.Stat(secret)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("server.yml mode = %#o, want 0600", got)
	}
}
