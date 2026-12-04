package run

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestMigrateLegacyBrandingAssetsCopiesVerifiesAndSecures(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	legacyDir := filepath.Join(configDir, "assets")
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	content := []byte("legacy branding image")
	if err := os.WriteFile(filepath.Join(legacyDir, "logo.png"), content, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyBrandingAssets(configDir, dataDir); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dataDir, "assets", "logo.png"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("migrated branding asset = %q, want %q", got, content)
	}
	info, err := os.Stat(filepath.Join(dataDir, "assets", "logo.png"))
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("migrated branding asset mode = %#o, want 0600", mode)
	}
	if _, err := os.Lstat(legacyDir); !os.IsNotExist(err) {
		t.Fatalf("legacy asset directory still exists: %v", err)
	}
}

func TestMigrateLegacyBrandingAssetsKeepsExistingDestination(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	legacyDir := filepath.Join(configDir, "assets")
	assetsDir := filepath.Join(dataDir, "assets")
	for _, dir := range []string{legacyDir, assetsDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "logo.png"), []byte("legacy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetsDir, "logo.png"), []byte("current"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyBrandingAssets(configDir, dataDir); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(assetsDir, "logo.png"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "current" {
		t.Fatalf("existing asset = %q, want current asset", got)
	}
	if _, err := os.Stat(filepath.Join(legacyDir, "logo.png")); err != nil {
		t.Fatalf("conflicting legacy asset was not preserved: %v", err)
	}
}
