package setup

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/apimgr/ipgaze/src/client/paths"
)

func TestPersistIssuedOwnerTokenOnlyFillsEmptyConfig(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, ".config"))
	path := paths.ConfigFile()
	cfg := &CLIConfig{}

	saved, err := PersistIssuedOwnerToken(cfg, path, "own-issued")
	if err != nil {
		t.Fatal(err)
	}
	if !saved || cfg.Auth.Token != "own-issued" {
		t.Fatalf("saved=%v token=%q", saved, cfg.Auth.Token)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config permissions = %o, want 600", info.Mode().Perm())
	}

	saved, err = PersistIssuedOwnerToken(cfg, path, "own-second")
	if err != nil {
		t.Fatal(err)
	}
	if saved || cfg.Auth.Token != "own-issued" {
		t.Fatalf("existing token changed: saved=%v token=%q", saved, cfg.Auth.Token)
	}
}

func TestPersistRotatedAndClearRevokedOwnerTokenMatchCurrentValue(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, ".config"))
	path := paths.ConfigFile()
	cfg := &CLIConfig{Auth: AuthConfig{Token: "own-before"}}

	saved, err := PersistRotatedOwnerToken(cfg, path, "other-token", "own-after")
	if err != nil || saved || cfg.Auth.Token != "own-before" {
		t.Fatalf("mismatched rotation changed token: saved=%v token=%q err=%v", saved, cfg.Auth.Token, err)
	}
	saved, err = PersistRotatedOwnerToken(cfg, path, "own-before", "own-after")
	if err != nil || !saved || cfg.Auth.Token != "own-after" {
		t.Fatalf("rotation not persisted: saved=%v token=%q err=%v", saved, cfg.Auth.Token, err)
	}
	saved, err = ClearRevokedOwnerToken(cfg, path, "own-before")
	if err != nil || saved || cfg.Auth.Token != "own-after" {
		t.Fatalf("mismatched revoke changed token: saved=%v token=%q err=%v", saved, cfg.Auth.Token, err)
	}
	saved, err = ClearRevokedOwnerToken(cfg, path, "own-after")
	if err != nil || !saved || cfg.Auth.Token != "" {
		t.Fatalf("revoked token not cleared: saved=%v token=%q err=%v", saved, cfg.Auth.Token, err)
	}
}
