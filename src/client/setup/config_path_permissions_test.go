package setup

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/apimgr/ipgaze/src/client/paths"
)

func TestEnsureConfigFileRejectsMissingExternalPath(t *testing.T) {
	redirectConfigDir(t)
	external := filepath.Join(t.TempDir(), "missing", "cli.yml")
	if created, err := EnsureConfigFile(external); err == nil || created {
		t.Fatalf("EnsureConfigFile(%q) = (%v, %v), want an error and no creation", external, created, err)
	}
	if _, err := os.Stat(filepath.Dir(external)); !os.IsNotExist(err) {
		t.Fatalf("external parent stat error = %v, want it to remain missing", err)
	}
}

func TestSaveCLIConfigToFileKeepsExternalConfigReadOnly(t *testing.T) {
	redirectConfigDir(t)
	external := filepath.Join(t.TempDir(), "cli.yml")
	before := []byte("server:\n  primary: https://existing.example\n")
	if err := os.WriteFile(external, before, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(external, 0o640); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(external)
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveCLIConfigToFile(&CLIConfig{Server: ServerConfig{Primary: "https://changed.example"}}, external); err == nil {
		t.Fatal("SaveCLIConfigToFile unexpectedly wrote an external config")
	}
	after, err := os.ReadFile(external)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("external config changed to %q", after)
	}
	afterInfo, err := os.Stat(external)
	if err != nil {
		t.Fatal(err)
	}
	if afterInfo.Mode().Perm() != info.Mode().Perm() {
		t.Fatalf("external config mode changed from %o to %o", info.Mode().Perm(), afterInfo.Mode().Perm())
	}
}

func TestWizardDoesNotRewriteExternalConfigDuringRollback(t *testing.T) {
	redirectConfigDir(t)
	external := filepath.Join(t.TempDir(), "cli.yml")
	before := []byte("server:\n  primary: https://existing.example\n")
	if err := os.WriteFile(external, before, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &CLIConfig{Server: ServerConfig{Primary: "https://old.example"}}
	if err := applyWizardResult(cfg, external, paths.ConfigFile(), "https://new.example", "", true, false); err == nil {
		t.Fatal("applyWizardResult unexpectedly saved an external config")
	}
	after, err := os.ReadFile(external)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("external config changed during rollback to %q", after)
	}
}

func TestSaveCLIConfigToFileTightensExistingInternalFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits do not apply on Windows")
	}
	redirectConfigDir(t)
	path := paths.ConfigFile()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("server: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := SaveCLIConfigToFile(&CLIConfig{Server: ServerConfig{Primary: "https://internal.example"}}, path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("saved internal config mode = %o, want 600", got)
	}
}
