package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestLoadDoesNotSplitServerConfigOrCreateDropInDirectory(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := []byte("server:\n  port: \"8088\"\nbranding:\n  title: Inline title\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatalf("load configuration: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("server.yml changed during load: got %q, want %q", got, original)
	}
	if _, err := os.Stat(filepath.Join(dir, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("load created server.d without operator drop-ins: %v", err)
	}
}

func TestInitOnlyEnvironmentSeedsFirstRunAndIsIgnoredLater(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	t.Setenv("APPLICATION_NAME", "Initial title")
	t.Setenv("I2P_ENABLED", "true")
	t.Setenv("SMTP_HOST", "mail.initial.example")
	t.Setenv("SMTP_PASSWORD", "seed-password")
	t.Setenv("SMTP_FROM_EMAIL", "sender@initial.example")

	first, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("load first-run configuration: %v", err)
	}
	if first.Server.Branding.Title != "Initial title" || !first.Server.I2P.Enabled ||
		first.Notify.Email.SMTP.Host != "mail.initial.example" ||
		first.Notify.Email.From.Email != "sender@initial.example" {
		t.Fatalf("first-run environment was not seeded: title=%q i2p=%t smtp=%q sender=%q",
			first.Server.Branding.Title, first.Server.I2P.Enabled,
			first.Notify.Email.SMTP.Host, first.Notify.Email.From.Email)
	}

	serverConfig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(serverConfig) == "" || containsSecret(string(serverConfig), "seed-password") {
		t.Fatal("SMTP password was not kept out of server.yml")
	}
	for _, defaultKey := range []string{"  port:", "  cors:", "  database:", "  db:", "web:"} {
		if strings.Contains(string(serverConfig), defaultKey) {
			t.Fatalf("first-run server.yml contains unseeded default %q: %s", defaultKey, serverConfig)
		}
	}
	for _, seededValue := range []string{"Initial title", "mail.initial.example", "sender@initial.example", "enabled: true"} {
		if !strings.Contains(string(serverConfig), seededValue) {
			t.Fatalf("first-run server.yml omitted seeded value %q: %s", seededValue, serverConfig)
		}
	}
	secrets, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read generated secrets file: %v", err)
	}
	if !containsSecret(string(secrets), "seed-password") {
		t.Fatal("SMTP password was not written to secrets.yml")
	}

	t.Setenv("APPLICATION_NAME", "Later title")
	t.Setenv("I2P_ENABLED", "false")
	t.Setenv("SMTP_HOST", "mail.later.example")
	t.Setenv("SMTP_PASSWORD", "later-password")
	second, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("load existing configuration: %v", err)
	}
	if second.Server.Branding.Title != "Initial title" || !second.Server.I2P.Enabled ||
		second.Notify.Email.SMTP.Host != "mail.initial.example" {
		t.Fatal("init-only environment variables changed an existing installation")
	}
}

func containsSecret(content, secret string) bool {
	return strings.Contains(content, secret)
}

func TestSetBooleanConfigValueUpdatesSupplyingFileAndKeepsComments(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	base := []byte("server:\n  port: \"8080\"\n")
	if err := os.WriteFile(path, base, 0o600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropInDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "i2p.yml")
	dropIn := []byte("# keep this header\ni2p:\n  enabled: false   # operator note\nserver:\n  port: '8080' # retain quote and spacing\n# keep this footer\n")
	if err := os.WriteFile(dropInPath, dropIn, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatalf("load configuration: %v", err)
	}
	if err := SetBooleanConfigValue(dir, "i2p.enabled", true); err != nil {
		t.Fatalf("update supplying file: %v", err)
	}
	gotDropIn, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatal(err)
	}
	wantDropIn := "# keep this header\ni2p:\n  enabled: true   # operator note\nserver:\n  port: '8080' # retain quote and spacing\n# keep this footer\n"
	if string(gotDropIn) != wantDropIn {
		t.Fatalf("updated drop-in changed unrelated bytes:\n got: %q\nwant: %q", gotDropIn, wantDropIn)
	}
	gotBase, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBase) != string(base) {
		t.Fatalf("base configuration changed: got %q, want %q", gotBase, base)
	}
}

func TestSetConfigValueAddsDefaultSettingWithoutReformatting(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	base := []byte("# first\nserver:\n  port: '8080'  # keep\nweb: {}\n# last\n")
	if err := os.WriteFile(path, base, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatalf("load configuration: %v", err)
	}
	if err := SetConfigValue(dir, "server.mode", "debug"); err != nil {
		t.Fatalf("add default-backed setting: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := "# first\nserver:\n  port: '8080'  # keep\n  mode: debug\nweb: {}\n# last\n"
	if string(got) != want {
		t.Fatalf("adding setting changed unrelated bytes:\n got: %q\nwant: %q", got, want)
	}
}

func TestSetConfigValueExpandsEmptyInlineMapping(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server: {} # keep this note\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatalf("load configuration: %v", err)
	}
	if err := SetConfigValue(dir, "server.mode", "debug"); err != nil {
		t.Fatalf("add setting to inline mapping: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := "server:  # keep this note\n  mode: debug\n"; string(got) != want {
		t.Fatalf("expanded inline mapping = %q, want %q", got, want)
	}
}

func TestSyncYAMLNodeBytesExpandsEmptyInlineParentAtCorrectDepth(t *testing.T) {
	content := []byte("# header\nserver: {} # preserve note\n")
	var document yaml.Node
	if err := yaml.Unmarshal(content, &document); err != nil {
		t.Fatal(err)
	}
	original := cloneYAMLNode(document.Content[0])
	updated := cloneYAMLNode(document.Content[0])
	setConfigNode(updated, "server.security.encryption_key", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "encoded-key"})
	got, err := syncYAMLNodeBytes(content, original, updated, "")
	if err != nil {
		t.Fatalf("sync inline mapping: %v", err)
	}
	want := "# header\nserver:  # preserve note\n  security:\n    encryption_key: encoded-key\n"
	if string(got) != want {
		t.Fatalf("expanded inline mapping = %q, want %q", got, want)
	}
}

func TestSetConfigValueUpdatesSupplyingFile(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	base := []byte("server:\n  mode: production\n")
	if err := os.WriteFile(path, base, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatalf("load configuration: %v", err)
	}
	if err := SetConfigValue(dir, "server.mode", "debug"); err != nil {
		t.Fatalf("update config value: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "mode: debug") {
		t.Fatalf("mode was not updated: %s", got)
	}
}

func TestSetConfigValueRefusesReadOnlySource(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  mode: production\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatalf("load configuration: %v", err)
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := SetConfigValue(dir, "server.mode", "debug"); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("read-only source error = %v, want a read-only error", err)
	}
}

func TestLoadDoesNotReadOrRenameYamlDropInDirectory(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyDir := filepath.Join(dir, "yaml.d")
	if err := os.Mkdir(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyPath := filepath.Join(legacyDir, "10-old.yml")
	if err := os.WriteFile(legacyPath, []byte("server:\n  port: '9191'\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("load configuration: %v", err)
	}
	if cfg.Server.Port != DefaultConfig().Server.Port {
		t.Fatalf("server.port = %q, want default %q", cfg.Server.Port, DefaultConfig().Server.Port)
	}
	if _, err := os.Stat(legacyPath); err != nil {
		t.Fatalf("old drop-in was moved or removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("load created server.d while ignoring yaml.d: %v", err)
	}
}

func TestLoadDoesNotMapLegacyServerKeys(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	path := filepath.Join(t.TempDir(), "server.yml")
	original := []byte("server:\n  title: Old title\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("load configuration: %v", err)
	}
	if cfg.Server.Branding.Title == "Old title" {
		t.Fatal("legacy server.title was mapped to server.branding.title")
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(stored) != string(original) {
		t.Fatalf("load rewrote the old config: got %q, want %q", stored, original)
	}
}
