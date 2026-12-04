package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrepareConfigDropInDirectoryRenamesLegacyLayout(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "yaml.d")
	if err := os.Mkdir(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	content := []byte("server:\n  branding:\n    title: Legacy title\n")
	if err := os.WriteFile(filepath.Join(legacy, "branding.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := prepareConfigDropInDirectory(dir); err != nil {
		t.Fatalf("prepare legacy drop-ins: %v", err)
	}
	current := filepath.Join(dir, "server.d")
	if got := configDropInDirectory(dir); got != current {
		t.Fatalf("active drop-in directory = %q, want %q", got, current)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("legacy directory still exists after migration: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(current, "branding.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(content) {
		t.Fatalf("migrated drop-in = %q, want unchanged %q", got, content)
	}
}

func TestPrepareConfigDropInDirectoryPrefersCurrentWhenBothExist(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "server.d")
	legacy := filepath.Join(dir, "yaml.d")
	for _, path := range []string{current, legacy} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	if err := prepareConfigDropInDirectory(dir); err != nil {
		t.Fatalf("prepare both drop-in directories: %v", err)
	}
	if got := configDropInDirectory(dir); got != current {
		t.Fatalf("active drop-in directory = %q, want %q", got, current)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatalf("legacy directory should be left untouched when both exist: %v", err)
	}
}

func TestLoadDoesNotSplitServerConfigOrCreateDropInDirectory(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := []byte("server:\n  port: \"8088\"\n  branding:\n    title: Inline title\n")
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
		first.Server.Notifications.Email.SMTP.Host != "mail.initial.example" ||
		first.Server.Notifications.Email.From.Email != "sender@initial.example" {
		t.Fatalf("first-run environment was not seeded: title=%q i2p=%t smtp=%q sender=%q",
			first.Server.Branding.Title, first.Server.I2P.Enabled,
			first.Server.Notifications.Email.SMTP.Host, first.Server.Notifications.Email.From.Email)
	}

	serverConfig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(serverConfig) == "" || containsSecret(string(serverConfig), "seed-password") {
		t.Fatal("SMTP password was not kept out of server.yml")
	}
	for _, defaultKey := range []string{"  port:", "  cors:", "  database:", "  rate_limit:", "web:"} {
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
		second.Server.Notifications.Email.SMTP.Host != "mail.initial.example" {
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
	dropIn := []byte("server:\n  i2p:\n    enabled: false # operator note\n")
	if err := os.WriteFile(dropInPath, dropIn, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatalf("load configuration: %v", err)
	}
	if err := SetBooleanConfigValue(dir, "server.i2p.enabled", true); err != nil {
		t.Fatalf("update supplying file: %v", err)
	}
	gotDropIn, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotDropIn), "enabled: true # operator note") {
		t.Fatalf("updated drop-in lost value or comment: %s", gotDropIn)
	}
	gotBase, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBase) != string(base) {
		t.Fatalf("base configuration changed: got %q, want %q", gotBase, base)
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
