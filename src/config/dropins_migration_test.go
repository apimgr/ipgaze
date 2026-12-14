package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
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

func TestLoadMigratesLegacyKeysInDropInsInPlace(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  branding:\n    title: Base title\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropInDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "branding.yml")
	original := []byte("# keep this header\nserver:\n  title: Drop-in title # retain this note\n  i2p:\n    enabled: true   # retain spacing\n# keep this footer\n")
	if err := os.WriteFile(dropInPath, original, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("load configuration: %v", err)
	}
	if cfg.Server.Branding.Title != "Drop-in title" {
		t.Fatalf("effective title = %q, want drop-in value", cfg.Server.Branding.Title)
	}
	migrated, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# keep this header", "title: Drop-in title # retain this note", "enabled: true # retain spacing", "# keep this footer"} {
		if !strings.Contains(string(migrated), want) {
			t.Errorf("migrated drop-in missing preserved text %q: %s", want, migrated)
		}
	}
	var migratedDocument yaml.Node
	if err := yaml.Unmarshal(migrated, &migratedDocument); err != nil {
		t.Fatalf("parse migrated drop-in: %v", err)
	}
	if len(migratedDocument.Content) == 0 || findConfigNode(migratedDocument.Content[0], "server.title") != nil {
		t.Fatalf("legacy key remains in drop-in: %s", migrated)
	}
	backup, err := os.ReadFile(dropInPath + ".bak")
	if err != nil {
		t.Fatalf("read drop-in backup: %v", err)
	}
	if string(backup) != string(original) {
		t.Fatalf("drop-in backup = %q, want original %q", backup, original)
	}
}

func TestParseMergedConfigUsesLegacyKeysFromReadOnlyDropIns(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	base := []byte("server:\n  branding:\n    title: Base title\n")
	if err := os.WriteFile(path, base, 0o600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropInDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "branding.yml")
	original := []byte("# operator comment\nserver:\n  title: Read-only title\n")
	if err := os.WriteFile(dropInPath, original, 0o400); err != nil {
		t.Fatal(err)
	}
	if migrated := migrateLegacyKeysInMemory(dropInPath, original); !strings.Contains(string(migrated), "branding:") {
		t.Fatalf("in-memory legacy migration did not produce canonical key: %s", migrated)
	}

	cfg, err := parseMergedConfig(path, base)
	if err != nil {
		t.Fatalf("parse merged configuration: %v", err)
	}
	if cfg.Server.Branding.Title != "Read-only title" {
		t.Fatalf("effective title = %q, want read-only legacy value", cfg.Server.Branding.Title)
	}
	got, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("read-only drop-in changed: got %q, want %q", got, original)
	}
	if _, err := os.Stat(dropInPath + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("read-only drop-in backup stat = %v, want no backup", err)
	}
}

func TestParseMergedConfigReadsLegacyEncryptionKeyFromSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	base := []byte("server:\n  port: \"8080\"\n")
	if err := os.WriteFile(path, base, 0o600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(dir, "secrets.yml")
	secretData := []byte("server:\n  security:\n    encryption_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")
	if err := os.WriteFile(secretPath, secretData, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := parseMergedConfig(path, base)
	if err != nil {
		t.Fatalf("parse merged config: %v", err)
	}
	if cfg.Security.EncryptionKey != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" {
		t.Fatalf("effective security.encryption_key = %q", cfg.Security.EncryptionKey)
	}
	got, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(secretData) {
		t.Fatalf("read-only secret file changed: got %q, want %q", got, secretData)
	}
}

func TestParseMergedConfigPreservesConflictingReadOnlyDNSProviderAliases(t *testing.T) {
	configurationMigrationDegraded.Store(false)
	configurationAliasConflict.Store(false)
	t.Cleanup(func() {
		configurationMigrationDegraded.Store(false)
		configurationAliasConflict.Store(false)
	})
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	base := []byte("server: {}\n")
	if err := os.WriteFile(path, base, 0o600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropInDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "dns.yml")
	original := []byte("server:\n  ssl:\n    dns01:\n      provider: cloudflare\n    letsencrypt:\n      provider: route53\n")
	if err := os.WriteFile(dropInPath, original, 0o400); err != nil {
		t.Fatal(err)
	}

	cfg, err := parseMergedConfig(path, base)
	if err != nil {
		t.Fatalf("parse merged configuration: %v", err)
	}
	if cfg.Server.SSL.LetsEncrypt.DNSProvider != "" {
		t.Fatalf("conflicting aliases selected provider %q", cfg.Server.SSL.LetsEncrypt.DNSProvider)
	}
	if !configurationMigrationDegraded.Load() {
		t.Fatal("conflicting aliases did not degrade configuration health")
	}
	got, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("conflicting aliases changed in source: got %q, want %q", got, original)
	}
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
	dropIn := []byte("# keep this header\nserver:\n  i2p:\n    enabled: false   # operator note\n  port: '8080' # retain quote and spacing\n# keep this footer\n")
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
	wantDropIn := "# keep this header\nserver:\n  port: '8080' # retain quote and spacing\ni2p:\n  enabled: true # operator note\n# keep this footer\n"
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

func TestMigrateLegacySecretsPreservesUnchangedYAMLBytes(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	original := "# preserve header\nserver:\n  token: legacy-token # removed secret\n  security:\n    encryption_key: legacy-key # removed key\n    unrelated: keep  # preserve spacing\n  port: \"8080\"   # preserve port\n# preserve footer\n"
	if err := os.WriteFile(configPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(dir, "secrets.yml")
	existingSecrets := "# secrets header\nserver:\n  metrics:\n    custom: keep  # preserve secret formatting\n# secrets footer\n"
	if err := os.WriteFile(secretPath, []byte(existingSecrets), 0o600); err != nil {
		t.Fatal(err)
	}
	cleaned, err := migrateLegacySecrets(configPath, []byte(original))
	if err != nil {
		t.Fatalf("migrate legacy secrets: %v", err)
	}
	wantConfig := "# preserve header\nserver:\n  security:\n    unrelated: keep  # preserve spacing\n  port: \"8080\"   # preserve port\n# preserve footer\n"
	if string(cleaned) != wantConfig {
		t.Fatalf("cleaned config = %q, want %q", cleaned, wantConfig)
	}
	storedConfig, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(storedConfig) != wantConfig {
		t.Fatalf("persisted config = %q, want %q", storedConfig, wantConfig)
	}
	storedSecrets, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"# secrets header", "custom: keep  # preserve secret formatting", "token: legacy-token", "encryption_key: legacy-key", "encryption_key_version:", "# secrets footer"} {
		if !strings.Contains(string(storedSecrets), expected) {
			t.Errorf("secrets.yml lost %q: %s", expected, storedSecrets)
		}
	}
}

func TestMigrateConfiguredSecretsPreservesUnchangedFilesAndBackups(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	primary := []byte("# primary header\nserver:\n  port: \"8080\"   # keep spacing\n  token: adm_12345678901234567890123456789012 # move this value\n# primary footer\n")
	if err := os.WriteFile(configPath, primary, 0o600); err != nil {
		t.Fatal(err)
	}
	dropinDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dropinPath := filepath.Join(dropinDir, "10-mail.yml")
	dropin := []byte("# drop-in header\nserver:\n  notifications:\n    email:\n      smtp:\n        password: mail-password # move this value\n  branding:\n    title: 'custom title'  # keep quote and spaces\n# drop-in footer\n")
	if err := os.WriteFile(dropinPath, dropin, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = migrateConfiguredSecrets(configPath, primary)
	wantPrimary := "# primary header\nserver:\n  port: \"8080\"   # keep spacing\n# primary footer\n"
	wantDropin := "# drop-in header\nbranding:\n  title: 'custom title' # keep quote and spaces\n# drop-in footer\n"
	for path, want := range map[string]string{configPath: wantPrimary, dropinPath: wantDropin} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("migrated %s = %q, want %q", path, got, want)
		}
		backup, err := os.ReadFile(path + ".bak")
		if err != nil {
			t.Fatalf("read backup for %s: %v", path, err)
		}
		original := primary
		if path == dropinPath {
			original = dropin
		}
		if string(backup) != string(original) {
			t.Errorf("backup for %s is not byte-for-byte original", path)
		}
	}
	secrets, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"adm_12345678901234567890123456789012", "mail-password"} {
		if !strings.Contains(string(secrets), secret) {
			t.Errorf("secrets.yml missing migrated value %q", secret)
		}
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

func TestMigrateConfiguredSecretsDoesNotWriteSecretsWhenSourceBackupFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	content := []byte("# preserve\nserver:\n  token: operator-token # move me\n  port: 8080\n")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "backup-target")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path+".bak"); err != nil {
		t.Fatal(err)
	}

	got := migrateConfiguredSecrets(path, content)
	if string(got) != string(content) {
		t.Fatalf("failed migration changed returned source: %q", got)
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(stored) != string(content) {
		t.Fatalf("failed migration changed source file: %q", stored)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.yml")); !os.IsNotExist(err) {
		t.Fatalf("failed source cleanup persisted secrets.yml; err=%v", err)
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
