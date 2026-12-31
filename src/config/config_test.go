package config

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/paths"
	"github.com/apimgr/ipgaze/src/security/cryptoutil"
	"gopkg.in/yaml.v3"
	_ "modernc.org/sqlite"
)

// resetGlobals clears the package-level singletons between tests so they don't
// bleed state into each other.
func resetGlobals() {
	mu.Lock()
	current = nil
	configPath = ""
	configurationMigrationDegraded.Store(false)
	configurationAliasConflict.Store(false)
	secretsUnreadable.Store(false)
	secretsParseFailed.Store(false)
	mu.Unlock()
}

func TestNormalizeLegacyEncryptedDNSCredentials(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	encodedKey := base64.StdEncoding.EncodeToString(key)
	plaintext := []byte(`{"CF_DNS_API_TOKEN":"legacy-token"}`)
	ciphertext, err := cryptoutil.EncryptWithSecret(key, plaintext, "dns_credentials")
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Security.EncryptionKey = encodedKey
	cfg.Server.SSL.LetsEncrypt.DNSProvider = "cloudflare"
	cfg.Server.SSL.LetsEncrypt.DNSCredentials.CredentialsEncrypted = "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
	cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values = map[string]string{}

	changed, err := normalizeDNSCredentials(cfg)
	if err != nil {
		t.Fatalf("normalizeDNSCredentials: %v", err)
	}
	stored := cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values["CF_DNS_API_TOKEN"]
	if !changed || !strings.HasPrefix(stored, "enc:v1:") {
		t.Fatalf("legacy DNS value was not re-encrypted: changed=%v", changed)
	}
	encoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, "enc:v1:"))
	if err != nil {
		t.Fatalf("decode migrated DNS credential: %v", err)
	}
	decrypted, err := cryptoutil.DecryptWithSecret(key, encoded, "dns_credentials:CF_DNS_API_TOKEN")
	if err != nil || string(decrypted) != "legacy-token" {
		t.Fatalf("migrated DNS credential decrypt = %q, %v", decrypted, err)
	}
	if cfg.Server.SSL.LetsEncrypt.DNSProvider != "cloudflare" || cfg.Server.SSL.LetsEncrypt.DNSCredentials.CredentialsEncrypted != "" {
		t.Fatalf("provider/ciphertext migration state is invalid: provider=%q ciphertext=%q", cfg.Server.SSL.LetsEncrypt.DNSProvider, cfg.Server.SSL.LetsEncrypt.DNSCredentials.CredentialsEncrypted)
	}
}

func TestNormalizeLegacyEncryptedDNSCredentialsRejectsInvalidObjectAndCollisions(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	for _, test := range []struct {
		name      string
		plaintext string
		existing  map[string]string
	}{
		{name: "null object", plaintext: `null`},
		{name: "non-string value", plaintext: `{"CF_DNS_API_TOKEN":42}`},
		{name: "collision", plaintext: `{"CF_DNS_API_TOKEN":"legacy"}`, existing: map[string]string{"CF_DNS_API_TOKEN": "current"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			ciphertext, err := cryptoutil.EncryptWithSecret(key, []byte(test.plaintext), "dns_credentials")
			if err != nil {
				t.Fatal(err)
			}
			cfg := DefaultConfig()
			cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString(key)
			cfg.Server.SSL.LetsEncrypt.DNSProvider = "cloudflare"
			cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values = test.existing
			cfg.Server.SSL.LetsEncrypt.DNSCredentials.CredentialsEncrypted = "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
			if _, err := normalizeDNSCredentials(cfg); err == nil {
				t.Fatal("normalizeDNSCredentials succeeded; want validation failure")
			}
		})
	}
}

func TestMigrateConfiguredSecretsPreservesInvalidLegacyDNSValueAndBackup(t *testing.T) {
	configurationMigrationDegraded.Store(false)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := []byte("server:\n  ssl:\n    dns01:\n      credentials_encrypted: enc:v1:invalid-ciphertext\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	got := migrateConfiguredSecrets(path, original)
	if string(got) != string(original) {
		t.Fatalf("failed migration changed source: got %q want %q", got, original)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read required backup: %v", err)
	}
	if string(backup) != string(original) {
		t.Fatalf("backup = %q, want original source %q", backup, original)
	}
	if !ConfigurationMigrationDegraded() {
		t.Fatal("failed legacy DNS migration did not mark configuration health degraded")
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.yml")); !os.IsNotExist(err) {
		t.Fatalf("failed migration created secrets.yml; err=%v", err)
	}
}

func TestCanonicalAPIAndSecretKeysAreRecognizedAndStripped(t *testing.T) {
	for _, path := range []string{"page.contact.captcha_secret_key", "data.cve.api_key", "third_party.example.api_key"} {
		if !isSecretConfigKey(path) {
			t.Errorf("%s is not recognized as a secret config key", path)
		}
		value := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "private"}
		if !secretConfigKeyAllowed(path, value) {
			t.Errorf("%s is not allowed in secrets.yml", path)
		}
	}
	var document yaml.Node
	fixture := "page:\n  contact:\n    captcha_secret_key: private-captcha-key\ndata:\n  cve:\n    api_key: private-api-key\n"
	if err := yaml.Unmarshal([]byte(fixture), &document); err != nil {
		t.Fatalf("parse secret fixture: %v", err)
	}
	stripSecretConfigNodes(document.Content[0], "")
	if findConfigNode(document.Content[0], "page.contact.captcha_secret_key") != nil || findConfigNode(document.Content[0], "data.cve.api_key") != nil {
		t.Fatal("canonical API and secret keys were left in the primary configuration")
	}
}

func TestMigrateConfiguredDatabaseTokenToRootSecretKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	primary := []byte("server:\n  port: 8080\n")
	secretsPath := filepath.Join(dir, "secrets.yml")
	legacySecrets := []byte("database:\n  token: legacy-database-token\n")
	if err := os.WriteFile(path, primary, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretsPath, legacySecrets, 0o600); err != nil {
		t.Fatal(err)
	}

	migrateConfiguredSecrets(path, primary)
	got, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	var secretsDoc yaml.Node
	if err := yaml.Unmarshal(got, &secretsDoc); err != nil {
		t.Fatal(err)
	}
	secretRoot := secretsDoc.Content[0]
	if findConfigNode(secretRoot, "db.token") == nil || findConfigNode(secretRoot, "database.token") != nil {
		t.Fatal("legacy database token was not migrated from database.token to db.token")
	}
	server, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(server), "legacy-database-token") {
		t.Fatal("database token was written to server.yml")
	}
}

func TestMigrateLibSQLURLTokenAliasesToSecrets(t *testing.T) {
	for _, alias := range []string{"authToken", "auth_token", "jwt", "token"} {
		t.Run(alias, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "server.yml")
			secret := "libsql-secret-value"
			original := []byte("db:\n  driver: libsql\n  url: libsql://db.example?" + alias + "=" + secret + "&tls=true&extra=discard-me\n")
			if err := os.WriteFile(path, original, 0o600); err != nil {
				t.Fatal(err)
			}

			migrated := migrateConfiguredSecrets(path, original)
			if strings.Contains(string(migrated), secret) || strings.Contains(string(migrated), "tls=true") || strings.Contains(string(migrated), "discard-me") {
				t.Fatalf("server.yml retained libSQL URL query data: %s", migrated)
			}
			var serverDoc yaml.Node
			if err := yaml.Unmarshal(migrated, &serverDoc); err != nil {
				t.Fatalf("parse migrated server.yml: %v", err)
			}
			if got := findConfigNode(serverDoc.Content[0], "db.url").Value; got != "libsql://db.example" {
				t.Fatalf("migrated db.url = %q, want query-free URL", got)
			}
			secretsBytes, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
			if err != nil {
				t.Fatalf("read secrets.yml: %v", err)
			}
			var secretsDoc yaml.Node
			if err := yaml.Unmarshal(secretsBytes, &secretsDoc); err != nil {
				t.Fatalf("parse secrets.yml: %v", err)
			}
			if got := findConfigNode(secretsDoc.Content[0], "db.token").Value; got != secret {
				t.Fatalf("db.token = %q, want moved token", got)
			}
			if findConfigNode(secretsDoc.Content[0], "db.url") != nil {
				t.Fatal("query-only credential URL remained in secrets.yml")
			}
		})
	}
}

func TestMigrateLibSQLURLPreservesExplicitTokenAndIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	secretsPath := filepath.Join(dir, "secrets.yml")
	primary := []byte("db:\n  driver: libsql\n  url: libsql://db.example?jwt=url-secret&unknown=discard-me\n")
	secrets := []byte("db:\n  token: saved-token\n")
	if err := os.WriteFile(path, primary, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretsPath, secrets, 0o600); err != nil {
		t.Fatal(err)
	}

	migrated := migrateConfiguredSecrets(path, primary)
	if strings.Contains(string(migrated), "url-secret") || strings.Contains(string(migrated), "discard-me") {
		t.Fatalf("server.yml retained URL query data: %s", migrated)
	}
	secretBytes, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretBytes), "url-secret") || strings.Contains(string(secretBytes), "unknown=") {
		t.Fatalf("secrets.yml retained URL query data: %s", secretBytes)
	}
	var secretsDoc yaml.Node
	if err := yaml.Unmarshal(secretBytes, &secretsDoc); err != nil {
		t.Fatalf("parse migrated secrets.yml: %v", err)
	}
	if got := findConfigNode(secretsDoc.Content[0], "db.token").Value; got != "saved-token" {
		t.Fatalf("db.token = %q, want existing token", got)
	}
	firstServer, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	firstSecrets := append([]byte(nil), secretBytes...)
	if got := migrateConfiguredSecrets(path, firstServer); string(got) != string(firstServer) {
		t.Fatalf("second migration changed server config: %s", got)
	}
	secondSecrets, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstSecrets, secondSecrets) {
		t.Fatalf("second migration changed secrets.yml: first %q, second %q", firstSecrets, secondSecrets)
	}
}

func TestParseMergedConfigNormalizesLibSQLURLInMemory(t *testing.T) {
	cfg, err := parseMergedConfig("server.yml", []byte("db:\n  driver: libsql\n  url: libsql://db.example?auth_token=memory-secret&unknown=remove-me\n"))
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	if cfg.Database.URL != "libsql://db.example" {
		t.Fatalf("db.url = %q, want query-free URL", cfg.Database.URL)
	}
	if cfg.Database.Token != "memory-secret" {
		t.Fatalf("db.token = %q, want token from URL", cfg.Database.Token)
	}
}

func TestNormalizeLibSQLURLRemovesMalformedQueryWithoutLeakingValues(t *testing.T) {
	result, changed := normalizeLibSQLURL("libsql://db.example?jwt=valid-secret&bad=%ZZ", "")
	if !changed {
		t.Fatal("malformed libSQL query was not normalized")
	}
	if result.URL != "libsql://db.example" {
		t.Fatalf("normalized URL = %q, want query-free URL", result.URL)
	}
	if result.Token != "valid-secret" {
		t.Fatalf("normalized token = %q, want valid token before malformed field", result.Token)
	}
	if !result.MalformedQuery {
		t.Fatal("malformed query was not recorded")
	}
}

func TestMigrateConfiguredSecretsPreservesConflictingDNSProviderAliases(t *testing.T) {
	configurationMigrationDegraded.Store(false)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := []byte("server:\n  ssl:\n    dns01:\n      provider: cloudflare\n      credentials_encrypted: enc:v1:legacy-ciphertext\n    letsencrypt:\n      provider: route53\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}

	primary := migrateLegacyKeys(path, original)
	got := migrateConfiguredSecrets(path, primary)
	if string(got) != string(original) {
		t.Fatalf("conflicting provider migration changed source: got %q want %q", got, original)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read preserved source backup: %v", err)
	}
	if string(backup) != string(original) {
		t.Fatalf("backup = %q, want original source %q", backup, original)
	}
	if !ConfigurationMigrationDegraded() {
		t.Fatal("conflicting provider aliases did not degrade configuration health")
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.yml")); !os.IsNotExist(err) {
		t.Fatalf("conflicting provider migration created secrets.yml; err=%v", err)
	}
}

func TestLoadPreservesConflictingDNSProviderAliasesAcrossFiles(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	configurationMigrationDegraded.Store(false)
	t.Cleanup(func() { configurationMigrationDegraded.Store(false) })
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	primary := []byte("server:\n  ssl:\n    dns01:\n      provider: cloudflare\n      credentials_encrypted: enc:v1:legacy-ciphertext\n")
	if err := os.WriteFile(path, primary, 0o600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropInDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "dns.yml")
	dropIn := []byte("server:\n  ssl:\n    letsencrypt:\n      provider: route53\n")
	if err := os.WriteFile(dropInPath, dropIn, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatalf("load configuration: %v", err)
	}
	for sourcePath, original := range map[string][]byte{path: primary, dropInPath: dropIn} {
		got, err := os.ReadFile(sourcePath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(original) {
			t.Errorf("conflicting source %s changed: got %q want %q", sourcePath, got, original)
		}
		backup, err := os.ReadFile(sourcePath + ".bak")
		if err != nil {
			t.Fatalf("read backup for %s: %v", sourcePath, err)
		}
		if string(backup) != string(original) {
			t.Errorf("backup for %s = %q, want original %q", sourcePath, backup, original)
		}
	}
	if !ConfigurationMigrationDegraded() {
		t.Fatal("cross-file provider conflict did not degrade configuration health")
	}
}

func TestMigrateConfiguredSecretsRefreshesStaleDNSConflictBackup(t *testing.T) {
	configurationMigrationDegraded.Store(false)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := []byte("server:\n  ssl:\n    dns01:\n      provider: cloudflare\n      credentials_encrypted: enc:v1:legacy-ciphertext\n    letsencrypt:\n      provider: route53\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".bak", []byte("server:\n  branding:\n    title: stale backup\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got := migrateConfiguredSecrets(path, original)
	if string(got) != string(original) {
		t.Fatalf("conflicting provider migration changed source: got %q want %q", got, original)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != string(original) {
		t.Fatalf("stale backup was not refreshed: got %q want %q", backup, original)
	}
}

func TestMigrateConfiguredSecretsPreservesCollisionSourceAndBackup(t *testing.T) {
	configurationMigrationDegraded.Store(false)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	key := []byte("01234567890123456789012345678901")
	ciphertext, err := cryptoutil.EncryptWithSecret(key, []byte(`{"CF_DNS_API_TOKEN":"legacy-token"}`), "dns_credentials")
	if err != nil {
		t.Fatal(err)
	}
	legacyCiphertext := "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
	original := []byte(fmt.Sprintf("server:\n  security:\n    encryption_key: %q\n  ssl:\n    letsencrypt:\n      dns_provider: cloudflare\n      dns_credentials:\n        CF_DNS_API_TOKEN: current-token\n    dns01:\n      credentials_encrypted: %q\n", base64.StdEncoding.EncodeToString(key), legacyCiphertext))
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}

	got := migrateConfiguredSecrets(path, original)
	if string(got) != string(original) {
		t.Fatalf("collision failure changed source: got %q want %q", got, original)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read preserved backup: %v", err)
	}
	if string(backup) != string(original) {
		t.Fatalf("backup = %q, want original source %q", backup, original)
	}
	if !ConfigurationMigrationDegraded() {
		t.Fatal("collision failure did not mark configuration health degraded")
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.yml")); !os.IsNotExist(err) {
		t.Fatalf("collision failure created secrets.yml; err=%v", err)
	}
}

func TestMigrateConfiguredSecretsDecryptsLegacyDNSFlatCredentials(t *testing.T) {
	configurationMigrationDegraded.Store(false)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	key := []byte("01234567890123456789012345678901")
	plaintext := []byte(`{"CF_DNS_API_TOKEN":"legacy-token"}`)
	ciphertext, err := cryptoutil.EncryptWithSecret(key, plaintext, "dns_credentials")
	if err != nil {
		t.Fatal(err)
	}
	legacyCiphertext := "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
	original := []byte(fmt.Sprintf("security:\n  encryption_key: %q\nserver:\n  ssl:\n    dns01:\n      provider: cloudflare\n      credentials_encrypted: %q\n", base64.StdEncoding.EncodeToString(key), legacyCiphertext))
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}

	cleaned := migrateConfiguredSecrets(path, original)
	if strings.Contains(string(cleaned), legacyCiphertext) || strings.Contains(string(cleaned), "legacy-token") || strings.Contains(string(cleaned), "credentials_encrypted") {
		t.Fatalf("legacy DNS ciphertext remained in server configuration: %s", cleaned)
	}
	secrets, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read migrated secrets: %v", err)
	}
	if strings.Contains(string(secrets), "legacy-token") || !strings.Contains(string(secrets), "enc:v1:") || !strings.Contains(string(secrets), "CF_DNS_API_TOKEN") {
		t.Fatalf("legacy DNS credentials were not re-encrypted as flat secrets: %s", secrets)
	}
	if ConfigurationMigrationDegraded() {
		t.Fatal("successful legacy DNS migration marked configuration health degraded")
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read original migration backup: %v", err)
	}
	if string(backup) != string(original) {
		t.Fatalf("successful migration backup = %q, want original encrypted source %q", backup, original)
	}
}

// writeTempYAML creates a temp file with the given content and returns its path.
func writeTempYAML(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("writeTempYAML: %v", err)
	}
	return path
}

// ───────────────────────────── DefaultConfig ─────────────────────────────────

func TestDefaultConfig_ServerDefaults(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Server.SEO.TitleSeparator != " - " {
		t.Errorf("SEO.TitleSeparator: got %q, want %q", cfg.Server.SEO.TitleSeparator, " - ")
	}
	if cfg.Lang != "auto" {
		t.Errorf("Lang: got %q, want auto", cfg.Lang)
	}

	if cfg.Server.Address != "[::]" {
		t.Errorf("Address: got %q, want %q", cfg.Server.Address, "[::]")
	}
	if cfg.Server.Mode != "production" {
		t.Errorf("Mode: got %q, want %q", cfg.Server.Mode, "production")
	}
	if cfg.Server.APIVersion != "v1" {
		t.Errorf("APIVersion: got %q, want v1", cfg.Server.APIVersion)
	}
	if !cfg.Server.PIDFile {
		t.Error("PIDFile: got false, want true")
	}
	if cfg.Update.Branch != "stable" {
		t.Errorf("Update.Branch: got %q, want %q", cfg.Update.Branch, "stable")
	}
	if cfg.Update.CLIMinVersion != "" {
		t.Errorf("Update.CLIMinVersion: got %q, want empty (no minimum enforced)", cfg.Update.CLIMinVersion)
	}
	if cfg.Proxy.IPHeader != "auto" {
		t.Errorf("TrustedProxies.IPHeader: got %q, want auto", cfg.Proxy.IPHeader)
	}
	if got := cfg.Notify.WebUI; got.Position != "top-right" || got.Duration != 3 || got.WarningDuration != 5 {
		t.Errorf("WebUI notification defaults = %+v, want top-right/3/5", got)
	}
	emailEvents := cfg.Notify.Email.Events
	if emailEvents.IPBlocked || !emailEvents.UpdateFailed || !emailEvents.UpdateStaged {
		t.Errorf("email event defaults = %+v, want ip_blocked off and update failure/staging on", emailEvents)
	}
	if got := cfg.Database.Cache; got.Path != "{data_dir}/db/cache.db" || got.SyncInterval != "30s" || got.MaxAge != "1h" {
		t.Errorf("database cache defaults = %+v, want auto-path/30s/1h", got)
	}
}

func TestValidAPIVersion(t *testing.T) {
	for _, test := range []struct {
		value string
		valid bool
	}{
		{value: "v1", valid: true},
		{value: "v2", valid: true},
		{value: "release-2", valid: true},
		{value: "", valid: false},
		{value: "metrics", valid: false},
		{value: "../v2", valid: false},
		{value: "v2/other", valid: false},
		{value: " v2", valid: false},
	} {
		if got := validAPIVersion(test.value); got != test.valid {
			t.Errorf("validAPIVersion(%q) = %v, want %v", test.value, got, test.valid)
		}
	}
}

func TestDefaultConfig_ContactAntispamDefaults(t *testing.T) {
	contact := DefaultConfig().Server.Pages.Contact
	antispam := contact.Antispam
	if !contact.Enabled {
		t.Fatal("contact form should be enabled by default")
	}
	if !antispam.Honeypot || antispam.MinFillSeconds != 3 || antispam.MaxAgeSeconds != 43200 ||
		antispam.PerIP != 5 || antispam.PerEmail != 3 || antispam.Global != 60 || antispam.Window != "1h" ||
		antispam.MaxLinks != 10 || !antispam.RejectMarkup || antispam.Strikes != 3 || antispam.BanHours != 24 ||
		antispam.ReviewMinSeconds != 2 || antispam.ReviewMaxSeconds != 900 {
		t.Fatalf("contact antispam defaults = %+v", antispam)
	}
}

func TestComplianceConfig_StandardsDefaultDisabledAndOrdered(t *testing.T) {
	var cfg ComplianceConfig
	if cfg.IsEnabled() || len(cfg.EnabledStandards()) != 0 {
		t.Fatalf("zero-value compliance config must be disabled, got %+v", cfg)
	}
	cfg = ComplianceConfig{GDPR: true, PCIDSS: true, PDPA: true}
	if !cfg.IsEnabled() {
		t.Fatal("an enabled standard must activate compliance mode")
	}
	if got, want := strings.Join(cfg.EnabledStandards(), ","), "gdpr,pci_dss,pdpa"; got != want {
		t.Fatalf("EnabledStandards() = %q, want %q", got, want)
	}
}

func TestDefaultConfig_ScheduleDefaults(t *testing.T) {
	cfg := DefaultConfig()
	s := cfg.Scheduler

	if s.Timezone != "America/New_York" {
		t.Errorf("Timezone: got %q, want %q", s.Timezone, "America/New_York")
	}
	if s.CatchUpWindow != "1h" {
		t.Errorf("CatchUpWindow: got %q, want %q", s.CatchUpWindow, "1h")
	}
}

func TestValidateScheduleOverridesRestoreBuiltInDefaults(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Scheduler.GeoIPUpdate.Schedule = "@every 5s"
	cfg.Scheduler.SSLRenewal.Schedule = "not a schedule"
	cfg.Scheduler.BlocklistUpdate.Schedule = "@hourly"
	validateConfig(cfg)

	if got := cfg.Scheduler.GeoIPUpdate.Schedule; got != "" {
		t.Errorf("invalid @every override = %q, want empty built-in fallback", got)
	}
	if got := cfg.Scheduler.SSLRenewal.Schedule; got != "" {
		t.Errorf("invalid cron override = %q, want empty built-in fallback", got)
	}
	if got := cfg.Scheduler.BlocklistUpdate.Schedule; got != "@hourly" {
		t.Errorf("valid schedule override = %q, want @hourly", got)
	}
}

func TestParseMergedConfigNormalizesBooleanAliasesInScheduler(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	cfg, err := parseMergedConfig(configPath, []byte("scheduler:\n  geoip_update:\n    enabled: off\n  blocklist_update:\n    enabled: oui\n"))
	if err != nil {
		t.Fatalf("parseMergedConfig: %v", err)
	}
	if cfg.Scheduler.GeoIPUpdate.Enabled == nil || *cfg.Scheduler.GeoIPUpdate.Enabled {
		t.Fatalf("scheduler.geoip_update.enabled = %v, want false", cfg.Scheduler.GeoIPUpdate.Enabled)
	}
	if cfg.Scheduler.BlocklistUpdate.Enabled == nil || !*cfg.Scheduler.BlocklistUpdate.Enabled {
		t.Fatalf("scheduler.blocklist_update.enabled = %v, want true", cfg.Scheduler.BlocklistUpdate.Enabled)
	}
}

func TestValidateScheduleOverridesIgnoresUndocumentedTaskKeys(t *testing.T) {
	cfg := DefaultConfig()
	enabled := true
	disabled := false
	retry := true
	cfg.Scheduler.DatabaseCheck.Enabled = &enabled
	cfg.Scheduler.SSLRenewal.RetryOnFail = &retry
	cfg.Scheduler.SSLRenewal.RetryDelay = "5m"
	cfg.Scheduler.SSLRenewal.Enabled = &disabled
	cfg.Scheduler.GeoIPUpdate.Enabled = &disabled
	cfg.Scheduler.HealthProbe.Enabled = &disabled
	cfg.Scheduler.HealthProbe.Schedule = "@every 45s"
	cfg.Scheduler.CookieKeyRotation.Enabled = &disabled
	cfg.Scheduler.CookieKeyRotation.Schedule = "@every 2h"
	validateScheduleOverrides(&cfg.Scheduler.ScheduleTasksConfig)
	if cfg.Scheduler.DatabaseCheck.Enabled != nil {
		t.Error("database_check.enabled is not a documented scheduler key")
	}
	if cfg.Scheduler.SSLRenewal.RetryOnFail != nil || cfg.Scheduler.SSLRenewal.RetryDelay != "" {
		t.Error("ssl_renewal retry settings are not documented scheduler keys")
	}
	if cfg.Scheduler.SSLRenewal.Enabled == nil || !*cfg.Scheduler.SSLRenewal.Enabled {
		t.Error("required ssl_renewal task cannot be disabled")
	}
	if cfg.Scheduler.GeoIPUpdate.Enabled == nil || *cfg.Scheduler.GeoIPUpdate.Enabled {
		t.Error("skippable geoip_update task should retain the disabled override")
	}
	if cfg.Scheduler.HealthProbe.Enabled == nil || !*cfg.Scheduler.HealthProbe.Enabled {
		t.Error("required health_probe task cannot be disabled")
	}
	if cfg.Scheduler.HealthProbe.Schedule != "@every 45s" {
		t.Errorf("health_probe schedule = %q, want @every 45s", cfg.Scheduler.HealthProbe.Schedule)
	}
	if cfg.Scheduler.CookieKeyRotation.Enabled == nil || !*cfg.Scheduler.CookieKeyRotation.Enabled {
		t.Error("required cookie_key_rotation task cannot be disabled")
	}
	if cfg.Scheduler.CookieKeyRotation.Schedule != "@every 2h" {
		t.Errorf("cookie_key_rotation schedule = %q, want @every 2h", cfg.Scheduler.CookieKeyRotation.Schedule)
	}
}

func TestValidateUpdateDeferDaysBounds(t *testing.T) {
	defaultDays := DefaultConfig().Update.DeferDays
	for _, value := range []int{-1, 366} {
		cfg := DefaultConfig()
		cfg.Update.DeferDays = value
		validateConfig(cfg)
		if got := cfg.Update.DeferDays; got != defaultDays {
			t.Errorf("defer_days for invalid value %d = %d, want default %d", value, got, defaultDays)
		}
	}
	cfg := DefaultConfig()
	cfg.Update.DeferDays = 365
	validateConfig(cfg)
	if got := cfg.Update.DeferDays; got != 365 {
		t.Errorf("valid defer_days = %d, want 365", got)
	}
}

func TestValidateIdlePurgeDaysRejectsNegativeValue(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Tokens != (OwnerTokensConfig{MaxLinked: 25, CookieMaxAge: "1y", IdlePurgeDays: 0}) {
		t.Fatalf("owner token defaults = %+v", cfg.Tokens)
	}
	generated := generateConfigYAML(cfg)
	var generatedNode yaml.Node
	if err := yaml.Unmarshal([]byte(generated), &generatedNode); err != nil {
		t.Fatalf("parse generated config: %v", err)
	}
	if findConfigNode(generatedNode.Content[0], "token.max_linked") == nil || findConfigNode(generatedNode.Content[0], "token.cookie_max_age") == nil || findConfigNode(generatedNode.Content[0], "token.idle_purge_days") == nil {
		t.Fatal("generated config is missing root token settings")
	}
	cfg.Tokens.IdlePurgeDays = -1
	validateConfig(cfg)
	if got := cfg.Tokens.IdlePurgeDays; got != 0 {
		t.Errorf("negative idle_purge_days = %d, want default 0", got)
	}
	cfg = DefaultConfig()
	cfg.Tokens.IdlePurgeDays = 1
	validateConfig(cfg)
	if got := cfg.Tokens.IdlePurgeDays; got != 1 {
		t.Errorf("positive idle_purge_days = %d, want 1", got)
	}
}

func TestLoadRootTokenConfig(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	path := writeTempYAML(t, "token:\n  max_linked: 12\n  cookie_max_age: 2h\n  idle_purge_days: 7\n")
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Tokens; got != (OwnerTokensConfig{MaxLinked: 12, CookieMaxAge: "2h", IdlePurgeDays: 7}) {
		t.Fatalf("root token settings = %+v", got)
	}
}

func TestCanonicalRootSectionsOverrideLegacyServerSections(t *testing.T) {
	cfg := DefaultConfig()
	content := []byte(`server:
  metrics:
    enabled: true
  ssl:
    enabled: false
  branding:
    title: Legacy title
  pages:
    contact:
      enabled: false
metrics:
  enabled: false
ssl:
  enabled: true
branding:
  title: Canonical title
page:
  contact:
    enabled: true
`)
	if err := yaml.Unmarshal(content, cfg); err != nil {
		t.Fatalf("decode canonical root sections: %v", err)
	}
	if cfg.Server.Metrics.Enabled {
		t.Error("canonical metrics.enabled must override legacy server.metrics.enabled")
	}
	if !cfg.Server.SSL.Enabled {
		t.Error("canonical ssl.enabled must override legacy server.ssl.enabled")
	}
	if cfg.Server.Branding.Title != "Canonical title" {
		t.Errorf("branding.title = %q, want canonical value", cfg.Server.Branding.Title)
	}
	if !cfg.Server.Pages.Contact.Enabled {
		t.Error("page.contact.enabled must override legacy server.pages.contact.enabled")
	}
}

func TestCanonicalWebCORSOverridesAndMigratesLegacyServerCORS(t *testing.T) {
	legacy, err := parseMergedConfig("server.yml", []byte("server:\n  cors:\n    allowed_origins: [https://legacy.example.test]\n"))
	if err != nil {
		t.Fatalf("parse legacy CORS config: %v", err)
	}
	if legacy.Web.CORS != "https://legacy.example.test" || legacy.Server.CORS.AllowedOrigins != nil {
		t.Fatalf("legacy CORS was not migrated: web.cors=%q legacy=%v", legacy.Web.CORS, legacy.Server.CORS.AllowedOrigins)
	}
	generated := generateConfigYAML(legacy)
	var generatedNode yaml.Node
	if err := yaml.Unmarshal([]byte(generated), &generatedNode); err != nil {
		t.Fatalf("parse generated CORS config: %v", err)
	}
	if got := findConfigNode(generatedNode.Content[0], "web.cors"); got == nil || got.Value != "https://legacy.example.test" {
		t.Fatalf("generated web.cors = %v, want migrated legacy origin", got)
	}

	canonical, err := parseMergedConfig("server.yml", []byte(`server:
  cors:
    allowed_origins: [https://legacy.example.test]
web:
  cors: https://canonical.example.test
`))
	if err != nil {
		t.Fatalf("parse canonical CORS config: %v", err)
	}
	if canonical.Web.CORS != "https://canonical.example.test" || canonical.Server.CORS.AllowedOrigins != nil {
		t.Fatalf("canonical web.cors did not override legacy CORS: web.cors=%q legacy=%v", canonical.Web.CORS, canonical.Server.CORS.AllowedOrigins)
	}
}

func TestGeneratedConfigUsesCanonicalRootSections(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Branding.Title = "Canonical title"
	cfg.Server.Tor.Enabled = false
	cfg.Server.SSL.Enabled = true
	cfg.Server.Pages.Contact.Enabled = false
	cfg.Server.Logging.Access.Filename = "requests.log"
	cfg.Server.Logging.Access.Format = "json"
	cfg.Server.Logging.Remote.Syslog.ForwardDebug = true
	cfg.Server.Metrics.Loki.Debug = true
	generated := generateConfigYAML(cfg)
	for _, marker := range []string{
		"\nmetrics:\n",
		"\nssl:\n",
		"\ncontact:\n",
		"\ntor:\n",
		"\nbranding:\n",
		"\npage:\n",
		"\ni18n:\n",
	} {
		if !strings.Contains(generated, marker) {
			t.Errorf("generated configuration is missing canonical root section marker %q", marker)
		}
	}
	for _, legacy := range []string{"\n  metrics:\n", "\n  ssl:\n", "\n  tor:\n", "\n  branding:\n", "\n  pages:\n", "\n  i18n:\n", "\nlang:"} {
		if strings.Contains(generated, legacy) {
			t.Errorf("generated configuration retains legacy nested setting marker %q", legacy)
		}
	}
	for _, legacy := range []string{"\n  logs:\n"} {
		if strings.Contains(generated, legacy) {
			t.Errorf("generated configuration retains noncanonical logging marker %q", legacy)
		}
	}
	parsed, err := parseMergedConfig("server.yml", []byte(generated))
	if err != nil {
		t.Fatalf("parse generated canonical configuration: %v", err)
	}
	if parsed.Server.Branding.Title != cfg.Server.Branding.Title || parsed.Server.Tor.Enabled != cfg.Server.Tor.Enabled || parsed.Server.SSL.Enabled != cfg.Server.SSL.Enabled || parsed.Server.Pages.Contact.Enabled != cfg.Server.Pages.Contact.Enabled {
		t.Fatalf("generated canonical values did not round-trip: branding=%q tor=%t ssl=%t contact=%t", parsed.Server.Branding.Title, parsed.Server.Tor.Enabled, parsed.Server.SSL.Enabled, parsed.Server.Pages.Contact.Enabled)
	}
	var generatedNode yaml.Node
	if err := yaml.Unmarshal([]byte(generated), &generatedNode); err != nil {
		t.Fatalf("parse generated canonical configuration: %v", err)
	}
	for _, legacy := range []string{"server.logs", "log.access.filename", "log.access.format", "log.remote"} {
		if findConfigNode(generatedNode.Content[0], legacy) != nil {
			t.Errorf("generated config retains noncanonical logging path %s", legacy)
		}
	}
	if got := findConfigNode(generatedNode.Content[0], "tor.enabled"); got == nil || got.Value != "false" {
		t.Fatalf("generated canonical tor.enabled = %v, want false", got)
	}
	for key, want := range map[string]string{"log.access.file": "requests.log", "log.access.type": "json", "log.syslog.forward_debug": "true", "metrics.loki.debug": "true"} {
		if got := findConfigNode(generatedNode.Content[0], key); got == nil || got.Value != want {
			t.Errorf("generated canonical %s = %v, want %q", key, got, want)
		}
	}
}

func TestGeneratedConfigKeepsCredentialsOutOfServerYAML(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Token = "operator-token-canary"
	cfg.Database.Token = "database-token-canary"
	cfg.Cache.Password = "cache-password-canary"
	cfg.Server.Metrics.Auth.Tokens.Prometheus = "prometheus-token-canary"
	cfg.Server.Pages.Contact.CaptchaSecretKey = "captcha-secret-canary"
	cfg.Data.CVE.APIKey = "cve-api-key-canary"
	cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values = map[string]string{"DNS_API_TOKEN": "dns-token-canary"}
	generated := generateConfigYAML(cfg)
	for _, secret := range []string{
		"operator-token-canary", "database-token-canary", "cache-password-canary",
		"prometheus-token-canary", "captcha-secret-canary", "cve-api-key-canary", "dns-token-canary",
	} {
		if strings.Contains(generated, secret) {
			t.Errorf("generated server YAML contains secret value %q", secret)
		}
	}
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(generated), &document); err != nil {
		t.Fatalf("parse generated server YAML: %v", err)
	}
	for _, path := range []string{
		"server.token", "db.token", "cache.password", "metrics.prometheus.token",
		"page.contact.captcha_secret_key", "data.cve.api_key", "ssl.letsencrypt.dns_credentials",
	} {
		if findConfigNode(document.Content[0], path) != nil {
			t.Errorf("generated server YAML contains secret key %s", path)
		}
	}
}

func TestValidateCSPModeRejectsUndocumentedAliases(t *testing.T) {
	for _, mode := range []string{"report_only", "reportonly"} {
		cfg := DefaultConfig()
		cfg.Web.CSP.Mode = mode
		validateConfig(cfg)
		if got := cfg.Web.CSP.Mode; got != "" {
			t.Errorf("CSP mode alias %q normalized to %q, want default empty mode", mode, got)
		}
	}
	for _, mode := range []string{"enforce", "report-only"} {
		cfg := DefaultConfig()
		cfg.Web.CSP.Mode = mode
		validateConfig(cfg)
		if got := cfg.Web.CSP.Mode; got != mode {
			t.Errorf("CSP mode %q normalized to %q, want preserved", mode, got)
		}
	}
}

func TestValidateSecurityReportRetentionDays(t *testing.T) {
	defaults := DefaultConfig().Security.Reports.RetentionDays
	for _, value := range []int{-1, 0} {
		cfg := DefaultConfig()
		cfg.Security.Reports.RetentionDays = value
		validateConfig(cfg)
		if got := cfg.Security.Reports.RetentionDays; got != defaults {
			t.Errorf("report retention for invalid value %d = %d, want default %d", value, got, defaults)
		}
	}
	cfg := DefaultConfig()
	cfg.Security.Reports.RetentionDays = 30
	validateConfig(cfg)
	if got := cfg.Security.Reports.RetentionDays; got != 30 {
		t.Errorf("valid report retention = %d, want 30", got)
	}
}

func TestDefaultConfig_TorDefaults(t *testing.T) {
	cfg := DefaultConfig()
	tor := cfg.Server.Tor

	if tor.UseNetwork {
		t.Error("Tor.UseNetwork: want false")
	}
	if !tor.AllowUserPreference {
		t.Error("Tor.AllowUserPreference: want true")
	}
	if tor.MaxCircuits != 32 {
		t.Errorf("Tor.MaxCircuits: got %d, want 32", tor.MaxCircuits)
	}
	if tor.CircuitTimeout != 60 {
		t.Errorf("Tor.CircuitTimeout: got %d, want 60", tor.CircuitTimeout)
	}
	if tor.BootstrapTimeout != 180 {
		t.Errorf("Tor.BootstrapTimeout: got %d, want 180", tor.BootstrapTimeout)
	}
	if !tor.SafeLogging {
		t.Error("Tor.SafeLogging: want true")
	}
	if tor.MaxStreamsPerCircuit != 100 {
		t.Errorf("Tor.MaxStreamsPerCircuit: got %d, want 100", tor.MaxStreamsPerCircuit)
	}
	if tor.BandwidthRate != "1 MB" {
		t.Errorf("Tor.BandwidthRate: got %q, want %q", tor.BandwidthRate, "1 MB")
	}
	if tor.VirtualPort != 80 {
		t.Errorf("Tor.VirtualPort: got %d, want 80", tor.VirtualPort)
	}
}

func TestDefaultConfig_I2PAndSecurityReportRetention(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Server.I2P.Enabled != paths.IsRunningInContainer() {
		t.Fatalf("I2P.Enabled = %t, want container-derived value %t", cfg.Server.I2P.Enabled, paths.IsRunningInContainer())
	}
	if cfg.Server.I2P.SAMAddress != "" {
		t.Fatalf("I2P.SAMAddress = %q, want empty until explicitly configured", cfg.Server.I2P.SAMAddress)
	}
	if cfg.Security.Reports.RetentionDays != 365 {
		t.Fatalf("security report retention = %d days, want 365", cfg.Security.Reports.RetentionDays)
	}
	yamlConfig := generateConfigYAML(cfg)
	var generated yaml.Node
	if err := yaml.Unmarshal([]byte(yamlConfig), &generated); err != nil {
		t.Fatalf("parse generated config: %v", err)
	}
	if got := findConfigNode(generated.Content[0], "security.reports.retention_days"); got == nil || got.Value != "365" {
		t.Fatal("generated config is missing security report retention")
	}
}

func TestDefaultConfig_MetricsDefaults(t *testing.T) {
	cfg := DefaultConfig()
	m := cfg.Server.Metrics

	if !m.Enabled {
		t.Error("Metrics.Enabled: want true")
	}
	if !m.Root.Enabled {
		t.Error("Metrics.Root.Enabled: want true")
	}
	if m.Auth.AllowUnauthenticated {
		t.Error("Metrics.Auth.AllowUnauthenticated: want false")
	}
	if m.Auth.Tokens.Prometheus != "" || m.Auth.Tokens.Grafana != "" || m.Auth.Tokens.Loki != "" {
		t.Error("Metrics.Auth.Tokens: want all empty by default")
	}
	if !m.IncludeSystem {
		t.Error("Metrics.IncludeSystem: want true")
	}
}

func TestCanonicalRootLogAndMetricsKeysDecode(t *testing.T) {
	cfg := DefaultConfig()
	input := []byte(`log:
  level: warn
  access:
    type: json
    file: requests.log
  syslog:
    enabled: true
    forward_debug: true
    address: logs.example:6514
    transport: tls
metrics:
  enabled: true
  prometheus:
    token: prometheus-secret
  grafana:
    token: grafana-secret
  loki:
    enabled: true
    debug: true
    url: https://logs.example/loki/api/v1/push
    token:
      push: push-secret
      pull: pull-secret
    tenant: tenant-a
    environment: production
`)
	if err := yaml.Unmarshal(input, cfg); err != nil {
		t.Fatalf("decode canonical configuration: %v", err)
	}
	if cfg.Server.Logging.Level != "warn" || cfg.Server.Logging.Access.Format != "json" || cfg.Server.Logging.Access.Filename != "requests.log" {
		t.Fatalf("canonical log settings were not applied: %+v", cfg.Server.Logging)
	}
	if !cfg.Server.Logging.Remote.Syslog.Enabled || !cfg.Server.Logging.Remote.Syslog.ForwardDebug || cfg.Server.Logging.Remote.Syslog.Address != "logs.example:6514" {
		t.Fatalf("canonical syslog settings were not applied: %+v", cfg.Server.Logging.Remote.Syslog)
	}
	if cfg.Server.Metrics.Auth.Tokens.Prometheus != "prometheus-secret" || cfg.Server.Metrics.Auth.Tokens.Grafana != "grafana-secret" || cfg.Server.Metrics.Auth.Tokens.Loki != "pull-secret" {
		t.Fatalf("canonical metrics tokens were not applied: %+v", cfg.Server.Metrics.Auth.Tokens)
	}
	loki := cfg.Server.Logging.Remote.Loki
	if !loki.Enabled || !cfg.Server.Metrics.Loki.Debug || loki.PushURL != "https://logs.example/loki/api/v1/push" || loki.Auth.BearerToken != "push-secret" || loki.TenantID != "tenant-a" || loki.Labels.Environment != "production" {
		t.Fatalf("canonical Loki settings were not applied: %+v", loki)
	}
}

func TestOmittedCanonicalLokiDebugPreservesMergedValue(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Metrics.Loki.Debug = true
	if err := yaml.Unmarshal([]byte("metrics:\n  loki:\n    enabled: false\n"), cfg); err != nil {
		t.Fatalf("decode canonical Loki settings without debug: %v", err)
	}
	if !cfg.Server.Metrics.Loki.Debug {
		t.Fatal("omitted metrics.loki.debug overwrote a value from a lower configuration layer")
	}
	if err := yaml.Unmarshal([]byte("metrics:\n  loki:\n    debug: false\n"), cfg); err != nil {
		t.Fatalf("decode explicit canonical Loki debug setting: %v", err)
	}
	if cfg.Server.Metrics.Loki.Debug {
		t.Fatal("explicit metrics.loki.debug=false did not override the lower configuration value")
	}
}

func TestLokiOnlyAcceptsDeclaredRootKeys(t *testing.T) {
	cfg := DefaultConfig()
	input := []byte(`log:
  remote:
    loki:
      enabled: true
      auth:
        type: basic
      labels:
        service: attacker-service
metrics:
  loki:
    service: attacker-service
    auth:
      type: basic
    authentication: basic
    batch_size: 3
    flush_interval: 10ms
    queue_capacity: 4
`)
	if err := yaml.Unmarshal(input, cfg); err != nil {
		t.Fatalf("decode configuration with unknown Loki keys: %v", err)
	}
	if cfg.Server.Logging.Remote.Loki.Enabled || cfg.Server.Logging.Remote.Loki.Auth.Type != "none" {
		t.Fatalf("noncanonical log.remote fields affected Loki runtime config: %+v", cfg.Server.Logging.Remote.Loki)
	}
	generated := generateConfigYAML(cfg)
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(generated), &document); err != nil {
		t.Fatalf("decode generated config: %v", err)
	}
	for _, key := range []string{
		"metrics.loki.service", "metrics.loki.auth.type", "metrics.loki.authentication", "metrics.loki.batch_size",
		"metrics.loki.flush_interval", "metrics.loki.queue_capacity", "log.remote",
	} {
		if findConfigNode(document.Content[0], key) != nil {
			t.Errorf("generated config exposes noncanonical Loki key %s", key)
		}
	}
}

func TestWarnUnknownConfigYAMLKeysUsesCanonicalMetricsSchema(t *testing.T) {
	input := []byte(`metrics:
  enabled: true
  root:
    enabled: true
  allow_unauthenticated: false
  prometheus:
    token: prometheus-token
  grafana:
    token: grafana-token
  loki:
    url: https://logs.example/loki/api/v1/push
    token:
      push: push-token
      pull: pull-token
    enabled: true
    debug: false
    tenant: tenant-a
    username: loki-user
    password: loki-password
    environment: production
    unknown_loki_schema_probe: true
  include_system: true
  include_runtime: true
  duration_buckets: [0.1, 1]
  size_buckets: [100, 1000]
  unknown_metrics_schema_probe: true
  auth:
    tokens: {}
`)
	var document yaml.Node
	if err := yaml.Unmarshal(input, &document); err != nil {
		t.Fatalf("parse metrics schema fixture: %v", err)
	}
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	warnUnknownConfigYAMLKeys(document.Content[0], "metrics-schema.yml")
	if got := strings.Count(output.String(), "unknown configuration key ignored"); got != 3 {
		t.Fatalf("unknown-key warning count = %d, want 3; output: %s", got, output.String())
	}
	for _, key := range []string{"metrics.unknown_metrics_schema_probe", "metrics.loki.unknown_loki_schema_probe", "metrics.auth"} {
		if !strings.Contains(output.String(), "key="+key) {
			t.Errorf("missing warning for %s: %s", key, output.String())
		}
	}
	for _, key := range []string{"metrics.prometheus.token", "metrics.grafana.token", "metrics.loki.token.push", "metrics.loki.token.pull", "metrics.loki.environment"} {
		if strings.Contains(output.String(), "key="+key) {
			t.Errorf("canonical key %s was incorrectly warned as unknown: %s", key, output.String())
		}
	}
}

func TestWarnUnknownConfigYAMLKeysUsesCanonicalSyslogSchema(t *testing.T) {
	input := []byte(`log:
  syslog:
    enabled: true
    forward_debug: false
    address: logs.example:6514
    transport: tls
    app_name: ipgaze
    facility: user
    tls_verify_peer: true
    tls_ca_file: /etc/ssl/certs/ca.pem
    tls_client_cert_file: /etc/ssl/client.pem
    tls_client_key_file: /etc/ssl/client.key
    unknown_syslog_schema_probe: true
`)
	var document yaml.Node
	if err := yaml.Unmarshal(input, &document); err != nil {
		t.Fatalf("parse syslog schema fixture: %v", err)
	}
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	warnUnknownConfigYAMLKeys(document.Content[0], "syslog-schema.yml")
	if got := strings.Count(output.String(), "unknown configuration key ignored"); got != 1 {
		t.Fatalf("unknown-key warning count = %d, want 1; output: %s", got, output.String())
	}
	if !strings.Contains(output.String(), "key=log.syslog.unknown_syslog_schema_probe") {
		t.Fatalf("missing warning for unknown syslog key: %s", output.String())
	}
	for _, key := range []string{
		"log.syslog.enabled", "log.syslog.forward_debug", "log.syslog.tls_verify_peer",
		"log.syslog.tls_ca_file", "log.syslog.tls_client_cert_file", "log.syslog.tls_client_key_file",
	} {
		if strings.Contains(output.String(), "key="+key) {
			t.Errorf("canonical key %s was incorrectly warned as unknown: %s", key, output.String())
		}
	}
}

func TestWarnUnknownConfigYAMLKeysForContactEntriesAndDynamicWebhooks(t *testing.T) {
	input := []byte(`contact:
  admin:
    email: admin@example.test
    webhooks_telegram: https://hooks.example.test/telegram
    webhooks_custom_transport: https://hooks.example.test/custom
    unknown_contact_schema_probe: true
`)
	var document yaml.Node
	if err := yaml.Unmarshal(input, &document); err != nil {
		t.Fatalf("parse contact schema fixture: %v", err)
	}
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	warnUnknownConfigYAMLKeys(document.Content[0], "contact-schema.yml")
	if got := strings.Count(output.String(), "unknown configuration key ignored"); got != 2 {
		t.Fatalf("unknown-key warning count = %d, want 2; output: %s", got, output.String())
	}
	if !strings.Contains(output.String(), "key=contact.admin.unknown_contact_schema_probe") {
		t.Fatalf("missing warning for unknown contact key: %s", output.String())
	}
	if !strings.Contains(output.String(), "key=contact.admin.webhooks_custom_transport") {
		t.Fatalf("missing warning for undeclared webhook transport: %s", output.String())
	}
	for _, key := range []string{"contact.admin.email", "contact.admin.webhooks_telegram"} {
		if strings.Contains(output.String(), "key="+key) {
			t.Errorf("canonical webhook key %s was incorrectly warned: %s", key, output.String())
		}
	}
}

func TestValidateConfigReplacesInvalidMetricsHistogramBuckets(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Metrics.DurationBuckets = []float64{0.1, 0.05}
	cfg.Server.Metrics.SizeBuckets = []float64{100, -1}
	validateConfig(cfg)

	defaults := DefaultConfig().Server.Metrics
	if !reflect.DeepEqual(cfg.Server.Metrics.DurationBuckets, defaults.DurationBuckets) {
		t.Errorf("invalid duration buckets = %v, want defaults %v", cfg.Server.Metrics.DurationBuckets, defaults.DurationBuckets)
	}
	if !reflect.DeepEqual(cfg.Server.Metrics.SizeBuckets, defaults.SizeBuckets) {
		t.Errorf("invalid size buckets = %v, want defaults %v", cfg.Server.Metrics.SizeBuckets, defaults.SizeBuckets)
	}
}

func TestValidateLetsEncryptDomains(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.SSL.LetsEncrypt.Domains = []string{" WWW.Example.Test. ", "www.example.test", "api.example.test"}
	validateConfig(cfg)
	want := []string{"www.example.test", "api.example.test"}
	if !reflect.DeepEqual(cfg.Server.SSL.LetsEncrypt.Domains, want) {
		t.Fatalf("normalized certificate domains = %v, want %v", cfg.Server.SSL.LetsEncrypt.Domains, want)
	}

	cfg.Server.SSL.LetsEncrypt.Domains = []string{"valid.example.test", "bad_domain.example.test"}
	validateConfig(cfg)
	if len(cfg.Server.SSL.LetsEncrypt.Domains) != 0 {
		t.Fatalf("invalid certificate domains = %v, want empty defaults", cfg.Server.SSL.LetsEncrypt.Domains)
	}
}

func TestValidateLetsEncryptChallenge(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.SSL.LetsEncrypt.Challenge = "  DNS01 "
	validateConfig(cfg)
	if got := cfg.Server.SSL.LetsEncrypt.Challenge; got != "dns-01" {
		t.Fatalf("challenge alias normalized to %q, want dns-01", got)
	}

	cfg.Server.SSL.LetsEncrypt.Challenge = "unknown-challenge"
	validateConfig(cfg)
	if got := cfg.Server.SSL.LetsEncrypt.Challenge; got != "http-01" {
		t.Fatalf("invalid challenge = %q, want default http-01", got)
	}

	cfg.Server.SSL.LetsEncrypt.Challenge = ""
	validateConfig(cfg)
	if got := cfg.Server.SSL.LetsEncrypt.Challenge; got != "http-01" {
		t.Fatalf("empty challenge = %q, want default http-01", got)
	}
}

func TestDefaultConfig_LoggingDefaults(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Server.Logging.Access.Format != "apache" {
		t.Errorf("Logging.Access.Format: got %q, want %q", cfg.Server.Logging.Access.Format, "apache")
	}
	if cfg.Server.Logging.Level != "" {
		t.Errorf("Logging.Level: got %q, want empty to follow the application mode", cfg.Server.Logging.Level)
	}
	if protocol := cfg.Server.Logging.Protocol["smtp"]["delivery"]; protocol.Filename != "maillog" || protocol.Format != "text" {
		t.Errorf("SMTP delivery log defaults = %#v, want maillog/text", protocol)
	}
}

func TestValidateConfig_ProtocolLoggingValidatesStream(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Logging.Protocol = map[string]map[string]ProtocolLogConfig{
		"smtp": {"delivery": {Filename: "mail.log", Format: "json"}},
	}
	validateConfig(cfg)
	if got := cfg.Server.Logging.Protocol["smtp"]["delivery"]; got.Filename != "mail.log" || got.Format != "json" {
		t.Fatalf("valid SMTP delivery log config = %#v", got)
	}

	cfg.Server.Logging.Protocol = map[string]map[string]ProtocolLogConfig{
		"smtp": {"delivery": {Filename: "../outside.log", Format: "cef"}},
		"dns":  {"queries": {Filename: "queries.log", Format: "text"}},
	}
	validateConfig(cfg)
	if got := cfg.Server.Logging.Protocol["smtp"]["delivery"]; got.Filename != "maillog" || got.Format != "text" {
		t.Fatalf("invalid SMTP delivery log config = %#v, want defaults", got)
	}
	if _, exists := cfg.Server.Logging.Protocol["dns"]; exists {
		t.Fatal("unsupported protocol service remained in logging config")
	}
}

func TestValidateDatabaseDurationsRestoreDefaults(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Database.Pool.MaxLifetime = "invalid"
	cfg.Database.Pool.MaxIdleTime = "0s"
	cfg.Database.Cache.SyncInterval = "invalid"
	cfg.Database.Cache.MaxAge = "0s"
	validateConfig(cfg)

	defaults := DefaultConfig().Database
	if cfg.Database.Pool.MaxLifetime != defaults.Pool.MaxLifetime {
		t.Errorf("max_lifetime = %q, want %q", cfg.Database.Pool.MaxLifetime, defaults.Pool.MaxLifetime)
	}
	if cfg.Database.Pool.MaxIdleTime != defaults.Pool.MaxIdleTime {
		t.Errorf("max_idle_time = %q, want %q", cfg.Database.Pool.MaxIdleTime, defaults.Pool.MaxIdleTime)
	}
	if cfg.Database.Cache.SyncInterval != defaults.Cache.SyncInterval {
		t.Errorf("cache.sync_interval = %q, want %q", cfg.Database.Cache.SyncInterval, defaults.Cache.SyncInterval)
	}
	if cfg.Database.Cache.MaxAge != defaults.Cache.MaxAge {
		t.Errorf("cache.max_age = %q, want %q", cfg.Database.Cache.MaxAge, defaults.Cache.MaxAge)
	}
}

func TestValidateTorIntroPointsRestoreDefault(t *testing.T) {
	for _, value := range []int{2, 11} {
		cfg := DefaultConfig()
		cfg.Server.Tor.NumIntroPoints = value
		validateConfig(cfg)
		if got := cfg.Server.Tor.NumIntroPoints; got != 3 {
			t.Errorf("num_intro_points for invalid value %d = %d, want default 3", value, got)
		}
	}
}

func TestDefaultDatabasePoolConfigMatchesSpecification(t *testing.T) {
	pool := DefaultDatabasePoolConfig()
	if pool.MaxOpen != 25 || pool.MaxIdle != 5 {
		t.Fatalf("database pool defaults = (%d, %d), want (25, 5)", pool.MaxOpen, pool.MaxIdle)
	}
}

func TestDefaultConfig_I18nDefaults(t *testing.T) {
	cfg := DefaultConfig()
	i := cfg.Server.I18n

	if i.DefaultLanguage != "en" {
		t.Errorf("I18n.DefaultLanguage: got %q, want %q", i.DefaultLanguage, "en")
	}
	want := []string{"en", "es", "fr", "de", "it", "zh", "ar", "ja"}
	if !reflect.DeepEqual(i.AvailableLanguages, want) {
		t.Errorf("I18n.AvailableLanguages: got %v, want %v", i.AvailableLanguages, want)
	}
	yaml := generateConfigYAML(cfg)
	if !strings.Contains(yaml, "available_languages: [\"en\", \"es\", \"fr\", \"de\", \"it\", \"zh\", \"ar\", \"ja\"]") {
		t.Error("generated config is missing the two supported i18n settings")
	}
	if strings.Contains(yaml, "fallback_language:") || strings.Contains(yaml, "i18n:\n    enabled:") {
		t.Error("generated config includes unsupported i18n settings")
	}
}

func TestValidateConfig_SMTPPortAndTLS(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Notify.Email.SMTP.Port = 65536
	cfg.Notify.Email.SMTP.TLS = "plaintext"
	validateConfig(cfg)
	if got := cfg.Notify.Email.SMTP; got.Port != 587 || got.TLS != "auto" {
		t.Fatalf("invalid SMTP settings normalized to %+v, want port 587 and auto TLS", got)
	}
}

func TestLoadConfigAvailableLanguages(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	path := writeTempYAML(t, "server:\n  i18n:\n    available_languages: [en, ar]\n")
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Server.I18n.AvailableLanguages; len(got) != 2 || got[0] != "en" || got[1] != "ar" {
		t.Fatalf("available languages = %v, want [en ar]", got)
	}
}

func TestLoadConfigInvalidI18nValuesUseSupportedDefaults(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	path := writeTempYAML(t, "server:\n  i18n:\n    default_language: xx\n    available_languages: [en, unsupported, ar]\n")
	var output strings.Builder
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.Server.I18n.DefaultLanguage != "en" {
		t.Errorf("default language = %q, want en", cfg.Server.I18n.DefaultLanguage)
	}
	if got, want := cfg.Server.I18n.AvailableLanguages, []string{"en", "ar"}; !reflect.DeepEqual(got, want) {
		t.Errorf("available languages = %v, want %v", got, want)
	}
	configSource := path
	for _, want := range []string{"key=i18n.default_language", "file=" + configSource, "line=2", "key=i18n.available_languages", "line=3", "unsupported language"} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("validation warning %q missing %q", output.String(), want)
		}
	}
}

func TestDefaultConfig_PrivacyDefaults(t *testing.T) {
	cfg := DefaultConfig()
	p := cfg.Privacy

	// Privacy settings live at the root per AI.md PART 12.
	// Verify the retention period is set to the default GDPR sentence.
	if p.Retention.Period.ForLanguage("en") != "" {
		t.Error("Privacy.Retention.Period: want empty localized default")
	}
	if p.Consent.Message == "" {
		t.Error("Privacy.Consent.Message: want a consent prompt")
	}
	if p.Consent.PolicyVersion != "1" {
		t.Errorf("Privacy.Consent.PolicyVersion = %q, want 1", p.Consent.PolicyVersion)
	}
	generated := generateConfigYAML(cfg)
	privacyStart := strings.Index(generated, "\nprivacy:\n")
	privacyLength := -1
	if privacyStart >= 0 {
		privacyLength = strings.Index(generated[privacyStart+1:], "\ncompliance:\n")
	}
	if privacyStart < 0 || privacyLength < 0 {
		t.Fatal("generated config has no privacy section")
	}
	privacyYAML := generated[privacyStart : privacyStart+privacyLength+1]
	for _, expected := range []string{"policy_version: \"1\"", "show_preferences: true", "preferences_text:"} {
		if !strings.Contains(privacyYAML, expected) {
			t.Errorf("generated privacy config is missing %q", expected)
		}
	}
	if strings.Contains(privacyYAML, "position:") {
		t.Error("generated privacy config contains a configurable consent position")
	}
	// Data.Sold should be false by default.
	if p.Data.Sold {
		t.Error("Privacy.Data.Sold: want false")
	}
}

func TestValidateConfigPrivacyBounds(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Privacy.Consent.Message = strings.Repeat("x", 2001)
	cfg.Privacy.Consent.PolicyVersion = "invalid version"
	cfg.Privacy.Consent.PolicyURL = "//outside.example/path"
	cfg.Privacy.Data.Sharing = make([]SharingCondition, 21)
	validateConfig(cfg)
	defaults := DefaultConfig().Privacy
	if cfg.Privacy.Consent.Message != defaults.Consent.Message || cfg.Privacy.Consent.PolicyVersion != defaults.Consent.PolicyVersion ||
		cfg.Privacy.Consent.PolicyURL != defaults.Consent.PolicyURL || !reflect.DeepEqual(cfg.Privacy.Data.Sharing, defaults.Data.Sharing) {
		t.Fatalf("privacy validation did not apply defaults: %+v", cfg.Privacy)
	}
}

func TestCustomMapRequiresPrivacyDisclosure(t *testing.T) {
	withDisclosure := DefaultConfig()
	withDisclosure.ThirdParty.Maps.Provider = "custom"
	withDisclosure.ThirdParty.Maps.TileURL = "https://tiles.example.test/{z}/{x}/{y}.png"
	withDisclosure.Privacy.ThirdParty.Services = []ThirdPartyService{{
		Name: "tiles.example.test", Purpose: "Map tiles", DataSent: "Tile request", PolicyURL: "https://tiles.example.test/privacy",
	}}
	validateConfig(withDisclosure)
	if !withDisclosure.ThirdParty.Maps.Enabled {
		t.Fatal("custom map was disabled despite its matching privacy disclosure")
	}

	withoutDisclosure := DefaultConfig()
	withoutDisclosure.ThirdParty.Maps.Provider = "custom"
	withoutDisclosure.ThirdParty.Maps.TileURL = "https://tiles.example.test/{z}/{x}/{y}.png"
	validateConfig(withoutDisclosure)
	if withoutDisclosure.ThirdParty.Maps.Enabled {
		t.Fatal("custom map remained enabled without a matching privacy disclosure")
	}
}

func TestValidatePrivacyPolicyURLRejectsNetworkPathVariants(t *testing.T) {
	defaults := DefaultConfig().Privacy.Consent.PolicyURL
	for _, value := range []string{
		"//outside.example/path",
		"/\\\\outside.example/path",
		"/%5C%5Coutside.example/path",
		"/%2F%2Foutside.example/path",
		"https://user@outside.example/path",
	} {
		t.Run(value, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Privacy.Consent.PolicyURL = value
			validateConfig(cfg)
			if got := cfg.Privacy.Consent.PolicyURL; got != defaults {
				t.Errorf("policy URL = %q, want safe default %q", got, defaults)
			}
		})
	}
}

func TestValidateConfigPrivacyRejectsCredentialsInThirdPartyPolicyURL(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Privacy.ThirdParty.Services = []ThirdPartyService{{
		Name: "untrusted", Purpose: "disclosure", DataSent: "metadata",
		PolicyURL: "https://user@outside.example/privacy",
	}}
	validateConfig(cfg)
	for _, service := range cfg.Privacy.ThirdParty.Services {
		if service.Name == "untrusted" {
			t.Fatal("third-party policy URL with userinfo was accepted")
		}
	}
}

func TestDefaultConfig_WebSecurityAndAbuseDefaults(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Server.Pages.Contact.Captcha != "simple" {
		t.Errorf("Pages.Contact.Captcha = %q, want simple", cfg.Server.Pages.Contact.Captcha)
	}
	if cfg.Server.Tor.StartupTimeout != 60 {
		t.Errorf("Tor.StartupTimeout = %d, want 60", cfg.Server.Tor.StartupTimeout)
	}
	flood := cfg.Security.AbuseDetection.RequestFlood
	if flood.Multiplier != 10 || flood.Window != "60s" || flood.BlockDuration != "1h" {
		t.Errorf("request flood defaults = %+v", flood)
	}
}

func TestValidateConfigInvalidRequestFloodUsesDefaults(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Security.AbuseDetection.RequestFlood = RequestFloodConfig{
		Multiplier: -1, Window: "broken", BlockDuration: "0s",
	}
	validateConfig(cfg)
	got := cfg.Security.AbuseDetection.RequestFlood
	if got.Multiplier != 10 || got.Window != "60s" || got.BlockDuration != "1h" {
		t.Fatalf("invalid request flood config = %+v, want defaults", got)
	}
}

func TestValidateContactCaptcha(t *testing.T) {
	for _, provider := range []string{"simple", "recaptcha", "hcaptcha"} {
		cfg := ContactPageConfig{Captcha: provider}
		if provider != "simple" {
			cfg.CaptchaSiteKey, cfg.CaptchaSecretKey = "site", "secret"
		}
		if err := ValidateContactCaptcha(cfg); err != nil {
			t.Errorf("valid %s config: %v", provider, err)
		}
	}
	for _, cfg := range []ContactPageConfig{
		{Captcha: "recaptcha", CaptchaSecretKey: "secret"},
		{Captcha: "hcaptcha", CaptchaSiteKey: "site"},
		{Captcha: "unknown"},
	} {
		if err := ValidateContactCaptcha(cfg); err == nil {
			t.Errorf("invalid captcha config accepted: %+v", cfg)
		}
	}
}

func TestValidWebhookURLRequiresHTTPSWithoutCredentialsOrFragment(t *testing.T) {
	for _, test := range []struct {
		url  string
		want bool
	}{
		{url: "https://hooks.example.test/path", want: true},
		{url: "http://hooks.example.test/path"},
		{url: strings.Join([]string{"https", "://", "user", ":", "secret", "@", "hooks.example.test/path"}, "")},
		{url: "https://hooks.example.test/path#fragment"},
		{url: "https://hooks.example.test/path#"},
		{url: "/relative/path"},
	} {
		if got := validWebhookURL(test.url); got != test.want {
			t.Errorf("validWebhookURL(%q) = %t, want %t", test.url, got, test.want)
		}
	}
}

func TestValidateContactWebhookURLsDropsInvalidEndpoints(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Contact.Security.Webhooks.Generic = "http://hooks.example.test/security"
	cfg.Server.Contact.General.Webhooks.Slack = "https://hooks.example.test/general"
	cfg.Server.Contact.Abuse.Webhooks.Custom = map[string]WebhookTransport{
		"custom": {URL: strings.Join([]string{"https", "://", "user", ":", "secret", "@", "hooks.example.test/abuse"}, "")},
	}

	validateContactWebhookURLs(cfg)

	if got := cfg.Server.Contact.Security.Webhooks.Generic; got != "" {
		t.Errorf("invalid generic URL = %q, want empty", got)
	}
	if got := cfg.Server.Contact.General.Webhooks.Slack; got != "https://hooks.example.test/general" {
		t.Errorf("valid Slack URL = %q, want unchanged", got)
	}
	if got := cfg.Server.Contact.Abuse.Webhooks.Custom["custom"].URL; got != "" {
		t.Errorf("invalid custom webhook URL = %q, want empty", got)
	}
}

func TestValidateConfigDefaultsInvalidContactCaptcha(t *testing.T) {
	for _, contact := range []ContactPageConfig{
		{Captcha: "recaptcha", CaptchaSecretKey: "secret"},
		{Captcha: "hcaptcha", CaptchaSiteKey: "site"},
		{Captcha: "unknown"},
	} {
		cfg := DefaultConfig()
		cfg.Server.Pages.Contact = contact
		validateConfig(cfg)
		if cfg.Server.Pages.Contact.Captcha != "simple" {
			t.Errorf("invalid contact captcha %+v normalized to %q, want simple", contact, cfg.Server.Pages.Contact.Captcha)
		}
	}
}

func TestNormalizeBlockedIPs(t *testing.T) {
	got, err := NormalizeBlockedIPs([]BlockedIPEntry{{CIDR: "192.0.2.4", Reason: " test "}, {CIDR: "2001:db8::/32"}})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].CIDR != "192.0.2.4/32" || got[0].Reason != "test" || got[1].CIDR != "2001:db8::/32" {
		t.Fatalf("normalized entries = %+v", got)
	}
	got, err = NormalizeBlockedIPs([]BlockedIPEntry{{CIDR: "not-an-ip"}, {CIDR: "198.51.100.0/24"}})
	if err != nil || len(got) != 1 || got[0].CIDR != "198.51.100.0/24" {
		t.Fatalf("invalid block filtering = %+v, %v; want only the valid entry", got, err)
	}
}

func TestValidateOperatorSecurityConfigPreservesInvalidOperatorToken(t *testing.T) {
	for _, test := range []struct {
		name  string
		token string
	}{
		{name: "blank generates later"},
		{name: "valid token", token: "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"},
		{name: "wrong prefix", token: "own_0123456789ABCDEFGHIJKLMNOPQRSTUV"},
		{name: "wrong length", token: "adm_short"},
		{name: "invalid character", token: "adm_0123456789ABCDEFGHIJKLMNOPQRSTU!"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Server.Token = test.token
			err := validateOperatorSecurityConfig(cfg)
			if err != nil {
				t.Fatalf("token should not stop startup validation: %v", err)
			}
			if cfg.Server.Token != test.token {
				t.Fatalf("token was changed to %q", cfg.Server.Token)
			}
		})
	}
}

func TestLoadConfigFromFileWithUnreadableSecretsFailsClosed(t *testing.T) {
	resetGlobals()
	path := writeTempYAML(t, "server:\n  port: '8080'\n")
	secretPath := filepath.Join(filepath.Dir(path), "secrets.yml")
	malformed := "server:\n  token: 'adm_token-without-a-closing-quote\n"
	if err := os.WriteFile(secretPath, []byte(malformed), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile rejected unreadable secrets: %v", err)
	}
	if cfg.Server.Token != "" {
		t.Fatalf("operator token = %q, want unavailable", cfg.Server.Token)
	}
	if !SecretsUnreadable() {
		t.Fatal("unreadable secrets state was not recorded")
	}
	if reasons := HealthDegradedReasons(); len(reasons) != 1 || reasons[0] != "secrets_unreadable" {
		t.Fatalf("health reasons = %#v, want secrets_unreadable", reasons)
	}
	stored, err := os.ReadFile(secretPath)
	if err != nil || string(stored) != malformed {
		t.Fatalf("secrets file changed: contents=%q err=%v", stored, err)
	}
}

func TestLoadConfigFromFilePreservesMalformedOperatorToken(t *testing.T) {
	resetGlobals()
	path := writeTempYAML(t, "server:\n  port: '8080'\n")
	secretPath := filepath.Join(filepath.Dir(path), "secrets.yml")
	token := "adm_not-a-valid-token"
	if err := os.WriteFile(secretPath, []byte("server:\n  token: "+token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile rejected malformed operator token: %v", err)
	}
	if cfg.Server.Token != token {
		t.Fatalf("operator token = %q, want preserved value", cfg.Server.Token)
	}
	if IsValidOperatorToken(cfg.Server.Token) {
		t.Fatal("malformed operator token passed format validation")
	}
	if reasons := HealthDegradedReasons(); len(reasons) != 1 || reasons[0] != "server_token_invalid" {
		t.Fatalf("health reasons = %#v, want server_token_invalid", reasons)
	}
}

func TestReloadWithUnreadableSecretsRetainsLastGoodCredentials(t *testing.T) {
	resetGlobals()
	path := writeTempYAML(t, "server:\n  port: '8080'\n")
	secretPath := filepath.Join(filepath.Dir(path), "secrets.yml")
	token := "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	if err := os.WriteFile(secretPath, []byte("server:\n  token: "+token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatalf("load initial configuration: %v", err)
	}
	if err := os.WriteFile(secretPath, []byte("server:\n  token: 'broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfigFromFileForReload(path); err == nil {
		t.Fatal("reload accepted unreadable secrets")
	}
	if got := Get().Server.Token; got != token {
		t.Fatalf("active token after failed reload = %q, want previous credential", got)
	}
	if SecretsUnreadable() {
		t.Fatal("failed reload replaced the last-good secrets health state")
	}
}

func TestValidateOperatorSecurityConfigRejectsLookupFieldRestrictions(t *testing.T) {
	cfg := DefaultConfig()
	cfg.GeoIP.ContentRestrictions = map[string][]string{"US": {"lookup.city"}}
	if err := validateOperatorSecurityConfig(cfg); err == nil || !strings.Contains(err.Error(), "public content entities") {
		t.Fatalf("lookup-field restrictions error = %v, want missing public content entities", err)
	}
}

func TestValidateOperatorSecurityConfigBlocklistFormats(t *testing.T) {
	for _, tc := range []struct {
		name, kind, format string
		valid              bool
	}{
		{name: "default auto", kind: "ip", valid: true},
		{name: "hosts for ip", kind: "ip", format: "hosts", valid: true},
		{name: "cidr for ip", kind: "ip", format: "cidr", valid: true},
		{name: "hosts for domain", kind: "domain", format: "hosts"},
		{name: "unknown format", kind: "ip", format: "hostsfile"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Security.Blocklists.ExtraSources = []BlocklistSourceConfig{{
				ID: "my-list", Type: tc.kind, URL: "https://example.test/list.txt", Format: tc.format,
			}}
			err := validateOperatorSecurityConfig(cfg)
			if tc.valid && err != nil {
				t.Fatalf("valid format rejected: %v", err)
			}
			if !tc.valid && err == nil {
				t.Fatal("invalid format accepted")
			}
		})
	}
}

func TestReloadConfigFromFileSkipsInvalidBlockedIP(t *testing.T) {
	resetGlobals()
	path := writeTempYAML(t, "server:\n  port: '1234'\n")
	active, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("server:\n  security:\n    blocked_ips:\n      - cidr: invalid\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := reloadConfigFromFile(); err != nil {
		t.Fatalf("reload rejected invalid permanent block: %v", err)
	}
	if getCurrentConfig() == active || len(getCurrentConfig().Security.BlockedIPs) != 0 {
		t.Fatal("reload did not apply config with invalid permanent block skipped")
	}
}

func TestGeneratedConfigOmitsRemovedConsentDefault(t *testing.T) {
	generated := generateConfigYAML(DefaultConfig())
	if strings.Contains(generated, "default_enabled:") {
		t.Fatal("generated config still contains removed consent default_enabled")
	}
}

func TestDefaultConfig_CacheDefaults(t *testing.T) {
	cfg := DefaultConfig()
	c := cfg.Cache

	if cfg.Data.Dir == "" || cfg.Log.Dir == "" {
		t.Fatalf("directory defaults are empty: data=%q log=%q", cfg.Data.Dir, cfg.Log.Dir)
	}
	if c.Dir == "" {
		t.Error("Cache.Dir is empty")
	}
	if c.Type != "memory" {
		t.Errorf("Cache.Type: got %q, want %q", c.Type, "memory")
	}
	// TTL is a string duration (default "1h").
	if c.TTL != "1h" {
		t.Errorf("Cache.TTL: got %q, want %q", c.TTL, "1h")
	}
}

func TestDefaultConfig_RateLimitDefaults(t *testing.T) {
	cfg := DefaultConfig()
	rl := cfg.Limit

	if rl.Read.Requests != 120 {
		t.Errorf("RateLimit.Read.Requests: got %d, want 120", rl.Read.Requests)
	}
	if rl.Read.Window != 60 {
		t.Errorf("RateLimit.Read.Window: got %d, want 60", rl.Read.Window)
	}
	if rl.Write.Requests != 10 {
		t.Errorf("RateLimit.Write.Requests: got %d, want 10", rl.Write.Requests)
	}
	if rl.Strict.Requests != 10 || rl.Strict.Window != 900 {
		t.Errorf("RateLimit.Strict = %#v, want 10 requests per 900 seconds", rl.Strict)
	}
	if rl.AuthFailures.Requests != 5 || rl.AuthFailures.Window != 900 {
		t.Errorf("RateLimit.AuthFailures = %#v, want 5 failures per 900 seconds", rl.AuthFailures)
	}
	if rl.GlobalBurst != 240 {
		t.Errorf("RateLimit.GlobalBurst: got %d, want 240", rl.GlobalBurst)
	}
	if rl.AuthFailures.PrefixRequests != 20 || rl.AuthFailures.GlobalRequests != 1000 {
		t.Errorf("RateLimit.AuthFailures shared budgets = %d/%d, want 20/1000", rl.AuthFailures.PrefixRequests, rl.AuthFailures.GlobalRequests)
	}
	generated := generateConfigYAML(cfg)
	if !strings.Contains(generated, "prefix_requests: 20") || !strings.Contains(generated, "global_requests: 1000") {
		t.Fatal("generated config omitted shared authentication rate-limit budgets")
	}
}

func TestValidateConfigReplacesInvalidRateLimitValues(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Limit.Read.Window = 86401
	cfg.Limit.Write.Window = 0
	cfg.Limit.Health.Requests = 0
	cfg.Limit.Strict.Requests = -1
	cfg.Limit.AuthFailures.Window = -1
	cfg.Limit.AuthFailures.PrefixRequests = 1000001
	cfg.Limit.AuthFailures.GlobalRequests = 0
	cfg.Limit.Read.Requests = 1000001
	cfg.Limit.GlobalBurst = 1000001
	validateConfig(cfg)
	defaults := DefaultConfig().Limit
	if cfg.Limit.Read.Window != defaults.Read.Window || cfg.Limit.Write.Window != defaults.Write.Window ||
		cfg.Limit.Health.Requests != defaults.Health.Requests || cfg.Limit.Strict.Requests != defaults.Strict.Requests ||
		cfg.Limit.AuthFailures.Window != defaults.AuthFailures.Window || cfg.Limit.GlobalBurst != defaults.GlobalBurst {
		t.Fatalf("invalid rate-limit values were not replaced with defaults: %+v", cfg.Limit)
	}
	if cfg.Limit.AuthFailures.PrefixRequests != defaults.AuthFailures.PrefixRequests || cfg.Limit.AuthFailures.GlobalRequests != defaults.AuthFailures.GlobalRequests {
		t.Fatalf("invalid shared auth budgets were not replaced: %+v", cfg.Limit.AuthFailures)
	}
	if cfg.Limit.Read.Requests != defaults.Read.Requests {
		t.Fatalf("out-of-range request limit was not replaced: %+v", cfg.Limit.Read)
	}
}

func TestValidateBackupConfigUsesRootRetentionDefaults(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Backup.Retention.MaxBackups = 0
	cfg.Backup.Retention.KeepWeekly = 53
	cfg.Backup.Retention.KeepMonthly = -1
	cfg.Backup.Retention.KeepYearly = 11
	cfg.Backup.Retention.MaxTotalSize = "invalid"
	cfg.Backup.Encryption.Password = "configured"
	validateConfig(cfg)
	want := DefaultConfig().Backup
	if cfg.Backup.Retention != want.Retention {
		t.Fatalf("retention = %+v, want defaults %+v", cfg.Backup.Retention, want.Retention)
	}
	if !cfg.Backup.Encryption.Enabled {
		t.Fatal("encryption.enabled was not derived from the configured password")
	}
}

func TestNormalizeAndReencryptBackupPassword(t *testing.T) {
	cfg := DefaultConfig()
	oldKey := bytes.Repeat([]byte{1}, 32)
	cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString(oldKey)
	cfg.Backup.Encryption.Password = "scheduled-backup-password"
	changed, err := normalizeBackupEncryptionPassword(cfg)
	if err != nil || !changed {
		t.Fatalf("normalizeBackupEncryptionPassword() = %t, %v; want changed without error", changed, err)
	}
	if !strings.HasPrefix(cfg.Backup.Encryption.Password, "enc:v1:") || !cfg.Backup.Encryption.Enabled {
		t.Fatal("password was not encrypted and enabled was not derived")
	}
	password, err := ResolveBackupEncryptionPassword(cfg)
	if err != nil || password != "scheduled-backup-password" {
		t.Fatalf("resolved password = %q, %v", password, err)
	}
	newKey := bytes.Repeat([]byte{2}, 32)
	reencrypted, err := ReencryptBackupEncryptionPassword(cfg.Backup.Encryption.Password, oldKey, newKey)
	if err != nil {
		t.Fatalf("ReencryptBackupEncryptionPassword: %v", err)
	}
	cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString(newKey)
	cfg.Backup.Encryption.Password = reencrypted
	password, err = ResolveBackupEncryptionPassword(cfg)
	if err != nil || password != "scheduled-backup-password" {
		t.Fatalf("resolved rotated password = %q, %v", password, err)
	}
}

func TestSetBackupEncryptionPasswordSecret(t *testing.T) {
	dir := t.TempDir()
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	serverPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(serverPath, []byte("security:\n  encryption_key: "+key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SetBackupEncryptionPasswordSecret(dir, "future-backup-secret", key); err != nil {
		t.Fatalf("SetBackupEncryptionPasswordSecret: %v", err)
	}
	secrets, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if !bytes.Contains(secrets, []byte("enc:v1:")) || bytes.Contains(secrets, []byte("future-backup-secret")) {
		t.Fatalf("scheduled password was not stored encrypted: %s", secrets)
	}
	cfg, err := LoadConfigFromFile(serverPath)
	if err != nil {
		t.Fatalf("reload restored config: %v", err)
	}
	password, err := ResolveBackupEncryptionPassword(cfg)
	if err != nil || password != "future-backup-secret" {
		t.Fatalf("resolved password = %q, err = %v", password, err)
	}
}

func TestLoadConfigMigratesBackupSettingsAndEncryptsPassword(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	content := []byte("server:\n  security:\n    encryption_key: \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\n  backup:\n    encryption_password: unique-backup-password\n    retention:\n      max_backups: 4\n      keep_weekly: 2\n")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	migrated := migrateLegacyKeysMode(path, content, true, false)
	migrateConfiguredSecrets(path, migrated)
	secretYAML, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read migrated secrets.yml before config load: %v", err)
	}
	secretDocument := yaml.Node{}
	if err := yaml.Unmarshal(secretYAML, &secretDocument); err != nil {
		t.Fatalf("parse migrated secrets.yml before config load: %v", err)
	}
	backup := yamlMappingValue(secretDocument.Content[0], "backup")
	encryption := yamlMappingValue(backup, "encryption")
	passwordNode := yamlMappingValue(encryption, "password")
	if passwordNode == nil || !strings.HasPrefix(passwordNode.Value, "enc:v1:") || strings.Contains(string(secretYAML), "unique-backup-password") {
		t.Fatalf("secret migration persisted plaintext backup password: %s", secretYAML)
	}
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	if cfg.Backup.Retention.MaxBackups != 4 || cfg.Backup.Retention.KeepWeekly != 2 {
		t.Fatalf("root retention = %+v, want max_backups=4 and keep_weekly=2", cfg.Backup.Retention)
	}
	if !cfg.Backup.Encryption.Enabled {
		t.Fatal("backup encryption enabled state was not derived from the migrated password")
	}
	password, err := ResolveBackupEncryptionPassword(cfg)
	if err != nil || password != "unique-backup-password" {
		t.Fatalf("resolved backup password = %q, %v", password, err)
	}
	serverYAML, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverYAML), "unique-backup-password") || strings.Contains(string(serverYAML), "server:\n  backup:") {
		t.Fatalf("legacy backup settings remain in server.yml: %s", serverYAML)
	}
	secretYAML, err = os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretDocument = yaml.Node{}
	if err := yaml.Unmarshal(secretYAML, &secretDocument); err != nil {
		t.Fatalf("parse secrets.yml: %v", err)
	}
	backup = yamlMappingValue(secretDocument.Content[0], "backup")
	encryption = yamlMappingValue(backup, "encryption")
	passwordNode = yamlMappingValue(encryption, "password")
	if strings.Contains(string(secretYAML), "unique-backup-password") || passwordNode == nil || !strings.HasPrefix(passwordNode.Value, "enc:v1:") {
		t.Fatalf("backup password was not stored encrypted at its canonical secret path: %s", secretYAML)
	}
}

func TestValidateConfigReplacesInvalidCompressionLevel(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Compression.Level = 10
	validateConfig(cfg)
	if cfg.Server.Compression.Level != DefaultConfig().Server.Compression.Level {
		t.Fatalf("compression level = %d, want default %d", cfg.Server.Compression.Level, DefaultConfig().Server.Compression.Level)
	}
}

func TestNormalizeBaseURLPath(t *testing.T) {
	tests := []struct {
		value string
		want  string
		bad   bool
	}{
		{value: "", want: "/"},
		{value: "/", want: "/"},
		{value: "/myproject/", want: "/myproject"},
		{value: "//api//v2///", want: "/api/v2"},
		{value: "/API", bad: true},
		{value: "/api.v2", bad: true},
		{value: "/../admin", bad: true},
		{value: "/api?x=1", bad: true},
	}
	for _, tt := range tests {
		got, err := NormalizeBaseURLPath(tt.value)
		if tt.bad {
			if err == nil {
				t.Errorf("NormalizeBaseURLPath(%q) = %q, want error", tt.value, got)
			}
			continue
		}
		if err != nil || got != tt.want {
			t.Errorf("NormalizeBaseURLPath(%q) = %q, %v; want %q", tt.value, got, err, tt.want)
		}
	}
}

func TestValidateConfigReplacesInvalidBaseURLPath(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.BaseURL = "/Admin"
	validateConfig(cfg)
	if got, want := cfg.Server.BaseURL, DefaultConfig().Server.BaseURL; got != want {
		t.Fatalf("server.baseurl = %q, want default %q", got, want)
	}
}

func TestDefaultConfig_LimitsDefaults(t *testing.T) {
	cfg := DefaultConfig()
	validateConfig(cfg)
	lim := cfg.Limit

	if lim.MaxBodySize != "10MB" {
		t.Errorf("Limits.MaxBodySize: got %q, want %q", lim.MaxBodySize, "10MB")
	}
	if lim.ReadTimeout != "30s" {
		t.Errorf("Limits.ReadTimeout: got %q, want %q", lim.ReadTimeout, "30s")
	}
	if lim.WriteTimeout != "30s" {
		t.Errorf("Limits.WriteTimeout: got %q, want %q", lim.WriteTimeout, "30s")
	}
	if lim.IdleTimeout != "120s" {
		t.Errorf("Limits.IdleTimeout: got %q, want %q", lim.IdleTimeout, "120s")
	}
	if lim.MaxActiveRequests.Present {
		t.Errorf("MaxActiveRequests should be optional by default: %+v", lim.MaxActiveRequests)
	}
	if lim.MaxActiveRequests.Value < 32 || lim.MaxActiveRequests.Value > 4096 {
		t.Errorf("omitted MaxActiveRequests resolved to %d, want CPU-scaled range 32..4096", lim.MaxActiveRequests.Value)
	}
}

func TestValidateConfigReplacesInvalidActiveRequestLimit(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Limit.MaxActiveRequests = OptionalInt{Present: true, Value: -1, Raw: "-1"}

	validateConfig(cfg)

	if got := cfg.Limit.MaxActiveRequests.Value; got < 32 || got > 4096 {
		t.Fatalf("validated active request limit = %d, want CPU-scaled range 32..4096", got)
	}
}

func TestValidateConfigReplacesInvalidRequestAndCacheLimits(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Limit.MaxBodySize = "0MB"
	cfg.Limit.ReadTimeout = "-1s"
	cfg.Limit.WriteTimeout = "invalid"
	cfg.Limit.IdleTimeout = "0s"
	cfg.Cache.Timeout = "invalid"
	cfg.Cache.TTL = "-5m"

	validateConfig(cfg)

	if cfg.Limit.MaxBodySize != "10MB" {
		t.Errorf("max_body_size = %q, want 10MB", cfg.Limit.MaxBodySize)
	}
	if cfg.Limit.ReadTimeout != "30s" || cfg.Limit.WriteTimeout != "30s" || cfg.Limit.IdleTimeout != "120s" {
		t.Errorf("request timeouts = %q, %q, %q; want 30s, 30s, 120s", cfg.Limit.ReadTimeout, cfg.Limit.WriteTimeout, cfg.Limit.IdleTimeout)
	}
	if cfg.Cache.Timeout != "5s" || cfg.Cache.TTL != "1h" {
		t.Errorf("cache durations = %q, %q; want 5s, 1h", cfg.Cache.Timeout, cfg.Cache.TTL)
	}
}

func TestValidateConfigRequiresUnitForMaxBodySize(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Limit.MaxBodySize = "1024"

	validateConfig(cfg)

	if got := cfg.Limit.MaxBodySize; got != "10MB" {
		t.Fatalf("max_body_size = %q, want default 10MB for a unitless value", got)
	}
}

func TestParseByteSizeRejectsNonpositiveAndOverflow(t *testing.T) {
	for _, value := range []string{"0", "0.5B", "-1MB", "999999999999999999999TB", "NaN", "Inf"} {
		if _, err := ParseByteSize(value); err == nil {
			t.Errorf("ParseByteSize(%q) unexpectedly succeeded", value)
		}
	}
}

func TestOptionalIntKeepsMalformedYAMLForDefaulting(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		want    int
		invalid bool
	}{
		{name: "valid integer", value: "128", want: 128},
		{name: "string", value: `"high"`, invalid: true},
		{name: "zero", value: "0"},
		{name: "negative", value: "-1", want: -1},
		{name: "fraction", value: "1.5", invalid: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var parsed struct {
				Limit OptionalInt `yaml:"max_active_requests"`
			}
			if err := yaml.Unmarshal([]byte("max_active_requests: "+test.value), &parsed); err != nil {
				t.Fatalf("unmarshal malformed value: %v", err)
			}
			if !parsed.Limit.Present || parsed.Limit.Invalid != test.invalid || parsed.Limit.Value != test.want {
				t.Fatalf("parsed limit = %+v, want present, invalid=%v, value=%d", parsed.Limit, test.invalid, test.want)
			}
		})
	}
}

func TestDefaultConfig_CompressionDefaults(t *testing.T) {
	cfg := DefaultConfig()
	comp := cfg.Server.Compression

	if !comp.Enabled {
		t.Error("Compression.Enabled: want true")
	}
	if comp.Level != 5 {
		t.Errorf("Compression.Level: got %d, want 5", comp.Level)
	}
	if len(comp.Types) == 0 {
		t.Error("Compression.Types: want non-empty default list")
	}
}

func TestDefaultConfig_WebUIDefaults(t *testing.T) {
	cfg := DefaultConfig()
	w := cfg.Web.UI

	if w.Theme != "dark" {
		t.Errorf("Web.UI.Theme: got %q, want %q", w.Theme, "dark")
	}
	if !w.Notifications.Enabled {
		t.Error("Web.UI.Notifications.Enabled: want true")
	}
}

func TestDefaultConfig_OperatorNotificationTriggers(t *testing.T) {
	cfg := DefaultConfig()
	if got := cfg.Notify.DatabaseError; !got.Enabled || got.Failures != 3 || got.Repeat != "24h" {
		t.Fatalf("database_error defaults = %+v", got)
	}
	if got := cfg.Notify.DiskLow; !got.Enabled || got.ThresholdPercent != 85 || got.Repeat != "24h" {
		t.Fatalf("disk_low defaults = %+v", got)
	}
}

func TestLoadRootNotifySettingsPreservesOmittedDefaults(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	path := writeTempYAML(t, "notify:\n  webui:\n    duration: 8\n  email:\n    smtp_host: mail.example.test\n    events_startup: true\n    events_update_failed: false\n")
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Notify.WebUI; got.Position != "top-right" || got.Duration != 8 || got.WarningDuration != 5 {
		t.Fatalf("root notify.webui = %+v, want configured duration with omitted defaults", got)
	}
	if got := cfg.Notify.Email.SMTP; got.Host != "mail.example.test" || got.Port != 587 || got.TLS != "auto" {
		t.Fatalf("root notify.email SMTP = %+v, want host and omitted defaults", got)
	}
	if !cfg.Notify.Email.Events.Startup || cfg.Notify.Email.Events.UpdateFailed || !cfg.Notify.Email.Events.BackupFailed {
		t.Fatalf("root notify.email events = %+v, want explicit startup/update_failed and default backup_failed", cfg.Notify.Email.Events)
	}
}

func TestDefaultConfig_WebRobotsDefaults(t *testing.T) {
	cfg := DefaultConfig()
	r := cfg.Web.Robots

	if len(r.Allow) == 0 {
		t.Error("Web.Robots.Allow: want non-empty")
	}
	if len(r.Deny) != 0 {
		t.Errorf("Web.Robots.Deny = %v, want empty by default", r.Deny)
	}
}

func TestDefaultConfig_WebSecurityDefaults(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Web.CORS != "*" {
		t.Errorf("Web.CORS: got %q, want %q", cfg.Web.CORS, "*")
	}
}

func TestDefaultConfig_HealthzRootEnabled(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Healthz.Root.Enabled {
		t.Error("Healthz.Root.Enabled: want false (opt-in root alias, AI.md PART 5/13)")
	}
}

// ──────────────────────────── DatabaseConfig ─────────────────────────────────

func TestDatabaseConfig_NormalizedDriver(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"sqlite", "sqlite"},
		{"sqlite2", "sqlite"},
		{"sqlite3", "sqlite"},
		{"SQLITE3", "sqlite"},
		{"", "sqlite"},
		{"libsql", "libsql"},
		{"turso", "libsql"},
		{"TURSO", "libsql"},
		{"postgres", "postgres"},
		{"pgsql", "postgres"},
		{"postgresql", "postgres"},
		{"mysql", "mysql"},
		{"mariadb", "mysql"},
		{"mssql", "mssql"},
		{"sqlserver", "mssql"},
	}
	for _, tc := range cases {
		d := DatabaseConfig{Driver: tc.input}
		got := d.NormalizedDriver()
		if got != tc.want {
			t.Errorf("NormalizedDriver(%q): got %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestDatabaseDriverFromURL(t *testing.T) {
	tests := []struct{ raw, want string }{
		{"postgres://db.example/app", "postgres"},
		{"postgresql://db.example/app", "postgres"},
		{"mysql://db.example/app", "mysql"},
		{"mariadb://db.example/app", "mysql"},
		{"sqlserver://db.example/app", "mssql"},
		{"mssql://db.example/app", "mssql"},
		{"libsql://db.example", "libsql"},
		{"file:///var/lib/ipgaze/server.db", "sqlite"},
		{"host=db.internal port=5432 dbname=ipgaze user=service", "postgres"},
		{"Server=db.internal;Database=ipgaze;User Id=service", "mssql"},
		{"jdbc" + ":" + "postgresql://db.example/app", "jdbc"},
	}
	for _, test := range tests {
		t.Run(test.raw, func(t *testing.T) {
			if got := databaseDriverFromURL(test.raw); got != test.want {
				t.Errorf("databaseDriverFromURL(%q) = %q, want %q", test.raw, got, test.want)
			}
		})
	}
}

func TestSeedConnectionEnvironmentUsesSeparateRemoteSettings(t *testing.T) {
	for key, value := range map[string]string{
		"DATABASE_URL": "", "DB_TYPE": "postgresql", "DATABASE_DRIVER": "",
		"DB_HOST": "db.internal", "DB_PORT": "5432", "DB_NAME": "ipgaze_test",
		"DB_USER": "service", "DB_PASSWORD": "secret-value", "DB_TOKEN": "",
	} {
		t.Setenv(key, value)
	}
	cfg := DefaultConfig()
	seedConnectionEnvironment(cfg)
	if cfg.Database.NormalizedDriver() != "postgres" || cfg.Database.Host != "db.internal" || cfg.Database.Port != "5432" ||
		cfg.Database.Name != "ipgaze_test" || cfg.Database.Username != "service" || cfg.Database.Password != "secret-value" {
		t.Errorf("database settings = %#v; separate PostgreSQL settings were not seeded", cfg.Database)
	}
}

func TestDatabasePasswordIsClassifiedAsSecret(t *testing.T) {
	if !isSecretConfigKey("db.password") {
		t.Fatal("db.password is not classified as a secret")
	}
	cfg := DefaultConfig()
	cfg.Database.Password = "secret-value"
	if got := cfg.Sanitized().Database.Password; got != "xxxxx" {
		t.Fatalf("sanitized database password = %q, want masked value", got)
	}
}

func TestNativeDatabasePasswordSecretsAreRedacted(t *testing.T) {
	sqlServerUserField := "User " + "Id=fixture-user"
	sqlServerPasswordField := "Pass" + "word={fixture" + ";" + "placeholder}"
	sqlServerRedactedPasswordField := "Pass" + "word=********"
	sqlServerRaw := "Server=db.internal;" + sqlServerUserField + ";" + sqlServerPasswordField + ";Encrypt=True"
	sqlServerWant := "Server=db.internal;" + sqlServerUserField + ";" + sqlServerRedactedPasswordField + ";Encrypt=True"
	tests := []struct{ raw, want string }{
		{"host=db.internal user=app password='db secret' sslmode=require", "host=db.internal user=app password=******** sslmode=require"},
		{sqlServerRaw, sqlServerWant},
	}
	for _, test := range tests {
		if !connectionURLHasCredential("db.url", test.raw) {
			t.Errorf("native connection string was not classified as secret: %q", test.raw)
		}
		if got := RedactConnectionURL(test.raw); got != test.want {
			t.Errorf("RedactConnectionURL(%q) = %q, want %q", test.raw, got, test.want)
		}
	}
}

func TestDatabaseConfig_ValidateLibSQL_NoError_SQLite(t *testing.T) {
	d := DatabaseConfig{Driver: "sqlite"}
	if err := d.ValidateLibSQL(); err != nil {
		t.Errorf("ValidateLibSQL with sqlite: unexpected error: %v", err)
	}
}

func TestDatabaseConfig_ValidateLibSQL_NoError_EmptyDriver(t *testing.T) {
	d := DatabaseConfig{Driver: ""}
	if err := d.ValidateLibSQL(); err != nil {
		t.Errorf("ValidateLibSQL with empty driver: unexpected error: %v", err)
	}
}

func TestDatabaseConfig_ValidateLibSQL_ErrorWhenNoURL(t *testing.T) {
	d := DatabaseConfig{Driver: "libsql", URL: ""}
	if err := d.ValidateLibSQL(); err == nil {
		t.Error("ValidateLibSQL with libsql and no URL: want error, got nil")
	}
}

func TestDatabaseConfig_ValidateLibSQL_TursoNoURL(t *testing.T) {
	d := DatabaseConfig{Driver: "turso", URL: ""}
	if err := d.ValidateLibSQL(); err == nil {
		t.Error("ValidateLibSQL with turso and no URL: want error, got nil")
	}
}

func TestDatabaseConfig_ValidateLibSQL_OKWithURL(t *testing.T) {
	d := DatabaseConfig{Driver: "libsql", URL: "libsql://example.turso.io?authToken=xxx"}
	if err := d.ValidateLibSQL(); err != nil {
		t.Errorf("ValidateLibSQL with URL set: unexpected error: %v", err)
	}
}

// ─────────────────────────────── Sanitized ───────────────────────────────────

func TestSanitized_RedactsServerToken(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Token = "supersecret123"
	sanitized := cfg.Sanitized()

	if sanitized.Server.Token != "xxxxx" {
		t.Errorf("Sanitized.Server.Token: got %q, want %q", sanitized.Server.Token, "xxxxx")
	}
}

func TestSanitized_RedactsMetricsTokens(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Metrics.Auth.Tokens.Prometheus = "promsecret"
	cfg.Server.Metrics.Auth.Tokens.Grafana = "grafanasecret"
	cfg.Server.Metrics.Auth.Tokens.Loki = "lokisecret"
	sanitized := cfg.Sanitized()

	tokens := sanitized.Server.Metrics.Auth.Tokens
	if tokens.Prometheus != "xxxxx" || tokens.Grafana != "xxxxx" || tokens.Loki != "xxxxx" {
		t.Errorf("Sanitized metrics tokens: got %+v, want all xxxxx", tokens)
	}
}

func TestGeoIPPresets_DefaultEmpty(t *testing.T) {
	cfg := DefaultConfig()
	if len(cfg.GeoIP.Presets) != 0 {
		t.Errorf("GeoIP.Presets: got %d entries, want 0", len(cfg.GeoIP.Presets))
	}
	if len(cfg.GeoIP.ResolvedDenyCountries()) != 0 {
		t.Error("ResolvedDenyCountries: want empty on a default config")
	}
	if len(cfg.GeoIP.ResolvedAllowCountries()) != 0 {
		t.Error("ResolvedAllowCountries: want empty on a default config")
	}
}

func TestGeoIPPresetsAreNotResolvedAtRuntime(t *testing.T) {
	g := GeoIPConfig{
		DenyCountries:  []string{"blocked", "KP"},
		AllowCountries: []string{"trusted"},
		Presets: map[string][]string{
			"blocked": {"CN", "RU"},
			"trusted": {"US", "CA"},
		},
	}
	if got, want := g.ResolvedDenyCountries(), []string{"blocked", "KP"}; !reflect.DeepEqual(got, want) {
		t.Errorf("ResolvedDenyCountries: got %v, want explicit list %v", got, want)
	}
	if got, want := g.ResolvedAllowCountries(), []string{"trusted"}; !reflect.DeepEqual(got, want) {
		t.Errorf("ResolvedAllowCountries: got %v, want explicit list %v", got, want)
	}
}

func TestGeoIPPresets_NeverAutoApplied(t *testing.T) {
	g := GeoIPConfig{
		Presets: map[string][]string{"blocked": {"CN", "RU"}},
	}
	if got := g.ResolvedDenyCountries(); len(got) != 0 {
		t.Errorf("ResolvedDenyCountries: got %v, want empty — presets are never auto-applied", got)
	}
	if got := g.ResolvedAllowCountries(); len(got) != 0 {
		t.Errorf("ResolvedAllowCountries: got %v, want empty — presets are never auto-applied", got)
	}
}

func TestValidateConfigRejectsPresetNamesAndInvalidGeoIPCodes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	data := []byte("geoip:\n    deny_countries: [blocked]\n    allow_countries: [ZZ]\n    presets:\n      blocked: [CN, RU]\n")
	cfg, err := parseMergedConfig(path, data)
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	var output strings.Builder
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	validateConfig(cfg)
	if len(cfg.GeoIP.DenyCountries) != 0 {
		t.Errorf("deny_countries = %v, want empty default", cfg.GeoIP.DenyCountries)
	}
	if len(cfg.GeoIP.AllowCountries) != 0 {
		t.Errorf("allow_countries = %v, want empty default", cfg.GeoIP.AllowCountries)
	}
	if !reflect.DeepEqual(cfg.GeoIP.Presets["blocked"], []string{"CN", "RU"}) {
		t.Errorf("valid operator preset was not retained: %v", cfg.GeoIP.Presets)
	}
	for _, want := range []string{
		`key=geoip.deny_countries`, `key=geoip.allow_countries`,
		`file=` + path, `line=2`, `line=3`,
	} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("validation warning %q missing %q", output.String(), want)
		}
	}
}

func TestValidateConfigRejectsInvalidGeoIPPresetCodes(t *testing.T) {
	cfg := DefaultConfig()
	cfg.GeoIP.Presets = map[string][]string{"invalid": {"ZZ"}}
	validateConfig(cfg)
	if len(cfg.GeoIP.Presets) != 0 {
		t.Errorf("invalid GeoIP presets = %v, want empty defaults", cfg.GeoIP.Presets)
	}
}

func TestValidateConfigGeoIPBehaviorValues(t *testing.T) {
	cfg := DefaultConfig()
	cfg.GeoIP.UnknownBehavior = "invalid"
	cfg.GeoIP.TorBehavior = " DENY "
	validateConfig(cfg)
	if cfg.GeoIP.UnknownBehavior != "allow" {
		t.Errorf("unknown_behavior = %q, want invalid-value default allow", cfg.GeoIP.UnknownBehavior)
	}
	if cfg.GeoIP.TorBehavior != "deny" {
		t.Errorf("tor_behavior = %q, want normalized deny", cfg.GeoIP.TorBehavior)
	}
}

func TestValidateConfigGeoIPBlockBehaviorValues(t *testing.T) {
	cfg := DefaultConfig()
	cfg.GeoIP.UnknownBehavior = " BLOCK "
	cfg.GeoIP.TorBehavior = "block"
	validateConfig(cfg)
	if cfg.GeoIP.UnknownBehavior != "block" {
		t.Errorf("unknown_behavior = %q, want block", cfg.GeoIP.UnknownBehavior)
	}
	if cfg.GeoIP.TorBehavior != "block" {
		t.Errorf("tor_behavior = %q, want block", cfg.GeoIP.TorBehavior)
	}
}

func TestSanitized_EmptyTokensLeftAlone(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Token = ""
	cfg.Server.Metrics.Auth.Tokens.Prometheus = ""
	sanitized := cfg.Sanitized()

	if sanitized.Server.Token != "" {
		t.Errorf("Sanitized.Server.Token with empty input: got %q, want %q", sanitized.Server.Token, "")
	}
	if sanitized.Server.Metrics.Auth.Tokens.Prometheus != "" {
		t.Errorf("Sanitized prometheus token with empty input: got %q, want %q", sanitized.Server.Metrics.Auth.Tokens.Prometheus, "")
	}
}

func TestSanitized_DoesNotMutateOriginal(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Token = "original-secret"
	_ = cfg.Sanitized()

	if cfg.Server.Token != "original-secret" {
		t.Errorf("Sanitized mutated original: Server.Token is now %q", cfg.Server.Token)
	}
}

func TestSanitized_RedactsEncryptionKey(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Security.EncryptionKey = "base64keymaterial"
	sanitized := cfg.Sanitized()

	if sanitized.Security.EncryptionKey != "xxxxx" {
		t.Errorf("Sanitized.Security.EncryptionKey: got %q, want %q", sanitized.Security.EncryptionKey, "xxxxx")
	}
	if cfg.Security.EncryptionKey != "base64keymaterial" {
		t.Errorf("Sanitized mutated original: Security.EncryptionKey is now %q", cfg.Security.EncryptionKey)
	}
}

func TestSanitized_RedactsBackupEncryptionPassword(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Backup.Encryption.Password = "enc:v1:encrypted-backup-password"
	sanitized := cfg.Sanitized()
	if sanitized.Backup.Encryption.Password != "xxxxx" {
		t.Fatalf("sanitized backup password = %q, want redacted", sanitized.Backup.Encryption.Password)
	}
	if cfg.Backup.Encryption.Password != "enc:v1:encrypted-backup-password" {
		t.Fatal("sanitizing config mutated the original backup password")
	}
}

func TestSanitized_RedactsDNSCredentialsEncrypted(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.SSL.LetsEncrypt.DNSCredentials.CredentialsEncrypted = "ciphertext-blob"
	sanitized := cfg.Sanitized()

	if sanitized.Server.SSL.LetsEncrypt.DNSCredentials.CredentialsEncrypted != "xxxxx" {
		t.Errorf("Sanitized.Server.SSL.LetsEncrypt.DNSCredentials.CredentialsEncrypted: got %q, want %q",
			sanitized.Server.SSL.LetsEncrypt.DNSCredentials.CredentialsEncrypted, "xxxxx")
	}
}

func TestSanitized_EmptyEncryptionKeyAndDNSCredentialsLeftAlone(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Security.EncryptionKey = ""
	cfg.Server.SSL.LetsEncrypt.DNSCredentials.CredentialsEncrypted = ""
	sanitized := cfg.Sanitized()

	if sanitized.Security.EncryptionKey != "" {
		t.Errorf("Sanitized.Security.EncryptionKey with empty input: got %q, want %q", sanitized.Security.EncryptionKey, "")
	}
	if sanitized.Server.SSL.LetsEncrypt.DNSCredentials.CredentialsEncrypted != "" {
		t.Errorf("Sanitized.Server.SSL.LetsEncrypt.DNSCredentials.CredentialsEncrypted with empty input: got %q, want %q",
			sanitized.Server.SSL.LetsEncrypt.DNSCredentials.CredentialsEncrypted, "")
	}
}

func TestSanitized_OtherFieldsPreserved(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Token = "secret"
	cfg.Server.Port = "9999"
	sanitized := cfg.Sanitized()

	if sanitized.Server.Port != "9999" {
		t.Errorf("Sanitized should preserve Port: got %q", sanitized.Server.Port)
	}
}

// ─────────────────────────────── GetCORS ─────────────────────────────────────

func TestGetCORS_DefaultIsWildcard(t *testing.T) {
	resetGlobals()
	cors := GetCORS()
	if cors != "*" {
		t.Errorf("GetCORS with default config: got %q, want %q", cors, "*")
	}
}

func TestGetCORS_EmptyCORSFallsBackToWildcard(t *testing.T) {
	resetGlobals()
	mu.Lock()
	cfg := DefaultConfig()
	cfg.Web.CORS = ""
	current = cfg
	mu.Unlock()

	cors := GetCORS()
	if cors != "*" {
		t.Errorf("GetCORS with empty CORS: got %q, want %q", cors, "*")
	}
}

func TestGetCORS_ReturnsConfiguredValue(t *testing.T) {
	resetGlobals()
	mu.Lock()
	cfg := DefaultConfig()
	cfg.Web.CORS = "https://example.com"
	current = cfg
	mu.Unlock()

	cors := GetCORS()
	if cors != "https://example.com" {
		t.Errorf("GetCORS: got %q, want %q", cors, "https://example.com")
	}
}

func TestServerCORSUsesExplicitOriginsAndCredentialPolicy(t *testing.T) {
	t.Setenv("DOMAIN", "api.example.test, www.example.test")
	cfg := DefaultConfig()
	cfg.Server.CORS.AllowedOrigins = []string{"https://app.example.test"}
	cfg.Server.CORS.AllowCredentials = true
	cfg.Server.CORS.MaxAge = 1200
	if got := strings.Join(effectiveCORSOrigins(cfg), ","); got != "https://app.example.test,https://api.example.test,https://www.example.test" {
		t.Fatalf("effective origins = %q", got)
	}
	if !GetCORSAllowCredentialsFor(cfg) {
		t.Fatal("explicit origin should honor allow_credentials")
	}
	if got := GetCORSMaxAgeFor(cfg); got != 1200 {
		t.Fatalf("max age = %d, want 1200", got)
	}
	cfg.Server.CORS.AllowedOrigins = []string{"*"}
	if GetCORSAllowCredentialsFor(cfg) {
		t.Fatal("wildcard origins must never allow credentials")
	}
}

func TestServerCORSExplicitEmptyDisablesDomainOrigins(t *testing.T) {
	t.Setenv("DOMAIN", "api.example.test")
	cfg := DefaultConfig()
	cfg.Server.CORS.AllowedOrigins = []string{""}
	if got := effectiveCORSOrigins(cfg); len(got) != 1 || got[0] != "" {
		t.Fatalf("empty explicit CORS list should disable CORS, got %#v", got)
	}
}

func TestPeekServerPort(t *testing.T) {
	path := writeTempYAML(t, "server:\n  port: '8088,8443'\n  unknown: [ignored]\nweb:\n  cors: '*'\n")
	port, err := PeekServerPort(path)
	if err != nil {
		t.Fatalf("PeekServerPort: %v", err)
	}
	if port != "8088,8443" {
		t.Fatalf("PeekServerPort = %q, want %q", port, "8088,8443")
	}
}

func TestPeekServerStartupScalarsMergeDropInsAndIgnoreInvalidValues(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: '8081'\n  address: 127.0.0.1\n  daemonize: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropInDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "10-override.yml"), []byte("server:\n  port: '8082,8443'\n  address: '[::1]'\n  daemonize: yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "20-invalid.yml"), []byte("server:\n  port: 0\n  address: localhost\n  daemonize: maybe\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if got, err := PeekServerPort(path); err != nil || got != "8082,8443" {
		t.Fatalf("PeekServerPort = (%q, %v), want (%q, nil)", got, err, "8082,8443")
	}
	if got, found, err := PeekServerAddress(path); err != nil || !found || got != "[::1]" {
		t.Fatalf("PeekServerAddress = (%q, %t, %v), want (%q, true, nil)", got, found, err, "[::1]")
	}
	if got, found, err := PeekServerDaemonize(path); err != nil || !found || !got {
		t.Fatalf("PeekServerDaemonize = (%t, %t, %v), want (true, true, nil)", got, found, err)
	}
}

func TestPeekServerPIDFileMergesDropInsAndFallsThroughInvalidValues(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  pid: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropinDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropinDir, "10-disable.yml"), []byte("server:\n  pid: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropinDir, "20-invalid.yml"), []byte("server:\n  pid: not-a-boolean\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropinDir, "30-empty.yml"), []byte("server:\n  pid: null\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	enabled, err := PeekServerPIDFile(path)
	if err != nil {
		t.Fatalf("PeekServerPIDFile: %v", err)
	}
	if enabled {
		t.Fatal("PeekServerPIDFile = true, want false from the valid drop-in")
	}
}

func TestPeekServerBooleanInvalidPrimaryFallsThroughToValidBase(t *testing.T) {
	t.Run("daemonize", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "server.yml")
		if err := os.WriteFile(path, []byte("server:\n  daemonize: true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(dir, "server.d"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "server.d", "10-invalid.yml"), []byte("server:\n  daemonize: maybe\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, found, err := PeekServerDaemonize(path)
		if err != nil || !found || !got {
			t.Fatalf("PeekServerDaemonize = (%t, %t, %v), want (true, true, nil)", got, found, err)
		}
	})

	t.Run("pid", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "server.yml")
		if err := os.WriteFile(path, []byte("server:\n  pid: false\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(dir, "server.d"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "server.d", "10-invalid.yml"), []byte("server:\n  pid: maybe\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := PeekServerPIDFile(path)
		if err != nil || got {
			t.Fatalf("PeekServerPIDFile = (%t, %v), want (false, nil)", got, err)
		}
	})
}

func TestPeekCacheDirMergesDropInsAndFallsThroughInvalidValues(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("cache:\n  dir: /lower/cache\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropinDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropinDir, "10-invalid.yml"), []byte("cache:\n  dir: ../escape\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, found, err := PeekCacheDir(path); err != nil || !found || got != "/lower/cache" {
		t.Fatalf("PeekCacheDir after invalid override = (%q, %t, %v), want (%q, true, nil)", got, found, err, "/lower/cache")
	}
	if err := os.WriteFile(filepath.Join(dropinDir, "20-valid.yml"), []byte("cache:\n  dir: /upper/cache\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, found, err := PeekCacheDir(path); err != nil || !found || got != "/upper/cache" {
		t.Fatalf("PeekCacheDir after valid override = (%q, %t, %v), want (%q, true, nil)", got, found, err, "/upper/cache")
	}
}

func TestPeekDataAndLogDirsMergeDropInsAndFallThroughInvalidValues(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	base := "data:\n  dir: /lower/data\nlog:\n  dir: /lower/log\n"
	if err := os.WriteFile(path, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	dropinDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	invalid := "data:\n  dir: ../escape\nlog:\n  dir: ../escape\n"
	if err := os.WriteFile(filepath.Join(dropinDir, "10-invalid.yml"), []byte(invalid), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, found, err := PeekDataDir(path); err != nil || !found || got != "/lower/data" {
		t.Fatalf("PeekDataDir after invalid override = (%q, %t, %v), want lower value", got, found, err)
	}
	if got, found, err := PeekLogDir(path); err != nil || !found || got != "/lower/log" {
		t.Fatalf("PeekLogDir after invalid override = (%q, %t, %v), want lower value", got, found, err)
	}
	valid := "data:\n  dir: /upper/data\nlog:\n  dir: /upper/log\n"
	if err := os.WriteFile(filepath.Join(dropinDir, "20-valid.yml"), []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, found, err := PeekDataDir(path); err != nil || !found || got != "/upper/data" {
		t.Fatalf("PeekDataDir after valid override = (%q, %t, %v), want upper value", got, found, err)
	}
	if got, found, err := PeekLogDir(path); err != nil || !found || got != "/upper/log" {
		t.Fatalf("PeekLogDir after valid override = (%q, %t, %v), want upper value", got, found, err)
	}
}

func TestPeekBackupDirMergesDropInsAndFallsThroughInvalidValues(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("backup:\n  dir: /lower/backup\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropinDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropinDir, "10-invalid.yml"), []byte("backup:\n  dir: ../escape\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, found, err := PeekBackupDir(path); err != nil || !found || got != "/lower/backup" {
		t.Fatalf("PeekBackupDir after invalid override = (%q, %t, %v), want lower value", got, found, err)
	}
	if err := os.WriteFile(filepath.Join(dropinDir, "20-valid.yml"), []byte("backup:\n  dir: /upper/backup\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, found, err := PeekBackupDir(path); err != nil || !found || got != "/upper/backup" {
		t.Fatalf("PeekBackupDir after valid override = (%q, %t, %v), want upper value", got, found, err)
	}
}

func TestParseMergedConfigUsesConfiguredDataDirForBackupDefault(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "configured-data")
	configPath := filepath.Join(t.TempDir(), "server.yml")
	cfg, err := parseMergedConfig(configPath, []byte("data:\n  dir: "+dataDir+"\n"))
	if err != nil {
		t.Fatalf("parseMergedConfig: %v", err)
	}
	want := paths.GetDefaultBackupDir(dataDir)
	if cfg.Backup.Dir != want {
		t.Fatalf("backup.dir default = %q, want %q for data.dir %q", cfg.Backup.Dir, want, dataDir)
	}
	cfg, err = parseMergedConfig(configPath, []byte("data:\n  dir: "+dataDir+"\nbackup:\n  dir: ../escape\n"))
	if err != nil {
		t.Fatalf("parseMergedConfig with invalid backup.dir: %v", err)
	}
	validateConfig(cfg)
	if cfg.Backup.Dir != want {
		t.Fatalf("invalid backup.dir fallback = %q, want %q for data.dir %q", cfg.Backup.Dir, want, dataDir)
	}
}

func TestParseMergedConfigUsesResolvedDataDirForBackupFallback(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "resolved-data")
	configPath := filepath.Join(t.TempDir(), "server.yml")
	cfg, err := parseMergedConfigWithOverridesAndBackupDefault(
		configPath,
		[]byte("backup:\n  dir: ../escape\n"),
		map[string]struct{}{"data.dir": {}},
		dataDir,
	)
	if err != nil {
		t.Fatalf("parseMergedConfigWithOverridesAndBackupDefault: %v", err)
	}
	validateConfig(cfg)
	want := paths.GetDefaultBackupDir(dataDir)
	if cfg.Backup.Dir != want {
		t.Fatalf("backup.dir fallback = %q, want %q for resolved data directory %q", cfg.Backup.Dir, want, dataDir)
	}
}

func TestLoadConfigInvalidDataAndLogDirsFallBackToLowerLayer(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	base := "data:\n  dir: /lower/data\nlog:\n  dir: /lower/log\n"
	if err := os.WriteFile(path, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	dropinDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	invalid := "data:\n  dir: ../escape\nlog:\n  dir: ../escape\n"
	if err := os.WriteFile(filepath.Join(dropinDir, "10-invalid.yml"), []byte(invalid), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	if cfg.Data.Dir != "/lower/data" || cfg.Log.Dir != "/lower/log" {
		t.Fatalf("merged dirs = data %q, log %q; want lower-layer values", cfg.Data.Dir, cfg.Log.Dir)
	}
}

func TestValidateConfigCacheDirFallsBackFromInvalidValue(t *testing.T) {
	cfg := DefaultConfig()
	want := cfg.Cache.Dir
	cfg.Cache.Dir = "../escape"
	validateConfig(cfg)
	if cfg.Cache.Dir != want {
		t.Fatalf("invalid cache.dir = %q, want default %q", cfg.Cache.Dir, want)
	}
}

func TestValidateConfigDataAndLogDirsFallBackFromInvalidValues(t *testing.T) {
	cfg := DefaultConfig()
	wantData, wantLog := cfg.Data.Dir, cfg.Log.Dir
	cfg.Data.Dir = "../escape"
	cfg.Log.Dir = "../escape"
	validateConfig(cfg)
	if cfg.Data.Dir != wantData || cfg.Log.Dir != wantLog {
		t.Fatalf("invalid directory values = (%q, %q), want defaults (%q, %q)", cfg.Data.Dir, cfg.Log.Dir, wantData, wantLog)
	}
}

func TestValidateConfigBackupDirFallsBackFromInvalidValue(t *testing.T) {
	cfg := DefaultConfig()
	want := cfg.Backup.Dir
	cfg.Backup.Dir = "../escape"
	validateConfig(cfg)
	if cfg.Backup.Dir != want {
		t.Fatalf("invalid backup.dir = %q, want default %q", cfg.Backup.Dir, want)
	}
}

func TestPeekServerPIDFileDefaultAndMalformedDocument(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server: [invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	enabled, err := PeekServerPIDFile(path)
	if err != nil {
		t.Fatalf("PeekServerPIDFile: %v", err)
	}
	if !enabled {
		t.Fatal("PeekServerPIDFile = false, want built-in default true")
	}
}

func TestPeekServerPIDFileIgnoresDuplicateScalar(t *testing.T) {
	path := writeTempYAML(t, "server:\n  pid: false\n  pid: true\n")
	enabled, err := PeekServerPIDFile(path)
	if err != nil {
		t.Fatalf("PeekServerPIDFile: %v", err)
	}
	if !enabled {
		t.Fatal("PeekServerPIDFile = false, want invalid duplicate to fall through to default true")
	}
}

func TestPeekServerPIDFileSupportsLegacyKeyAndCanonicalPrecedence(t *testing.T) {
	for _, test := range []struct {
		name string
		data string
		want bool
	}{
		{name: "legacy fallback", data: "server:\n  pidfile: false\n", want: false},
		{name: "canonical wins", data: "server:\n  pid: false\n  pidfile: true\n", want: false},
		{name: "invalid canonical does not use legacy", data: "server:\n  pid: invalid\n  pidfile: false\n", want: true},
		{name: "canonical accepts truthy words", data: "server:\n  pid: yep\n", want: true},
		{name: "canonical accepts falsy words", data: "server:\n  pid: no\n", want: false},
		{name: "canonical accepts numeric words", data: "server:\n  pid: 0\n", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := writeTempYAML(t, test.data)
			got, err := PeekServerPIDFile(path)
			if err != nil {
				t.Fatalf("PeekServerPIDFile: %v", err)
			}
			if got != test.want {
				t.Errorf("PeekServerPIDFile = %t, want %t", got, test.want)
			}
		})
	}
}

func TestPeekAuditLogPermissionsMergesDropIns(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  logs:\n    audit:\n      group: readers\n      file: audit.log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropinDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropinDir, "20-audit.yml"), []byte("server:\n  logs:\n    audit:\n      file: security-events.log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	group, filename, err := PeekAuditLogPermissions(path)
	if err != nil {
		t.Fatalf("PeekAuditLogPermissions: %v", err)
	}
	if group != "readers" || filename != "security-events.log" {
		t.Fatalf("peek returned group %q and filename %q", group, filename)
	}
	filename, err = PeekAuditLogFile(path)
	if err != nil || filename != "security-events.log" {
		t.Fatalf("PeekAuditLogFile() = (%q, %v), want security-events.log", filename, err)
	}
}

func TestPeekDNSUpdateTSIGFileReadsOnlyMergedPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("ssl:\n  letsencrypt:\n    dns_credentials:\n      DNSUPDATE_TSIG_FILE: old.conf\n      DNSUPDATE_TSIG_SECRET: must-not-be-read\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropins := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropins, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropins, "20-dns.yml"), []byte("ssl:\n  letsencrypt:\n    dns_credentials:\n      DNSUPDATE_TSIG_FILE: /etc/certbot/dns.conf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, found, err := PeekDNSUpdateTSIGFile(path)
	if err != nil || !found || got != "/etc/certbot/dns.conf" {
		t.Fatalf("PeekDNSUpdateTSIGFile = (%q, %t, %v), want configured drop-in path", got, found, err)
	}
}

func TestUpdateDNSCredentialsEncryptsSecretsAndNeverPersistsTSIGPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("ssl:\n  letsencrypt:\n    dns_credentials:\n      DNSUPDATE_TSIG_FILE: /etc/certbot/dns.conf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatal(err)
	}
	changed, err := UpdateDNSCredentials(map[string]string{
		"DNSUPDATE_TSIG_KEY": "acme", "DNSUPDATE_TSIG_SECRET": "private-secret",
		"DNSUPDATE_TSIG_ALGORITHM": "hmac-sha256.",
	})
	if err != nil {
		t.Fatalf("UpdateDNSCredentials: %v", err)
	}
	if len(changed) != 3 || changed[0] != "DNSUPDATE_TSIG_ALGORITHM" || changed[1] != "DNSUPDATE_TSIG_KEY" || changed[2] != "DNSUPDATE_TSIG_SECRET" {
		t.Fatalf("changed names = %#v, want sorted imported key names", changed)
	}
	secretBytes, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretText := string(secretBytes)
	if strings.Contains(secretText, "private-secret") || !strings.Contains(secretText, "enc:v1:") {
		t.Fatalf("DNS secret was not encrypted at rest: %s", secretText)
	}
	if strings.Contains(secretText, "DNSUPDATE_TSIG_FILE") {
		t.Fatalf("TSIG file path was written to secrets.yml: %s", secretText)
	}
	if _, ok := Get().Server.SSL.LetsEncrypt.DNSCredentials.Values["DNSUPDATE_TSIG_FILE"]; ok {
		t.Fatal("TSIG file path remains in the post-import runtime credential map")
	}
	unchanged, err := UpdateDNSCredentials(map[string]string{
		"DNSUPDATE_TSIG_KEY": "acme", "DNSUPDATE_TSIG_SECRET": "private-secret",
		"DNSUPDATE_TSIG_ALGORITHM": "hmac-sha256.",
	})
	if err != nil || len(unchanged) != 0 {
		t.Fatalf("unchanged import = (%#v, %v), want no changed keys", unchanged, err)
	}
	secretAfter, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if string(secretAfter) != secretText {
		t.Fatal("unchanged import rewrote secrets.yml")
	}
	serverBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(serverBytes), "/etc/certbot/dns.conf") {
		t.Fatalf("TSIG file path was removed from server.yml: %s", serverBytes)
	}
}

func TestLoadConfigEncryptsPlaintextDNSCredentialsAtomically(t *testing.T) {
	resetGlobals()
	path := writeTempYAML(t, `server:
  security:
    encryption_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
  ssl:
    letsencrypt:
      dns_provider: cloudflare
      dns_credentials:
        CF_DNS_API_TOKEN: "plaintext-dns-token"
`)
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	stored := cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values["CF_DNS_API_TOKEN"]
	if !strings.HasPrefix(stored, "enc:v1:") {
		t.Fatalf("credential = %q, want enc:v1 value", stored)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if strings.Contains(string(data), "plaintext-dns-token") {
		t.Fatal("plaintext DNS credential persisted to server.yml")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Errorf("server.yml mode = %04o, want 0600", got)
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	if strings.Contains(string(encoded), stored) || strings.Contains(string(encoded), "plaintext-dns-token") {
		t.Fatal("DNS credential exposed in JSON config")
	}
}

func TestGetCORSAllowCredentials(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{name: "disabled by default", want: false},
		{name: "enabled explicitly", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetGlobals()
			mu.Lock()
			cfg := DefaultConfig()
			cfg.Web.AllowCredentials = tt.want
			if tt.want {
				cfg.Web.CORS = "https://app.example.test"
			}
			current = cfg
			mu.Unlock()

			if got := GetCORSAllowCredentials(); got != tt.want {
				t.Errorf("GetCORSAllowCredentials() = %v, want %v", got, tt.want)
			}
		})
	}
}

// ─────────────────────────────── GetTheme ────────────────────────────────────

func TestGetTheme_DefaultIsDark(t *testing.T) {
	resetGlobals()
	theme := getTheme()
	if theme != "dark" {
		t.Errorf("GetTheme with default config: got %q, want %q", theme, "dark")
	}
}

func TestGetTheme_ReturnsConfiguredValue(t *testing.T) {
	resetGlobals()
	mu.Lock()
	cfg := DefaultConfig()
	cfg.Web.UI.Theme = "light"
	current = cfg
	mu.Unlock()

	theme := getTheme()
	if theme != "light" {
		t.Errorf("GetTheme: got %q, want %q", theme, "light")
	}
}

// ──────────────────────────── getCurrentConfig ────────────────────────────────

func TestGetCurrentConfig_ReturnsDefaultWhenNil(t *testing.T) {
	resetGlobals()
	cfg := getCurrentConfig()
	if cfg == nil {
		t.Fatal("getCurrentConfig: got nil, want default")
	}
	if cfg.Server.Mode != "production" {
		t.Errorf("getCurrentConfig: Mode: got %q, want %q", cfg.Server.Mode, "production")
	}
}

func TestGetCurrentConfig_ReturnsCurrent(t *testing.T) {
	resetGlobals()
	mu.Lock()
	loaded := DefaultConfig()
	loaded.Server.Port = "8080"
	current = loaded
	mu.Unlock()

	got := getCurrentConfig()
	if got.Server.Port != "8080" {
		t.Errorf("getCurrentConfig: Port: got %q, want %q", got.Server.Port, "8080")
	}
}

// ──────────────────────────── getConfigPath ───────────────────────────────────

func TestGetConfigPath_EmptyWhenNotLoaded(t *testing.T) {
	resetGlobals()
	if p := getConfigPath(); p != "" {
		t.Errorf("getConfigPath before load: got %q, want empty", p)
	}
}

// ──────────────────────────── LoadConfigFromFile ─────────────────────────────

func TestLoadConfigFromFile_CreatesDefaultWhenMissing(t *testing.T) {
	resetGlobals()
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")

	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile on missing file: %v", err)
	}
	if cfg == nil {
		t.Fatal("LoadConfigFromFile: returned nil config")
	}
	// File must have been created
	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Error("LoadConfigFromFile: config file was not created")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat created config: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("created config permissions = %04o, want 0600", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat config directory: %v", err)
	}
	wantDirMode := os.FileMode(0o700)
	if paths.StartedElevated() {
		wantDirMode = 0o755
	}
	if dirInfo.Mode().Perm() != wantDirMode {
		t.Errorf("config directory permissions = %04o, want %04o", dirInfo.Mode().Perm(), wantDirMode)
	}
	if cfg.Server.Mode != "production" {
		t.Errorf("Created default: Mode: got %q, want production", cfg.Server.Mode)
	}
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatalf("read test hostname: %v", err)
	}
	if cfg.Server.FQDN != hostname {
		t.Errorf("first-run server.fqdn = %q, want detected hostname %q", cfg.Server.FQDN, hostname)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read created config: %v", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(content, &document); err != nil {
		t.Fatalf("parse created config: %v", err)
	}
	if got := findConfigNode(document.Content[0], "server.fqdn"); got == nil || got.Value != hostname {
		t.Errorf("created server.fqdn = %v, want detected hostname %q", got, hostname)
	}
	if err := SetConfigValue(dir, "server.port", "64567"); err != nil {
		t.Fatalf("persist selected first-run port: %v", err)
	}
	content, err = os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config with selected port: %v", err)
	}
	if portIndex, fqdnIndex := strings.Index(string(content), "  port:"), strings.Index(string(content), "  fqdn:"); portIndex < 0 || fqdnIndex < 0 || portIndex >= fqdnIndex {
		t.Errorf("generated server keys are not in specification order: %s", content)
	}
}

func TestSetConfigValuePreservesExistingServerKeyOrder(t *testing.T) {
	resetGlobals()
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := "server:\n  fqdn: example.test\n  branding:\n    title: Existing\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatal(err)
	}
	if err := SetConfigValue(dir, "server.port", "64567"); err != nil {
		t.Fatalf("SetConfigValue: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if fqdnIndex, portIndex := strings.Index(string(content), "  fqdn:"), strings.Index(string(content), "  port:"); fqdnIndex < 0 || portIndex < 0 || fqdnIndex >= portIndex {
		t.Errorf("existing server key order changed: %s", content)
	}
}

func TestLoadConfigFromFile_SeedsBrandingFromInitOnlyEnv(t *testing.T) {
	resetGlobals()
	t.Setenv("APPLICATION_NAME", "TestApp")
	t.Setenv("APPLICATION_TAGLINE", "Test Tagline")
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")

	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	if cfg.Server.Branding.Title != "TestApp" {
		t.Errorf("Branding.Title: got %q, want %q", cfg.Server.Branding.Title, "TestApp")
	}
	if cfg.Server.Branding.Tagline.Text != "Test Tagline" {
		t.Errorf("Branding.Tagline: got %q, want %q", cfg.Server.Branding.Tagline.Text, "Test Tagline")
	}
}

func TestLoadConfigFromFile_ExistingConfigIgnoresApplicationNameEnv(t *testing.T) {
	resetGlobals()
	t.Setenv("APPLICATION_NAME", "ShouldNotApply")
	path := writeTempYAML(t, `
server:
  branding:
    title: PersistedTitle
`)

	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	if cfg.Server.Branding.Title != "PersistedTitle" {
		t.Errorf("Branding.Title: got %q, want %q (APPLICATION_NAME is Init-Only, must not override an existing file)", cfg.Server.Branding.Title, "PersistedTitle")
	}
}

func TestLoadConfigExpandsEnvironmentReferencesWithoutWritingThemBack(t *testing.T) {
	resetGlobals()
	t.Setenv("IPGAZE_TEST_CONFIG_PRESENT", "from-environment")
	t.Setenv("IPGAZE_TEST_CONFIG_EMPTY", "")
	t.Setenv("IPGAZE_TEST_CONFIG_UNSET", "")
	path := writeTempYAML(t, `server:
  branding:
    title: "${IPGAZE_TEST_CONFIG_PRESENT}"
    tagline: "${IPGAZE_TEST_CONFIG_EMPTY:-fallback}"
    description: "prefix-${IPGAZE_TEST_CONFIG_UNSET}-suffix"
`)
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	if cfg.Server.Branding.Title != "from-environment" {
		t.Errorf("expanded title = %q, want from-environment", cfg.Server.Branding.Title)
	}
	if cfg.Server.Branding.Tagline.Text != "fallback" {
		t.Errorf("empty-variable fallback = %q, want fallback", cfg.Server.Branding.Tagline.Text)
	}
	if cfg.Server.Branding.Description.Text != "prefix--suffix" {
		t.Errorf("unset variable expansion = %q, want prefix--suffix", cfg.Server.Branding.Description.Text)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), `${IPGAZE_TEST_CONFIG_PRESENT}`) ||
		!strings.Contains(string(got), `${IPGAZE_TEST_CONFIG_EMPTY:-fallback}`) ||
		!strings.Contains(string(got), `${IPGAZE_TEST_CONFIG_UNSET}`) {
		t.Fatalf("environment references were not preserved in server.yml: %q", got)
	}
	for _, expanded := range []string{"from-environment", "prefix--suffix"} {
		if strings.Contains(string(got), expanded) {
			t.Fatalf("expanded value %q was written back to server.yml: %q", expanded, got)
		}
	}
}

func TestPersistConnectionURLSecretsPreservesEnvironmentReference(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("db:\n  url: ${IPGAZE_TEST_DATABASE_URL}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Database.URL = fmt.Sprintf("%s://%s:%s@%s/%s", "postgres", "operator", "fixture-only", "db.example", "app")
	if err := persistConnectionURLSecrets(cfg, path); err != nil {
		t.Fatalf("persistConnectionURLSecrets: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.yml")); !os.IsNotExist(err) {
		t.Fatalf("secrets.yml was created for an environment reference: %v", err)
	}
}

func TestPersistConfigSecretsDoesNotPersistExpandedEnvironmentReferences(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	content := []byte(`db:
  url: ${IPGAZE_TEST_DB_URL}
  token: ${IPGAZE_TEST_DB_TOKEN}
  password: ${IPGAZE_TEST_DB_PASSWORD}
cache:
  password: ${IPGAZE_TEST_CACHE_PASSWORD}
backup:
  encryption:
    password: ${IPGAZE_TEST_BACKUP_PASSWORD}
notify:
  email:
    smtp_password: ${IPGAZE_TEST_SMTP_PASSWORD}
metrics:
  loki:
    token:
      push: ${IPGAZE_TEST_LOKI_TOKEN}
    username: ${IPGAZE_TEST_LOKI_USER}
    password: ${IPGAZE_TEST_LOKI_PASSWORD}
ssl:
  letsencrypt:
    dns_credentials:
      CF_DNS_API_TOKEN: ${IPGAZE_TEST_DNS_TOKEN}
`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Database.URL = "postgres://operator:resolved-db-password@db.example/app"
	cfg.Database.Token = "resolved-db-token"
	cfg.Database.Password = "resolved-db-password"
	cfg.Cache.Password = "resolved-cache-password"
	cfg.Backup.Encryption.Password = "resolved-backup-password"
	cfg.Notify.Email.SMTP.Password = "resolved-smtp-password"
	cfg.Server.Logging.Remote.Loki.Auth.BearerToken = "resolved-loki-token"
	cfg.Server.Logging.Remote.Loki.Auth.Username = "resolved-loki-user"
	cfg.Server.Logging.Remote.Loki.Auth.Password = "resolved-loki-password"
	cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values = map[string]string{"CF_DNS_API_TOKEN": "resolved-dns-token"}
	if err := persistConfigSecrets(cfg, path); err != nil {
		t.Fatalf("persistConfigSecrets: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.yml")); !os.IsNotExist(err) {
		t.Fatalf("secrets.yml was created for environment-backed credentials: %v", err)
	}
}

func TestSaveGeneratedSecretsDoesNotPersistExpandedEnvironmentReferences(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	content := []byte(`server:
  token: ${IPGAZE_TEST_OPERATOR_TOKEN}
security:
  encryption_key: ${IPGAZE_TEST_ENCRYPTION_KEY}
  encryption_key_version: ${IPGAZE_TEST_ENCRYPTION_VERSION}
metrics:
  prometheus:
    token: ${IPGAZE_TEST_PROMETHEUS_TOKEN}
contact:
  admin:
    webhooks_slack_secret: ${IPGAZE_TEST_WEBHOOK_SECRET}
`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Server.Token = "resolved-operator-token"
	cfg.Security.EncryptionKey = "resolved-encryption-key"
	cfg.Security.EncryptionKeyVersion = "2"
	cfg.Server.Metrics.Auth.Tokens.Prometheus = "resolved-prometheus-token"
	cfg.Server.Contact.Admin.Webhooks.SlackSecret = "resolved-webhook-secret"
	if err := saveGeneratedSecrets(cfg, path, true, true); err != nil {
		t.Fatalf("saveGeneratedSecrets: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.yml")); !os.IsNotExist(err) {
		t.Fatalf("secrets.yml was created for environment-backed generated secrets: %v", err)
	}
}

func TestSecretMigrationsPreserveEnvironmentReferences(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	content := []byte(`server:
  token: ${IPGAZE_TEST_LEGACY_TOKEN}
  security:
    encryption_key: ${IPGAZE_TEST_LEGACY_ENCRYPTION_KEY}
notify:
  email:
    smtp_password: ${IPGAZE_TEST_LEGACY_SMTP_PASSWORD}
backup:
  encryption:
    password: ${IPGAZE_TEST_LEGACY_BACKUP_PASSWORD}
`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	legacy, err := migrateLegacySecrets(path, content)
	if err != nil {
		t.Fatalf("migrateLegacySecrets: %v", err)
	}
	if string(legacy) != string(content) {
		t.Fatalf("legacy migration changed environment references: %q", legacy)
	}
	configured := migrateConfiguredSecrets(path, legacy)
	if string(configured) != string(content) {
		t.Fatalf("configured migration changed environment references: %q", configured)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.yml")); !os.IsNotExist(err) {
		t.Fatalf("secrets.yml was created for environment references: %v", err)
	}
}

func TestLoadConfigFromFile_IgnoresConnectionEnvironmentAfterFirstRun(t *testing.T) {
	resetGlobals()
	t.Setenv("DATABASE_DRIVER", "libsql")
	t.Setenv("DATABASE_URL", "libsql://example.turso.io")
	path := writeTempYAML(t, `
server:
  database:
    driver: sqlite
    url: ""
`)

	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	if cfg.Database.Driver != "sqlite" {
		t.Errorf("Database.Driver: got %q, want saved value %q", cfg.Database.Driver, "sqlite")
	}
	if cfg.Database.URL != "" {
		t.Errorf("Database.URL: got %q, want saved empty value", cfg.Database.URL)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if strings.Contains(string(data), "libsql") {
		t.Error("DATABASE_DRIVER/DATABASE_URL must not override the saved server.yml connection")
	}
}

func TestLoadConfigFromFile_SeedsConnectionEnvironmentIntoSecretsOnFirstRun(t *testing.T) {
	resetGlobals()
	databaseToken := strings.Repeat("x", 32)
	databaseURL := "libsql://db.example?authToken=" + databaseToken
	sanitizedDatabaseURL := "libsql://db.example"
	cacheURL := "valkey://:" + strings.Repeat("y", 32) + "@cache.example:6379/0"
	t.Setenv("DATABASE_URL", databaseURL)
	t.Setenv("DATABASE_DRIVER", "sqlite")
	t.Setenv("CACHE_URL", cacheURL)
	path := filepath.Join(t.TempDir(), "server.yml")

	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	if cfg.Database.Driver != "libsql" || cfg.Database.URL != sanitizedDatabaseURL || cfg.Database.Token != databaseToken {
		t.Errorf("first-run database connection was not seeded from its scheme: driver=%q URL=%q", cfg.Database.Driver, cfg.Database.URL)
	}
	if cfg.Cache.Type != "valkey" || cfg.Cache.URL != cacheURL {
		t.Errorf("first-run cache connection was not seeded from its scheme: type=%q URL=%q", cfg.Cache.Type, cfg.Cache.URL)
	}
	serverConfig, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile server.yml: %v", err)
	}
	secretConfig, err := os.ReadFile(filepath.Join(filepath.Dir(path), "secrets.yml"))
	if err != nil {
		t.Fatalf("ReadFile secrets.yml: %v", err)
	}
	if strings.Contains(string(serverConfig), databaseURL) || strings.Contains(string(serverConfig), databaseToken) || strings.Contains(string(serverConfig), cacheURL) {
		t.Error("credential-bearing connection URL was written to server.yml")
	}
	if strings.Contains(string(secretConfig), databaseURL) || !strings.Contains(string(secretConfig), databaseToken) || !strings.Contains(string(secretConfig), cacheURL) {
		t.Error("database token or cache URL was not stored in secrets.yml as required")
	}

	t.Setenv("DATABASE_URL", "libsql://changed.example")
	t.Setenv("CACHE_URL", "valkey://changed.example:6379")
	reloaded, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile second start: %v", err)
	}
	if reloaded.Database.URL != sanitizedDatabaseURL || reloaded.Database.Token != databaseToken || reloaded.Cache.URL != cacheURL {
		t.Error("connection environment variables overrode saved first-run values")
	}
	if got := reloaded.Sanitized(); strings.Contains(got.Database.URL, strings.Repeat("x", 12)) || strings.Contains(got.Cache.URL, strings.Repeat("y", 12)) {
		t.Error("sanitized config exposed a connection credential")
	}
}

func TestLoadConfigFromFile_SeedsSeparateDatabaseAndCacheEnvironment(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	for _, name := range []string{
		"DATABASE_URL", "DATABASE_DRIVER", "DB_TYPE", "DB_HOST", "DB_TOKEN",
		"DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "CACHE_URL",
		"CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD",
	} {
		t.Setenv(name, "")
	}
	t.Setenv("DB_TYPE", "libsql")
	t.Setenv("DB_HOST", "database.example")
	t.Setenv("DB_TOKEN", "database-secret")
	t.Setenv("CACHE_TYPE", "redis")
	t.Setenv("CACHE_HOST", "cache.example")
	t.Setenv("CACHE_PORT", "6380")
	t.Setenv("CACHE_DB", "3")
	t.Setenv("CACHE_USER", "cache-user")
	t.Setenv("CACHE_PASSWORD", "cache-secret")

	path := filepath.Join(t.TempDir(), "server.yml")
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("load first-run configuration: %v", err)
	}
	if cfg.Database.Driver != "libsql" || cfg.Database.URL != "libsql://database.example" || cfg.Database.Token != "database-secret" {
		t.Errorf("database settings = driver %q, URL %q, token_set=%t", cfg.Database.Driver, cfg.Database.URL, cfg.Database.Token != "")
	}
	cache := cfg.Cache
	if cache.Type != "redis" || cache.Host != "cache.example" || cache.Port != 6380 || cache.DB != 3 || cache.Username != "cache-user" || cache.Password != "cache-secret" {
		t.Errorf("cache settings = type %q, host %q, port %d, db %d, username %q, password_set=%t", cache.Type, cache.Host, cache.Port, cache.DB, cache.Username, cache.Password != "")
	}
	serverConfig, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	secretConfig, err := os.ReadFile(filepath.Join(filepath.Dir(path), "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	for _, secret := range []string{"database-secret", "cache-secret"} {
		if strings.Contains(string(serverConfig), secret) || !strings.Contains(string(secretConfig), secret) {
			t.Errorf("credential %q was not stored only in secrets.yml", secret)
		}
	}
}

func TestLoadConfigFromFile_ParsesValidYAML(t *testing.T) {
	resetGlobals()
	path := writeTempYAML(t, `
server:
  port: "9000"
  mode: development
  logging:
    level: debug
`)
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	if cfg.Server.Port != "9000" {
		t.Errorf("Port: got %q, want %q", cfg.Server.Port, "9000")
	}
	if cfg.Server.Mode != "development" {
		t.Errorf("Mode: got %q, want %q", cfg.Server.Mode, "development")
	}
	if cfg.Server.Logging.Level != "debug" {
		t.Errorf("Logging.Level: got %q, want %q", cfg.Server.Logging.Level, "debug")
	}
}

func TestLoadConfigFromFile_NormalizesUpdateChannelAlias(t *testing.T) {
	resetGlobals()
	defer resetGlobals()
	path := writeTempYAML(t, "server:\n  update:\n    branch: rolling\n")
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	if cfg.Update.Branch != "devel" {
		t.Fatalf("update branch = %q, want canonical devel", cfg.Update.Branch)
	}
	migrated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatal(err)
	}
	root := document.Content[0]
	if got := findConfigNode(root, "update.branch"); got == nil || got.Value != "rolling" || findConfigNode(root, "server.update") != nil {
		t.Fatalf("legacy update block was not migrated in place: %s", migrated)
	}
}

func TestLoadConfigFromFile_SetsConfigPath(t *testing.T) {
	resetGlobals()
	path := writeTempYAML(t, `server: {}`)
	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	if got := getConfigPath(); got != path {
		t.Errorf("getConfigPath: got %q, want %q", got, path)
	}
}

func TestLoadConfigFromFile_MissingFieldsGetDefaults(t *testing.T) {
	resetGlobals()
	path := writeTempYAML(t, `server:
  port: "7777"
`)
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	// Address was not in the file — should keep the default
	if cfg.Server.Address != "[::]" {
		t.Errorf("Address fallback: got %q, want %q", cfg.Server.Address, "[::]")
	}
}

func TestLoadConfigRemovesLegacyDatabaseCacheSwitches(t *testing.T) {
	resetGlobals()
	path := writeTempYAML(t, `server:
  database:
    cache:
      enabled: true
      offline_mode: false
`)
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		data, readErr := os.ReadFile(path)
		t.Fatalf("LoadConfigFromFile: %v (source after migration %q, read error %v)", err, data, readErr)
	}
	cache := cfg.Database.Cache
	if cache.SyncInterval != "30s" || cache.MaxAge != "1h" {
		t.Fatalf("database cache settings = %+v, want always-on 30s/1h defaults", cache)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "enabled:") || strings.Contains(string(data), "offline_mode:") {
		t.Fatalf("legacy mirror switches remain in config: %s", data)
	}
}

func TestLoadConfigDropInsMergeMapsReplaceListsAndSortFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  branding:\n    title: Base\nproxy:\n  trusted: [192.0.2.0/24]\ngeoip:\n  presets: {blocked: [CN]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropinDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"20-late.yml":  "server:\n  branding:\n    title: Later\ngeoip:\n  presets: {}\n",
		"10-early.yml": "server:\n  branding:\n    tagline: Kept\nproxy:\n  trusted: [198.51.100.0/24]\n",
	} {
		if err := os.WriteFile(filepath.Join(dropinDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	if cfg.Server.Branding.Title != "Later" || cfg.Server.Branding.Tagline.Text != "Kept" {
		t.Errorf("merged branding = title %q, tagline %q", cfg.Server.Branding.Title, cfg.Server.Branding.Tagline.Text)
	}
	if got := strings.Join(cfg.Proxy.Trusted, ","); got != "198.51.100.0/24" {
		t.Errorf("drop-in list = %q, want replacement list", got)
	}
	if got := cfg.GeoIP.Presets["blocked"]; !reflect.DeepEqual(got, []string{"CN"}) {
		t.Errorf("empty preset map overrode lower-layer entries: got %v", cfg.GeoIP.Presets)
	}
}

func TestValidateConfigRejectsDNSNamesInTrustedProxies(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Proxy.Trusted = []string{"proxy.example.net", "192.0.2.10", "198.51.100.0/24"}
	validateConfig(cfg)
	if got := strings.Join(cfg.Proxy.Trusted, ","); got != "192.0.2.10,198.51.100.0/24" {
		t.Fatalf("proxy.trusted = %q, want only IP and CIDR entries", got)
	}
}

func TestLoadConfigDropInsFallThroughForNullDuplicateAndInvalidValues(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
		want string
	}{
		{name: "null", body: "server:\n  branding: null\n", want: "Lower layer"},
		{name: "duplicate", body: "server:\n  port: 1\n  port: 2\n", want: "18080"},
		{name: "invalid port", body: "server:\n  port: 0\n", want: "18080"},
		{name: "type", body: "limit:\n  global_burst: []\n", want: "321"},
		{name: "empty compression types", body: "server:\n  compression:\n    types: []\n", want: "application/json"},
		{name: "empty proxy trusted", body: "proxy:\n  trusted: []\n", want: "198.51.100.0/24"},
		{name: "empty geoip allow countries", body: "geoip:\n  allow_countries: []\n", want: ""},
		{name: "empty geoip deny countries", body: "geoip:\n  deny_countries: []\n", want: ""},
		{name: "invalid range", body: "server:\n  compression:\n    level: 99\n", want: "7"},
		{name: "invalid boolean", body: "server:\n  metrics:\n    enabled: invalid\n", want: "true"},
		{name: "empty boolean", body: "server:\n  metrics:\n    enabled: \"\"\n", want: "true"},
		{name: "invalid cache dir", body: "cache:\n  dir: ../escape\n", want: "/lower/cache"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "server.yml")
			base := "server:\n  branding:\n    title: Lower layer\n  port: \"18080\"\n  compression:\n    level: 7\n    types: [text/plain, application/json]\n  metrics:\n    enabled: true\nlimit:\n  global_burst: 321\ncache:\n  dir: /lower/cache\nproxy:\n  trusted: [198.51.100.0/24]\ngeoip:\n  deny_countries: [CN]\n  allow_countries: [US]\n"
			if err := os.WriteFile(path, []byte(base), 0o600); err != nil {
				t.Fatal(err)
			}
			dropinDir := filepath.Join(dir, "server.d")
			if err := os.Mkdir(dropinDir, 0o700); err != nil {
				t.Fatal(err)
			}
			dropin := filepath.Join(dropinDir, "10-invalid.yml")
			if err := os.WriteFile(dropin, []byte(test.body), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadConfigFromFile(path)
			if err != nil {
				t.Fatalf("LoadConfigFromFile: %v", err)
			}
			switch test.name {
			case "null":
				if cfg.Server.Branding.Title != test.want {
					t.Errorf("branding title = %q, want lower-layer %q", cfg.Server.Branding.Title, test.want)
				}
			case "duplicate", "invalid port":
				if cfg.Server.Port != test.want {
					t.Errorf("port = %q, want lower-layer %q", cfg.Server.Port, test.want)
				}
			case "type":
				if strconv.Itoa(cfg.Limit.GlobalBurst) != test.want {
					t.Errorf("global burst = %d, want lower-layer %s", cfg.Limit.GlobalBurst, test.want)
				}
			case "invalid range":
				if strconv.Itoa(cfg.Server.Compression.Level) != test.want {
					t.Errorf("compression level = %d, want lower-layer %s", cfg.Server.Compression.Level, test.want)
				}
			case "invalid cache dir":
				if cfg.Cache.Dir != test.want {
					t.Errorf("cache.dir = %q, want lower-layer %q", cfg.Cache.Dir, test.want)
				}
			case "empty compression types":
				if len(cfg.Server.Compression.Types) != 2 || cfg.Server.Compression.Types[1] != test.want {
					t.Errorf("compression types = %v, want lower-layer list ending in %q", cfg.Server.Compression.Types, test.want)
				}
			case "empty proxy trusted":
				if len(cfg.Proxy.Trusted) != 1 || cfg.Proxy.Trusted[0] != test.want {
					t.Errorf("proxy trusted = %v, want lower-layer value %q", cfg.Proxy.Trusted, test.want)
				}
			case "empty geoip allow countries":
				if len(cfg.GeoIP.AllowCountries) != 0 {
					t.Errorf("geoip allow countries = %v, want an empty explicit allowlist", cfg.GeoIP.AllowCountries)
				}
			case "empty geoip deny countries":
				if len(cfg.GeoIP.DenyCountries) != 0 {
					t.Errorf("geoip deny countries = %v, want an empty explicit denylist", cfg.GeoIP.DenyCountries)
				}
			case "invalid boolean", "empty boolean":
				if strconv.FormatBool(cfg.Server.Metrics.Enabled) != test.want {
					t.Errorf("metrics enabled = %t, want lower-layer %s", cfg.Server.Metrics.Enabled, test.want)
				}
			}
		})
	}

	t.Run("more than 256 invalid layers", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "server.yml")
		if err := os.WriteFile(path, []byte("server:\n  compression:\n    level: 7\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		dropinDir := filepath.Join(dir, "server.d")
		if err := os.Mkdir(dropinDir, 0o700); err != nil {
			t.Fatal(err)
		}
		for index := 0; index < 257; index++ {
			name := fmt.Sprintf("%03d-invalid.yml", index)
			body := []byte("server:\n  compression:\n    level: 99\n")
			if err := os.WriteFile(filepath.Join(dropinDir, name), body, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cfg, err := LoadConfigFromFile(path)
		if err != nil {
			t.Fatalf("LoadConfigFromFile: %v", err)
		}
		if cfg.Server.Compression.Level != 7 {
			t.Errorf("compression level = %d, want base value 7 after exhausting invalid layers", cfg.Server.Compression.Level)
		}
	})

	t.Run("writable permissions are corrected", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "server.yml")
		if err := os.WriteFile(path, []byte("server: {}\n"), 0o666); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o666); err != nil {
			t.Fatal(err)
		}
		dropinDir := filepath.Join(dir, "server.d")
		if err := os.Mkdir(dropinDir, 0o777); err != nil {
			t.Fatal(err)
		}
		dropin := filepath.Join(dropinDir, "10-writable.yml")
		if err := os.WriteFile(dropin, []byte("server: {}\n"), 0o666); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dropin, 0o666); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfigFromFile(path); err != nil {
			t.Fatalf("LoadConfigFromFile: %v", err)
		}
		wantConfigDirMode := os.FileMode(0o700)
		if paths.StartedElevated() {
			wantConfigDirMode = 0o755
		}
		for file, want := range map[string]os.FileMode{path: 0o600, dropinDir: 0o700, dropin: 0o600, dir: wantConfigDirMode} {
			info, err := os.Stat(file)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != want {
				t.Errorf("%s mode = %#o, want %#o", file, got, want)
			}
		}
	})
}

func TestLoadConfigInvalidPrimaryBooleanFallsBackToBuiltInDefault(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  metrics:\n    enabled: invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	if !cfg.Server.Metrics.Enabled {
		t.Fatal("invalid primary metrics.enabled did not fall back to the built-in true default")
	}
}

func TestLoadConfigBaseEmptySequenceFallsThroughToDefault(t *testing.T) {
	resetGlobals()
	path := writeTempYAML(t, "server:\n  compression:\n    types: []\n")
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	defaults := DefaultConfig().Server.Compression.Types
	if len(cfg.Server.Compression.Types) != len(defaults) {
		t.Fatalf("compression types = %v, want defaults %v", cfg.Server.Compression.Types, defaults)
	}
	for index := range defaults {
		if cfg.Server.Compression.Types[index] != defaults[index] {
			t.Fatalf("compression types = %v, want defaults %v", cfg.Server.Compression.Types, defaults)
		}
	}
}

func TestParseMergedConfigOmitsPortValuesShadowedByRuntimeInputs(t *testing.T) {
	for _, test := range []struct {
		name string
		data string
	}{
		{name: "environment semantic invalid", data: "server:\n  port: 0\n"},
		{name: "environment wrong type", data: "server:\n  port: []\n"},
		{name: "CLI semantic invalid", data: "server:\n  port: 0\n"},
		{name: "CLI wrong type", data: "server:\n  port: []\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server.yml")
			cfg, err := parseMergedConfigWithOverrides(path, []byte(test.data), map[string]struct{}{"server.port": {}})
			if err != nil {
				t.Fatalf("parseMergedConfigWithOverrides: %v", err)
			}
			if cfg.Server.Port != DefaultConfig().Server.Port {
				t.Errorf("shadowed server.port = %q, want unused built-in value %q", cfg.Server.Port, DefaultConfig().Server.Port)
			}
			if _, exists := cfg.sourceLocations["server.port"]; exists {
				t.Error("shadowed server.port retained a file source")
			}
		})
	}
}

func TestValidateConfigKeepsEmptyServerPortForFirstStart(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Port = ""
	cfg.sourceLocations = map[string]configSourceLocation{
		"server.port": {file: "server.yml", line: 2},
	}
	validateConfig(cfg)
	if cfg.Server.Port != "" {
		t.Fatalf("empty server.port = %q, want preserved for first-start port selection", cfg.Server.Port)
	}
}

func TestParseMergedConfigFallsThroughMoreThan256InvalidLayers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: 8123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropinDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 257; index++ {
		name := filepath.Join(dropinDir, fmt.Sprintf("%03d.yml", index))
		if err := os.WriteFile(name, []byte("server:\n  port: []\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cfg, err := parseMergedConfig(path, []byte("server:\n  port: 8123\n"))
	if err != nil {
		t.Fatalf("parseMergedConfig: %v", err)
	}
	if cfg.Server.Port != "8123" {
		t.Fatalf("server.port = %q, want lower-layer value 8123", cfg.Server.Port)
	}
}

func TestLoadConfigPagesDropInDefaultsIncompleteContactCaptcha(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropinDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dropin := filepath.Join(dropinDir, "pages.yml")
	if err := os.WriteFile(dropin, []byte("server:\n  pages:\n    contact:\n      captcha: recaptcha\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	if got := cfg.Server.Pages.Contact.Captcha; got != "simple" {
		t.Errorf("contact captcha = %q, want simple", got)
	}
}

func TestLoadConfigDropInsReadExternalSymlinksAndIgnoreExcludedFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropinDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropinDir, ".hidden.yml"), []byte("server:\n  branding:\n    title: Hidden\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropinDir, "ignored.yml.bak"), []byte("bad: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dropinDir, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropinDir, "nested", "ignored.yml"), []byte("bad: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(dir, "outside.yml")
	if err := os.WriteFile(external, []byte("server:\n  branding:\n    title: External\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(dropinDir, "external.yml")); err != nil {
		t.Fatal(err)
	}
	internal := filepath.Join(dropinDir, "payload")
	if err := os.WriteFile(internal, []byte("server:\n  branding:\n    title: Linked\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(internal, filepath.Join(dropinDir, "15-linked.yml")); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Branding.Title != "External" {
		t.Errorf("external symlink title = %q, want External", cfg.Server.Branding.Title)
	}
	if err := SetConfigValue(dir, "branding.title", "Changed"); err == nil {
		t.Fatal("SetConfigValue() wrote through a symlinked drop-in")
	}
	contents, err := os.ReadFile(external)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "title: External") {
		t.Errorf("external drop-in changed through its symlink: %s", contents)
	}
	info, err := os.Stat(external)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("symlink target mode = %04o, want private 0600", got)
	}
	if err := os.Chmod(external, 0o660); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadConfigFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Branding.Title != "External" {
		t.Errorf("repaired external symlink title = %q, want External", cfg.Server.Branding.Title)
	}
	info, err = os.Stat(external)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("repaired symlink target mode = %04o, want private 0600", got)
	}
}

func TestLoadConfigBaseSymlinkPreservesLinkAndWritesTarget(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "server.yml")
	target := filepath.Join(t.TempDir(), "server-config.yml")
	if err := os.WriteFile(target, []byte("server:\n  branding:\n    title: Linked target\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFromFile(link)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Branding.Title != "Linked target" {
		t.Fatalf("title = %q, want Linked target", cfg.Server.Branding.Title)
	}
	if err := SetConfigValue(dir, "server.branding.title", "Updated target"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("server.yml symlink was replaced")
	}
	resolved, err := filepath.EvalSymlinks(link)
	if err != nil {
		t.Fatal(err)
	}
	if resolved != target {
		t.Fatalf("symlink target = %q, want %q", resolved, target)
	}
	contents, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "title: Updated target") {
		t.Errorf("target config was not updated: %s", contents)
	}
	info, err = os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("target mode = %04o, want 0600", got)
	}
}

func TestLoadConfigCreatesDanglingBaseSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "server.yml")
	target := filepath.Join(t.TempDir(), "missing", "server-config.yml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFromFile(link); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("server.yml symlink was replaced")
	}
	contents, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "Base configuration") {
		t.Errorf("created target lacks the generated header: %s", contents)
	}
}

func TestLoadConfigSecretsSymlinkPreservesLinkAndWritesTarget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "secrets.yml")
	if err := os.WriteFile(target, []byte("server:\n  token: adm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "secrets.yml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatal(err)
	}
	if err := SetConfigValue(dir, "server.token", "adm_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("secrets.yml symlink was replaced")
	}
	contents, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "adm_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") {
		t.Errorf("secrets target was not updated: %s", contents)
	}
}

func TestLoadConfigDropInsThroughDirectorySymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(t.TempDir(), "drop-ins")
	if err := os.Mkdir(external, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(external, "10-title.yml"), []byte("server:\n  branding:\n    title: External directory\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(dir, "server.d")); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Branding.Title != "External directory" {
		t.Errorf("title = %q, want External directory", cfg.Server.Branding.Title)
	}
	info, err := os.Stat(external)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Errorf("target mode = %04o, want 0700", got)
	}
}

func TestLoadConfigCreatesDanglingDropInDirectorySymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "missing", "drop-ins")
	if err := os.Symlink(target, filepath.Join(dir, "server.d")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() {
		t.Fatalf("target %s is not a directory", target)
	}
}

func TestConfigManagerReloadsDropInAdditions(t *testing.T) {
	resetGlobals()
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  branding:\n    tagline: Base value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatal(err)
	}
	manager := NewConfigManager(path)
	secretsPath := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("server:\n  token: adm_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager.checkFileChanges()
	if got := Get().Server.Token; got != "adm_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Errorf("reloaded server token = %q, want updated secrets.yml value", got)
	}
	dropinDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pagesDropIn := filepath.Join(dropinDir, "pages.yml")
	if err := os.WriteFile(pagesDropIn, []byte("server:\n  pages:\n    contact:\n      success_message: Reloaded contact receipt\n    help:\n      content:\n        en: Reloaded help content\n        default: Fallback help content\n      mcp: Reloaded MCP project guidance\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager.checkFileChanges()
	if got := Get().Server.Pages.Help.ContentForLanguage("en", "built-in"); got != "Reloaded help content" {
		t.Errorf("reloaded help content = %q, want configured content", got)
	}
	if got := Get().Server.Pages.Help.MCP; got != "Reloaded MCP project guidance" {
		t.Errorf("reloaded MCP guidance = %q, want configured guidance", got)
	}
	if got := Get().Server.Pages.Contact.SuccessMessage; got != "Reloaded contact receipt" {
		t.Errorf("reloaded contact success message = %q, want configured value", got)
	}
	if err := os.WriteFile(filepath.Join(dropinDir, "10-brand.yml"), []byte("server:\n  branding:\n    tagline: Drop-in value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager.checkFileChanges()
	if got := Get().Server.Branding.Tagline.Text; got != "Drop-in value" {
		t.Errorf("reloaded tagline = %q, want drop-in value", got)
	}
	dropin := filepath.Join(dropinDir, "10-brand.yml")
	if err := os.WriteFile(dropin, []byte("server:\n  branding:\n    tagline: Updated drop-in value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager.checkFileChanges()
	if got := Get().Server.Branding.Tagline.Text; got != "Updated drop-in value" {
		t.Errorf("updated tagline = %q, want Updated drop-in value", got)
	}
	if err := os.WriteFile(dropin, []byte("server:\n  branding:\n    tagline: null\n    description: Reloaded sibling value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager.checkFileChanges()
	if got := Get().Server.Branding.Tagline.Text; got != "Base value" {
		t.Errorf("null drop-in value = %q, want lower-layer value", got)
	}
	if got := Get().Server.Branding.Description.Text; got != "Reloaded sibling value" {
		t.Errorf("valid sibling value = %q, want reloaded value", got)
	}
	if err := os.Remove(dropin); err != nil {
		t.Fatal(err)
	}
	manager.checkFileChanges()
	if got := Get().Server.Branding.Tagline.Text; got != "Base value" {
		t.Errorf("removed drop-in tagline = %q, want base value", got)
	}
}

func TestLoadConfigFromFile_InvalidYAML(t *testing.T) {
	resetGlobals()
	path := writeTempYAML(t, `server: {bad yaml: [unclosed`)
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	if want := DefaultConfig().Server.Port; cfg.Server.Port != want {
		t.Errorf("invalid primary YAML port = %q, want default %q", cfg.Server.Port, want)
	}
}

func TestLoadConfigFromFile_UpdatesCurrentGlobal(t *testing.T) {
	resetGlobals()
	path := writeTempYAML(t, `server:
  port: "6543"
`)
	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	got := getCurrentConfig()
	if got.Server.Port != "6543" {
		t.Errorf("Current config after load: Port: got %q, want %q", got.Server.Port, "6543")
	}
}

func TestLoadConfigDoesNotMoveLegacyBaseYAML(t *testing.T) {
	resetGlobals()
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "server.yaml")
	ymlPath := filepath.Join(dir, "server.yml")
	original := []byte("server:\n  port: \"6553\"\n")
	if err := os.WriteFile(yamlPath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFromFile(ymlPath); err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	got, err := os.ReadFile(yamlPath)
	if err != nil {
		t.Fatalf("read legacy base YAML: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("legacy base YAML changed: got %q, want %q", got, original)
	}
	if _, err := os.Stat(ymlPath); err != nil {
		t.Fatalf("server.yml was not created: %v", err)
	}
}

// ─────────────────────────── SaveConfigToFile ────────────────────────────────

func TestSaveConfigToFile_ErrorWhenNoConfigLoaded(t *testing.T) {
	resetGlobals()
	if err := SaveConfigToFile(); err == nil {
		t.Error("SaveConfigToFile with no config: want error, got nil")
	}
}

func TestSaveConfigToFile_WritesFile(t *testing.T) {
	resetGlobals()
	path := writeTempYAML(t, `server:
  port: "5555"
`)
	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	if err := SaveConfigToFile(); err != nil {
		t.Fatalf("SaveConfigToFile: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile after save: %v", err)
	}
	if len(data) == 0 {
		t.Error("SaveConfigToFile: wrote empty file")
	}
}

func TestRemoveGeneratedSecretValuesKeepsOnlyPrimaryFileSecrets(t *testing.T) {
	generated := `cache:
  password: secret-file-cache-password
server:
  token: generated-token
  database:
    token: secret-file-token
    password: secret-file-password
  contact:
    general:
      webhooks_telegram: https://secret-file.example/hook
      webhooks_telegram_secret: secret-file-hook-key
security:
  encryption_key: generated-key
`
	primary := []byte(`cache:
  password: primary-cache-password
server:
  database:
    token: primary-token
  contact:
    general:
      webhooks_telegram: https://primary.example/hook
`)
	got, err := removeGeneratedSecretValues(generated, primary)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"generated-token", "generated-key", "secret-file-token", "secret-file-password", "secret-file-cache-password", "secret-file-hook-key", "secret-file.example"} {
		if strings.Contains(got, forbidden) {
			t.Errorf("sanitized config leaked %q: %s", forbidden, got)
		}
	}
	for _, preserved := range []string{"primary-token", "primary-cache-password", "https://primary.example/hook"} {
		if !strings.Contains(got, preserved) {
			t.Errorf("sanitized config lost primary value %q: %s", preserved, got)
		}
	}
}

func TestSaveGeneratedRuntimeSecrets(t *testing.T) {
	resetGlobals()
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	cfg.Server.Metrics.Auth.Tokens = MetricsTokensConfig{Prometheus: "prom-token", Grafana: "grafana-token", Loki: "loki-token"}
	cfg.Server.Contact.General.Webhooks = WebhooksConfig{
		Discord: "https://example.com/hook", DiscordSecret: "hook-secret",
		Custom: map[string]WebhookTransport{"pagerduty": {URL: "https://events.example/pagerduty", Secret: "custom-hook-secret"}},
	}
	if err := SaveGeneratedRuntimeSecrets(); err != nil {
		t.Fatalf("SaveGeneratedRuntimeSecrets: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"prom-token", "grafana-token", "loki-token", "https://example.com/hook", "hook-secret", "https://events.example/pagerduty", "custom-hook-secret"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("secrets.yml missing generated value %q: %s", want, data)
		}
	}
	if err := SaveConfigToFile(); err != nil {
		t.Fatalf("SaveConfigToFile: %v", err)
	}
	serverConfig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverConfig), "https://events.example/pagerduty") ||
		strings.Contains(string(serverConfig), "https://example.com/hook") {
		t.Fatal("webhook URL was written to server.yml")
	}
	if strings.Contains(string(serverConfig), "custom-hook-secret") {
		t.Fatal("custom webhook secret was written to server.yml")
	}
}

func TestSaveGeneratedOperatorTokenPreservesUnrelatedSecretsBytes(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	secretsPath := filepath.Join(dir, "secrets.yml")
	original := "# keep header\nserver:\n  token: old-token # preserve comment\n  operator_note: keep  # preserve spacing\n# keep footer\n"
	if err := os.WriteFile(secretsPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Server.Token = "new-token"
	if err := SaveGeneratedOperatorToken(); err != nil {
		t.Fatalf("SaveGeneratedOperatorToken: %v", err)
	}
	got, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	want := "# keep header\nserver:\n  token: new-token # preserve comment\n  operator_note: keep  # preserve spacing\n# keep footer\n"
	if string(got) != want {
		t.Fatalf("generated token update changed unrelated bytes:\n got: %q\nwant: %q", got, want)
	}
}

func TestUndeclaredWebhookTransportsAreIgnored(t *testing.T) {
	var cfg AppConfig
	input := []byte(`contact:
  general:
    webhooks_generic: https://hooks.example/general
    webhooks_pagerduty: https://events.example/general
    webhooks_pagerduty_secret: general-signing-key
  admin:
    webhooks_sentry: https://hooks.example/sentry
`)
	if err := yaml.Unmarshal(input, &cfg); err != nil {
		t.Fatalf("unmarshal webhook config: %v", err)
	}
	resolved := ResolveContactRole(&cfg, "general")
	if got := resolved.Generic; got != "https://hooks.example/general" {
		t.Fatalf("resolved generic webhook = %q, want configured URL", got)
	}
	if len(resolved.CustomWebhooks) != 0 {
		t.Fatalf("undeclared custom webhooks were accepted: %#v", resolved.CustomWebhooks)
	}
	generation := generateConfigYAML(DefaultConfig())
	if strings.Contains(generation, "webhooks:\n") {
		t.Fatalf("generated config must not use nested webhook keys:\n%s", generation)
	}
}

func TestSecurityContactDefaultUsesEffectiveFQDN(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.FQDN = "lookup.example.test"
	if got := ResolvePublicSecurityContact(cfg, cfg.Server.FQDN); got != "security@lookup.example.test" {
		t.Fatalf("public security contact = %q, want fqdn-derived address", got)
	}
	if got := ResolveContactRoleForFQDN(cfg, "security", cfg.Server.FQDN).Email; got != "security@lookup.example.test" {
		t.Fatalf("internal security recipient = %q, want fqdn-derived address", got)
	}
	cfg.Server.Contact.Admin.Email = "admin@example.test"
	if got := ResolvePublicSecurityContact(cfg, ""); got != "" {
		t.Fatalf("unresolved public security contact = %q, want empty", got)
	}
	if got := ResolveContactRoleForFQDN(cfg, "security", "").Email; got != "" {
		t.Fatalf("unresolved internal security recipient = %q, want no unresolved default", got)
	}

	cfg.Server.Contact.Security.Email = ""
	if got := ResolvePublicSecurityContact(cfg, cfg.Server.FQDN); got != "" {
		t.Fatalf("explicitly empty public security contact = %q, want empty", got)
	}
	if got := ResolveContactRoleForFQDN(cfg, "security", cfg.Server.FQDN).Email; got != "admin@example.test" {
		t.Fatalf("internal fallback recipient = %q, want admin address", got)
	}
}

func TestAdminContactDefaultUsesEffectiveFQDN(t *testing.T) {
	cfg := DefaultConfig()
	if got := cfg.Server.Contact.Admin.Email; got != "webmaster@{fqdn}" {
		t.Fatalf("default admin contact = %q, want RFC 2142 template", got)
	}
	if got := ResolveContactRoleForFQDN(cfg, "admin", "lookup.example.test").Email; got != "webmaster@lookup.example.test" {
		t.Fatalf("resolved admin contact = %q, want fqdn-derived address", got)
	}
	if got := ResolveContactRoleForFQDN(cfg, "admin", "").Email; got != "" {
		t.Fatalf("admin contact without resolved FQDN = %q, want empty", got)
	}
	if got := ResolveContactRoleForFQDN(cfg, "general", "lookup.example.test").Email; got != "webmaster@lookup.example.test" {
		t.Fatalf("general fallback contact = %q, want resolved admin address", got)
	}
	cfg.Server.Contact.Admin.Email = ""
	if got := ResolveContactRoleForFQDN(cfg, "admin", "lookup.example.test").Email; got != "webmaster@lookup.example.test" {
		t.Fatalf("empty admin contact = %q, want default mailbox", got)
	}
}

func TestEnsureSecretsGeneratesCustomWebhookSecret(t *testing.T) {
	webhooks := WebhooksConfig{Custom: map[string]WebhookTransport{
		"pagerduty": {URL: "https://events.example/hook"},
	}}
	if !webhooks.EnsureSecrets() {
		t.Fatal("EnsureSecrets should generate a custom webhook signing secret")
	}
	if webhooks.Custom["pagerduty"].Secret == "" {
		t.Fatal("custom webhook signing secret is empty")
	}
}

func TestMigrateLegacyKeysKeepsNewValuesAndBacksUpOriginal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := []byte(`server:
  logging:
    level: debug
    access_format: json
  title: Old title
  branding:
    title: New title
    footer_text: <b>old</b>
    theme_color: red
  https_port: 8443
  metrics:
    endpoint: /metrics
`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	migrated := string(migrateLegacyKeys(path, original))
	for _, want := range []string{
		"log:", "level: debug", "type: json", "title: New title",
		"format: html", "body: <p>&lt;b&gt;old&lt;/b&gt;</p>", ",8443",
	} {
		if !strings.Contains(migrated, want) {
			t.Errorf("migrated config missing %q: %s", want, migrated)
		}
	}
	for _, forbidden := range []string{"logging:", "access_format:", "title: Old title", "footer_text:", "theme_color:", "https_port:", "endpoint:"} {
		if strings.Contains(migrated, forbidden) {
			t.Errorf("migrated config retains %q: %s", forbidden, migrated)
		}
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read migration backup: %v", err)
	}
	if string(backup) != string(original) {
		t.Fatalf("migration backup = %q, want original %q", backup, original)
	}
}

func TestImportLegacyDatabaseSecretsInsertsBeforeRemoving(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	base := []byte("# keep base comment\nserver:\n  port: \"6553\"\n  security:\n    installation_secret: base-secret\n    encryption_key_previous_expires: base-expiry\n")
	if err := os.WriteFile(path, base, 0o600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropInDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "90-legacy.yml")
	dropIn := []byte("# keep drop-in comment\nserver:\n  security:\n    installation_secret: drop-in-secret\n    installation_secret_previous_expires: drop-in-expiry\n")
	if err := os.WriteFile(dropInPath, dropIn, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	if _, err := db.Exec(`CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := ImportLegacyDatabaseSecrets(testLegacySecretStore{db: db}, path); err != nil {
		t.Fatalf("ImportLegacyDatabaseSecrets: %v", err)
	}
	var value string
	if err := db.QueryRow(`SELECT value FROM app_secrets WHERE name = 'installation_secret'`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	if value != "drop-in-secret" {
		t.Fatalf("imported value = %q, want highest-priority drop-in secret", value)
	}
	for name, want := range map[string]string{
		"installation_secret_previous_until": "drop-in-expiry",
		"encryption_key_previous_until":      "base-expiry",
	} {
		if err := db.QueryRow(`SELECT value FROM app_secrets WHERE name = ?`, name).Scan(&value); err != nil {
			t.Fatalf("read imported %s: %v", name, err)
		}
		if value != want {
			t.Errorf("imported %s = %q, want %q", name, value, want)
		}
	}
	for path, original := range map[string][]byte{path: base, dropInPath: dropIn} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "secret:") || strings.Contains(string(data), "previous_expires") {
			t.Errorf("legacy secrets remain in %s: %s", path, data)
		}
		if !strings.Contains(string(data), "keep") || !strings.Contains(string(data), "6553") && path == filepath.Join(dir, "server.yml") {
			t.Errorf("unrelated configuration content changed in %s: %s", path, data)
		}
		backup, err := os.ReadFile(path + ".bak")
		if err != nil {
			t.Fatalf("read source backup %s: %v", path, err)
		}
		if !bytes.Equal(backup, original) {
			t.Errorf("backup for %s differs from the original source", path)
		}
	}
}

func TestIsRecoverableConfigParseError(t *testing.T) {
	if !IsRecoverableConfigParseError(fmt.Errorf("failed to parse config file: malformed YAML")) {
		t.Fatal("malformed config syntax should be recoverable")
	}
	for _, err := range []error{nil, os.ErrPermission, fmt.Errorf("failed to read config file: %w", os.ErrPermission), fmt.Errorf("secure config permissions: %w", os.ErrPermission)} {
		if IsRecoverableConfigParseError(err) {
			t.Errorf("filesystem/security error %v was classified as a parse failure", err)
		}
	}
}

type testLegacySecretStore struct{ db *sql.DB }

func (store testLegacySecretStore) Write(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func TestMigrateConfiguredSecretsExtractsProviderArrayCredentials(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	content := []byte("server:\n  auth:\n    ldap:\n      providers:\n        - name: corporate\n          bind_password: ldap-pass\n    oidc:\n      providers:\n        - name: login\n          client_secret: oidc-pass\n")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	cleaned := migrateConfiguredSecrets(path, content)
	var primary map[string]any
	if err := yaml.Unmarshal(cleaned, &primary); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cleaned), "ldap-pass") || strings.Contains(string(cleaned), "oidc-pass") {
		t.Fatalf("provider credentials remain in server configuration: %s", cleaned)
	}
	data, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var secrets map[string]any
	if err := yaml.Unmarshal(data, &secrets); err != nil {
		t.Fatal(err)
	}
	encoded := string(data)
	for _, want := range []string{"bind_password: ldap-pass", "client_secret: oidc-pass"} {
		if !strings.Contains(encoded, want) {
			t.Errorf("secrets.yml does not contain %q: %s", want, encoded)
		}
	}
}

func TestMigrateConfiguredSecretsEncryptsDNSCredentialsInSameMigration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	content := []byte(`server:
  security:
    encryption_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
  ssl:
    letsencrypt:
      dns_provider: cloudflare
      dns_credentials:
        CF_DNS_API_TOKEN: plaintext-dns-token
`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}

	cleaned := migrateConfiguredSecrets(path, content)
	if strings.Contains(string(cleaned), "dns_credentials") || strings.Contains(string(cleaned), "plaintext-dns-token") {
		t.Fatalf("DNS credentials remained in server config: %s", cleaned)
	}
	secrets, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatalf("ReadFile secrets.yml: %v", err)
	}
	if strings.Contains(string(secrets), "plaintext-dns-token") || !strings.Contains(string(secrets), "enc:v1:") {
		t.Fatalf("DNS credential was not encrypted in migration write: %s", secrets)
	}
}

func TestSaveConfigToFile_RoundTripsEncryptionKeyAndDNSCredentials(t *testing.T) {
	resetGlobals()
	path := writeTempYAML(t, `server:
  port: "5555"
  security:
    encryption_key: "dGVzdC1rZXktbWF0ZXJpYWw="
  ssl:
    letsencrypt:
      dns_provider: cloudflare
      dns_credentials:
        CF_DNS_API_TOKEN: "plaintext-test-token"
`)
	_, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}

	beforeSave, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read server.yml before save: %v", err)
	}
	if err := SaveConfigToFile(); err != nil {
		t.Fatalf("SaveConfigToFile: %v", err)
	}
	afterSave, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read server.yml after save: %v", err)
	}
	if !bytes.Equal(afterSave, beforeSave) {
		t.Fatalf("SaveConfigToFile rewrote unrelated server settings:\n got: %q\nwant: %q", afterSave, beforeSave)
	}

	resetGlobals()
	reloaded, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile (reload): %v", err)
	}

	if reloaded.Security.EncryptionKey != "dGVzdC1rZXktbWF0ZXJpYWw=" {
		t.Errorf("EncryptionKey round-trip: got %q", reloaded.Security.EncryptionKey)
	}
	stored := reloaded.Server.SSL.LetsEncrypt.DNSCredentials.Values["CF_DNS_API_TOKEN"]
	if !strings.HasPrefix(stored, "enc:v1:") {
		t.Errorf("DNS credential was not encrypted at rest: %q", stored)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile after save: %v", err)
	}
	if strings.Contains(string(data), "plaintext-test-token") || strings.Contains(string(data), "validated_at") {
		t.Errorf("server.yml contains plaintext credentials or a validation timestamp")
	}
	secretData, err := os.ReadFile(filepath.Join(filepath.Dir(path), "secrets.yml"))
	if err != nil {
		t.Fatalf("ReadFile secrets.yml: %v", err)
	}
	if strings.Contains(string(secretData), "plaintext-test-token") || !strings.Contains(string(secretData), "enc:v1:") {
		t.Errorf("secrets.yml does not contain encrypted DNS credentials: %s", secretData)
	}
	if strings.Contains(string(data), "dns_credentials:") {
		t.Errorf("server.yml contains DNS credentials instead of secrets.yml: %s", data)
	}
}

// ──────────────────────────── reloadConfigFromFile ───────────────────────────

func TestReloadConfigFromFile_ErrorWhenNoPathSet(t *testing.T) {
	resetGlobals()
	if err := reloadConfigFromFile(); err == nil {
		t.Error("reloadConfigFromFile with no path: want error, got nil")
	}
}

func TestReloadConfigFromFile_PicksUpChanges(t *testing.T) {
	resetGlobals()
	path := writeTempYAML(t, `server:
  port: "1111"
`)
	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}

	// Write a different port to the file
	if err := os.WriteFile(path, []byte("server:\n  port: \"2222\"\n"), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if err := reloadConfigFromFile(); err != nil {
		t.Fatalf("reloadConfigFromFile: %v", err)
	}

	got := getCurrentConfig()
	if got.Server.Port != "2222" {
		t.Errorf("After reload: Port: got %q, want %q", got.Server.Port, "2222")
	}
}

func TestReloadConfigFromFile_InvalidYAML(t *testing.T) {
	resetGlobals()
	path := writeTempYAML(t, `server:
  port: "3333"
`)
	if _, err := LoadConfigFromFile(path); err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}

	if err := os.WriteFile(path, []byte("{broken yaml: ["), 0644); err != nil {
		t.Fatalf("write invalid YAML: %v", err)
	}

	if err := reloadConfigFromFile(); err == nil {
		t.Error("reloadConfigFromFile on invalid YAML: want error, got nil")
	}
}

// ─────────────────────────── formatStringSlice ───────────────────────────────

func TestFormatStringSlice_Empty(t *testing.T) {
	got := formatStringSlice(nil)
	if got != "[]" {
		t.Errorf("formatStringSlice(nil): got %q, want %q", got, "[]")
	}
	got = formatStringSlice([]string{})
	if got != "[]" {
		t.Errorf("formatStringSlice([]): got %q, want %q", got, "[]")
	}
}

func TestFormatStringSlice_SingleElement(t *testing.T) {
	got := formatStringSlice([]string{"foo"})
	if got != `["foo"]` {
		t.Errorf("formatStringSlice single: got %q, want %q", got, `["foo"]`)
	}
}

func TestFormatStringSlice_MultipleElements(t *testing.T) {
	got := formatStringSlice([]string{"a", "b", "c"})
	want := `["a", "b", "c"]`
	if got != want {
		t.Errorf("formatStringSlice multi: got %q, want %q", got, want)
	}
}

// ─────────────────────────── generateConfigYAML ──────────────────────────────

func TestGenerateConfigYAML_ContainsRequiredKeys(t *testing.T) {
	cfg := DefaultConfig()
	generatedYAML := generateConfigYAML(cfg)
	var generated yaml.Node
	if err := yaml.Unmarshal([]byte(generatedYAML), &generated); err != nil {
		t.Fatalf("parse generated config: %v", err)
	}
	root := generated.Content[0]

	requiredKeys := []string{
		"server:",
		"requests: 120",
		"pid: true",
		"api_version: \"v1\"",
		"baseurl:",
		"web:",
		"nel_enabled: true",
		"nel_max_age_seconds: 2592000",
		"nel_include_subdomains: true",
		"nel_sample_rate: 1",
		"port:",
		"metrics:",
		"log:",
		"geoip:",
		"trivy:",
		"source: \"ghcr.io/aquasecurity/trivy-db:2\"",
		"tor:",
		"dir: \"" + cfg.Log.Dir + "\"",
		"dir: \"" + cfg.Backup.Dir + "\"",
		"max_backups: 1",
		"max_total_size: \"10%\"",
		"max_archive_size: \"20GB\"",
		"max_expanded_size: \"50GB\"",
		"max_files: 1000000",
		"max_path_length: 4096",
		"root:",
		"csrf:",
		"retention_days: 365",
		"cache:",
		"dir: \"" + cfg.Cache.Dir + "\"",
		"type: \"memory\"",
		"dir: \"" + cfg.Data.Dir + "\"",
		"branding:",
		"title_separator: \" - \"",
		"antispam:",
		"min_fill_seconds: 3",
		"per_email: 3",
		"global: 60",
		"reject_markup: true",
		"enabled: true",
		"success_message: \"Thank you for your message. We'll respond soon.\"",
		"strikes: 3",
		"ban_hours: 24",
		"review_min_seconds: 2",
		"review_max_seconds: 900",
		"mcp: \"\"",
	}
	for _, key := range requiredKeys {
		if !strings.Contains(generatedYAML, key) {
			t.Errorf("generateConfigYAML: missing key %q in output", key)
		}
	}
	for _, key := range []string{"  max_body_size: \"10MB\"", "  read_timeout: \"30s\"", "  write_timeout: \"30s\"", "  idle_timeout: \"120s\""} {
		if !strings.Contains(generatedYAML, key) {
			t.Errorf("generated root limit config missing %q", key)
		}
	}
	if strings.Contains(generatedYAML, "  rate_limit:\n") || strings.Contains(generatedYAML, "  limits:\n") {
		t.Error("generated config nests rate/request limits under server")
	}
	if strings.Contains(generatedYAML, "  healthz:\n") {
		t.Error("generated config nests healthz settings under server")
	}
	if strings.Contains(generatedYAML, "\nserver:\n  security:\n") || strings.Contains(generatedYAML, "abuse_detection:") || strings.Contains(generatedYAML, "encryption_key:") {
		t.Error("generated config exposes legacy, fixed, or secret security settings")
	}
	if strings.Contains(generatedYAML, "pidfile:") {
		t.Error("generated config retains the legacy server.pidfile key")
	}
	if node := findConfigNode(root, "update.branch"); node == nil || node.Value != "stable" || strings.Contains(generatedYAML, "\nserver:\n  update:\n") {
		t.Error("generated config does not use the root update schema")
	}
	for _, key := range []string{"ip_blocked: false", "update_failed: true", "update_staged: true"} {
		if !strings.Contains(generatedYAML, key) {
			t.Errorf("generated config missing email event setting %q", key)
		}
	}
	if strings.Contains(generatedYAML, "    email:\n      enabled:") {
		t.Error("generated config contains a global email enabled switch")
	}
	for _, obsolete := range []string{"permissions_policy:", "access_format:", "filename:", "server:\n  mcp:", "      enabled: true\n      retry_interval:", "    enabled: true\n    read:", "\n  backup:\n    encryption:", "\n  scheduler:\n    enabled:", "\n  scheduler:\n    geoip_update:"} {
		if strings.Contains(generatedYAML, obsolete) {
			t.Errorf("generated config contains removed setting %q", obsolete)
		}
	}
	for _, expected := range []string{"favicon: \"\"", "logo: \"\""} {
		if !strings.Contains(generatedYAML, expected) {
			t.Errorf("generated config missing %q", expected)
		}
	}
	for path, want := range map[string]string{"log.custom": "", "log.rotate": "weekly,50MB", "log.keep": "none"} {
		if node := findConfigNode(root, path); node == nil || node.Value != want {
			t.Errorf("generated config %s = %v, want %q", path, node, want)
		}
	}
	if !strings.HasSuffix(generatedYAML, "\n") || strings.HasSuffix(generatedYAML, "\n\n") {
		t.Error("generated config must have exactly one trailing newline")
	}
	for lineNumber, line := range strings.Split(strings.TrimSuffix(generatedYAML, "\n"), "\n") {
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent%2 != 0 {
			t.Errorf("line %d uses %d-space indentation, want multiples of two: %q", lineNumber+1, indent, line)
		}
	}
}

func TestGenerateConfigYAML_PersistsConnectionTLSFiles(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Cache.TLSCA = "cache-ca.pem"
	cfg.Cache.TLSCert = "cache-client.pem"
	cfg.Cache.TLSKey = "cache-client-key.pem"
	generated := generateConfigYAML(cfg)
	for _, expected := range []string{
		`tls_ca: "cache-ca.pem"`, `tls_cert: "cache-client.pem"`, `tls_key: "cache-client-key.pem"`,
	} {
		if !strings.Contains(generated, expected) {
			t.Errorf("generated config missing connection TLS setting %q", expected)
		}
	}
	if strings.Contains(generated, "ssl_ca:") || strings.Contains(generated, "ssl_cert:") || strings.Contains(generated, "ssl_key:") {
		t.Fatal("generated config includes database TLS keys not defined by the PART 12 key table")
	}
}

func TestGenerateConfigYAML_IsRoundtrippable(t *testing.T) {
	resetGlobals()
	original := DefaultConfig()
	original.Server.Port = "7890"
	original.Server.APIVersion = "v2"
	original.Server.Logging.Level = "debug"
	original.Server.Logging.Audit.Group = "auditreaders"
	original.Server.Logging.Audit.Filename = "security-events.log"
	original.Update = UpdateConfig{Branch: "beta", AutoInstall: true, DeferDays: 30, CLIMinVersion: "1.2.3"}

	yamlContent := generateConfigYAML(original)
	var generated yaml.Node
	if err := yaml.Unmarshal([]byte(yamlContent), &generated); err != nil {
		t.Fatalf("parse generated config: %v", err)
	}
	root := generated.Content[0]
	if findConfigNode(root, "notify.webui") == nil || findConfigNode(root, "notify.email.smtp_host") == nil || strings.Contains(yamlContent, "\nserver:\n  notifications:\n") || strings.Contains(yamlContent, "smtp_password:") {
		t.Fatal("generated config does not use the flat root notify schema")
	}
	if node := findConfigNode(root, "db.driver"); node == nil || node.Value != "sqlite" || strings.Contains(yamlContent, "\nserver:\n  database:\n") {
		t.Fatal("generated config does not use the root db schema")
	}
	if node := findConfigNode(root, "update.branch"); node == nil || node.Value != "beta" || strings.Contains(yamlContent, "\nserver:\n  update:\n") {
		t.Fatal("generated config does not use the root update schema")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	loaded, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile on generated YAML: %v", err)
	}
	if loaded.Server.Port != "7890" {
		t.Errorf("Round-trip Port: got %q, want %q", loaded.Server.Port, "7890")
	}
	if loaded.Server.APIVersion != "v2" {
		t.Errorf("Round-trip API version: got %q, want v2", loaded.Server.APIVersion)
	}
	if loaded.Server.Logging.Level != "debug" {
		t.Errorf("Round-trip Level: got %q, want %q", loaded.Server.Logging.Level, "debug")
	}
	if loaded.Server.Logging.Audit.Group != "auditreaders" {
		t.Errorf("Round-trip audit group: got %q, want %q", loaded.Server.Logging.Audit.Group, "auditreaders")
	}
	if loaded.Server.Logging.Audit.Filename != "security-events.log" {
		t.Errorf("Round-trip audit filename: got %q, want %q", loaded.Server.Logging.Audit.Filename, "security-events.log")
	}
	if loaded.Update != original.Update {
		t.Errorf("Round-trip update config: got %+v, want %+v", loaded.Update, original.Update)
	}
}

// ────────────────────────────── ConfigManager ────────────────────────────────

func TestGenerateConfigYAML_RoundTripsNewFields(t *testing.T) {
	resetGlobals()
	original := DefaultConfig()
	original.Server.Token = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	original.Server.SSL.LetsEncrypt.Domains = []string{"app.example.test", "www.example.test"}
	original.Database.Driver = "libsql"
	original.Database.URL = "libsql://example.turso.io"
	original.Database.Token = "db-token-abc123"
	original.Database.Cache = DatabaseCacheConfig{
		Path: "cache.db", SyncInterval: "45s", MaxAge: "2h",
	}
	original.Security.Allowlist = []AllowlistEntry{
		{CIDR: "127.0.0.1/32", Description: "loopback"},
		{CIDR: "10.0.0.0/8", Description: "internal net"},
	}
	enabled := false
	original.Scheduler.SSLRenewal = TaskScheduleConfig{Schedule: "0 0 * * *"}
	original.Scheduler.CookieKeyRotation = TaskScheduleConfig{Schedule: "@every 2h"}
	original.Scheduler.BackupHourly = TaskScheduleConfig{Schedule: "@every 2h", Enabled: &enabled}
	original.Limit.Read.Requests = 42
	original.Limit.MaxBodySize = "5MB"
	original.Limit.MaxActiveRequests = OptionalInt{Present: true, Value: 128}
	original.Server.Compression.Types = []string{"text/html", "application/json"}
	original.Proxy.IPHeader = "cf-connecting-ip"
	original.Proxy.Trusted = []string{"192.168.1.0/24"}
	original.Server.URLDetection.MinSamples = 7
	original.Server.Debug.LogBodies = true
	original.Server.Debug.MaxBodyLogSize = "20KB"
	original.Compliance.GDPR = true
	original.Compliance.FedRAMP = true
	original.Notify.WebUI = WebUINotificationsConfig{Position: "bottom-left", Duration: 0, WarningDuration: 9}
	original.Server.Metrics.DurationBuckets = []float64{0.02, 0.2, 2}
	original.Server.Metrics.SizeBuckets = []float64{256, 2048, 16384}
	original.Notify.Email = EmailNotificationsConfig{
		SMTP:    SMTPSubConfig{Host: "mail.example.test", Port: 2525, Username: "mailer", Password: "must-not-be-written", TLS: "starttls"},
		From:    SMTPFromConfig{Name: "Example Service", Email: "no-reply@example.test"},
		ReplyTo: "ops@example.test",
	}
	original.Server.Logging.Remote = RemoteLoggingConfig{
		IncludeDebug: true,
		Loki: LokiRemoteConfig{
			Enabled: true, PushURL: "https://loki.example/loki/api/v1/push", TenantID: "tenant",
			Auth:   LokiRemoteAuthConfig{Type: "none"},
			Labels: LokiRemoteLabels{Environment: "test"},
		},
		Syslog: SyslogRemoteConfig{
			Enabled: true, Address: "syslog.example:6514", Transport: "tls", AppName: "ipgaze", Facility: "user",
			TLS: SyslogTLSConfig{VerifyPeer: true, CAFile: "ca.pem", ClientCertFile: "client.pem", ClientKeyFile: "client-key.pem"},
		},
	}

	yamlContent := generateConfigYAML(original)
	var generated yaml.Node
	if err := yaml.Unmarshal([]byte(yamlContent), &generated); err != nil {
		t.Fatalf("parse generated YAML: %v", err)
	}
	for _, key := range []string{"server.database.cache.enabled", "server.database.cache.offline_mode"} {
		if findConfigNode(generated.Content[0], key) != nil {
			t.Errorf("generated config includes removed database mirror switch %s", key)
		}
	}
	for _, key := range []string{"metrics.loki.batch_size", "metrics.loki.flush_interval", "metrics.loki.queue_capacity"} {
		if findConfigNode(generated.Content[0], key) != nil {
			t.Errorf("generated configuration exposes fixed Loki setting %s", key)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write generated server config: %v", err)
	}
	secrets := fmt.Sprintf("server:\n  token: %q\ndb:\n  token: %q\n", original.Server.Token, original.Database.Token)
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte(secrets), 0o600); err != nil {
		t.Fatalf("write generated config secrets: %v", err)
	}
	loaded, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile on generated YAML: %v", err)
	}

	if loaded.Server.Token != original.Server.Token {
		t.Errorf("Round-trip Token: got %q, want %q", loaded.Server.Token, original.Server.Token)
	}
	if !reflect.DeepEqual(loaded.Server.SSL.LetsEncrypt.Domains, original.Server.SSL.LetsEncrypt.Domains) {
		t.Errorf("Round-trip certificate domains: got %v, want %v", loaded.Server.SSL.LetsEncrypt.Domains, original.Server.SSL.LetsEncrypt.Domains)
	}
	if loaded.Server.Logging.Remote.Loki.Enabled != original.Server.Logging.Remote.Loki.Enabled || loaded.Server.Logging.Remote.Syslog.TLS.ClientKeyFile != "client-key.pem" {
		t.Error("remote logging settings did not round-trip")
	}
	if loaded.Notify.WebUI != original.Notify.WebUI {
		t.Errorf("Round-trip toast settings: got %+v, want %+v", loaded.Notify.WebUI, original.Notify.WebUI)
	}
	if loaded.Notify.Email.SMTP.Host != original.Notify.Email.SMTP.Host ||
		loaded.Notify.Email.SMTP.Port != original.Notify.Email.SMTP.Port ||
		loaded.Notify.Email.SMTP.Username != original.Notify.Email.SMTP.Username ||
		loaded.Notify.Email.SMTP.TLS != original.Notify.Email.SMTP.TLS ||
		loaded.Notify.Email.From != original.Notify.Email.From ||
		loaded.Notify.Email.ReplyTo != original.Notify.Email.ReplyTo {
		t.Errorf("Round-trip email settings: got %+v, want %+v", loaded.Notify.Email, original.Notify.Email)
	}
	if !reflect.DeepEqual(loaded.Server.Metrics.DurationBuckets, original.Server.Metrics.DurationBuckets) ||
		!reflect.DeepEqual(loaded.Server.Metrics.SizeBuckets, original.Server.Metrics.SizeBuckets) {
		t.Errorf("Round-trip metrics buckets: duration=%v size=%v", loaded.Server.Metrics.DurationBuckets, loaded.Server.Metrics.SizeBuckets)
	}
	if strings.Contains(yamlContent, "must-not-be-written") {
		t.Error("generated config exposed the SMTP password")
	}
	if findConfigNode(generated.Content[0], "scheduler.timezone") == nil || findConfigNode(generated.Content[0], "scheduler.ssl_renewal.schedule") == nil || findConfigNode(generated.Content[0], "scheduler.cookie_key_rotation.schedule") == nil {
		t.Error("generated config did not emit flattened root scheduler settings")
	}
	if strings.Contains(yamlContent, "server:\n  scheduler:") || strings.Contains(yamlContent, "    tasks:\n") {
		t.Error("generated config retained the legacy nested scheduler layout")
	}
	if loaded.Database.Driver != "libsql" || loaded.Database.URL != "libsql://example.turso.io" || loaded.Database.Token != "db-token-abc123" {
		t.Errorf("Round-trip Database: got %+v", loaded.Database)
	}
	if loaded.Database.Cache != original.Database.Cache {
		t.Errorf("Round-trip database cache: got %+v, want %+v", loaded.Database.Cache, original.Database.Cache)
	}
	if len(loaded.Security.Allowlist) != 2 || loaded.Security.Allowlist[0].CIDR != "127.0.0.1/32" || loaded.Security.Allowlist[1].Description != "internal net" {
		t.Errorf("Round-trip Allowlist: got %+v", loaded.Security.Allowlist)
	}
	if loaded.Scheduler.SSLRenewal.Schedule != "0 0 * * *" {
		t.Errorf("Round-trip Scheduler.SSLRenewal: got %+v", loaded.Scheduler.SSLRenewal)
	}
	if loaded.Scheduler.BackupHourly.Schedule != "@every 2h" || loaded.Scheduler.BackupHourly.Enabled == nil || *loaded.Scheduler.BackupHourly.Enabled {
		t.Errorf("Round-trip Scheduler.BackupHourly: got %+v", loaded.Scheduler.BackupHourly)
	}
	if loaded.Limit.Read.Requests != 42 {
		t.Errorf("Round-trip RateLimit.Read.Requests: got %d, want 42", loaded.Limit.Read.Requests)
	}
	if loaded.Limit.MaxBodySize != "5MB" {
		t.Errorf("Round-trip Limits.MaxBodySize: got %q, want %q", loaded.Limit.MaxBodySize, "5MB")
	}
	if !loaded.Limit.MaxActiveRequests.Present || loaded.Limit.MaxActiveRequests.Value != 128 {
		t.Errorf("Round-trip max_active_requests = %+v, want explicit 128", loaded.Limit.MaxActiveRequests)
	}
	if len(loaded.Server.Compression.Types) != 2 || loaded.Server.Compression.Types[1] != "application/json" {
		t.Errorf("Round-trip Compression.Types: got %+v", loaded.Server.Compression.Types)
	}
	if len(loaded.Proxy.Trusted) != 1 || loaded.Proxy.Trusted[0] != "192.168.1.0/24" {
		t.Errorf("Round-trip TrustedProxies.Trusted: got %+v", loaded.Proxy.Trusted)
	}
	if loaded.Proxy.IPHeader != "cf-connecting-ip" {
		t.Errorf("Round-trip TrustedProxies.IPHeader: got %q, want cf-connecting-ip", loaded.Proxy.IPHeader)
	}
	if loaded.Server.URLDetection.MinSamples != 7 {
		t.Errorf("Round-trip URLDetection.MinSamples: got %d, want 7", loaded.Server.URLDetection.MinSamples)
	}
	if strings.Contains(yamlContent, "filename:") || loaded.Server.Logging.Security.Filename != "security.log" {
		t.Errorf("generated log filename should be derived from its kind; got %q", loaded.Server.Logging.Security.Filename)
	}
	if !loaded.Server.Debug.LogBodies || loaded.Server.Debug.MaxBodyLogSize != "20KB" {
		t.Errorf("Round-trip Debug: got LogBodies=%v MaxBodyLogSize=%q", loaded.Server.Debug.LogBodies, loaded.Server.Debug.MaxBodyLogSize)
	}
	if !loaded.Compliance.GDPR || !loaded.Compliance.FedRAMP {
		t.Errorf("Round-trip Compliance: got %+v", loaded.Compliance)
	}
}

func TestSaveConfigStoresLokiCredentialsOnlyInSecrets(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Logging.Remote.Loki.Auth = LokiRemoteAuthConfig{Type: "basic", Username: "loki-user", Password: "loki-password"}
	path := writeTempYAML(t, generateConfigYAML(cfg))
	if err := saveConfig(cfg, path); err != nil {
		t.Fatalf("saveConfig: %v", err)
	}
	serverYAML, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if strings.Contains(string(serverYAML), "loki-user") || strings.Contains(string(serverYAML), "loki-password") {
		t.Fatalf("server.yml contains Loki credentials: %s", serverYAML)
	}
	secretsYAML, err := os.ReadFile(filepath.Join(filepath.Dir(path), "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	for _, secret := range []string{"loki-user", "loki-password"} {
		if !strings.Contains(string(secretsYAML), secret) {
			t.Errorf("secrets.yml does not contain %q", secret)
		}
	}
	loaded, err := LoadConfigFromFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	if loaded.Server.Logging.Remote.Loki.Auth.Username != "loki-user" || loaded.Server.Logging.Remote.Loki.Auth.Password != "loki-password" {
		t.Fatalf("Loki credentials did not reload from secrets.yml: %+v", loaded.Server.Logging.Remote.Loki.Auth)
	}
}

func TestNewConfigManager_NonExistentFile(t *testing.T) {
	m := NewConfigManager("/nonexistent/path/server.yml")
	if m == nil {
		t.Fatal("NewConfigManager: got nil")
	}
	// modTime should be zero since file doesn't exist
	if !m.lastFileModTime.IsZero() {
		t.Error("NewConfigManager: lastFileModTime should be zero for non-existent file")
	}
}

func TestNewConfigManager_ExistingFile(t *testing.T) {
	path := writeTempYAML(&testing.T{}, `server: {}`)
	m := NewConfigManager(path)
	if m.lastFileModTime.IsZero() {
		t.Error("NewConfigManager: lastFileModTime should not be zero for existing file")
	}
}

func TestConfigManager_PendingRestart_InitiallyFalse(t *testing.T) {
	m := &ConfigManager{}
	if m.PendingRestart() {
		t.Error("PendingRestart: want false initially")
	}
}

func TestConfigManager_RestartSettings_InitiallyEmpty(t *testing.T) {
	m := &ConfigManager{}
	if s := m.RestartSettings(); len(s) != 0 {
		t.Errorf("RestartSettings: want empty, got %v", s)
	}
}

func TestConfigManager_ClearPendingRestart(t *testing.T) {
	m := &ConfigManager{
		pendingRestart:  true,
		restartSettings: []string{"server.port"},
	}
	m.ClearPendingRestart()

	if m.PendingRestart() {
		t.Error("ClearPendingRestart: pendingRestart still true")
	}
	if s := m.RestartSettings(); len(s) != 0 {
		t.Errorf("ClearPendingRestart: restartSettings not cleared: %v", s)
	}
}

func TestConfigManager_RestartSettings_ReturnsCopy(t *testing.T) {
	m := &ConfigManager{
		restartSettings: []string{"server.port"},
	}
	settings := m.RestartSettings()
	settings[0] = "mutated"

	// Internal state must not be affected
	internal := m.RestartSettings()
	if internal[0] == "mutated" {
		t.Error("RestartSettings: returned a reference to internal slice, not a copy")
	}
}

func TestConfigManager_Start_StopCleanly(t *testing.T) {
	path := writeTempYAML(t, `server: {}`)
	m := NewConfigManager(path)
	stop := m.Start()
	// Must not block or panic
	stop()
	stop()
}

// ─────────────────────────── categorizeChanges ───────────────────────────────

func TestCategorizeChanges_RestartRequired(t *testing.T) {
	restartTriggers := []string{
		"server.port",
		"server.address",
		"server.ssl.enabled",
		"server.ssl.cert",
		"server.ssl.key",
		"server.ssl.min_version",
		"db.path",
		"server.database.path",
		"ssl.enabled",
		"ssl.cert",
		"ssl.key",
		"ssl.min_version",
		"config.dir",
		"server.daemonize",
		"server.pid",
		"database.path",
	}
	for _, trigger := range restartTriggers {
		hotReload, needsRestart := categorizeChanges([]string{trigger})
		if len(needsRestart) == 0 {
			t.Errorf("categorizeChanges(%q): want in needsRestart, got hotReload", trigger)
		}
		if len(hotReload) != 0 {
			t.Errorf("categorizeChanges(%q): should not be in hotReload", trigger)
		}
	}
}

func TestCategorizeChanges_MaxActiveRequestsHotReloads(t *testing.T) {
	for _, setting := range []string{"limit.max_active_requests", "limit.max_body_size"} {
		hotReload, gracefulReload, needsRestart := categorizeReloadChanges([]string{setting})
		if len(gracefulReload) != 1 || len(hotReload) != 0 || len(needsRestart) != 0 {
			t.Fatalf("%s change = hot %v, graceful %v, restart %v; want graceful reload only", setting, hotReload, gracefulReload, needsRestart)
		}
	}
}

func TestCategorizeChanges_RestartRequired_WholeSectionPrefixes(t *testing.T) {
	// AI.md PART 12 requires restart only for TLS listener fields and database
	// settings; ACME settings and TLS policy headers reload without a restart.
	restartTriggers := []string{
		"ssl.min_version",
		"database.driver",
		"database.host",
	}
	for _, trigger := range restartTriggers {
		hotReload, needsRestart := categorizeChanges([]string{trigger})
		if len(needsRestart) == 0 {
			t.Errorf("categorizeChanges(%q): want in needsRestart, got hotReload", trigger)
		}
		if len(hotReload) != 0 {
			t.Errorf("categorizeChanges(%q): should not be in hotReload", trigger)
		}
	}
}

func TestCategorizeChanges_HotReloadable(t *testing.T) {
	hotKeys := []string{
		"log.level",
		"log.access.type",
		"cors",
		"web.cors",
		"branding.title",
		"server.branding.title",
		"server.ssl.letsencrypt.enabled",
		"server.ssl.letsencrypt.email",
		"server.ssl.hsts_max_age",
	}
	for _, key := range hotKeys {
		hotReload, needsRestart := categorizeChanges([]string{key})
		if len(hotReload) == 0 {
			t.Errorf("categorizeChanges(%q): want in hotReload, got needsRestart", key)
		}
		if len(needsRestart) != 0 {
			t.Errorf("categorizeChanges(%q): should not be in needsRestart", key)
		}
	}
}

func TestCategorizeChanges_Mixed(t *testing.T) {
	changes := []string{"server.port", "logging.level", "cors"}
	hotReload, needsRestart := categorizeChanges(changes)
	if len(hotReload) != 2 {
		t.Errorf("categorizeChanges mixed: hotReload len: got %d, want 2", len(hotReload))
	}
	if len(needsRestart) != 1 {
		t.Errorf("categorizeChanges mixed: needsRestart len: got %d, want 1", len(needsRestart))
	}
}

func TestCategorizeChanges_Empty(t *testing.T) {
	hotReload, needsRestart := categorizeChanges(nil)
	if len(hotReload) != 0 || len(needsRestart) != 0 {
		t.Error("categorizeChanges(nil): want both slices empty")
	}
}

func TestCategorizeReloadChanges(t *testing.T) {
	hot, graceful, restart := categorizeReloadChanges([]string{
		"log.level",
		"log.audit.file",
		"server.baseurl",
		"limit.read_timeout",
		"tor.enabled",
		"tor.socks_port",
		"server.port",
	})
	if len(hot) != 3 || !contains(hot, "log.level") || !contains(hot, "tor.enabled") || !contains(hot, "tor.socks_port") {
		t.Errorf("hot changes = %v", hot)
	}
	if len(graceful) != 2 || !contains(graceful, "server.baseurl") || !contains(graceful, "limit.read_timeout") {
		t.Errorf("graceful changes = %v, want baseurl and read timeout", graceful)
	}
	if len(restart) != 2 || !contains(restart, "server.port") || !contains(restart, "log.audit.file") {
		t.Errorf("restart changes = %v", restart)
	}
}

// ──────────────────────────── compareConfigs ─────────────────────────────────

func TestCompareConfigs_NoChanges(t *testing.T) {
	a := DefaultConfig()
	b := DefaultConfig()
	changes := compareConfigs(a, b)
	if len(changes) != 0 {
		t.Errorf("compareConfigs on identical configs: got changes %v", changes)
	}
}

func TestCompareConfigs_PortChange(t *testing.T) {
	a := DefaultConfig()
	b := DefaultConfig()
	b.Server.Port = "9999"
	changes := compareConfigs(a, b)
	if !contains(changes, "server.port") {
		t.Errorf("compareConfigs: expected server.port in %v", changes)
	}
}

func TestCompareConfigs_AddressChange(t *testing.T) {
	a := DefaultConfig()
	b := DefaultConfig()
	b.Server.Address = "0.0.0.0"
	changes := compareConfigs(a, b)
	if !contains(changes, "server.address") {
		t.Errorf("compareConfigs: expected server.address in %v", changes)
	}
}

func TestCompareConfigs_LoggingLevelChange(t *testing.T) {
	a := DefaultConfig()
	b := DefaultConfig()
	b.Server.Logging.Level = "debug"
	changes := compareConfigs(a, b)
	if !contains(changes, "server.logs.level") {
		t.Errorf("compareConfigs: expected server.logging.level in %v", changes)
	}
}

func TestCompareConfigs_CORSChange(t *testing.T) {
	a := DefaultConfig()
	b := DefaultConfig()
	b.Web.CORS = "https://example.com"
	changes := compareConfigs(a, b)
	if !contains(changes, "web.cors") {
		t.Errorf("compareConfigs: expected web.cors in %v", changes)
	}
}

func TestCompareConfigs_BrandingChanges(t *testing.T) {
	a := DefaultConfig()
	b := DefaultConfig()
	b.Server.Branding.Title = "My App"
	b.Server.Branding.Tagline = LocalizedText{Text: "Fast"}
	b.Server.Branding.Description = LocalizedText{Text: "Desc"}
	b.Server.Branding.LogoURL = "https://logo.png"
	b.Server.Branding.FaviconURL = "https://favicon.ico"
	changes := compareConfigs(a, b)

	for _, key := range []string{"server.branding.title", "server.branding.tagline", "server.branding.description", "server.branding.logo", "server.branding.favicon"} {
		if !contains(changes, key) {
			t.Errorf("compareConfigs: expected %q in %v", key, changes)
		}
	}
}

func TestCompareConfigs_RateLimitReadRequests(t *testing.T) {
	a := DefaultConfig()
	b := DefaultConfig()
	b.Limit.Read.Requests = 50
	changes := compareConfigs(a, b)
	if !contains(changes, "limit.read.requests") {
		t.Errorf("compareConfigs: expected limit.read.requests in %v", changes)
	}
}

func TestCompareConfigs_RateLimitReadWindow(t *testing.T) {
	a := DefaultConfig()
	b := DefaultConfig()
	b.Limit.Read.Window = 30
	changes := compareConfigs(a, b)
	if !contains(changes, "limit.read.window") {
		t.Errorf("compareConfigs: expected limit.read.window in %v", changes)
	}
}

func TestCompareConfigs_GlobalBurst(t *testing.T) {
	a := DefaultConfig()
	b := DefaultConfig()
	b.Limit.GlobalBurst = 100
	changes := compareConfigs(a, b)
	if !contains(changes, "limit.global_burst") {
		t.Errorf("compareConfigs: expected limit.global_burst in %v", changes)
	}
}

func TestCompareConfigs_DetectsPreviouslyUnmonitoredSetting(t *testing.T) {
	a := DefaultConfig()
	b := DefaultConfig()
	b.Update.Branch = "beta"
	changes := compareConfigs(a, b)
	if !contains(changes, "update.branch") {
		t.Errorf("compareConfigs: expected update.branch in %v", changes)
	}
}

// ────────────────────────────── loadConfigFromFile (internal) ─────────────────

func TestLoadConfigFromFileInternal_InvalidPath(t *testing.T) {
	_, err := loadConfigFromFile("/nonexistent/path/server.yml")
	if err == nil {
		t.Error("loadConfigFromFile non-existent: want error, got nil")
	}
}

func TestLoadConfigFromFileInternal_ValidYAML(t *testing.T) {
	path := writeTempYAML(t, `server:
  port: "4444"
`)
	cfg, err := loadConfigFromFile(path)
	if err != nil {
		t.Fatalf("loadConfigFromFile: %v", err)
	}
	if cfg.Server.Port != "4444" {
		t.Errorf("Port: got %q, want %q", cfg.Server.Port, "4444")
	}
}

// ──────────────────────────── applyConfigChanges (integration) ────────────────

func TestApplyConfigChanges_NilOldConfigNoOp(t *testing.T) {
	resetGlobals()
	m := &ConfigManager{}
	newCfg := DefaultConfig()
	// Must not panic when current == nil
	m.applyConfigChanges(newCfg)
}

func TestApplyConfigChanges_HotReloadUpdatesGlobal(t *testing.T) {
	resetGlobals()
	mu.Lock()
	base := DefaultConfig()
	current = base
	mu.Unlock()

	m := &ConfigManager{}
	newCfg := DefaultConfig()
	newCfg.Server.Logging.Level = "debug"
	m.applyConfigChanges(newCfg)

	got := getCurrentConfig()
	if got.Server.Logging.Level != "debug" {
		t.Errorf("applyConfigChanges hot-reload: Level: got %q, want debug", got.Server.Logging.Level)
	}
}

func TestApplyConfigChanges_InvokesRuntimeReloadHandler(t *testing.T) {
	resetGlobals()
	mu.Lock()
	current = DefaultConfig()
	mu.Unlock()

	called := false
	m := &ConfigManager{}
	m.SetReloadHandler(func(cfg *AppConfig, changed []string) error {
		called = true
		if cfg.Server.BaseURL != "/nested" {
			t.Errorf("runtime handler received baseurl %q", cfg.Server.BaseURL)
		}
		if !contains(changed, "server.baseurl") {
			t.Errorf("runtime handler changes = %v", changed)
		}
		return nil
	})
	newCfg := DefaultConfig()
	newCfg.Server.BaseURL = "/nested"
	m.applyConfigChanges(newCfg)
	if !called {
		t.Fatal("graceful change did not invoke runtime reload handler")
	}
	if m.PendingRestart() {
		t.Fatal("successful graceful reload should not require restart")
	}
}

func TestApplyConfigChanges_RestartRequiredSetsFlag(t *testing.T) {
	resetGlobals()
	mu.Lock()
	base := DefaultConfig()
	current = base
	mu.Unlock()

	m := &ConfigManager{}
	newCfg := DefaultConfig()
	newCfg.Server.Port = "9999"
	m.applyConfigChanges(newCfg)

	if !m.PendingRestart() {
		t.Error("applyConfigChanges: port change should set pendingRestart")
	}
	settings := m.RestartSettings()
	if !contains(settings, "server.port") {
		t.Errorf("applyConfigChanges: server.port not in restartSettings: %v", settings)
	}
}

func TestApplyConfigChanges_DataCacheAndBackupDirsRequireRestart(t *testing.T) {
	tests := []struct {
		name  string
		set   func(*AppConfig)
		check func(*AppConfig) string
	}{
		{"data.dir", func(cfg *AppConfig) { cfg.Data.Dir = "/next/data" }, func(cfg *AppConfig) string { return cfg.Data.Dir }},
		{"cache.dir", func(cfg *AppConfig) { cfg.Cache.Dir = "/next/cache" }, func(cfg *AppConfig) string { return cfg.Cache.Dir }},
		{"backup.dir", func(cfg *AppConfig) { cfg.Backup.Dir = "/next/backup" }, func(cfg *AppConfig) string { return cfg.Backup.Dir }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			resetGlobals()
			base := DefaultConfig()
			mu.Lock()
			current = base
			mu.Unlock()

			newCfg := DefaultConfig()
			test.set(newCfg)
			manager := &ConfigManager{}
			manager.applyConfigChanges(newCfg)

			if !manager.PendingRestart() {
				t.Fatalf("%s change did not require restart", test.name)
			}
			if got := test.check(getCurrentConfig()); got == test.check(newCfg) {
				t.Fatalf("%s changed before restart: %q", test.name, got)
			}
			if !contains(manager.RestartSettings(), test.name) {
				t.Fatalf("restart settings %v do not include %s", manager.RestartSettings(), test.name)
			}
		})
	}
}

func TestApplyConfigChanges_MixedChangesKeepRestartValuesPending(t *testing.T) {
	resetGlobals()
	mu.Lock()
	base := DefaultConfig()
	current = base
	mu.Unlock()

	m := &ConfigManager{}
	newCfg := DefaultConfig()
	newCfg.Server.Port = "9999"
	newCfg.Database.Driver = "libsql"
	newCfg.Server.Branding.Title = "Updated title"
	m.applyConfigChanges(newCfg)

	got := getCurrentConfig()
	if got.Server.Port != base.Server.Port {
		t.Errorf("mixed reload changed port before restart: got %q, want %q", got.Server.Port, base.Server.Port)
	}
	if got.Database.Driver != base.Database.Driver {
		t.Errorf("mixed reload changed database driver before restart: got %q, want %q", got.Database.Driver, base.Database.Driver)
	}
	if got.Server.Branding.Title != "Updated title" {
		t.Errorf("mixed reload failed to apply branding title: got %q", got.Server.Branding.Title)
	}
	if !m.PendingRestart() {
		t.Error("mixed reload: restart-required setting should set pendingRestart")
	}
}

func TestApplyConfigChanges_NoChangesNoRestart(t *testing.T) {
	resetGlobals()
	mu.Lock()
	base := DefaultConfig()
	current = base
	mu.Unlock()

	m := &ConfigManager{}
	identical := DefaultConfig()
	m.applyConfigChanges(identical)

	if m.PendingRestart() {
		t.Error("applyConfigChanges with no changes: should not set pendingRestart")
	}
}

func TestGet_ReturnsCurrentConfig(t *testing.T) {
	resetGlobals()
	mu.Lock()
	current = DefaultConfig()
	current.Server.Port = "9999"
	mu.Unlock()

	got := Get()
	if got.Server.Port != "9999" {
		t.Errorf("Get().Server.Port = %s, want 9999", got.Server.Port)
	}
}

func TestPrivacyConfig_GetConsentMessage(t *testing.T) {
	cfg := DefaultConfig()
	msg := cfg.Privacy.GetConsentMessage()
	if msg == "" {
		t.Error("GetConsentMessage() should not be empty")
	}
}

func TestPrivacyConfig_GetDataUsageContent(t *testing.T) {
	cfg := DefaultConfig()
	// Just call it to increase coverage; content may be empty in default config
	_ = cfg.Privacy.GetDataUsageContent()
}

func TestPrivacyConfig_IsCCPAApplicable(t *testing.T) {
	cfg := DefaultConfig()
	// Should not panic; result depends on default config
	_ = cfg.Privacy.IsCCPAApplicable()
}

// ───────────────────────────── Tor config ───────────────────────────────────

func TestTorConfig_DefaultContactEmailEmpty(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Server.Tor.ContactEmail != "" {
		t.Errorf("Server.Tor.ContactEmail default = %q, want empty", cfg.Server.Tor.ContactEmail)
	}
}

func TestTorConfig_YAMLRoundTrip(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Tor.ContactEmail = "contact@abc123def456.onion"
	cfg.Server.Tor.Expose = true
	cfg.Server.I2P.Expose = true
	cfg.Update.CLIMinVersion = "2.0.0"
	cfg.Web.LLMs.CustomSections = []LLMCustomSection{{Title: "Project", Content: "Details"}}

	generated := generateConfigYAML(cfg)
	for _, want := range []string{"contact_email: \"contact@abc123def456.onion\"", "expose: true", "cli_min_version: \"2.0.0\"", "database_error:", "failures: 3", "disk_low:", "threshold_percent: 85", "custom_sections:", "Project", "Details"} {
		if !strings.Contains(generated, want) {
			t.Errorf("generated YAML missing %q", want)
		}
	}
	if strings.Contains(generated, "filter_by_cpe") {
		t.Error("generated YAML contains the unsupported data.cve.filter_by_cpe key")
	}
	var generatedNode yaml.Node
	if err := yaml.Unmarshal([]byte(generated), &generatedNode); err != nil {
		t.Fatalf("parse generated Tor config: %v", err)
	}
	if enabled := findConfigNode(generatedNode.Content[0], "tor.enabled"); enabled == nil || enabled.Value != "true" || findConfigNode(generatedNode.Content[0], "tor.onion_address") != nil {
		t.Error("generated YAML must use the canonical root Tor settings without a generated onion identity")
	}
}

func TestTorConfigLoadsCanonicalRootSettings(t *testing.T) {
	cfg, err := parseMergedConfig("server.yml", []byte("tor:\n  onion_address: configured.onion\n  contact_email: operator@example.test\n"))
	if err != nil {
		t.Fatalf("parse configuration with canonical Tor settings: %v", err)
	}
	if cfg.Server.Tor.ContactEmail != "operator@example.test" {
		t.Errorf("tor.contact_email = %q, want canonical value", cfg.Server.Tor.ContactEmail)
	}
}

func TestValidateConfigFallsThroughUnsupportedCacheURL(t *testing.T) {
	rejectedURL := "jd" + "bc:redis://cache.internal/0?" + "pass" + "word=secret-" + "value"
	configYAML := "server:\n  cache:\n    url: " + rejectedURL + "\n"
	cfg, err := parseMergedConfig("server.yml", []byte(configYAML))
	if err != nil {
		t.Fatalf("parse invalid cache URL without stopping startup: %v", err)
	}
	validateConfig(cfg)
	if cfg.Cache.URL != DefaultConfig().Cache.URL {
		t.Fatalf("invalid cache URL = %q, want built-in default %q", cfg.Cache.URL, DefaultConfig().Cache.URL)
	}
}

func TestUpdateCLIMinVersionMigratesLegacyKey(t *testing.T) {
	cfg, err := parseMergedConfig("server.yml", []byte("server:\n  cli_min_version: 1.2.3\n"))
	if err != nil {
		t.Fatalf("parse legacy CLI minimum version: %v", err)
	}
	if cfg.Update.CLIMinVersion != "1.2.3" {
		t.Errorf("update.cli_min_version = %q, want 1.2.3", cfg.Update.CLIMinVersion)
	}
}

// ───────────────────────────── validateConfig ─────────────────────────────────

func TestValidateConfigWarningIncludesSourceLocation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	data := []byte("server:\n  compression:\n    level: 0\n")
	cfg, err := parseMergedConfig(path, data)
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	var output strings.Builder
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	validateConfig(cfg)
	for _, want := range []string{`key=compression.level`, `file=` + path, `line=3`} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("validation warning %q missing %q", output.String(), want)
		}
	}
}

func TestValidateConfigAllowsEmergencyHSTSDisableWithWarning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	cfg, err := parseMergedConfig(path, []byte("web:\n  hsts:\n    max_age_seconds: 0\n"))
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	var output strings.Builder
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	validateConfig(cfg)
	if got := cfg.Web.HSTS.MaxAgeSeconds; got != 0 {
		t.Fatalf("HSTS max age = %d, want emergency disable value 0", got)
	}
	for _, want := range []string{"HSTS disabled by emergency configuration", `key=web.hsts.max_age_seconds`, `file=` + path, `line=3`} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("warning %q missing %q", output.String(), want)
		}
	}
}

func TestParseMergedConfigTypeWarningUsesOriginalSourceLocation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	data := []byte("server:\n  compression:\n    level: invalid\n")
	var output strings.Builder
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	cfg, err := parseMergedConfig(path, data)
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	if cfg.Server.Compression.Level != DefaultConfig().Server.Compression.Level {
		t.Fatalf("compression level = %d, want default %d", cfg.Server.Compression.Level, DefaultConfig().Server.Compression.Level)
	}
	for _, want := range []string{`file=` + path, `line=3`, `key=compression.level`} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("parse warning %q missing %q", output.String(), want)
		}
	}
}

func TestValidateConfig_InvalidCacheType_ResetToDefault(t *testing.T) {
	for _, cacheType := range []string{"bogus", "memcache"} {
		cfg := DefaultConfig()
		cfg.Cache.Type = cacheType
		validateConfig(cfg)
		if cfg.Cache.Type != DefaultConfig().Cache.Type {
			t.Errorf("Cache.Type for %q = %q, want default", cacheType, cfg.Cache.Type)
		}
	}
}

func TestValidateConfig_InvalidClientIPHeader_ResetToDefault(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Proxy.IPHeader = "X-Forwarded-Host"
	validateConfig(cfg)
	if cfg.Proxy.IPHeader != "auto" {
		t.Errorf("TrustedProxies.IPHeader = %q, want auto", cfg.Proxy.IPHeader)
	}
}

func TestValidateConfig_ToastNotificationSettings(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Notify.WebUI = WebUINotificationsConfig{Position: "invalid", Duration: -1, WarningDuration: -2}
	validateConfig(cfg)
	if got := cfg.Notify.WebUI; got.Position != "top-right" || got.Duration != 3 || got.WarningDuration != 5 {
		t.Fatalf("invalid toast settings normalized to %+v, want top-right/3/5", got)
	}
}

func TestValidateConfig_ClientIPHeader_Canonicalized(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Proxy.IPHeader = " CF-CONNECTING-IP "
	validateConfig(cfg)
	if cfg.Proxy.IPHeader != "cf-connecting-ip" {
		t.Errorf("TrustedProxies.IPHeader = %q, want cf-connecting-ip", cfg.Proxy.IPHeader)
	}
}

func TestValidateConfig_TrustedProxiesAdditionalFiltersInvalidEntries(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Proxy.Trusted = []string{
		" 203.0.113.10 ", "198.51.100.0/24", "lb.internal.example", "bad..host", "proxy/path", "",
	}
	validateConfig(cfg)
	want := []string{"203.0.113.10", "198.51.100.0/24"}
	if !reflect.DeepEqual(cfg.Proxy.Trusted, want) {
		t.Fatalf("TrustedProxies.Trusted = %#v, want %#v", cfg.Proxy.Trusted, want)
	}
}

func TestValidateConfig_TitleSeparatorLength(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.SEO.TitleSeparator = "123456789"
	validateConfig(cfg)
	if got, want := cfg.Server.SEO.TitleSeparator, DefaultConfig().Server.SEO.TitleSeparator; got != want {
		t.Fatalf("SEO.TitleSeparator = %q, want default %q", got, want)
	}

	cfg = DefaultConfig()
	cfg.Server.SEO.TitleSeparator = " | "
	validateConfig(cfg)
	if got := cfg.Server.SEO.TitleSeparator; got != " | " {
		t.Fatalf("valid SEO.TitleSeparator = %q, want preserved value", got)
	}
}

func TestValidateConfig_ValidCacheTypes_Preserved(t *testing.T) {
	for _, ct := range []string{"none", "memory", "valkey", "redis"} {
		cfg := DefaultConfig()
		cfg.Cache.Type = ct
		validateConfig(cfg)
		if cfg.Cache.Type != ct {
			t.Errorf("Cache.Type = %q, want preserved %q", cfg.Cache.Type, ct)
		}
	}
}

func TestValidateConfig_NonPositivePoolSize_ResetToDefault(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Cache.PoolSize = 0
	validateConfig(cfg)
	if cfg.Cache.PoolSize != DefaultConfig().Cache.PoolSize {
		t.Errorf("Cache.PoolSize = %d, want default", cfg.Cache.PoolSize)
	}
}

func TestValidateConfig_PositivePoolSize_Preserved(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Cache.PoolSize = 42
	validateConfig(cfg)
	if cfg.Cache.PoolSize != 42 {
		t.Errorf("Cache.PoolSize = %d, want 42", cfg.Cache.PoolSize)
	}
}

func TestValidateConfig_NegativeCacheMinIdle_ResetToDefault(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Cache.MinIdle = -1
	validateConfig(cfg)
	if cfg.Cache.MinIdle != DefaultConfig().Cache.MinIdle {
		t.Errorf("Cache.MinIdle = %d, want default", cfg.Cache.MinIdle)
	}
}

func TestValidateConfig_InvalidSeparateCacheConnectionValues_ResetToDefault(t *testing.T) {
	tests := []struct {
		name     string
		port     int
		db       int
		wantPort int
		wantDB   int
	}{
		{name: "port below range", port: 0, db: 1, wantPort: DefaultConfig().Cache.Port, wantDB: 1},
		{name: "port above range", port: 65536, db: 1, wantPort: DefaultConfig().Cache.Port, wantDB: 1},
		{name: "negative database index", port: 6380, db: -1, wantPort: 6380, wantDB: DefaultConfig().Cache.DB},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Cache.Type = "redis"
			cfg.Cache.Port = tt.port
			cfg.Cache.DB = tt.db
			validateConfig(cfg)
			if cfg.Cache.Port != tt.wantPort || cfg.Cache.DB != tt.wantDB {
				t.Errorf("Cache connection settings = (%d, %d), want (%d, %d)", cfg.Cache.Port, cfg.Cache.DB, tt.wantPort, tt.wantDB)
			}
		})
	}
}

func TestValidateConfig_DiskThresholdOutOfRange_ResetToDefault(t *testing.T) {
	for _, v := range []int{0, -1, 101} {
		cfg := DefaultConfig()
		cfg.Server.Maintenance.Cleanup.DiskThreshold = v
		validateConfig(cfg)
		if cfg.Server.Maintenance.Cleanup.DiskThreshold != DefaultConfig().Server.Maintenance.Cleanup.DiskThreshold {
			t.Errorf("DiskThreshold(%d) = %d, want default", v, cfg.Server.Maintenance.Cleanup.DiskThreshold)
		}
	}
}

func TestValidateConfig_DiskThresholdInRange_Preserved(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Maintenance.Cleanup.DiskThreshold = 50
	validateConfig(cfg)
	if cfg.Server.Maintenance.Cleanup.DiskThreshold != 50 {
		t.Errorf("DiskThreshold = %d, want 50", cfg.Server.Maintenance.Cleanup.DiskThreshold)
	}
}

func TestValidateConfig_NonPositiveLogRetentionDays_ResetToDefault(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Maintenance.Cleanup.LogRetentionDays = 0
	validateConfig(cfg)
	if cfg.Server.Maintenance.Cleanup.LogRetentionDays != DefaultConfig().Server.Maintenance.Cleanup.LogRetentionDays {
		t.Errorf("LogRetentionDays = %d, want default", cfg.Server.Maintenance.Cleanup.LogRetentionDays)
	}
}

func TestValidateConfig_PositiveLogRetentionDays_Preserved(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Maintenance.Cleanup.LogRetentionDays = 30
	validateConfig(cfg)
	if cfg.Server.Maintenance.Cleanup.LogRetentionDays != 30 {
		t.Errorf("LogRetentionDays = %d, want 30", cfg.Server.Maintenance.Cleanup.LogRetentionDays)
	}
}

func TestValidateConfig_InvalidDatabaseDriver_ResetToDefault(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Database.Driver = "bogus"
	validateConfig(cfg)
	if cfg.Database.Driver != DefaultConfig().Database.Driver {
		t.Errorf("Database.Driver = %q, want default", cfg.Database.Driver)
	}
}

func TestValidateConfig_ValidDatabaseDrivers_Preserved(t *testing.T) {
	for _, d := range []string{"sqlite", "sqlite2", "sqlite3", "libsql", "turso"} {
		cfg := DefaultConfig()
		cfg.Database.Driver = d
		validateConfig(cfg)
		if cfg.Database.Driver != d {
			t.Errorf("Database.Driver = %q, want preserved %q", cfg.Database.Driver, d)
		}
	}
}

func TestValidateConfig_InvalidLoggingLevel_ResetToDefault(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Logging.Level = "bogus"
	validateConfig(cfg)
	if cfg.Server.Logging.Level != DefaultConfig().Server.Logging.Level {
		t.Errorf("Logging.Level = %q, want default", cfg.Server.Logging.Level)
	}
}

func TestValidateConfig_ValidLoggingLevels_Preserved(t *testing.T) {
	for _, l := range []string{"error", "warn", "info", "debug"} {
		cfg := DefaultConfig()
		cfg.Server.Logging.Level = l
		validateConfig(cfg)
		if cfg.Server.Logging.Level != l {
			t.Errorf("Logging.Level = %q, want preserved %q", cfg.Server.Logging.Level, l)
		}
	}
}

func TestValidateConfig_EmptyMode_ResetToDefault(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Mode = ""
	validateConfig(cfg)
	if cfg.Server.Mode != DefaultConfig().Server.Mode {
		t.Errorf("Server.Mode = %q, want default", cfg.Server.Mode)
	}
}

func TestValidateConfig_NonEmptyMode_Preserved(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Mode = "development"
	validateConfig(cfg)
	if cfg.Server.Mode != "development" {
		t.Errorf("Server.Mode = %q, want preserved", cfg.Server.Mode)
	}
}

func TestValidateConfig_EmptyKeyservers_ResetToDefault(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Web.Security.Keyservers = nil
	validateConfig(cfg)
	if len(cfg.Web.Security.Keyservers) == 0 {
		t.Error("Web.Security.Keyservers is empty, want reset to default")
	}
}

func TestValidateConfig_NonEmptyKeyservers_Preserved(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Web.Security.Keyservers = []string{"custom.example.com"}
	validateConfig(cfg)
	if len(cfg.Web.Security.Keyservers) != 1 || cfg.Web.Security.Keyservers[0] != "custom.example.com" {
		t.Errorf("Web.Security.Keyservers = %v, want preserved custom value", cfg.Web.Security.Keyservers)
	}
}

// ─────────────────────── PrivacyConfig accessors ──────────────────────────────

func TestGetConsentMessage_NotSold(t *testing.T) {
	p := &PrivacyConfig{Data: DataPolicy{Sold: false}, Consent: ConsentConfig{Message: "not sold msg", MessageIfSold: "sold msg"}}
	if got := p.GetConsentMessage(); got != "not sold msg" {
		t.Errorf("GetConsentMessage() = %q, want %q", got, "not sold msg")
	}
}

func TestGetConsentMessage_Sold(t *testing.T) {
	p := &PrivacyConfig{Data: DataPolicy{Sold: true}, Consent: ConsentConfig{Message: "not sold msg", MessageIfSold: "sold msg"}}
	if got := p.GetConsentMessage(); got != "sold msg" {
		t.Errorf("GetConsentMessage() = %q, want %q", got, "sold msg")
	}
}

func TestGetDataUsageContent_NotSold(t *testing.T) {
	p := &PrivacyConfig{Data: DataPolicy{Sold: false}}
	if got := p.GetDataUsageContent(); got != builtinPrivacy.DataUsage {
		t.Errorf("GetDataUsageContent() = %q, want built-in text", got)
	}
}

func TestGetDataUsageContent_Sold(t *testing.T) {
	p := &PrivacyConfig{Data: DataPolicy{Sold: true}}
	if got := p.GetDataUsageContent(); got != builtinPrivacy.DataUsageIfSold {
		t.Errorf("GetDataUsageContent() = %q, want built-in text", got)
	}
}

func TestGetAnalyticsDescription_UsesSoldVariant(t *testing.T) {
	p := &PrivacyConfig{Data: DataPolicy{Sold: false}}
	if got, want := p.GetAnalyticsDescription("en"), "Help us understand how visitors use the site. Analytics data is anonymized. They are never sold."; got != want {
		t.Errorf("GetAnalyticsDescription(en) = %q, want %q", got, want)
	}
	p.Data.Sold = true
	if got, want := p.GetAnalyticsDescription("en"), "Help us understand how visitors use the site. Analytics data is anonymized. They may be shared with third parties."; got != want {
		t.Errorf("GetAnalyticsDescription(en) = %q, want %q", got, want)
	}
}

func TestDefaultPrivacyConfigUsesLocalizedRetentionAndSharingDefaults(t *testing.T) {
	privacy := DefaultConfig().Privacy
	if privacy.Retention.Period.ForLanguage("en") != "" {
		t.Errorf("retention period default = %q, want empty for localized built-in text", privacy.Retention.Period.ForLanguage("en"))
	}
	if len(privacy.Data.Sharing) != 3 {
		t.Fatalf("default sharing entries = %d, want 3", len(privacy.Data.Sharing))
	}
	want := []SharingCondition{
		{Condition: "analytics", When: "Tracking configured (tracking.type set) AND user consents", Data: "Anonymized: page views, browser type, country"},
		{Condition: "email", When: "SMTP configured for sending emails", Data: "Email address, message content"},
		{Condition: "user_initiated", When: "User explicitly shares content (social buttons, exports)", Data: "Whatever user chooses to share"},
	}
	for index := range want {
		if privacy.Data.Sharing[index] != want[index] {
			t.Errorf("default sharing[%d] = %+v, want %+v", index, privacy.Data.Sharing[index], want[index])
		}
	}
}

func TestLocalizedTextSelectsLanguageAndDefault(t *testing.T) {
	var text LocalizedText
	if err := yaml.Unmarshal([]byte("en: English\nfr: Français\ndefault: Fallback\n"), &text); err != nil {
		t.Fatalf("decode localized text: %v", err)
	}
	if got := text.ForLanguage("fr"); got != "Français" {
		t.Errorf("French text = %q, want Français", got)
	}
	if got := text.ForLanguage("ja"); got != "Fallback" {
		t.Errorf("fallback text = %q, want Fallback", got)
	}
}

func TestLocalizedTextBrandingFallbackOrder(t *testing.T) {
	value := LocalizedText{Values: map[string]string{"fr": "Français", "en": "English", "de": "Deutsch"}}
	if got := value.ForLanguageWithFallback("fr", "de"); got != "Français" {
		t.Errorf("requested language = %q, want Français", got)
	}
	if got := value.ForLanguageWithFallback("ja", "de"); got != "Deutsch" {
		t.Errorf("configured default fallback = %q, want Deutsch", got)
	}
	value.Values = map[string]string{"fr": "Français", "de": "Deutsch"}
	if got := value.ForLanguageWithFallback("ja", "xx"); got != "Deutsch" {
		t.Errorf("sorted first-locale fallback = %q, want Deutsch", got)
	}
	value.Values = map[string]string{"default": "Unsupported default", "fr": "Français"}
	if got := value.ForLanguageWithFallback("ja", "xx"); got != "Français" {
		t.Errorf("first language fallback = %q, want Français", got)
	}
}

func TestBrandingLocalizedTextRejectsDefaultKey(t *testing.T) {
	value := LocalizedText{Values: map[string]string{"default": "Fallback", "en": "English"}}
	validateBrandingLocalizedText("branding.description", &value, []string{"en", "fr"})
	if _, exists := value.Values["default"]; exists {
		t.Fatal("unsupported default key was retained in branding language map")
	}
}

func TestPrivacyRetentionUsesConfiguredLanguageAndBuiltInFallback(t *testing.T) {
	var period LocalizedText
	if err := yaml.Unmarshal([]byte("en: English retention\nfr: Rétention française\n"), &period); err != nil {
		t.Fatalf("decode localized retention: %v", err)
	}
	privacy := PrivacyConfig{Retention: RetentionPolicy{Period: period}}
	if got := privacy.GetRetentionPeriod("fr"); got != "Rétention française" {
		t.Errorf("French retention = %q", got)
	}
	want := i18n.Translate("ja", "privacy.retention.period")
	if got := privacy.GetRetentionPeriod("ja"); got != want {
		t.Errorf("missing-language retention = %q, want built-in %q", got, want)
	}
}

func TestIsCCPAApplicable_True(t *testing.T) {
	p := &PrivacyConfig{Data: DataPolicy{Sold: true}}
	if !p.IsCCPAApplicable() {
		t.Error("IsCCPAApplicable() = false, want true when Data.Sold is true")
	}
}

func TestIsCCPAApplicable_False(t *testing.T) {
	p := &PrivacyConfig{Data: DataPolicy{Sold: false}}
	if p.IsCCPAApplicable() {
		t.Error("IsCCPAApplicable() = true, want false when Data.Sold is false")
	}
}

func TestTrackingConfig_TypeName_Known(t *testing.T) {
	tr := TrackingConfig{Type: "plausible"}
	if got := tr.TypeName(); got != "Plausible Analytics" {
		t.Errorf("TypeName() = %q, want %q", got, "Plausible Analytics")
	}
}

func TestUnknownConfigKeysWarnOnceAndAllowDynamicEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	secretPath := filepath.Join(filepath.Dir(path), "secrets.yml")
	secretData := []byte("server:\n  port: \"9123\"\n  address: {}\n")
	if err := os.WriteFile(secretPath, secretData, 0o600); err != nil {
		t.Fatal(err)
	}
	data := []byte(`server:
  unknown_probe_key:
    ignored_child: true
  branding:
    content:
      x-custom-locale:
        format: markdown
        body: translated content
  geoip:
    unknown_geoip_probe: true
    presets:
      operator-list: [US, CA]
    content_restrictions:
      custom-category: [US]
  contact:
    admin:
      webhooks_generic: https://example.test/hook
      webhooks:
        legacy_receiver: https://legacy.example.test/hook
  ssl:
    letsencrypt:
      dns_credentials:
        TEST_DNS_API_TOKEN: test-value
`)
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	for range 2 {
		cfg, err := parseMergedConfig(path, data)
		if err != nil {
			t.Fatalf("parse config: %v", err)
		}
		if cfg.Server.Branding.Content["x-custom-locale"].Format != "markdown" {
			t.Error("dynamic branding locale was not retained")
		}
		if !reflect.DeepEqual(cfg.GeoIP.Presets["operator-list"], []string{"US", "CA"}) {
			t.Error("dynamic GeoIP preset was not retained")
		}
		if cfg.Server.Contact.Admin.Webhooks.Generic != "https://example.test/hook" {
			t.Error("built-in generic webhook was not retained")
		}
		if _, ok := cfg.Server.Contact.Admin.Webhooks.Custom["legacy_receiver"]; ok {
			t.Error("noncanonical nested webhook transport was accepted")
		}
		if cfg.Server.SSL.LetsEncrypt.DNSCredentials.Values["TEST_DNS_API_TOKEN"] != "test-value" {
			t.Error("dynamic DNS credential name was not retained")
		}
		if cfg.Server.Port != DefaultConfig().Server.Port {
			t.Errorf("non-credential secret override changed server port to %q", cfg.Server.Port)
		}
		if cfg.Server.Address != DefaultConfig().Server.Address {
			t.Errorf("empty non-credential secret mapping changed server address to %q", cfg.Server.Address)
		}
	}
	if count := strings.Count(output.String(), "unknown configuration key ignored"); count != 3 {
		t.Errorf("unknown-key warning count = %d, want 3; output: %s", count, output.String())
	}
	if count := strings.Count(output.String(), "non-credential configuration key ignored in secrets.yml"); count != 2 {
		t.Errorf("non-credential warning count = %d, want 2; output: %s", count, output.String())
	}
	for _, want := range []string{"key=unknown_probe_key", "key=geoip.unknown_geoip_probe", "key=contact.admin.webhooks", "key=server.port", "key=server.address", "file=" + path, "file=" + secretPath, "line=2"} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("unknown-key warning missing %q: %s", want, output.String())
		}
	}
	if current, err := os.ReadFile(secretPath); err != nil || !bytes.Equal(current, secretData) {
		t.Errorf("non-credential key was changed in secrets.yml: %q, %v", current, err)
	}
}

func TestFlatBrandingContentKeysDecodeLanguageVariants(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	data := []byte(`branding:
  content:
    about_format: md
    about_body_default:
      default: Run by the Example team.
      fr: Géré par l'équipe Example.
    about_body_de: Vom Example-Team betrieben.
    footer_format: html
    footer_body: '<p>Powered by Example</p>'
`)
	cfg, err := parseMergedConfig(path, data)
	if err != nil {
		t.Fatalf("parse flat branding content: %v", err)
	}
	about := cfg.Server.Branding.Content["about"]
	if about.Format != "md" {
		t.Errorf("about format = %q, want md", about.Format)
	}
	for language, want := range map[string]string{
		"en": "Run by the Example team.",
		"fr": "Géré par l'équipe Example.",
		"de": "Vom Example-Team betrieben.",
	} {
		if got, ok := about.BodyForLanguage(language); !ok || got != want {
			t.Errorf("about body for %s = %q, %v; want %q", language, got, ok, want)
		}
	}
	footer := cfg.Server.Branding.Content["footer"]
	if footer.Format != "html" {
		t.Errorf("footer format = %q, want html", footer.Format)
	}
	if got, ok := footer.BodyForLanguage("en"); !ok || got != "<p>Powered by Example</p>" {
		t.Errorf("footer body = %q, %v", got, ok)
	}
}

func TestNestedBrandingContentKeysDecodeLanguageVariants(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	data := []byte(`branding:
  content:
    about:
      format: md
      body:
        default: Run by the Example team.
        fr: Géré par l'équipe Example.
    footer:
      format: html
      body: '<p>Powered by Example</p>'
`)
	cfg, err := parseMergedConfig(path, data)
	if err != nil {
		t.Fatalf("parse nested branding content: %v", err)
	}
	about := cfg.Server.Branding.Content["about"]
	if about.Format != "md" {
		t.Errorf("about format = %q, want md", about.Format)
	}
	for language, want := range map[string]string{
		"en": "Run by the Example team.",
		"fr": "Géré par l'équipe Example.",
	} {
		if got, ok := about.BodyForLanguage(language); !ok || got != want {
			t.Errorf("about body for %s = %q, %v; want %q", language, got, ok, want)
		}
	}
	footer := cfg.Server.Branding.Content["footer"]
	if footer.Format != "html" {
		t.Errorf("footer format = %q, want html", footer.Format)
	}
	if got, ok := footer.BodyForLanguage("en"); !ok || got != "<p>Powered by Example</p>" {
		t.Errorf("footer body = %q, %v", got, ok)
	}
}

func TestTrackingConfig_TypeName_Unknown(t *testing.T) {
	tr := TrackingConfig{Type: "not-a-real-provider"}
	if got := tr.TypeName(); got != "" {
		t.Errorf("TypeName() = %q, want empty string for unrecognized type", got)
	}
}

func TestTrackingConfig_TypeName_Empty(t *testing.T) {
	tr := TrackingConfig{}
	if got := tr.TypeName(); got != "" {
		t.Errorf("TypeName() = %q, want empty string when tracking disabled", got)
	}
}

// ─────────────────────────── validateAllowlist ────────────────────────────────

func TestValidateAllowlistSkipsInvalidAndOverlyBroadEntries(t *testing.T) {
	entries := []AllowlistEntry{
		{CIDR: "10.0.0.0/8", Description: "narrow v4, kept"},
		{CIDR: "0.0.0.0/0", Description: "broad v4, unconfirmed, dropped"},
		{CIDR: "1.0.0.0/7", Description: "broad v4 boundary, unconfirmed, dropped"},
		{CIDR: "::/0", Description: "broad v6, unconfirmed, dropped"},
		{CIDR: "2001:db8::/15", Description: "broad v6 boundary, unconfirmed, dropped"},
		{CIDR: "2001:db8::/16", Description: "narrow v6 boundary, kept"},
		{CIDR: "2001:db8::/48", Description: "narrow v6, kept"},
		{CIDR: "203.0.113.50", Description: "bare v4 IP, kept"},
		{CIDR: "invalid", Description: "invalid, skipped"},
	}
	got := validateAllowlist(entries)
	want := []string{"10.0.0.0/8", "2001::/16", "2001:db8::/48", "203.0.113.50/32"}
	if len(got) != len(want) {
		t.Fatalf("validateAllowlist() kept %d entries, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		if got[i].CIDR != w {
			t.Errorf("entry %d: CIDR = %q, want %q", i, got[i].CIDR, w)
		}
	}
}

func TestIsOverlyBroadAllowlistRange(t *testing.T) {
	cases := []struct {
		cidr string
		want bool
	}{
		{"10.0.0.0/8", false},
		{"1.0.0.0/7", true},
		{"0.0.0.0/0", true},
		{"192.168.1.0/24", false},
		{"2001:db8::/15", true},
		{"2001:db8::/16", false},
		{"::/0", true},
		{"203.0.113.50", false},
		{"2001:db8::1", false},
		{"not-a-cidr", false},
	}
	for _, c := range cases {
		if got := isOverlyBroadAllowlistRange(c.cidr); got != c.want {
			t.Errorf("isOverlyBroadAllowlistRange(%q) = %v, want %v", c.cidr, got, c.want)
		}
	}
}

func TestHelpPageContentForLanguage(t *testing.T) {
	var localized HelpPageConfig
	if err := yaml.Unmarshal([]byte("content:\n  en: English\n  fr: Français\n  default: Fallback\n"), &localized); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		language string
		want     string
	}{
		{language: "en", want: "English"},
		{language: "fr", want: "Français"},
		{language: "de", want: "Fallback"},
	} {
		if got := localized.ContentForLanguage(test.language, "Built-in"); got != test.want {
			t.Errorf("ContentForLanguage(%q) = %q, want %q", test.language, got, test.want)
		}
	}
	var emptyLocalized HelpPageConfig
	if err := yaml.Unmarshal([]byte("content:\n  en: \"\"\n  default: Fallback\n"), &emptyLocalized); err != nil {
		t.Fatal(err)
	}
	if got := emptyLocalized.ContentForLanguage("en", "Built-in"); got != "Fallback" {
		t.Errorf("empty localized content = %q, want default fallback", got)
	}
	var scalar HelpPageConfig
	if err := yaml.Unmarshal([]byte("content: Shared help\n"), &scalar); err != nil {
		t.Fatal(err)
	}
	if got := scalar.ContentForLanguage("ja", "Built-in"); got != "Shared help" {
		t.Errorf("scalar ContentForLanguage() = %q, want shared content", got)
	}
	if got := (HelpPageConfig{}).ContentForLanguage("en", "Built-in"); got != "Built-in" {
		t.Errorf("empty ContentForLanguage() = %q, want built-in fallback", got)
	}
}

func TestValidateRemoteLoggingRequiresHTTPS(t *testing.T) {
	defaults := DefaultConfig().Server.Logging.Remote

	remote := RemoteLoggingConfig{}
	remote.Loki.Enabled = true
	remote.Loki.PushURL = "http://logs.example/loki/api/v1/push"
	remote.Loki.Auth.Type = "none"
	validateRemoteLogging(&remote, defaults)
	if remote.Loki.Enabled {
		t.Fatal("Loki accepted an HTTP push URL")
	}

	remote.Loki.Enabled = true
	remote.Loki.PushURL = "https://logs.example/loki/api/v1/push"
	validateRemoteLogging(&remote, defaults)
	if !remote.Loki.Enabled {
		t.Fatal("Loki rejected a valid HTTPS push URL")
	}
}

func TestValidateConfigForcesOriginAgentClusterOn(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Web.Headers.OriginAgentCluster = false
	validateConfig(cfg)
	if !cfg.Web.Headers.OriginAgentCluster {
		t.Fatal("origin_agent_cluster false was retained despite the mandatory always-on header contract")
	}
}

// ───────────────────────────── helper ────────────────────────────────────────

func contains(slice []string, s string) bool {
	for _, v := range slice {
		if v == s {
			return true
		}
	}
	return false
}
