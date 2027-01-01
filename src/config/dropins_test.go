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

func TestMergeConfigNodesEmptyValuesUseDocumentedSemantics(t *testing.T) {
	parseRoot := func(source string) *yaml.Node {
		t.Helper()
		var document yaml.Node
		if err := yaml.Unmarshal([]byte(source), &document); err != nil {
			t.Fatalf("parse configuration fixture: %v", err)
		}
		if len(document.Content) != 1 {
			t.Fatal("configuration fixture has no root node")
		}
		return document.Content[0]
	}

	base := parseRoot(`db:
  user: lower-user
  url: postgres://db.example/app
web:
  cors: https://lower.example
compliance:
  standards: [gdpr]
branding:
  content:
    tagline:
      body: Lower text
`)
	upper := parseRoot(`db:
  user: ""
  url: ""
web:
  cors: ""
compliance:
  standards: []
branding:
  content:
    tagline:
      body: ""
`)
	pruneEmptyConfigValues(upper, "")
	var overrides []configOverride
	mergeConfigNodes(base, upper, "", "server.d/10-test.yml", map[string]string{}, map[string]configSourceLocation{}, &overrides)

	encoded, err := yaml.Marshal(base)
	if err != nil {
		t.Fatalf("marshal merged configuration: %v", err)
	}
	var merged map[string]any
	if err := yaml.Unmarshal(encoded, &merged); err != nil {
		t.Fatalf("decode merged configuration: %v", err)
	}
	db := merged["db"].(map[string]any)
	if db["user"] != "lower-user" {
		t.Errorf("empty db.user = %#v, want lower-layer value", db["user"])
	}
	if db["url"] != "" {
		t.Errorf("empty db.url = %#v, want explicit empty value", db["url"])
	}
	web := merged["web"].(map[string]any)
	if web["cors"] != "" {
		t.Errorf("empty web.cors = %#v, want explicit empty value", web["cors"])
	}
	compliance := merged["compliance"].(map[string]any)
	if standards := compliance["standards"].([]any); len(standards) != 0 {
		t.Errorf("empty compliance.standards = %#v, want empty list", standards)
	}
	branding := merged["branding"].(map[string]any)
	content := branding["content"].(map[string]any)
	tagline := content["tagline"].(map[string]any)
	if tagline["body"] != "" {
		t.Errorf("empty branding.content.tagline.body = %#v, want explicit empty value", tagline["body"])
	}
}

func TestEmptyConfigValueExceptionInventory(t *testing.T) {
	for _, path := range []string{
		"server.port", "server.base_path", "server.operator_token",
		"db.driver", "db.url", "db.port", "db.tls.mode", "db.cache.tls.mode",
		"logging.level", "logging.access_log.pattern",
		"metric.prometheus.token", "metric.grafana.token", "metric.loki.status_token",
		"ssl.key", "ssl.letsencrypt.email", "web.cors", "web.security_txt.policy", "branding.accent",
		"security.blocklists.message", "notify.email.smtp.host", "notify.email.from.name",
		"notify.email.from.address", "notify.email.reply_to", "contact.admin.email", "contact.general.email",
		"builds.egress_proxy", "update.min_version.cli", "tor.binary", "i2p.binary",
		"geoip.allow_countries", "geoip.deny_countries", "compliance.standards", "analytics.provider",
		"seo.canonical_url", "seo.opengraph.site_name", "seo.feed.title", "branding.content.title.body",
	} {
		if !emptyConfigValueIsMeaningful(path) {
			t.Errorf("documented empty value %q is not recognized", path)
		}
	}
	for _, path := range []string{"db.user", "contact.dpo.email", "metric.loki.url", "branding.title"} {
		if emptyConfigValueIsMeaningful(path) {
			t.Errorf("undocumented empty value %q is treated as explicit", path)
		}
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
