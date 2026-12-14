package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestMigrateLegacyLoggingToCanonicalRootKeys(t *testing.T) {
	input := []byte(`server:
  logs:
    level: info
    access:
      filename: old-access.log
      format: apache
    remote:
      syslog:
        enabled: true
        address: syslog.example:514
        tls:
          verify_peer: false
      loki:
        enabled: true
        push_url: https://logs.example/loki/api/v1/push
        batch_size: 22
        flush_interval: 3s
        queue_capacity: 77
        labels:
          service: old-service-label
        auth:
          type: bearer
          bearer_token: push-secret
`)
	got := migrateLegacyKeysInMemory("server.yml", input)
	var document yaml.Node
	if err := yaml.Unmarshal(got, &document); err != nil {
		t.Fatalf("decode migrated config: %v", err)
	}
	root := document.Content[0]
	for _, key := range []string{"server.logs", "log.access.filename", "log.access.format"} {
		if findConfigNode(root, key) != nil {
			t.Errorf("legacy key %s remains after migration", key)
		}
	}
	for key, want := range map[string]string{
		"log.level": "info", "log.access.file": "old-access.log", "log.access.type": "apache",
		"log.syslog.address": "syslog.example:514", "log.syslog.tls_verify_peer": "false",
		"metrics.loki.url": "https://logs.example/loki/api/v1/push", "metrics.loki.token.push": "push-secret",
	} {
		if value := findConfigNode(root, key); value == nil || value.Value != want {
			t.Errorf("migrated %s = %v, want %q", key, value, want)
		}
	}
	for _, key := range []string{
		"metrics.loki.batch_size", "metrics.loki.flush_interval", "metrics.loki.queue_capacity",
		"metrics.loki.service", "metrics.loki.auth.type",
	} {
		if findConfigNode(root, key) != nil {
			t.Errorf("fixed or unsupported Loki value was migrated to %s", key)
		}
	}
	for key, want := range map[string]string{
		"log.remote.loki_batch_size": "22", "log.remote.loki_flush_interval": "3s",
		"log.remote.loki_queue_capacity": "77", "log.remote.loki_labels_service": "old-service-label",
		"log.remote.loki_auth_type": "bearer",
	} {
		if value := findConfigNode(root, key); value == nil || value.Value != want {
			t.Errorf("unlisted legacy key %s = %v, want preserved value %q", key, value, want)
		}
	}
}

func TestMigrateEveryLegacyServerSectionAndPreserveIdentity(t *testing.T) {
	input := []byte(`server:
  port: "18080"
  address: "[::1]"
  mode: development
  fqdn: service.example.test
  api_version: v2
  pid: false
  daemonize: true
  baseurl: /service
  token: operator-token
  data:
    dir: /legacy/data
  metrics:
    enabled: false
    include_runtime: false
    auth:
      tokens:
        prometheus: old-prom-token
        loki: old-loki-pull-token
  ssl:
    enabled: true
  compression:
    enabled: false
  url_detection:
    learning: false
  i18n:
    default_language: fr
  tor:
    enabled: false
  i2p:
    enabled: false
  contact:
    admin:
      email: old@example.test
  branding:
    title: Legacy title
  seo:
    twitter_handle: legacy-handle
  cli:
    binary_download:
      enabled: true
  pages:
    contact:
      enabled: false
  security:
    allowlist:
      enabled: true
  custom_previous_section:
    retained_unknown: value
data:
  dir: /canonical/data
metrics:
  enabled: true
`)
	got := migrateLegacyKeysInMemory("server.yml", input)
	var document yaml.Node
	if err := yaml.Unmarshal(got, &document); err != nil {
		t.Fatalf("decode migrated config: %v", err)
	}
	root := document.Content[0]
	for _, key := range []string{
		"server.data", "server.metrics", "server.ssl", "server.compression", "server.url_detection",
		"server.i18n", "server.tor", "server.i2p", "server.contact", "server.branding",
		"server.seo", "server.cli", "server.pages", "server.security", "server.custom_previous_section",
	} {
		if findConfigNode(root, key) != nil {
			t.Errorf("legacy section %s remains after migration", key)
		}
	}
	for key, want := range map[string]string{
		"server.port": "18080", "server.address": "[::1]", "server.mode": "development",
		"server.fqdn": "service.example.test", "server.api_version": "v2", "server.pid": "false",
		"server.daemonize": "true", "server.baseurl": "/service", "server.token": "operator-token",
		"data.dir":        "/canonical/data",
		"metrics.enabled": "true", "metrics.include_runtime": "false", "ssl.enabled": "true",
		"metrics.prometheus.token": "old-prom-token", "metrics.loki.token.pull": "old-loki-pull-token",
		"compression.enabled": "false", "url_detection.learning": "false", "i18n.default_language": "fr",
		"tor.enabled": "false", "i2p.enabled": "false", "contact.admin.email": "old@example.test",
		"branding.title": "Legacy title", "seo.twitter_handle": "legacy-handle",
		"cli.binary_download.enabled": "true", "page.contact.enabled": "false",
		"security.allowlist.enabled": "true", "custom_previous_section.retained_unknown": "value",
	} {
		if value := findConfigNode(root, key); value == nil || value.Value != want {
			t.Errorf("migrated %s = %v, want %q", key, value, want)
		}
	}
}

func TestMigrateLegacyServerDeepKeysAndPreserveDynamicMaps(t *testing.T) {
	input := []byte(`server:
  custom_section:
    nested:
      branch:
        leaf: legacy-value
        deeper:
          value: tail-value
  contact:
    admin:
      webhooks:
        custom_transport:
          url: https://hooks.example.test/events
          secret: encrypted-secret
`)
	migrated := migrateLegacyKeysInMemory("server.yml", input)
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatalf("parse migrated config: %v", err)
	}
	root := document.Content[0]
	for path, want := range map[string]string{
		"custom_section.nested.branch_leaf":              "legacy-value",
		"custom_section.nested.branch_deeper_value":      "tail-value",
		"contact.admin.webhooks.custom_transport.url":    "https://hooks.example.test/events",
		"contact.admin.webhooks.custom_transport.secret": "encrypted-secret",
	} {
		value := findConfigNode(root, path)
		if value == nil || value.Value != want {
			t.Errorf("migrated %s = %v, want %q", path, value, want)
		}
	}
}

func TestMigrateLegacyDeepSecurityAndSSLKeys(t *testing.T) {
	input := []byte(`server:
  security:
    custom_extension:
      root:
        branch:
          leaf: security-value
  ssl:
    custom_extension:
      root:
        branch:
          leaf: ssl-value
`)
	migrated := migrateLegacyKeysInMemory("server.yml", input)
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatalf("parse migrated config: %v", err)
	}
	root := document.Content[0]
	for path, want := range map[string]string{
		"security.custom_extension.root_branch_leaf": "security-value",
		"ssl.custom_extension.root_branch_leaf":      "ssl-value",
	} {
		value := findConfigNode(root, path)
		if value == nil || value.Value != want {
			t.Errorf("migrated %s = %v, want %q", path, value, want)
		}
	}
}

func TestMigrateLegacyMetricsSectionsWithCanonicalPrecedence(t *testing.T) {
	input := []byte(`server:
  metrics:
    auth:
      tokens:
        prometheus: legacy-prom-token
        grafana: legacy-grafana-token
        loki: legacy-loki-token
metrics:
  loki:
    token:
      pull: canonical-loki-token
`)
	migrated := migrateLegacyKeysInMemory("server.yml", input)
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatalf("decode migrated metrics configuration: %v", err)
	}
	root := document.Content[0]
	for key, want := range map[string]string{
		"metrics.prometheus.token": "legacy-prom-token",
		"metrics.grafana.token":    "legacy-grafana-token",
		"metrics.loki.token.pull":  "canonical-loki-token",
	} {
		if value := findConfigNode(root, key); value == nil || value.Value != want {
			t.Errorf("migrated %s = %v, want %q", key, value, want)
		}
	}
}

func TestMigrateLegacyServerCORSAsCanonicalString(t *testing.T) {
	input := []byte(`server:
  cors:
    allowed_origins: [https://legacy.example.test, https://other.example.test]
    legacy_option: true
web:
  cors: https://canonical.example.test
`)
	migrated := migrateLegacyKeysInMemory("server.yml", input)
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatalf("decode migrated CORS configuration: %v", err)
	}
	root := document.Content[0]
	if got := findConfigNode(root, "web.cors"); got == nil || got.Value != "https://canonical.example.test" {
		t.Errorf("canonical web.cors = %v, want canonical value", got)
	}
	if got := findConfigNode(root, "server.cors.allowed_origins"); got != nil {
		t.Errorf("legacy CORS origin key remains: %v", got)
	}
	if got := findConfigNode(root, "server.cors.legacy_option"); got == nil || got.Value != "true" {
		t.Errorf("unlisted legacy CORS key = %v, want preserved value", got)
	}
}

func TestMigrateLegacyKeysMapsAndRemovesLegacySettings(t *testing.T) {
	configurationMigrationDegraded.Store(false)
	configurationAliasConflict.Store(false)
	t.Cleanup(func() {
		configurationMigrationDegraded.Store(false)
		configurationAliasConflict.Store(false)
	})
	path := filepath.Join(t.TempDir(), "server.yml")
	original := []byte(`backup:
  dir: /canonical/backup
  encryption:
    password: canonical-password
  retention:
    max_backups: 9
limit:
  read:
    requests: 44
token:
  cookie_max_age: 2h
notify:
  webui:
    duration: 4
  email:
    smtp_host: canonical-mail.example.test
    events_update_failed: false
healthz:
  root:
    enabled: false
server:
  tokens:
    max_linked: 11
    cookie_max_age: 4h
    idle_purge_days: 30
  notifications:
    webui:
      position: bottom-left
      duration: 9
    database_error:
      enabled: false
      failures: 8
      repeat: 12h
    disk_low:
      enabled: false
      threshold_percent: 70
      repeat: 6h
    email:
      smtp:
        host: legacy-mail.example.test
        port: 2525
        username: legacy-user
        password: legacy-password
        tls: starttls
      from:
        name: Legacy sender
        email: legacy@example.test
      reply_to: reply@example.test
      events:
        startup: true
        update_failed: true
  healthz:
    root:
      enabled: true
  logging:
    level: debug
    access_format: json
    access:
      filename: access.log
      rotate: daily
      keep: 7
  schedule:
    geoip_update: weekly
    timezone: UTC
  scheduler:
    enabled: false
  web:
    cors: https://old.example
    cookie_consent:
      message: old consent
      policy_url: https://example.com/privacy
      enabled: true
  security_headers:
    hsts: true
    hsts_max_age: 3600
    frame_options: DENY
  security:
    hsts:
      enabled: false
    nel:
      enabled: true
      max_age_seconds: 60
      include_subdomains: false
      sample_rate: 0.25
    headers:
      clear_site_data:
        on_consent_withdrawal: true
      permissions_policy: obsolete
    csrf:
      enabled: true
  title: Old title
  description: Old description
  port: "80"
  branding:
    logo_url: logo.svg
    favicon_url: icon.svg
    primary_color: '#123456'
    footer_text: <b>Legacy</b>
    theme_color: blue
    source_code_url: https://example.com/source
  pages:
    about:
      content: '# About'
    privacy:
      content: Privacy extension
    terms:
      content: Terms override
  privacy:
    content: {obsolete: true}
  admin:
    email: admin@example.com
    path: /private
    password: do-not-keep
    token: old-admin-token
    username: old-admin
    two_factor:
      enabled: true
  https_port: 8443
  ssl:
    dns01:
      provider: cloudflare
      credentials: old-dns-secret
    letsencrypt:
      provider: route53
      credentials_encrypted: encrypted-dns
      validated_at: old-time
      domain: example.com
      domains: [example.com]
  rate_limit:
    enabled: true
    requests: 99
    window: 1m
    read:
      requests: 33
      window: 45
  limits:
    max_body_size: 5MB
    read_timeout: 45s
  backup:
    encryption_password: legacy-password
    retention:
      max_backups: 3
      keep_weekly: 2
  maintenance_mode: true
  mcp: {}
  secret_key: obsolete-secret
  geoip:
    dir: /old/geoip
    databases: [old.mmdb]
    country_mode: allow
  database:
    sqlite: /old/db.sqlite
    cache:
      enabled: true
      offline_mode: false
  metrics:
    endpoint: /old/metrics
  notifications:
    email_enabled: true
    webhook_enabled: true
  i18n:
    auto_detect: false
    rtl_languages: [ar]
    show_selector: false
    translations_dir: /old/translations
web:
  favicon_url: web-icon.svg
  ui:
    favicon: ui-icon.svg
    logo: ui-logo.svg
    accent: '#abcdef'
  footer:
    custom_html: '<p>Custom</p>'
  permissions_policy: obsolete
  honor_dnt: true
  robots:
    ai_bots: deny
  csrf:
    enabled: false
`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	migrated := migrateLegacyKeys(path, original)
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatalf("parse migrated config: %v", err)
	}
	root := document.Content[0]
	if got := findConfigNode(root, "scheduler.enabled"); got != nil {
		t.Fatalf("removed scheduler.enabled key remains after migration: %v", got)
	}
	for _, test := range []struct {
		path string
		want string
	}{
		{"log.level", "debug"},
		{"log.access.type", "json"},
		{"log.access.file", "access.log"},
		{"log.access.rotate", "daily"},
		{"log.access.keep", "7"},
		{"scheduler.geoip_update.schedule", "weekly"},
		{"web.cors", "https://old.example"},
		{"privacy.consent.message", "old consent"},
		{"privacy.consent.policy_url", "https://example.com/privacy"},
		{"web.hsts.enabled", "true"},
		{"web.hsts.max_age_seconds", "3600"},
		{"web.headers.nel_enabled", "true"},
		{"web.headers.nel_max_age_seconds", "60"},
		{"web.headers.nel_include_subdomains", "false"},
		{"web.headers.nel_sample_rate", "0.25"},
		{"web.headers.clear_site_data_on_consent_withdrawal", "true"},
		{"web.csrf.enabled", "false"},
		{"branding.title", "Old title"},
		{"branding.description", "Old description"},
		{"branding.logo", "logo.svg"},
		{"branding.favicon", "icon.svg"},
		{"web.ui.accent", "#abcdef"},
		{"branding.content.footer.format", "html"},
		{"branding.content.footer.body", "<p>&lt;b&gt;Legacy&lt;/b&gt;</p>"},
		{"branding.content.about.format", "md"},
		{"branding.content.about.body", "# About"},
		{"branding.content.privacy.body", "Privacy extension"},
		{"branding.content.terms.body", "Terms override"},
		{"contact.admin.email", "admin@example.com"},
		{"server.port", "80,8443"},
		{"limit.read.requests", "44"},
		{"limit.read.window", "45"},
		{"limit.max_body_size", "5MB"},
		{"limit.read_timeout", "45s"},
		{"backup.dir", "/canonical/backup"},
		{"backup.encryption.password", "canonical-password"},
		{"backup.retention.max_backups", "9"},
		{"backup.retention.keep_weekly", "2"},
		{"healthz.root.enabled", "false"},
		{"token.max_linked", "11"},
		{"token.cookie_max_age", "2h"},
		{"token.idle_purge_days", "30"},
		{"notify.webui.position", "bottom-left"},
		{"notify.webui.duration", "4"},
		{"notify.database_error.failures", "8"},
		{"notify.disk_low.threshold_percent", "70"},
		{"notify.email.smtp_host", "canonical-mail.example.test"},
		{"notify.email.smtp_port", "2525"},
		{"notify.email.smtp_username", "legacy-user"},
		{"notify.email.smtp_password", "legacy-password"},
		{"notify.email.smtp_tls", "starttls"},
		{"notify.email.from_name", "Legacy sender"},
		{"notify.email.from_email", "legacy@example.test"},
		{"notify.email.reply_to", "reply@example.test"},
		{"notify.email.events_startup", "true"},
		{"notify.email.events_update_failed", "false"},
	} {
		t.Run(test.path, func(t *testing.T) {
			node := findConfigNode(root, test.path)
			if node == nil || node.Value != test.want {
				t.Fatalf("%s = %v, want %q; migrated config:\n%s", test.path, node, test.want, migrated)
			}
		})
	}
	for _, path := range []string{
		"server.logging", "server.schedule.geoip_update", "server.web", "server.security_headers", "server.tokens", "server.notifications",
		"server.security.hsts", "server.security.nel", "server.security.headers", "server.security.csrf", "server.csrf",
		"server.title", "server.description", "server.branding.logo_url", "server.branding.favicon_url",
		"server.branding.primary_color", "server.branding.footer_text", "server.branding.theme_color",
		"server.branding.source_code_url", "web.favicon_url", "web.ui.favicon", "web.ui.logo",
		"web.footer.custom_html", "server.pages.about.content", "server.pages.privacy.content",
		"server.pages.terms.content", "server.admin.email", "server.admin.path", "server.admin_path", "server.admin.password",
		"server.admin.token", "server.admin.username", "server.admin.two_factor", "server.https_port",
		"server.privacy.content",
		"server.ssl.letsencrypt.validated_at", "server.ssl.letsencrypt.domain",
		"server.rate_limit.enabled", "server.rate_limit.requests", "server.rate_limit.window", "server.rate_limit.read", "server.limits", "server.maintenance_mode", "server.healthz",
		"server.mcp", "server.secret_key", "server.geoip.dir", "server.geoip.databases", "server.geoip.country_mode",
		"server.database.sqlite", "server.metrics.endpoint", "server.notifications.email_enabled",
		"server.database.cache.enabled", "server.database.cache.offline_mode",
		"server.notifications.webhook_enabled", "server.i18n.auto_detect", "server.i18n.rtl_languages",
		"server.i18n.show_selector", "server.i18n.translations_dir", "web.permissions_policy", "web.honor_dnt", "web.robots.ai_bots",
	} {
		if node := findConfigNode(root, path); node != nil {
			t.Errorf("legacy path %s remains in migrated config", path)
		}
	}
	if findConfigNode(root, "server.ssl.letsencrypt.dns_provider") != nil {
		t.Fatal("conflicting DNS provider aliases unexpectedly selected a canonical provider")
	}
	for path, want := range map[string]string{
		"server.ssl.dns01.provider":       "cloudflare",
		"server.ssl.letsencrypt.provider": "route53",
	} {
		if got := findConfigNode(root, path); got == nil || got.Value != want {
			t.Errorf("conflicting DNS alias %s = %v, want preserved value %q", path, got, want)
		}
	}
	if !configurationMigrationDegraded.Load() {
		t.Fatal("conflicting DNS providers did not degrade configuration health")
	}
	if got := strings.Join(HealthDegradedReasons(), ","); !strings.Contains(got, "config_conflict") {
		t.Fatalf("health reasons = %q, want config_conflict", got)
	}
	for path, want := range map[string]string{
		"server.ssl.dns01.credentials":                 "old-dns-secret",
		"server.ssl.letsencrypt.credentials_encrypted": "encrypted-dns",
	} {
		if got := findConfigNode(root, path); got == nil || got.Value != want {
			t.Errorf("legacy secret %s = %v, want preserved value", path, got)
		}
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read migration backup: %v", err)
	}
	if !strings.Contains(string(backup), "timezone: UTC") {
		t.Fatalf("unknown legacy schedule field was not preserved in backup: %s", backup)
	}
	if !strings.Contains(string(backup), "old-dns-secret") || !strings.Contains(string(backup), "encrypted-dns") {
		t.Fatal("legacy DNS credentials were not preserved in the migration backup")
	}
}

func TestMigrateClearSiteDataAliasesToCanonicalKeys(t *testing.T) {
	original := []byte(`server:
  security:
    headers:
      clear_site_data:
        on_token_revocation: false
        on_consent_withdrawal: true
web:
  headers:
    clear_site_data:
      execution_contexts: true
    clear_site_data_on_token_revocation: true
`)
	migrated := migrateLegacyKeysInMemory("server.yml", original)
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatal(err)
	}
	root := document.Content[0]
	for path, want := range map[string]string{
		"web.headers.clear_site_data_on_token_revocation":   "true",
		"web.headers.clear_site_data_on_consent_withdrawal": "true",
		"web.headers.clear_site_data_execution_contexts":    "true",
	} {
		if got := findConfigNode(root, path); got == nil || got.Value != want {
			t.Errorf("%s = %v, want %q; migrated config:\n%s", path, got, want, migrated)
		}
	}
	for _, path := range []string{"server.security.headers.clear_site_data", "web.headers.clear_site_data"} {
		if got := findConfigNode(root, path); got != nil {
			t.Errorf("legacy setting %s remains in migrated config:\n%s", path, migrated)
		}
	}
}

func TestMigrateLegacyRootSettings(t *testing.T) {
	content := []byte("server:\n  trusted_proxies:\n    additional: [192.0.2.0/24]\n    client_ip_header: cf-connecting-ip\n  geoip:\n    allow_countries: [US]\n    deny_countries: [CN]\n    enabled: false\n  cache:\n    type: valkey\n    host: legacy-cache\n    password: legacy-cache-password\nproxy:\n  trusted: [198.51.100.0/24]\ngeoip:\n  deny_countries: [RU]\ncache:\n  type: redis\n  host: canonical-cache\n")
	var document yaml.Node
	migrated := migrateLegacyKeysInMemory("server.yml", content)
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatalf("parse migrated config: %v", err)
	}
	root := document.Content[0]
	if got := findConfigNode(root, "proxy.trusted"); got == nil || got.Content[0].Value != "198.51.100.0/24" {
		t.Errorf("proxy.trusted = %v, want canonical value to win", got)
	}
	if got := findConfigNode(root, "proxy.ip_header"); got == nil || got.Value != "cf-connecting-ip" {
		t.Errorf("proxy.ip_header = %v, want migrated header", got)
	}
	if got := findConfigNode(root, "geoip.deny_countries"); got == nil || got.Content[0].Value != "RU" {
		t.Errorf("geoip.deny_countries = %v, want canonical value to win", got)
	}
	if got := findConfigNode(root, "geoip.allow_countries"); got == nil || got.Content[0].Value != "US" {
		t.Errorf("geoip.allow_countries = %v, want migrated value", got)
	}
	if got := findConfigNode(root, "cache.type"); got == nil || got.Value != "redis" {
		t.Errorf("cache.type = %v, want canonical value to win", got)
	}
	if got := findConfigNode(root, "cache.host"); got == nil || got.Value != "canonical-cache" {
		t.Errorf("cache.host = %v, want canonical value to win", got)
	}
	if got := findConfigNode(root, "cache.password"); got == nil || got.Value != "legacy-cache-password" {
		t.Errorf("cache.password = %v, want migrated value", got)
	}
	if findConfigNode(root, "server.trusted_proxies") != nil {
		t.Error("legacy server.trusted_proxies section was retained")
	}
	if findConfigNode(root, "server.geoip") != nil {
		t.Error("legacy server.geoip section was retained")
	}
	if findConfigNode(root, "server.cache") != nil {
		t.Error("legacy server.cache section was retained")
	}
}

func TestMigrateLegacySecuritySettingsToRoot(t *testing.T) {
	content := []byte(`server:
  security:
    blocklists:
      enabled: false
    allowlist:
      - cidr: 192.0.2.0/24
    reports:
      retention_days: 90
    blocked_ips:
      - cidr: 198.51.100.0/24
    encryption_key: old-secret
    installation_secret: legacy-db-secret
security:
  reports:
    retention_days: 120
`)
	migrated := migrateLegacyKeysInMemory("server.yml", content)
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatalf("parse migrated config: %v", err)
	}
	root := document.Content[0]
	for _, path := range []string{"security.blocklists.enabled", "security.allowlist", "security.reports.retention_days", "security.blocked_ips", "security.encryption_key"} {
		if findConfigNode(root, path) == nil {
			t.Errorf("%s was not migrated", path)
		}
	}
	if got := findConfigNode(root, "security.reports.retention_days"); got == nil || got.Value != "120" {
		t.Errorf("security.reports.retention_days = %v, want canonical value 120", got)
	}
	if findConfigNode(root, "server.security.blocklists") != nil || findConfigNode(root, "server.security.encryption_key") != nil {
		t.Error("legacy security settings remain after migration")
	}
	if findConfigNode(root, "server.security.installation_secret") == nil {
		t.Error("legacy installation secret must remain for database import")
	}
}

func TestMigrateLegacyKeysPreservesUnchangedSourceBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	original := []byte("# retain header\nserver:\n  logging:\n    level: debug\n  port: \"8080\"   # retain spacing and comment\n# retain footer\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	migrated := migrateLegacyKeys(path, original)
	var doc yaml.Node
	if err := yaml.Unmarshal(migrated, &doc); err != nil {
		t.Fatalf("parse migrated config: %v", err)
	}
	if got := findConfigNode(doc.Content[0], "log.level"); got == nil || got.Value != "debug" {
		t.Fatalf("migrated logging level = %v, want debug", got)
	}
	for _, preserved := range []string{"# retain header\n", "  port: \"8080\"   # retain spacing and comment\n", "# retain footer\n"} {
		if !strings.Contains(string(migrated), preserved) {
			t.Errorf("unchanged bytes %q were not preserved: %s", preserved, migrated)
		}
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read byte-for-byte migration backup: %v", err)
	}
	if string(backup) != string(original) {
		t.Fatalf("migration backup changed bytes: got %q want %q", backup, original)
	}
}

func TestMigrateLegacyScheduleKeepsCanonicalTaskAndFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	original := []byte(`scheduler:
  geoip_update:
    schedule: canonical
server:
  schedule:
    geoip_update: weekly
    unknown_task: hourly
  scheduler:
    tasks:
      geoip_update:
        enabled: false
        schedule: daily
        retry_delay: 5m
`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	migrated := migrateLegacyKeys(path, original)
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatal(err)
	}
	root := document.Content[0]
	for key, want := range map[string]string{
		"scheduler.geoip_update.enabled":     "false",
		"scheduler.geoip_update.schedule":    "canonical",
		"scheduler.geoip_update.retry_delay": "5m",
	} {
		if got := findConfigNode(root, key); got == nil || got.Value != want {
			t.Errorf("%s = %v, want %q", key, got, want)
		}
	}
	if findConfigNode(root, "server.schedule") != nil {
		t.Fatal("legacy schedule section remains in active config")
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(backup), "unknown_task: hourly") {
		t.Fatalf("unknown task was not preserved in backup: %s", backup)
	}
}

func TestMigrateLegacyTopLevelDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	content := []byte("db:\n  driver: sqlite3\n  pool:\n    max_idle: 9\ndatabase:\n  type: libsql\n  primary:\n    url: libsql://db.example\n    token: legacy-token\n    pool:\n      max_open: 8\nserver:\n  database:\n    driver: sqlite\n    pool:\n      max_idle: 2\n")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	migrated := migrateLegacyKeys(path, content)
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatal(err)
	}
	root := document.Content[0]
	for key, want := range map[string]string{
		"db.driver":        "sqlite3",
		"db.url":           "libsql://db.example",
		"db.token":         "legacy-token",
		"db.pool.max_open": "8",
		"db.pool.max_idle": "9",
	} {
		if got := findConfigNode(root, key); got == nil || got.Value != want {
			t.Errorf("%s = %v, want %q", key, got, want)
		}
	}
	if findConfigNode(root, "database") != nil || findConfigNode(root, "server.database") != nil {
		t.Fatal("legacy database section was retained")
	}
}

func TestMigrateLegacyUpdateSettingsToRootWithCanonicalPrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	content := []byte("update:\n  branch: beta\n  auto_install: true\nserver:\n  update:\n    branch: stable\n    defer_days: 30\n  update_branch: devel\n  cli_min_version: 1.2.3\n")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}

	migrated := migrateLegacyKeys(path, content)
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatal(err)
	}
	root := document.Content[0]
	for key, want := range map[string]string{
		"update.branch":          "beta",
		"update.auto_install":    "true",
		"update.defer_days":      "30",
		"update.cli_min_version": "1.2.3",
	} {
		if got := findConfigNode(root, key); got == nil || got.Value != want {
			t.Errorf("%s = %v, want %q", key, got, want)
		}
	}
	for _, legacy := range []string{"server.update", "server.update_branch", "server.cli_min_version"} {
		if findConfigNode(root, legacy) != nil {
			t.Errorf("legacy update key %s was retained", legacy)
		}
	}
}

func TestMigrateLegacyServerPIDFileKeyToPIDWithCanonicalPrecedence(t *testing.T) {
	for _, test := range []struct {
		name    string
		content string
		want    string
	}{
		{name: "legacy value migrates", content: "server:\n  pidfile: false\n", want: "false"},
		{name: "canonical value wins", content: "server:\n  pid: true\n  pidfile: false\n", want: "true"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server.yml")
			content := []byte(test.content)
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
			migrated := migrateLegacyKeys(path, content)
			var document yaml.Node
			if err := yaml.Unmarshal(migrated, &document); err != nil {
				t.Fatal(err)
			}
			root := document.Content[0]
			if got := findConfigNode(root, "server.pid"); got == nil || got.Value != test.want {
				t.Errorf("server.pid = %v, want %s", got, test.want)
			}
			if findConfigNode(root, "server.pidfile") != nil {
				t.Error("legacy server.pidfile key was retained")
			}
		})
	}
}

func TestMigrateLegacyKeysDestinationWinsAndCreatesPrivateBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	original := []byte(`server:
  logging:
    level: warn
  logs:
    level: error
    access:
      filename: modern.log
  branding:
    footer_text: old text
    content:
      footer:
        format: html
        body: modern footer
  port: "8080"
  https_port: 8443
`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	migrated := migrateLegacyKeys(path, original)
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatalf("parse migrated config: %v", err)
	}
	root := document.Content[0]
	for path, want := range map[string]string{
		"log.level":                    "error",
		"log.access.file":              "modern.log",
		"branding.content.footer.body": "modern footer",
		"server.port":                  "8080,8443",
	} {
		if got := findConfigNode(root, path); got == nil || got.Value != want {
			t.Errorf("%s = %v, want %q", path, got, want)
		}
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if string(backup) != string(original) {
		t.Fatalf("backup differs from original: %q", backup)
	}
	info, err := os.Stat(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode = %#o, want 0600", info.Mode().Perm())
	}
	if strings.Contains(string(migrated), "old text") {
		t.Fatal("legacy footer replaced the current footer")
	}
}

func TestMigrateLegacyKeysPreservesCertificateDomains(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	content := []byte(`web:
  footer:
    custom_html: '<p>Keep <strong>markup</strong></p>'
server:
  ssl:
    letsencrypt:
      credentials_encrypted: legacy-credential
      validated_at: old-time
      domain: example.com
      domains: [example.com]
`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	migrated := migrateLegacyKeys(path, content)
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatal(err)
	}
	root := document.Content[0]
	if got := findConfigNode(root, "branding.content.footer.format"); got == nil || got.Value != "html" {
		t.Fatalf("footer format = %v, want html", got)
	}
	if got := findConfigNode(root, "branding.content.footer.body"); got == nil || got.Value != "<p>Keep <strong>markup</strong></p>" {
		t.Fatalf("footer body = %v, want original HTML", got)
	}
	if got := findConfigNode(root, "server.ssl.letsencrypt.credentials_encrypted"); got == nil || got.Value != "legacy-credential" {
		t.Fatalf("unconvertible legacy DNS credential = %v, want preserved legacy value", got)
	}
	for _, key := range []string{"validated_at", "domain"} {
		if findConfigNode(root, "server.ssl.letsencrypt."+key) != nil {
			t.Errorf("obsolete DNS field %s was retained", key)
		}
	}
	if got := findConfigNode(root, "server.ssl.letsencrypt.domains"); got == nil || len(got.Content) != 1 || got.Content[0].Value != "example.com" {
		t.Errorf("certificate domains = %v, want preserved example.com", got)
	}
}

func TestMigrateLegacyAuthLimitKeysRemovesThem(t *testing.T) {
	input := []byte(`rate_limit:
  auth:
    requests: 5
limits:
  auth:
    login: 10
`)
	migrated := migrateLegacyKeysInMemory("server.yml", input)
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatal(err)
	}
	root := document.Content[0]
	for _, path := range []string{"rate_limit.auth", "limits.auth", "limit.auth"} {
		if findConfigNode(root, path) != nil {
			t.Errorf("obsolete auth limit %s survived migration", path)
		}
	}
}

func TestMigrateLegacyKeysPrimaryColorAndHTTPSWithoutPrimaryPort(t *testing.T) {
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for path, value := range map[string]string{"server.branding.primary_color": "#123456"} {
		setConfigNode(root, path, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
	}
	setConfigNode(root, "server.https_port", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: "443"})
	content, err := yaml.Marshal(&yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "missing.yml")
	migrated := migrateLegacyKeys(path, content)
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatal(err)
	}
	if got := findConfigNode(document.Content[0], "web.ui.accent"); got == nil || got.Value != "#123456" {
		t.Fatalf("accent = %v, want #123456", got)
	}
	if got := findConfigNode(document.Content[0], "server.port"); got == nil || got.Value != ",443" {
		t.Fatalf("port = %v, want ,443", got)
	}
}

func TestMigrateLegacyKeysFlattensAndCleansLegacySchedulerTasks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	content := []byte(`server:
  scheduler:
    tasks:
      backup_daily:
        enabled: true
        schedule: "0 2 * * *"
        retry_on_fail: true
        retry_delay: 30s
        timeout: 2h
        retention: 7
        obsolete: true
      geoip_update:
        enabled: true
        schedule: weekly
        retry_on_fail: true
        retry_delay: 30s
        retention: 3
      blocklist_update:
        enabled: true
        schedule: "0 4 * * *"
        retry_on_fail: true
        retry_delay: 1h
      unknown_task:
        schedule: "@daily"
      malformed_task: false
`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	migrated := migrateLegacyKeys(path, content)
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatal(err)
	}
	root := document.Content[0]
	for path, want := range map[string]string{
		"scheduler.backup_daily.retry_on_fail": "true",
		"scheduler.backup_daily.retry_delay":   "30s",
		"scheduler.backup_daily.timeout":       "2h",
		"scheduler.geoip_update.retry_on_fail": "true",
		"scheduler.geoip_update.retry_delay":   "30s",
		"scheduler.geoip_update.schedule":      "weekly",
	} {
		if got := findConfigNode(root, path); got == nil || got.Value != want {
			t.Errorf("%s = %v, want %q", path, got, want)
		}
	}
	if findConfigNode(root, "scheduler.tasks") != nil || findConfigNode(root, "server.scheduler") != nil {
		t.Error("legacy nested scheduler layout was retained")
	}
	if findConfigNode(root, "scheduler.blocklist_update") != nil {
		t.Error("default blocklist_update settings were retained")
	}
	if findConfigNode(root, "scheduler.unknown_task") != nil || findConfigNode(root, "scheduler.malformed_task") != nil {
		t.Error("unknown or malformed legacy scheduler task was retained")
	}
	for _, path := range []string{
		"scheduler.backup_daily.retention", "scheduler.backup_daily.obsolete", "scheduler.geoip_update.retention",
	} {
		if findConfigNode(root, path) != nil {
			t.Errorf("unsupported legacy scheduler key %s was retained", path)
		}
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read migration backup: %v", err)
	}
	if !strings.Contains(string(backup), "retention: 7") || !strings.Contains(string(backup), "unknown_task:") || !strings.Contains(string(backup), "malformed_task: false") {
		t.Fatal("removed legacy scheduler entries were not preserved in the migration backup")
	}
}
