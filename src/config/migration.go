package config

import (
	"fmt"
	"html"
	"log"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

func migrateLegacyKeys(path string, content []byte) []byte {
	return migrateLegacyKeysMode(path, content, true, false)
}

func migrateLegacyKeysInMemory(path string, content []byte) []byte {
	return migrateLegacyKeysMode(path, content, false, false)
}

func migrateLegacyKeysMode(path string, content []byte, persist, preserveDNSAliases bool) []byte {
	var document yaml.Node
	if err := yaml.Unmarshal(content, &document); err != nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return content
	}
	root := document.Content[0]
	originalRoot := cloneYAMLNode(root)
	changed := false
	move := func(oldPath, newPath string) { changed = moveLegacyNode(root, oldPath, newPath) || changed }
	remove := func(keyPath string) { changed = removeLegacyNode(root, keyPath) || changed }
	changed = migrateLegacyDatabase(root) || changed
	move("server.database", "db")
	move("server.pidfile", "server.pid")
	move("server.update", "update")
	move("server.update_branch", "update.branch")
	move("server.cli_min_version", "update.cli_min_version")
	move("server.logging", "server.logs")
	move("server.logs.access_format", "server.logs.access.format")
	move("server.scheduler", "scheduler")
	move("server.tracking", "tracking")
	move("server.privacy", "privacy")
	move("server.compliance", "compliance")
	move("server.third_party", "third_party")
	changed = flattenLegacyPrivacyKeys(root) || changed
	changed = migrateLegacyNotifications(root) || changed
	changed = migrateLegacySchedules(root) || changed
	changed = flattenSchedulerTasks(root) || changed
	move("server.web.cookie_consent.message", "privacy.consent.message")
	move("server.web.cookie_consent.policy_url", "privacy.consent.policy_url")
	move("server.trusted_proxies.additional", "proxy.trusted")
	move("server.trusted_proxies.client_ip_header", "proxy.ip_header")
	move("server.cache", "cache")
	move("server.tokens", "token")
	remove("server.web.cookie_consent.enabled")
	move("server.web", "web")
	move("server.security_headers.hsts", "web.hsts.enabled")
	move("server.security_headers.hsts_max_age", "web.hsts.max_age_seconds")
	remove("server.security_headers")
	move("server.security.hsts", "web.hsts")
	move("server.security.nel", "web.headers.nel")
	move("server.security.headers.clear_site_data", "web.headers.clear_site_data")
	remove("server.security.headers")
	move("server.security.csrf", "web.csrf")
	move("server.security.blocklists", "security.blocklists")
	move("server.security.allowlist", "security.allowlist")
	move("server.security.reports", "security.reports")
	move("server.security.blocked_ips", "security.blocked_ips")
	move("server.security.abuse_detection", "security.abuse_detection")
	move("server.security.encryption_key", "security.encryption_key")
	move("server.security.encryption_key_version", "security.encryption_key_version")
	move("server.csrf", "web.csrf")
	move("server.title", "server.branding.title")
	move("server.description", "server.branding.description")
	move("server.branding.logo_url", "server.branding.logo")
	move("server.branding.favicon_url", "server.branding.favicon")
	move("server.branding.primary_color", "web.ui.accent")
	changed = moveLegacyContent(root, "server.branding.footer_text", "server.branding.content.footer", "html", true) || changed
	move("web.favicon_url", "server.branding.favicon")
	move("web.ui.favicon", "server.branding.favicon")
	move("web.ui.logo", "server.branding.logo")
	changed = moveLegacyContent(root, "web.footer.custom_html", "server.branding.content.footer", "html", false) || changed
	for _, page := range []string{"about", "privacy", "terms"} {
		changed = moveLegacyContent(root, "server.pages."+page+".content", "server.branding.content."+page, "md", false) || changed
	}
	move("server.admin.email", "server.contact.admin.email")
	remove("server.admin.path")
	for _, key := range []string{"server.admin.password", "server.admin.token", "server.admin.username", "server.admin.two_factor"} {
		remove(key)
	}
	if httpsPort := findConfigNode(root, "server.https_port"); httpsPort != nil {
		var value int
		if err := httpsPort.Decode(&value); err == nil && value > 0 {
			port := findConfigNode(root, "server.port")
			current := ""
			if port != nil {
				current = port.Value
			}
			setConfigNode(root, "server.port", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: fmt.Sprintf("%s,%d", current, value)})
		}
		remove("server.https_port")
	}
	canonicalDNSProvider := findConfigNode(root, "server.ssl.letsencrypt.dns_provider")
	conflictingDNSProviders := legacyDNSProviderAliasesConflict(root) || preserveDNSAliases && canonicalDNSProvider == nil && hasLegacyDNSProviderAlias(root)
	if conflictingDNSProviders {
		configurationMigrationDegraded.Store(true)
		warnLegacyKeyMigrationOnce(path, "conflicting legacy DNS provider aliases were preserved; configuration migration is degraded")
	}
	for _, mapping := range [][2]string{
		{"server.ssl.dns01.provider", "server.ssl.letsencrypt.dns_provider"},
		{"server.ssl.letsencrypt.provider", "server.ssl.letsencrypt.dns_provider"},
	} {
		if !conflictingDNSProviders {
			move(mapping[0], mapping[1])
		}
	}
	for _, key := range []string{
		"server.ssl.letsencrypt.validated_at", "server.ssl.letsencrypt.domain",
		"server.ssl.dns01.validated_at", "server.ssl.dns01.domain", "server.ssl.dns01.domains",
	} {
		remove(key)
	}
	for _, key := range []string{
		"server.branding.theme_color", "server.branding.source_code_url", "server.privacy.content", "privacy.content",
		"server.mcp", "server.rate_limit.enabled", "server.rate_limit.requests", "server.rate_limit.window",
		"server.database.cache.enabled", "server.database.cache.offline_mode",
		"server.maintenance_mode", "server.i18n.auto_detect", "server.i18n.rtl_languages",
		"server.i18n.show_selector", "server.i18n.translations_dir", "server.geoip.enabled", "server.geoip.dir",
		"server.geoip.databases", "server.geoip.country_mode", "server.database.sqlite",
		"server.metrics.endpoint", "server.notifications.email_enabled", "server.notifications.webhook_enabled",
		"server.secret_key", "web.permissions_policy", "web.honor_dnt", "web.robots.ai_bots",
	} {
		remove(key)
	}
	move("server.rate_limit", "limit")
	move("server.limits", "limit")
	move("server.backup.encryption.password", "backup.encryption.password")
	move("server.backup.encryption.encryption_password", "backup.encryption.password")
	move("server.backup.encryption_password", "backup.encryption.password")
	move("backup.encryption.encryption_password", "backup.encryption.password")
	remove("db.cache.enabled")
	remove("db.cache.offline_mode")
	move("server.backup", "backup")
	move("server.geoip", "geoip")
	move("server.healthz", "healthz")
	if changed {
		pruneEmptyConfigMaps(root)
		if !persist {
			migrated, err := yaml.Marshal(&document)
			if err == nil {
				if !conflictingDNSProviders {
					warnLegacyKeyMigrationOnce(path, "legacy keys are applied in memory for this configuration load; the source file is unchanged")
				}
				return migrated
			}
			return content
		}
		migrated, err := syncYAMLNodeBytes(content, originalRoot, root, "")
		if err == nil {
			if err := backupAndWriteConfig(path, migrated); err != nil {
				log.Printf("config: legacy key migration for %s could not be persisted: %v", path, err)
			}
			return migrated
		}
		log.Printf("config: legacy key migration for %s could not be written safely: %v", path, err)
	} else if conflictingDNSProviders && persist {
		if err := atomicPrivateWrite(path+".bak", content); err != nil {
			log.Printf("config: conflicting legacy DNS provider aliases in %s could not be backed up: %v", path, err)
		}
	}
	return content
}

func legacyDNSProviderAliasesConflict(root *yaml.Node) bool {
	dns01Provider := findConfigNode(root, "server.ssl.dns01.provider")
	letsEncryptProvider := findConfigNode(root, "server.ssl.letsencrypt.provider")
	canonicalProvider := findConfigNode(root, "server.ssl.letsencrypt.dns_provider")
	return dns01Provider != nil && letsEncryptProvider != nil && canonicalProvider == nil && !yamlNodesEqual(dns01Provider, letsEncryptProvider)
}

func hasLegacyDNSProviderAlias(root *yaml.Node) bool {
	return findConfigNode(root, "server.ssl.dns01.provider") != nil || findConfigNode(root, "server.ssl.letsencrypt.provider") != nil
}

func legacyDNSProviderAliasesConflictAcrossFiles(path string, primary []byte) bool {
	var document yaml.Node
	if err := yaml.Unmarshal(primary, &document); err != nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return false
	}
	merged := cloneYAMLNode(document.Content[0])
	dropins, err := configDropInPaths(configDropInDirectory(filepath.Dir(path)))
	if err != nil {
		return false
	}
	for _, dropin := range dropins {
		source, err := readConfigSource(dropin)
		if err != nil {
			continue
		}
		mergeConfigNodes(merged, source.node.Content[0], "", dropin, map[string]string{}, map[string]configSourceLocation{}, &[]configOverride{})
	}
	return legacyDNSProviderAliasesConflict(merged)
}

func migrateLegacyDropInKeys(path string, preserveDNSAliases bool) {
	dropins, err := configDropInPaths(configDropInDirectory(filepath.Dir(path)))
	if err != nil {
		log.Printf("config: legacy drop-in key migration skipped: %v", err)
		return
	}
	for _, dropin := range dropins {
		source, err := readConfigDropIn(dropin)
		if err != nil {
			log.Printf("config: legacy key migration for %s skipped: %v", dropin, err)
			continue
		}
		if source.ignored {
			continue
		}
		content, err := os.ReadFile(dropin)
		if err != nil {
			log.Printf("config: legacy key migration for %s skipped: %v", dropin, err)
			continue
		}
		migrateLegacyKeysMode(dropin, content, true, preserveDNSAliases)
	}
}

func migrateLegacySchedules(root *yaml.Node) bool {
	legacy := findConfigNode(root, "server.schedule")
	if legacy == nil {
		return false
	}
	if legacy.Kind != yaml.MappingNode {
		log.Printf("config: legacy server.schedule is not a mapping; preserving it in server.yml.bak")
		removeLegacyNode(root, "server.schedule")
		return true
	}
	warned := false
	for index := 0; index+1 < len(legacy.Content); index += 2 {
		id, schedule := legacy.Content[index].Value, legacy.Content[index+1]
		if !isKnownSchedulerTask(id) || schedule.Kind != yaml.ScalarNode || schedule.Tag != "!!str" {
			if !warned {
				log.Printf("config: unknown or malformed legacy server.schedule entries are preserved in server.yml.bak")
				warned = true
			}
			continue
		}
		tasks := findConfigNode(root, "scheduler")
		if tasks == nil {
			setConfigNode(root, "scheduler", &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"})
			tasks = findConfigNode(root, "scheduler")
		}
		if tasks.Kind != yaml.MappingNode {
			if !warned {
				log.Printf("config: legacy server.schedule entries are preserved in server.yml.bak because scheduler is malformed")
				warned = true
			}
			continue
		}
		task := findConfigNode(tasks, id)
		if task == nil {
			task = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			setConfigNode(tasks, id, task)
		}
		if task.Kind != yaml.MappingNode {
			if !warned {
				log.Printf("config: legacy server.schedule entries are preserved in server.yml.bak because a task is malformed")
				warned = true
			}
			continue
		}
		if findConfigNode(task, "schedule") == nil {
			setConfigNode(task, "schedule", cloneYAMLNode(schedule))
		}
	}
	removeLegacyNode(root, "server.schedule")
	return true
}

func flattenLegacyPrivacyKeys(root *yaml.Node) bool {
	changed := false
	for _, field := range []struct{ oldPath, newPath string }{
		{"privacy.consent.policy.text", "privacy.consent.policy_text"},
		{"privacy.consent.policy.url", "privacy.consent.policy_url"},
		{"privacy.consent.policy.version", "privacy.consent.policy_version"},
		{"privacy.consent.buttons.decline", "privacy.consent.buttons_decline"},
		{"privacy.consent.buttons.accept", "privacy.consent.buttons_accept"},
		{"privacy.cookies.preferences.enabled", "privacy.cookies.preferences_enabled"},
		{"privacy.cookies.analytics.enabled", "privacy.cookies.analytics_enabled"},
	} {
		changed = moveLegacyNode(root, field.oldPath, field.newPath) || changed
	}
	return changed
}

func migrateLegacyNotifications(root *yaml.Node) bool {
	changed := false
	for _, mapping := range [][2]string{
		{"server.notifications.webui", "notify.webui"},
		{"server.notifications.database_error", "notify.database_error"},
		{"server.notifications.disk_low", "notify.disk_low"},
		{"server.notifications.email.smtp.host", "notify.email.smtp_host"},
		{"server.notifications.email.smtp.port", "notify.email.smtp_port"},
		{"server.notifications.email.smtp.username", "notify.email.smtp_username"},
		{"server.notifications.email.smtp.password", "notify.email.smtp_password"},
		{"server.notifications.email.smtp.tls", "notify.email.smtp_tls"},
		{"server.notifications.email.from.name", "notify.email.from_name"},
		{"server.notifications.email.from.email", "notify.email.from_email"},
		{"server.notifications.email.reply_to", "notify.email.reply_to"},
		{"server.notifications.email.events.startup", "notify.email.events_startup"},
		{"server.notifications.email.events.shutdown", "notify.email.events_shutdown"},
		{"server.notifications.email.events.backup_complete", "notify.email.events_backup_complete"},
		{"server.notifications.email.events.backup_failed", "notify.email.events_backup_failed"},
		{"server.notifications.email.events.ssl_expiring", "notify.email.events_ssl_expiring"},
		{"server.notifications.email.events.ssl_renewed", "notify.email.events_ssl_renewed"},
		{"server.notifications.email.events.ssl_renewal_failed", "notify.email.events_ssl_renewal_failed"},
		{"server.notifications.email.events.security_alert", "notify.email.events_security_alert"},
		{"server.notifications.email.events.ip_blocked", "notify.email.events_ip_blocked"},
		{"server.notifications.email.events.scheduler_error", "notify.email.events_scheduler_error"},
		{"server.notifications.email.events.update_available", "notify.email.events_update_available"},
		{"server.notifications.email.events.update_installed", "notify.email.events_update_installed"},
		{"server.notifications.email.events.update_failed", "notify.email.events_update_failed"},
		{"server.notifications.email.events.update_staged", "notify.email.events_update_staged"},
	} {
		changed = moveLegacyNode(root, mapping[0], mapping[1]) || changed
	}
	if removeLegacyNode(root, "server.notifications") {
		changed = true
	}
	return changed
}

func flattenSchedulerTasks(root *yaml.Node) bool {
	tasks := findConfigNode(root, "scheduler.tasks")
	if tasks == nil {
		return false
	}
	if tasks.Kind != yaml.MappingNode {
		log.Printf("config: malformed legacy scheduler.tasks is removed and preserved in the migration backup")
		removeLegacyNode(root, "scheduler.tasks")
		return true
	}
	warned := false
	for index := 0; index+1 < len(tasks.Content); index += 2 {
		id, task := tasks.Content[index].Value, tasks.Content[index+1]
		if !isKnownSchedulerTask(id) || task.Kind != yaml.MappingNode {
			if !warned {
				log.Printf("config: unknown or malformed legacy scheduler tasks are removed and preserved in the migration backup")
				warned = true
			}
			continue
		}
		pruneLegacySchedulerTaskKeys(task)
		if isDefaultLegacySchedulerTask(id, task) {
			continue
		}
		if findConfigNode(root, "scheduler."+id) == nil {
			setConfigNode(root, "scheduler."+id, cloneYAMLNode(task))
		} else if existing := findConfigNode(root, "scheduler."+id); existing.Kind == yaml.MappingNode && task.Kind == yaml.MappingNode {
			mergeMissingConfigNodes(existing, task)
		}
	}
	removeLegacyNode(root, "scheduler.tasks")
	return true
}

func pruneLegacySchedulerTaskKeys(task *yaml.Node) {
	warned := false
	for index := len(task.Content) - 2; index >= 0; index -= 2 {
		switch task.Content[index].Value {
		case "enabled", "schedule", "retry_on_fail", "retry_delay", "timeout":
		default:
			if !warned {
				log.Printf("config: unknown legacy scheduler task keys are removed and preserved in the migration backup")
				warned = true
			}
			task.Content = append(task.Content[:index], task.Content[index+2:]...)
		}
	}
}

func isDefaultLegacySchedulerTask(id string, task *yaml.Node) bool {
	defaults := map[string]map[string]string{
		"ssl_renewal":            {"enabled": "true", "schedule": "0 3 * * *", "retry_on_fail": "false", "retry_delay": "5m", "timeout": "1h"},
		"geoip_update":           {"enabled": "true", "schedule": "0 3 * * 0", "retry_on_fail": "true", "retry_delay": "1h", "timeout": "1h"},
		"blocklist_update":       {"enabled": "true", "schedule": "0 4 * * *", "retry_on_fail": "true", "retry_delay": "1h", "timeout": "1h"},
		"security_cleanup":       {"enabled": "true", "schedule": "30 3 * * *", "retry_on_fail": "false", "retry_delay": "5m", "timeout": "1h"},
		"keyserver_retry":        {"enabled": "true", "schedule": "@every 15m", "retry_on_fail": "false", "retry_delay": "5m", "timeout": "1h"},
		"token_cleanup":          {"enabled": "true", "schedule": "@every 15m", "retry_on_fail": "false", "retry_delay": "5m", "timeout": "1h"},
		"ip_block_cleanup":       {"enabled": "true", "schedule": "@every 1m", "retry_on_fail": "false", "retry_delay": "5m", "timeout": "1h"},
		"threat_update":          {"enabled": "true", "schedule": "30 4 * * *", "retry_on_fail": "false", "retry_delay": "5m", "timeout": "1h"},
		"cve_update":             {"enabled": "true", "schedule": "0 5 * * *", "retry_on_fail": "true", "retry_delay": "5m", "timeout": "1h"},
		"update_check":           {"enabled": "true", "schedule": "0 6 * * *", "retry_on_fail": "false", "retry_delay": "5m", "timeout": "1h"},
		"log_rotation":           {"enabled": "true", "schedule": "0 0 * * *", "retry_on_fail": "false", "retry_delay": "5m", "timeout": "1h"},
		"backup_daily":           {"enabled": "true", "schedule": "0 2 * * *", "retry_on_fail": "false", "retry_delay": "5m", "timeout": "1h"},
		"backup_hourly":          {"enabled": "false", "schedule": "@hourly", "retry_on_fail": "false", "retry_delay": "5m", "timeout": "1h"},
		"disk_check":             {"enabled": "true", "schedule": "@every 5m", "retry_on_fail": "false", "retry_delay": "5m", "timeout": "1h"},
		"database_check":         {"enabled": "true", "schedule": "@every 1m", "retry_on_fail": "false", "retry_delay": "5m", "timeout": "1h"},
		"healthcheck_self":       {"enabled": "true", "schedule": "@every 5m", "retry_on_fail": "false", "retry_delay": "5m", "timeout": "1h"},
		"health_probe":           {"enabled": "true", "schedule": "@every 30s", "retry_on_fail": "false", "retry_delay": "5m", "timeout": "1h"},
		"tor_health":             {"enabled": "true", "schedule": "@every 10m", "retry_on_fail": "false", "retry_delay": "5m", "timeout": "1h"},
		"i2p_health":             {"enabled": "true", "schedule": "@every 10m", "retry_on_fail": "false", "retry_delay": "5m", "timeout": "1h"},
		"public_ip_refresh":      {"enabled": "true", "schedule": "@every 12h", "retry_on_fail": "false", "retry_delay": "5m", "timeout": "1h"},
		"health_dataset_refresh": {"enabled": "true", "schedule": "@every 1m", "retry_on_fail": "false", "retry_delay": "5m", "timeout": "1h"},
	}
	known, ok := defaults[id]
	if !ok {
		return false
	}
	for index := 0; index+1 < len(task.Content); index += 2 {
		key, value := task.Content[index].Value, task.Content[index+1]
		if value.Kind != yaml.ScalarNode || value.Value != known[key] {
			return false
		}
	}
	return true
}

func migrateLegacyDatabase(root *yaml.Node) bool {
	legacy := findConfigNode(root, "database")
	if legacy == nil || legacy.Kind != yaml.MappingNode {
		return false
	}
	migrated := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for index := 0; index+1 < len(legacy.Content); index += 2 {
		key, value := legacy.Content[index], legacy.Content[index+1]
		if key.Value == "primary" && value.Kind == yaml.MappingNode {
			for child := 0; child+1 < len(value.Content); child += 2 {
				migrated.Content = append(migrated.Content, cloneYAMLNode(value.Content[child]), cloneYAMLNode(value.Content[child+1]))
			}
			continue
		}
		migratedKey := cloneYAMLNode(key)
		if key.Value == "type" {
			migratedKey.Value = "driver"
		}
		migrated.Content = append(migrated.Content, migratedKey, cloneYAMLNode(value))
	}
	destination := findConfigNode(root, "db")
	if destination == nil {
		setConfigNode(root, "db", migrated)
	} else if destination.Kind == yaml.MappingNode {
		mergeMissingConfigNodes(destination, migrated)
	}
	removeLegacyNode(root, "database")
	return true
}

func isKnownSchedulerTask(name string) bool {
	switch name {
	case "ssl_renewal", "geoip_update", "blocklist_update", "security_cleanup", "keyserver_retry", "token_cleanup", "ip_block_cleanup", "threat_update", "cve_update", "update_check", "log_rotation", "backup_daily", "backup_hourly", "disk_check", "database_check", "healthcheck_self", "health_probe", "tor_health", "i2p_health", "public_ip_refresh", "health_dataset_refresh":
		return true
	default:
		return false
	}
}

func pruneEmptyConfigMaps(node *yaml.Node) {
	if node.Kind != yaml.MappingNode {
		return
	}
	for i := len(node.Content) - 2; i >= 0; i -= 2 {
		value := node.Content[i+1]
		pruneEmptyConfigMaps(value)
		if value.Kind == yaml.MappingNode && len(value.Content) == 0 {
			node.Content = append(node.Content[:i], node.Content[i+2:]...)
		}
	}
}

func moveLegacyNode(root *yaml.Node, oldPath, newPath string) bool {
	oldNode := findConfigNode(root, oldPath)
	if oldNode == nil {
		return false
	}
	newNode := findConfigNode(root, newPath)
	if newNode == nil {
		setConfigNode(root, newPath, cloneYAMLNode(oldNode))
	} else if oldNode.Kind == yaml.MappingNode && newNode.Kind == yaml.MappingNode {
		mergeMissingConfigNodes(newNode, oldNode)
	}
	removeLegacyNode(root, oldPath)
	return true
}

func moveLegacyContent(root *yaml.Node, oldPath, newPath, format string, escape bool) bool {
	oldNode := findConfigNode(root, oldPath)
	if oldNode == nil {
		return false
	}
	if findConfigNode(root, newPath) == nil {
		content := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "format"}, {Kind: yaml.ScalarNode, Tag: "!!str", Value: format},
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "body"}, cloneYAMLNode(oldNode),
		}}
		if format == "html" && oldNode.Kind == yaml.ScalarNode {
			content = legacyFooterHTML(oldNode, escape)
		}
		setConfigNode(root, newPath, content)
	}
	removeLegacyNode(root, oldPath)
	return true
}

func mergeMissingConfigNodes(dst, src *yaml.Node) {
	if dst.Kind == yaml.SequenceNode && src.Kind == yaml.SequenceNode {
		for index, value := range src.Content {
			if index >= len(dst.Content) {
				dst.Content = append(dst.Content, cloneYAMLNode(value))
			} else if dst.Content[index].Kind == yaml.MappingNode && value.Kind == yaml.MappingNode {
				mergeMissingConfigNodes(dst.Content[index], value)
			}
		}
		return
	}
	if dst.Kind != yaml.MappingNode || src.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(src.Content); i += 2 {
		key, value := src.Content[i], src.Content[i+1]
		existing := findConfigNode(dst, key.Value)
		if existing == nil {
			dst.Content = append(dst.Content, cloneYAMLNode(key), cloneYAMLNode(value))
		} else if existing.Kind == yaml.MappingNode && value.Kind == yaml.MappingNode {
			mergeMissingConfigNodes(existing, value)
		}
	}
}

func removeLegacyNode(root *yaml.Node, path string) bool {
	parts := strings.Split(path, ".")
	parent := root
	for _, part := range parts[:len(parts)-1] {
		parent = findConfigNode(parent, part)
		if parent == nil {
			return false
		}
	}
	if parent.Kind != yaml.MappingNode {
		return false
	}
	key := parts[len(parts)-1]
	for i := 0; i+1 < len(parent.Content); i += 2 {
		if parent.Content[i].Value == key {
			parent.Content = append(parent.Content[:i], parent.Content[i+2:]...)
			return true
		}
	}
	return false
}

func backupAndWriteConfig(path string, content []byte) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if !isAppOwnedConfigFile(path) {
			return fmt.Errorf("configuration source %s is not a regular file", path)
		}
		path, err = resolveConfigFileTarget(path)
		if err != nil {
			return err
		}
		info, err = os.Lstat(path)
		if err != nil {
			return err
		}
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("configuration source %s is not a regular file", path)
	}
	if info.Mode().Perm()&0o222 == 0 {
		return fmt.Errorf("configuration source %s is read-only", path)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := atomicConfigWrite(path+".bak", original); err != nil {
		return fmt.Errorf("backup original configuration: %w", err)
	}
	if err := atomicConfigWrite(path, content); err != nil {
		return fmt.Errorf("write migrated configuration: %w", err)
	}
	return nil
}

func atomicConfigWrite(path string, content []byte) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			if !isAppOwnedConfigFile(path) {
				return fmt.Errorf("configuration target %s is not a regular file", path)
			}
			var resolveErr error
			path, resolveErr = resolveConfigFileTarget(path)
			if resolveErr != nil {
				return resolveErr
			}
			info, err = os.Lstat(path)
			if err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		if err == nil && !info.Mode().IsRegular() {
			return fmt.Errorf("configuration target %s is not a regular file", path)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	dir := filepath.Dir(path)
	if err := ensureConfigFileDirectory(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".config-migrate-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	return syncDirectory(dir)
}

func legacyFooterHTML(value *yaml.Node, escape bool) *yaml.Node {
	body := value.Value
	if escape {
		body = "<p>" + html.EscapeString(body) + "</p>"
	}
	return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: "format"}, {Kind: yaml.ScalarNode, Tag: "!!str", Value: "html"},
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: "body"}, {Kind: yaml.ScalarNode, Tag: "!!str", Value: body},
	}}
}
