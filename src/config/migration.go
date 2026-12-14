package config

import (
	"fmt"
	"html"
	"log"
	"os"
	"path/filepath"
	"reflect"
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
	moveServerSection := func(oldPath, newPath string) {
		changed = moveLegacyServerNode(root, oldPath, newPath) || changed
	}
	remove := func(keyPath string) { changed = removeLegacyNode(root, keyPath) || changed }
	changed = migrateLegacyDatabase(root) || changed
	moveServerSection("server.database", "db")
	moveServerSection("server.pidfile", "server.pid")
	moveServerSection("server.update", "update")
	moveServerSection("server.update_branch", "update.branch")
	moveServerSection("server.cli_min_version", "update.cli_min_version")
	changed = migrateLegacyLogging(root) || changed
	moveServerSection("server.scheduler", "scheduler")
	moveServerSection("server.tracking", "tracking")
	moveServerSection("server.privacy", "privacy")
	moveServerSection("server.compliance", "compliance")
	moveServerSection("server.third_party", "third_party")
	changed = flattenLegacyPrivacyKeys(root) || changed
	changed = migrateLegacyNotifications(root) || changed
	changed = migrateLegacySchedules(root) || changed
	changed = flattenSchedulerTasks(root) || changed
	moveServerSection("server.web.cookie_consent.message", "privacy.consent.message")
	moveServerSection("server.web.cookie_consent.policy_url", "privacy.consent.policy_url")
	moveServerSection("server.trusted_proxies.additional", "proxy.trusted")
	moveServerSection("server.trusted_proxies.client_ip_header", "proxy.ip_header")
	moveServerSection("server.cache", "cache")
	moveServerSection("server.tokens", "token")
	remove("server.web.cookie_consent.enabled")
	moveServerSection("server.web", "web")
	moveServerSection("server.security_headers.hsts", "web.hsts.enabled")
	moveServerSection("server.security_headers.hsts_max_age", "web.hsts.max_age_seconds")
	remove("server.security_headers")
	moveServerSection("server.security.hsts", "web.hsts")
	moveServerSection("server.security.nel.enabled", "web.headers.nel_enabled")
	moveServerSection("server.security.nel.max_age_seconds", "web.headers.nel_max_age_seconds")
	moveServerSection("server.security.nel.include_subdomains", "web.headers.nel_include_subdomains")
	moveServerSection("server.security.nel.sample_rate", "web.headers.nel_sample_rate")
	changed = migrateLegacyClearSiteData(root) || changed
	remove("server.security.headers")
	moveServerSection("server.security.csrf", "web.csrf")
	moveServerSection("server.security.blocklists", "security.blocklists")
	moveServerSection("server.security.allowlist", "security.allowlist")
	moveServerSection("server.security.reports", "security.reports")
	moveServerSection("server.security.blocked_ips", "security.blocked_ips")
	moveServerSection("server.security.abuse_detection", "security.abuse_detection")
	moveServerSection("server.security.encryption_key", "security.encryption_key")
	moveServerSection("server.security.encryption_key_version", "security.encryption_key_version")
	moveServerSection("server.csrf", "web.csrf")
	moveServerSection("server.title", "server.branding.title")
	moveServerSection("server.description", "server.branding.description")
	moveServerSection("server.branding.logo_url", "server.branding.logo")
	moveServerSection("server.branding.favicon_url", "server.branding.favicon")
	moveServerSection("server.branding.primary_color", "web.ui.accent")
	changed = moveLegacyContent(root, "server.branding.footer_text", "server.branding.content.footer", "html", true) || changed
	move("web.favicon_url", "server.branding.favicon")
	move("web.ui.favicon", "server.branding.favicon")
	move("web.ui.logo", "server.branding.logo")
	changed = moveLegacyContent(root, "web.footer.custom_html", "server.branding.content.footer", "html", false) || changed
	for _, page := range []string{"about", "privacy", "terms"} {
		changed = moveLegacyContent(root, "server.pages."+page+".content", "server.branding.content."+page, "md", false) || changed
	}
	moveServerSection("server.admin.email", "server.contact.admin.email")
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
	canonicalDNSProvider := firstConfigNode(root, "server.ssl.letsencrypt.dns_provider", "ssl.letsencrypt.dns_provider")
	conflictingDNSProviders := legacyDNSProviderAliasesConflict(root) || preserveDNSAliases && canonicalDNSProvider == nil && hasLegacyDNSProviderAlias(root)
	if conflictingDNSProviders {
		configurationMigrationDegraded.Store(true)
		configurationAliasConflict.Store(true)
		warnLegacyKeyMigrationOnce(path, "conflicting legacy DNS provider aliases were preserved; configuration migration is degraded")
	}
	for _, mapping := range [][2]string{
		{"server.ssl.dns01.provider", "server.ssl.letsencrypt.dns_provider"},
		{"server.ssl.letsencrypt.provider", "server.ssl.letsencrypt.dns_provider"},
		{"ssl.dns01.provider", "ssl.letsencrypt.dns_provider"},
		{"ssl.letsencrypt.provider", "ssl.letsencrypt.dns_provider"},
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
	remove("scheduler.enabled")
	for _, key := range []string{
		"server.branding.theme_color", "server.branding.source_code_url", "server.privacy.content", "privacy.content",
		"rate_limit.auth", "limits.auth", "server.rate_limit.auth", "server.limits.auth",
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
	moveServerSection("server.rate_limit", "limit")
	moveServerSection("server.limits", "limit")
	moveServerSection("server.backup.encryption.password", "backup.encryption.password")
	moveServerSection("server.backup.encryption.encryption_password", "backup.encryption.password")
	moveServerSection("server.backup.encryption_password", "backup.encryption.password")
	move("backup.encryption.encryption_password", "backup.encryption.password")
	remove("db.cache.enabled")
	remove("db.cache.offline_mode")
	moveServerSection("server.backup", "backup")
	moveServerSection("server.geoip", "geoip")
	moveServerSection("server.healthz", "healthz")
	changed = migrateLegacyServerCORS(root) || changed
	changed = migrateLegacyServerSections(root, preserveDNSAliases || conflictingDNSProviders) || changed
	changed = migrateLegacyLogging(root) || changed
	changed = migrateLegacyNotifications(root) || changed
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

func migrateLegacyServerSections(root *yaml.Node, preserveDNSAliases bool) bool {
	server := findConfigNode(root, "server")
	if server == nil || server.Kind != yaml.MappingNode {
		return false
	}
	identityKeys := map[string]struct{}{
		"port": {}, "address": {}, "mode": {}, "fqdn": {}, "api_version": {},
		"pid": {}, "daemonize": {}, "baseurl": {}, "token": {},
	}
	sectionNames := map[string]string{
		"logs": "log", "logging": "log", "database": "db",
		"rate_limit": "limit", "limits": "limit", "notifications": "notify",
		"users": "user", "orgs": "org", "pages": "page", "tokens": "token",
		"trusted_proxies": "proxy", "csrf": "web.csrf",
	}
	keys := make([]string, 0, len(server.Content)/2)
	for index := 0; index+1 < len(server.Content); index += 2 {
		keys = append(keys, server.Content[index].Value)
	}
	changed := false
	for _, key := range keys {
		if _, keep := identityKeys[key]; keep {
			continue
		}
		// Preserve unlisted legacy CORS fields after migrating allowed_origins.
		if key == "cors" {
			continue
		}
		if key == "ssl" {
			changed = migrateLegacySSLSectionPreservingDNSAliases(root) || changed
			continue
		}
		if key == "security" {
			changed = migrateLegacySecuritySectionPreservingDatabaseSecrets(root) || changed
			continue
		}
		destination, renamed := sectionNames[key]
		if !renamed {
			destination = key
		}
		changed = moveLegacyServerNode(root, "server."+key, destination) || changed
	}
	return changed
}

func moveLegacyServerNode(root *yaml.Node, oldPath, newPath string) bool {
	return moveLegacyServerNodeWithDynamicMaps(root, oldPath, newPath, schemaDynamicConfigMaps())
}

func moveLegacyServerNodeWithDynamicMaps(root *yaml.Node, oldPath, newPath string, dynamicMaps map[string]struct{}) bool {
	oldNode := findConfigNode(root, oldPath)
	if oldNode == nil {
		return false
	}
	legacy := cloneYAMLNode(oldNode)
	flattenLegacyConfigTail(legacy, newPath, dynamicMaps)
	if newNode := findConfigNode(root, newPath); newNode == nil {
		setConfigNode(root, newPath, legacy)
	} else if newNode.Kind == yaml.MappingNode && legacy.Kind == yaml.MappingNode {
		mergeMissingConfigNodes(newNode, legacy)
	}
	removeLegacyNode(root, oldPath)
	return true
}

func flattenLegacyConfigTail(node *yaml.Node, path string, dynamicMaps map[string]struct{}) {
	if node == nil || node.Kind != yaml.MappingNode || isDynamicConfigMap(path, dynamicMaps) {
		return
	}
	depth := len(strings.Split(path, "."))
	if depth == 2 {
		flattenConfigTailAtDepth(node, path, dynamicMaps)
		return
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		childPath := path + "." + node.Content[index].Value
		flattenLegacyConfigTail(node.Content[index+1], childPath, dynamicMaps)
	}
}

func flattenConfigTailAtDepth(node *yaml.Node, path string, dynamicMaps map[string]struct{}) {
	flattened := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	seen := make(map[string]struct{}, len(node.Content)/2)
	appendValue := func(key string, value *yaml.Node) {
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		flattened.Content = append(flattened.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, cloneYAMLNode(value))
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index].Value, node.Content[index+1]
		childPath := path + "." + key
		if value.Kind != yaml.MappingNode || isDynamicConfigMap(childPath, dynamicMaps) {
			appendValue(key, value)
		}
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index].Value, node.Content[index+1]
		if value.Kind != yaml.MappingNode || isDynamicConfigMap(path+"."+key, dynamicMaps) {
			continue
		}
		flattenConfigTailLeaves(value, path+"."+key, key, dynamicMaps, appendValue)
	}
	*node = *flattened
}

func flattenConfigTailLeaves(node *yaml.Node, path, key string, dynamicMaps map[string]struct{}, appendValue func(string, *yaml.Node)) {
	if node.Kind != yaml.MappingNode || isDynamicConfigMap(path, dynamicMaps) || len(node.Content) == 0 {
		appendValue(key, node)
		return
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		childKey := node.Content[index].Value
		flattenConfigTailLeaves(node.Content[index+1], path+"."+childKey, key+"_"+childKey, dynamicMaps, appendValue)
	}
}

func schemaDynamicConfigMaps() map[string]struct{} {
	paths := make(map[string]struct{})
	var visit func(reflect.Type, string, map[reflect.Type]bool)
	visit = func(kind reflect.Type, path string, ancestors map[reflect.Type]bool) {
		for kind.Kind() == reflect.Pointer {
			kind = kind.Elem()
		}
		if kind.Kind() == reflect.Map {
			paths[path] = struct{}{}
			return
		}
		if kind.Kind() != reflect.Struct || ancestors[kind] {
			return
		}
		ancestors[kind] = true
		defer delete(ancestors, kind)
		for index := 0; index < kind.NumField(); index++ {
			field := kind.Field(index)
			name, inline, skip := yamlFieldName(field)
			if skip {
				continue
			}
			childPath := path
			if !inline {
				childPath = joinConfigPath(path, name)
			}
			visit(field.Type, childPath, ancestors)
		}
	}
	visit(reflect.TypeOf(AppConfig{}), "", make(map[reflect.Type]bool))
	for _, path := range []string{
		"ssl.letsencrypt.dns_credentials",
		"branding.content",
		"scheduler.tasks", "metrics.auth.tokens", "page.help.content",
		"contact.admin.webhooks", "contact.security.webhooks", "contact.abuse.webhooks", "contact.general.webhooks",
	} {
		paths[path] = struct{}{}
	}
	return paths
}

func isDynamicConfigMap(path string, dynamicMaps map[string]struct{}) bool {
	if _, exists := dynamicMaps[path]; exists {
		return true
	}
	parts := strings.Split(path, ".")
	for candidate := range dynamicMaps {
		candidateParts := strings.Split(candidate, ".")
		if len(parts) != len(candidateParts) {
			continue
		}
		match := true
		for index, part := range candidateParts {
			if part != "*" && part != parts[index] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func migrateLegacySecuritySectionPreservingDatabaseSecrets(root *yaml.Node) bool {
	legacy := findConfigNode(root, "server.security")
	if legacy == nil || legacy.Kind != yaml.MappingNode {
		return false
	}
	preserved := map[string]struct{}{
		"installation_secret": {}, "installation_secret_previous": {},
		"installation_secret_previous_expires": {}, "encryption_key_previous": {},
		"encryption_key_previous_expires": {},
	}
	keys := make([]string, 0, len(legacy.Content)/2)
	for index := 0; index+1 < len(legacy.Content); index += 2 {
		keys = append(keys, legacy.Content[index].Value)
	}
	changed := false
	for _, key := range keys {
		if _, keep := preserved[key]; keep {
			continue
		}
		changed = moveLegacyServerNode(root, "server.security."+key, "security."+key) || changed
	}
	return changed
}

func migrateLegacySSLSectionPreservingDNSAliases(root *yaml.Node) bool {
	legacy := findConfigNode(root, "server.ssl")
	if legacy == nil || legacy.Kind != yaml.MappingNode {
		return false
	}
	keys := make([]string, 0, len(legacy.Content)/2)
	for index := 0; index+1 < len(legacy.Content); index += 2 {
		keys = append(keys, legacy.Content[index].Value)
	}
	changed := false
	for _, key := range keys {
		if key == "dns01" || key == "letsencrypt" {
			continue
		}
		changed = moveLegacyServerNode(root, "server.ssl."+key, "ssl."+key) || changed
	}
	return changed
}

func migrateLegacyServerCORS(root *yaml.Node) bool {
	legacy := findConfigNode(root, "server.cors")
	if legacy == nil {
		return false
	}
	if legacy.Kind != yaml.MappingNode {
		return moveLegacyNode(root, "server.cors", "web.cors")
	}
	origins := findConfigNode(legacy, "allowed_origins")
	if origins == nil {
		return false
	}
	if findConfigNode(root, "web.cors") == nil {
		value := ""
		if origins.Kind == yaml.SequenceNode {
			items := make([]string, 0, len(origins.Content))
			for _, item := range origins.Content {
				var origin string
				if item.Decode(&origin) == nil {
					items = append(items, origin)
				}
			}
			value = strings.Join(items, ",")
		} else if origins.Decode(&value) != nil {
			return false
		}
		setConfigNode(root, "web.cors", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
	}
	removeLegacyNode(root, "server.cors.allowed_origins")
	removeEmptyConfigNode(root, "server.cors")
	return true
}

func legacyDNSProviderAliasesConflict(root *yaml.Node) bool {
	dns01Provider := firstConfigNode(root, "server.ssl.dns01.provider", "ssl.dns01.provider")
	letsEncryptProvider := firstConfigNode(root, "server.ssl.letsencrypt.provider", "ssl.letsencrypt.provider")
	canonicalProvider := firstConfigNode(root, "server.ssl.letsencrypt.dns_provider", "ssl.letsencrypt.dns_provider")
	return dns01Provider != nil && letsEncryptProvider != nil && canonicalProvider == nil && !yamlNodesEqual(dns01Provider, letsEncryptProvider)
}

func hasLegacyDNSProviderAlias(root *yaml.Node) bool {
	return firstConfigNode(root, "server.ssl.dns01.provider", "ssl.dns01.provider") != nil || firstConfigNode(root, "server.ssl.letsencrypt.provider", "ssl.letsencrypt.provider") != nil
}

func firstConfigNode(root *yaml.Node, paths ...string) *yaml.Node {
	for _, path := range paths {
		if node := findConfigNode(root, path); node != nil {
			return node
		}
	}
	return nil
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
	changed = moveLegacyNode(root, "metrics.auth.tokens.prometheus", "metrics.prometheus.token") || changed
	changed = moveLegacyNode(root, "metrics.auth.tokens.grafana", "metrics.grafana.token") || changed
	changed = moveLegacyNode(root, "metrics.auth.tokens.loki", "metrics.loki.token.pull") || changed
	changed = moveLegacyNode(root, "metrics.auth.allow_unauthenticated", "metrics.allow_unauthenticated") || changed
	changed = migrateLegacyLokiToken(root) || changed
	if removeLegacyNode(root, "server.notifications") {
		changed = true
	}
	return changed
}

func migrateLegacyLokiToken(root *yaml.Node) bool {
	legacy := findConfigNode(root, "metrics.loki.token")
	if legacy == nil || legacy.Kind != yaml.ScalarNode {
		return false
	}
	return moveLegacyNode(root, "metrics.loki.token", "metrics.loki.token.push")
}

func migrateLegacyClearSiteData(root *yaml.Node) bool {
	changed := false
	for _, mapping := range [][2]string{
		{"server.security.headers.clear_site_data.on_token_revocation", "web.headers.clear_site_data_on_token_revocation"},
		{"server.security.headers.clear_site_data.on_consent_withdrawal", "web.headers.clear_site_data_on_consent_withdrawal"},
		{"server.security.headers.clear_site_data.execution_contexts", "web.headers.clear_site_data_execution_contexts"},
		{"web.headers.clear_site_data.on_token_revocation", "web.headers.clear_site_data_on_token_revocation"},
		{"web.headers.clear_site_data.on_consent_withdrawal", "web.headers.clear_site_data_on_consent_withdrawal"},
		{"web.headers.clear_site_data.execution_contexts", "web.headers.clear_site_data_execution_contexts"},
	} {
		changed = moveLegacyNode(root, mapping[0], mapping[1]) || changed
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

func migrateLegacyLogging(root *yaml.Node) bool {
	dynamicMaps := schemaDynamicConfigMaps()
	dynamicMaps["log.remote"] = struct{}{}
	dynamicMaps["log.defaults"] = struct{}{}
	changed := moveLegacyServerNodeWithDynamicMaps(root, "server.logs", "log", dynamicMaps)
	changed = moveLegacyServerNodeWithDynamicMaps(root, "server.logging", "log", dynamicMaps) || changed
	changed = moveLegacyNode(root, "log.access_format", "log.access.type") || changed
	for _, kind := range []string{"access", "server", "error", "app", "auth", "audit", "security", "debug"} {
		changed = moveLegacyNode(root, "log."+kind+".filename", "log."+kind+".file") || changed
		changed = moveLegacyNode(root, "log."+kind+".format", "log."+kind+".type") || changed
	}
	changed = moveLegacyNode(root, "log.defaults.custom", "log.custom") || changed
	changed = moveLegacyNode(root, "log.defaults.rotate", "log.rotate") || changed
	changed = moveLegacyNode(root, "log.defaults.keep", "log.keep") || changed
	removeEmptyConfigNode(root, "log.defaults")
	changed = moveLegacyNode(root, "log.remote.include_debug", "log.include_debug") || changed
	for _, field := range []string{"enabled", "forward_debug", "address", "transport", "app_name", "facility"} {
		changed = moveLegacyNode(root, "log.remote.syslog."+field, "log.syslog."+field) || changed
	}
	for _, field := range []string{"verify_peer", "ca_file", "client_cert_file", "client_key_file"} {
		changed = moveLegacyNode(root, "log.remote.syslog.tls."+field, "log.syslog.tls_"+field) || changed
	}
	for _, mapping := range [][2]string{
		{"log.remote.loki.enabled", "metrics.loki.enabled"},
		{"log.remote.loki.debug", "metrics.loki.debug"},
		{"log.remote.loki.push_url", "metrics.loki.url"},
		{"log.remote.loki.tenant_id", "metrics.loki.tenant"},
		{"log.remote.loki.auth.bearer_token", "metrics.loki.token.push"},
		{"log.remote.loki.auth.username", "metrics.loki.username"},
		{"log.remote.loki.auth.password", "metrics.loki.password"},
		{"log.remote.loki.labels.environment", "metrics.loki.environment"},
	} {
		changed = moveLegacyNode(root, mapping[0], mapping[1]) || changed
	}
	removeEmptyConfigNode(root, "log.remote.loki.auth")
	removeEmptyConfigNode(root, "log.remote.loki.labels")
	removeEmptyConfigNode(root, "log.remote.loki")
	removeEmptyConfigNode(root, "log.remote.syslog.tls")
	removeEmptyConfigNode(root, "log.remote.syslog")
	removeEmptyConfigNode(root, "log.remote")
	delete(dynamicMaps, "log.remote")
	delete(dynamicMaps, "log.defaults")
	for _, path := range []string{"log.defaults", "log.remote"} {
		flattenLegacyConfigTail(findConfigNode(root, path), path, dynamicMaps)
	}
	removeEmptyConfigNode(root, "log.defaults")
	removeEmptyConfigNode(root, "log.remote")
	return changed
}

func removeEmptyConfigNode(root *yaml.Node, path string) {
	node := findConfigNode(root, path)
	if node != nil && node.Kind == yaml.MappingNode && len(node.Content) == 0 {
		removeLegacyNode(root, path)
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
	legacyFormat := format
	body := oldNode
	if oldNode.Kind == yaml.MappingNode {
		if value := findConfigNode(oldNode, "format"); value != nil {
			_ = value.Decode(&legacyFormat)
		}
		if value := findConfigNode(oldNode, "body"); value != nil {
			body = value
		}
	}
	if format == "html" && body.Kind == yaml.ScalarNode {
		legacy := legacyFooterHTML(body, escape)
		if value := findConfigNode(legacy, "format"); value != nil {
			_ = value.Decode(&legacyFormat)
		}
		if value := findConfigNode(legacy, "body"); value != nil {
			body = value
		}
	}
	if findConfigNode(root, newPath+".format") == nil {
		setConfigNode(root, newPath+".format", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: legacyFormat})
	}
	if findConfigNode(root, newPath+".body") == nil {
		setConfigNode(root, newPath+".body", cloneYAMLNode(body))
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
