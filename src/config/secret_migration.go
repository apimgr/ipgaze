package config

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

func migrateConfiguredSecrets(path string, primary []byte) []byte {
	var primaryDoc yaml.Node
	if err := yaml.Unmarshal(primary, &primaryDoc); err != nil || len(primaryDoc.Content) == 0 || primaryDoc.Content[0].Kind != yaml.MappingNode {
		return primary
	}
	dropins, err := configDropInPaths(configDropInDirectory(filepath.Dir(path)))
	if err != nil {
		log.Printf("config: secret migration skipped: %v", err)
		return primary
	}
	type sourceFile struct {
		path      string
		content   []byte
		original  *yaml.Node
		root      *yaml.Node
		isPrimary bool
	}
	sources := []sourceFile{{path: path, content: primary, original: cloneYAMLNode(primaryDoc.Content[0]), root: primaryDoc.Content[0], isPrimary: true}}
	merged := cloneYAMLNode(primaryDoc.Content[0])
	for _, dropin := range dropins {
		data, readErr := os.ReadFile(dropin)
		if readErr != nil {
			log.Printf("config: secret migration skipped for %s: %v", dropin, readErr)
			return primary
		}
		var document yaml.Node
		if parseErr := yaml.Unmarshal(data, &document); parseErr != nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
			log.Printf("config: secret migration skipped for %s: invalid YAML", dropin)
			return primary
		}
		sources = append(sources, sourceFile{path: dropin, content: data, original: cloneYAMLNode(document.Content[0]), root: document.Content[0]})
		mergeConfigNodes(merged, document.Content[0], "", dropin, map[string]string{}, map[string]configSourceLocation{}, &[]configOverride{})
	}
	secretPath := filepath.Join(filepath.Dir(path), "secrets.yml")
	var secretDoc yaml.Node
	var secretBytes []byte
	secretExisted := false
	if data, readErr := os.ReadFile(secretPath); readErr == nil {
		secretExisted = true
		secretBytes = data
		if err := yaml.Unmarshal(data, &secretDoc); err != nil || len(secretDoc.Content) == 0 || secretDoc.Content[0].Kind != yaml.MappingNode {
			log.Printf("config: secret migration skipped: existing secrets.yml is invalid")
			return primary
		}
	} else if !os.IsNotExist(readErr) {
		log.Printf("config: secret migration skipped: %v", readErr)
		return primary
	} else {
		secretDoc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	secretRoot := secretDoc.Content[0]
	originalSecretRoot := cloneYAMLNode(secretRoot)
	moveLegacyNode(secretRoot, "server.security.encryption_key", "security.encryption_key")
	moveLegacyNode(secretRoot, "server.security.encryption_key_version", "security.encryption_key_version")
	for _, legacyPath := range []string{"server.database.token", "database.token"} {
		moveLegacyNode(secretRoot, legacyPath, "db.token")
	}
	for _, legacyPath := range []string{"server.database.url", "database.url"} {
		if value := findConfigNode(secretRoot, legacyPath); value != nil && value.Kind == yaml.ScalarNode && connectionURLHasCredential(legacyPath, value.Value) {
			moveLegacyNode(secretRoot, legacyPath, "db.url")
		}
	}
	for _, legacyPath := range []string{
		"server.backup.encryption_password",
		"server.backup.encryption.password",
		"server.backup.encryption.encryption_password",
	} {
		moveLegacyNode(secretRoot, legacyPath, "backup.encryption.password")
	}
	combined := cloneYAMLNode(merged)
	mergeConfigNodes(combined, secretRoot, "", secretPath, map[string]string{}, map[string]configSourceLocation{}, &[]configOverride{})
	if legacyDNSProviderAliasesConflict(combined) {
		configurationMigrationDegraded.Store(true)
		log.Printf("config: conflicting legacy DNS provider aliases; preserving source values and skipping configured-secret migration")
		for _, source := range sources {
			if !hasLegacyDNSMigrationValue(source.root) {
				continue
			}
			if err := backupConfigSourceOnce(source.path, source.content); err != nil {
				log.Printf("config: conflicting legacy DNS values in %s could not be backed up: %v", source.path, err)
			}
		}
		return primary
	}
	migrateLegacyNotifications(combined)
	migrateLegacyServerSections(combined, true)
	migrateLegacyLogging(combined)
	moveLegacyNode(combined, "server.ssl.letsencrypt.dns_credentials", "ssl.letsencrypt.dns_credentials")
	moveLegacyNode(combined, "server.ssl.dns01.dns_credentials", "ssl.letsencrypt.dns_credentials")
	for index := range sources {
		migrateLegacyNotifications(sources[index].root)
		migrateLegacyServerSections(sources[index].root, true)
		migrateLegacyLogging(sources[index].root)
		moveLegacyNode(sources[index].root, "server.ssl.letsencrypt.dns_credentials", "ssl.letsencrypt.dns_credentials")
		moveLegacyNode(sources[index].root, "server.ssl.dns01.dns_credentials", "ssl.letsencrypt.dns_credentials")
	}
	if urlNode := findConfigNode(combined, "db.url"); urlNode != nil && urlNode.Kind == yaml.ScalarNode {
		explicitToken := ""
		if tokenNode := findConfigNode(combined, "db.token"); tokenNode != nil && tokenNode.Kind == yaml.ScalarNode {
			explicitToken = tokenNode.Value
		}
		result, changed := normalizeLibSQLURL(urlNode.Value, explicitToken)
		if changed {
			setConfigNode(combined, "db.url", configSecretStringNode(result.URL))
			if explicitToken == "" && result.Token != "" {
				setConfigNode(combined, "db.token", configSecretStringNode(result.Token))
			}
			logLibSQLURLNormalization(result)
			for index := range sources {
				if sourceURL := findConfigNode(sources[index].root, "db.url"); sourceURL != nil && sourceURL.Kind == yaml.ScalarNode {
					if sourceResult, sourceChanged := normalizeLibSQLURL(sourceURL.Value, ""); sourceChanged {
						setConfigNode(sources[index].root, "db.url", configSecretStringNode(sourceResult.URL))
					}
				}
			}
			if secretURL := findConfigNode(secretRoot, "db.url"); secretURL != nil && secretURL.Kind == yaml.ScalarNode {
				if connectionURLHasCredential("db.url", result.URL) {
					setConfigNode(secretRoot, "db.url", configSecretStringNode(result.URL))
				} else {
					removeLegacyNode(secretRoot, "db.url")
				}
			}
		}
	}
	legacyDNS, legacyErr := prepareLegacyDNSCredentials(combined)
	if legacyErr != nil {
		configurationMigrationDegraded.Store(true)
		configurationCredentialMigrationFailed.Store(true)
		preserveLegacyDNSBackup(path, primary)
		log.Printf("config: legacy DNS credential migration failed; preserving source values: %v", legacyErr)
		return primary
	}
	combinedBytes, err := yaml.Marshal(&yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{combined}})
	if err != nil {
		log.Printf("config: secret migration skipped: encode merged credentials: %v", err)
		return primary
	}
	cfg := DefaultConfig()
	if err := yaml.Unmarshal(combinedBytes, cfg); err != nil {
		log.Printf("config: secret migration skipped: read merged credentials: %v", err)
		return primary
	}
	changedDNS, normalizeErr := normalizeDNSCredentials(cfg)
	if normalizeErr != nil {
		configurationMigrationDegraded.Store(true)
		configurationCredentialMigrationFailed.Store(true)
		preserveLegacyDNSBackup(path, primary)
		log.Printf("config: DNS credential migration failed; preserving source values: %v", normalizeErr)
		return primary
	}
	changedBackupPassword, normalizeErr := normalizeBackupEncryptionPassword(cfg)
	if normalizeErr != nil {
		configurationMigrationDegraded.Store(true)
		log.Printf("config: backup password migration failed; preserving source values")
		return primary
	}
	if changedBackupPassword {
		setConfigNode(combined, "backup.encryption.password", configSecretStringNode(cfg.Backup.Encryption.Password))
		setConfigNode(combined, "security.encryption_key", configSecretStringNode(cfg.Security.EncryptionKey))
		if cfg.Security.EncryptionKeyVersion == "" {
			cfg.Security.EncryptionKeyVersion = "1"
		}
		setConfigNode(combined, "security.encryption_key_version", configSecretStringNode(cfg.Security.EncryptionKeyVersion))
	}
	newSecrets := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if !extractConfigSecrets(combined, newSecrets, "") {
		return primary
	}
	if err := validateSecretKeys(newSecrets, "", secretPath); err != nil {
		log.Printf("config: secret migration skipped: %v", err)
		return primary
	}
	for _, source := range sources {
		found := extractConfigSecrets(source.root, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}, "")
		if !found {
			continue
		}
		info, statErr := os.Lstat(source.path)
		if statErr == nil && info.Mode()&os.ModeSymlink != 0 && isAppOwnedConfigFile(source.path) {
			info, statErr = os.Stat(source.path)
		}
		if statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o222 == 0 {
			log.Printf("config: secret migration skipped because source %s cannot be rewritten safely", source.path)
			return primary
		}
	}
	mergeMissingConfigNodes(secretRoot, newSecrets)
	if changedBackupPassword {
		setConfigNode(secretRoot, "backup.encryption.password", configSecretStringNode(cfg.Backup.Encryption.Password))
		setConfigNode(secretRoot, "security.encryption_key", configSecretStringNode(cfg.Security.EncryptionKey))
		setConfigNode(secretRoot, "security.encryption_key_version", configSecretStringNode(cfg.Security.EncryptionKeyVersion))
	}
	if changedDNS && cfg.Security.EncryptionKey != "" {
		setConfigNode(secretRoot, "security.encryption_key", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: cfg.Security.EncryptionKey})
		if findConfigNode(secretRoot, "security.encryption_key_version") == nil {
			setConfigNode(secretRoot, "security.encryption_key_version", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "1"})
		}
	}
	if changedDNS || legacyDNS {
		dnsBytes, marshalErr := yaml.Marshal(cfg.Server.SSL.LetsEncrypt.DNSCredentials)
		if marshalErr != nil {
			log.Printf("config: secret migration skipped: encode encrypted DNS credentials: %v", marshalErr)
			return primary
		}
		var dnsDoc yaml.Node
		if unmarshalErr := yaml.Unmarshal(dnsBytes, &dnsDoc); unmarshalErr != nil || len(dnsDoc.Content) == 0 {
			log.Printf("config: secret migration skipped: decode encrypted DNS credentials")
			return primary
		}
		setConfigNode(secretRoot, "ssl.letsencrypt.dns_credentials", dnsDoc.Content[0])
	}
	encodedSecrets, err := syncYAMLNodeBytes(secretBytes, originalSecretRoot, secretRoot, "")
	if err != nil {
		log.Printf("config: secret migration skipped: update secrets safely: %v", err)
		return primary
	}
	if info, statErr := os.Lstat(secretPath); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 && isAppOwnedConfigFile(secretPath) {
			info, statErr = os.Stat(secretPath)
		}
		if statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o222 == 0 {
			log.Printf("config: secret migration skipped because %s cannot be written safely", secretPath)
			return primary
		}
	} else if !os.IsNotExist(statErr) {
		log.Printf("config: secret migration skipped because %s cannot be inspected: %v", secretPath, statErr)
		return primary
	}
	type sourceUpdate struct {
		source  sourceFile
		content []byte
	}
	updates := make([]sourceUpdate, 0, len(sources))
	var newPrimary []byte
	for _, source := range sources {
		for _, providerPath := range []string{
			"server.ssl.dns01.provider", "server.ssl.letsencrypt.provider",
			"ssl.dns01.provider", "ssl.letsencrypt.provider",
		} {
			moveLegacyNode(source.root, providerPath, "ssl.letsencrypt.dns_provider")
		}
		removeConfigSecrets(source.root, "")
		for _, credentialsPath := range []string{
			"server.ssl.dns01.credentials_encrypted", "server.ssl.letsencrypt.credentials_encrypted",
			"ssl.dns01.credentials_encrypted", "ssl.letsencrypt.credentials_encrypted",
		} {
			removeLegacyNode(source.root, credentialsPath)
		}
		if yamlNodesEqual(source.original, source.root) {
			continue
		}
		pruneEmptyConfigMaps(source.root)
		data, updateErr := syncYAMLNodeBytes(source.content, source.original, source.root, "")
		if updateErr != nil {
			log.Printf("config: could not update secrets in %s without changing unrelated bytes: %v", source.path, updateErr)
			return primary
		}
		updates = append(updates, sourceUpdate{source: source, content: data})
		if source.isPrimary {
			newPrimary = data
		}
	}
	writeSources := func() ([]sourceUpdate, error) {
		written := make([]sourceUpdate, 0, len(updates))
		for _, update := range updates {
			written = append(written, update)
			if err := backupAndWriteConfig(update.source.path, update.content); err != nil {
				return written, fmt.Errorf("write migrated source %s: %w", update.source.path, err)
			}
		}
		return written, nil
	}
	rollbackSources := func(written []sourceUpdate) {
		for index := len(written) - 1; index >= 0; index-- {
			update := written[index]
			if err := atomicConfigWrite(update.source.path, update.source.content); err != nil {
				configurationMigrationDegraded.Store(true)
				log.Printf("config: failed to restore %s after secret migration failure: %v", update.source.path, err)
			}
		}
	}
	written, err := writeSources()
	if err != nil {
		rollbackSources(written)
		log.Printf("config: secret migration rolled back because a source could not be cleaned: %v", err)
		return primary
	}
	if err := atomicPrivateWrite(secretPath, encodedSecrets); err != nil {
		rollbackSources(written)
		if secretExisted {
			if restoreErr := atomicPrivateWrite(secretPath, secretBytes); restoreErr != nil {
				configurationMigrationDegraded.Store(true)
				log.Printf("config: failed to restore secrets.yml after migration failure: %v", restoreErr)
			}
		} else if removeErr := os.Remove(secretPath); removeErr != nil && !os.IsNotExist(removeErr) {
			configurationMigrationDegraded.Store(true)
			log.Printf("config: failed to remove secrets.yml after migration failure: %v", removeErr)
		}
		log.Printf("config: secret migration rolled back because secrets.yml could not be written: %v", err)
		return primary
	}
	if newPrimary != nil {
		return newPrimary
	}
	return primary
}

func configSecretStringNode(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
}

func hasLegacyDNSMigrationValue(root *yaml.Node) bool {
	for _, path := range []string{
		"server.ssl.dns01.provider", "server.ssl.letsencrypt.provider",
		"server.ssl.dns01.credentials_encrypted", "server.ssl.letsencrypt.credentials_encrypted",
		"ssl.dns01.provider", "ssl.letsencrypt.provider",
		"ssl.dns01.credentials_encrypted", "ssl.letsencrypt.credentials_encrypted",
	} {
		if findConfigNode(root, path) != nil {
			return true
		}
	}
	return false
}

func backupConfigSourceOnce(path string, content []byte) error {
	backupPath := path + ".bak"
	if existing, err := os.ReadFile(backupPath); err == nil {
		if legacyDNSBackupContainsCurrentValues(existing, content) {
			if info, statErr := os.Stat(backupPath); statErr == nil && info.Mode().Perm() == 0o600 {
				return nil
			}
		} else if _, statErr := os.Lstat(backupPath); statErr != nil && !os.IsNotExist(statErr) {
			return statErr
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return atomicPrivateWrite(backupPath, content)
}

func legacyDNSBackupContainsCurrentValues(backup, source []byte) bool {
	var backupDocument, sourceDocument yaml.Node
	if yaml.Unmarshal(backup, &backupDocument) != nil || len(backupDocument.Content) == 0 ||
		yaml.Unmarshal(source, &sourceDocument) != nil || len(sourceDocument.Content) == 0 {
		return false
	}
	for _, path := range []string{
		"server.ssl.dns01.provider", "server.ssl.letsencrypt.provider",
		"server.ssl.dns01.credentials_encrypted", "server.ssl.letsencrypt.credentials_encrypted",
	} {
		current := findConfigNode(sourceDocument.Content[0], path)
		if current != nil && !yamlNodesEqual(current, findConfigNode(backupDocument.Content[0], path)) {
			return false
		}
	}
	return true
}

func preserveLegacyDNSBackup(path string, primary []byte) {
	if err := atomicPrivateWrite(path+".bak", primary); err != nil {
		log.Printf("config: could not preserve server.yml.bak after DNS credential migration failure: %v", err)
	}
}

func prepareLegacyDNSCredentials(root *yaml.Node) (bool, error) {
	moveLegacyNode(root, "server.ssl.letsencrypt.dns_provider", "ssl.letsencrypt.dns_provider")
	for _, providerPath := range []string{
		"server.ssl.dns01.provider", "server.ssl.letsencrypt.provider",
		"ssl.dns01.provider", "ssl.letsencrypt.provider",
	} {
		if provider := findConfigNode(root, providerPath); provider != nil {
			if findConfigNode(root, "ssl.letsencrypt.dns_provider") == nil {
				setConfigNode(root, "ssl.letsencrypt.dns_provider", cloneYAMLNode(provider))
			}
			removeLegacyNode(root, providerPath)
		}
	}
	var encrypted *yaml.Node
	for _, credentialsPath := range []string{
		"server.ssl.dns01.credentials_encrypted",
		"server.ssl.letsencrypt.credentials_encrypted",
		"ssl.dns01.credentials_encrypted",
		"ssl.letsencrypt.credentials_encrypted",
	} {
		if value := findConfigNode(root, credentialsPath); value != nil {
			if encrypted != nil {
				return false, fmt.Errorf("multiple legacy DNS credential ciphertexts are configured")
			}
			encrypted = cloneYAMLNode(value)
			removeLegacyNode(root, credentialsPath)
		}
	}
	if encrypted == nil {
		return false, nil
	}
	if encrypted.Kind != yaml.ScalarNode || encrypted.Tag != "!!str" || encrypted.Value == "" {
		return false, fmt.Errorf("legacy DNS credential ciphertext is malformed")
	}
	if strings.TrimSpace(nodeString(findConfigNode(root, "ssl.letsencrypt.dns_provider"))) == "" {
		return false, fmt.Errorf("legacy DNS credentials have no provider")
	}
	credentialsPath := "ssl.letsencrypt.dns_credentials"
	credentials := findConfigNode(root, credentialsPath)
	if credentials == nil {
		credentials = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setConfigNode(root, credentialsPath, credentials)
	}
	if credentials.Kind != yaml.MappingNode || findConfigNode(credentials, "credentials_encrypted") != nil {
		return false, fmt.Errorf("legacy DNS credential destination is malformed or already occupied")
	}
	setConfigNode(credentials, "credentials_encrypted", encrypted)
	return true, nil
}

func nodeString(node *yaml.Node) string {
	if node == nil || node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return ""
	}
	return node.Value
}

func extractConfigSecrets(source, destination *yaml.Node, prefix string) bool {
	selected, found := secretConfigSubset(source, prefix)
	if !found {
		return false
	}
	mergeMissingConfigNodes(destination, selected)
	return true
}

func secretConfigSubset(source *yaml.Node, prefix string) (*yaml.Node, bool) {
	if source == nil {
		return nil, false
	}
	if isSecretConfigValue(prefix, source) {
		return cloneYAMLNode(source), true
	}
	selected := cloneYAMLNode(source)
	found := false
	switch source.Kind {
	case yaml.MappingNode:
		selected.Content = nil
		for index := 0; index+1 < len(source.Content); index += 2 {
			key, value := source.Content[index], source.Content[index+1]
			path := key.Value
			if prefix != "" {
				path = prefix + "." + path
			}
			if subset, ok := secretConfigSubset(value, path); ok {
				selected.Content = append(selected.Content, cloneYAMLNode(key), subset)
				found = true
			}
		}
	case yaml.SequenceNode:
		selected.Content = make([]*yaml.Node, 0, len(source.Content))
		for _, child := range source.Content {
			subset, ok := secretConfigSubset(child, prefix+"[]")
			if !ok {
				subset = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			}
			selected.Content = append(selected.Content, subset)
			found = found || ok
		}
	default:
		return nil, false
	}
	return selected, found
}

func removeConfigSecrets(source *yaml.Node, prefix string) bool {
	if source == nil || source.Kind != yaml.MappingNode {
		return false
	}
	changed := false
	for index := 0; index+1 < len(source.Content); {
		key := source.Content[index].Value
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		if isSecretConfigValue(path, source.Content[index+1]) {
			source.Content = append(source.Content[:index], source.Content[index+2:]...)
			changed = true
			continue
		}
		value := source.Content[index+1]
		if value.Kind == yaml.MappingNode && removeConfigSecrets(value, path) {
			changed = true
		}
		if value.Kind == yaml.SequenceNode {
			for _, child := range value.Content {
				if child.Kind == yaml.MappingNode && removeConfigSecrets(child, path+"[]") {
					changed = true
				}
			}
		}
		index += 2
	}
	return changed
}
