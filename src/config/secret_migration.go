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
	dropins, err := configDropInPaths(filepath.Join(filepath.Dir(path), "yaml.d"))
	if err != nil {
		log.Printf("config: secret migration skipped: %v", err)
		return primary
	}
	type sourceFile struct {
		path      string
		root      *yaml.Node
		isPrimary bool
	}
	sources := []sourceFile{{path: path, root: primaryDoc.Content[0], isPrimary: true}}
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
		sources = append(sources, sourceFile{path: dropin, root: document.Content[0]})
		mergeConfigNodes(merged, document.Content[0], "", dropin, map[string]string{}, map[string]configSourceLocation{}, &[]configOverride{})
	}
	secretPath := filepath.Join(filepath.Dir(path), "secrets.yml")
	var secretDoc yaml.Node
	if data, readErr := os.ReadFile(secretPath); readErr == nil {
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
	combined := cloneYAMLNode(merged)
	mergeConfigNodes(combined, secretRoot, "", secretPath, map[string]string{}, map[string]configSourceLocation{}, &[]configOverride{})
	legacyDNS, legacyErr := prepareLegacyDNSCredentials(combined)
	if legacyErr != nil {
		configurationMigrationDegraded.Store(true)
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
		preserveLegacyDNSBackup(path, primary)
		log.Printf("config: DNS credential migration failed; preserving source values: %v", normalizeErr)
		return primary
	}
	newSecrets := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if !extractConfigSecrets(combined, newSecrets, "") {
		return primary
	}
	if err := validateSecretKeys(newSecrets, "", secretPath); err != nil {
		log.Printf("config: secret migration skipped: %v", err)
		return primary
	}
	mergeMissingConfigNodes(secretRoot, newSecrets)
	if changedDNS && cfg.Server.Security.EncryptionKey != "" {
		setConfigNode(secretRoot, "server.security.encryption_key", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: cfg.Server.Security.EncryptionKey})
		if findConfigNode(secretRoot, "server.security.encryption_key_version") == nil {
			setConfigNode(secretRoot, "server.security.encryption_key_version", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "1"})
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
		setConfigNode(secretRoot, "server.ssl.letsencrypt.dns_credentials", dnsDoc.Content[0])
	}
	encodedSecrets, err := yaml.Marshal(&secretDoc)
	if err != nil {
		log.Printf("config: secret migration skipped: encode secrets: %v", err)
		return primary
	}
	if err := atomicPrivateWrite(secretPath, encodedSecrets); err != nil {
		log.Printf("config: secret migration could not persist secrets.yml: %v", err)
		return primary
	}
	var newPrimary []byte
	for _, source := range sources {
		for _, providerPath := range []string{"server.ssl.dns01.provider", "server.ssl.letsencrypt.provider"} {
			moveLegacyNode(source.root, providerPath, "server.ssl.letsencrypt.dns_provider")
		}
		removed := removeConfigSecrets(source.root, "")
		removed = removeLegacyNode(source.root, "server.ssl.dns01.credentials_encrypted") || removed
		removed = removeLegacyNode(source.root, "server.ssl.letsencrypt.credentials_encrypted") || removed
		if !removed {
			continue
		}
		pruneEmptyConfigMaps(source.root)
		document := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{source.root}}
		data, marshalErr := yaml.Marshal(document)
		if marshalErr != nil {
			log.Printf("config: could not rewrite secrets from %s: %v", source.path, marshalErr)
			continue
		}
		writePath := source.path
		if !source.isPrimary {
			if info, statErr := os.Lstat(writePath); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
				resolved, resolveErr := filepath.EvalSymlinks(writePath)
				if resolveErr != nil {
					log.Printf("config: could not resolve secret-bearing drop-in %s: %v", writePath, resolveErr)
					continue
				}
				writePath = resolved
			}
		}
		if source.isPrimary {
			newPrimary = data
			if err := backupAndWriteConfig(path, data); err != nil {
				log.Printf("config: could not remove migrated secrets from %s: %v", path, err)
				newPrimary = nil
			}
		} else if err := atomicConfigWrite(writePath, data); err != nil {
			log.Printf("config: could not remove migrated secrets from %s: %v", writePath, err)
		}
	}
	if newPrimary != nil {
		return newPrimary
	}
	return primary
}

func preserveLegacyDNSBackup(path string, primary []byte) {
	if err := atomicPrivateWrite(path+".bak", primary); err != nil {
		log.Printf("config: could not preserve server.yml.bak after DNS credential migration failure: %v", err)
	}
}

func prepareLegacyDNSCredentials(root *yaml.Node) (bool, error) {
	for _, providerPath := range []string{"server.ssl.dns01.provider", "server.ssl.letsencrypt.provider"} {
		if provider := findConfigNode(root, providerPath); provider != nil {
			if findConfigNode(root, "server.ssl.letsencrypt.dns_provider") == nil {
				setConfigNode(root, "server.ssl.letsencrypt.dns_provider", cloneYAMLNode(provider))
			}
			removeLegacyNode(root, providerPath)
		}
	}
	var encrypted *yaml.Node
	for _, credentialsPath := range []string{
		"server.ssl.dns01.credentials_encrypted",
		"server.ssl.letsencrypt.credentials_encrypted",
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
	if strings.TrimSpace(nodeString(findConfigNode(root, "server.ssl.letsencrypt.dns_provider"))) == "" {
		return false, fmt.Errorf("legacy DNS credentials have no provider")
	}
	credentialsPath := "server.ssl.letsencrypt.dns_credentials"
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
