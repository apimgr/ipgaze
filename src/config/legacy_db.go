package config

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type legacySecretStore interface {
	Write(context.Context, func(*sql.Tx) error) error
}

func ImportLegacyDatabaseSecrets(db legacySecretStore, path string) error {
	if db == nil {
		return fmt.Errorf("database is unavailable")
	}
	paths, err := legacyDatabaseSecretSourcePaths(path)
	if err != nil {
		return err
	}
	keys := []string{
		"server.security.installation_secret",
		"server.security.installation_secret_previous",
		"server.security.installation_secret_previous_expires",
		"server.security.encryption_key_previous",
		"server.security.encryption_key_previous_expires",
	}
	type sourceUpdate struct {
		path    string
		content []byte
	}
	values := make(map[string]string)
	seen := make(map[string]bool)
	updates := make([]sourceUpdate, 0, len(paths))
	for _, sourcePath := range paths {
		data, err := os.ReadFile(sourcePath)
		if err != nil {
			return fmt.Errorf("read legacy secret source %s: %w", sourcePath, err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse legacy secret source %s: %w", sourcePath, err)
		}
		if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
			return fmt.Errorf("legacy secret source %s must contain a mapping", sourcePath)
		}
		root := document.Content[0]
		updated := cloneYAMLNode(root)
		found := false
		for _, key := range keys {
			node := findConfigNode(root, key)
			if node == nil {
				continue
			}
			found = true
			name := key[strings.LastIndex(key, ".")+1:]
			if strings.HasSuffix(name, "_previous_expires") {
				name = strings.TrimSuffix(name, "_expires") + "_until"
			}
			if !seen[name] {
				values[name] = node.Value
				seen[name] = true
			}
			removeLegacyNode(updated, key)
		}
		if !found {
			continue
		}
		pruneEmptyConfigMaps(updated)
		migrated, err := syncYAMLNodeBytes(data, root, updated, "")
		if err != nil {
			return fmt.Errorf("remove legacy secrets from %s without changing unrelated bytes: %w", sourcePath, err)
		}
		updates = append(updates, sourceUpdate{path: sourcePath, content: migrated})
	}
	if len(values) == 0 {
		return nil
	}
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		for name, value := range values {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?)`, name, value, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
				return fmt.Errorf("import legacy secret %s: %w", name, err)
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("import legacy secrets: %w", err)
	}
	for _, update := range updates {
		if err := backupAndWriteConfig(update.path, update.content); err != nil {
			return fmt.Errorf("remove imported legacy secrets from %s: %w", update.path, err)
		}
	}
	return nil
}

func legacyDatabaseSecretSourcePaths(path string) ([]string, error) {
	dropins, err := configDropInPaths(configDropInDirectory(filepath.Dir(path)))
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(dropins)+2)
	secretPath := filepath.Join(filepath.Dir(path), "secrets.yml")
	if _, err := os.Lstat(secretPath); err == nil {
		paths = append(paths, secretPath)
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("inspect legacy secret source %s: %w", secretPath, err)
	}
	for i := len(dropins) - 1; i >= 0; i-- {
		paths = append(paths, dropins[i])
	}
	return append(paths, path), nil
}
