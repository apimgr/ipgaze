package config

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// ResetConfigFiles contains the only configuration files retained by a reset.
type ResetConfigFiles struct {
	Server  []byte
	Secrets []byte
	Loaded  *AppConfig
}

// PrepareResetConfigFiles returns atomic-write payloads containing only the
// effective database connection settings from current configuration sources.
func PrepareResetConfigFiles(path, specVersion string, includeVersion bool) (ResetConfigFiles, error) {
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return ResetConfigFiles{}, fmt.Errorf("read configuration for reset: %w", err)
	}
	if os.IsNotExist(err) {
		data = []byte("{}\n")
	}
	merged, winners, _, _, values, err := mergeYAMLForConfigFileWithOverrides(path, data, nil)
	if err != nil {
		return ResetConfigFiles{}, fmt.Errorf("merge configuration for reset: %w", err)
	}
	loaded, err := parseMergedConfigWithOverrides(path, merged, nil)
	if err != nil {
		return ResetConfigFiles{}, fmt.Errorf("parse configuration for reset: %w", err)
	}
	serverRoot := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	secretRoot := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	keys := make([]string, 0, len(winners))
	for key := range winners {
		if strings.HasPrefix(key, "db.") && len(values[key]) > 0 {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		var selected *yaml.Node
		for index := len(values[key]) - 1; index >= 0; index-- {
			candidate := values[key][index]
			if candidate.location.file == winners[key] {
				selected = cloneYAMLNode(candidate.node)
				break
			}
		}
		if selected == nil {
			continue
		}
		target := serverRoot
		if resetConnectionSecret(key, loaded) {
			target = secretRoot
		}
		if !setConfigYAMLNode(target, key, selected) {
			return ResetConfigFiles{}, fmt.Errorf("preserve connection setting %s", key)
		}
	}
	if includeVersion {
		tag := "!!str"
		if specVersion == "0" {
			tag = "!!int"
		}
		versionNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: specVersion}
		if !setConfigYAMLNode(serverRoot, "server.spec_version", versionNode) {
			return ResetConfigFiles{}, fmt.Errorf("add reset specification version")
		}
	}
	server, err := yaml.Marshal(&yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{serverRoot}})
	if err != nil {
		return ResetConfigFiles{}, fmt.Errorf("encode reset server configuration: %w", err)
	}
	secrets, err := yaml.Marshal(&yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{secretRoot}})
	if err != nil {
		return ResetConfigFiles{}, fmt.Errorf("encode reset secrets configuration: %w", err)
	}
	return ResetConfigFiles{Server: server, Secrets: secrets, Loaded: loaded}, nil
}

// WriteResetConfigFiles atomically replaces the secrets file before server.yml.
func WriteResetConfigFiles(path string, files ResetConfigFiles) error {
	configDir := filepath.Dir(path)
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if target, err := resetConfigWriteTarget(secretsPath); err != nil {
		return err
	} else if err := atomicPrivateWrite(target, files.Secrets); err != nil {
		return fmt.Errorf("write reset secrets file: %w", err)
	}
	serverTarget, err := resetConfigWriteTarget(path)
	if err != nil {
		return err
	}
	if err := atomicPrivateWrite(serverTarget, files.Server); err != nil {
		return fmt.Errorf("write reset server file: %w", err)
	}
	return nil
}

// WriteResetServerFile atomically writes the final server.yml after reset data
// cleanup, without touching secrets.yml again.
func WriteResetServerFile(path string, content []byte) error {
	target, err := resetConfigWriteTarget(path)
	if err != nil {
		return err
	}
	if err := atomicPrivateWrite(target, content); err != nil {
		return fmt.Errorf("write final reset server file: %w", err)
	}
	return nil
}

func resetConfigWriteTarget(path string) (string, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return path, nil
	}
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return path, nil
	}
	return resolveConfigFileTarget(path)
}

func resetConnectionSecret(key string, cfg *AppConfig) bool {
	switch key {
	case "db.password", "db.token", "db.cache.password":
		return true
	case "db.url":
		if cfg == nil {
			return false
		}
		if cfg.Database.Token != "" {
			return true
		}
		if cfg.Database.URL == "" {
			return false
		}
		parsed, err := url.Parse(cfg.Database.URL)
		return err == nil && (parsed.User != nil || parsed.Query().Has("authToken") || parsed.Query().Has("token"))
	default:
		return false
	}
}
