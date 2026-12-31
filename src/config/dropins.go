package config

import (
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/apimgr/ipgaze/src/paths"
	"gopkg.in/yaml.v3"
)

type configSource struct {
	path    string
	node    *yaml.Node
	ignored bool
}

type configSourceValue struct {
	node     *yaml.Node
	location configSourceLocation
}

var insecureDropInDirs sync.Map
var insecureDropInFiles sync.Map
var legacyConfigWarnings sync.Map
var legacyKeyMigrationWarnings sync.Map
var resolvedConfigPathWarnings sync.Map
var unknownConfigKeyWarnings sync.Map
var secretParseErrorLogged sync.Map
var chmodConfigPath = os.Chmod
var secretConfigAllowedKeys = map[string]bool{
	"server.token": true, "security.encryption_key": true,
	"security.encryption_key_version": true, "server.security.encryption_key": true,
	"server.security.encryption_key_version": true, "server.notifications.email.smtp.password": true,
	"notify.email.smtp_password": true,
	"cache.password":             true, "db.token": true, "db.password": true, "server.database.password": true, "server.database.token": true, "database.token": true,
	"server.pages.contact.captcha_secret_key": true, "ssl.letsencrypt.dns_credentials": true,
	"server.ssl.letsencrypt.dns_credentials": true,
	"data.cve.api_key":                       true, "backup.encryption.password": true,
	"server.backup.encryption_password": true, "server.backup.encryption.password": true,
	"server.backup.encryption.encryption_password": true,
}

func configDropInDirectory(configDir string) string {
	current := filepath.Join(configDir, "server.d")
	legacy := filepath.Join(configDir, "yaml.d")
	if _, err := os.Lstat(current); err == nil {
		return current
	}
	if _, err := os.Lstat(legacy); err == nil {
		return legacy
	}
	return current
}

// ConfigDropInDirectory returns the active drop-in directory, including the
// read-only yaml.d compatibility path when the legacy directory cannot move.
func ConfigDropInDirectory(configDir string) string {
	return configDropInDirectory(configDir)
}

func prepareConfigDropInDirectory(configDir string) error {
	current := filepath.Join(configDir, "server.d")
	legacy := filepath.Join(configDir, "yaml.d")
	_, currentErr := os.Lstat(current)
	_, legacyErr := os.Lstat(legacy)
	currentExists := currentErr == nil
	legacyExists := legacyErr == nil
	if currentErr != nil && !os.IsNotExist(currentErr) {
		return fmt.Errorf("%s: inspect configuration drop-in directory: %w", current, currentErr)
	}
	if legacyErr != nil && !os.IsNotExist(legacyErr) {
		return fmt.Errorf("%s: inspect legacy configuration directory: %w", legacy, legacyErr)
	}
	if currentExists && legacyExists {
		warnLegacyConfigOnce(configDir, "both server.d and yaml.d exist; using server.d and ignoring yaml.d")
		return nil
	}
	if !legacyExists {
		return nil
	}
	legacyInfo, err := os.Lstat(legacy)
	if err != nil {
		return err
	}
	if !legacyInfo.IsDir() {
		return fmt.Errorf("%s: legacy configuration path must be a directory", legacy)
	}
	if !configDirectoryWritable(configDir) {
		warnLegacyConfigOnce(configDir, "configuration directory is read-only; using yaml.d as server.d")
		return nil
	}
	if err := os.Rename(legacy, current); err != nil {
		if os.IsPermission(err) {
			warnLegacyConfigOnce(configDir, "configuration directory is read-only; using yaml.d as server.d")
			return nil
		}
		return fmt.Errorf("rename legacy configuration directory %s to %s: %w", legacy, current, err)
	}
	if err := syncDirectory(configDir); err != nil {
		return fmt.Errorf("sync configuration directory after drop-in migration: %w", err)
	}
	log.Printf("config: migrated %s to %s", legacy, current)
	return nil
}

func warnLegacyConfigOnce(configDir, message string) {
	if _, loaded := legacyConfigWarnings.LoadOrStore(filepath.Clean(configDir), struct{}{}); !loaded {
		slog.Warn(message, "directory", configDir)
	}
}

func warnLegacyKeyMigrationOnce(path, message string) {
	if path == "" {
		return
	}
	if _, loaded := legacyKeyMigrationWarnings.LoadOrStore(filepath.Clean(path), struct{}{}); !loaded {
		slog.Warn(message, "file", path)
	}
}

type invalidConfigSourceError struct{ err error }

func (err invalidConfigSourceError) Error() string { return err.err.Error() }
func (err invalidConfigSourceError) Unwrap() error { return err.err }

func emptyConfigSource(path string) configSource {
	return configSource{path: path, node: &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}}
}

type configOverride struct {
	key    string
	oldSrc string
	newSrc string
}

func readConfigSource(path string) (configSource, error) {
	return readConfigSourceMode(path, false, false)
}

func readConfigSourceMode(path string, migrateLegacy, preserveDNSAliases bool) (configSource, error) {
	return readConfigSourceModeWithOverrides(path, migrateLegacy, preserveDNSAliases, nil)
}

func readConfigSourceModeWithOverrides(path string, migrateLegacy, preserveDNSAliases bool, overrides map[string]struct{}) (configSource, error) {
	info, err := os.Stat(path)
	if err != nil {
		return configSource{}, fmt.Errorf("%s: stat configuration: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return configSource{}, fmt.Errorf("%s: configuration file is not regular", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return configSource{}, fmt.Errorf("%s: drop-in is group or world writable", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return configSource{}, fmt.Errorf("%s: read configuration: %w", path, err)
	}
	var originalDocument yaml.Node
	if migrateLegacy {
		_ = yaml.Unmarshal(data, &originalDocument)
	}
	if migrateLegacy {
		data = migrateLegacyKeysMode(path, data, false, preserveDNSAliases)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return configSource{}, invalidConfigSourceError{err: fmt.Errorf("%s: parse configuration: %w", path, err)}
	}
	if len(doc.Content) == 0 {
		return configSource{path: path, node: &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}}, nil
	}
	if migrateLegacy && len(originalDocument.Content) > 0 {
		preserveConfigSourceLines(originalDocument.Content[0], doc.Content[0], "", path)
	}
	if filepath.Base(path) == "secrets.yml" && doc.Content[0].Kind == yaml.MappingNode {
		moveLegacyNode(doc.Content[0], "server.security.encryption_key", "security.encryption_key")
		moveLegacyNode(doc.Content[0], "server.security.encryption_key_version", "security.encryption_key_version")
	}
	if err := sanitizeConfigYAMLNodeWithOverrides(doc.Content[0], "", path, overrides); err != nil {
		return configSource{}, invalidConfigSourceError{err: err}
	}
	if err := validateConfigYAMLNode(doc.Content[0], "", path); err != nil {
		return configSource{}, invalidConfigSourceError{err: err}
	}
	if doc.Content[0].Kind != yaml.MappingNode {
		return configSource{}, invalidConfigSourceError{err: fmt.Errorf("%s:%d: configuration root must be a mapping", path, doc.Content[0].Line)}
	}
	warnUnknownConfigYAMLKeys(doc.Content[0], path)
	return configSource{path: path, node: &doc}, nil
}

func preserveConfigSourceLines(original, migrated *yaml.Node, prefix, source string) {
	if original == nil || migrated == nil || original.Kind != yaml.MappingNode || migrated.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(migrated.Content); index += 2 {
		key, value := migrated.Content[index], migrated.Content[index+1]
		path := key.Value
		if prefix != "" {
			path = prefix + "." + key.Value
		}
		for _, candidate := range configSourcePathCandidates(path) {
			if sourceKey := findConfigNode(original, key.Value); sourceKey != nil {
				key.Line = sourceKey.Line
				value.Line = sourceKey.Line
				break
			}
			if sourceKey := findConfigNode(original, candidate); sourceKey != nil {
				key.Line = sourceKey.Line
				value.Line = sourceKey.Line
				break
			}
		}
		originalValue := findConfigNode(original, path)
		if originalValue == nil {
			for _, candidate := range configSourcePathCandidates(path) {
				if originalValue = findConfigNode(original, candidate); originalValue != nil {
					break
				}
			}
		}
		if value.Kind == yaml.MappingNode && originalValue != nil {
			preserveConfigSourceLines(originalValue, value, path, source)
		}
	}
}

func configSourcePathCandidates(path string) []string {
	candidates := []string{path, "server." + path}
	if strings.HasPrefix(path, "log.") {
		candidates = append(candidates, "server.logs."+strings.TrimPrefix(path, "log."), "server.logging."+strings.TrimPrefix(path, "log."))
	}
	return candidates
}

func collectOriginalConfigSourceLines(original, migrated *yaml.Node, prefix, source string, locations map[string]configSourceLocation) {
	if original == nil || migrated == nil || migrated.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(migrated.Content); index += 2 {
		key, value := migrated.Content[index], migrated.Content[index+1]
		path := key.Value
		if prefix != "" {
			path = prefix + "." + key.Value
		}
		for _, candidate := range configSourcePathCandidates(path) {
			if node := findConfigNode(original, key.Value); node != nil {
				locations[path] = configSourceLocation{file: source, line: node.Line}
				break
			}
			if node := findConfigNode(original, candidate); node != nil {
				locations[path] = configSourceLocation{file: source, line: node.Line}
				break
			}
		}
		var originalValue *yaml.Node
		for _, candidate := range configSourcePathCandidates(path) {
			if originalValue = findConfigNode(original, candidate); originalValue != nil {
				break
			}
		}
		if value.Kind == yaml.MappingNode && originalValue != nil {
			collectOriginalConfigSourceLines(originalValue, value, path, source, locations)
		}
	}
}

func readConfigDropIn(path string) (configSource, error) {
	return readConfigDropInMode(path, false)
}

func readConfigDropInMode(path string, preserveDNSAliases bool) (configSource, error) {
	return readConfigDropInModeWithOverrides(path, preserveDNSAliases, nil)
}

func readConfigDropInModeWithOverrides(path string, preserveDNSAliases bool, overrides map[string]struct{}) (configSource, error) {
	source, err := readConfigSourceModeWithOverrides(path, true, preserveDNSAliases, overrides)
	if err == nil {
		return source, nil
	}
	var invalid invalidConfigSourceError
	if errors.As(err, &invalid) || strings.Contains(err.Error(), "drop-in is group or world writable") {
		slog.Error("ignoring invalid configuration drop-in", "file", path, "error", err)
		ignored := emptyConfigSource(path)
		ignored.ignored = true
		return ignored, nil
	}
	return configSource{}, err
}

func validateConfigYAMLNode(node *yaml.Node, keyPath, path string) error {
	if node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			key, value := node.Content[i], node.Content[i+1]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
				return fmt.Errorf("%s:%d: key %s must be a string", path, key.Line, configKeyName(keyPath))
			}
			fullKey := key.Value
			if keyPath != "" {
				fullKey = keyPath + "." + key.Value
			}
			if err := validateConfigYAMLNode(value, fullKey, path); err != nil {
				return err
			}
		}
		return nil
	}
	for _, child := range node.Content {
		if err := validateConfigYAMLNode(child, keyPath, path); err != nil {
			return err
		}
	}
	return nil
}

func warnUnknownConfigYAMLKeys(node *yaml.Node, path string) {
	warnUnknownConfigYAMLFields(node, reflect.TypeOf(AppConfig{}), "", path)
}

func warnConfigKeyOnce(key, path string, line int, message string) {
	if _, loaded := unknownConfigKeyWarnings.LoadOrStore(key, struct{}{}); !loaded {
		slog.Warn(message, "file", path, "line", line, "key", key)
	}
}

func warnUnknownConfigYAMLFields(node *yaml.Node, valueType reflect.Type, keyPath, path string) {
	if node == nil || valueType == nil {
		return
	}
	for valueType.Kind() == reflect.Pointer {
		if valueType.Implements(reflect.TypeOf((*yaml.Unmarshaler)(nil)).Elem()) {
			return
		}
		valueType = valueType.Elem()
	}
	if valueType == reflect.TypeOf(yaml.Node{}) || (valueType != reflect.TypeOf(AppConfig{}) && valueType != reflect.TypeOf(ContactEntry{}) && reflect.PointerTo(valueType).Implements(reflect.TypeOf((*yaml.Unmarshaler)(nil)).Elem())) {
		return
	}
	switch valueType.Kind() {
	case reflect.Struct:
		if node.Kind != yaml.MappingNode {
			return
		}
		fields := configYAMLFieldTypes(valueType)
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, child := node.Content[index], node.Content[index+1]
			if valueType == reflect.TypeOf(ContactEntry{}) && key.Value == "webhooks" {
				fullKey := joinConfigPath(keyPath, key.Value)
				warnConfigKeyOnce(fullKey, path, key.Line, "unknown configuration key ignored")
				continue
			}
			if valueType == reflect.TypeOf(ContactEntry{}) && strings.HasPrefix(key.Value, "webhooks_") {
				name := strings.TrimPrefix(key.Value, "webhooks_")
				name = strings.TrimSuffix(name, "_secret")
				if knownWebhookTransport(name) {
					continue
				}
				warnConfigKeyOnce(joinConfigPath(keyPath, key.Value), path, key.Line, "unknown configuration key ignored")
				continue
			}
			fullKey := key.Value
			if keyPath != "" {
				fullKey = keyPath + "." + key.Value
			}
			fieldType, known := fields[key.Value]
			if !known {
				warnConfigKeyOnce(fullKey, path, key.Line, "unknown configuration key ignored")
				continue
			}
			warnUnknownConfigYAMLFields(child, fieldType, fullKey, path)
		}
	case reflect.Map:
		if node.Kind != yaml.MappingNode {
			return
		}
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, child := node.Content[index], node.Content[index+1]
			fullKey := key.Value
			if keyPath != "" {
				fullKey = keyPath + "." + key.Value
			}
			warnUnknownConfigYAMLFields(child, valueType.Elem(), fullKey, path)
		}
	case reflect.Slice, reflect.Array:
		if node.Kind != yaml.SequenceNode {
			return
		}
		for index, child := range node.Content {
			warnUnknownConfigYAMLFields(child, valueType.Elem(), fmt.Sprintf("%s[%d]", keyPath, index), path)
		}
	}
}

func configYAMLFieldTypes(valueType reflect.Type) map[string]reflect.Type {
	fields := make(map[string]reflect.Type, valueType.NumField())
	if valueType == reflect.TypeOf(ContactEntry{}) {
		fields["email"] = reflect.TypeOf("")
		fields["webhooks"] = reflect.TypeOf(map[string]string{})
		return fields
	}
	var addFields func(reflect.Type)
	addFields = func(current reflect.Type) {
		for current.Kind() == reflect.Pointer {
			current = current.Elem()
		}
		for index := 0; index < current.NumField(); index++ {
			field := current.Field(index)
			parts := strings.Split(field.Tag.Get("yaml"), ",")
			name := parts[0]
			inline := false
			for _, option := range parts[1:] {
				if option == "inline" {
					inline = true
				}
			}
			if name == "-" {
				continue
			}
			if inline {
				inlineType := field.Type
				for inlineType.Kind() == reflect.Pointer {
					inlineType = inlineType.Elem()
				}
				if inlineType.Kind() == reflect.Struct {
					addFields(inlineType)
				}
				continue
			}
			if name == "" {
				name = strings.ToLower(field.Name)
			}
			fields[name] = field.Type
		}
	}
	addFields(valueType)
	if valueType == reflect.TypeOf(AppConfig{}) {
		fields["log"] = reflect.TypeOf(canonicalLogConfig{})
		fields["metrics"] = reflect.TypeOf(canonicalMetricsConfig{})
		fields["ssl"] = reflect.TypeOf(SSLConfig{})
		fields["contact"] = reflect.TypeOf(ContactConfig{})
		fields["maintenance"] = reflect.TypeOf(MaintenanceConfig{})
		fields["tor"] = reflect.TypeOf(TorConfig{})
		fields["i2p"] = reflect.TypeOf(I2PConfig{})
		fields["i18n"] = reflect.TypeOf(I18nConfig{})
		fields["branding"] = reflect.TypeOf(BrandingConfig{})
		fields["seo"] = reflect.TypeOf(SEOConfig{})
		fields["page"] = reflect.TypeOf(PagesConfig{})
		fields["debug"] = reflect.TypeOf(DebugConfig{})
		fields["compression"] = reflect.TypeOf(CompressionConfig{})
		fields["url_detection"] = reflect.TypeOf(URLDetectionConfig{})
		fields["restore"] = reflect.TypeOf(RestoreConfig{})
		fields["cli"] = reflect.TypeOf(CLIConfig{})
	}
	return fields
}

func sanitizeConfigYAMLNodeWithOverrides(node *yaml.Node, keyPath, path string, overrides map[string]struct{}) error {
	if node.Kind != yaml.MappingNode {
		for _, child := range node.Content {
			if err := sanitizeConfigYAMLNodeWithOverrides(child, keyPath, path, overrides); err != nil {
				return err
			}
		}
		return nil
	}

	seen := make(map[string]bool, len(node.Content)/2)
	invalid := make(map[string]bool)
	cleaned := make([]*yaml.Node, 0, len(node.Content))
	for i := 0; i+1 < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
			return fmt.Errorf("%s:%d: key %s must be a string", path, key.Line, configKeyName(keyPath))
		}
		fullKey := key.Value
		if keyPath != "" {
			fullKey = keyPath + "." + key.Value
		}
		_, shadowed := overrides[fullKey]
		if seen[key.Value] {
			if !invalid[key.Value] {
				if !shadowed {
					slog.Warn("duplicate configuration key ignored; lower layer or built-in default applies", "file", path, "line", key.Line, "key", fullKey)
				}
				for index := 0; index+1 < len(cleaned); index += 2 {
					if cleaned[index].Value == key.Value {
						cleaned = append(cleaned[:index], cleaned[index+2:]...)
						break
					}
				}
				invalid[key.Value] = true
			}
			continue
		}
		seen[key.Value] = true
		if shadowed {
			continue
		}
		if value.Tag == "!!null" {
			slog.Warn("null configuration value ignored; lower layer or built-in default applies", "file", path, "line", value.Line, "key", fullKey)
			invalid[key.Value] = true
			continue
		}
		if fullKey == "server.compression.types" && value.Kind == yaml.SequenceNode && len(value.Content) == 0 {
			continue
		}
		if err := sanitizeConfigYAMLNodeWithOverrides(value, fullKey, path, overrides); err != nil {
			return err
		}
		cleaned = append(cleaned, key, value)
	}
	node.Content = cleaned
	return nil
}

func configStructField(valueType reflect.Type, defaults reflect.Value, name string) (reflect.Type, reflect.Value, bool) {
	for valueType.Kind() == reflect.Pointer {
		valueType = valueType.Elem()
		if defaults.IsValid() && defaults.Kind() == reflect.Pointer && !defaults.IsNil() {
			defaults = defaults.Elem()
		} else {
			defaults = reflect.Value{}
		}
	}
	if valueType.Kind() != reflect.Struct {
		return nil, reflect.Value{}, false
	}
	for index := 0; index < valueType.NumField(); index++ {
		field := valueType.Field(index)
		if field.PkgPath != "" {
			continue
		}
		tagParts := strings.Split(field.Tag.Get("yaml"), ",")
		tag := tagParts[0]
		inline := field.Anonymous
		for _, option := range tagParts[1:] {
			inline = inline || option == "inline"
		}
		if tag == "-" {
			continue
		}
		var fieldDefaults reflect.Value
		if defaults.IsValid() && defaults.Kind() == reflect.Struct {
			fieldDefaults = defaults.Field(index)
		}
		if inline {
			if nestedType, nestedDefaults, ok := configStructField(field.Type, fieldDefaults, name); ok {
				return nestedType, nestedDefaults, true
			}
			continue
		}
		if tag == "" {
			tag = strings.ToLower(field.Name)
		}
		if tag == name {
			return field.Type, fieldDefaults, true
		}
	}
	return nil, reflect.Value{}, false
}

func normalizeConfigBooleanNodes(node *yaml.Node, valueType reflect.Type, defaults reflect.Value, prefix, configPath string, winners map[string]string, invalid map[string]bool) {
	for valueType.Kind() == reflect.Pointer {
		valueType = valueType.Elem()
		if defaults.IsValid() && defaults.Kind() == reflect.Pointer && !defaults.IsNil() {
			defaults = defaults.Elem()
		} else {
			defaults = reflect.Value{}
		}
	}
	if valueType.Kind() == reflect.Bool {
		defaultValue := false
		if defaults.IsValid() && defaults.Kind() == reflect.Bool {
			defaultValue = defaults.Bool()
		}
		raw := node.Value
		if node.Kind != yaml.ScalarNode {
			raw = fmt.Sprintf("invalid YAML node kind %d", node.Kind)
			invalid[prefix] = true
		} else if strings.TrimSpace(raw) == "" || !IsTruthy(raw) && !IsFalsy(raw) {
			invalid[prefix] = true
		}
		source := winners[prefix]
		if source == "" {
			source = configPath
		}
		setting := fmt.Sprintf("%s:%d %s", source, node.Line, prefix)
		parsed := parseBoolOrDefault(prefix, setting, raw, defaultValue)
		if invalid[prefix] {
			parsed = defaultValue
		}
		node.Kind = yaml.ScalarNode
		node.Tag = "!!bool"
		node.Value = strconv.FormatBool(parsed)
		return
	}
	if valueType.Kind() == reflect.Struct && node.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, child := node.Content[index], node.Content[index+1]
			fieldType, fieldDefaults, found := configStructField(valueType, defaults, key.Value)
			if !found {
				continue
			}
			path := key.Value
			if prefix != "" {
				path = prefix + "." + path
			}
			normalizeConfigBooleanNodes(child, fieldType, fieldDefaults, path, configPath, winners, invalid)
		}
		return
	}
	if valueType.Kind() == reflect.Map && node.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, child := node.Content[index], node.Content[index+1]
			var elementDefaults reflect.Value
			if defaults.IsValid() && defaults.Kind() == reflect.Map {
				elementDefaults = defaults.MapIndex(reflect.ValueOf(key.Value).Convert(valueType.Key()))
			}
			path := key.Value
			if prefix != "" {
				path = prefix + "." + path
			}
			normalizeConfigBooleanNodes(child, valueType.Elem(), elementDefaults, path, configPath, winners, invalid)
		}
		return
	}
	if (valueType.Kind() == reflect.Slice || valueType.Kind() == reflect.Array) && node.Kind == yaml.SequenceNode {
		for index, child := range node.Content {
			var elementDefaults reflect.Value
			if defaults.IsValid() && (defaults.Kind() == reflect.Slice || defaults.Kind() == reflect.Array) && index < defaults.Len() {
				elementDefaults = defaults.Index(index)
			}
			normalizeConfigBooleanNodes(child, valueType.Elem(), elementDefaults, prefix, configPath, winners, invalid)
		}
	}
}

func configKeyName(key string) string {
	if key == "" {
		return "<root>"
	}
	return key
}

func configDropInPaths(dir string) ([]string, error) {
	if _, disabled := insecureDropInDirs.Load(filepath.Clean(dir)); disabled {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: read drop-in directory: %w", dir, err)
	}
	var paths []string
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".orig") {
			continue
		}
		ext := filepath.Ext(name)
		if ext != ".yml" && ext != ".yaml" {
			continue
		}
		path := filepath.Join(dir, name)
		if _, ignored := insecureDropInFiles.Load(filepath.Clean(path)); ignored {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return nil, fmt.Errorf("%s: inspect drop-in: %w", path, infoErr)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			if info.Mode().IsRegular() {
				paths = append(paths, path)
			}
			continue
		}
		target, evalErr := filepath.EvalSymlinks(path)
		if evalErr != nil {
			return nil, fmt.Errorf("%s: resolve drop-in symlink: %w", path, evalErr)
		}
		targetAbs, absErr := filepath.Abs(target)
		if absErr != nil {
			return nil, absErr
		}
		targetInfo, statErr := os.Stat(targetAbs)
		if statErr != nil {
			return nil, fmt.Errorf("%s: stat drop-in target: %w", path, statErr)
		}
		if targetInfo.Mode().IsRegular() {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	return paths, nil
}

func secureConfigPermissions(path string) error {
	dir := filepath.Dir(path)
	dropinDir := configDropInDirectory(dir)
	insecureDropInDirs.Delete(filepath.Clean(dropinDir))
	insecureDropInFiles.Range(func(key, _ any) bool {
		filePath, ok := key.(string)
		if ok && filepath.Dir(filePath) == filepath.Clean(dropinDir) {
			insecureDropInFiles.Delete(filePath)
		}
		return true
	})
	if err := ensureConfigDirectory(dir); err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	if info, err := os.Lstat(path); err == nil {
		mode := info.Mode()
		modeKnown := true
		if info.Mode()&os.ModeSymlink != 0 {
			target, resolveErr := resolveConfigFileTarget(path)
			if resolveErr != nil {
				return fmt.Errorf("%s: resolve configuration symlink: %w", path, resolveErr)
			}
			if targetInfo, statErr := os.Stat(path); statErr == nil {
				if !targetInfo.Mode().IsRegular() {
					return fmt.Errorf("%s: configuration file target must be regular", path)
				}
				mode = targetInfo.Mode()
			} else if !os.IsNotExist(statErr) {
				return fmt.Errorf("%s: inspect configuration file target: %w", path, statErr)
			} else {
				modeKnown = false
			}
			if _, logged := resolvedConfigPathWarnings.LoadOrStore(filepath.Clean(path), struct{}{}); !logged {
				slog.Info("resolved configuration file", "path", path, "target", target)
			}
		} else if !info.Mode().IsRegular() {
			return fmt.Errorf("%s: configuration file must be regular", path)
		}
		if modeKnown && mode.Perm() != 0o600 {
			if err := chmodConfigPath(path, 0o600); err != nil {
				if mode.Perm()&0o077 != 0 {
					return fmt.Errorf("%s: secure private configuration file mode %04o: %w", path, mode.Perm(), err)
				}
				warnConfigReadOnlyOnce(path, "configuration file permissions could not be repaired; using the existing private mode")
			}
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("%s: inspect configuration file: %w", path, err)
	}
	if info, err := os.Lstat(dropinDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			target, resolveErr := filepath.EvalSymlinks(dropinDir)
			if os.IsNotExist(resolveErr) {
				linkTarget, readErr := os.Readlink(dropinDir)
				if readErr != nil {
					return fmt.Errorf("%s: resolve drop-in directory symlink: %w", dropinDir, readErr)
				}
				if !filepath.IsAbs(linkTarget) {
					linkTarget = filepath.Join(filepath.Dir(dropinDir), linkTarget)
				}
				if mkdirErr := os.MkdirAll(linkTarget, 0o700); mkdirErr != nil {
					return fmt.Errorf("%s: create drop-in directory target: %w", dropinDir, mkdirErr)
				}
				target, resolveErr = filepath.EvalSymlinks(dropinDir)
			}
			if resolveErr != nil {
				return fmt.Errorf("%s: resolve drop-in directory symlink: %w", dropinDir, resolveErr)
			}
			info, err = os.Stat(target)
			if err != nil {
				return fmt.Errorf("%s: inspect drop-in directory target: %w", dropinDir, err)
			}
			if !info.IsDir() {
				return fmt.Errorf("%s: drop-in path target must be a directory", dropinDir)
			}
			if _, logged := resolvedConfigPathWarnings.LoadOrStore(filepath.Clean(dropinDir), struct{}{}); !logged {
				slog.Info("resolved configuration drop-in directory", "path", dropinDir, "target", target)
			}
		} else if !info.IsDir() {
			return fmt.Errorf("%s: drop-in path must be a directory", dropinDir)
		}
		if info.Mode().Perm() != 0o700 {
			if err := chmodConfigPath(dropinDir, 0o700); err != nil {
				if info.Mode().Perm()&0o077 != 0 {
					return fmt.Errorf("%s: secure private configuration directory mode %04o: %w", dropinDir, info.Mode().Perm(), err)
				}
				warnConfigReadOnlyOnce(dropinDir, "configuration drop-in directory permissions could not be repaired; using the existing private mode")
			}
		}
		paths, err := configDropInPaths(dropinDir)
		if err != nil {
			return err
		}
		for _, dropin := range paths {
			linkInfo, err := os.Lstat(dropin)
			if err != nil {
				return fmt.Errorf("%s: inspect drop-in: %w", dropin, err)
			}
			if linkInfo.Mode()&os.ModeSymlink != 0 {
				info, err := os.Stat(dropin)
				if err != nil {
					return fmt.Errorf("%s: inspect drop-in target: %w", dropin, err)
				}
				if info.Mode().Perm() != 0o600 {
					if err := chmodConfigPath(dropin, 0o600); err != nil {
						if info.Mode().Perm()&0o077 != 0 {
							return fmt.Errorf("%s: secure private configuration drop-in mode %04o: %w", dropin, info.Mode().Perm(), err)
						}
						warnConfigReadOnlyOnce(dropin, "symlinked configuration drop-in permissions could not be repaired; using the existing private mode")
					}
				}
				continue
			}
			info := linkInfo
			if info.Mode().Perm() != 0o600 {
				if err := chmodConfigPath(dropin, 0o600); err != nil {
					if info.Mode().Perm()&0o077 != 0 {
						return fmt.Errorf("%s: secure private configuration drop-in mode %04o: %w", dropin, info.Mode().Perm(), err)
					}
					warnConfigReadOnlyOnce(dropin, "configuration drop-in permissions could not be repaired; using the existing private mode")
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("%s: inspect drop-in directory: %w", dropinDir, err)
	}
	secretPath := filepath.Join(dir, "secrets.yml")
	if info, err := os.Lstat(secretPath); err == nil {
		mode := info.Mode()
		modeKnown := true
		if info.Mode()&os.ModeSymlink != 0 {
			target, resolveErr := resolveConfigFileTarget(secretPath)
			if resolveErr != nil {
				return fmt.Errorf("%s: resolve secrets file symlink: %w", secretPath, resolveErr)
			}
			if targetInfo, statErr := os.Stat(secretPath); statErr == nil {
				if !targetInfo.Mode().IsRegular() {
					return fmt.Errorf("%s: secrets file target must be regular", secretPath)
				}
				mode = targetInfo.Mode()
			} else if !os.IsNotExist(statErr) {
				return fmt.Errorf("%s: inspect secrets file target: %w", secretPath, statErr)
			} else {
				modeKnown = false
			}
			if _, logged := resolvedConfigPathWarnings.LoadOrStore(filepath.Clean(secretPath), struct{}{}); !logged {
				slog.Info("resolved secrets file", "path", secretPath, "target", target)
			}
		} else if !info.Mode().IsRegular() {
			return fmt.Errorf("%s: secrets file must be a regular file", secretPath)
		}
		if modeKnown && mode.Perm() != 0o600 {
			if err := chmodConfigPath(secretPath, 0o600); err != nil {
				if mode.Perm()&0o077 != 0 {
					return fmt.Errorf("%s: secure private secrets file mode %04o: %w", secretPath, mode.Perm(), err)
				}
				warnConfigReadOnlyOnce(secretPath, "secrets file permissions could not be repaired; using the existing private mode")
			}
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("%s: inspect secrets file: %w", secretPath, err)
	}
	return nil
}

// PrepareConfigForRead secures the config file, drop-in files and secrets file
// before startup performs an early read of directory or listener settings.
func PrepareConfigForRead(path string) error {
	return secureConfigPermissions(path)
}

// SecureExistingConfigForRead secures an existing config tree without creating
// the config directory, for commands that must exit without startup side effects.
func SecureExistingConfigForRead(path string) error {
	if _, err := os.Lstat(filepath.Dir(path)); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect configuration directory: %w", err)
	}
	return secureConfigPermissions(path)
}

func cloneYAMLNode(node *yaml.Node) *yaml.Node {
	clone := *node
	clone.Content = make([]*yaml.Node, len(node.Content))
	for i, child := range node.Content {
		clone.Content[i] = cloneYAMLNode(child)
	}
	return &clone
}

func collectConfigWinners(node *yaml.Node, prefix, source string, winners map[string]string, locations map[string]configSourceLocation) {
	if node.Kind == yaml.SequenceNode {
		for index, item := range node.Content {
			path := fmt.Sprintf("%s.%d", prefix, index)
			winners[path] = source
			locations[path] = configSourceLocation{file: source, line: item.Line}
			collectConfigWinners(item, path, source, winners, locations)
		}
		return
	}
	if node.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i].Value
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		winners[path] = source
		locations[path] = configSourceLocation{file: source, line: node.Content[i].Line}
		collectConfigWinners(node.Content[i+1], path, source, winners, locations)
	}
}

func mergeConfigNodes(dst, src *yaml.Node, prefix, source string, winners map[string]string, locations map[string]configSourceLocation, overrides *[]configOverride) {
	dstMap := yamlMapIndex(dst)
	for i := 0; i+1 < len(src.Content); i += 2 {
		keyNode, valueNode := src.Content[i], src.Content[i+1]
		key := keyNode.Value
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		if isEmptyConfigSequence(valueNode) && !emptyConfigSequenceIsMeaningful(path) {
			continue
		}
		if index, exists := dstMap[key]; exists {
			dstValue := dst.Content[index+1]
			if dstValue.Kind == yaml.MappingNode && valueNode.Kind == yaml.MappingNode {
				mergeConfigNodes(dstValue, valueNode, path, source, winners, locations, overrides)
				continue
			}
			*overrides = append(*overrides, configOverride{key: path, oldSrc: winners[path], newSrc: source})
			dst.Content[index+1] = cloneYAMLNode(valueNode)
		} else {
			dst.Content = append(dst.Content, cloneYAMLNode(keyNode), cloneYAMLNode(valueNode))
		}
		markConfigWinners(valueNode, path, source, keyNode.Line, winners, locations)
	}
}

func isEmptyConfigSequence(node *yaml.Node) bool {
	return node.Kind == yaml.SequenceNode && len(node.Content) == 0
}

func emptyConfigSequenceIsMeaningful(path string) bool {
	switch path {
	case "geoip.allow_countries", "geoip.deny_countries":
		return true
	default:
		return false
	}
}

func pruneEmptyConfigSequences(node *yaml.Node, prefix string) {
	if node == nil || node.Kind != yaml.MappingNode {
		return
	}
	for index := len(node.Content) - 2; index >= 0; index -= 2 {
		key := node.Content[index].Value
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		value := node.Content[index+1]
		if isEmptyConfigSequence(value) && !emptyConfigSequenceIsMeaningful(path) {
			node.Content = append(node.Content[:index], node.Content[index+2:]...)
			continue
		}
		pruneEmptyConfigSequences(value, path)
	}
}

func collectConfigSourceValues(node *yaml.Node, prefix, source string, values map[string][]configSourceValue) {
	if node == nil {
		return
	}
	if prefix != "" {
		resolved := cloneYAMLNode(node)
		expandConfigEnvironmentReferences(resolved)
		values[prefix] = append(values[prefix], configSourceValue{
			node: resolved, location: configSourceLocation{file: source, line: node.Line},
		})
	}
	if node.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			path := key.Value
			if prefix != "" {
				path = prefix + "." + key.Value
			}
			values[path] = append(values[path], configSourceValue{
				node: cloneYAMLNode(value), location: configSourceLocation{file: source, line: key.Line},
			})
			collectConfigSourceValueChildren(value, path, source, values)
		}
		return
	}
	if node.Kind == yaml.SequenceNode {
		for index, item := range node.Content {
			path := fmt.Sprintf("%s.%d", prefix, index)
			values[path] = append(values[path], configSourceValue{
				node: cloneYAMLNode(item), location: configSourceLocation{file: source, line: item.Line},
			})
			collectConfigSourceValueChildren(item, path, source, values)
		}
	}
}

func expandConfigEnvironmentReferences(node *yaml.Node) {
	if node == nil {
		return
	}
	if node.Kind == yaml.ScalarNode && node.Tag == "!!str" {
		node.Value = expandConfigEnvironmentString(node.Value)
	}
	for _, child := range node.Content {
		expandConfigEnvironmentReferences(child)
	}
}

func expandConfigEnvironmentString(value string) string {
	var expanded strings.Builder
	for len(value) > 0 {
		start := strings.Index(value, "${")
		if start < 0 {
			expanded.WriteString(value)
			break
		}
		expanded.WriteString(value[:start])
		value = value[start+2:]
		end := strings.IndexByte(value, '}')
		if end < 0 {
			expanded.WriteString("${")
			expanded.WriteString(value)
			break
		}
		reference := value[:end]
		value = value[end+1:]
		name, fallback, hasFallback := strings.Cut(reference, ":-")
		if !validEnvironmentReferenceName(name) {
			expanded.WriteString("${")
			expanded.WriteString(reference)
			expanded.WriteByte('}')
			continue
		}
		if environmentValue, exists := os.LookupEnv(name); exists && (environmentValue != "" || !hasFallback) {
			expanded.WriteString(environmentValue)
		} else if hasFallback {
			expanded.WriteString(fallback)
		}
	}
	return expanded.String()
}

func configValueUsesEnvironmentReference(configFile, key string) bool {
	paths := []string{configFile}
	dropins, err := configDropInPaths(configDropInDirectory(filepath.Dir(configFile)))
	if err != nil {
		return true
	}
	paths = append(paths, dropins...)
	paths = append(paths, filepath.Join(filepath.Dir(configFile), "secrets.yml"))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return true
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) == 0 {
			return true
		}
		value := findConfigNode(document.Content[0], key)
		if configNodeUsesEnvironmentReference(value) {
			return true
		}
	}
	return false
}

func configNodeUsesEnvironmentReference(node *yaml.Node) bool {
	if node == nil {
		return false
	}
	if node.Kind == yaml.ScalarNode && node.Tag == "!!str" && strings.Contains(node.Value, "${") {
		return true
	}
	for _, child := range node.Content {
		if configNodeUsesEnvironmentReference(child) {
			return true
		}
	}
	return false
}

func validEnvironmentReferenceName(name string) bool {
	if name == "" {
		return false
	}
	for index, char := range name {
		if (char == '_' || char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z') || index > 0 && char >= '0' && char <= '9' {
			continue
		}
		return false
	}
	return true
}

func collectConfigSourceValueChildren(node *yaml.Node, prefix, source string, values map[string][]configSourceValue) {
	if node.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			path := prefix + "." + key.Value
			values[path] = append(values[path], configSourceValue{
				node: cloneYAMLNode(value), location: configSourceLocation{file: source, line: key.Line},
			})
			collectConfigSourceValueChildren(value, path, source, values)
		}
		return
	}
	if node.Kind == yaml.SequenceNode {
		for index, item := range node.Content {
			path := fmt.Sprintf("%s.%d", prefix, index)
			values[path] = append(values[path], configSourceValue{
				node: cloneYAMLNode(item), location: configSourceLocation{file: source, line: item.Line},
			})
			collectConfigSourceValueChildren(item, path, source, values)
		}
	}
}

func configSourceFallback(values []configSourceValue, current configSourceLocation) (configSourceValue, bool) {
	if current.file == "" {
		return configSourceValue{}, false
	}
	for index := len(values) - 1; index >= 0; index-- {
		if values[index].location.file != current.file {
			continue
		}
		if index == 0 {
			return configSourceValue{}, false
		}
		return values[index-1], true
	}
	return configSourceValue{}, false
}

func setConfigYAMLNode(root *yaml.Node, path string, value *yaml.Node) bool {
	segments := strings.Split(path, ".")
	if len(segments) == 0 || root.Kind != yaml.MappingNode {
		return false
	}
	parent := root
	for _, segment := range segments[:len(segments)-1] {
		index, exists := yamlMapIndex(parent)[segment]
		if !exists {
			if value == nil {
				return false
			}
			parent.Content = append(parent.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: segment, Line: value.Line},
				&yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Line: value.Line},
			)
			index = len(parent.Content) - 1
		}
		child := parent.Content[index+1]
		if child.Kind != yaml.MappingNode {
			if value == nil {
				return false
			}
			child = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Line: value.Line}
			parent.Content[index+1] = child
		}
		parent = child
	}
	last := segments[len(segments)-1]
	index, exists := yamlMapIndex(parent)[last]
	if value == nil {
		if !exists {
			return false
		}
		parent.Content = append(parent.Content[:index], parent.Content[index+2:]...)
		return true
	}
	if exists {
		parent.Content[index+1] = cloneYAMLNode(value)
	} else {
		parent.Content = append(parent.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: last, Line: value.Line}, cloneYAMLNode(value),
		)
	}
	return true
}

func yamlMapIndex(node *yaml.Node) map[string]int {
	index := make(map[string]int, len(node.Content)/2)
	for i := 0; i+1 < len(node.Content); i += 2 {
		index[node.Content[i].Value] = i
	}
	return index
}

func markConfigWinners(node *yaml.Node, prefix, source string, line int, winners map[string]string, locations map[string]configSourceLocation) {
	winners[prefix] = source
	locations[prefix] = configSourceLocation{file: source, line: line}
	collectConfigWinners(node, prefix, source, winners, locations)
}

func mergedConfigFingerprint(path string) string {
	var value strings.Builder
	appendFingerprint(&value, path)
	secretsPath := filepath.Join(filepath.Dir(path), "secrets.yml")
	appendFingerprint(&value, secretsPath)
	if info, err := os.Stat(secretsPath); err == nil {
		fmt.Fprintf(&value, "%d:%d:%d;", info.ModTime().UnixNano(), info.Size(), info.Mode())
	}
	dir := configDropInDirectory(filepath.Dir(path))
	info, err := os.Stat(path)
	if err == nil {
		fmt.Fprintf(&value, "%d:%d:%d;", info.ModTime().UnixNano(), info.Size(), info.Mode())
	}
	if dirInfo, statErr := os.Stat(dir); statErr == nil {
		fmt.Fprintf(&value, "dir:%d;", dirInfo.ModTime().UnixNano())
	}
	paths, pathErr := configDropInPaths(dir)
	if pathErr != nil {
		appendFingerprint(&value, pathErr.Error())
	}
	for _, dropin := range paths {
		appendFingerprint(&value, dropin)
		if fileInfo, fileErr := os.Stat(dropin); fileErr == nil {
			fmt.Fprintf(&value, "%d:%d:%d;", fileInfo.ModTime().UnixNano(), fileInfo.Size(), fileInfo.Mode())
		}
	}
	return value.String()
}

func appendFingerprint(value *strings.Builder, part string) {
	value.WriteString(part)
	value.WriteByte(0)
}

func mergeYAMLForConfigFileWithOverrides(path string, data []byte, shadowed map[string]struct{}) ([]byte, map[string]string, map[int]string, map[string]configSourceLocation, map[string][]configSourceValue, error) {
	secretsParseFailed.Store(false)
	preserveDNSAliases := legacyDNSProviderAliasesConflictAcrossFiles(path, data)
	if preserveDNSAliases {
		configurationMigrationDegraded.Store(true)
	}
	var originalPrimary yaml.Node
	_ = yaml.Unmarshal(data, &originalPrimary)
	data = migrateLegacyKeysMode(path, data, false, preserveDNSAliases)
	var primaryDoc yaml.Node
	if err := yaml.Unmarshal(data, &primaryDoc); err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("%s: parse configuration: %w", path, err)
	}
	if len(primaryDoc.Content) == 0 {
		primaryDoc.Kind = yaml.DocumentNode
		primaryDoc.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	if len(originalPrimary.Content) > 0 {
		preserveConfigSourceLines(originalPrimary.Content[0], primaryDoc.Content[0], "", path)
	}
	if err := sanitizeConfigYAMLNodeWithOverrides(primaryDoc.Content[0], "", path, shadowed); err != nil {
		return nil, nil, nil, nil, nil, err
	}
	if err := validateConfigYAMLNode(primaryDoc.Content[0], "", path); err != nil {
		return nil, nil, nil, nil, nil, err
	}
	if primaryDoc.Content[0].Kind != yaml.MappingNode {
		return nil, nil, nil, nil, nil, fmt.Errorf("%s:%d: configuration root must be a mapping", path, primaryDoc.Content[0].Line)
	}
	pruneEmptyConfigSequences(primaryDoc.Content[0], "")
	warnUnknownConfigYAMLKeys(primaryDoc.Content[0], path)
	sources := []configSource{{path: path, node: cloneYAMLNode(&primaryDoc)}}
	dropins, err := configDropInPaths(configDropInDirectory(filepath.Dir(path)))
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	winners := map[string]string{}
	locations := map[string]configSourceLocation{}
	collectConfigWinners(primaryDoc.Content[0], "", path, winners, locations)
	if len(originalPrimary.Content) > 0 {
		collectOriginalConfigSourceLines(originalPrimary.Content[0], primaryDoc.Content[0], "", path, locations)
	}
	var overrides []configOverride
	for _, dropin := range dropins {
		source, readErr := readConfigDropInModeWithOverrides(dropin, preserveDNSAliases, shadowed)
		if readErr != nil {
			return nil, nil, nil, nil, nil, readErr
		}
		if source.ignored {
			continue
		}
		pruneEmptyConfigSequences(source.node.Content[0], "")
		mergeConfigNodes(primaryDoc.Content[0], source.node.Content[0], "", source.path, winners, locations, &overrides)
		sources = append(sources, source)
	}
	secretPath := filepath.Join(filepath.Dir(path), "secrets.yml")
	if info, statErr := os.Lstat(secretPath); statErr == nil {
		secretInfo := info
		if info.Mode()&os.ModeSymlink != 0 {
			if !isAppOwnedConfigFile(secretPath) {
				return nil, nil, nil, nil, nil, fmt.Errorf("%s: secrets file must be a regular file", secretPath)
			}
			if targetInfo, targetErr := os.Stat(secretPath); targetErr == nil {
				secretInfo = targetInfo
			} else if os.IsNotExist(targetErr) {
				secretInfo = nil
			} else {
				return nil, nil, nil, nil, nil, fmt.Errorf("%s: inspect secrets file target: %w", secretPath, targetErr)
			}
		}
		if secretInfo != nil {
			if !secretInfo.Mode().IsRegular() {
				return nil, nil, nil, nil, nil, fmt.Errorf("%s: secrets file must be a regular file", secretPath)
			}
			if secretInfo.Mode().Perm() != 0o600 {
				if chmodErr := os.Chmod(secretPath, 0o600); chmodErr != nil {
					if secretInfo.Mode().Perm()&0o022 != 0 {
						return nil, nil, nil, nil, nil, fmt.Errorf("%s: secure secrets file: %w", secretPath, chmodErr)
					}
					warnConfigReadOnlyOnce(secretPath, "secrets file permissions could not be repaired; using the existing safe mode")
				}
			}
			secret, readErr := readConfigSourceModeWithOverrides(secretPath, false, false, shadowed)
			if readErr != nil {
				var invalid invalidConfigSourceError
				if !errors.As(readErr, &invalid) || !isUnparseableSecretsError(readErr) {
					return nil, nil, nil, nil, nil, readErr
				}
				markSecretsUnreadable(secretPath, readErr)
			} else {
				secretsUnreadable.Store(false)
				filterNonSecretConfigKeys(secret.node.Content[0], "", secretPath)
				pruneEmptyConfigSequences(secret.node.Content[0], "")
				mergeConfigNodes(primaryDoc.Content[0], secret.node.Content[0], "", secretPath, winners, locations, &overrides)
				sources = append(sources, secret)
			}
		}
	} else if !os.IsNotExist(statErr) {
		return nil, nil, nil, nil, nil, fmt.Errorf("%s: stat secrets: %w", secretPath, statErr)
	}
	for _, source := range sources[1:] {
		log.Printf("config: loaded drop-in %s", source.path)
	}
	for _, override := range overrides {
		slog.Debug("configuration drop-in overrides key", "key", override.key, "file", override.newSrc, "previous_file", override.oldSrc)
	}
	for key := range shadowed {
		setConfigYAMLNode(primaryDoc.Content[0], key, nil)
		delete(winners, key)
		delete(locations, key)
	}
	expandConfigEnvironmentReferences(primaryDoc.Content[0])
	values := make(map[string][]configSourceValue)
	for _, source := range sources {
		if len(source.node.Content) == 0 {
			continue
		}
		collectConfigSourceValues(source.node.Content[0], "", source.path, values)
	}
	for {
		invalidBooleans := make(map[string]bool)
		normalizeConfigBooleanNodes(primaryDoc.Content[0], reflect.TypeOf(AppConfig{}), reflect.ValueOf(DefaultConfig()).Elem(), "", path, winners, invalidBooleans)
		if len(invalidBooleans) == 0 {
			break
		}
		changed := false
		for key := range invalidBooleans {
			current := locations[key]
			if current.file == "" {
				current.file = winners[key]
			}
			fallback, ok := configSourceFallback(values[key], current)
			if ok {
				if !setConfigYAMLNode(primaryDoc.Content[0], key, fallback.node) {
					log.Printf("config: could not apply lower-layer fallback for invalid boolean %s", key)
					continue
				}
				winners[key] = fallback.location.file
				locations[key] = fallback.location
			} else {
				if !setConfigYAMLNode(primaryDoc.Content[0], key, nil) {
					log.Printf("config: could not remove invalid boolean %s", key)
					continue
				}
				delete(winners, key)
				delete(locations, key)
			}
			changed = true
		}
		if !changed {
			break
		}
	}
	data, err = yaml.Marshal(&primaryDoc)
	if err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("%s: marshal merged configuration: %w", path, err)
	}
	var mergedDoc yaml.Node
	if err := yaml.Unmarshal(data, &mergedDoc); err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("%s: inspect merged configuration: %w", path, err)
	}
	lineKeys := make(map[int]string)
	if len(mergedDoc.Content) > 0 {
		collectConfigLineKeys(mergedDoc.Content[0], "", lineKeys)
	}
	return data, winners, lineKeys, locations, values, nil
}

func isUnparseableSecretsError(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	return strings.Contains(message, ": parse configuration:") || strings.Contains(message, "configuration root must be a mapping")
}

func configParseErrorLine(err error) int {
	if err == nil {
		return 1
	}
	message := err.Error()
	for index := strings.Index(message, "line "); index >= 0; index = strings.Index(message, "line ") {
		message = message[index+len("line "):]
		var line int
		if _, scanErr := fmt.Sscanf(message, "%d", &line); scanErr == nil && line > 0 {
			return line
		}
		if len(message) == 0 {
			break
		}
		message = message[1:]
	}
	return 1
}

func markSecretsUnreadable(path string, err error) {
	secretsParseFailed.Store(true)
	if _, logged := secretParseErrorLogged.LoadOrStore(filepath.Clean(path), struct{}{}); !logged {
		slog.Error("configuration secrets file is unparseable; credentials are unavailable", "file", path, "line", configParseErrorLine(err))
	}
}

func validateSecretKeys(node *yaml.Node, prefix, path string) error {
	if node.Kind == yaml.SequenceNode {
		for _, child := range node.Content {
			if err := validateSecretKeys(child, prefix+"[]", path); err != nil {
				return err
			}
		}
		return nil
	}
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("%s:%d: secrets root must contain only secret keys", path, node.Line)
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key, value := node.Content[i].Value, node.Content[i+1]
		full := key
		if prefix != "" {
			full = prefix + "." + key
		}
		if value.Kind == yaml.MappingNode {
			if err := validateSecretKeys(value, full, path); err != nil {
				return err
			}
			continue
		}
		if value.Kind == yaml.SequenceNode {
			if err := validateSecretKeys(value, full, path); err != nil {
				return err
			}
			continue
		}
		if !secretConfigKeyAllowed(full, value) {
			return fmt.Errorf("%s:%d: key %s is not allowed in secrets.yml", path, value.Line, full)
		}
	}
	return nil
}

func secretConfigKeyAllowed(full string, value *yaml.Node) bool {
	return secretConfigAllowedKeys[full] || isSecretConfigValue(full, value) || strings.HasPrefix(full, "ssl.letsencrypt.dns_credentials.") || strings.HasPrefix(full, "server.ssl.letsencrypt.dns_credentials.") || strings.HasPrefix(full, "server.metrics.auth.tokens.") ||
		strings.Contains(full, ".webhooks.") && (strings.HasSuffix(full, "_secret") || strings.HasSuffix(full, "telegram") || strings.HasSuffix(full, "discord") || strings.HasSuffix(full, "slack") || strings.HasSuffix(full, "mattermost") || strings.HasSuffix(full, "pushover") || strings.HasSuffix(full, "gotify") || strings.HasSuffix(full, "generic")) ||
		strings.Contains(full, ".providers.") && (strings.HasSuffix(full, ".bind_password") || strings.HasSuffix(full, ".client_secret"))
}

func filterNonSecretConfigKeys(node *yaml.Node, prefix, path string) bool {
	if node.Kind != yaml.MappingNode {
		return false
	}
	cleaned := make([]*yaml.Node, 0, len(node.Content))
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		full := key.Value
		if prefix != "" {
			full = prefix + "." + key.Value
		}
		if secretConfigKeyAllowed(full, value) {
			cleaned = append(cleaned, key, value)
			continue
		}
		if value.Kind == yaml.MappingNode {
			if len(value.Content) == 0 && !isSecretConfigNamespace(full) {
				warnConfigKeyOnce(full, path, key.Line, "non-credential configuration key ignored in secrets.yml")
				continue
			}
			if filterNonSecretConfigKeys(value, full, path) {
				cleaned = append(cleaned, key, value)
			}
			continue
		}
		warnConfigKeyOnce(full, path, key.Line, "non-credential configuration key ignored in secrets.yml")
	}
	node.Content = cleaned
	return len(cleaned) > 0
}

func isSecretConfigNamespace(key string) bool {
	for secretKey := range secretConfigAllowedKeys {
		if strings.HasPrefix(secretKey, key+".") {
			return true
		}
	}
	for _, namespace := range []string{
		"server.contact", "server.metrics.auth.tokens", "server.ssl.letsencrypt.dns_credentials", "ssl.letsencrypt.dns_credentials", "server.logs.remote.loki.auth",
	} {
		if strings.HasPrefix(namespace, key+".") || namespace == key {
			return true
		}
	}
	for _, role := range []string{"admin", "security", "abuse", "general"} {
		if key == "server.contact."+role {
			return true
		}
	}
	return false
}

func parseMergedConfig(path string, data []byte) (*AppConfig, error) {
	return parseMergedConfigWithOverrides(path, data, nil)
}

func parseMergedConfigWithOverrides(path string, data []byte, overrides map[string]struct{}) (*AppConfig, error) {
	return parseMergedConfigWithOverridesAndBackupDefault(path, data, overrides, "")
}

func parseMergedConfigWithOverridesAndBackupDefault(path string, data []byte, overrides map[string]struct{}, backupDefaultDataDir string) (*AppConfig, error) {
	merged, winners, lineKeys, locations, sourceValues, err := mergeYAMLForConfigFileWithOverrides(path, data, overrides)
	if err != nil {
		return nil, err
	}
	var cfg *AppConfig
	for {
		cfg = DefaultConfig()
		err = yaml.Unmarshal(merged, cfg)
		if err == nil {
			break
		}
		var typeErr *yaml.TypeError
		if !errors.As(err, &typeErr) {
			return nil, fmt.Errorf("%s: parse merged configuration: %w", path, err)
		}
		var rootDoc yaml.Node
		if decodeErr := yaml.Unmarshal(merged, &rootDoc); decodeErr != nil || len(rootDoc.Content) == 0 {
			return nil, fmt.Errorf("%s: inspect invalid merged configuration: %w", path, err)
		}
		removed := make(map[string]bool)
		for _, detail := range typeErr.Errors {
			var line int
			_, _ = fmt.Sscanf(detail, "line %d:", &line)
			key := lineKeys[line]
			if key == "" || removed[key] {
				continue
			}
			location := locations[key]
			source := location.file
			if source == "" {
				source = winners[key]
			}
			if source == "" {
				source = path
			}
			sourceLine := location.line
			if sourceLine == 0 {
				sourceLine = line
			}
			fallback, hasFallback := configSourceFallback(sourceValues[key], location)
			var fallbackNode *yaml.Node
			if hasFallback {
				fallbackNode = fallback.node
			}
			if !setConfigYAMLNode(rootDoc.Content[0], key, fallbackNode) {
				return nil, fmt.Errorf("%s:%d: key %s: %s", source, sourceLine, key, detail)
			}
			if hasFallback {
				locations[key] = fallback.location
				winners[key] = fallback.location.file
				slog.Warn("invalid configuration value ignored; falling through to the next layer", "file", source, "line", sourceLine, "key", key, "fallback_file", fallback.location.file, "error", detail)
			} else {
				delete(locations, key)
				delete(winners, key)
				slog.Warn("invalid configuration value ignored; using the built-in default", "file", source, "line", sourceLine, "key", key, "error", detail)
			}
			removed[key] = true
		}
		if len(removed) == 0 {
			return nil, fmt.Errorf("%s: could not map invalid configuration values: %w", path, err)
		}
		merged, err = yaml.Marshal(&rootDoc)
		if err != nil {
			return nil, fmt.Errorf("%s: rewrite normalized configuration: %w", path, err)
		}
		var normalized yaml.Node
		if err := yaml.Unmarshal(merged, &normalized); err != nil {
			return nil, fmt.Errorf("%s: inspect normalized configuration: %w", path, err)
		}
		lineKeys = make(map[int]string)
		if len(normalized.Content) > 0 {
			collectConfigLineKeys(normalized.Content[0], "", lineKeys)
		}
	}
	cfg.backupDefaultDataDir = backupDefaultDataDir
	if _, found := winners["backup.dir"]; !found {
		defaultDataDir := cfg.Data.Dir
		if backupDefaultDataDir != "" {
			defaultDataDir = backupDefaultDataDir
		}
		cfg.Backup.Dir = paths.GetDefaultBackupDir(defaultDataDir)
	}
	cfg.sourceLocations = locations
	cfg.sourceValues = sourceValues
	cfg.sourceOverrides = overrides
	var mergedDoc yaml.Node
	if err := yaml.Unmarshal(merged, &mergedDoc); err == nil && len(mergedDoc.Content) > 0 {
		resolveDatabaseDriverFromURL(cfg, mergedDoc.Content[0])
		normalizeLoadedLibSQLURL(cfg)
		if err := resolveCacheTypeFromURL(cfg, mergedDoc.Content[0]); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

func resolveCacheTypeFromURL(cfg *AppConfig, root *yaml.Node) error {
	connection := strings.TrimSpace(cfg.Cache.URL)
	if connection == "" {
		return nil
	}
	parsed, err := url.Parse(connection)
	if err != nil || parsed.Scheme == "" || parsed.Scheme != "unix" && parsed.Host == "" || parsed.Scheme == "unix" && parsed.Path == "" {
		return nil
	}
	selected := ""
	switch strings.ToLower(parsed.Scheme) {
	case "valkey", "valkeys":
		selected = "valkey"
	case "redis", "rediss":
		selected = "redis"
	case "unix":
		selected = "valkey"
	default:
		return nil
	}
	typeNode := (*yaml.Node)(nil)
	if root != nil {
		typeNode = findConfigNode(root, "cache.type")
	}
	if typeNode != nil && strings.ToLower(cfg.Cache.Type) != selected {
		slog.Warn("cache.url scheme overrides cache.type")
	}
	cfg.Cache.Type = selected
	return nil
}

func validCacheConnectionURL(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed == nil {
		return false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "valkey", "valkeys", "redis", "rediss":
		return parsed.Host != "" && parsed.Hostname() != ""
	case "unix":
		return parsed.Host == "" && strings.HasPrefix(parsed.Path, "/")
	default:
		return false
	}
}

func configValidationError(path string, validationErr error) error {
	if validationErr == nil {
		return nil
	}
	key := strings.Fields(validationErr.Error())
	if len(key) == 0 {
		return validationErr
	}
	wanted := strings.TrimRight(key[0], ":")
	paths, err := configDropInPaths(configDropInDirectory(filepath.Dir(path)))
	if err != nil {
		return validationErr
	}
	paths = append([]string{path}, paths...)
	source, line, matchedKey := path, 1, "<root>"
	for _, file := range paths {
		data, readErr := os.ReadFile(file)
		if readErr != nil {
			continue
		}
		var doc yaml.Node
		if yaml.Unmarshal(data, &doc) != nil || len(doc.Content) == 0 {
			continue
		}
		if foundLine, _, foundKey := findConfigKey(doc.Content[0], "", wanted); foundKey != "" {
			source, line, matchedKey = file, foundLine, wanted
		}
	}
	return fmt.Errorf("%s:%d: key %s: %w", source, line, matchedKey, validationErr)
}

func findConfigKey(node *yaml.Node, prefix, wanted string) (int, int, string) {
	bestLine, bestLength, bestKey := 0, 0, ""
	if node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			keyNode, valueNode := node.Content[i], node.Content[i+1]
			key := keyNode.Value
			if prefix != "" {
				key = prefix + "." + key
			}
			if wanted == key || strings.HasPrefix(wanted, key+".") || strings.HasPrefix(wanted, key+"[") {
				if len(key) > bestLength {
					bestLine, bestLength, bestKey = keyNode.Line, len(key), key
				}
				if line, length, fullKey := findConfigKey(valueNode, key, wanted); length > bestLength {
					bestLine, bestLength, bestKey = line, length, fullKey
				}
			}
		}
		return bestLine, bestLength, bestKey
	}
	if node.Kind == yaml.SequenceNode {
		for index, child := range node.Content {
			key := fmt.Sprintf("%s[%d]", prefix, index)
			if wanted == key || strings.HasPrefix(wanted, key+".") {
				if len(key) > bestLength {
					bestLine, bestLength, bestKey = child.Line, len(key), key
				}
				if line, length, fullKey := findConfigKey(child, key, wanted); length > bestLength {
					bestLine, bestLength, bestKey = line, length, fullKey
				}
			}
		}
		return bestLine, bestLength, bestKey
	}
	if wanted == prefix {
		return node.Line, len(prefix), prefix
	}
	return 0, 0, ""
}

func collectConfigLineKeys(node *yaml.Node, prefix string, lines map[int]string) {
	if node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			key := node.Content[i].Value
			path := key
			if prefix != "" {
				path = prefix + "." + key
			}
			lines[node.Content[i].Line] = path
			lines[node.Content[i+1].Line] = path
			collectConfigLineKeys(node.Content[i+1], path, lines)
		}
		return
	}
	for _, child := range node.Content {
		lines[child.Line] = prefix
		collectConfigLineKeys(child, prefix, lines)
	}
}
