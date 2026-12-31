package i18n

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
)

func TestHTTPErrorMessagesUseTranslationKeys(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate translation validation test")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", "..", ".."))
	var violations []string
	err := filepath.WalkDir(filepath.Join(root, "src"), func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || len(call.Args) < 2 {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "Error" {
				return true
			}
			packageName, ok := selector.X.(*ast.Ident)
			if !ok || packageName.Name != "http" {
				return true
			}
			if literal, ok := call.Args[1].(*ast.BasicLit); ok && literal.Kind == token.STRING {
				violations = append(violations, filepath.ToSlash(strings.TrimPrefix(path, root+string(filepath.Separator))))
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("scan source for hardcoded http.Error messages: %v", err)
	}
	if len(violations) > 0 {
		sort.Strings(violations)
		t.Errorf("http.Error messages must use translated text; hardcoded literals found in %s", strings.Join(violations, ", "))
	}
}

var (
	templateTranslationKeyPattern = regexp.MustCompile(`\{\{\s*t(?:f|p)?\s+[^\n]*?"([a-z0-9_]+(?:\.[a-z0-9_]+)+)"`)
	goTranslationKeyPattern       = regexp.MustCompile(`i18n\.Translate(?:Format|Plural)?\([^,]+,\s*"([a-z0-9_]+(?:\.[a-z0-9_]+)+)"`)
	jsTranslationKeyPattern       = regexp.MustCompile(`(?:i18n\.)?(?:translate|t)\(\s*["']([a-z0-9_]+(?:\.[a-z0-9_]+)+)["']`)
	jsDatasetKeyPattern           = regexp.MustCompile(`i18nStr\(\s*["']([a-zA-Z][a-zA-Z0-9]*)["']`)
	templateDatasetKeyPattern     = regexp.MustCompile(`data-i18n-([a-z0-9-]+)\s*=`)
)

func TestReferencedTranslationKeysExistInEnglish(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate translation validation test")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", "..", ".."))
	data, err := localeFS.ReadFile("locales/en.json")
	if err != nil {
		t.Fatalf("read embedded English locale: %v", err)
	}
	var nested map[string]any
	if err := json.Unmarshal(data, &nested); err != nil {
		t.Fatalf("decode embedded English locale: %v", err)
	}
	english := flattenJSON("", nested)
	patterns := map[string]*regexp.Regexp{
		".tmpl": templateTranslationKeyPattern,
		".go":   goTranslationKeyPattern,
		".js":   jsTranslationKeyPattern,
	}
	var missing []string
	javascriptDataKeys := make(map[string]struct{})
	templateDataKeys := make(map[string]struct{})
	err = filepath.WalkDir(filepath.Join(root, "src"), func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		pattern := patterns[filepath.Ext(path)]
		if pattern == nil || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if filepath.Ext(path) == ".tmpl" {
			for _, match := range templateDatasetKeyPattern.FindAllSubmatch(content, -1) {
				templateDataKeys[string(match[1])] = struct{}{}
			}
		}
		if filepath.Ext(path) == ".js" {
			for _, match := range jsDatasetKeyPattern.FindAllSubmatch(content, -1) {
				javascriptDataKeys[camelKeyToKebab(string(match[1]))] = struct{}{}
			}
		}
		for _, match := range pattern.FindAllSubmatch(content, -1) {
			key := string(match[1])
			if strings.HasSuffix(key, "_") {
				continue
			}
			if _, ok := english[key]; !ok {
				missing = append(missing, filepath.ToSlash(strings.TrimPrefix(path, root+string(filepath.Separator)))+": "+key)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan source translation references: %v", err)
	}
	if len(missing) > 0 {
		t.Errorf("English locale is missing referenced translation keys:\n%s", strings.Join(missing, "\n"))
	}
	var missingDataset []string
	for key := range javascriptDataKeys {
		if _, ok := templateDataKeys[strings.TrimPrefix(key, "i18n-")]; !ok {
			missingDataset = append(missingDataset, key)
		}
	}
	if len(missingDataset) > 0 {
		sort.Strings(missingDataset)
		t.Errorf("JavaScript i18nStr keys are missing data-i18n attributes: %s", strings.Join(missingDataset, ", "))
	}
}

func TestWebInterfaceMessagesDoNotFallBackToEnglish(t *testing.T) {
	keys := []string{
		"preferences.title",
		"preferences.heading",
		"preferences.intro",
		"preferences.current_theme_label",
		"preferences.current_lang_label",
		"preferences.export_heading",
		"preferences.export_url_label",
		"preferences.export_code_label",
		"preferences.copy_url_aria",
		"preferences.copy_code_aria",
		"preferences.import_intro",
		"preferences.import_paste_label",
		"common.copy_failed",
		"common.error_prefix",
		"theme.toast_prefix",
		"cookie_consent.accepted_toast",
		"cookie_consent.declined_toast",
	}
	locales := []string{"es", "fr", "de", "ar", "zh", "ja"}
	englishData, err := localeFS.ReadFile("locales/en.json")
	if err != nil {
		t.Fatalf("read embedded English locale: %v", err)
	}
	var englishNested map[string]any
	if err := json.Unmarshal(englishData, &englishNested); err != nil {
		t.Fatalf("decode embedded English locale: %v", err)
	}
	english := flattenJSON("", englishNested)
	for _, locale := range locales {
		data, err := localeFS.ReadFile("locales/" + locale + ".json")
		if err != nil {
			t.Fatalf("read embedded %s locale: %v", locale, err)
		}
		var nested map[string]any
		if err := json.Unmarshal(data, &nested); err != nil {
			t.Fatalf("decode embedded %s locale: %v", locale, err)
		}
		translated := flattenJSON("", nested)
		for _, key := range keys {
			source, sourceOK := english[key].(string)
			value, valueOK := translated[key].(string)
			if !sourceOK || !valueOK {
				t.Errorf("%s: missing string translation for %s", locale, key)
				continue
			}
			if value == source && !(locale == "es" && key == "common.error_prefix") {
				t.Errorf("%s: %s still uses its English value", locale, key)
			}
		}
	}
}

func TestDBIPAttributionTextRemainsUntranslated(t *testing.T) {
	const want = "IP Geolocation by DB-IP"
	locales := []string{"en", "es", "fr", "de", "it", "zh", "ar", "ja"}
	for _, locale := range locales {
		data, err := localeFS.ReadFile("locales/" + locale + ".json")
		if err != nil {
			t.Fatalf("read embedded %s locale: %v", locale, err)
		}
		var nested map[string]any
		if err := json.Unmarshal(data, &nested); err != nil {
			t.Fatalf("decode embedded %s locale: %v", locale, err)
		}
		translations := flattenJSON("", nested)
		if got, ok := translations["about.dbip_attribution"].(string); !ok || got != want {
			t.Errorf("%s DB-IP attribution = %q, want %q", locale, got, want)
		}
	}
}

func camelKeyToKebab(value string) string {
	var builder strings.Builder
	for index, current := range value {
		if current >= 'A' && current <= 'Z' {
			if index > 0 {
				builder.WriteByte('-')
			}
			builder.WriteRune(current + ('a' - 'A'))
			continue
		}
		builder.WriteRune(current)
	}
	return builder.String()
}

func TestValidatePluralCategoryKeys(t *testing.T) {
	validCategories := map[string]struct{}{
		"zero": {}, "one": {}, "two": {}, "few": {}, "many": {}, "other": {},
	}
	tests := []struct {
		name    string
		key     string
		wantErr bool
	}{
		{name: "ordinary message", key: "common.save"},
		{name: "supported plural category", key: "plurals.items.few"},
		{name: "supported duration unit category", key: "plurals.duration.seconds.one"},
		{name: "supported size unit category", key: "plurals.size.bytes.other"},
		{name: "orphaned category", key: "plurals.items.singular", wantErr: true},
		{name: "malformed plural key", key: "plurals.items", wantErr: true},
		{name: "empty plural message", key: "plurals..one", wantErr: true},
		{name: "empty nested plural message", key: "plurals.duration..one", wantErr: true},
		{name: "nested plural message", key: "plurals.items.count.one", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validatePluralCategoryKeys("en", map[string]any{test.key: "value"}, validCategories)
			if (err != nil) != test.wantErr {
				t.Fatalf("validatePluralCategoryKeys(%q) error = %v, wantErr %t", test.key, err, test.wantErr)
			}
		})
	}
}

func TestForbiddenTranslationFormatPattern(t *testing.T) {
	tests := []struct {
		value     string
		forbidden bool
	}{
		{value: "Hello, {name}"},
		{value: "%s", forbidden: true},
		{value: "%02d", forbidden: true},
		{value: "{0}", forbidden: true},
	}
	for _, test := range tests {
		if got := forbiddenTranslationFormatPattern.MatchString(test.value); got != test.forbidden {
			t.Errorf("forbiddenTranslationFormatPattern.MatchString(%q) = %t, want %t", test.value, got, test.forbidden)
		}
	}
}
