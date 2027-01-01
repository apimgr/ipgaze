package server

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var (
	frontendInlineAttribute = regexp.MustCompile(`(?i)\s(style|on[a-z][a-z0-9_-]*)\s*=`)
	frontendScriptTag       = regexp.MustCompile(`(?is)<script\b([^>]*)>`)
	frontendStyleTag        = regexp.MustCompile(`(?is)<style\b`)
	frontendScriptSource    = regexp.MustCompile(`(?i)\bsrc\s*=`)
	frontendScriptType      = regexp.MustCompile(`(?i)\btype\s*=\s*["']application/ld\+json["']`)
	frontendForbiddenJS     = regexp.MustCompile(`\b(innerHTML|insertAdjacentHTML|document\.write|eval\s*\(|new\s+Function\s*\()`)
	frontendForbiddenCSS    = regexp.MustCompile(`(?i)(linear-gradient|radial-gradient|conic-gradient|transition\s*:\s*all)`)
	frontendFocusTransform  = regexp.MustCompile(`(?is)[^{}]*:(hover|focus)[^{}]*\{[^}]*\btransform\s*:`)
	frontendClassAttribute  = regexp.MustCompile(`(?is)\bclass\s*=\s*"([^"]*)"`)
	frontendTemplateAction  = regexp.MustCompile(`(?s)\{\{.*?\}\}`)
	frontendClassName       = regexp.MustCompile(`[A-Za-z][A-Za-z0-9_-]*`)
	frontendTranslationCall = regexp.MustCompile(`\{\{\s*-?\s*(t|tf|tp)\s+[^{}]*?"([a-zA-Z0-9_.]+)"`)
)

func TestFrontendTemplateAndJavaScriptConformance(t *testing.T) {
	var violations []string
	var templateSources strings.Builder
	styledClasses := make(map[string]struct{})
	allowedStylesheets := map[string]struct{}{
		"common.css": {}, "components.css": {}, "public.css": {}, "runtime.css": {},
		"swagger-theme.css": {}, "graphql-theme.css": {},
	}
	err := fs.WalkDir(staticFS, "static/css", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() || !strings.HasSuffix(name, ".css") {
			return walkErr
		}
		content, err := staticFS.ReadFile(name)
		if err != nil {
			return err
		}
		source := string(content)
		if _, ok := allowedStylesheets[path.Base(name)]; !ok {
			violations = append(violations, fmt.Sprintf("%s is not an allowed project stylesheet", name))
		}
		if strings.Contains(source, "{{") {
			violations = append(violations, fmt.Sprintf("%s contains template actions", name))
		}
		if loc := frontendForbiddenCSS.FindStringIndex(source); loc != nil {
			violations = append(violations, fmt.Sprintf("%s:%d contains a forbidden gradient or transition", name, 1+strings.Count(source[:loc[0]], "\n")))
		}
		if loc := frontendFocusTransform.FindStringIndex(source); loc != nil {
			violations = append(violations, fmt.Sprintf("%s:%d uses transform in a hover or focus rule", name, 1+strings.Count(source[:loc[0]], "\n")))
		}
		for _, match := range cssClassPattern.FindAllStringSubmatch(source, -1) {
			styledClasses[match[1]] = struct{}{}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	err = fs.WalkDir(templateFS, "template", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() || !strings.HasSuffix(name, ".tmpl") {
			return walkErr
		}
		content, err := templateFS.ReadFile(name)
		if err != nil {
			return err
		}
		templateSources.Write(content)
		source := string(content)
		if loc := frontendStyleTag.FindStringIndex(source); loc != nil {
			violations = append(violations, fmt.Sprintf("%s:%d contains an inline style block", name, 1+strings.Count(source[:loc[0]], "\n")))
		}
		if loc := frontendInlineAttribute.FindStringIndex(source); loc != nil {
			violations = append(violations, fmt.Sprintf("%s:%d contains inline style or event handler", name, 1+strings.Count(source[:loc[0]], "\n")))
		}
		for _, match := range frontendScriptTag.FindAllStringSubmatchIndex(source, -1) {
			attrs := source[match[2]:match[3]]
			if !frontendScriptSource.MatchString(attrs) && !frontendScriptType.MatchString(attrs) {
				violations = append(violations, fmt.Sprintf("%s:%d contains an inline script", name, 1+strings.Count(source[:match[0]], "\n")))
			}
		}
		for _, match := range frontendClassAttribute.FindAllStringSubmatchIndex(string(content), -1) {
			value := frontendTemplateAction.ReplaceAllString(string(content[match[2]:match[3]]), " ")
			line := 1 + strings.Count(string(content[:match[0]]), "\n")
			for _, class := range frontendClassName.FindAllString(value, -1) {
				if strings.HasPrefix(class, "page-") || class == "g-recaptcha" || class == "h-captcha" || class == "graphiql" ||
					class == "badge-" || class == "site-banner-" || class == "theme-" {
					continue
				}
				if _, ok := styledClasses[class]; !ok {
					violations = append(violations, fmt.Sprintf("%s:%d uses unstyled class .%s", name, line, class))
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	idea, err := os.ReadFile("../../IDEA.md")
	if err != nil {
		t.Fatal(err)
	}
	err = fs.WalkDir(staticFS, "static/js", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() || !strings.HasSuffix(name, ".js") {
			return walkErr
		}
		base := path.Base(name)
		scoped := strings.HasPrefix(name, "static/js/pages/") || strings.HasPrefix(name, "static/js/components/")
		if strings.Count(strings.TrimPrefix(name, "static/js/"), "/") > 1 ||
			(!scoped && base != "app.js" && base != "docs-graphql.js" && base != "docs-swagger.js") {
			violations = append(violations, fmt.Sprintf("%s is outside the allowed JavaScript file set", name))
		}
		content, err := staticFS.ReadFile(name)
		if err != nil {
			return err
		}
		source := string(content)
		if loc := frontendForbiddenJS.FindStringIndex(source); loc != nil {
			violations = append(violations, fmt.Sprintf("%s:%d uses a forbidden markup or code-construction API", name, 1+strings.Count(source[:loc[0]], "\n")))
		}
		count := nonCommentLines(source)
		if name == "static/js/app.js" && count > 1500 {
			violations = append(violations, fmt.Sprintf("%s has %d non-blank non-comment lines, above 1500", name, count))
		}
		if scoped {
			if count > 300 {
				violations = append(violations, fmt.Sprintf("%s has %d non-blank non-comment lines, above 300", name, count))
			}
			if !strings.Contains(string(idea), "`"+name+"`") {
				violations = append(violations, fmt.Sprintf("%s has no IDEA.md JavaScript features declaration", name))
			}
			assetReference := `asset "/` + name + `"`
			if !strings.Contains(templateSources.String(), assetReference) {
				violations = append(violations, fmt.Sprintf("%s is not requested by a template", name))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defaultLocale, err := os.ReadFile("../common/i18n/locales/en.json")
	if err != nil {
		t.Fatal(err)
	}
	var localeTree map[string]interface{}
	if err := json.Unmarshal(defaultLocale, &localeTree); err != nil {
		t.Fatalf("decode default locale: %v", err)
	}
	localeKeys := make(map[string]struct{})
	flattenFrontendLocale(localeKeys, "", localeTree)
	templateFiles := templateSourcesToFiles(t)
	templateNames := make([]string, 0, len(templateFiles))
	for name := range templateFiles {
		templateNames = append(templateNames, name)
	}
	sort.Strings(templateNames)
	for _, name := range templateNames {
		content := templateFiles[name]
		for _, match := range frontendTranslationCall.FindAllStringSubmatch(string(content), -1) {
			if _, ok := localeKeys[match[2]]; !ok {
				violations = append(violations, fmt.Sprintf("%s uses missing default-locale key %q", name, match[2]))
			}
		}
	}
	if len(violations) > 0 {
		t.Errorf("frontend conformance failures:\n%s", strings.Join(violations, "\n"))
	}
}

func flattenFrontendLocale(keys map[string]struct{}, prefix string, node map[string]interface{}) {
	for name, value := range node {
		key := name
		if prefix != "" {
			key = prefix + "." + name
		}
		if child, ok := value.(map[string]interface{}); ok {
			flattenFrontendLocale(keys, key, child)
			continue
		}
		keys[key] = struct{}{}
	}
}

func templateSourcesToFiles(t *testing.T) map[string][]byte {
	t.Helper()
	files := make(map[string][]byte)
	err := fs.WalkDir(templateFS, "template", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() || !strings.HasSuffix(name, ".tmpl") {
			return walkErr
		}
		content, err := templateFS.ReadFile(name)
		if err != nil {
			return err
		}
		files[name] = content
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}
