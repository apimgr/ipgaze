package server

import (
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/css"
)

var cssClassPattern = regexp.MustCompile(`\.([A-Za-z][A-Za-z0-9_-]*)`)
var utilityRangePattern = regexp.MustCompile(`\.([A-Za-z][A-Za-z0-9_-]*)-\{([^}]+)\}`)

func TestEmbeddedCSSLint(t *testing.T) {
	classCatalog := readCSSClassCatalog(t)
	err := fs.WalkDir(staticFS, "static/css", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".css") {
			return nil
		}
		content, err := staticFS.ReadFile(path)
		if err != nil {
			return err
		}
		if err := lintCSS(path, content, classCatalog); err != nil {
			t.Errorf("%s: %v", path, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestLongAddressCSSUsesAccessibleScrollBoxes(t *testing.T) {
	content, err := staticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatal(err)
	}
	cssText := string(content)
	addressRule := regexp.MustCompile(`(?s)\.onion-address,\s*\.i2p-address,\s*\.copy-value\s*\{([^}]*)\}`).FindStringSubmatch(cssText)
	if len(addressRule) != 2 {
		t.Fatal("components.css is missing the shared long-address rule")
	}
	for _, declaration := range []string{"overflow-x: auto", "white-space: nowrap", "font-family: var(--font-mono)"} {
		if !strings.Contains(addressRule[1], declaration) {
			t.Errorf("long-address styles are missing %q", declaration)
		}
	}
}

func TestFormActionRowUsesViewportBreakpoint(t *testing.T) {
	content, err := staticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatal(err)
	}
	cssText := string(content)
	if !strings.Contains(cssText, "@media (min-width: 768px) {\n  .form-actions {") {
		t.Fatal("form action row must switch to inline layout at the 768px breakpoint")
	}
	if strings.Contains(cssText, "@container (min-width: 30rem) {\n  .form-actions {") {
		t.Fatal("form action row must not switch based on a container width")
	}
	if !strings.Contains(cssText, ".form-actions > :has(.btn-danger) { margin-block-start: var(--space-0); margin-inline-start: auto; }") {
		t.Fatal("desktop destructive form actions must sit at the inline end")
	}
	if !strings.Contains(cssText, "column-gap: var(--space-4);") {
		t.Fatal("desktop form actions must preserve the required gap before destructive actions")
	}
}

func TestCompactControlsKeepAccessibleTouchTargets(t *testing.T) {
	content, err := staticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatal(err)
	}
	cssText := string(content)
	for _, rule := range []string{
		".btn-sm {\n  --control-height: var(--size-md);\n  min-width: var(--tap-target);\n  min-height: var(--tap-target);\n}",
		".input-sm { --control-height: var(--size-md); min-height: var(--tap-target); }",
	} {
		if !strings.Contains(cssText, rule) {
			t.Errorf("compact control is missing its 44px touch-target minimum: %q", rule)
		}
	}
	tokens, err := staticFS.ReadFile("static/css/common.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tokens), "--tap-target: 2.75rem") {
		t.Fatal("shared touch-target token must remain at 44px")
	}
}

func TestLabelCellsKeepMinimumWidthAndBreakOnlyAtSpaces(t *testing.T) {
	content, err := staticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatal(err)
	}
	cssText := string(content)
	selectors := []string{
		".form-group-label", ".toggle-label", ".info-list dt", ".data-table th", ".stat-label", ".tile-label",
	}
	for _, selector := range selectors {
		rule := regexp.MustCompile(regexp.QuoteMeta(selector) + `\s*\{([^}]*)\}`).FindStringSubmatch(cssText)
		if len(rule) != 2 {
			t.Errorf("components.css is missing the label rule for %s", selector)
			continue
		}
		for _, declaration := range []string{
			"min-width: min(8rem, 100%)", "max-width: 100%", "overflow-wrap: normal", "word-break: normal",
		} {
			if !strings.Contains(rule[1], declaration) {
				t.Errorf("%s is missing label contract %q", selector, declaration)
			}
		}
	}
}

func TestBannerDockReservesContentSpaceAtViewportSizes(t *testing.T) {
	common, err := staticFS.ReadFile("static/css/common.css")
	if err != nil {
		t.Fatal(err)
	}
	components, err := staticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"--size-dock-reserve: 12rem", "@media (min-width: 768px)", "--size-dock-reserve: 6rem"} {
		if !strings.Contains(string(common), required) {
			t.Errorf("common.css is missing dock reservation token %q", required)
		}
	}
	if !strings.Contains(string(components), "body:has(.banner-dock.has-banner-dock)") || !strings.Contains(string(components), "padding-block-end: var(--size-dock-reserve)") {
		t.Error("components.css does not reserve space below pages while the banner dock is occupied")
	}
}

func readCSSClassCatalog(t *testing.T) map[string]struct{} {
	t.Helper()
	ai, err := os.ReadFile("../../AI.md")
	if err != nil {
		t.Fatalf("read AI.md CSS catalog: %v", err)
	}
	idea, err := os.ReadFile("../../IDEA.md")
	if err != nil {
		t.Fatalf("read IDEA.md UI catalog: %v", err)
	}
	classes := make(map[string]struct{})
	addSectionTableClasses(classes, string(ai), "### Layout primitives", "### Utilities", []int{1, 3})
	addSectionTableClasses(classes, string(ai), "### Utilities", "### Component catalog", []int{1, 2})
	addComponentCatalogClasses(classes, string(ai))
	addSectionTableClasses(classes, string(ai), "### Feature components and exempt CSS", "**Project components.**", []int{2})
	addClassesFromMarkdown(classes, string(ai))
	addSectionTableClasses(classes, string(idea), "### UI components", "\n## ", []int{1, 2})
	for _, class := range []string{"md-typeset", "swagger-ui", "opblock", "admonition", "graphiql-container", "CodeMirror", "theme-dark", "theme-light", "theme-auto"} {
		classes[class] = struct{}{}
	}
	for _, class := range []string{"site-banner-icon", "site-banner-text", "site-banner-dismiss", "site-banner-close", "site-banner-action", "auto-refresh", "status-icon", "badge-production", "badge-development", "badge-debug"} {
		classes[class] = struct{}{}
	}
	return classes
}

func addSectionTableClasses(classes map[string]struct{}, document, heading, end string, columns []int) {
	section := markdownSection(document, heading, end)
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "|") || strings.Contains(line, "---") {
			continue
		}
		cells := strings.Split(line, "|")
		for _, column := range columns {
			if column < len(cells) {
				addClassesFromMarkdown(classes, cells[column])
			}
		}
	}
}

func addComponentCatalogClasses(classes map[string]struct{}, document string) {
	section := markdownSection(document, "### Component catalog", "### Feature components and exempt CSS")
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "|") || strings.Contains(line, "---") {
			continue
		}
		cells := strings.Split(line, "|")
		if len(cells) < 6 {
			continue
		}
		blockClasses := cssClassPattern.FindAllStringSubmatch(cells[2], -1)
		addClassesFromMarkdown(classes, cells[2])
		if len(blockClasses) == 0 {
			continue
		}
		block := blockClasses[0][1]
		if block == "toast-container" {
			block = "toast"
		}
		for _, variant := range strings.Split(cells[3], ",") {
			parts := strings.Fields(strings.TrimSpace(variant))
			if len(parts) == 0 {
				continue
			}
			variant = strings.Trim(parts[0], "`")
			if strings.HasPrefix(variant, "-") {
				classes[block+variant] = struct{}{}
			}
		}
		for _, size := range strings.FieldsFunc(cells[4], func(r rune) bool {
			return r < 'a' || r > 'z'
		}) {
			if size == "sm" || size == "lg" || size == "xl" {
				for _, componentClass := range blockClasses {
					classes[componentClass[1]+"-"+size] = struct{}{}
				}
			}
		}
	}
}

func addClassesFromMarkdown(classes map[string]struct{}, text string) {
	for _, match := range cssClassPattern.FindAllStringSubmatch(text, -1) {
		classes[match[1]] = struct{}{}
	}
	for _, match := range utilityRangePattern.FindAllStringSubmatch(text, -1) {
		for _, value := range strings.Split(match[2], ",") {
			classes[match[1]+"-"+strings.TrimSpace(value)] = struct{}{}
		}
	}
}

func markdownSection(document, heading, end string) string {
	start := strings.Index(document, heading)
	if start < 0 {
		return ""
	}
	content := document[start+len(heading):]
	if end != "" {
		if stop := strings.Index(content, end); stop >= 0 {
			content = content[:stop]
		}
	}
	return content
}

func lintCSS(name string, content []byte, classCatalog map[string]struct{}) error {
	parser := css.NewParser(parse.NewInputString(string(content)), false)
	layers := []string{""}
	importantLayers := []bool{false}
	printBlocks := 0
	reducedMotionBlocks := 0
	for {
		grammar, _, data := parser.Next()
		switch grammar {
		case css.ErrorGrammar:
			if err := parser.Err(); err != nil && err.Error() != "EOF" {
				return fmt.Errorf("parse error: %w", err)
			}
			if printBlocks > 1 || reducedMotionBlocks > 1 {
				return fmt.Errorf("has %d @media print blocks and %d reduced-motion blocks; only one of each is allowed", printBlocks, reducedMotionBlocks)
			}
			return nil
		case css.BeginAtRuleGrammar:
			values := parser.Values()
			atRule := strings.TrimPrefix(strings.ToLower(string(data)), "@")
			active := layers[len(layers)-1]
			if atRule == "layer" {
				for _, value := range values {
					if value.TokenType == css.IdentToken {
						active = string(value.Data)
						break
					}
				}
			} else if active == "" {
				return fmt.Errorf("at-rule @%s is outside a cascade layer", atRule)
			}
			layers = append(layers, active)
			importantAllowed := importantLayers[len(importantLayers)-1]
			prelude := strings.ToLower(cssTokens(values))
			if atRule == "media" {
				if strings.Contains(prelude, "print") {
					importantAllowed = true
					printBlocks++
				}
				if strings.Contains(prelude, "prefers-reduced-motion") && strings.Contains(prelude, "reduce") {
					importantAllowed = true
					reducedMotionBlocks++
				}
			}
			importantLayers = append(importantLayers, importantAllowed)
		case css.EndAtRuleGrammar:
			if len(layers) > 1 {
				layers = layers[:len(layers)-1]
			}
			if len(importantLayers) > 1 {
				importantLayers = importantLayers[:len(importantLayers)-1]
			}
		case css.BeginRulesetGrammar:
			if layers[len(layers)-1] == "" {
				return fmt.Errorf("selector %q is outside a cascade layer", cssTokens(parser.Values()))
			}
			if ids, _, _ := selectorSpecificity(parser.Values()); ids > 0 {
				return fmt.Errorf("selector %q contains an ID selector", cssTokens(parser.Values()))
			}
			for _, class := range selectorClasses(parser.Values()) {
				if _, ok := classCatalog[class]; !ok && !strings.HasPrefix(class, "page-") {
					return fmt.Errorf("selector %q uses class .%s outside the AI.md catalog", cssTokens(parser.Values()), class)
				}
			}
			if strings.HasSuffix(name, "components.css") {
				if err := lintComponentSelector(parser.Values()); err != nil {
					return err
				}
			}
		case css.DeclarationGrammar, css.CustomPropertyGrammar:
			property := strings.ToLower(string(data))
			if containsImportant(parser.Values()) && (name != "static/css/common.css" || layers[len(layers)-1] != "utilities" || !importantLayers[len(importantLayers)-1]) {
				return fmt.Errorf("!important is forbidden outside common.css print and reduced-motion utilities")
			}
			if err := lintCSSDeclaration(property, parser.Values(), layers[len(layers)-1]); err != nil {
				return err
			}
		case css.AtRuleGrammar, css.EndRulesetGrammar, css.CommentGrammar, css.TokenGrammar:
		default:
			return fmt.Errorf("unexpected CSS grammar %s near %q", grammar, data)
		}
	}
}

func lintCSSDeclaration(property string, values []css.Token, layer string) error {
	if isLogicalCSSSizeProperty(property) {
		return fmt.Errorf("logical sizing property %q is forbidden; use width or height", property)
	}
	if isPhysicalCSSProperty(property) {
		return fmt.Errorf("physical property %q is forbidden; use logical properties", property)
	}
	if layer == "tokens" {
		return nil
	}
	if isTokenBoundCSSProperty(property) && hasLiteralScaleValue(values) {
		return fmt.Errorf("%s uses literal value %q outside the tokens layer", property, cssTokens(values))
	}
	if isColorCSSProperty(property) && hasLiteralColorValue(values) {
		return fmt.Errorf("%s uses a literal color outside the tokens layer", property)
	}
	return nil
}

func TestCSSSizingUsesPhysicalProperties(t *testing.T) {
	for _, property := range []string{"inline-size", "block-size", "min-inline-size", "min-block-size", "max-inline-size", "max-block-size"} {
		t.Run(property, func(t *testing.T) {
			if err := lintCSSDeclaration(property, nil, "components"); err == nil {
				t.Errorf("lintCSSDeclaration(%q) = nil, want logical sizing error", property)
			}
		})
	}
	for _, property := range []string{"width", "height", "min-width", "min-height", "max-width", "max-height"} {
		t.Run(property, func(t *testing.T) {
			if err := lintCSSDeclaration(property, nil, "components"); err != nil {
				t.Errorf("lintCSSDeclaration(%q) = %v, want physical sizing allowed", property, err)
			}
		})
	}
}

func TestFontStackSupportsCJKAndWrapsUnspacedText(t *testing.T) {
	content, err := staticFS.ReadFile("static/css/common.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{`"Noto Sans CJK SC"`, `"Noto Sans CJK JP"`, `"Noto Sans CJK KR"`, "overflow-wrap: anywhere"} {
		if !strings.Contains(string(content), marker) {
			t.Errorf("common.css is missing CJK text support marker %q", marker)
		}
	}
}

func isLogicalCSSSizeProperty(property string) bool {
	switch property {
	case "inline-size", "block-size", "min-inline-size", "min-block-size", "max-inline-size", "max-block-size":
		return true
	default:
		return false
	}
}

func isPhysicalCSSProperty(property string) bool {
	if property == "left" || property == "right" || property == "top" || property == "bottom" || property == "inset" || property == "float" || property == "clear" {
		return true
	}
	for _, side := range []string{"left", "right", "top", "bottom"} {
		if strings.HasSuffix(property, "-"+side) || strings.Contains(property, "-"+side+"-") {
			return true
		}
	}
	return false
}

func isTokenBoundCSSProperty(property string) bool {
	return property == "font-size" || property == "gap" || property == "row-gap" || property == "column-gap" ||
		property == "border-radius" || strings.HasPrefix(property, "margin") || strings.HasPrefix(property, "padding") ||
		strings.HasSuffix(property, "-radius")
}

func hasLiteralScaleValue(values []css.Token) bool {
	hasCalc := false
	for _, value := range values {
		if value.TokenType == css.FunctionToken && strings.EqualFold(strings.TrimSuffix(string(value.Data), "("), "calc") {
			hasCalc = true
		}
	}
	for _, value := range values {
		switch value.TokenType {
		case css.DimensionToken, css.PercentageToken:
			return true
		case css.NumberToken:
			if number := strings.TrimSpace(string(value.Data)); number != "0" && (!hasCalc || number != "-1") {
				return true
			}
		}
	}
	return false
}

func isColorCSSProperty(property string) bool {
	return property == "color" || property == "background" || property == "border" || property == "outline" ||
		property == "box-shadow" || property == "text-shadow" || property == "fill" || property == "stroke" ||
		strings.HasSuffix(property, "-color")
}

func hasLiteralColorValue(values []css.Token) bool {
	allowed := map[string]bool{
		"currentcolor": true, "transparent": true, "inherit": true, "initial": true, "unset": true,
		"revert": true, "revert-layer": true, "none": true, "canvastext": true, "highlight": true,
		"solid": true, "dashed": true, "dotted": true, "double": true, "groove": true,
		"ridge": true, "inset": true, "outset": true,
	}
	for _, value := range values {
		if value.TokenType == css.HashToken {
			return true
		}
		if value.TokenType == css.FunctionToken {
			name := strings.ToLower(strings.TrimSuffix(string(value.Data), "("))
			if name == "rgb" || name == "rgba" || name == "hsl" || name == "hsla" || name == "hwb" || name == "lab" || name == "lch" || name == "oklab" || name == "oklch" || name == "color" {
				return true
			}
		}
		if value.TokenType == css.IdentToken {
			word := strings.ToLower(string(value.Data))
			if strings.HasPrefix(word, "--") || allowed[word] {
				continue
			}
			if word == "var" || word == "rgb" || word == "rgba" {
				continue
			}
		}
	}
	return false
}

func selectorClasses(tokens []css.Token) []string {
	classes := make([]string, 0)
	for index, token := range tokens {
		if token.TokenType == css.DelimToken && string(token.Data) == "." && index+1 < len(tokens) && tokens[index+1].TokenType == css.IdentToken {
			classes = append(classes, string(tokens[index+1].Data))
		}
	}
	return classes
}

func containsImportant(tokens []css.Token) bool {
	for i := 0; i+1 < len(tokens); i++ {
		if tokens[i].TokenType == css.DelimToken && string(tokens[i].Data) == "!" &&
			tokens[i+1].TokenType == css.IdentToken && strings.EqualFold(string(tokens[i+1].Data), "important") {
			return true
		}
	}
	return false
}

func cssTokens(tokens []css.Token) string {
	var selector strings.Builder
	for _, token := range tokens {
		selector.Write(token.Data)
	}
	return selector.String()
}

func lintComponentSelector(tokens []css.Token) error {
	ids, classes, elements := selectorSpecificity(tokens)
	if ids > 0 {
		return fmt.Errorf("component selector %q contains an ID selector", cssTokens(tokens))
	}
	if classes > 4 || classes == 4 && elements > 1 {
		return fmt.Errorf("component selector %q exceeds specificity (0,4,1)", cssTokens(tokens))
	}
	return lintBareElementSubject(tokens)
}

func selectorSpecificity(tokens []css.Token) (ids, classes, elements int) {
	inAttribute := false
	previousColon := false
	for i, token := range tokens {
		switch token.TokenType {
		case css.HashToken:
			ids++
		case css.LeftBracketToken:
			inAttribute = true
			classes++
		case css.RightBracketToken:
			inAttribute = false
		case css.ColonToken:
			if i+1 < len(tokens) && tokens[i+1].TokenType == css.ColonToken {
				elements++
			} else if !previousColon {
				classes++
			}
			previousColon = !previousColon
		case css.IdentToken:
			if !inAttribute && isTypeSelector(tokens, i) {
				elements++
			}
			previousColon = false
		default:
			if token.TokenType != css.WhitespaceToken {
				previousColon = false
			}
		}
	}
	return ids, classes, elements
}

func isTypeSelector(tokens []css.Token, index int) bool {
	if index == 0 {
		return true
	}
	previous := tokens[index-1]
	if previous.TokenType == css.WhitespaceToken || previous.TokenType == css.CommaToken {
		return true
	}
	if previous.TokenType == css.DelimToken {
		return string(previous.Data) == ">" || string(previous.Data) == "+" || string(previous.Data) == "~"
	}
	return false
}

func lintBareElementSubject(tokens []css.Token) error {
	selector := cssTokens(tokens)
	for _, compound := range strings.Split(selector, ",") {
		compound = strings.NewReplacer(">", " ", "+", " ", "~", " ").Replace(compound)
		fields := strings.Fields(compound)
		if len(fields) < 2 {
			continue
		}
		subject := strings.TrimSpace(fields[len(fields)-1])
		if !isBareElement(subject) {
			continue
		}
		ancestor := strings.TrimSpace(fields[len(fields)-2])
		if !hasClassSelector(ancestor) || ownsElement(ancestor, subject) {
			continue
		}
		return fmt.Errorf("component selector %q uses bare element %q under a foreign component class", selector, subject)
	}
	return nil
}

func isBareElement(subject string) bool {
	if subject == "" || strings.ContainsAny(subject, ".#[ :[(*") {
		return false
	}
	for _, r := range subject {
		if r != '-' && r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	return true
}

func hasClassSelector(compound string) bool {
	return strings.Contains(compound, ".")
}

func ownsElement(compound, element string) bool {
	ownerElements := map[string]map[string]bool{
		".site-brand":  {"img": true},
		".site-footer": {"a": true, "p": true},
		".info-list":   {"dt": true, "dd": true},
		".stats-grid":  {"dd": true},
		".data-table":  {"th": true, "td": true},
		".tile":        {"input": true},
		".toggle":      {"input": true, "label": true},
		".form-group":  {"label": true},
	}
	for owner, allowed := range ownerElements {
		if strings.Contains(compound, owner) && allowed[element] {
			return true
		}
	}
	return false
}
