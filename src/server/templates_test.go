package server

import (
	"html/template"
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

func nonCommentLines(source string) int {
	count := 0
	for _, line := range strings.Split(source, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "*/") {
			continue
		}
		count++
	}
	return count
}

func TestTemplateFuncMap_LocationMapTile(t *testing.T) {
	fn, ok := templateFuncMap("stamp")["locationMapTileURL"].(func(float64, float64) string)
	if !ok {
		t.Fatal("locationMapTileURL not registered or has unexpected signature")
	}
	got := fn(0, -73.5)
	want := "https://tile.openstreetmap.org/6/18/32.png"
	if got != want {
		t.Fatalf("locationMapTileURL() = %q, want %q", got, want)
	}
	got = fn(90, 180)
	if got != "https://tile.openstreetmap.org/6/63/0.png" {
		t.Fatalf("locationMapTileURL() did not clamp bounds: %q", got)
	}
	if x, y := locationMapPixelX(0, -73.5), locationMapPixelY(0, -73.5); x != 238 || y != 0 {
		t.Fatalf("map marker = (%d, %d), want (238, 0)", x, y)
	}
}

// TestTemplateFuncMap_MarkdownToHTML covers the markdownToHTML template func
// used by privacy.tmpl (AI.md PART 16 "/server/privacy") to render
// operator-supplied Markdown content blocks.
func TestTemplateFuncMap_MarkdownToHTML(t *testing.T) {
	fn, ok := templateFuncMap("stamp")["markdownToHTML"].(func(string) template.HTML)
	if !ok {
		t.Fatal("markdownToHTML not registered or has unexpected signature")
	}
	got := fn("We collect **IP addresses**.")
	if got != `<p>We collect <strong>IP addresses</strong>.</p>
` {
		t.Errorf("markdownToHTML() = %q, want rendered <strong> markup", got)
	}
}

func TestMarkdownSections_GroupsHeadingsAndEscapesRawHTML(t *testing.T) {
	sections := markdownSections("Preamble.\n\n## First Section\n\nText <script>alert(1)</script>.\n\n## Second Section\n\nMore text.", "Help")
	if len(sections) != 3 {
		t.Fatalf("markdownSections() returned %d sections, want preamble plus two headings", len(sections))
	}
	if sections[0].Title != "Help" || sections[0].ID != "help-help" {
		t.Errorf("preamble section = %#v, want fallback Help heading", sections[0])
	}
	if sections[1].Title != "First Section" || sections[1].ID != "help-first-section" {
		t.Errorf("first markdown section = %#v", sections[1])
	}
	if strings.Contains(string(sections[1].Content), "<script>") || strings.Contains(string(sections[1].Content), "</script>") {
		t.Errorf("raw HTML was not removed from section content: %s", sections[1].Content)
	}
	if sections[2].Title != "Second Section" || sections[2].ID != "help-second-section" {
		t.Errorf("second markdown section = %#v", sections[2])
	}
}

// TestTemplateFuncMap_Humanize covers the humanize template func used by
// privacy.tmpl's "Data Storage & Third-Party Sharing" section (AI.md PART 16
// "/server/privacy") to turn a SharingCondition.Condition value into a
// human-readable label.
func TestTemplateFuncMap_Humanize(t *testing.T) {
	fn, ok := templateFuncMap("stamp")["humanize"].(func(string) string)
	if !ok {
		t.Fatal("humanize not registered or has unexpected signature")
	}
	tests := map[string]string{
		"user_initiated": "User Initiated",
		"analytics":      "Analytics",
		"":               "",
	}
	for in, want := range tests {
		if got := fn(in); got != want {
			t.Errorf("humanize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestToastScriptHonorsConfiguredZeroDurations(t *testing.T) {
	content, err := staticFS.ReadFile("static/js/app.js")
	if err != nil {
		t.Fatalf("read embedded app.js: %v", err)
	}
	script := string(content)
	for _, required := range []string{
		"container.dataset.toastDuration === undefined ? 3 : container.dataset.toastDuration",
		"container.dataset.toastWarningDuration === undefined ? 5 : container.dataset.toastWarningDuration",
		"configuredSeconds <= 0",
	} {
		if !strings.Contains(script, required) {
			t.Errorf("toast script does not preserve zero-valued configuration; missing %q", required)
		}
	}
	for _, forbidden := range []string{"dataset.toastDuration || 3", "dataset.toastWarningDuration || 5"} {
		if strings.Contains(script, forbidden) {
			t.Errorf("toast script treats configured zero as absent: %q", forbidden)
		}
	}
}

// TestInitTemplates_Parses guards the embedded template set against a parse
// error (an unregistered func, a malformed action) that would otherwise only
// surface at first render in production.
func TestInitTemplates_Parses(t *testing.T) {
	if err := InitTemplates(); err != nil {
		t.Fatalf("InitTemplates() error = %v", err)
	}
}

func TestCopyButtonsUseDedicatedJavaScriptHook(t *testing.T) {
	buttonPattern := regexp.MustCompile(`<button\b[^>]*\bclass="[^"]*\bcopy-btn\b[^"]*"[^>]*>`)
	buttonCount := 0
	err := fs.WalkDir(templateFS, "template", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".tmpl") {
			return nil
		}
		content, err := templateFS.ReadFile(path)
		if err != nil {
			return err
		}
		for _, button := range buttonPattern.FindAll(content, -1) {
			buttonCount++
			if !strings.Contains(string(button), "data-js-copy") {
				t.Errorf("%s has a copy button without data-js-copy", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk embedded templates: %v", err)
	}
	if buttonCount == 0 {
		t.Fatal("no copy buttons found in embedded templates")
	}

	script, err := staticFS.ReadFile("static/js/app.js")
	if err != nil {
		t.Fatalf("read embedded app.js: %v", err)
	}
	for _, hook := range []string{
		"document.querySelectorAll('[data-js-copy]')",
		"e.target.closest('[data-js-copy]')",
	} {
		if !strings.Contains(string(script), hook) {
			t.Errorf("copy handler does not use dedicated selector %q", hook)
		}
	}
}

func TestRequiredServerPageContracts(t *testing.T) {
	tests := []struct {
		name string
		file string
		need []string
	}{
		{
			name: "homepage command blocks and attribution",
			file: "template/index.tmpl",
			need: []string{
				`<td class="long-string">{{ $.IP }}</td>`,
				`<li class="hub-item">
            {{if .URL}}
            <a class="hub-link" id="homepage-item-{{$section.ID}}-{{.ID}}" href="{{.URLText}}">
              <span class="hub-title">{{.Label}}</span>
              {{if .Description}}<span class="hub-desc">{{.Description}}</span>{{end}}
            </a>
            {{else}}
            <div class="hub-link" id="homepage-item-{{$section.ID}}-{{.ID}}">
              <span class="hub-title">{{.Label}}</span>
              {{if .Description}}<span class="hub-desc">{{.Description}}</span>{{end}}
            </div>
            {{end}}
          </li>`,
				`<pre class="code-content" tabindex="0"><code id="command">{{$.Command}}</code></pre>`,
				`<template data-js-widget-json>{{$.JSON}}</template>`,
				`id="homepage-action-{{.ID}}" href="{{.URL}}"`,
			},
		},
		{
			name: "privacy contact",
			file: "template/page/privacy.tmpl",
			need: []string{`href="{{path "/server/security"}}"`},
		},
		{
			name: "configured help content and registered pages",
			file: "template/page/help.tmpl",
			need: []string{
				`class="page-lead"`, `range markdownSections .Content`, `aria-labelledby="{{.ID}}"`,
				`range .HelpPages`, `href="{{.Path}}"`, `class="hub-desc"`,
				`href="{{path "/server/docs/swagger"}}"`, `href="{{path "/server/docs/graphql"}}"`,
				`id="tor-access"`, `id="i2p-access"`,
			},
		},
		{
			name: "MCP anchors and endpoint controls",
			file: "template/page/help_mcp.tmpl",
			need: []string{
				`id="overview"`, `id="endpoint"`, `id="authentication"`, `id="connect"`,
				`id="tools"`, `id="limits"`, `id="troubleshooting"`,
				`class="copy-value"`, `class="copy-btn"`,
				`Mcp-Method: tools/list`, `io.modelcontextprotocol/protocolVersion`,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			content, err := templateFS.ReadFile(tt.file)
			if err != nil {
				t.Fatalf("read embedded template: %v", err)
			}
			for _, token := range tt.need {
				if !strings.Contains(string(content), token) {
					t.Errorf("%s is missing required markup %q", tt.file, token)
				}
			}
		})
	}
	homepage, err := templateFS.ReadFile("template/index.tmpl")
	if err != nil {
		t.Fatalf("read homepage template: %v", err)
	}
	if strings.Contains(string(homepage), "This site is hosted by") {
		t.Error("homepage must not contain the hosted-by attribution card")
	}
	if strings.Contains(string(homepage), "<p><code>curl -q -LSsf") {
		t.Error("homepage curl commands must use the shared code-block component")
	}
	for _, required := range []string{
		`<header class="page-header page-header--hero text-center stack">`,
		`<div class="stack" id="homepage-section-{{$section.ID}}">`,
		`<section class="stack" id="homepage-section-{{$section.ID}}"`,
		`class="hub-list grid"`,
		`id="homepage-item-{{$section.ID}}-{{.ID}}"`,
		`{{range $section.Commands}}`,
		`class="code-block"`,
		`id="homepage-command-{{$section.ID}}-{{.ID}}"`,
	} {
		if !strings.Contains(string(homepage), required) {
			t.Errorf("homepage is missing the shared catalog markup %q", required)
		}
	}
	if strings.Contains(string(homepage), `class="section-card`) {
		t.Error("homepage tool component must not be wrapped in a section card")
	}
	if strings.Contains(string(homepage), `<h3`) || strings.Contains(string(homepage), `id="home-map-heading"`) {
		t.Error("homepage tool component must not add headings around result blocks")
	}
	for _, required := range []string{
		`{{ if $.CoordinatesAvailable }}`,
		`data-map-status="loading"`,
		`data-js-map-tile`,
	} {
		if !strings.Contains(string(homepage), required) {
			t.Errorf("homepage map/location template is missing %q", required)
		}
	}
	if got := strings.Count(string(homepage), ".CoordinatesAvailable"); got < 2 {
		t.Errorf("homepage should use coordinate availability for both lookup fields and the map; got %d checks", got)
	}
	appJS, err := staticFS.ReadFile("static/js/app.js")
	if err != nil {
		t.Fatalf("read embedded app.js: %v", err)
	}
	for _, required := range []string{
		"function appURL(path)",
		"async function fetchWithTimeout(input, init)",
		"window.setTimeout(function() { controller.abort(); }, 30000)",
		"fetch(input, { ...init, signal: controller.signal })",
		"await response.clone().arrayBuffer();",
		"document.title = strings.title;",
		"heading.textContent = strings.heading;",
		"message.textContent = strings.message;",
		"document.querySelector('#main-content')",
		"main.replaceChildren()",
		"main.appendChild(content)",
		"await removeServiceWorkers();",
		"return registration.scope === scopeURL;",
		"return name.startsWith('ipgaze-');",
	} {
		if !strings.Contains(string(appJS), required) {
			t.Errorf("browser asset behavior is missing %q", required)
		}
	}
	pwaJS, err := staticFS.ReadFile("static/js/components/pwa.js")
	if err != nil {
		t.Fatalf("read embedded PWA JavaScript: %v", err)
	}
	for _, required := range []string{
		"document.addEventListener('app:fetch-response'",
		"response.headers.get('X-Build')",
		"form[data-build-dirty=\"true\"]",
		"showBuildUpdateNotification()",
		"title: offlineRoot.dataset.offlineTitle",
		"heading: offlineRoot.dataset.offlineTitle",
		"message: offlineRoot.dataset.offlineMessage",
		"var offlineStringsCache = 'ipgaze-offline-strings-' + (APP_BUILD_STAMP || 'current');",
		"if (navigator.onLine === false) { showOfflineIndicator(); }",
		"storeOfflineStrings();",
		"caches.open(offlineStringsCache)",
		"cache.put(appURL('/offline-strings.json'",
		"navigator.serviceWorker.register(appURL('/sw.js')",
		"function syncBannerDockReservation(dock)",
		"dock.children.length > 0",
	} {
		if !strings.Contains(string(pwaJS), required) {
			t.Errorf("PWA asset behavior is missing %q", required)
		}
	}
	if got := nonCommentLines(string(appJS)); got > 600 {
		t.Errorf("shared app.js has %d non-blank non-comment lines, above 600", got)
	}
	if got := nonCommentLines(string(pwaJS)); got > 300 {
		t.Errorf("scoped pwa.js has %d non-blank non-comment lines, above 300", got)
	}
	scriptsPartial, err := templateFS.ReadFile("template/partial/scripts.tmpl")
	if err != nil {
		t.Fatalf("read shared scripts partial: %v", err)
	}
	if !strings.Contains(string(scriptsPartial), `{{template "component/pwa" .}}`) {
		t.Error("shared scripts partial does not request the PWA component script")
	}
	pwaTemplate, err := templateFS.ReadFile("template/component/pwa.tmpl")
	if err != nil {
		t.Fatalf("read PWA component template: %v", err)
	}
	if !strings.Contains(string(pwaTemplate), `src="{{ asset "/static/js/components/pwa.js" }}" defer`) {
		t.Error("PWA component must request its cache-busted external scoped script")
	}
	baseTemplate, err := templateFS.ReadFile("template/layout/base.tmpl")
	if err != nil {
		t.Fatalf("read shared base template: %v", err)
	}
	if !strings.Contains(string(baseTemplate), `if .ReserveBannerSpace`) ||
		!strings.Contains(string(baseTemplate), `class="banner-dock{{if .ReserveBannerSpace}} has-banner-dock`) {
		t.Error("base template must reserve space when it renders the consent banner in the dock")
	}
	docsJS, err := staticFS.ReadFile("static/js/docs-graphql.js")
	if err != nil {
		t.Fatalf("read embedded GraphiQL JavaScript: %v", err)
	}
	if !strings.Contains(string(docsJS), "return fetchWithTimeout(endpoint, {") {
		t.Error("GraphiQL fetch does not use the shared timeout/build-response handler")
	}
	homeJS, err := staticFS.ReadFile("static/js/pages/home.js")
	if err != nil {
		t.Fatalf("read embedded homepage JavaScript: %v", err)
	}
	for _, required := range []string{
		"function mountHomepageWidget()",
		"function mountHomepageMapFallback()",
		"tile.addEventListener('error', setUnavailable",
		"tile.hidden = true",
	} {
		if !strings.Contains(string(homeJS), required) {
			t.Errorf("homepage JavaScript is missing scoped behavior %q", required)
		}
	}
	healthTemplate, err := templateFS.ReadFile("template/page/healthz.tmpl")
	if err != nil {
		t.Fatalf("read health page template: %v", err)
	}
	if !strings.Contains(string(appJS), "function initHealthRefresh()") || !strings.Contains(string(appJS), "prefers-reduced-motion: reduce") {
		t.Error("shared app JavaScript is missing the accessible health refresh enhancement")
	}
	for _, required := range []string{"id=\"countdown\"", "id=\"healthz-refresh-toggle\"", "data-pause-label=", "data-resume-label="} {
		if !strings.Contains(string(healthTemplate), required) {
			t.Errorf("health page template is missing refresh control %q", required)
		}
	}
	if strings.Contains(string(appJS), "document.body.replaceWith(body)") {
		t.Error("boot recovery must preserve the shared page chrome")
	}
	if !strings.Contains(string(homepage), `href="https://db-ip.com/"`) {
		t.Error("homepage must show the DB-IP attribution required by AI.md PART 19")
	}
	mcpGuide, err := templateFS.ReadFile("template/page/help_mcp.tmpl")
	if err != nil {
		t.Fatalf("read MCP help template: %v", err)
	}
	if strings.Contains(string(mcpGuide), "initialize") {
		t.Error("MCP help template must not demonstrate an initialize handshake")
	}
}

func TestHomepageHeroAndStatsUseCatalogComponents(t *testing.T) {
	homepage, err := templateFS.ReadFile("template/index.tmpl")
	if err != nil {
		t.Fatalf("read homepage template: %v", err)
	}
	for _, required := range []string{
		`<header class="page-header page-header--hero text-center stack">`,
		`class="cluster homepage-current-ip"`,
		`class="copy-value homepage-current-ip-value" id="ip-address"`,
		`class="grid homepage-lookup-grid"`,
		`class="search-form" id="widgetLookupForm" role="search" aria-label=`,
		`<dl class="stats-grid grid text-center">`,
		`<div class="stat"><dt class="stat-label">{{.Label}}</dt><dd class="stat-value">{{.Value}}</dd></div>`,
	} {
		if !strings.Contains(string(homepage), required) {
			t.Errorf("homepage is missing catalog component markup %q", required)
		}
	}
	if strings.Contains(string(homepage), `search-form--lead`) {
		t.Error("homepage must not render a redundant lead search")
	}

	components, err := staticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatalf("read shared component stylesheet: %v", err)
	}
	for _, required := range []string{
		`.page-header--hero {`,
		`.page-header--hero .page-title {`,
		`.stat {`,
		`.stat-label {`,
		`.stats-grid .stat-value {`,
	} {
		if !strings.Contains(string(components), required) {
			t.Errorf("shared component stylesheet is missing rule %q", required)
		}
	}
}

func TestPublicChromeTemplateOrder(t *testing.T) {
	header, err := templateFS.ReadFile("template/partial/public/header.tmpl")
	if err != nil {
		t.Fatalf("read public header template: %v", err)
	}
	headerText := string(header)
	headerParts := []string{`class="site-brand"`, `<nav id="navigation" class="nav-links"`, `class="site-header-actions"`}
	last := -1
	for _, part := range headerParts {
		at := strings.Index(headerText, part)
		if at < 0 || at <= last {
			t.Errorf("public header must place %q after the preceding header zone", part)
		}
		last = at
	}

	footer, err := templateFS.ReadFile("template/partial/public/footer.tmpl")
	if err != nil {
		t.Fatalf("read public footer template: %v", err)
	}
	footerText := string(footer)
	applicationFooter := strings.Index(footerText, `<footer class="site-footer"`)
	customFooter := strings.Index(footerText, `{{with operatorHTML "footer"}}`)
	if customFooter < applicationFooter || applicationFooter < 0 {
		t.Error("custom footer content must render inside the application footer")
	}
	footerParts := []string{`class="footer-onion"`, `class="footer-i2p"`, `href="{{path "/server/about"}}"`, `href="{{path "/server/preferences#language"}}" lang="{{.Lang}}"`, `{{.RepoURL}}`, `common.made_with`, `<span>{{.Version}}</span>`, `common.last_updated`}
	last = -1
	for _, part := range footerParts {
		at := strings.Index(footerText, part)
		if at < 0 || at <= last {
			t.Errorf("public footer must place %q after the preceding footer row", part)
		}
		last = at
	}
	if strings.Contains(footerText, `<br`) {
		t.Error("public footer rows must use paragraph spacing, not br spacers")
	}
	if strings.Contains(footerText, `class="nav-link" href="{{path "/server/about"}}`) {
		t.Error("footer page links must stay inline instead of inheriting the flex navigation layout")
	}
	if strings.Contains(footerText, `class="nav-link"`) {
		t.Error("footer overlay access links must stay inline instead of inheriting the flex navigation layout")
	}
	if got := strings.Count(footerText, `data-copied-label="{{t .Lang "common.copied"}}"`); got != 2 {
		t.Errorf("public footer has %d localized copy feedback labels, want 2", got)
	}
	componentStyles, err := staticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatalf("read component styles: %v", err)
	}
	if !strings.Contains(string(componentStyles), ".site-header {\n  display: flex;\n  box-sizing: border-box;\n  max-width: 100%;\n  flex-wrap: nowrap;\n  align-items: center;") {
		t.Error("site header must stay on one row at every viewport")
	}
	if !strings.Contains(string(componentStyles), ".site-header-actions {\n  display: flex;\n  flex-wrap: nowrap;\n  align-items: center;") {
		t.Error("site header actions must stay on one row at every viewport")
	}
	if !strings.Contains(string(componentStyles), ".site-footer p {\n  margin-block: var(--space-1);\n}") {
		t.Error("public footer rows must use the compact spacing required by AI.md")
	}
	if !strings.Contains(string(componentStyles), ".footer-onion,\n.footer-i2p {\n  display: flex;\n  flex-wrap: nowrap;\n  align-items: center;\n  justify-content: center;") {
		t.Error("overlay addresses and their icons must stay grouped in one centered footer row")
	}
	if !strings.Contains(string(componentStyles), ".footer-onion .onion-address,\n.footer-i2p .i2p-address {\n  flex: 0 1 auto;\n  min-width: 0;\n}") {
		t.Error("footer overlay addresses must shrink into their scroll boxes on narrow screens")
	}
}

// TestTemplateFuncMap_NextTheme covers the nextTheme func the theme toggle
// form uses to compute its POST target (AI.md PART 16 "Theme Cycle Logic").
func TestTemplateFuncMap_NextTheme(t *testing.T) {
	fn, ok := templateFuncMap("stamp")["nextTheme"].(func(string) string)
	if !ok {
		t.Fatal("nextTheme not registered or has unexpected signature")
	}
	tests := map[string]string{
		"dark":  "light",
		"light": "auto",
		"auto":  "dark",
		"":      "dark",
	}
	for in, want := range tests {
		if got := fn(in); got != want {
			t.Errorf("nextTheme(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTemplateFuncMap_ShellQuote(t *testing.T) {
	fn, ok := templateFuncMap("stamp")["shellQuote"].(func(string) string)
	if !ok {
		t.Fatal("shellQuote not registered or has unexpected signature")
	}
	input := "https://ifcfg.us/'$(touch /tmp/ipgaze-shell-quote-test)"
	want := `'https://ifcfg.us/'\''$(touch /tmp/ipgaze-shell-quote-test)'`
	if got := fn(input); got != want {
		t.Errorf("shellQuote(%q) = %q, want %q", input, got, want)
	}
}
