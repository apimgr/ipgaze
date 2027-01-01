package server

import (
	"bytes"
	"encoding/json"
	htmltemplate "html/template"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/security"
	"github.com/apimgr/ipgaze/src/server/handler"
	"github.com/apimgr/ipgaze/src/server/model"
	"github.com/go-chi/chi/v5"
)

// imgTagPattern matches a complete image tag so each one can be checked for
// an alt attribute, as required by AI.md PART 30.
var imgTagPattern = regexp.MustCompile(`(?is)<img\b[^>]*>`)

// accessibilityMarkers are the WCAG 2.1 AA structural requirements from
// AI.md PART 30 that every rendered page must carry: both skip links as the
// first focusable elements, and the banner/navigation/main/contentinfo
// landmark set.
var accessibilityMarkers = []struct {
	name    string
	snippet string
}{
	{"skip link to main content", `href="#main-content" class="skip-link"`},
	{"skip link to navigation", `href="#navigation" class="skip-link"`},
	{"banner landmark", `role="banner"`},
	{"navigation landmark", `role="navigation"`},
	{"navigation skip target", `id="navigation"`},
	{"main landmark", `role="main"`},
	{"main skip target", `id="main-content"`},
	{"contentinfo landmark", `role="contentinfo"`},
}

// assertAccessibleDocument checks one rendered HTML document against the
// PART 30 requirements: language and direction attributes, skip links,
// landmarks and image alt text.
func assertAccessibleDocument(t *testing.T, page, body string) {
	t.Helper()

	if !strings.Contains(body, `lang="en"`) {
		t.Errorf("%s: missing lang attribute on the html element", page)
	}
	if !strings.Contains(body, `dir="ltr"`) {
		t.Errorf("%s: missing dir attribute on the html element", page)
	}

	for _, marker := range accessibilityMarkers {
		if !strings.Contains(body, marker.snippet) {
			t.Errorf("%s: missing %s [%s]", page, marker.name, marker.snippet)
		}
	}
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Errorf("%s: parse accessible document: %v", page, err)
	} else if main := findElementByID(doc, "main-content"); main != nil && elementAttribute(main, "tabindex") != "-1" {
		t.Errorf("%s: main content must be programmatically focusable for page-load focus", page)
	}

	// The skip links must precede the navigation they skip past, otherwise
	// they are not the first focusable elements in the document.
	firstSkip := strings.Index(body, `class="skip-link"`)
	navStart := strings.Index(body, `id="navigation"`)
	if firstSkip < 0 || navStart < 0 || firstSkip > navStart {
		t.Errorf("%s: skip links must appear before the navigation landmark", page)
	}

	for _, tag := range imgTagPattern.FindAllString(body, -1) {
		if !strings.Contains(tag, "alt=") {
			t.Errorf("%s: image without alt text: %s", page, tag)
		}
	}
}

func assertLayoutStructure(t *testing.T, page, source string) {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(source))
	if err != nil {
		t.Fatalf("parse %s: %v", page, err)
	}
	var body *html.Node
	for node := doc.FirstChild; node != nil; node = node.NextSibling {
		if found := findElement(node, "body"); found != nil {
			body = found
			break
		}
	}
	if body == nil {
		t.Fatalf("%s: body element not found", page)
	}

	elements := directElementChildren(body)
	h1Count, cardCount := 0, 0
	if len(elements) < 7 {
		t.Errorf("%s: body has %d direct elements, want the shared page shell", page, len(elements))
	} else {
		if len(elements) < 2 || elements[0].Data != "a" || !hasClass(elements[0], "skip-link") || elements[1].Data != "a" || !hasClass(elements[1], "skip-link") {
			t.Errorf("%s: skip links must be the first body elements", page)
		}
		index := 2
		for index < len(elements) && hasClass(elements[index], "site-banner") {
			index++
		}
		if index >= len(elements) || !hasClass(elements[index], "banner-dock") {
			t.Errorf("%s: announcement must be followed by the always-present banner dock", page)
		} else {
			index++
		}
		for _, class := range []string{"site-header", "site-main", "site-footer", "toast-container"} {
			if index >= len(elements) {
				t.Errorf("%s: missing body child for %s", page, class)
				break
			}
			el := elements[index]
			matches := hasClass(el, class)
			if class == "site-main" {
				matches = el.Data == "main" && elementAttribute(el, "id") == "main-content"
				matches = matches && hasClass(el, "site-main")
			}
			if !matches {
				t.Errorf("%s: body child %d must be %s, got <%s>", page, index, class, el.Data)
			}
			index++
		}
		for index < len(elements) && elements[index].Data != "script" {
			switch elements[index].Data {
			case "dialog":
			case "noscript":
				for later := index + 1; later < len(elements); later++ {
					if elements[later].Data != "script" {
						t.Errorf("%s: tracking fallback must be the last non-script body element", page)
						break
					}
				}
			default:
				t.Errorf("%s: only dialogs and the final tracking fallback may follow the toast region before scripts", page)
			}
			index++
		}
		if index == len(elements) {
			t.Errorf("%s: scripts must follow the toast region and dialogs", page)
		} else {
			for index < len(elements) {
				if elements[index].Data != "script" {
					t.Errorf("%s: script elements must be the final body children", page)
					break
				}
				index++
			}
		}
	}
	if findElementByID(doc, "nav-toggle") != nil || findElementByID(doc, "nav-panel") != nil || findElementByClass(doc, "nav-overlay") != nil {
		t.Errorf("%s: one-link navigation must not render a drawer", page)
	}
	countLayoutHeadings(body, &h1Count, &cardCount, t, page)
	if h1Count != 1 {
		t.Errorf("%s: rendered %d h1 headings, want exactly one", page, h1Count)
	}
	if cardCount == 0 && page != "500 fallback" {
		t.Errorf("%s: rendered no section cards", page)
	}
}

func assertPageConformance(t *testing.T, page, source string) {
	t.Helper()
	server := testServer()
	server.Handler()
	assertPageConformanceWithServer(t, page, source, server)
}

func assertPageConformanceWithServer(t *testing.T, page, source string, server *Server) {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(source))
	if err != nil {
		t.Fatalf("parse %s: %v", page, err)
	}
	counts := map[string]int{"main": 0, "h1": 0}
	previousHeadingLevel := 0
	var walk func(*html.Node, *html.Node)
	walk = func(node, parent *html.Node) {
		if node.Type == html.ElementNode {
			counts[node.Data]++
			if len(node.Data) == 2 && node.Data[0] == 'h' && node.Data[1] >= '1' && node.Data[1] <= '6' {
				level := int(node.Data[1] - '0')
				if previousHeadingLevel > 0 && level > previousHeadingLevel+1 {
					t.Errorf("%s: heading level jumps from h%d to h%d", page, previousHeadingLevel, level)
				}
				previousHeadingLevel = level
			}
			if node.Data == "style" {
				t.Errorf("%s: inline style element is forbidden", page)
			}
			if node.Data == "script" && elementAttribute(node, "type") != "application/ld+json" && strings.TrimSpace(nodeText(node)) != "" {
				t.Errorf("%s: executable inline script body is forbidden", page)
			}
			for _, attr := range node.Attr {
				name := strings.ToLower(attr.Key)
				if name == "style" {
					t.Errorf("%s: inline style attribute is forbidden", page)
				}
				if strings.HasPrefix(name, "on") {
					t.Errorf("%s: inline event attribute %q is forbidden", page, name)
				}
			}
			if node.Data == "img" && !hasAttribute(node, "alt") {
				t.Errorf("%s: image is missing alt text", page)
			}
			if node.Data == "form" && strings.EqualFold(elementAttribute(node, "method"), "post") && findNamedInput(node, "csrf_token") == nil {
				t.Errorf("%s: POST form %q is missing csrf_token", page, elementAttribute(node, "action"))
			}
			if isSubmitControl(node) {
				form := associatedForm(doc, node)
				if form != nil && !strings.EqualFold(elementAttribute(form, "method"), "dialog") && elementAttribute(node, "data-loading-text") == "" {
					t.Errorf("%s: submit control for %q is missing data-loading-text", page, elementAttribute(form, "action"))
				}
			}
			if node.Data == "table" {
				if findElement(node, "thead") == nil {
					t.Errorf("%s: table is missing a thead", page)
				}
				if !hasClass(node, "data-table") {
					t.Errorf("%s: table is missing the data-table class", page)
				}
				if !hasAncestorClass(parent, "table-wrapper") {
					t.Errorf("%s: table is outside .table-wrapper", page)
				}
				if thead := findElement(node, "thead"); thead != nil {
					assertColumnHeaderScopes(t, page, thead)
				}
			}
			if page != "index.tmpl" && node.Data == "h1" && !hasClass(node, "page-title") {
				t.Errorf("%s: h1 is missing the page-title class", page)
			}
			if isFormControl(node) && elementAttribute(node, "type") != "hidden" && !hasAssociatedLabel(doc, node) {
				t.Errorf("%s: form control %q has no associated label", page, elementAttribute(node, "id"))
			}
			if isFormControl(node) && elementAttribute(node, "type") != "hidden" && hasAttribute(node, "required") && elementAttribute(node, "aria-required") != "true" {
				t.Errorf("%s: required form control %q is missing aria-required=true", page, elementAttribute(node, "id"))
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child, node)
		}
	}
	walk(doc, nil)
	assertInternalLinksResolve(t, page, doc, server)
	if counts["main"] != 1 {
		t.Errorf("%s: rendered %d main elements, want exactly one", page, counts["main"])
	}
	if counts["h1"] != 1 {
		t.Errorf("%s: rendered %d h1 elements, want exactly one", page, counts["h1"])
	}
	body := findElement(doc, "body")
	if body == nil {
		t.Errorf("%s: body element not found", page)
	} else if len(body.Attr) > 1 || (len(body.Attr) == 1 && body.Attr[0].Key != "class") {
		t.Errorf("%s: body must have only its page class attribute", page)
	} else if len(body.Attr) == 1 {
		classes := strings.Fields(elementAttribute(body, "class"))
		if len(classes) > 1 || (len(classes) == 1 && !strings.HasPrefix(classes[0], "page-")) {
			t.Errorf("%s: body class must contain at most one page hook", page)
		}
	}
	toastRegion := findElementByID(doc, "toast-container")
	if toastRegion == nil {
		t.Errorf("%s: toast region is missing", page)
	} else {
		for _, name := range []string{"data-toast-position", "data-toast-duration", "data-toast-warning-duration"} {
			if !hasAttribute(toastRegion, name) {
				t.Errorf("%s: toast region is missing %s", page, name)
			}
		}
	}
	firstElements := directElementChildren(body)
	if len(firstElements) < 2 || firstElements[0].Data != "a" || !hasClass(firstElements[0], "skip-link") || firstElements[1].Data != "a" || !hasClass(firstElements[1], "skip-link") {
		t.Errorf("%s: the two skip links must be the first body elements", page)
	}
	assertHeaderConformance(t, page, doc)
}

func assertInternalLinksResolve(t *testing.T, page string, doc *html.Node, server *Server) {
	t.Helper()
	basePath := "/"
	if strings.HasPrefix(page, "/") {
		basePath = page
	} else {
		basePath = map[string]string{
			"index.tmpl":                  "/",
			"about.tmpl":                  "/server/about",
			"debug_components.tmpl":       "/debug/components",
			"terms.tmpl":                  "/server/terms",
			"help.tmpl":                   "/server/help",
			"help_mcp.tmpl":               "/server/help/mcp",
			"contact.tmpl":                "/server/contact",
			"privacy.tmpl":                "/server/privacy",
			"dpo.tmpl":                    "/server/dpo",
			"security.tmpl":               "/server/security",
			"security_policy.tmpl":        "/server/security/policy",
			"security_thanks.tmpl":        "/server/security/thanks",
			"security_report_status.tmpl": "/server/security/report/test",
			"preferences.tmpl":            "/server/preferences",
			"preferences_sync.tmpl":       "/server/preferences/sync",
			"preferences_tokens.tmpl":     "/server/preferences/tokens",
			"healthz.tmpl":                "/server/healthz",
			"swagger.tmpl":                "/server/docs/swagger",
			"graphql.tmpl":                "/server/docs/graphql",
			"404 page":                    "/page-that-does-not-exist",
			"healthz fallback":            "/server/healthz",
			"shared submission banners":   "/server/about",
			"recaptcha contact page":      "/server/contact",
			"hcaptcha contact page":       "/server/contact",
		}[page]
		if basePath == "" {
			basePath = "/"
		}
	}
	prefix := ""
	if serverPath := strings.Index(basePath, "/server/"); serverPath >= 0 {
		prefix = basePath[:serverPath]
	} else if basePath != "/" {
		prefix = strings.TrimSuffix(basePath, "/")
	}
	origin := "http://ipgaze.invalid"
	var findCanonical func(*html.Node)
	findCanonical = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "link" && strings.EqualFold(elementAttribute(node, "rel"), "canonical") {
			if canonical, parseErr := url.Parse(elementAttribute(node, "href")); parseErr == nil && canonical.Scheme != "" && canonical.Host != "" {
				origin = canonical.Scheme + "://" + canonical.Host
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			findCanonical(child)
		}
	}
	findCanonical(doc)
	base, err := url.Parse(origin + basePath)
	if err != nil {
		t.Fatalf("parse %s base URL: %v", page, err)
	}
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "a" {
			href := strings.TrimSpace(elementAttribute(node, "href"))
			if href != "" {
				parsed, parseErr := url.Parse(href)
				if parseErr != nil {
					t.Errorf("%s: invalid link %q: %v", page, href, parseErr)
				} else if parsed.Scheme != "" && parsed.Scheme != "http" && parsed.Scheme != "https" {
					return
				} else if parsed.Host != "" && !strings.EqualFold(parsed.Host, base.Host) {
					return
				} else if parsed.Path == "" && parsed.Host == "" {
					if parsed.Fragment != "" && !documentHasID(doc, parsed.Fragment) {
						t.Errorf("%s: fragment link %q does not target an element in this page", page, href)
					}
					return
				} else {
					target := base.ResolveReference(parsed)
					routePath := target.Path
					if prefix != "" && (routePath == prefix || strings.HasPrefix(routePath, prefix+"/")) {
						routePath = strings.TrimPrefix(routePath, prefix)
						if routePath == "" {
							routePath = "/"
						}
					}
					ctx := chi.NewRouteContext()
					if !server.router.Match(ctx, http.MethodGet, routePath) {
						t.Errorf("%s: internal link %q does not resolve to a GET route", page, href)
					} else if target.Fragment != "" {
						targetDoc := doc
						baseRoutePath := base.Path
						if prefix != "" && (baseRoutePath == prefix || strings.HasPrefix(baseRoutePath, prefix+"/")) {
							baseRoutePath = strings.TrimPrefix(baseRoutePath, prefix)
							if baseRoutePath == "" {
								baseRoutePath = "/"
							}
						}
						if routePath != baseRoutePath {
							requestURL := (&url.URL{Path: routePath, RawQuery: target.RawQuery}).RequestURI()
							request := httptest.NewRequest(http.MethodGet, requestURL, nil)
							request.Header.Set("Accept", "text/html")
							response := httptest.NewRecorder()
							server.router.ServeHTTP(response, request)
							if response.Code >= http.StatusOK && response.Code < http.StatusMultipleChoices {
								parsedDoc, parseErr := html.Parse(strings.NewReader(response.Body.String()))
								if parseErr != nil {
									t.Errorf("%s: parse fragment target for %q: %v", page, href, parseErr)
								} else {
									targetDoc = parsedDoc
								}
							} else {
								t.Errorf("%s: fragment link %q returned status %d", page, href, response.Code)
							}
						}
						if findElementByID(targetDoc, target.Fragment) == nil {
							t.Errorf("%s: internal link %q targets missing fragment %q", page, href, target.Fragment)
						}
					}
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
}

func documentHasID(doc *html.Node, id string) bool {
	found := false
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.ElementNode && elementAttribute(node, "id") == id {
			found = true
			return
		}
		for child := node.FirstChild; child != nil && !found; child = child.NextSibling {
			visit(child)
		}
	}
	visit(doc)
	return found
}

func assertCredentialCopySafety(t *testing.T, page, source, credential string) {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(source))
	if err != nil {
		t.Fatalf("parse %s credential copy controls: %v", page, err)
	}
	copyValues := 0
	copyButtons := 0
	pairedButtons := 0
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode {
			for _, attr := range node.Attr {
				if strings.Contains(attr.Val, credential) {
					t.Errorf("%s: credential is exposed in %s attribute", page, attr.Key)
				}
			}
			if hasClass(node, "copy-value") && strings.TrimSpace(nodeText(node)) == credential {
				copyValues++
			}
			if hasClass(node, "copy-btn") {
				copyButtons++
				if hasAttribute(node, "data-copy") {
					t.Errorf("%s: credential copy button must read visible text instead of data-copy", page)
				}
				previous := node.PrevSibling
				for previous != nil && previous.Type != html.ElementNode {
					previous = previous.PrevSibling
				}
				if previous != nil && strings.Contains(nodeText(previous), credential) {
					pairedButtons++
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	if copyValues != 1 {
		t.Errorf("%s: rendered %d visible copies of the credential, want one", page, copyValues)
	}
	if copyButtons != 1 || pairedButtons != 1 {
		t.Errorf("%s: credential has %d copy buttons and %d adjacent visible-value pairs, want one each", page, copyButtons, pairedButtons)
	}
}

func assertColumnHeaderScopes(t *testing.T, page string, thead *html.Node) {
	t.Helper()
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "th" && elementAttribute(node, "scope") != "col" {
			t.Errorf("%s: table column header is missing scope=\"col\"", page)
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(thead)
}

func assertHeaderConformance(t *testing.T, page string, doc *html.Node) {
	t.Helper()
	var banner *html.Node
	var findBanner func(*html.Node)
	findBanner = func(node *html.Node) {
		if banner != nil {
			return
		}
		if node.Type == html.ElementNode && node.Data == "header" && elementAttribute(node, "role") == "banner" {
			banner = node
			return
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			findBanner(child)
		}
	}
	findBanner(doc)
	if banner == nil {
		t.Errorf("%s: site banner header is missing", page)
		return
	}
	children := directElementChildren(banner)
	if len(children) < 3 || len(children) > 4 {
		t.Errorf("%s: header has %d top-level elements, want brand, nav, actions, and optional branding fragment", page, len(children))
		return
	}
	if children[0].Data != "a" || !hasClass(children[0], "site-brand") || elementAttribute(children[0], "href") != "/" {
		t.Errorf("%s: header must begin with the project brand link", page)
	}
	if children[1].Data != "nav" || !hasClass(children[1], "nav-links") || elementAttribute(children[1], "id") != "navigation" {
		t.Errorf("%s: brand must be followed by nav.nav-links", page)
	}
	if children[2].Data != "div" || !hasClass(children[2], "site-header-actions") {
		t.Errorf("%s: nav links must be followed by .site-header-actions", page)
	} else {
		actions := directElementChildren(children[2])
		wantActions := 2
		preferencesPage := page == "/server/preferences" || page == "preferences.tmpl"
		if preferencesPage {
			wantActions = 1
		}
		if len(actions) != wantActions || actions[0].Data != "a" || !preferencesPage && (actions[1].Data != "form" || !hasClass(actions[1], "theme-toggle-form")) {
			t.Errorf("%s: header actions do not match the preferences route rule", page)
		}
	}
	if len(children) == 4 && !hasClass(children[3], "operator-header-fragment") {
		t.Errorf("%s: operator header content must be last", page)
	}
	for _, child := range directElementChildren(children[1]) {
		if child.Data != "a" {
			t.Errorf("%s: desktop navigation may contain only plain links", page)
		}
	}
}

func TestHeaderBrandingFragmentPlacement(t *testing.T) {
	render := NewPageRenderer("0.0.0-testcommit")
	page := func(data handler.PageData) string {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/server/about", nil)
		if err := render(rec, req, "about.tmpl", data); err != nil {
			t.Fatalf("render about page: %v", err)
		}
		return rec.Body.String()
	}
	plain := page(testPageData())
	data := testPageData()
	data.OperatorContentFunc = func(name string) htmltemplate.HTML {
		if name == "header" {
			return `<span class="operator-header-fragment">Operator notice</span>`
		}
		return ""
	}
	branded := page(data)
	plainDoc, err := html.Parse(strings.NewReader(plain))
	if err != nil {
		t.Fatal(err)
	}
	brandedDoc, err := html.Parse(strings.NewReader(branded))
	if err != nil {
		t.Fatal(err)
	}
	plainHeader := findRole(plainDoc, "banner")
	brandedHeader := findRole(brandedDoc, "banner")
	if plainHeader == nil || brandedHeader == nil {
		t.Fatal("rendered header is missing")
	}
	plainCore := directElementChildren(plainHeader)
	brandedCore := directElementChildren(brandedHeader)
	if len(plainCore) != 3 || len(brandedCore) != 4 || !hasClass(brandedCore[3], "operator-header-fragment") {
		t.Fatalf("header fragment was not appended as the last child: plain=%d branded=%d", len(plainCore), len(brandedCore))
	}
	for index := range plainCore {
		var plainHTML, brandedHTML bytes.Buffer
		if err := html.Render(&plainHTML, plainCore[index]); err != nil {
			t.Fatal(err)
		}
		if err := html.Render(&brandedHTML, brandedCore[index]); err != nil {
			t.Fatal(err)
		}
		if plainHTML.String() != brandedHTML.String() {
			t.Errorf("branding fragment changed header child %d", index)
		}
	}
}

func TestTextBrowserGetsServerRenderedHTMLWithoutScripts(t *testing.T) {
	render := NewPageRenderer("0.0.0-testcommit")
	req := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	req.Header.Set("User-Agent", "Lynx/2.9.0")
	rec := httptest.NewRecorder()
	if err := render(rec, req, "about.tmpl", testPageData()); err != nil {
		t.Fatalf("render about page: %v", err)
	}
	doc, err := html.Parse(strings.NewReader(rec.Body.String()))
	if err != nil {
		t.Fatalf("parse rendered page: %v", err)
	}
	var scripts, noscripts, navigationLinks int
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode {
			switch node.Data {
			case "script":
				scripts++
			case "noscript":
				noscripts++
			case "a":
				navigationLinks++
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	if scripts != 0 || noscripts != 0 {
		t.Errorf("text browser page contains %d script and %d noscript elements", scripts, noscripts)
	}
	if navigationLinks == 0 {
		t.Error("text browser page has no server-rendered navigation links")
	}
}

func TestDebugComponentsPageConformance(t *testing.T) {
	t.Setenv("DEBUG", "1")
	server := testServer()
	server.config = config.DefaultConfig()
	server.config.Server.Debug.RuntimeEndpoints = true
	server.Handler()
	data := testPageData()
	data.RequestPath = "/debug/components"
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/debug/components", nil)
	if err := NewPageRenderer("0.0.0-testcommit")(response, request, "debug_components.tmpl", data); err != nil {
		t.Fatalf("render debug component gallery: %v", err)
	}
	assertAccessibleDocument(t, "debug_components.tmpl", response.Body.String())
	if strings.Contains(response.Body.String(), `type="button" autofocus`) {
		t.Error("debug component example must not override page-load main-content focus")
	}
	assertLayoutStructure(t, "debug_components.tmpl", response.Body.String())
	assertPageConformanceWithServer(t, "/debug/components", response.Body.String(), server)
}

func TestContactCaptchaProvidersRenderNoJavaScriptFallback(t *testing.T) {
	render := NewPageRenderer("0.0.0-testcommit")
	for _, provider := range []string{"recaptcha", "hcaptcha"} {
		t.Run(provider, func(t *testing.T) {
			data := testPageData()
			data.CSRFToken = "test-csrf-token"
			data.ContactFormToken = "test-form-token"
			data.ContactForm.Type = "abuse"
			data.ContactChooser = false
			data.CaptchaProvider = provider
			data.CaptchaSiteKey = "public-site-key"
			data.CaptchaToken = "simple-challenge-id"
			data.CaptchaQuestion = "What is 2 + 3?"

			request := httptest.NewRequest(http.MethodGet, "/server/contact?type=abuse", nil)
			request.Header.Set("User-Agent", "Mozilla/5.0 (compatible browser)")
			response := httptest.NewRecorder()
			if err := render(response, request, "contact.tmpl", data); err != nil {
				t.Fatalf("render %s contact page: %v", provider, err)
			}
			body := response.Body.String()
			marker := `name="captcha_id" value="simple-challenge-id"`
			markerAt := strings.Index(body, marker)
			start := -1
			end := -1
			if markerAt >= 0 {
				start = strings.LastIndex(body[:markerAt], "<noscript>")
				if relativeEnd := strings.Index(body[markerAt:], "</noscript>"); relativeEnd >= 0 {
					end = markerAt + relativeEnd
				}
			}
			if start < 0 || end <= start {
				t.Fatal("provider CAPTCHA is missing its no-JavaScript fallback")
			}
			fallback := body[start:end]
			fallbackText := html.UnescapeString(fallback)
			for _, required := range []string{
				`name="captcha_id" value="simple-challenge-id"`,
				"What is 2 + 3?",
				`name="captcha_answer"`,
			} {
				if !strings.Contains(fallbackText, required) {
					t.Errorf("no-JavaScript fallback is missing %q: %s", required, fallback)
				}
			}
			assertPageConformance(t, provider+" contact page", body)

			textRequest := httptest.NewRequest(http.MethodGet, "/server/contact?type=abuse", nil)
			textRequest.Header.Set("User-Agent", "Lynx/2.9.0")
			textResponse := httptest.NewRecorder()
			if err := render(textResponse, textRequest, "contact.tmpl", data); err != nil {
				t.Fatalf("render %s text-browser contact page: %v", provider, err)
			}
			textBody := textResponse.Body.String()
			if strings.Contains(textBody, "<noscript>") || strings.Contains(textBody, "site-key") || strings.Contains(textBody, "captcha/api.js") {
				t.Error("text-browser fallback must not include provider widgets, keys or scripts")
			}
			textBrowser := html.UnescapeString(textBody)
			for _, required := range []string{`name="captcha_id" value="simple-challenge-id"`, "What is 2 + 3?", `name="captcha_answer"`} {
				if !strings.Contains(textBrowser, required) {
					t.Errorf("text-browser fallback is missing %q: %s", required, textBody)
				}
			}
		})
	}
}

func TestPrivacySignalNoticesRenderOnPrivacyAndPreferencesPages(t *testing.T) {
	render := NewPageRenderer("0.0.0-testcommit")
	for _, page := range []string{"privacy.tmpl", "preferences.tmpl"} {
		for _, test := range []struct {
			name   string
			notice string
		}{
			{name: "GPC", notice: "Your Global Privacy Control signal was received and honored. We will not sell or share your personal information, and non-essential cookies, personalization, and behavioral analytics are disabled."},
			{name: "DNT", notice: "Your Do Not Track signal was received and honored for this request. Non-essential cookies and behavioral analytics are disabled. This signal does not change your CCPA sale or sharing opt-out."},
		} {
			t.Run(page+"/"+test.name, func(t *testing.T) {
				data := testPageData()
				data.PrivacySignalNotice = test.notice
				data.CSRFToken = "test-csrf-token"
				data.Privacy = &config.PrivacyConfig{Data: config.DataPolicy{StoredOnServer: true}}
				var pageData any = data
				if page == "preferences.tmpl" {
					pageData = handler.PreferencesPageData{PageData: data, CancelURL: "/"}
				}
				response := httptest.NewRecorder()
				if err := render(response, httptest.NewRequest(http.MethodGet, "/server/"+strings.TrimSuffix(page, ".tmpl"), nil), page, pageData); err != nil {
					t.Fatalf("render %s privacy-signal notice: %v", page, err)
				}
				if !strings.Contains(response.Body.String(), `class="alert alert-info" role="status">`) || !strings.Contains(response.Body.String(), test.notice) {
					t.Errorf("%s did not render the privacy-signal notice accessibly", page)
				}
			})
		}
	}
}

func TestHubRegistryPagesAreRenderedAndListedOnce(t *testing.T) {
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()
	paths := handler.RegisteredHubPagePaths()
	hubBodies := map[string]string{}
	for _, hub := range []string{"/server/help", "/server/preferences"} {
		req, err := http.NewRequest(http.MethodGet, ts.URL+hub, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", "text/html")
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible browser)")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if readErr != nil {
			t.Fatal(readErr)
		}
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET %s returned %d, want 200", hub, res.StatusCode)
		}
		hubBodies[hub] = string(body)
		assertPageConformance(t, hub, string(body))
		assertBreadcrumbConformance(t, hub, string(body), "")
	}
	for _, path := range paths {
		req, err := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", "text/html")
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible browser)")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if readErr != nil {
			t.Fatal(readErr)
		}
		if res.StatusCode != http.StatusOK || !strings.Contains(res.Header.Get("Content-Type"), "text/html") {
			t.Errorf("registered page %s returned status=%d content-type=%q", path, res.StatusCode, res.Header.Get("Content-Type"))
		} else {
			assertPageConformance(t, path, string(body))
		}
		hub := "/server/preferences"
		if strings.HasPrefix(path, "/server/help/") {
			hub = "/server/help"
		}
		assertBreadcrumbConformance(t, path, string(body), hub)
		if got := strings.Count(hubBodies[hub], `href="`+path+`"`); got != 1 {
			t.Errorf("hub %s links registered page %s %d times, want once", hub, path, got)
		}
	}
	apiReq, err := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/server/help", nil)
	if err != nil {
		t.Fatal(err)
	}
	apiReq.Header.Set("Accept", "application/json")
	apiRes, err := http.DefaultClient.Do(apiReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = apiRes.Body.Close() }()
	var envelope struct {
		Data struct {
			Pages []handler.HubPage `json:"pages"`
		} `json:"data"`
	}
	if err := json.NewDecoder(apiRes.Body).Decode(&envelope); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		if !strings.HasPrefix(path, "/server/help/") {
			continue
		}
		count := 0
		for _, page := range envelope.Data.Pages {
			if page.Path == path {
				count++
			}
		}
		if count != 1 {
			t.Errorf("help JSON lists registered page %s %d times, want once", path, count)
		}
	}
}

func assertBreadcrumbConformance(t *testing.T, page, source, hub string) {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(source))
	if err != nil {
		t.Fatalf("parse %s breadcrumb: %v", page, err)
	}
	var breadcrumbs []*html.Node
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && hasClass(node, "breadcrumb") {
			breadcrumbs = append(breadcrumbs, node)
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	if hub == "" {
		if len(breadcrumbs) != 0 {
			t.Errorf("%s: hub page has %d breadcrumbs, want none", page, len(breadcrumbs))
		}
		return
	}
	if len(breadcrumbs) != 1 {
		t.Errorf("%s: sub-page has %d breadcrumbs, want exactly one", page, len(breadcrumbs))
		return
	}
	links := nestedLinks(breadcrumbs[0])
	if len(links) != 1 || elementAttribute(links[0], "href") != hub {
		t.Errorf("%s: breadcrumb must contain one link to %s", page, hub)
	}
}

func nestedLinks(node *html.Node) []*html.Node {
	var links []*html.Node
	var walk func(*html.Node)
	walk = func(current *html.Node) {
		if current.Type == html.ElementNode && current.Data == "a" {
			links = append(links, current)
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(node)
	return links
}

func TestErrorAndHealthFallbackPagesConform(t *testing.T) {
	t.Run("rendered not found page", func(t *testing.T) {
		ts := httptest.NewServer(testServer().Handler())
		defer ts.Close()
		req, err := http.NewRequest(http.MethodGet, ts.URL+"/page-that-does-not-exist", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", "text/html")
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible browser)")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		assertPageConformance(t, "404 page", string(body))
	})
	t.Run("guaranteed error response", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/broken", nil)
		rec := httptest.NewRecorder()
		handler.WriteErrorHTML(rec, req, http.StatusInternalServerError, "Translated server error", "1.0-abc1234")
		body := rec.Body.String()
		if !strings.HasSuffix(body, "\n") || strings.HasSuffix(strings.TrimSuffix(body, "\n"), "\n") || !strings.Contains(body, "\n  <head>\n") {
			t.Fatalf("500 fallback HTML must use two-space indentation and exactly one trailing newline: %q", body)
		}
		if !strings.Contains(body, "<!doctype html>") || !strings.Contains(body, "<title>500 Internal Server Error</title>") || !strings.Contains(body, `<main id="main-content" role="main" tabindex="-1" autofocus>`) || !strings.Contains(body, "<h1>500 Internal Server Error</h1>") || !strings.Contains(body, `<a href="/">Home</a>`) {
			t.Fatalf("500 fallback omitted its minimal error document: %s", body)
		}
		doc, err := html.Parse(strings.NewReader(body))
		if err != nil {
			t.Fatalf("parse 500 fallback: %v", err)
		}
		fallbackServer := testServer()
		fallbackServer.Handler()
		assertInternalLinksResolve(t, "/broken", doc, fallbackServer)
		if strings.Contains(body, "Translated server error") || strings.Contains(body, "site-header") || strings.Contains(body, "site-footer") || strings.Contains(body, "/static/") || strings.Contains(body, "theme-") || strings.Count(body, `<main id="main-content"`) != 1 || strings.Count(body, "<h1>") != 1 {
			t.Fatalf("500 fallback must not depend on translated content or shared chrome: %s", body)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want no-store", got)
		}
		if got := rec.Header().Get("ETag"); got != `"1.0-abc1234"` {
			t.Errorf("ETag = %q, want build-stamp ETag", got)
		}
	})
	t.Run("health page fallback", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
		req.Header.Set("Accept", "text/html")
		rec := httptest.NewRecorder()
		(&handler.HealthHandler{}).HealthzHandler(rec, req)
		assertAccessibleDocument(t, "healthz fallback", rec.Body.String())
		assertPageConformance(t, "healthz fallback", rec.Body.String())
	})
}

func findRole(node *html.Node, role string) *html.Node {
	if node.Type == html.ElementNode && elementAttribute(node, "role") == role {
		return node
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if found := findRole(child, role); found != nil {
			return found
		}
	}
	return nil
}

func directElementChildren(node *html.Node) []*html.Node {
	if node == nil {
		return nil
	}
	children := make([]*html.Node, 0)
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode {
			children = append(children, child)
		}
	}
	return children
}

func nodeText(node *html.Node) string {
	if node.Type == html.TextNode {
		return node.Data
	}
	var text strings.Builder
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		text.WriteString(nodeText(child))
	}
	return text.String()
}

func hasAttribute(node *html.Node, name string) bool {
	for _, attr := range node.Attr {
		if attr.Key == name {
			return true
		}
	}
	return false
}

func findNamedInput(node *html.Node, name string) *html.Node {
	if node.Type == html.ElementNode && node.Data == "input" && elementAttribute(node, "name") == name {
		return node
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if found := findNamedInput(child, name); found != nil {
			return found
		}
	}
	return nil
}

func isFormControl(node *html.Node) bool {
	if node.Type != html.ElementNode {
		return false
	}
	switch node.Data {
	case "input", "select", "textarea":
		return true
	default:
		return false
	}
}

func isSubmitControl(node *html.Node) bool {
	if node.Type != html.ElementNode {
		return false
	}
	switch node.Data {
	case "button":
		return elementAttribute(node, "type") == "" || strings.EqualFold(elementAttribute(node, "type"), "submit")
	case "input":
		return strings.EqualFold(elementAttribute(node, "type"), "submit")
	default:
		return false
	}
}

func associatedForm(doc, control *html.Node) *html.Node {
	if id := elementAttribute(control, "form"); id != "" {
		if form := findElementByID(doc, id); form != nil && form.Data == "form" {
			return form
		}
		return nil
	}
	for parent := control.Parent; parent != nil; parent = parent.Parent {
		if parent.Type == html.ElementNode && parent.Data == "form" {
			return parent
		}
	}
	return nil
}

func hasAssociatedLabel(doc, control *html.Node) bool {
	if strings.TrimSpace(elementAttribute(control, "aria-label")) != "" {
		return true
	}
	for _, id := range strings.Fields(elementAttribute(control, "aria-labelledby")) {
		if label := findElementByID(doc, id); label != nil && strings.TrimSpace(nodeText(label)) != "" {
			return true
		}
	}
	id := elementAttribute(control, "id")
	if id != "" {
		var findLabel func(*html.Node) bool
		findLabel = func(node *html.Node) bool {
			if node.Type == html.ElementNode && node.Data == "label" && elementAttribute(node, "for") == id {
				return true
			}
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				if findLabel(child) {
					return true
				}
			}
			return false
		}
		if findLabel(doc) {
			return true
		}
	}
	for parent := control.Parent; parent != nil; parent = parent.Parent {
		if parent.Type == html.ElementNode && parent.Data == "label" {
			return true
		}
	}
	return false
}

func hasAncestorClass(node *html.Node, class string) bool {
	for ; node != nil; node = node.Parent {
		if node.Type == html.ElementNode && hasClass(node, class) {
			return true
		}
	}
	return false
}

func countLayoutHeadings(node *html.Node, h1Count, cardCount *int, t *testing.T, page string) {
	if node.Type == html.ElementNode {
		if node.Data == "h1" {
			*h1Count++
		}
		if hasClass(node, "section-card") || hasClass(node, "panel") {
			count := countDescendantHeadings(node, "h2")
			if count != 1 {
				t.Errorf("%s: section card or panel contains %d h2 headings, want exactly one", page, count)
			}
			*cardCount++
		}
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		countLayoutHeadings(child, h1Count, cardCount, t, page)
	}
}

func countDescendantHeadings(node *html.Node, tag string) int {
	count := 0
	if node.Type == html.ElementNode && node.Data == tag {
		count++
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		count += countDescendantHeadings(child, tag)
	}
	return count
}

func findElement(node *html.Node, tag string) *html.Node {
	if node.Type == html.ElementNode && node.Data == tag {
		return node
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if found := findElement(child, tag); found != nil {
			return found
		}
	}
	return nil
}

func elementAttribute(node *html.Node, key string) string {
	for _, attr := range node.Attr {
		if attr.Key == key {
			return attr.Val
		}
	}
	return ""
}

func findElementByID(node *html.Node, id string) *html.Node {
	if node.Type == html.ElementNode && elementAttribute(node, "id") == id {
		return node
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if found := findElementByID(child, id); found != nil {
			return found
		}
	}
	return nil
}

func findElementByClass(node *html.Node, class string) *html.Node {
	if node.Type == html.ElementNode && hasClass(node, class) {
		return node
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if found := findElementByClass(child, class); found != nil {
			return found
		}
	}
	return nil
}

func hasClass(node *html.Node, class string) bool {
	return strings.Contains(" "+elementAttribute(node, "class")+" ", " "+class+" ")
}

// testPageData builds the minimum PageData needed to render a layout page.
func testPageData() handler.PageData {
	return handler.PageData{
		Lang:           "en",
		APIVersion:     "v1",
		Dir:            "ltr",
		Theme:          "dark",
		CurrentYear:    2024,
		ProjectName:    "ipgaze",
		Version:        "1.0.0",
		BuildDate:      "2024-01-01",
		RepoURL:        "https://github.com/apimgr/ipgaze",
		ContactChooser: true,
	}
}

// TestAccessibility is the automated accessibility check required by
// AI.md PART 30 Testing Requirements.
func TestAccessibility(t *testing.T) {
	log.SetOutput(io.Discard)
	t.Run("JavaScript strings use the rendered locale", func(t *testing.T) {
		render := NewPageRenderer("0.0.0-testcommit")
		for _, test := range []struct {
			lang    string
			strings []string
		}{
			{lang: "en", strings: []string{
				`data-i18n-toast-region-label="Notifications"`,
				`data-i18n-toast-close="Close notification"`,
				`data-i18n-offline-indicator="You are offline"`,
				`data-i18n-update-available="A new version is available."`,
				`data-i18n-update-now="Update Now"`,
				`data-i18n-update-later="Later"`,
			}},
			{lang: "es", strings: []string{
				`data-i18n-toast-region-label="Notificaciones"`,
				`data-i18n-toast-close="Cerrar notificación"`,
				`data-i18n-offline-indicator="Estás sin conexión"`,
				`data-i18n-update-available="Hay una nueva versión disponible."`,
				`data-i18n-update-now="Actualizar ahora"`,
				`data-i18n-update-later="Más tarde"`,
			}},
		} {
			data := testPageData()
			data.Lang = test.lang
			response := httptest.NewRecorder()
			if err := render(response, httptest.NewRequest(http.MethodGet, "/server/about", nil), "about.tmpl", data); err != nil {
				t.Fatalf("render about page in %s: %v", test.lang, err)
			}
			for _, value := range test.strings {
				if !strings.Contains(response.Body.String(), value) {
					t.Errorf("%s page is missing localized JavaScript value %q", test.lang, value)
				}
			}
		}
	})
	t.Run("shared submission banners", func(t *testing.T) {
		render := NewPageRenderer("0.0.0-testcommit")
		data := testPageData()
		data.CSRFToken = "test-csrf-token"
		data.ShowConsentBanner = true
		data.ConsentMessage = "Cookie preferences"
		data.ConsentDeclineText = "Decline"
		data.ConsentAcceptText = "Accept"
		data.ConsentPreferencesText = "Cookie settings"
		data.Announcements = []config.AnnouncementMessage{{ID: "test", Type: "info", Message: "Service notice", Dismissible: true}}
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
		if err := render(response, request, "about.tmpl", data); err != nil {
			t.Fatalf("render shared submission banners: %v", err)
		}
		assertPageConformance(t, "shared submission banners", response.Body.String())
	})

	t.Run("landing page", func(t *testing.T) {
		ts := httptest.NewServer(testServer().Handler())
		defer ts.Close()

		req, err := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", "text/html")
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible browser)")

		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}

		assertAccessibleDocument(t, "index.tmpl", string(body))
		assertPageConformance(t, "index.tmpl", string(body))
		doc, err := html.Parse(strings.NewReader(string(body)))
		if err != nil {
			t.Fatalf("parse homepage: %v", err)
		}
		navigation := findElementByID(doc, "navigation")
		if navigation == nil || len(directElementChildren(navigation)) != 0 {
			t.Error("homepage with Home as its only navigation link must render no nav links")
		}
		currentIP := findElementByID(doc, "ip-address")
		if currentIP == nil || !hasClass(currentIP, "copy-value") || !hasClass(currentIP, "homepage-current-ip-value") {
			t.Error("homepage must prominently render the current IP as a copyable value")
		}
		searchInput := findElementByID(doc, "ipInput")
		if searchInput == nil || !hasClass(searchInput, "input") || !hasClass(searchInput, "search-form-input") {
			t.Error("homepage widget search input must use the shared search input component")
		}
		searchForm := findElementByID(doc, "widgetLookupForm")
		if searchForm == nil || !hasClass(searchForm, "search-form") {
			t.Error("homepage widget search form is missing")
		}
	})

	t.Run("layout pages", func(t *testing.T) {
		render := NewPageRenderer("0.0.0-testcommit")
		if render == nil {
			t.Fatal("NewPageRenderer returned nil")
		}

		for _, page := range []string{"about.tmpl", "terms.tmpl", "help.tmpl", "help_mcp.tmpl", "contact.tmpl", "preferences_tokens.tmpl", "privacy.tmpl", "healthz.tmpl", "swagger.tmpl", "graphql.tmpl", "security.tmpl", "security_policy.tmpl", "security_thanks.tmpl", "security_report_status.tmpl", "dpo.tmpl"} {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/server/"+strings.TrimSuffix(page, ".tmpl"), nil)
			var data any = testPageData()
			if page == "help.tmpl" {
				data = struct {
					handler.PageData
					HelpPages []handler.HubPage
					Title     string
					Content   string
				}{PageData: testPageData(), HelpPages: []handler.HubPage{{Path: "/server/help/mcp", Title: "MCP connection guide", Description: "Connect AI clients to IPGaze through the public MCP endpoint."}}, Title: "Help", Content: "## Getting started\n\nHelp content."}
			}
			if page == "help_mcp.tmpl" {
				data = struct {
					handler.PageData
					handler.MCPHelpResponse
				}{PageData: testPageData(), MCPHelpResponse: handler.MCPHelpResponse{URL: "https://example.com/api/v1/server/mcp"}}
			}
			if page == "security.tmpl" {
				data = struct {
					handler.PageData
					handler.SecurityResponse
				}{PageData: testPageData(), SecurityResponse: handler.SecurityResponse{
					SecurityTxt:       "/.well-known/security.txt",
					ReportingChannels: []handler.SecurityContactChannel{{Type: "GitHub private vulnerability reporting", URL: "https://github.com/apimgr/ipgaze/security/advisories/new"}},
				}}
			}
			if page == "dpo.tmpl" {
				data = struct {
					handler.PageData
					handler.DPOResponse
				}{PageData: testPageData(), DPOResponse: handler.DPOResponse{Name: "Privacy contact", Email: "privacy@example.test"}}
			}
			if page == "contact.tmpl" {
				contactData := testPageData()
				contactData.CSRFToken = "test-csrf-token"
				contactData.ContactFormToken = "test-form-token"
				contactData.ContactForm.Type = "abuse"
				contactData.ContactChooser = false
				data = contactData
			}
			if page == "preferences_tokens.tmpl" {
				data = handler.OwnerTokensPageData{
					PageData:      testPageData(),
					HasOwner:      true,
					PrimaryMasked: "ipgaze_••••••••",
				}
			}
			if page == "privacy.tmpl" {
				pageData := testPageData()
				pageData.CSRFToken = "test-csrf-token"
				pageData.Privacy = &config.PrivacyConfig{
					Data:       config.DataPolicy{StoredOnServer: true, Sold: true},
					Retention:  config.RetentionPolicy{Period: config.LocalizedText{Text: "30 days"}, ExportAvailable: true, DeletionAvailable: true},
					Cookies:    config.CookieCategories{PreferencesEnabled: true, AnalyticsEnabled: true},
					ThirdParty: config.PrivacyThirdPartyConfig{Services: []config.ThirdPartyService{{Name: "Analytics", Purpose: "Measure usage", DataSent: "Aggregated events", PolicyURL: "https://example.com/privacy"}}},
					Content:    config.PrivacyContent{DataCollection: "Data collection details.", DataUsage: "Data usage details.", DataUsageIfSold: "Data usage details when data is sold.", DataSecurity: "Data security details."},
				}
				data = pageData
			}
			if page == "healthz.tmpl" {
				data = handler.HealthzPageData{
					PageData:   testPageData(),
					AssetStamp: "1.0.0-testcommit",
					Health: model.HealthResponse{
						Project: model.ProjectInfo{Name: "IPGaze", Tagline: "Public IP lookup", Description: "IP lookup service."},
						Status:  "healthy", Version: "1.0.0", Mode: "production",
					},
					StatusClass: "status-ok", StatusIcon: "✅", StatusMessageKey: "health.all_operational",
					ModeText: "Production", ModeClass: "production",
					CoreChecks: []handler.HealthCheckPageRow{{Label: "Database", Status: "OK", Class: "status-ok"}},
				}
			}
			if page == "swagger.tmpl" || page == "graphql.tmpl" {
				pageData := testPageData()
				pageData.AssetStamp = "1.0.0-testcommit"
				pageData.SwaggerSpecURL = "https://example.com/api/v1/server/swagger"
				pageData.SwaggerOperations = []handler.DocumentedOperation{{Method: "GET", Path: "/api/v1/server/swagger", Summary: "OpenAPI document"}}
				pageData.GraphQLEndpoint = "https://example.com/api/v1/server/graphql"
				data = pageData
			}
			if page == "security_policy.tmpl" {
				data = struct {
					handler.PageData
					handler.SecurityPolicyResponse
				}{PageData: testPageData(), SecurityPolicyResponse: handler.SecurityPolicyResponse{DisclosureWindow: "90 days", InScope: []string{"Official service"}, OutOfScope: []string{"Third-party services"}, SafeHarbor: "Good-faith research."}}
			}
			if page == "security_thanks.tmpl" {
				data = struct {
					handler.PageData
					handler.SecurityThanksResponse
				}{PageData: testPageData(), SecurityThanksResponse: handler.SecurityThanksResponse{Entries: []handler.SecurityAcknowledgment{{Credit: "Researcher", Date: "2025-01-01", Year: 2025, Severity: "high"}}}}
			}
			if page == "security_report_status.tmpl" {
				data = struct {
					handler.PageData
					SecurityReportStatus security.SecurityReportStatus
				}{PageData: testPageData(), SecurityReportStatus: security.SecurityReportStatus{TrackingID: "report-123", Status: "Received"}}
			}
			if err := render(rec, req, page, data); err != nil {
				t.Fatalf("render %s: %v", page, err)
			}
			assertAccessibleDocument(t, page, rec.Body.String())
			if page != "preferences_tokens.tmpl" && page != "swagger.tmpl" && page != "healthz.tmpl" {
				assertLayoutStructure(t, page, rec.Body.String())
			}
			assertPageConformance(t, page, rec.Body.String())
			if page == "contact.tmpl" {
				chooser := testPageData()
				chooser.ContactChooser = true
				chooser.ContactTypes = []string{"abuse", "dmca", "privacy"}
				chooser.AbuseEmail = "abuse@example.test"
				chooserRec := httptest.NewRecorder()
				if err := render(chooserRec, httptest.NewRequest(http.MethodGet, "/server/contact", nil), page, chooser); err != nil {
					t.Fatalf("render contact chooser: %v", err)
				}
				for _, marker := range []string{"Security Issues", "Abuse Reports", "abuse@example.test", "type=abuse", "type=dmca"} {
					if !strings.Contains(chooserRec.Body.String(), marker) {
						t.Errorf("contact chooser: missing required section content %q", marker)
					}
				}
				if strings.Contains(chooserRec.Body.String(), "admin@example") {
					t.Error("contact chooser must not disclose the admin contact")
				}
			}
			if page == "privacy.tmpl" {
				pageData := testPageData()
				pageData.Privacy = &config.PrivacyConfig{Data: config.DataPolicy{StoredOnServer: true, Sold: false}}
				privacyRec := httptest.NewRecorder()
				if err := render(privacyRec, httptest.NewRequest(http.MethodGet, "/server/privacy", nil), page, pageData); err != nil {
					t.Fatalf("render privacy page without data sales: %v", err)
				}
				if !strings.Contains(privacyRec.Body.String(), "We do not sell your personal information.") {
					t.Error("privacy page must show the CCPA no-sale notice when data is not sold")
				}
				if strings.Contains(privacyRec.Body.String(), `id="ccpa-opt-out"`) {
					t.Error("privacy page must not show the CCPA opt-out control when data is not sold")
				}
			}
			if page == "graphql.tmpl" {
				for _, marker := range []string{
					`<div class="form-group">`,
					`<label class="form-group-label" for="graphql-query">`,
					`<textarea class="input" id="graphql-query"`,
					`<div class="form-actions">`,
					`<button class="btn btn-primary" type="submit"`,
				} {
					if !strings.Contains(rec.Body.String(), marker) {
						t.Errorf("graphql.tmpl: no-JavaScript form is missing shared component %q", marker)
					}
				}
			}
			if page == "swagger.tmpl" && !strings.Contains(rec.Body.String(), `<h3 id="swagger-operations-heading">`) {
				t.Error("swagger.tmpl: operations subsection must use h3 inside its section card")
			}
			if page == "preferences_tokens.tmpl" {
				doc, err := html.Parse(strings.NewReader(rec.Body.String()))
				if err != nil {
					t.Fatalf("parse preferences_tokens.tmpl: %v", err)
				}
				empty := findElementByClass(doc, "empty-state")
				if empty == nil {
					t.Error("preferences_tokens.tmpl: empty state must link to the create-token form")
				} else if action := findElementByClass(empty, "btn-primary"); action == nil || elementAttribute(action, "href") != "#create-linked-token" {
					t.Error("preferences_tokens.tmpl: empty state must link to the create-token form")
				}
			}
			if page == "security_thanks.tmpl" {
				emptyResponse := httptest.NewRecorder()
				emptyData := struct {
					handler.PageData
					handler.SecurityThanksResponse
				}{PageData: testPageData()}
				if err := render(emptyResponse, httptest.NewRequest(http.MethodGet, "/server/security/thanks", nil), page, emptyData); err != nil {
					t.Fatalf("render empty security acknowledgments: %v", err)
				}
				doc, err := html.Parse(strings.NewReader(emptyResponse.Body.String()))
				if err != nil {
					t.Fatalf("parse empty security acknowledgments: %v", err)
				}
				empty := findElementByClass(doc, "empty-state")
				if empty == nil {
					t.Error("security_thanks.tmpl: empty state must have a title and message")
				} else if findElementByClass(empty, "empty-state-title") == nil || findElementByClass(empty, "empty-state-message") == nil {
					t.Error("security_thanks.tmpl: empty state must have a title and message")
				}
				if empty != nil {
					if action := findElementByClass(empty, "btn-primary"); action == nil || elementAttribute(action, "href") != "/server/security" {
						t.Error("security_thanks.tmpl: empty state must link to the security reporting hub")
					}
				}
			}
			if page == "healthz.tmpl" {
				body := rec.Body.String()
				for _, marker := range []string{
					`<title>ipgaze - Health Status</title>`,
					`<h1 class="page-title">IPGaze</h1>`,
					`<h2 id="healthz-version-heading">Version and build information</h2>`,
					`GeoIP is always active`,
				} {
					if !strings.Contains(body, marker) {
						t.Errorf("healthz.tmpl: missing complete translated heading %q", marker)
					}
				}
			}
			if page == "contact.tmpl" {
				body := rec.Body.String()
				for _, marker := range []string{
					`<span aria-hidden="true">*</span><span aria-hidden="true"> (required)</span><span class="visually-hidden">(required)</span>`,
					`id="name" name="name" class="input" autocomplete="name" maxlength="100" value="" required aria-required="true"`,
					`id="email" name="email" class="input" autocomplete="email" inputmode="email" autocapitalize="none" spellcheck="false" maxlength="254" value="" required aria-required="true"`,
					`id="reason" name="reason" class="input" required aria-required="true"`,
				} {
					if !strings.Contains(body, marker) {
						t.Errorf("contact.tmpl: missing accessible required-field marker %q", marker)
					}
				}
				if strings.Contains(body, `contact.required`) || strings.Contains(body, `contact.optional`) {
					t.Error("contact.tmpl: raw required/optional labels must not leak into rendered text")
				}
				securityData := testPageData()
				securityData.CSRFToken = "test-csrf-token"
				securityData.ContactFormToken = "test-form-token"
				securityData.ContactForm.Type = "security"
				securityData.SecurityID = "test-security-id"
				securityData.ContactForm.CreditPreference = "real_name"
				securityRec := httptest.NewRecorder()
				if err := render(securityRec, httptest.NewRequest(http.MethodGet, "/server/contact?type=security", nil), page, securityData); err != nil {
					t.Fatalf("render %s security form: %v", page, err)
				}
				securityBody := securityRec.Body.String()
				for _, marker := range []string{
					`Credit handle <span>(optional)</span>`,
					`Request CVE assignment <span>(optional)</span>`,
					`id="credit-handle" name="credit_handle" class="input" maxlength="100" value=""`,
				} {
					if !strings.Contains(securityBody, marker) {
						t.Errorf("contact.tmpl: missing optional-field cue %q", marker)
					}
				}
				securityData.ContactForm.CreditPreference = "handle"
				securityRec = httptest.NewRecorder()
				if err := render(securityRec, httptest.NewRequest(http.MethodGet, "/server/contact?type=security", nil), page, securityData); err != nil {
					t.Fatalf("render %s conditional required field: %v", page, err)
				}
				if !strings.Contains(securityRec.Body.String(), `id="credit-handle" name="credit_handle" class="input" maxlength="100" value="" required aria-required="true"`) {
					t.Error("contact.tmpl: credit handle is not marked required when credit-by-handle is selected")
				}
			}
			if page == "preferences_tokens.tmpl" {
				restoreData := handler.OwnerTokensPageData{PageData: testPageData(), RestoreError: true}
				restoreRec := httptest.NewRecorder()
				if err := render(restoreRec, httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil), page, restoreData); err != nil {
					t.Fatalf("render %s restore error state: %v", page, err)
				}
				body := restoreRec.Body.String()
				for _, marker := range []string{
					`id="owner-primary-token" name="token" type="password" autocomplete="off" required aria-invalid="true" aria-describedby="owner-primary-token-error" autofocus`,
					`id="owner-primary-token-error" role="alert" aria-live="assertive"`,
				} {
					if !strings.Contains(body, marker) {
						t.Errorf("preferences_tokens.tmpl: missing accessible error state marker %q", marker)
					}
				}
				revokeData := handler.OwnerTokensPageData{
					PageData:              testPageData(),
					HasOwner:              true,
					PrimaryMasked:         "own-••••1234",
					RevokeInvalid:         true,
					RevokeCountsAvailable: true,
				}
				revokeRec := httptest.NewRecorder()
				if err := render(revokeRec, httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil), page, revokeData); err != nil {
					t.Fatalf("render %s revoke error state: %v", page, err)
				}
				revokeBody := revokeRec.Body.String()
				for _, marker := range []string{
					`id="revoke-primary-confirm-input" name="confirm" type="text" autocomplete="off" minlength="4" maxlength="4" required aria-invalid="true" aria-describedby="revoke-primary-confirm-error" autofocus`,
					`id="revoke-primary-confirm-error" role="alert" aria-live="assertive"`,
				} {
					if !strings.Contains(revokeBody, marker) {
						t.Errorf("preferences_tokens.tmpl: missing accessible revoke error state marker %q", marker)
					}
				}
				credentialCases := []struct {
					name       string
					credential string
					data       handler.OwnerTokensPageData
				}{
					{
						name:       "new owner",
						credential: "owner-token-visible-secret",
						data: handler.OwnerTokensPageData{
							PageData:    testPageData(),
							NewToken:    "owner-token-visible-secret",
							TokenAction: "created",
						},
					},
					{
						name:       "rotated primary",
						credential: "primary-token-visible-secret",
						data: handler.OwnerTokensPageData{
							PageData:      testPageData(),
							HasOwner:      true,
							PrimaryMasked: "own-••••1234",
							NewToken:      "primary-token-visible-secret",
							TokenAction:   "rotated",
						},
					},
					{
						name:       "revealed primary",
						credential: "revealed-primary-visible-secret",
						data: handler.OwnerTokensPageData{
							PageData:      testPageData(),
							HasOwner:      true,
							PrimaryMasked: "own-••••1234",
							RevealToken:   "revealed-primary-visible-secret",
						},
					},
					{
						name:       "revealed linked token",
						credential: "revealed-linked-visible-secret",
						data: handler.OwnerTokensPageData{
							PageData:      testPageData(),
							HasOwner:      true,
							PrimaryMasked: "own-••••1234",
							RevealToken:   "revealed-linked-visible-secret",
							RevealTokenID: "linked-1",
							LinkedTokens: []handler.OwnerLinkedTokenView{{
								ID: "linked-1", Name: "Linked token", Scope: "read", Masked: "link-••••1234", Status: "active",
							}},
						},
					},
					{
						name:       "created linked token",
						credential: "created-linked-visible-secret",
						data: handler.OwnerTokensPageData{
							PageData:      testPageData(),
							HasOwner:      true,
							PrimaryMasked: "own-••••1234",
							NewToken:      "created-linked-visible-secret",
							NewTokenID:    "linked-1",
							LinkedTokens: []handler.OwnerLinkedTokenView{{
								ID: "linked-1", Name: "Linked token", Scope: "read", Masked: "link-••••1234", Status: "active",
							}},
						},
					},
				}
				for _, test := range credentialCases {
					t.Run("token copy safety/"+test.name, func(t *testing.T) {
						credentialRec := httptest.NewRecorder()
						if err := render(credentialRec, httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil), page, test.data); err != nil {
							t.Fatalf("render credential state: %v", err)
						}
						assertCredentialCopySafety(t, page, credentialRec.Body.String(), test.credential)
					})
				}
			}
			switch page {
			case "help_mcp.tmpl":
				assertBreadcrumbConformance(t, page, rec.Body.String(), "/server/help")
				if !strings.Contains(rec.Body.String(), "<td>404</td>") || !strings.Contains(rec.Body.String(), "Unknown JSON-RPC method (-32601)") {
					t.Error("help_mcp.tmpl: missing the JSON-RPC unknown-method troubleshooting row")
				}
			case "swagger.tmpl", "graphql.tmpl":
				assertBreadcrumbConformance(t, page, rec.Body.String(), "/server/help")
				body := rec.Body.String()
				if page == "swagger.tmpl" {
					for _, marker := range []string{"Available operations", "Method", "GET", "/api/v1/server/swagger"} {
						if !strings.Contains(body, marker) {
							t.Errorf("swagger.tmpl: missing fallback content %q", marker)
						}
					}
				} else if !strings.Contains(body, `method="get"`) || !strings.Contains(body, `name="query"`) {
					t.Error("graphql.tmpl: missing browser GET query form")
				}
			case "security_policy.tmpl", "security_thanks.tmpl", "security_report_status.tmpl":
				assertBreadcrumbConformance(t, page, rec.Body.String(), "/server/security")
				if page == "security_thanks.tmpl" {
					for _, marker := range []string{"Security researchers who have contributed", "High"} {
						if !strings.Contains(rec.Body.String(), marker) {
							t.Errorf("security_thanks.tmpl: populated acknowledgment is missing %q", marker)
						}
					}
				}
			case "preferences_tokens.tmpl":
				assertBreadcrumbConformance(t, page, rec.Body.String(), "/server/preferences")
			default:
				assertBreadcrumbConformance(t, page, rec.Body.String(), "")
			}
		}

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
		prefs := handler.PreferencesPageData{
			PageData:              testPageData(),
			PreferencePages:       []handler.HubPage{{Path: "/server/preferences/sync", Title: "Sync preferences", Description: "Move guest preferences to another browser with an export link or code."}},
			PreferencesExportURL:  "https://example.com/server/preferences/sync/import?lang=en&theme=dark",
			PreferencesExportCode: "bGFuZz1lbiZ0aGVtZT1kYXJr",
			CancelURL:             "/",
		}
		prefs.RequestPath = "/server/preferences"
		prefs.PageClass = "page-preferences"
		if err := render(rec, req, "preferences.tmpl", prefs); err != nil {
			t.Fatalf("render preferences.tmpl: %v", err)
		}
		body := rec.Body.String()
		assertAccessibleDocument(t, "preferences.tmpl", body)
		assertPageConformance(t, "preferences.tmpl", body)
		if got := strings.Count(body, `method="POST"`); got != 1 {
			t.Errorf("preferences page POST forms = %d, want 1", got)
		}
		for _, required := range []string{`name="consent_form"`, `name="consent_preferences"`, `name="consent_analytics"`, `name="action" value="reset"`, `preferences-reset-popover`, `popovertargetaction="hide"`, `more-preferences`, `/server/preferences/sync`} {
			if !strings.Contains(body, required) {
				t.Errorf("preferences page missing %q", required)
			}
		}
		if strings.Contains(body, `class="theme-toggle-form"`) || strings.Contains(body, `id="cookie-preferences-modal"`) {
			t.Error("preferences page must omit the header theme form and global consent dialog")
		}
		if strings.Contains(body, `name="code"`) || strings.Contains(body, `preferences-export-url`) {
			t.Error("preferences page contains sync controls")
		}

		syncRec := httptest.NewRecorder()
		syncReq := httptest.NewRequest(http.MethodGet, "/server/preferences/sync", nil)
		syncData := handler.PreferencesPageData{PageData: testPageData(), PreferencesExportURL: "https://example.com/server/preferences/sync/import?lang=en&theme=dark", PreferencesExportCode: "bGFuZz1lbiZ0aGVtZT1kYXJr"}
		syncData.RequestPath = "/server/preferences/sync"
		if err := render(syncRec, syncReq, "preferences_sync.tmpl", syncData); err != nil {
			t.Fatalf("render preferences_sync.tmpl: %v", err)
		}
		syncBody := syncRec.Body.String()
		assertAccessibleDocument(t, "preferences_sync.tmpl", syncBody)
		assertPageConformance(t, "preferences_sync.tmpl", syncBody)
		assertBreadcrumbConformance(t, "preferences_sync.tmpl", syncBody, "/server/preferences")
		if !strings.Contains(syncBody, `name="code"`) || !strings.Contains(syncBody, `preferences-export-url`) {
			t.Error("preference sync page is missing its export block or code import field")
		}
	})
}
