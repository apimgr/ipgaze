//go:build e2e

// Tier 2 of AI.md PART 28 "Browser E2E Testing": a real Chromium with script
// execution switched off at the CDP level. Everything asserted here is what a
// visitor gets with JavaScript disabled, which is the only proof that the
// progressive-enhancement rule of PART 14/16 actually holds.
package e2e

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"regexp"
	"strings"
	"testing"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// themeClassPattern reads the active theme off the <html> class attribute.
var themeClassPattern = regexp.MustCompile(`theme-(dark|light|auto)`)

// noJSTab opens a tab with page script execution disabled and a desktop
// viewport, so the whole navigation bar is laid out rather than collapsed.
func noJSTab(t *testing.T) context.Context {
	t.Helper()
	ctx := newBrowserContext(t)
	if err := chromedp.Run(ctx,
		emulation.SetScriptExecutionDisabled(true),
		emulation.SetDeviceMetricsOverride(1280, 900, 1, false),
	); err != nil {
		t.Fatalf("disabling script execution: %v", err)
	}
	return ctx
}

func navigateWithoutWaitingForLoad(url string) chromedp.Action {
	return chromedp.ActionFunc(func(ctx context.Context) error {
		_, _, errorText, _, err := page.Navigate(url).Do(ctx)
		if err != nil {
			return err
		}
		if errorText != "" {
			return fmt.Errorf("navigation failed: %s", errorText)
		}
		return nil
	})
}

func TestNoJSLandingPageIsFullyUsable(t *testing.T) {
	ctx := noJSTab(t)

	var heading, renderedIP, mainHTML string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/"),
		chromedp.WaitVisible("#ip-address", chromedp.ByQuery),
		chromedp.Text("h1", &heading, chromedp.ByQuery),
		chromedp.Text("#ip-address", &renderedIP, chromedp.ByQuery),
		chromedp.OuterHTML("main", &mainHTML, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("loading landing page without JavaScript: %v", err)
	}

	if strings.TrimSpace(heading) != "Your public IP" {
		t.Errorf("no-JS landing heading is %q", heading)
	}
	if net.ParseIP(strings.TrimSpace(renderedIP)) == nil {
		t.Errorf("no-JS landing page shows %q instead of an IP address", renderedIP)
	}
	if !strings.Contains(mainHTML, "IP Address") {
		saveArtifact(t, "nojs-landing-main.html", []byte(mainHTML))
		t.Error("no-JS landing page is missing its IP Address detail row")
	}
}

func TestNoJSConfirmsScriptEnhancementsAreInert(t *testing.T) {
	ctx := noJSTab(t)

	// The copy button's feedback is pure JavaScript enhancement. With
	// scripts disabled the click must be a no-op, which simultaneously
	// proves this tier really is running without JavaScript.
	var classAfterClick string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/"),
		chromedp.WaitVisible(".copy-btn", chromedp.ByQuery),
		chromedp.Click(".copy-btn", chromedp.ByQuery),
		chromedp.AttributeValue(".copy-btn", "class", &classAfterClick, nil, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("clicking the copy button without JavaScript: %v", err)
	}
	if strings.Contains(classAfterClick, "copied") {
		t.Fatalf("copy button reacted with class %q, so page scripts are still running in the Tier 2 tab", classAfterClick)
	}
}

func TestNoJSNavigationLinksWork(t *testing.T) {
	ctx := noJSTab(t)

	var location, heading string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/"),
		chromedp.WaitVisible(`footer a[href="/server/about"]`, chromedp.ByQuery),
		chromedp.Click(`footer a[href="/server/about"]`, chromedp.ByQuery),
		chromedp.WaitVisible("h1", chromedp.ByQuery),
		chromedp.Location(&location),
		chromedp.Text("h1", &heading, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("following the footer About link without JavaScript: %v", err)
	}
	if location != baseURL+"/server/about" {
		t.Errorf("About link landed on %q, want %s/server/about", location, baseURL)
	}
	if strings.TrimSpace(heading) == "" {
		t.Error("About page rendered no heading without JavaScript")
	}
}

func TestNoJSThemeToggleIsANativeFormPost(t *testing.T) {
	ctx := noJSTab(t)

	var before, after, location string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/"),
		chromedp.WaitVisible(".theme-toggle-form button[type=submit]", chromedp.ByQuery),
		chromedp.AttributeValue("html", "class", &before, nil, chromedp.ByQuery),
		chromedp.Click(".theme-toggle-form button[type=submit]", chromedp.ByQuery),
		chromedp.WaitVisible("#ip-address", chromedp.ByQuery),
		chromedp.AttributeValue("html", "class", &after, nil, chromedp.ByQuery),
		chromedp.WaitVisible(".site-banner-warning[role=status]", chromedp.ByQuery),
		chromedp.Location(&location),
	); err != nil {
		t.Fatalf("submitting the theme form without JavaScript: %v", err)
	}

	beforeTheme := themeClassPattern.FindString(before)
	afterTheme := themeClassPattern.FindString(after)
	if beforeTheme == "" || afterTheme == "" {
		t.Fatalf("theme class missing: before=%q after=%q", before, after)
	}
	if beforeTheme != afterTheme {
		t.Errorf("theme changed without Preferences consent: before=%s after=%s", beforeTheme, afterTheme)
	}
	if !strings.HasPrefix(location, baseURL+"/?consent_required=1") {
		t.Errorf("theme form POST redirected to %q, want the consent-required notice on the landing page", location)
	}
}

func TestNoJSPreferencesImportFormAppliesThemeAndLanguage(t *testing.T) {
	ctx := noJSTab(t)

	code := base64.RawURLEncoding.EncodeToString([]byte("theme=light&lang=es"))

	var htmlClass, langAttr, heading string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/"),
		chromedp.WaitVisible(`[data-action="consent-accept"]`, chromedp.ByQuery),
		chromedp.Click(`[data-action="consent-accept"]`, chromedp.ByQuery),
		chromedp.WaitVisible("#ip-address", chromedp.ByQuery),
		chromedp.Navigate(baseURL+"/server/preferences/sync"),
		chromedp.WaitVisible("#preferences-import-code", chromedp.ByQuery),
		chromedp.SendKeys("#preferences-import-code", code, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("preparing the preferences import form without JavaScript: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Click(`form[action="/server/preferences/sync"] button[type="submit"]`, chromedp.ByQuery)); err != nil && !strings.Contains(err.Error(), "net::ERR_ABORTED") {
		t.Fatalf("submitting the preferences import form without JavaScript: %v", err)
	}
	if err := chromedp.Run(ctx,
		chromedp.WaitVisible(`html.theme-light[lang="es"]`, chromedp.ByQuery),
		chromedp.WaitVisible("#preferences-export-code", chromedp.ByQuery),
		chromedp.AttributeValue("html", "class", &htmlClass, nil, chromedp.ByQuery),
		chromedp.AttributeValue("html", "lang", &langAttr, nil, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("checking the imported preferences page without JavaScript: %v", err)
	}
	if themeClassPattern.FindString(htmlClass) != "theme-light" {
		t.Errorf("imported theme not applied, <html> class is %q", htmlClass)
	}
	if langAttr != "es" {
		t.Errorf("imported language not applied, <html> lang is %q", langAttr)
	}

	// The imported language must survive to the next plain navigation.
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/"),
		chromedp.WaitVisible("h1", chromedp.ByQuery),
		chromedp.Text("h1", &heading, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("reloading the landing page after import: %v", err)
	}
	if strings.TrimSpace(heading) != "Tu IP pública" {
		t.Errorf("landing heading after Spanish import is %q", heading)
	}
}

func TestNoJSPortCheckFormUsesNativeGET(t *testing.T) {
	ctx := noJSTab(t)
	var formHTML string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/port"),
		chromedp.WaitVisible("#port-number", chromedp.ByQuery),
		chromedp.OuterHTML("form", &formHTML, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("loading the port check form without JavaScript: %v", err)
	}
	if !strings.Contains(formHTML, `method="get"`) || !strings.Contains(formHTML, `action="/port"`) || !strings.Contains(formHTML, `name="port"`) {
		t.Errorf("port check form lacks its native GET contract: %s", formHTML)
	}
}

func TestNoJSSpecificIPLookupRoutesAreReachable(t *testing.T) {
	ctx := noJSTab(t)

	// The echoip-compatible /{ip}/{field} route is a plain URL, so it must
	// answer with the looked-up address even in a scriptless browser.
	var bodyText string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/8.8.8.8/ip"),
		chromedp.WaitReady("body", chromedp.ByQuery),
		chromedp.Text("body", &bodyText, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("looking up a specific IP without JavaScript: %v", err)
	}
	if strings.TrimSpace(bodyText) != "8.8.8.8" {
		t.Errorf("/8.8.8.8/ip rendered %q, want 8.8.8.8", strings.TrimSpace(bodyText))
	}
}

func TestNoJSErrorPageRenders(t *testing.T) {
	ctx := noJSTab(t)

	var title, containerHTML string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/this-page-does-not-exist"),
		chromedp.WaitVisible(".page-title", chromedp.ByQuery),
		chromedp.Text(".page-title", &title, chromedp.ByQuery),
		chromedp.OuterHTML(".section-card", &containerHTML, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("rendering the 404 page without JavaScript: %v", err)
	}
	if !strings.HasPrefix(strings.TrimSpace(title), "404") {
		t.Errorf("404 page title element reads %q", title)
	}
	if !strings.Contains(containerHTML, `href="/"`) {
		saveArtifact(t, "nojs-404.html", []byte(containerHTML))
		t.Error("404 page offers no link back to the landing page")
	}
}

func TestNoJSSecurityReportStatusPageRenders(t *testing.T) {
	path, err := seedSecurityReportStatusRoute()
	if err != nil {
		t.Fatalf("seeding report status page for no-JS coverage: %v", err)
	}
	ctx := noJSTab(t)
	var title, statusText string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+path),
		chromedp.WaitVisible(".page-title", chromedp.ByQuery),
		chromedp.Text(".page-title", &title, chromedp.ByQuery),
		chromedp.Text(".section-card", &statusText, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("rendering valid report status without JavaScript: %v", err)
	}
	if strings.TrimSpace(title) == "" || !strings.Contains(statusText, "Received") {
		t.Errorf("no-JS report status page is incomplete: title=%q status=%q", title, statusText)
	}
}

func TestNoJSSecurityReportFormRenders(t *testing.T) {
	ctx := noJSTab(t)
	assertSecurityReportFormBrowser(t, ctx)
}

func TestNoJSGeoIPMapKeepsCoordinateFallbackWhenTileFails(t *testing.T) {
	appURL := newMapFixtureServer(t)
	ctx := noJSTab(t)
	var coordinates, tileSource string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(appURL+"/?ip=8.8.8.8"),
		chromedp.WaitVisible(".map-preview", chromedp.ByQuery),
		chromedp.ScrollIntoView(".map-preview", chromedp.ByQuery),
		chromedp.Text("main", &coordinates, chromedp.ByQuery),
		chromedp.AttributeValue(".map-tile", "src", &tileSource, nil, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("rendering GeoIP map without JavaScript: %v", err)
	}
	if !strings.Contains(coordinates, "37.7749") || !strings.Contains(coordinates, "-122.4194") {
		t.Errorf("no-JS map page lost fixture coordinates: %q", coordinates)
	}
	if !strings.Contains(tileSource, "/6/") {
		t.Errorf("no-JS map tile URL is %q, want configured zoom 6", tileSource)
	}
}

func TestNoJSPublicOwnerTokenFormsWork(t *testing.T) {
	ctx := noJSTab(t)
	var hasOwnerControls bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/server/preferences/tokens"),
		chromedp.WaitVisible(`form[action="/server/preferences/token/create"] button[type="submit"]`, chromedp.ByQuery),
		chromedp.Click(`form[action="/server/preferences/token/create"] button[type="submit"]`, chromedp.ByQuery),
		chromedp.WaitVisible("#primary-token-heading", chromedp.ByQuery),
		chromedp.WaitVisible("#linked-token-name", chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('#primary-token-heading') !== null && document.querySelector('#linked-token-name') !== null`, &hasOwnerControls),
	); err != nil {
		t.Fatalf("issuing an owner token without JavaScript: %v", err)
	}
	if !hasOwnerControls {
		t.Fatal("the server did not render owner-only token controls after the native issue form")
	}

	if err := chromedp.Run(ctx,
		chromedp.SendKeys("#linked-token-name", "e2e-nojs-client", chromedp.ByQuery),
		chromedp.Submit(`form[action="/server/preferences/tokens"]`, chromedp.ByQuery),
		chromedp.WaitVisible("#linked-token-list li", chromedp.ByQuery),
		chromedp.Evaluate(`document.body.innerText.includes('e2e-nojs-client')`, &hasOwnerControls),
	); err != nil {
		t.Fatalf("creating a linked token with JavaScript disabled: %v", err)
	}
	if !hasOwnerControls {
		t.Error("the linked-token form submission did not render the created token")
	}
}

func TestNoJSDocsRemainUsableWithoutScripts(t *testing.T) {
	ctx := noJSTab(t)
	var heading, fallbackText, specHref string
	if err := chromedp.Run(ctx,
		navigateWithoutWaitingForLoad(baseURL+"/server/docs/swagger"),
		chromedp.WaitVisible("noscript a", chromedp.ByQuery),
		chromedp.Text("h1", &heading, chromedp.ByQuery),
		chromedp.Text("noscript", &fallbackText, chromedp.ByQuery),
		chromedp.AttributeValue("noscript a", "href", &specHref, nil, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("opening Swagger docs without JavaScript: %v", err)
	}
	if !strings.Contains(heading, "Swagger") || !strings.Contains(fallbackText, "needs JavaScript") || !strings.Contains(specHref, "swagger") {
		t.Errorf("no-JS Swagger page did not explain and expose its OpenAPI document: heading=%q message=%q href=%q", heading, fallbackText, specHref)
	}

	var endpointFallbackText, endpointHref, queryAction string
	if err := chromedp.Run(ctx,
		navigateWithoutWaitingForLoad(baseURL+"/server/docs/graphql"),
		chromedp.WaitVisible("noscript a", chromedp.ByQuery),
		chromedp.Text("noscript", &endpointFallbackText, chromedp.ByQuery),
		chromedp.AttributeValue("noscript a", "href", &endpointHref, nil, chromedp.ByQuery),
		chromedp.AttributeValue("noscript form", "action", &queryAction, nil, chromedp.ByQuery),
		chromedp.WaitVisible("noscript textarea[name=query]", chromedp.ByQuery),
	); err != nil {
		t.Fatalf("opening GraphQL docs without JavaScript: %v", err)
	}
	if !strings.Contains(endpointFallbackText, "needs JavaScript") ||
		!strings.Contains(endpointHref, "graphql") ||
		!strings.HasPrefix(queryAction, "/") || strings.HasPrefix(queryAction, "//") ||
		!strings.HasSuffix(queryAction, "/api/v1/server/graphql") {
		t.Errorf("no-JS GraphQL page did not explain and expose its query form and endpoint: message=%q action=%q href=%q", endpointFallbackText, queryAction, endpointHref)
	}
}
