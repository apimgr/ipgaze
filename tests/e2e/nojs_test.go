//go:build e2e

// Tier 2 of AI.md PART 28 "Browser E2E Testing": a real Chromium with script
// execution switched off at the CDP level. Everything asserted here is what a
// visitor gets with JavaScript disabled, which is the only proof that the
// progressive-enhancement rule of PART 14/16 actually holds.
package e2e

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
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

func TestNoJSStandardInformationalPagesRenderContent(t *testing.T) {
	ctx := noJSTab(t)
	paths := []string{
		"/server/about", "/server/help", "/server/help/mcp", "/server/privacy",
		"/server/terms", "/server/contact", "/server/dpo", "/server/security",
		"/server/security/policy", "/server/security/thanks", "/server/healthz",
		"/server/preferences", "/server/preferences/tokens", "/server/preferences/sync",
		"/server/docs/swagger", "/server/docs/graphql",
	}
	for _, path := range paths {
		var heading string
		if err := chromedp.Run(ctx,
			chromedp.Navigate(baseURL+path),
			chromedp.WaitVisible("main h1", chromedp.ByQuery),
			chromedp.Text("main h1", &heading, chromedp.ByQuery),
		); err != nil {
			t.Errorf("rendering %s without JavaScript: %v", path, err)
			continue
		}
		if strings.TrimSpace(heading) == "" {
			t.Errorf("%s rendered an empty page heading without JavaScript", path)
		}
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

	code := base64.RawURLEncoding.EncodeToString([]byte("theme=light&lang=es&ipgaze_pref_widget=country"))

	var htmlClass, langAttr, heading, command string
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
		chromedp.Text("main pre code", &command, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("reloading the landing page after import: %v", err)
	}
	if strings.TrimSpace(heading) != "Tu IP pública" {
		t.Errorf("landing heading after Spanish import is %q", heading)
	}
	if !strings.Contains(command, "/country'") {
		t.Errorf("no-JS landing curl example after widget import is %q", command)
	}
}

func TestNoJSAnalyticsScriptIsConsentGated(t *testing.T) {
	appURL := newAnalyticsFixtureServer(t)
	ctx := noJSTab(t)
	var loadedBefore, loadedAfter bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(appURL+"/"),
		chromedp.Evaluate(`document.querySelector('script[src="/server/tracking.js"]') !== null`, &loadedBefore),
		chromedp.WaitVisible(`[data-action="consent-accept"]`, chromedp.ByQuery),
		chromedp.Click(`[data-action="consent-accept"]`, chromedp.ByQuery),
		chromedp.WaitVisible("#ip-address", chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('script[src="/server/tracking.js"]') !== null`, &loadedAfter),
	); err != nil {
		t.Fatalf("checking no-JS analytics consent behavior: %v", err)
	}
	if loadedBefore || !loadedAfter {
		t.Fatalf("no-JS analytics script gating: before=%t after=%t", loadedBefore, loadedAfter)
	}

	declinedCtx := noJSTab(t)
	var loadedAfterDecline bool
	if err := chromedp.Run(declinedCtx,
		chromedp.Navigate(appURL+"/"),
		chromedp.WaitVisible(`[data-action="consent-decline"]`, chromedp.ByQuery),
		chromedp.Click(`[data-action="consent-decline"]`, chromedp.ByQuery),
		chromedp.WaitVisible("#ip-address", chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('script[src="/server/tracking.js"]') !== null`, &loadedAfterDecline),
	); err != nil {
		t.Fatalf("checking no-JS analytics decline behavior: %v", err)
	}
	if loadedAfterDecline {
		t.Fatal("no-JS analytics script loaded after consent was declined")
	}
}

func TestNoJSCountryPolicyRendersFixtureBlock(t *testing.T) {
	appURL := newCountryPolicyFixtureServer(t)
	ctx := noJSTab(t)
	if err := chromedp.Run(ctx, network.SetExtraHTTPHeaders(network.Headers{"X-Forwarded-For": "8.8.8.8"})); err != nil {
		t.Fatalf("setting deterministic country-policy client address: %v", err)
	}
	var title, message string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(appURL+"/"),
		chromedp.WaitVisible(".page-title", chromedp.ByQuery),
		chromedp.Text(".page-title", &title, chromedp.ByQuery),
		chromedp.Text("body", &message, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("rendering country-policy block without JavaScript: %v", err)
	}
	if !strings.Contains(title, "403") || !strings.Contains(message, "Access not available in your region") {
		t.Fatalf("no-JS country-policy response: title=%q body=%q", title, message)
	}
}

func TestNoJSOverlayAddressesAndRunningStatusRenderWhenEnabled(t *testing.T) {
	appURL := newOverlayFixtureServer(t)
	ctx := noJSTab(t)
	var home, health string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(appURL+"/"),
		chromedp.Text("footer.site-footer", &home, chromedp.ByQuery),
		chromedp.Navigate(appURL+"/server/healthz"),
		chromedp.Text("body", &health, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("checking overlay status without JavaScript: %v", err)
	}
	for _, address := range []string{"fixtureexample.onion", "fixtureexample.b32.i2p"} {
		if !strings.Contains(home, address) || !strings.Contains(health, address) {
			t.Errorf("no-JS pages are missing enabled overlay address %q", address)
		}
	}
	if !strings.Contains(health, "Healthy") {
		t.Errorf("no-JS health page has no running overlay status: %q", health)
	}
}

func TestNoJSStoppedOverlaysHideAddressesAndShowStoppedState(t *testing.T) {
	appURL := newStoppedOverlayFixtureServer(t)
	ctx := noJSTab(t)
	var home, health string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(appURL+"/"),
		chromedp.Text("footer.site-footer", &home, chromedp.ByQuery),
		chromedp.Navigate(appURL+"/server/healthz"),
		chromedp.Text("body", &health, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("checking stopped overlays without JavaScript: %v", err)
	}
	if strings.Contains(home, "fixtureexample.onion") || strings.Contains(home, "fixtureexample.b32.i2p") || !strings.Contains(health, "Unavailable") || strings.Contains(health, "fixtureexample.onion") || strings.Contains(health, "fixtureexample.b32.i2p") {
		t.Fatalf("no-JS stopped overlay status/address state is incorrect: home=%q health=%q", home, health)
	}
}

func TestNoJSPortCheckFormUsesNativeGET(t *testing.T) {
	ctx := noJSTab(t)
	var formHTML string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/port"),
		chromedp.WaitVisible("#port-number", chromedp.ByQuery),
		chromedp.OuterHTML(`form[action="/port"]`, &formHTML, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("loading the port check form without JavaScript: %v", err)
	}
	if !strings.Contains(formHTML, `method="get"`) || !strings.Contains(formHTML, `action="/port"`) || !strings.Contains(formHTML, `name="port"`) {
		t.Errorf("port check form lacks its native GET contract: %s", formHTML)
	}
}

func TestNoJSPortCheckResultRendersReachability(t *testing.T) {
	ctx := noJSTab(t)
	host, port, err := net.SplitHostPort(strings.TrimPrefix(baseURL, "http://"))
	if err != nil || host != "127.0.0.1" {
		t.Fatalf("parsing E2E server address %q: %v", baseURL, err)
	}

	var result, address string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/port?port="+port),
		chromedp.WaitVisible("#port-result-heading", chromedp.ByQuery),
		chromedp.Text(".status-ok", &result, chromedp.ByQuery),
		chromedp.Text(".ip-address", &address, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("checking the E2E server's listening port without JavaScript: %v", err)
	}
	if !strings.Contains(strings.ToLower(result), "reachable") {
		t.Errorf("no-JS port-check result = %q, want reachable status", result)
	}
	if strings.TrimSpace(address) != host {
		t.Errorf("no-JS port-check address = %q, want %q", address, host)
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

func TestNoJSCompatibilityProfileLookupReturnsItsDocumentedValue(t *testing.T) {
	ctx := noJSTab(t)
	var bodyText string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/compat/ipinfo.io/8.8.8.8"),
		chromedp.WaitReady("body", chromedp.ByQuery),
		chromedp.Text("body", &bodyText, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("opening the ipinfo.io compatibility response without JavaScript: %v", err)
	}
	var payload map[string]string
	if err := json.Unmarshal([]byte(bodyText), &payload); err != nil || payload["ip"] != "8.8.8.8" {
		t.Fatalf("no-JS ipinfo.io compatibility payload = %q, decode error=%v", bodyText, err)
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

func TestNoJSSecurityReportSubmissionShowsTrackingReceipt(t *testing.T) {
	ctx := noJSTab(t)
	assertSecurityReportSubmissionBrowser(t, ctx)
}

func TestNoJSPublicAbuseDMCAAndPrivacyReportsSubmit(t *testing.T) {
	ctx := noJSTab(t)
	assertPublicReportTypesBrowser(t, ctx)
}

func TestNoJSPreferencesResetPopoverCanBeCancelled(t *testing.T) {
	ctx := noJSTab(t)
	var popoverOpen bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/server/preferences"),
		chromedp.WaitVisible("main", chromedp.ByQuery),
		chromedp.Click(`[popovertarget="preferences-reset-popover"]`, chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('#preferences-reset-popover')?.matches(':popover-open') === true`, &popoverOpen),
	); err != nil {
		t.Fatalf("opening reset popover without JavaScript: %v", err)
	}
	if !popoverOpen {
		t.Fatal("reset popover did not open without JavaScript")
	}
	if err := chromedp.Run(ctx,
		chromedp.Click(`[popovertargetaction="hide"]`, chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('#preferences-reset-popover')?.matches(':popover-open') === true`, &popoverOpen),
	); err != nil {
		t.Fatalf("cancelling reset popover without JavaScript: %v", err)
	}
	if popoverOpen {
		t.Fatal("cancel left the reset popover open")
	}
}

func waitForContactPageState(t *testing.T, ctx context.Context, description, selector string, actions ...chromedp.Action) {
	t.Helper()
	waitCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	events := make(chan string, 64)
	chromedp.ListenTarget(ctx, func(event any) {
		switch e := event.(type) {
		case *network.EventRequestWillBeSent:
			if strings.Contains(e.Request.URL, "/server/contact") {
				select {
				case events <- fmt.Sprintf("request %s %s", e.Request.Method, e.Request.URL):
				default:
				}
			}
		case *network.EventResponseReceived:
			if strings.Contains(e.Response.URL, "/server/contact") {
				select {
				case events <- fmt.Sprintf("response %s %d", e.Response.URL, e.Response.Status):
				default:
				}
			}
		case *network.EventLoadingFailed:
			select {
			case events <- fmt.Sprintf("network failure %s: %s", e.RequestID, e.ErrorText):
			default:
			}
		}
	})
	if err := chromedp.Run(ctx, network.Enable()); err != nil {
		t.Fatalf("enabling contact request diagnostics: %v", err)
	}
	var submittedFieldNames string
	_ = chromedp.Run(ctx, chromedp.Evaluate(`JSON.stringify([...new FormData(document.querySelector('form[action="/server/contact"]')).keys()].sort())`, &submittedFieldNames))
	var ready bool
	actions = append(actions, chromedp.Poll(fmt.Sprintf("!!document.querySelector(%q)", selector), &ready, chromedp.WithPollingInterval(100*time.Millisecond)))
	err := chromedp.Run(waitCtx, actions...)
	if err == nil && ready {
		return
	}
	recoveryCtx, cancelRecovery := context.WithTimeout(ctx, 10*time.Second)
	recoveryErr := chromedp.Run(recoveryCtx, chromedp.WaitVisible(selector, chromedp.ByQuery))
	cancelRecovery()
	if recoveryErr == nil {
		return
	}
	var pageState string
	_ = chromedp.Run(ctx, chromedp.Evaluate(`JSON.stringify({url: location.href, main: document.querySelector('main')?.innerText.slice(0, 1200) || '', alerts: [...document.querySelectorAll('.alert')].map(alert => alert.innerText), forms: [...document.querySelectorAll('form[action="/server/contact"]')].map(form => ({step: form.querySelector('[name="step"]')?.value, valid: form.checkValidity(), confirmed: form.querySelector('[name="confirmed"]')?.checked, buttons: [...form.querySelectorAll('button')].map(button => ({text: button.innerText, disabled: button.disabled}))}))})`, &pageState))
	var requestEvents []string
	for len(events) > 0 {
		requestEvents = append(requestEvents, <-events)
	}
	if serverLog, readErr := os.ReadFile(filepath.Join(artifactDir, "server.log")); readErr == nil {
		for _, line := range strings.Split(string(serverLog), "\n") {
			if strings.Contains(line, "contact.spam_blocked reason=") {
				if match := regexp.MustCompile(`contact\.spam_blocked reason=([a-z_]+)`).FindStringSubmatch(line); len(match) == 2 {
					requestEvents = append(requestEvents, "server rejection reason="+match[1])
				}
			}
			if strings.Contains(line, "CSRF validation failed") {
				requestEvents = append(requestEvents, "server rejected CSRF")
			}
		}
	}
	if logFiles, readErr := os.ReadDir(filepath.Join(filepath.Dir(artifactDir), "logs")); readErr == nil {
		for _, entry := range logFiles {
			if entry.IsDir() {
				continue
			}
			logData, readErr := os.ReadFile(filepath.Join(filepath.Dir(artifactDir), "logs", entry.Name()))
			if readErr != nil {
				continue
			}
			for _, line := range strings.Split(string(logData), "\n") {
				if match := regexp.MustCompile(`contact\.spam_blocked reason=([a-z_]+)`).FindStringSubmatch(line); len(match) == 2 {
					requestEvents = append(requestEvents, "server rejection reason="+match[1])
				}
			}
		}
	}
	t.Fatalf("%s: waiting for %s: %v; recovery wait: %v; submitted field names: %s; page state: %s; request events: %v", description, selector, err, recoveryErr, submittedFieldNames, pageState, requestEvents)
}

func checkContactCheckbox(t *testing.T, ctx context.Context, selector, description string) {
	t.Helper()
	var checked bool
	if err := chromedp.Run(ctx,
		chromedp.Focus(selector, chromedp.ByQuery),
		chromedp.KeyEvent(" "),
		chromedp.Evaluate(fmt.Sprintf(`document.querySelector(%q)?.checked === true`, selector), &checked),
	); err != nil {
		t.Fatalf("checking %s: %v", description, err)
	}
	if !checked {
		t.Fatalf("checkbox did not become checked for %s", description)
	}
}

func confirmContactReview(t *testing.T, ctx context.Context, description string) {
	t.Helper()
	checkContactCheckbox(t, ctx, `form[action="/server/contact"] input[name="confirmed"]`, "report confirmation for "+description)
}

func assertPublicReportTypesBrowser(t *testing.T, ctx context.Context) {
	t.Helper()
	if err := chromedp.Run(ctx,
		chromedp.Navigate(canonicalE2EOrigin()+"/"),
		chromedp.WaitVisible(`[data-action="consent-accept"]`, chromedp.ByQuery),
		chromedp.Click(`[data-action="consent-accept"]`, chromedp.ByQuery),
		chromedp.WaitVisible("#ip-address", chromedp.ByQuery),
	); err != nil {
		t.Fatalf("accepting cookie preferences before public report submissions without JavaScript: %v", err)
	}
	for i, reportType := range []string{"abuse", "dmca", "privacy"} {
		if err := chromedp.Run(ctx, network.SetExtraHTTPHeaders(network.Headers{"X-Forwarded-For": fmt.Sprintf("198.51.100.%d", i+10)})); err != nil {
			t.Fatalf("isolating %s report client IP: %v", reportType, err)
		}
		path := canonicalE2EOrigin() + "/server/contact?type=" + reportType
		var question string
		var requiredValidation bool
		if err := chromedp.Run(ctx,
			chromedp.Navigate(path),
			chromedp.WaitVisible("#contact-form-heading", chromedp.ByQuery),
			chromedp.Text("#captcha-question", &question, chromedp.ByQuery),
			chromedp.Evaluate(`document.querySelector('#name').required && document.querySelector('#name').validity.valueMissing`, &requiredValidation),
		); err != nil {
			t.Fatalf("opening %s report form without JavaScript: %v", reportType, err)
		}
		if !requiredValidation {
			t.Fatalf("%s report form lacks required-field validation", reportType)
		}
		answer, err := solveSimpleCaptcha(question)
		if err != nil {
			t.Fatalf("solving %s report CAPTCHA: %v", reportType, err)
		}
		actions := []chromedp.Action{
			chromedp.SendKeys("#name", "No-JS E2E Reporter", chromedp.ByQuery),
			chromedp.SendKeys("#email", "e2e-nojs-"+reportType+"@example.test", chromedp.ByQuery),
			chromedp.SendKeys("#subject", "No-JS deterministic "+reportType+" report", chromedp.ByQuery),
			chromedp.SendKeys("#message", "This no-JavaScript fixture validates the public report flow for "+reportType+".", chromedp.ByQuery),
		}
		switch reportType {
		case "abuse":
			actions = append(actions,
				chromedp.SendKeys("#reported_url", canonicalE2EOrigin()+"/server/about", chromedp.ByQuery),
				chromedp.SetValue("#reason", "other", chromedp.ByQuery),
			)
		case "dmca":
			actions = append(actions,
				chromedp.SendKeys("#reported_url", canonicalE2EOrigin()+"/server/about", chromedp.ByQuery),
				chromedp.SendKeys("#copyrighted_work", "Local E2E work description", chromedp.ByQuery),
				chromedp.SendKeys("#signature", "E2E Reporter", chromedp.ByQuery),
			)
		case "privacy":
			actions = append(actions, chromedp.SetValue("#request_kind", "access", chromedp.ByQuery))
		}
		actions = append(actions,
			chromedp.SendKeys("#captcha", answer, chromedp.ByQuery),
		)
		if err := chromedp.Run(ctx, actions...); err != nil {
			t.Fatalf("filling %s report form without JavaScript: %v", reportType, err)
		}
		if reportType == "dmca" {
			checkContactCheckbox(t, ctx, `[name="good_faith"]`, "DMCA good-faith statement")
			checkContactCheckbox(t, ctx, `[name="accuracy"]`, "DMCA accuracy statement")
		}
		time.Sleep(5 * time.Second)
		var receipt string
		waitForContactPageState(t, ctx, "submitting "+reportType+" report for review without JavaScript", "#contact-review-heading", chromedp.Click(`form[action="/server/contact"] button[type="submit"]`, chromedp.ByQuery))
		time.Sleep(5 * time.Second)
		confirmContactReview(t, ctx, reportType)
		waitForContactPageState(t, ctx, "confirming "+reportType+" report without JavaScript", "#contact-section-1",
			chromedp.Focus(`form[action="/server/contact"] button[type="submit"]`, chromedp.ByQuery),
			chromedp.KeyEvent("\r"),
		)
		if err := chromedp.Run(ctx, chromedp.Text("#contact-section-1", &receipt, chromedp.ByQuery)); err != nil {
			t.Fatalf("reading %s report receipt: %v", reportType, err)
		}
		if strings.TrimSpace(receipt) == "" {
			t.Errorf("%s report returned an empty submission receipt", reportType)
		}
	}
}

func assertSecurityReportSubmissionBrowser(t *testing.T, ctx context.Context) {
	t.Helper()
	var question string
	var captchaRequired bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(canonicalE2EOrigin()+securityReportFormPath(t)),
		chromedp.WaitVisible("#contact-form-heading", chromedp.ByQuery),
		chromedp.Text("#captcha-question", &question, chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('#captcha').required && document.querySelector('#captcha').validity.valueMissing`, &captchaRequired),
	); err != nil {
		t.Fatalf("opening security report form: %v", err)
	}
	if !captchaRequired {
		t.Fatal("security report form did not expose the empty CAPTCHA as a required validation error")
	}
	answer, err := solveSimpleCaptcha(question)
	if err != nil {
		t.Fatalf("solving security report CAPTCHA: %v", err)
	}
	if err := chromedp.Run(ctx,
		chromedp.SendKeys("#name", "E2E Researcher", chromedp.ByQuery),
		chromedp.SendKeys("#email", "researcher@example.test", chromedp.ByQuery),
		chromedp.SendKeys("#affected-component", "frontend", chromedp.ByQuery),
		chromedp.SetValue("#severity", "high", chromedp.ByQuery),
		chromedp.SendKeys("#summary", "Deterministic browser E2E security report", chromedp.ByQuery),
		chromedp.SendKeys("#steps-to-reproduce", "Open this form and submit the local fixture.", chromedp.ByQuery),
		chromedp.SendKeys("#impact", "The report should receive a private tracking ID.", chromedp.ByQuery),
		chromedp.SendKeys("#captcha", answer, chromedp.ByQuery),
		chromedp.Click(`[name="coordinated_disclosure_agreement"]`, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("filling security report form: %v", err)
	}
	time.Sleep(5 * time.Second)
	waitForContactPageState(t, ctx, "submitting security report for review", "#contact-review-heading",
		chromedp.Click(`form[action="/server/contact"] button[type="submit"]`, chromedp.ByQuery),
	)
	var review string
	if err := chromedp.Run(ctx, chromedp.Text(`section[aria-labelledby="contact-review-heading"]`, &review, chromedp.ByQuery)); err != nil {
		t.Fatalf("reading security report review: %v", err)
	}
	if !strings.Contains(review, "Deterministic browser E2E security report") {
		t.Fatalf("security report review omitted its summary: %q", review)
	}
	time.Sleep(5 * time.Second)
	confirmContactReview(t, ctx, "security")
	waitForContactPageState(t, ctx, "confirming security report", "#contact-section-2",
		chromedp.Focus(`form[action="/server/contact"] button[type="submit"]`, chromedp.ByQuery),
		chromedp.KeyEvent("\r"),
	)
	var receipt string
	if err := chromedp.Run(ctx, chromedp.Text(`.section-card[role="status"]`, &receipt, chromedp.ByQuery)); err != nil {
		t.Fatalf("reading security report receipt: %v", err)
	}
	if !strings.Contains(receipt, "sec_") {
		t.Fatalf("security report receipt has no tracking ID: %q", receipt)
	}
}

func TestNoJSGeoIPMapKeepsLookupFieldsAndCoordinateFallbackWhenTileFails(t *testing.T) {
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
	if !strings.Contains(coordinates, "Fixture City") || !strings.Contains(coordinates, "Example") || !strings.Contains(coordinates, "fixture.ptr.example.test") {
		t.Errorf("no-JS lookup page lost deterministic GeoIP fields: %q", coordinates)
	}
	if !strings.Contains(tileSource, "/6/") {
		t.Errorf("no-JS map tile URL is %q, want configured zoom 6", tileSource)
	}
}

func TestNoJSThreatFixtureRendersVPNProxyAndTorExitResults(t *testing.T) {
	ctx := noJSTab(t)
	assertThreatFixtureBrowser(t, ctx, newThreatFixtureServer(t))
}

func assertThreatFixtureBrowser(t *testing.T, ctx context.Context, appURL string) {
	t.Helper()
	var vpnResult, torResult, proxyJSON string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(appURL+"/?ip=8.8.8.8"),
		chromedp.Text("main", &vpnResult, chromedp.ByQuery),
		chromedp.Navigate(appURL+"/?ip=8.8.4.4"),
		chromedp.Text("main", &torResult, chromedp.ByQuery),
		chromedp.Navigate(appURL+"/api/v1/ip/1.1.1.1"),
		chromedp.WaitReady("body", chromedp.ByQuery),
		chromedp.Text("body", &proxyJSON, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("checking deterministic threat fixture without JavaScript: %v", err)
	}
	if !strings.Contains(vpnResult, "VPN / Proxy") || !strings.Contains(vpnResult, "true") {
		t.Errorf("no-JS VPN result is missing: %q", vpnResult)
	}
	if !strings.Contains(torResult, "Tor Exit Node") || !strings.Contains(torResult, "true") {
		t.Errorf("no-JS Tor exit result is missing: %q", torResult)
	}
	if !strings.Contains(proxyJSON, `"is_proxy": true`) {
		t.Errorf("no-JS proxy API result is missing: %q", proxyJSON)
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
