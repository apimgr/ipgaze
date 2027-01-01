//go:build e2e

// Tier 3 of AI.md PART 28 "Browser E2E Testing": a real Chromium with
// JavaScript enabled. These tests cover the enhanced behaviour layered on top
// of the server-rendered pages, plus the universal requirements the spec puts
// on every project — zero console errors or warnings, zero failed asset requests, working
// theme switching with real computed-style changes, and a usable 375x812
// mobile layout.
package e2e

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

var browserPagePaths = []string{
	"/",
	"/port",
	"/port/80",
	"/server",
	"/server/about",
	"/server/help",
	"/server/help/mcp",
	"/server/privacy",
	"/server/terms",
	"/server/contact",
	"/server/dpo",
	"/server/security",
	"/server/security/policy",
	"/server/security/thanks",
	"/server/healthz",
	"/healthz",
	"/server/preferences",
	"/server/preferences/tokens",
	"/server/preferences/sync",
	"/server/docs/swagger",
	"/server/docs/graphql",
	"/debug/components",
	"/debug/error500",
	"/definitely-not-a-real-page",
}

const securityReportStatusMarker = "/server/security/report/__valid_status_report__"

func browserPagePathsForTest(t *testing.T) []string {
	t.Helper()
	paths := append([]string(nil), browserPagePaths...)
	return append(paths, securityReportStatusMarker)
}

func resolveBrowserPagePath(t *testing.T, page string) string {
	t.Helper()
	if page != securityReportStatusMarker {
		return page
	}
	statusPath, err := seedSecurityReportStatusRoute()
	if err != nil {
		t.Fatalf("seeding valid security report status page: %v", err)
	}
	return statusPath
}

func TestFullJSSecurityReportFormRenders(t *testing.T) {
	ctx := newBrowserContext(t)
	assertSecurityReportFormBrowser(t, ctx)
}

func TestFullJSSecurityReportSubmissionShowsTrackingReceipt(t *testing.T) {
	ctx := newBrowserContext(t)
	assertSecurityReportSubmissionBrowser(t, ctx)
}

func TestBrowserPublicAbuseDMCAAndPrivacyReportsSubmit(t *testing.T) {
	ctx := newBrowserContext(t)
	assertPublicReportTypesBrowser(t, ctx)
}

func TestKeyboardSkipLinksAreFirstFocusableElements(t *testing.T) {
	ctx := newBrowserContext(t)
	var firstHref, secondHref string
	var firstActive, secondActive string
	var keyEvents string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/"),
		chromedp.Evaluate(`window.__e2eKeys = []; document.addEventListener('keydown', event => window.__e2eKeys.push({key: event.key, code: event.code, active: document.activeElement?.id || document.activeElement?.className || document.activeElement?.tagName, prevented: event.defaultPrevented}), true)`, nil),
		chromedp.KeyEvent(kb.Tab),
		chromedp.Evaluate(`document.activeElement?.getAttribute('href') || ''`, &firstHref),
		chromedp.Evaluate(`document.activeElement?.outerHTML.slice(0, 240) || ''`, &firstActive),
		chromedp.KeyEvent(kb.Tab),
		chromedp.Evaluate(`document.activeElement?.getAttribute('href') || ''`, &secondHref),
		chromedp.Evaluate(`document.activeElement?.outerHTML.slice(0, 240) || ''`, &secondActive),
		chromedp.Evaluate(`JSON.stringify(window.__e2eKeys)`, &keyEvents),
	); err != nil {
		t.Fatalf("checking keyboard skip-link order: %v", err)
	}
	if firstHref != "#main-content" || secondHref != "#navigation" {
		t.Fatalf("skip links are not the first keyboard stops in order: first=%q (%s) second=%q (%s) keys=%s", firstHref, firstActive, secondHref, secondActive, keyEvents)
	}
}

func TestKeyboardFocusIndicatorIsVisibleAfterSkipLinks(t *testing.T) {
	ctx := newBrowserContext(t)
	var focusState struct {
		SiteBrandFocused bool   `json:"siteBrandFocused"`
		ActiveElement    string `json:"activeElement"`
		BoxShadow        string `json:"boxShadow"`
		OutlineStyle     string `json:"outlineStyle"`
	}
	if err := chromedp.Run(ctx, chromedp.Navigate(baseURL+"/server/about")); err != nil {
		t.Fatalf("opening page for keyboard focus check: %v", err)
	}
	for range 10 {
		if err := chromedp.Run(ctx,
			chromedp.KeyEvent(kb.Tab),
			chromedp.Evaluate(`document.activeElement?.matches('.site-brand') === true`, &focusState.SiteBrandFocused),
		); err != nil {
			t.Fatalf("advancing keyboard focus: %v", err)
		}
		if focusState.SiteBrandFocused {
			break
		}
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`({
		  siteBrandFocused: document.activeElement?.matches('.site-brand') === true,
		  activeElement: document.activeElement?.outerHTML.slice(0, 240) || '',
		  boxShadow: getComputedStyle(document.activeElement).boxShadow,
		  outlineStyle: getComputedStyle(document.activeElement).outlineStyle
		})`, &focusState)); err != nil {
		t.Fatalf("checking keyboard focus indicator: %v", err)
	}
	if !focusState.SiteBrandFocused || (focusState.BoxShadow == "none" || focusState.BoxShadow == "") && (focusState.OutlineStyle == "none" || focusState.OutlineStyle == "") {
		t.Fatalf("keyboard focus is missing a visible indicator: %+v", focusState)
	}
}

func TestPageLoadFocusesMainContentUnlessFieldHasAutofocus(t *testing.T) {
	ctx := newBrowserContext(t)
	var mainFocused bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/server/about"),
		chromedp.Evaluate(`document.activeElement?.id === 'main-content'`, &mainFocused),
	); err != nil {
		t.Fatalf("checking main-content focus on page load: %v", err)
	}
	if !mainFocused {
		t.Fatal("page load did not focus the main content landmark")
	}

	var invalidFieldFocused bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/server/preferences/tokens?status=invalid"),
		chromedp.Evaluate(`document.activeElement?.hasAttribute('autofocus') === true`, &invalidFieldFocused),
	); err != nil {
		t.Fatalf("checking invalid-field focus precedence: %v", err)
	}
	if !invalidFieldFocused {
		t.Fatal("page-load handling displaced the server-selected invalid field")
	}
}

func TestToastAnnouncementsUseSeverityWithoutMovingFocus(t *testing.T) {
	ctx := newBrowserContext(t)
	var announcementState struct {
		MainStillFocused bool   `json:"mainStillFocused"`
		SuccessRole      string `json:"successRole"`
		SuccessLive      string `json:"successLive"`
		ErrorRole        string `json:"errorRole"`
		ErrorLive        string `json:"errorLive"`
	}
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/server/about"),
		chromedp.Evaluate(`(() => {
		  showToast('Saved', 'success');
		  showToast('Failed', 'error');
		  const success = document.querySelector('.toast-success');
		  const error = document.querySelector('.toast-error');
		  return {
		    mainStillFocused: document.activeElement?.id === 'main-content',
		    successRole: success?.getAttribute('role') || '',
		    successLive: success?.getAttribute('aria-live') || '',
		    errorRole: error?.getAttribute('role') || '',
		    errorLive: error?.getAttribute('aria-live') || ''
		  };
		})()`, &announcementState),
	); err != nil {
		t.Fatalf("checking toast announcement behavior: %v", err)
	}
	if !announcementState.MainStillFocused || announcementState.SuccessRole != "status" || announcementState.SuccessLive != "polite" || announcementState.ErrorRole != "alert" || announcementState.ErrorLive != "assertive" {
		t.Fatalf("toast announcement state = %+v", announcementState)
	}
}

func TestPreferencesResetPopoverOpensAndReturnsKeyboardFocus(t *testing.T) {
	ctx := newBrowserContext(t)
	var popoverPresent bool
	var popoverOpen bool
	var popoverOpenAfterClose bool
	var activeTriggerAfterClose bool
	var activeAfterClose string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/server/preferences"),
		chromedp.WaitVisible("main", chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('[popovertarget="preferences-reset-popover"]')?.getAttribute('type') === 'button' && document.querySelector('#preferences-reset-popover[popover]') !== null`, &popoverPresent),
		chromedp.Click(`[popovertarget="preferences-reset-popover"]`, chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('#preferences-reset-popover')?.matches(':popover-open') === true`, &popoverOpen),
		chromedp.KeyEvent(kb.Escape),
		chromedp.Evaluate(`document.activeElement?.matches('[popovertarget="preferences-reset-popover"]') === true`, &activeTriggerAfterClose),
		chromedp.Evaluate(`document.activeElement?.outerHTML.slice(0, 240) || ''`, &activeAfterClose),
		chromedp.Evaluate(`document.querySelector('#preferences-reset-popover')?.matches(':popover-open') === true`, &popoverOpenAfterClose),
	); err != nil {
		t.Fatalf("checking native reset popover keyboard behavior: %v", err)
	}
	if !popoverPresent || !popoverOpen || popoverOpenAfterClose || !activeTriggerAfterClose {
		t.Fatalf("popover keyboard behavior: present=%t openOnTrigger=%t openAfterClose=%t focusReturned=%t activeAfterClose=%s", popoverPresent, popoverOpen, popoverOpenAfterClose, activeTriggerAfterClose, activeAfterClose)
	}
}

func TestFullJSGeoIPLookupFieldsAndMapMarkFailedTileUnavailable(t *testing.T) {
	appURL := newMapFixtureServer(t)
	ctx := newBrowserContext(t)
	var coordinates string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(appURL+"/?ip=8.8.8.8"),
		chromedp.WaitVisible(".map-preview", chromedp.ByQuery),
		chromedp.ScrollIntoView(".map-preview", chromedp.ByQuery),
		chromedp.WaitVisible(`.map-preview[data-map-status="unavailable"]`, chromedp.ByQuery),
		chromedp.Text("main", &coordinates, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("handling failed GeoIP map tile in browser: %v", err)
	}
	var tileHidden bool
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelector('.map-tile').hidden`, &tileHidden)); err != nil {
		t.Fatalf("checking failed tile visibility: %v", err)
	}
	if !tileHidden {
		t.Error("failed map tile remains visible after the unavailable fallback")
	}
	if !strings.Contains(coordinates, "37.7749") || !strings.Contains(coordinates, "-122.4194") || !strings.Contains(coordinates, "Fixture City") || !strings.Contains(coordinates, "Example") || !strings.Contains(coordinates, "fixture.ptr.example.test") {
		t.Errorf("failed map tile hid deterministic GeoIP lookup fields: %q", coordinates)
	}
}

func TestBrowserThreatFixtureRendersVPNProxyAndTorExitResults(t *testing.T) {
	ctx := newBrowserContext(t)
	assertThreatFixtureBrowser(t, ctx, newThreatFixtureServer(t))
}

func TestBrowserDefaultCurlExampleUsesWidgetPreference(t *testing.T) {
	ctx := newBrowserContext(t)
	consent := url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1}`)
	if err := chromedp.Run(ctx,
		network.SetCookie("cookie_consent", consent).WithURL(baseURL),
		network.SetCookie("ipgaze_pref_widget", "country").WithURL(baseURL),
		chromedp.Navigate(baseURL+"/"),
		chromedp.WaitVisible("#widget-select", chromedp.ByQuery),
	); err != nil {
		t.Fatalf("loading the consented default widget preference: %v", err)
	}
	var selected, command string
	if err := chromedp.Run(ctx,
		chromedp.Evaluate(`document.querySelector('#widget-select').value`, &selected),
		chromedp.Text("#command", &command, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("reading selected curl example: %v", err)
	}
	if selected != "country" || !strings.HasSuffix(command, "/country'") {
		t.Fatalf("default curl example preference = %q, command=%q", selected, command)
	}
	if err := chromedp.Run(ctx,
		chromedp.Evaluate(`(() => { const select = document.querySelector('#widget-select'); select.value = 'port'; select.dispatchEvent(new Event('change', {bubbles: true})); })()`, nil),
		chromedp.Text("#command", &command, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("changing curl example in browser: %v", err)
	}
	if !strings.HasSuffix(command, "/port/80'") {
		t.Fatalf("selected port curl example = %q", command)
	}
}

func assertSecurityReportFormBrowser(t *testing.T, ctx context.Context) {
	t.Helper()
	path := securityReportFormPath(t)
	var heading, securityID string
	var hasTypeField bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(canonicalE2EOrigin()+path),
		chromedp.WaitVisible("#contact-form-heading", chromedp.ByQuery),
		chromedp.Text("#contact-form-heading", &heading, chromedp.ByQuery),
		chromedp.AttributeValue(`[name="security_id"]`, "value", &securityID, nil, chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('[name="type"]') !== null`, &hasTypeField),
	); err != nil {
		t.Fatalf("rendering the security report form: %v", err)
	}
	if strings.TrimSpace(heading) == "" || strings.TrimSpace(securityID) == "" {
		t.Fatalf("security report form lacks its heading or security id: heading=%q id_present=%t", heading, strings.TrimSpace(securityID) != "")
	}
	if hasTypeField {
		t.Error("security report form includes the forbidden type field")
	}
}

var simpleCaptchaPattern = regexp.MustCompile(`(\d+)\s*([+-])\s*(\d+)`)

func solveSimpleCaptcha(question string) (string, error) {
	parts := simpleCaptchaPattern.FindStringSubmatch(question)
	if len(parts) != 4 {
		return "", fmt.Errorf("question %q does not contain the expected arithmetic challenge", question)
	}
	left, err := strconv.Atoi(parts[1])
	if err != nil {
		return "", err
	}
	right, err := strconv.Atoi(parts[3])
	if err != nil {
		return "", err
	}
	if parts[2] == "-" {
		left -= right
	} else {
		left += right
	}
	return strconv.Itoa(left), nil
}

// pageWatcher collects the console errors and failed network requests a page
// produced, which are the two "zero tolerance" signals of Tier 3.
type pageWatcher struct {
	mu              sync.Mutex
	consoleProblems []string
	failedRequests  []string
	requestURLs     map[network.RequestID]string
}

// watchPage subscribes to the console and network events of a tab. Call it
// before the first navigation so nothing is missed.
func watchPage(t *testing.T, ctx context.Context) *pageWatcher {
	t.Helper()
	watcher := &pageWatcher{requestURLs: map[network.RequestID]string{}}

	chromedp.ListenTarget(ctx, func(event any) {
		switch ev := event.(type) {
		case *runtime.EventExceptionThrown:
			watcher.mu.Lock()
			watcher.consoleProblems = append(watcher.consoleProblems, ev.ExceptionDetails.Error())
			watcher.mu.Unlock()
		case *runtime.EventConsoleAPICalled:
			if ev.Type != runtime.APITypeError && ev.Type != runtime.APITypeAssert && ev.Type != runtime.APITypeWarning {
				return
			}
			parts := make([]string, 0, len(ev.Args))
			for _, arg := range ev.Args {
				message := strings.TrimSpace(string(arg.Value))
				if message == "" {
					message = arg.Description
				}
				if message == "" {
					message = string(arg.Type)
				}
				parts = append(parts, message)
			}
			watcher.mu.Lock()
			watcher.consoleProblems = append(watcher.consoleProblems, strings.Join(parts, " "))
			watcher.mu.Unlock()
		case *network.EventRequestWillBeSent:
			watcher.mu.Lock()
			watcher.requestURLs[ev.RequestID] = ev.Request.URL
			watcher.mu.Unlock()
		case *network.EventResponseReceived:
			if ev.Response.Status < 400 || ev.Type == network.ResourceTypeDocument {
				return
			}
			watcher.mu.Lock()
			watcher.failedRequests = append(watcher.failedRequests,
				fmt.Sprintf("%s -> HTTP %d", ev.Response.URL, ev.Response.Status))
			watcher.mu.Unlock()
		case *network.EventLoadingFailed:
			watcher.mu.Lock()
			url := watcher.requestURLs[ev.RequestID]
			if url != "" && !ev.Canceled {
				watcher.failedRequests = append(watcher.failedRequests,
					fmt.Sprintf("%s -> %s", url, ev.ErrorText))
			}
			watcher.mu.Unlock()
		}
	})

	if err := chromedp.Run(ctx, network.Enable()); err != nil {
		t.Fatalf("enabling network events: %v", err)
	}
	return watcher
}

// report fails the test with everything the watcher saw on the given page.
func (w *pageWatcher) report(t *testing.T, page string) {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, message := range w.consoleProblems {
		t.Errorf("%s: console error or warning: %s", page, message)
	}
	for _, message := range w.failedRequests {
		t.Errorf("%s: failed request: %s", page, message)
	}
}

// reset clears collected events so one tab can be reused across pages.
func (w *pageWatcher) reset() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.consoleProblems = nil
	w.failedRequests = nil
}

func TestBrowserEveryPageLoadsCleanly(t *testing.T) {
	ctx := newBrowserContext(t)
	watcher := watchPage(t, ctx)
	pages := browserPagePathsForTest(t)

	if err := chromedp.Run(ctx, network.SetExtraHTTPHeaders(network.Headers{"Authorization": "Bearer " + e2eOperatorToken})); err != nil {
		t.Fatalf("setting the isolated debug bearer token: %v", err)
	}

	for _, page := range pages {
		pagePath := resolveBrowserPagePath(t, page)
		watcher.reset()
		var issues []string
		if err := chromedp.Run(ctx,
			chromedp.Navigate(baseURL+pagePath),
			chromedp.WaitVisible("main", chromedp.ByQuery),
			// The app script registers the service worker and wires up
			// enhancements asynchronously; give it a beat to fail loudly
			// if it is going to.
			chromedp.Sleep(500*time.Millisecond),
			chromedp.Evaluate(`(() => {
			  const issues = [];
			  const text = document.body.innerText;
			  const translationKey = text.match(/^[a-z][a-z_]*(?:\.[a-z][a-z_]*)+$/m);
			  if (translationKey) issues.push('visible text contains translation key ' + translationKey[0]);
			  const visibleContent = document.body.cloneNode(true);
			  visibleContent.querySelectorAll('code, pre').forEach(element => element.remove());
			  const placeholder = visibleContent.innerText.match(/undefined|null|NaN|\[object Object\]|\{\{|\bTODO\b/);
			  if (placeholder) issues.push('visible text contains raw placeholder ' + placeholder[0]);
			  document.querySelectorAll('select').forEach((control, index) => {
			    if (control.options.length === 0) issues.push('select ' + index + ' has no options');
			  });
			  document.querySelectorAll('input:not([type=hidden]), select, textarea').forEach((control, index) => {
			    const labelled = control.labels?.length || control.getAttribute('aria-label') || control.getAttribute('aria-labelledby');
			    if (!labelled) issues.push('form control ' + index + ' has no label');
			  });
			  return issues;
			})()`, &issues),
		); err != nil {
			t.Errorf("loading %s with JavaScript: %v", page, err)
			continue
		}
		for _, issue := range issues {
			t.Errorf("%s: %s", page, issue)
		}
		watcher.report(t, page)
	}
}

func TestBrowserServiceWorkerReplacesPreviousBuildAndRecoversOnline(t *testing.T) {
	workerClient := &http.Client{Timeout: 10 * time.Second}
	workerResponse, err := workerClient.Get(baseURL + "/sw.js")
	if err != nil {
		t.Fatalf("fetching current service worker: %v", err)
	}
	currentWorker, err := io.ReadAll(workerResponse.Body)
	closeErr := workerResponse.Body.Close()
	if err != nil {
		t.Fatalf("reading current service worker: %v", err)
	}
	if closeErr != nil {
		t.Fatalf("closing current service worker response: %v", closeErr)
	}

	const versionMarker = "const CACHE_VERSION = '"
	versionStart := strings.Index(string(currentWorker), versionMarker)
	if versionStart < 0 {
		t.Fatal("current service worker has no CACHE_VERSION")
	}
	versionStart += len(versionMarker)
	versionEnd := strings.IndexByte(string(currentWorker[versionStart:]), '\'')
	if versionEnd < 0 {
		t.Fatal("current service worker has an unterminated CACHE_VERSION")
	}
	currentStamp := string(currentWorker[versionStart : versionStart+versionEnd])
	previousStamp := "previous-" + currentStamp
	previousWorker := strings.Replace(string(currentWorker), versionMarker+currentStamp+"';", versionMarker+previousStamp+"';", 1)
	if previousWorker == string(currentWorker) {
		t.Fatal("could not construct the previous service worker")
	}

	upstream, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("parsing current server URL: %v", err)
	}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	servingPreviousWorker := atomic.Bool{}
	servingPreviousWorker.Store(true)
	proxy.ModifyResponse = func(response *http.Response) error {
		if response.Request.URL.Path != "/sw.js" || !servingPreviousWorker.Load() {
			return nil
		}
		if err := response.Body.Close(); err != nil {
			return err
		}
		response.Body = io.NopCloser(strings.NewReader(previousWorker))
		response.ContentLength = int64(len(previousWorker))
		response.Header.Set("Content-Length", fmt.Sprintf("%d", len(previousWorker)))
		response.Header.Del("Content-Encoding")
		return nil
	}
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sw.js" {
			r.Header.Del("If-None-Match")
			r.Header.Del("If-Modified-Since")
			r.Header.Del("Accept-Encoding")
		}
		proxy.ServeHTTP(w, r)
	}))
	defer proxyServer.Close()

	ctx := newBrowserContext(t)
	watcher := watchPage(t, ctx)
	if err := chromedp.Run(ctx, network.SetCookie("cookie_consent", url.PathEscape(`{"preferences":true,"analytics":true}`)).WithURL(proxyServer.URL)); err != nil {
		t.Fatalf("setting consent to isolate the dynamic update banner: %v", err)
	}
	emulateInstalledApp(t, ctx, proxyServer.URL, true)
	if err := chromedp.Run(ctx,
		chromedp.Navigate(proxyServer.URL+"/"),
		chromedp.WaitVisible("main", chromedp.ByQuery),
	); err != nil {
		t.Fatalf("loading the site with the previous worker: %v", err)
	}
	previousCache := "ipgaze-cache-" + previousStamp
	waitForBrowserCondition(t, ctx, "previous service worker installation", fmt.Sprintf(`(async () => {
	  const keys = await caches.keys();
	  return Boolean(navigator.serviceWorker.controller) && keys.includes(%q);
	})()`, previousCache))

	servingPreviousWorker.Store(false)
	if err := chromedp.Run(ctx, chromedp.Evaluate(`(async () => {
	  const registration = await navigator.serviceWorker.getRegistration('/');
	  if (!registration) { throw new Error('service worker registration missing'); }
	  await registration.update();
	  return true;
	})()`, nil)); err != nil {
		t.Fatalf("requesting the current service worker: %v", err)
	}

	currentCache := "ipgaze-cache-" + currentStamp
	currentStringsCache := "ipgaze-offline-strings-" + currentStamp
	waitForBrowserCondition(t, ctx, "installed app update prompt and dock reservation", `document.querySelector('[data-update-banner]') !== null && document.body.classList.contains('has-banner-dock')`)
	if err := chromedp.Run(ctx, chromedp.Click("[data-update-banner] .btn-primary", chromedp.ByQuery)); err != nil {
		t.Fatalf("accepting the installed-app worker update: %v", err)
	}
	waitForBrowserCondition(t, ctx, "current worker activation and previous cache cleanup", fmt.Sprintf(`(async () => {
	  const keys = await caches.keys();
	  return Boolean(navigator.serviceWorker.controller)
	    && keys.includes(%q)
	    && keys.includes(%q)
	    && !keys.includes(%q)
	    && !keys.includes(%q);
	})()`, currentCache, currentStringsCache, previousCache, "ipgaze-offline-strings-"+previousStamp))

	watcher.reset()
	var appStamp string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(proxyServer.URL+"/"),
		chromedp.WaitVisible("main", chromedp.ByQuery),
		chromedp.Evaluate(`(() => {
	  const script = document.querySelector('script[src*="/static/js/app.js"]');
	  return script ? new URL(script.src).searchParams.get('v') || '' : '';
	})()`, &appStamp),
	); err != nil {
		t.Fatalf("loading the site after worker activation: %v", err)
	}
	if appStamp != currentStamp {
		t.Errorf("HTML app.js stamp = %q, want current worker stamp %q", appStamp, currentStamp)
	}
	var dockReserved bool
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.body.classList.contains('has-banner-dock')`, &dockReserved)); err != nil {
		t.Errorf("checking the cleared update banner reservation: %v", err)
	} else if dockReserved {
		t.Error("body retained the banner reservation after the worker update reloaded the page")
	}
	watcher.report(t, "service worker update")

	servingPreviousWorker.Store(true)
	ordinaryCtx := newBrowserContext(t)
	ordinaryWatcher := watchPage(t, ordinaryCtx)
	emulateInstalledApp(t, ordinaryCtx, proxyServer.URL, true)
	if err := chromedp.Run(ordinaryCtx,
		chromedp.Navigate(proxyServer.URL+"/"),
		chromedp.WaitVisible("main", chromedp.ByQuery),
	); err != nil {
		t.Fatalf("installing the previous worker before ordinary-tab cleanup: %v", err)
	}
	waitForBrowserCondition(t, ordinaryCtx, "previous worker before ordinary-tab cleanup", fmt.Sprintf(`(async () => {
	  const keys = await caches.keys();
	  return Boolean(navigator.serviceWorker.controller) && keys.includes(%q);
	})()`, previousCache))
	emulateInstalledApp(t, ordinaryCtx, proxyServer.URL, false)
	if err := chromedp.Run(ordinaryCtx,
		chromedp.Navigate(proxyServer.URL+"/"),
		chromedp.WaitVisible("main", chromedp.ByQuery),
	); err != nil {
		t.Fatalf("loading the site in an ordinary browser tab: %v", err)
	}
	waitForBrowserCondition(t, ordinaryCtx, "ordinary-tab worker removal and cache cleanup", `(async () => {
	  const registration = await navigator.serviceWorker.getRegistration('/');
	  const keys = await caches.keys();
	  return !registration && !keys.some(key => key.startsWith('ipgaze-'));
	})()`)
	ordinaryWatcher.report(t, "ordinary tab service worker cleanup")
	servingPreviousWorker.Store(false)

	offlineCtx := newBrowserContext(t)
	if err := chromedp.Run(offlineCtx, network.Enable()); err != nil {
		t.Fatalf("enabling browser network controls: %v", err)
	}
	emulateInstalledApp(t, offlineCtx, proxyServer.URL, true)
	if err := chromedp.Run(offlineCtx,
		chromedp.Navigate(proxyServer.URL+"/"),
		chromedp.WaitVisible("main", chromedp.ByQuery),
	); err != nil {
		t.Fatalf("loading the site before offline recovery: %v", err)
	}
	if err := chromedp.Run(offlineCtx, network.OverrideNetworkState(true, 0, 0, 0)); err != nil {
		t.Fatalf("disconnecting browser network: %v", err)
	}
	if err := chromedp.Run(offlineCtx, chromedp.Navigate(proxyServer.URL+"/ip")); err != nil {
		t.Fatalf("navigating while offline: %v", err)
	}
	if err := chromedp.Run(offlineCtx, chromedp.Sleep(10*time.Second)); err != nil {
		t.Fatalf("holding browser offline for 10 seconds: %v", err)
	}
	if err := chromedp.Run(offlineCtx, network.OverrideNetworkState(false, 0, 0, 0)); err != nil {
		t.Fatalf("restoring browser network: %v", err)
	}
	waitForBrowserCondition(t, offlineCtx, "automatic recovery after network restoration", `(async () => {
	  return navigator.onLine && location.pathname === '/ip'
	    && !document.body.innerText.includes('This page could not be loaded');
	})()`)
}

func TestBrowserBannerDockDoesNotCoverFooter(t *testing.T) {
	ctx := newBrowserContext(t)
	var result struct {
		Reserved   bool    `json:"reserved"`
		FooterEdge float64 `json:"footerEdge"`
		DockEdge   float64 `json:"dockEdge"`
	}
	if err := chromedp.Run(ctx,
		emulation.SetDeviceMetricsOverride(320, 640, 1, false),
		chromedp.Navigate(baseURL+"/"),
		chromedp.WaitVisible(".cookie-banner", chromedp.ByQuery),
		chromedp.Evaluate(`(() => {
		  window.scrollTo(0, document.documentElement.scrollHeight);
		  const footer = document.querySelector('.site-footer');
		  const dock = document.querySelector('.banner-dock');
		  return {
		    reserved: document.body.classList.contains('has-banner-dock'),
		    footerEdge: footer.getBoundingClientRect().bottom,
		    dockEdge: dock.getBoundingClientRect().top
		  };
		})()`, &result),
	); err != nil {
		t.Fatalf("checking the footer with the consent banner open: %v", err)
	}
	if !result.Reserved || result.FooterEdge > result.DockEdge+1 {
		t.Errorf("banner dock covers footer: reserved=%v footer-bottom=%.1f dock-top=%.1f", result.Reserved, result.FooterEdge, result.DockEdge)
	}
}

func emulateInstalledApp(t *testing.T, ctx context.Context, origin string, installed bool) {
	t.Helper()
	var cookieAction chromedp.Action
	if installed {
		cookieAction = network.SetCookie("ipgaze_e2e_installed", "1").WithURL(origin)
	} else {
		cookieAction = network.DeleteCookies("ipgaze_e2e_installed").WithURL(origin)
	}
	if err := chromedp.Run(ctx, cookieAction); err != nil {
		t.Fatalf("setting installed-app mode: %v", err)
	}
	script := `(() => {
	  const nativeMatchMedia = window.matchMedia.bind(window);
	  const installed = document.cookie.split(';').some(cookie => cookie.trim() === 'ipgaze_e2e_installed=1');
	  window.matchMedia = query => query === '(display-mode: standalone)'
	    ? { matches: installed }
	    : nativeMatchMedia(query);
	})()`
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		_, err := page.AddScriptToEvaluateOnNewDocument(script).Do(ctx)
		return err
	})); err != nil {
		t.Fatalf("emulating installed-app display mode: %v", err)
	}
}

func waitForBrowserCondition(t *testing.T, ctx context.Context, description, expression string) {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		if err := chromedp.Run(ctx, chromedp.Evaluate(`(() => {
	  window.__ipgazeE2ECondition = false;
	  Promise.resolve(`+expression+`).then(value => {
	    window.__ipgazeE2ECondition = Boolean(value);
	  }).catch(() => {});
	  return true;
	})()`, nil)); err != nil {
			t.Fatalf("checking %s: %v", description, err)
		}
		if err := chromedp.Run(ctx, chromedp.Sleep(250*time.Millisecond)); err != nil {
			t.Fatalf("waiting for %s: %v", description, err)
		}
		var ready bool
		if err := chromedp.Run(ctx, chromedp.Evaluate(`window.__ipgazeE2ECondition === true`, &ready)); err != nil {
			t.Fatalf("checking %s: %v", description, err)
		}
		if ready {
			return
		}
	}
	var state map[string]any
	if err := chromedp.Run(ctx, chromedp.Evaluate(`
	  caches.keys().then(keys => { window.__ipgazeE2ECaches = keys; });
	  navigator.serviceWorker.getRegistration('/').then(registration => {
	    window.__ipgazeE2ERegistration = registration && {
	      active: registration.active && registration.active.state,
	      waiting: registration.waiting && registration.waiting.state,
	      installing: registration.installing && registration.installing.state
	    };
	  });
	  true;
	`, nil), chromedp.Sleep(250*time.Millisecond), chromedp.Evaluate(`({
	  controller: navigator.serviceWorker.controller && navigator.serviceWorker.controller.scriptURL,
	  registration: window.__ipgazeE2ERegistration || null,
	  caches: window.__ipgazeE2ECaches || []
	})`, &state)); err != nil {
		state = map[string]any{"diagnostic_error": err.Error()}
	}
	t.Fatalf("timed out waiting for %s; browser state: %s", description, state)
}

func TestBrowserPageOverflowAcrossThemesAndViewports(t *testing.T) {
	ctx := newBrowserContextWithTimeout(t, 10*time.Minute)
	pages := append(browserPagePathsForTest(t), "/?ip=2001:0db8:85a3:0000:0000:8a2e:0370:7334")
	if err := chromedp.Run(ctx, network.SetExtraHTTPHeaders(network.Headers{"Authorization": "Bearer " + e2eOperatorToken})); err != nil {
		t.Fatalf("setting the isolated debug bearer token: %v", err)
	}
	viewports := []struct {
		width  int64
		height int64
	}{
		{width: 320, height: 640},
		{width: 768, height: 1024},
		{width: 1280, height: 800},
	}
	for _, theme := range []string{"dark", "light"} {
		if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
			return network.SetCookie("theme", theme).WithURL(baseURL).Do(ctx)
		})); err != nil {
			t.Fatalf("setting %s theme cookie: %v", theme, err)
		}
		for _, viewport := range viewports {
			for _, page := range pages {
				pagePath := resolveBrowserPagePath(t, page)
				var issues []string
				var componentIssues []string
				err := chromedp.Run(ctx,
					emulation.SetDeviceMetricsOverride(viewport.width, viewport.height, 1, false),
					chromedp.Navigate(baseURL+pagePath),
					chromedp.WaitVisible("main", chromedp.ByQuery),
					chromedp.Sleep(300*time.Millisecond),
					chromedp.Evaluate(`(() => {
					  const issues = [];
					  document.documentElement.style.setProperty('overflow-x', 'visible', 'important');
					  document.body.style.setProperty('overflow-x', 'visible', 'important');
					  if (document.documentElement.scrollWidth > window.innerWidth) {
					    const offenders = [...document.querySelectorAll('body *')].filter(element => element.scrollWidth > element.clientWidth + 1).slice(0, 4).map(element => element.tagName.toLowerCase() + '.' + (typeof element.className === 'string' ? element.className.trim().replace(/\s+/g, '.') : '') + ':' + element.clientWidth + '/' + element.scrollWidth);
					    issues.push('horizontal overflow: ' + document.documentElement.scrollWidth + 'px > ' + window.innerWidth + 'px; ' + offenders.join(', '));
					  }
					  const theme = document.documentElement.className.match(/theme-(dark|light|auto)/)?.[1];
					  if (theme !== '`+theme+`') issues.push('rendered theme is ' + theme + ', want `+theme+`');
					  const ipRow = document.querySelector('.homepage-current-ip');
					  const ipValue = ipRow?.querySelector('.homepage-current-ip-value');
					  const copyButton = ipRow?.querySelector('.copy-btn');
					  if (window.location.pathname === '/' && window.location.search.startsWith('?ip=') && (!ipRow || !ipValue || !copyButton)) issues.push('homepage IP row, value, or copy control is missing');
					  if (ipRow && ipValue && copyButton) {
					    const valueStyle = getComputedStyle(ipValue);
					    const valueBox = ipValue.getBoundingClientRect();
					    const buttonBox = copyButton.getBoundingClientRect();
					    if (getComputedStyle(ipRow).flexWrap !== 'nowrap') issues.push('homepage IP and copy control must stay in one row');
					    if (valueStyle.whiteSpace !== 'nowrap' || !['auto', 'scroll'].includes(valueStyle.overflowX)) issues.push('homepage IP must use a single-line horizontal scroll box');
					    if (Math.abs((valueBox.top + valueBox.bottom) / 2 - (buttonBox.top + buttonBox.bottom) / 2) > 1) issues.push('homepage IP and copy control are not aligned on one row');
					    if (valueBox.left < ipRow.getBoundingClientRect().left - 1 || valueBox.right > ipRow.getBoundingClientRect().right + 1) issues.push('homepage IP scroll box extends beyond its row');
					  }
					  for (const element of document.querySelectorAll('body *')) {
					    if (element.matches('.sr-only, .skip-link:not(:focus)') || element.closest('[hidden], [popover]:not(:popover-open), #graphiql') || element.parentElement?.closest('.table-wrapper, .code-block, .onion-address, .i2p-address, .copy-value')) continue;
					    const style = getComputedStyle(element);
					    const box = element.getBoundingClientRect();
					    if (style.display === 'none' || style.visibility === 'hidden' || box.width === 0 || box.height === 0) continue;
					    if (style.position === 'fixed') continue;
					    if (box.left < -1 || box.right > window.innerWidth + 1) {
					        const scrollBox = element.closest('.code-block');
					        issues.push(element.tagName.toLowerCase() + (element.id ? '#' + element.id : '') + (element.className && typeof element.className === 'string' ? '.' + element.className.trim().replace(/\s+/g, '.') : '') + ' extends beyond the viewport (' + Math.round(box.right) + 'px right edge; ' + (element.getAttribute('href') || '') + '; parent ' + (scrollBox ? Math.round(scrollBox.getBoundingClientRect().width) + 'px/' + scrollBox.scrollWidth : 'none') + ')');
					      break;
					    }
					  }
					  return issues;
					})()`, &issues),
					chromedp.Evaluate(`(() => {
					  const issues = [];
					  const visible = element => {
					    const style = getComputedStyle(element);
					    const box = element.getBoundingClientRect();
						return style.display !== 'none' && style.visibility !== 'hidden' && Number.parseFloat(style.opacity) > 0 && box.width > 0 && box.height > 0;
					  };
					const boxes = [...document.querySelectorAll('h1,h2,h3,h4,p,label,button,a,input,select,textarea,[role],.hub-link')]
					    .filter(element => visible(element) && !element.matches('.sr-only, .skip-link:not(:focus), .nav-checkbox, .toggle input') && !element.closest('.cookie-banner'));
					  for (let i = 0; i < boxes.length; i++) {
					    for (let j = i + 1; j < boxes.length; j++) {
					      const first = boxes[i], second = boxes[j];
					      if (first.contains(second) || second.contains(first)) continue;
					      if (first.closest('dialog[open], [popover]:popover-open, .drawer, .toast, .cookie-banner, #graphiql') || second.closest('dialog[open], [popover]:popover-open, .drawer, .toast, .cookie-banner, #graphiql')) continue;
					      const a = first.getBoundingClientRect(), b = second.getBoundingClientRect();
					      if (Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1) {
			        const describe = element => element.tagName.toLowerCase() + (element.id ? '#' + element.id : '') + (typeof element.className === 'string' && element.className ? '.' + element.className.trim().replace(/\s+/g, '.') : '');
			        issues.push(describe(first) + ' overlaps ' + describe(second));
					        i = boxes.length;
					        break;
					      }
					    }
					  }
				  for (const control of document.querySelectorAll('a,button,input,select,textarea,[contenteditable="true"],[role=switch],[role=radio],[role=tab]')) {
				    if (!visible(control) || control.matches('.toggle input, .skip-link:not(:focus), .nav-checkbox, #graphiql textarea')) continue;
					const hitArea = control.closest('.toggle, .check') || control;
				    const box = hitArea.getBoundingClientRect();
					    const small = window.innerWidth >= 768 && [...control.classList].some(name => name === 'sm' || name.endsWith('-sm'));
					    const minimum = window.innerWidth < 768 || !small ? 44 : 24;
				    if (box.width < minimum || box.height < minimum) {
						issues.push(control.tagName.toLowerCase() + (control.id ? '#' + control.id : '') + (control.className && typeof control.className === 'string' ? '.' + control.className.trim().replace(/\s+/g, '.') : '') + ' hit area ' + Math.round(box.width) + 'x' + Math.round(box.height) + ' is smaller than ' + minimum + 'x' + minimum + ' CSS px (' + (control.innerText || control.getAttribute('aria-label') || control.getAttribute('href') || '') .trim().slice(0, 40) + '; parent ' + (control.parentElement?.className || control.parentElement?.tagName) + ')');
				      break;
				    }
				  }
				  const color = value => {
				    const match = value.match(/rgba?\(\s*([\d.]+)[, ]+\s*([\d.]+)[, ]+\s*([\d.]+)(?:\s*[,/]\s*([\d.]+))?\s*\)/);
				    return match ? [Number(match[1]), Number(match[2]), Number(match[3]), match[4] === undefined ? 1 : Number(match[4])] : null;
				  };
				  const blend = (front, back) => front.map((channel, index) => channel * front[3] + back[index] * (1 - front[3]));
				  const background = element => {
				    let result = [255, 255, 255];
				    for (let current = element; current; current = current.parentElement) {
				      const parsed = color(getComputedStyle(current).backgroundColor);
				      if (parsed && parsed[3] > 0) {
				        result = blend(parsed, result);
				        if (parsed[3] === 1) break;
				      }
				    }
				    return result;
				  };
			  const luminance = rgb => rgb.slice(0, 3).map(value => {
			    const channel = value / 255;
			    return channel <= 0.04045 ? channel / 12.92 : Math.pow((channel + 0.055) / 1.055, 2.4);
			  }).reduce((sum, value, index) => sum + value * [0.2126, 0.7152, 0.0722][index], 0);
			  const ratio = (one, two) => {
			    const values = [luminance(one), luminance(two)].sort((a, b) => b - a);
			    return (values[0] + 0.05) / (values[1] + 0.05);
			  };
			  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
			  while (walker.nextNode()) {
			    const node = walker.currentNode;
			    if (!node.nodeValue.trim() || !visible(node.parentElement)) continue;
			    const element = node.parentElement;
			    const foreground = color(getComputedStyle(element).color);
			    if (!foreground) continue;
			    const style = getComputedStyle(element);
			    const size = Number.parseFloat(style.fontSize);
			    const large = size >= 24 || (size >= 18.66 && Number.parseInt(style.fontWeight, 10) >= 700);
			    if (ratio(foreground, background(element)) < (large ? 3 : 4.5)) {
				      issues.push('text contrast ' + ratio(foreground, background(element)).toFixed(2) + ':1 below WCAG for ' + element.tagName.toLowerCase() + (element.className && typeof element.className === 'string' ? '.' + element.className.trim().replace(/\s+/g, '.') : '') + ' color ' + getComputedStyle(element).color + ' bg ' + background(element).map(Math.round).join(',') + ': ' + node.nodeValue.trim().slice(0, 40));
			      break;
			    }
			  }
			  for (const control of document.querySelectorAll('.toggle-track, button, .btn, [role=tab], [role=radio]')) {
			    if (!visible(control)) continue;
			    const style = getComputedStyle(control);
			    for (const side of ['Top', 'Right', 'Bottom', 'Left']) {
			      const width = Number.parseFloat(style['border' + side + 'Width']);
			      const border = color(style['border' + side + 'Color']);
				      if (width > 0 && border && border[3] > 0 && ratio(border, background(control.parentElement || control)) < 3) {
				        issues.push('component border contrast ' + ratio(border, background(control.parentElement || control)).toFixed(2) + ':1 for ' + control.tagName.toLowerCase() + (control.className && typeof control.className === 'string' ? '.' + control.className.trim().replace(/\s+/g, '.') : '') + ' border-' + side.toLowerCase());
			        break;
			      }
			    }
			  }
			  const cards = [...document.querySelectorAll('section.section-card')].filter(visible);
			  for (let i = 0; i < cards.length; i++) {
			    for (let j = i + 1; j < cards.length; j++) {
			      if (cards[i].parentElement !== cards[j].parentElement) continue;
			      const a = cards[i].getBoundingClientRect(), b = cards[j].getBoundingClientRect();
			      const horizontalOverlap = Math.min(a.right, b.right) - Math.max(a.left, b.left);
			      const verticalOverlap = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
			      const gap = horizontalOverlap > 0 ? Math.max(a.top, b.top) - Math.min(a.bottom, b.bottom) : Math.max(a.left, b.left) - Math.min(a.right, b.right);
			      if ((horizontalOverlap > 0 || verticalOverlap > 0) && gap < 24) {
			        issues.push('sibling cards are separated by less than 24 CSS px');
			        i = cards.length;
			        break;
			      }
			    }
			  }
			  for (const row of document.querySelectorAll('.actions, .preferences-actions')) {
			    if (visible(row) && Number.parseFloat(getComputedStyle(row).marginBlockEnd) < 24) {
			      issues.push('button row has less than 24 CSS px following spacing');
			      break;
			    }
			  }
			  const shifts = performance.getEntriesByType('layout-shift').reduce((sum, entry) => sum + (entry.hadRecentInput ? 0 : entry.value), 0);
			  if (shifts >= 0.1) issues.push('cumulative layout shift is ' + shifts + ', must be below 0.1');
			  return issues;
			})()`, &componentIssues),
				)
				if err != nil {
					t.Errorf("loading %s theme page %s at %dx%d: %v", theme, page, viewport.width, viewport.height, err)
					continue
				}
				for _, issue := range issues {
					t.Errorf("%s theme page %s at %dx%d: %s", theme, page, viewport.width, viewport.height, issue)
				}
				for _, issue := range componentIssues {
					t.Errorf("%s theme page %s at %dx%d: %s", theme, page, viewport.width, viewport.height, issue)
				}
			}
		}
	}
}

func TestBrowserLayoutReviewMatrix(t *testing.T) {
	viewports := []struct {
		width  int64
		height int64
	}{
		{320, 640}, {375, 812}, {390, 844},
		{639, 812}, {640, 812}, {767, 812}, {768, 812},
		{1023, 768}, {1024, 768}, {1279, 800}, {1280, 800},
		{768, 1024}, {820, 1180}, {1440, 900}, {1920, 1080},
	}
	themes := []struct {
		name        string
		colorScheme string
	}{
		{name: "dark", colorScheme: "dark"},
		{name: "light", colorScheme: "light"},
		{name: "auto-dark", colorScheme: "dark"},
		{name: "auto-light", colorScheme: "light"},
	}
	directions := []struct {
		lang string
		dir  string
	}{
		{lang: "en", dir: "ltr"},
		{lang: "ar", dir: "rtl"},
	}
	for _, theme := range themes {
		for _, direction := range directions {
			t.Run(theme.name+"-"+direction.lang, func(t *testing.T) {
				ctx := newBrowserContext(t)
				pages := browserPagePathsForTest(t)
				if err := chromedp.Run(ctx, network.SetExtraHTTPHeaders(network.Headers{"Authorization": "Bearer " + e2eOperatorToken})); err != nil {
					t.Fatalf("setting the isolated debug bearer token: %v", err)
				}
				storedTheme := theme.name
				if strings.HasPrefix(storedTheme, "auto-") {
					storedTheme = "auto"
				}
				for _, cookie := range []struct{ name, value string }{
					{name: "theme", value: storedTheme},
					{name: "lang", value: direction.lang},
				} {
					if err := chromedp.Run(ctx, network.SetCookie(cookie.name, cookie.value).WithURL(baseURL)); err != nil {
						t.Fatalf("setting %s cookie for %s/%s: %v", cookie.name, theme.name, direction.lang, err)
					}
				}
				if err := chromedp.Run(ctx, emulation.SetEmulatedMedia().WithFeatures([]*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: theme.colorScheme}})); err != nil {
					t.Fatalf("emulating %s color scheme: %v", theme.colorScheme, err)
				}
				for _, page := range pages {
					pagePath := resolveBrowserPagePath(t, page)
					if err := chromedp.Run(ctx,
						emulation.SetDeviceMetricsOverride(320, 640, 1, false),
						chromedp.Navigate(baseURL+pagePath),
						chromedp.WaitVisible("main", chromedp.ByQuery),
					); err != nil {
						t.Errorf("loading %s in %s %s: %v", page, theme.name, direction.lang, err)
						continue
					}
					for _, viewport := range viewports {
						var issues []string
						err := chromedp.Run(ctx,
							emulation.SetDeviceMetricsOverride(viewport.width, viewport.height, 1, false),
							chromedp.Evaluate(`(() => {
						  const issues = [];
						  const html = document.documentElement;
						  const describeOverflow = element => {
						    const box = element.getBoundingClientRect(), style = getComputedStyle(element);
						    const classes = typeof element.className === 'string' ? '.' + element.className.trim().replace(/\\s+/g, '.') : '';
						    const parent = element.parentElement;
						    const parentClasses = parent && typeof parent.className === 'string' ? '.' + parent.className.trim().replace(/\\s+/g, '.') : '';
						    return element.tagName.toLowerCase() + (element.id ? '#' + element.id : '') + classes +
						      ' rect=' + Math.round(box.left) + '..' + Math.round(box.right) +
						      ' client/scroll=' + element.clientWidth + '/' + element.scrollWidth +
						      ' min-width=' + style.minWidth + ' overflow-x=' + style.overflowX +
						      ' parent=' + (parent?.tagName.toLowerCase() || '') + parentClasses;
						  };
						  if (html.scrollWidth > window.innerWidth) {
						    const visibleNodes = [...document.querySelectorAll('body *')]
						      .filter(element => {
						        const box = element.getBoundingClientRect(), style = getComputedStyle(element);
						        return box.width > 0 && box.height > 0 && style.display !== 'none' && style.visibility !== 'hidden' &&
						          style.position !== 'fixed' && (element.scrollWidth > element.clientWidth + 1 || box.left < -1 || box.right > window.innerWidth + 1);
						      });
						    const overflowNodes = visibleNodes
						      .sort((a, b) => (b.scrollWidth - b.clientWidth) - (a.scrollWidth - a.clientWidth))
						      .slice(0, 6).map(describeOverflow);
						    const edgeNodes = visibleNodes
						      .sort((a, b) => {
						        const boxA = a.getBoundingClientRect(), boxB = b.getBoundingClientRect();
						        return Math.max(boxB.right - window.innerWidth, -boxB.left) - Math.max(boxA.right - window.innerWidth, -boxA.left);
						      })
						      .slice(0, 6).map(describeOverflow);
						    issues.push('horizontal overflow ' + html.scrollWidth + 'px > ' + window.innerWidth + 'px; widest: ' + overflowNodes.join(' | ') + '; farthest edges: ' + edgeNodes.join(' | '));
						  }
						  if (html.getAttribute('dir') !== '`+direction.dir+`') issues.push('direction is ' + html.getAttribute('dir') + ', want `+direction.dir+`');
						  const main = document.querySelector('main');
						  const containers = main ? [...main.children].filter(element => [...element.classList].some(name => name === 'container' || /^container-(xs|sm|md|lg)$/.test(name))) : [];
						  if (containers.length !== 1) issues.push('main contains ' + containers.length + ' page containers, want exactly one');
						  else {
						    const mainBox = main.getBoundingClientRect(), containerBox = containers[0].getBoundingClientRect();
						    if (containerBox.left < mainBox.left - 1 || containerBox.right > mainBox.right + 1) issues.push('page container extends outside main');
							for (const block of [...main.children]) {
							  if (block === containers[0]) continue;
							  const blockBox = block.getBoundingClientRect();
							  if (blockBox.width > 0 && (blockBox.left < containerBox.left - 1 || blockBox.right > containerBox.right + 1)) issues.push('direct main block extends outside the page container: ' + block.tagName + '.' + block.className);
							}
						  }
						  if (window.location.pathname === '/server/preferences' && window.innerWidth >= 768) {
						    for (const section of document.querySelectorAll('#preferences-appearance, #preferences-privacy')) {
						      const grid = section.parentElement.querySelector('.form-grid');
						      if (!grid || getComputedStyle(grid).gridTemplateColumns.split(' ').length < 2) issues.push('preferences settings section is not a two-column form grid at md or wider');
						    }
						  }
						  if (window.location.pathname === '/debug/components') {
						    const matrix = document.querySelector('.component-gallery-matrix');
						    const expected = matchMedia('(min-width: 1280px)').matches ? 4 : matchMedia('(min-width: 1024px)').matches ? 3 : matchMedia('(min-width: 768px)').matches ? 2 : 1;
						    const actual = matrix ? getComputedStyle(matrix).gridTemplateColumns.split(' ').length : 0;
						    if (actual !== expected) issues.push('component gallery has ' + actual + ' columns at ' + window.innerWidth + 'px, want ' + expected);
						  }
						  if (window.location.pathname === '/server/healthz' || window.location.pathname === '/healthz') {
						    const matrix = document.querySelector('.site-main > .container > .grid');
						    const expected = matchMedia('(min-width: 1280px)').matches ? 4 : matchMedia('(min-width: 1024px)').matches ? 3 : matchMedia('(min-width: 768px)').matches ? 2 : 1;
						    const actual = matrix ? getComputedStyle(matrix).gridTemplateColumns.split(' ').length : 0;
						    if (actual !== expected) issues.push('health panels have ' + actual + ' columns at ' + window.innerWidth + 'px, want ' + expected);
						  }
						  const expectedTheme = '`+storedTheme+`';
						  if (!html.classList.contains('theme-' + expectedTheme)) issues.push('theme class is missing theme-' + expectedTheme);
						  const headings = [...document.querySelectorAll('h1')].filter(element => element.getClientRects().length > 0);
						  if (headings.length !== 1) issues.push('visible h1 count is ' + headings.length + ', want exactly one');
						  if (window.location.pathname === '/') {
						    const title = document.querySelector('.page-header--hero .page-title');
						    const lead = document.querySelector('.page-header--hero .page-lead');
						    const action = document.querySelector('.page-header--hero .homepage-current-ip');
						    if (!title || !lead || !action) {
						      issues.push('homepage hero is missing its title, lead, or main action');
						    } else {
						      const center = element => {
						        const box = element.getBoundingClientRect();
						        return (box.left + box.right) / 2;
						      };
						      const centers = [center(title), center(lead), center(action)];
						      if (Math.max(...centers) - Math.min(...centers) > 1) {
						        issues.push('homepage title, lead, and main action centers differ by more than 1px: ' + centers.map(value => value.toFixed(2)).join(', '));
						      }
					    }
						  }
						  for (const element of document.querySelectorAll('body *')) {
						    if (element.matches('.sr-only, .skip-link:not(:focus)') || element.closest('[hidden], [popover]:not(:popover-open), #graphiql') || element.parentElement?.closest('.table-wrapper, .code-block, .onion-address, .i2p-address, .copy-value')) continue;
						    const style = getComputedStyle(element), box = element.getBoundingClientRect();
						    if (style.display === 'none' || style.visibility === 'hidden' || box.width === 0 || box.height === 0 || style.position === 'fixed') continue;
						    if (box.left < -1 || box.right > window.innerWidth + 1) {
						      issues.push(describeOverflow(element) + ' extends outside the viewport');
						      break;
						    }
						  }
						  for (const control of document.querySelectorAll('input:not([type=hidden]), select, textarea')) {
						    if (!control.labels?.length && !control.getAttribute('aria-label') && !control.getAttribute('aria-labelledby')) {
						      issues.push('unlabeled ' + control.tagName.toLowerCase() + ' control');
						      break;
						    }
						  }
						  for (const select of document.querySelectorAll('select')) if (!select.options.length) issues.push('select has no options');
						  const visible = element => {
						    const style = getComputedStyle(element), box = element.getBoundingClientRect();
						    return style.display !== 'none' && style.visibility !== 'hidden' && Number.parseFloat(style.opacity) > 0 && box.width > 0 && box.height > 0;
						  };
						  const targets = [...document.querySelectorAll('a,button,input,select,textarea,[role=switch],[role=radio],[role=tab]')]
						    .filter(element => visible(element) && !element.matches('.toggle input, .nav-checkbox, .skip-link:not(:focus), #graphiql textarea'));
						  for (const target of targets) {
						    const box = (target.closest('.toggle, .check') || target).getBoundingClientRect();
						    const small = window.innerWidth >= 768 && [...target.classList].some(name => name === 'sm' || name.endsWith('-sm'));
						    const minimum = window.innerWidth < 768 || !small ? 44 : 24;
						    if (box.width < minimum || box.height < minimum) {
						      issues.push('interactive hit area is ' + Math.round(box.width) + 'x' + Math.round(box.height) + 'px, below ' + minimum + 'px');
						      break;
						    }
						  }
					  const textBoxes = [...document.querySelectorAll('h1,h2,h3,h4,p,label,button,a,input,select,textarea,[role],.hub-link')]
						    .filter(element => visible(element) && !element.matches('.sr-only, .skip-link:not(:focus), .nav-checkbox, .toggle input') && !element.closest('.cookie-banner, #graphiql'));
						  for (let i = 0; i < textBoxes.length; i++) {
						    for (let j = i + 1; j < textBoxes.length; j++) {
						      const first = textBoxes[i], second = textBoxes[j];
						      if (first.contains(second) || second.contains(first) || first.closest('dialog[open], [popover]:popover-open, .drawer, .toast') || second.closest('dialog[open], [popover]:popover-open, .drawer, .toast')) continue;
						      const a = first.getBoundingClientRect(), b = second.getBoundingClientRect();
						      if (Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1) {
						        issues.push('text or interactive elements overlap');
						        i = textBoxes.length;
						        break;
						      }
						    }
						  }
						  return issues;
						})()`, &issues),
						)
						if err != nil {
							t.Errorf("checking %s at %dx%d in %s %s: %v", page, viewport.width, viewport.height, theme.name, direction.lang, err)
							continue
						}
						for _, issue := range issues {
							t.Errorf("%s at %dx%d in %s %s: %s", page, viewport.width, viewport.height, theme.name, direction.lang, issue)
						}
					}
				}
			})
		}
	}
}

func TestBrowserAxeAccessibilityEveryRegisteredPage(t *testing.T) {
	ctx := newBrowserContext(t)
	pages := browserPagePathsForTest(t)
	if err := chromedp.Run(ctx, network.SetExtraHTTPHeaders(network.Headers{"Authorization": "Bearer " + e2eOperatorToken})); err != nil {
		t.Fatalf("setting the isolated debug bearer token: %v", err)
	}
	themes := []struct {
		cookie string
		color  string
	}{
		{cookie: "dark", color: "dark"},
		{cookie: "light", color: "light"},
	}
	for _, theme := range themes {
		if err := chromedp.Run(ctx,
			network.SetCookie("theme", theme.cookie).WithURL(baseURL),
			emulation.SetEmulatedMedia().WithFeatures([]*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: theme.color}}),
		); err != nil {
			t.Fatalf("setting %s theme with %s system preference: %v", theme.cookie, theme.color, err)
		}
		for _, lang := range []string{"en"} {
			if err := chromedp.Run(ctx, network.SetCookie("lang", lang).WithURL(baseURL)); err != nil {
				t.Fatalf("setting %s language: %v", lang, err)
			}
			for _, page := range pages {
				pagePath := resolveBrowserPagePath(t, page)
				var violations []struct {
					ID     string `json:"id"`
					Impact string `json:"impact"`
					Help   string `json:"help"`
					Nodes  []struct {
						Target         []string `json:"target"`
						FailureSummary string   `json:"failureSummary"`
					} `json:"nodes"`
				}
				if err := chromedp.Run(ctx,
					emulation.SetDeviceMetricsOverride(1280, 800, 1, false),
					chromedp.Navigate(baseURL+pagePath),
					chromedp.WaitVisible("main", chromedp.ByQuery),
					chromedp.Evaluate(string(axeCore), nil),
					chromedp.Evaluate(`(() => {
					  window.__axeViolations = null;
					  axe.run(document, {runOnly: {type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']}})
					    .then(results => { window.__axeViolations = results.violations.map(({id, impact, help, nodes}) => ({id, impact, help, nodes: nodes.map(({target, failureSummary}) => ({target, failureSummary}))})); })
					    .catch(error => { window.__axeViolations = [{id: 'axe-run-error', impact: 'critical', help: String(error), nodes: []}]; });
				  return true;
				})()`, nil),
					chromedp.Poll(`window.__axeViolations !== null`, nil, chromedp.WithPollingTimeout(30*time.Second)),
					chromedp.Evaluate(`window.__axeViolations`, &violations),
				); err != nil {
					t.Errorf("running axe-core on %s in %s theme, %s language: %v", page, theme.cookie, lang, err)
					continue
				}
				for _, violation := range violations {
					for _, node := range violation.Nodes {
						t.Errorf("axe-core %s (%s) on %s at %v: %s; %s", violation.ID, violation.Impact, page, node.Target, violation.Help, node.FailureSummary)
					}
				}
			}
		}
	}
}

func TestBrowserSingleLinkNavigationStaysInline(t *testing.T) {
	ctx := newBrowserContext(t)
	for _, lang := range []string{"en", "ar"} {
		for _, page := range []struct {
			path           string
			wantNavigation int
		}{{path: "/", wantNavigation: 0}, {path: "/server/about", wantNavigation: 1}} {
			if err := chromedp.Run(ctx,
				network.SetCookie("lang", lang).WithURL(baseURL),
				emulation.SetDeviceMetricsOverride(375, 812, 1, false),
				chromedp.Navigate(baseURL+page.path),
				chromedp.WaitVisible("#navigation", chromedp.ByQuery),
			); err != nil {
				t.Fatalf("loading %s navigation in %s at mobile width: %v", page.path, lang, err)
			}
			var checks struct {
				NavigationCount int    `json:"navigationCount"`
				NavigationShown bool   `json:"navigationShown"`
				NoDrawer        bool   `json:"noDrawer"`
				Direction       string `json:"direction"`
			}
			if err := chromedp.Run(ctx, chromedp.Evaluate(`(() => {
			  const navigation = document.querySelector('#navigation');
			  return {
			    navigationCount: navigation.querySelectorAll('.nav-link').length,
			    navigationShown: getComputedStyle(navigation).display !== 'none',
			    noDrawer: !document.getElementById('nav-toggle') && !document.getElementById('nav-panel') && !document.querySelector('.nav-overlay'),
			    direction: document.documentElement.dir
			  };
			})()`, &checks)); err != nil {
				t.Fatalf("checking %s navigation in %s: %v", page.path, lang, err)
			}
			if checks.NavigationCount != page.wantNavigation || !checks.NavigationShown || !checks.NoDrawer {
				t.Errorf("%s navigation in %s: got %+v, want %d visible link(s) and no drawer", page.path, lang, checks, page.wantNavigation)
			}
			wantDirection := map[string]string{"en": "ltr", "ar": "rtl"}[lang]
			if checks.Direction != wantDirection {
				t.Errorf("%s direction in %s = %q, want %q", page.path, lang, checks.Direction, wantDirection)
			}
		}
	}
}

func TestBrowserTextZoomLongValuesAndListStress(t *testing.T) {
	ctx := newBrowserContext(t)
	if err := chromedp.Run(ctx,
		network.SetCookie("lang", "ar").WithURL(baseURL),
		emulation.SetDeviceMetricsOverride(320, 640, 1, false),
		chromedp.Navigate(baseURL+"/server/preferences"),
		chromedp.WaitVisible(".hub-list", chromedp.ByQuery),
	); err != nil {
		t.Fatalf("loading preferences for layout stress cases: %v", err)
	}
	for _, viewport := range []struct {
		width  int64
		height int64
	}{{320, 640}, {768, 1024}, {1280, 800}} {
		for _, count := range []int{0, 1, 25} {
			var result struct {
				ListCount       int      `json:"listCount"`
				Overflow        bool     `json:"overflow"`
				LabelIssues     []string `json:"labelIssues"`
				FixtureFits     bool     `json:"fixtureFits"`
				OverflowElement []string `json:"overflowElement"`
				DocumentWidth   int      `json:"documentWidth"`
				BodyWidth       int      `json:"bodyWidth"`
				HeaderChildren  string   `json:"headerChildren"`
			}
			if err := chromedp.Run(ctx,
				emulation.SetDeviceMetricsOverride(viewport.width, viewport.height, 1, false),
				chromedp.Evaluate(`(() => {
				  const list = document.querySelector('.hub-list');
				  const template = window.__hubItemTemplate || list.querySelector('.hub-item').cloneNode(true);
				  window.__hubItemTemplate = template;
				  list.replaceChildren();
				  for (let index = 0; index < `+fmt.Sprint(count)+`; index++) {
				    const item = template.cloneNode(true);
				    item.querySelector('.hub-title').textContent = '`+strings.Repeat("N", 64)+`';
				    item.querySelector('.hub-desc').textContent = '`+strings.Repeat("ترجمة طويلة ", 8)+`';
				    list.append(item);
				  }
				  document.querySelector('[data-stress-fixture]')?.remove();
				  const fixture = document.createElement('section');
				  fixture.className = 'section-card stack';
				  fixture.dataset.stressFixture = 'true';
				  fixture.innerHTML = '<h2>Layout stress values</h2><p><code class="onion-address"></code></p><p><code class="copy-value"></code></p>';
				  fixture.querySelector('.onion-address').textContent = '`+strings.Repeat("a", 56)+`.onion';
				  fixture.querySelector('.copy-value').textContent = '`+strings.Repeat("T", 64)+`';
				  document.querySelector('main .container').append(fixture);
				  document.documentElement.style.fontSize = '200%';
				  const labelIssues = [];
				  const labels = [...document.querySelectorAll('.form-group-label, .toggle-label, .info-list dt, .data-table th, .stat-label, .tile-label')]
				    .filter(element => element.getClientRects().length > 0);
				  for (const label of labels) {
				    const style = getComputedStyle(label);
				    const minimum = Math.min(128, label.parentElement.clientWidth);
				    if (style.wordBreak !== 'normal' || style.overflowWrap !== 'normal') labelIssues.push('label does not wrap only at spaces: ' + label.className);
				    if (parseFloat(style.minWidth) + 1 < minimum) labelIssues.push('label minimum width is below min(8rem, 100%): ' + label.className);
				  }
				  return {
				    listCount: list.children.length,
				    overflow: document.documentElement.scrollWidth > window.innerWidth,
				    labelIssues,
				    fixtureFits: fixture.getBoundingClientRect().right <= window.innerWidth + 1,
				    documentWidth: document.documentElement.scrollWidth,
				    bodyWidth: document.body.scrollWidth,
				    headerChildren: [...document.querySelector('.site-header').children].map(element => element.className + ':' + JSON.stringify({left: element.getBoundingClientRect().left, right: element.getBoundingClientRect().right, width: element.getBoundingClientRect().width, minWidth: getComputedStyle(element).minWidth, flex: getComputedStyle(element).flex})).join(' | '),
				    overflowElement: [...document.querySelectorAll('body *')]
				      .filter(element => element.getBoundingClientRect().right > window.innerWidth + 1 || element.getBoundingClientRect().left < -1 || element.scrollWidth > element.clientWidth + 1)
				      .slice(0, 8)
				      .map(element => element.tagName.toLowerCase() + '.' + [...element.classList].join('.') + ':' + element.textContent.trim().slice(0, 24))
				  };
				})()`, &result),
			); err != nil {
				t.Errorf("testing %d stress items at %dx%d: %v", count, viewport.width, viewport.height, err)
				continue
			}
			if result.ListCount != count {
				t.Errorf("stress list at %dx%d has %d items, want %d", viewport.width, viewport.height, result.ListCount, count)
			}
			if result.Overflow {
				t.Errorf("stress content overflows at %dx%d: document=%d body=%d elements=%v header=%s", viewport.width, viewport.height, result.DocumentWidth, result.BodyWidth, result.OverflowElement, result.HeaderChildren)
			}
			for _, issue := range result.LabelIssues {
				t.Errorf("stress labels at %dx%d: %s", viewport.width, viewport.height, issue)
			}
			if !result.FixtureFits {
				t.Errorf("stress values extend past the viewport at %dx%d", viewport.width, viewport.height)
			}
		}
	}
}

func TestBrowserLandingPageRendersEnhancedContent(t *testing.T) {
	ctx := newBrowserContext(t)

	var heading, ipText string
	var footerText string
	var hasToastContainer bool
	var homepageChecks map[string]bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/"),
		chromedp.WaitVisible("#ip-address", chromedp.ByQuery),
		chromedp.Text("h1", &heading, chromedp.ByQuery),
		chromedp.Text("#ip-address", &ipText, chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('footer.site-footer')?.textContent || ''`, &footerText),
		chromedp.Evaluate(`document.getElementById('toast-container') !== null`, &hasToastContainer),
		chromedp.Evaluate(`(() => {
		  const footer = document.querySelector('footer.site-footer');
		  const footerRows = footer ? Array.from(footer.querySelectorAll(':scope > p')) : [];
		  const lastRow = footerRows[footerRows.length - 1];
		  const brand = document.querySelector('.site-brand');
		  const logo = brand && brand.querySelector('.site-brand-logo');
		  const main = document.querySelector('main');
		  const widgetOutput = document.querySelector('#output > pre > code');
		  const rowIndex = predicate => footerRows.findIndex(predicate);
		  const onionRow = rowIndex(row => row.classList.contains('footer-onion'));
		  const i2pRow = rowIndex(row => row.classList.contains('footer-i2p'));
		  const linksRow = rowIndex(row => !!row.querySelector('a[href="/server/terms"]'));
		  const brandingRow = rowIndex(row => row.textContent.includes('Made with'));
		  const updatedRow = rowIndex(row => !!row.querySelector('a[href="/server/healthz"]'));
		  const footerOrder = [onionRow, i2pRow, linksRow, brandingRow, updatedRow].filter(index => index >= 0);
			const curlCommands = Array.from(document.querySelectorAll('main *')).filter(node => node.children.length === 0 && /curl -q -LSsf/.test(node.textContent));
			const overlayRowsHaveAddresses = ['.footer-onion .onion-address', '.footer-i2p .i2p-address'].every(selector => {
			  const row = document.querySelector(selector);
			  return !row || row.textContent.trim().length > 0;
			});
		  return {
		    logoInHeader: !!(brand && logo && brand.getAttribute('href') === '/' && logo.complete && logo.naturalWidth > 0),
		    logoOutsideMain: !!(logo && main && !main.contains(logo)),
		    commandUsesCodeBlock: Array.from(document.querySelectorAll('.code-block pre code')).some(node => node.textContent.startsWith('curl -q -LSsf')),
		    widgetOutputUsesCodeBlock: !!(widgetOutput && widgetOutput.textContent.trim()),
		    allCommandsUseCodeBlocks: curlCommands.length > 0 && curlCommands.every(node => !!(node.closest('pre') && node.closest('.code-block'))),
		    footerHasTerms: !!(footer && footer.querySelector('a[href="/server/terms"]')),
		    footerHasAPIDocs: !!(footer && footer.querySelector('a[href="/server/docs/swagger"]')),
		    footerHasBrandAndVersion: brandingRow >= 0 && footerRows[brandingRow].querySelectorAll('span').length >= 2 && !!footerRows[brandingRow].querySelectorAll('span')[1].textContent.trim(),
		    footerLanguageIsMarked: !!(footer && footer.querySelector('a[href="/server/preferences#language"][lang]')),
		    footerLastUpdateIsLast: !!(lastRow && lastRow.querySelector('a[href="/server/healthz"]')),
		    footerRowsFollowAIOrder: footerOrder.every((index, position) => position === 0 || footerOrder[position - 1] < index),
			  overlayRowsHaveAddresses,
		    pwaInstallActionIsHelpOnly: !document.getElementById('pwa-install-btn') && !document.querySelector('[data-install-action]'),
		    headerPrecedesMain: !!(brand && main && (brand.compareDocumentPosition(main) & Node.DOCUMENT_POSITION_FOLLOWING))
		  };
		})()`, &homepageChecks),
	); err != nil {
		t.Fatalf("loading the landing page: %v", err)
	}
	if strings.TrimSpace(heading) != "Your public IP" {
		t.Errorf("landing heading is %q", heading)
	}
	if strings.TrimSpace(ipText) == "" {
		t.Error("landing page rendered no IP address")
	}
	if !hasToastContainer {
		t.Error("toast container is missing, so JavaScript enhancements have nowhere to render")
	}
	for check, passed := range homepageChecks {
		if !passed {
			t.Errorf("landing page regression check failed: %s", check)
		}
	}
	if !homepageChecks["footerHasBrandAndVersion"] {
		t.Errorf("landing page footer is missing the required branding and version row: %q", strings.TrimSpace(footerText))
	}
	if os.Getenv("IPGAZE_E2E_CAPTURE_HOME") == "1" {
		var screenshot []byte
		if err := chromedp.Run(ctx,
			emulation.SetDeviceMetricsOverride(1440, 900, 1, false),
			chromedp.FullScreenshot(&screenshot, 90),
		); err != nil {
			t.Fatalf("capturing the desktop landing page: %v", err)
		}
		saveArtifact(t, "homepage.png", screenshot)
	}
}

func TestBrowserAnalyticsScriptLoadsOnlyAfterConsent(t *testing.T) {
	appURL := newAnalyticsFixtureServer(t)
	ctx := newBrowserContext(t)
	var loadedBefore, loadedAfter bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(appURL+"/"),
		chromedp.Evaluate(`document.querySelector('script[src*="simpleanalyticscdn.com"]') !== null`, &loadedBefore),
		chromedp.WaitVisible(`[data-action="consent-accept"]`, chromedp.ByQuery),
		chromedp.Click(`[data-action="consent-accept"]`, chromedp.ByQuery),
		chromedp.WaitVisible("#ip-address", chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('script[src*="simpleanalyticscdn.com"]') !== null`, &loadedAfter),
	); err != nil {
		t.Fatalf("checking browser analytics consent behavior: %v", err)
	}
	if loadedBefore || !loadedAfter {
		t.Fatalf("browser analytics script gating: before=%t after=%t", loadedBefore, loadedAfter)
	}

	declinedCtx := newBrowserContext(t)
	var loadedAfterDecline bool
	if err := chromedp.Run(declinedCtx,
		chromedp.Navigate(appURL+"/"),
		chromedp.WaitVisible(`[data-action="consent-decline"]`, chromedp.ByQuery),
		chromedp.Click(`[data-action="consent-decline"]`, chromedp.ByQuery),
		chromedp.WaitVisible("#ip-address", chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('script[src*="simpleanalyticscdn.com"]') !== null`, &loadedAfterDecline),
	); err != nil {
		t.Fatalf("checking browser analytics decline behavior: %v", err)
	}
	if loadedAfterDecline {
		t.Fatal("browser analytics script loaded after consent was declined")
	}
}

func TestBrowserCountryPolicyRendersFixtureBlock(t *testing.T) {
	appURL := newCountryPolicyFixtureServer(t)
	ctx := newBrowserContext(t)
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
		t.Fatalf("rendering country-policy block in browser: %v", err)
	}
	if !strings.Contains(title, "403") || !strings.Contains(message, "Access not available in your region") {
		t.Fatalf("browser country-policy response: title=%q body=%q", title, message)
	}
}

func TestBrowserOverlayAddressesAndRunningStatusRenderWhenEnabled(t *testing.T) {
	appURL := newOverlayFixtureServer(t)
	ctx := newBrowserContext(t)
	var home, health string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(appURL+"/"),
		chromedp.Text("footer.site-footer", &home, chromedp.ByQuery),
		chromedp.Navigate(appURL+"/server/healthz"),
		chromedp.Text("body", &health, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("checking overlay status in browser: %v", err)
	}
	for _, address := range []string{"fixtureexample.onion", "fixtureexample.b32.i2p"} {
		if !strings.Contains(home, address) || !strings.Contains(health, address) {
			t.Errorf("browser pages are missing enabled overlay address %q", address)
		}
	}
	if !strings.Contains(health, "Healthy") {
		t.Errorf("browser health page has no running overlay status: %q", health)
	}
}

func TestBrowserStoppedOverlaysHideAddressesAndShowStoppedState(t *testing.T) {
	appURL := newStoppedOverlayFixtureServer(t)
	ctx := newBrowserContext(t)
	var home, health string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(appURL+"/"),
		chromedp.Text("footer.site-footer", &home, chromedp.ByQuery),
		chromedp.Navigate(appURL+"/server/healthz"),
		chromedp.Text("body", &health, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("checking stopped overlays in browser: %v", err)
	}
	if strings.Contains(home, "fixtureexample.onion") || strings.Contains(home, "fixtureexample.b32.i2p") || !strings.Contains(health, "Unavailable") || strings.Contains(health, "fixtureexample.onion") || strings.Contains(health, "fixtureexample.b32.i2p") {
		t.Fatalf("browser stopped overlay status/address state is incorrect: home=%q health=%q", home, health)
	}
}

// A specific-address lookup is the primary domain feature and must work in
// the interactive browser tier as well as the server-rendered and no-JS tiers.
func TestBrowserSpecificIPLookupRendersAddress(t *testing.T) {
	ctx := newBrowserContext(t)

	var heading, ipText string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/8.8.8.8"),
		chromedp.WaitVisible("#ip-address", chromedp.ByQuery),
		chromedp.Text("h1", &heading, chromedp.ByQuery),
		chromedp.Text("#ip-address", &ipText, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("loading the specific IP lookup: %v", err)
	}
	if strings.TrimSpace(heading) == "" {
		t.Error("specific IP lookup rendered no heading")
	}
	if strings.TrimSpace(ipText) != "8.8.8.8" {
		t.Errorf("specific IP lookup rendered %q, want 8.8.8.8", ipText)
	}
}

func TestBrowserCompatibilityProfileLookupReturnsItsDocumentedValue(t *testing.T) {
	ctx := newBrowserContext(t)
	var bodyText string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/compat/ifconfig.me/ip"),
		chromedp.WaitReady("body", chromedp.ByQuery),
		chromedp.Text("body", &bodyText, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("opening the ifconfig.me compatibility response: %v", err)
	}
	if net.ParseIP(strings.TrimSpace(bodyText)) == nil {
		t.Fatalf("ifconfig.me compatibility response is not an IP address: %q", bodyText)
	}
}

func TestBrowserPortCheckResultRendersReachability(t *testing.T) {
	serverURL, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("parsing E2E server URL: %v", err)
	}
	ctx := newBrowserContext(t)
	var result, address string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/port?port="+serverURL.Port()),
		chromedp.WaitVisible("#port-result-heading", chromedp.ByQuery),
		chromedp.Text(".status-ok", &result, chromedp.ByQuery),
		chromedp.Text(".ip-address", &address, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("checking the E2E server's listening port in the browser: %v", err)
	}
	if !strings.Contains(strings.ToLower(result), "reachable") {
		t.Errorf("browser port-check result = %q, want reachable status", result)
	}
	if strings.TrimSpace(address) != serverURL.Hostname() {
		t.Errorf("browser port-check address = %q, want %q", address, serverURL.Hostname())
	}
}

func TestBrowserCopyButtonGivesFeedback(t *testing.T) {
	ctx := newBrowserContext(t)

	var expectedLabel, labelAfter, ariaLive string
	var copiedClass bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/"),
		chromedp.WaitVisible(".copy-btn", chromedp.ByQuery),
		chromedp.AttributeValue(".copy-btn", "data-copied-label", &expectedLabel, nil, chromedp.ByQuery),
		chromedp.Click(".copy-btn", chromedp.ByQuery),
		chromedp.Sleep(300*time.Millisecond),
		chromedp.Text(".copy-btn", &labelAfter, chromedp.ByQuery),
		chromedp.AttributeValue(".copy-btn", "aria-live", &ariaLive, nil, chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('.copy-btn').classList.contains('is-copied')`, &copiedClass),
	); err != nil {
		t.Fatalf("clicking the copy button: %v", err)
	}
	if !strings.Contains(strings.TrimSpace(labelAfter), strings.TrimSpace(expectedLabel)) {
		t.Errorf("copy button label after click is %q, want %q", labelAfter, expectedLabel)
	}
	if ariaLive != "polite" {
		t.Errorf("copy button aria-live = %q, want polite", ariaLive)
	}
	if !copiedClass {
		t.Error("copy button is missing its success class during feedback")
	}
}

func TestBrowserThemeToggleChangesComputedStyle(t *testing.T) {
	ctx := newBrowserContext(t)
	setBrowserPreferenceConsent(t, ctx)
	watcher := watchPage(t, ctx)
	var postMu sync.Mutex
	preferencePosts := 0
	chromedp.ListenTarget(ctx, func(event any) {
		request, ok := event.(*network.EventRequestWillBeSent)
		if !ok || request.Request.URL != baseURL+"/server/preferences" || request.Request.Method != http.MethodPost {
			return
		}
		postMu.Lock()
		preferencePosts++
		postMu.Unlock()
	})

	var classBefore, classAfter, colorBefore, colorAfter, iconDisplay, themeCookieValue string
	var themeCookieHTTPOnly bool
	var csrfCookieMatchesForm bool
	if err := chromedp.Run(ctx,
		network.Enable(),
		chromedp.Navigate(baseURL+"/"),
		chromedp.WaitVisible(".theme-toggle-form button[type=submit]", chromedp.ByQuery),
		chromedp.Evaluate(`(() => {
		  const cookie = document.cookie.split(';').map(value => value.trim()).find(value => value.startsWith('csrf_token='));
		  const field = document.querySelector('.theme-toggle-form [name="csrf_token"]');
		  return !!cookie && !!field && decodeURIComponent(cookie.slice('csrf_token='.length)) === field.value;
		})()`, &csrfCookieMatchesForm),
		chromedp.AttributeValue("html", "class", &classBefore, nil, chromedp.ByQuery),
		chromedp.Evaluate(`getComputedStyle(document.body).backgroundColor`, &colorBefore),
	); err != nil {
		t.Fatalf("loading the theme toggle: %v", err)
	}
	if !csrfCookieMatchesForm {
		t.Fatal("theme form token does not match the browser CSRF cookie")
	}
	if err := chromedp.Run(ctx,
		chromedp.Click(".theme-toggle-form button[type=submit]", chromedp.ByQuery),
		chromedp.Poll(`document.documentElement.classList.contains('theme-light')`, nil, chromedp.WithPollingInterval(25*time.Millisecond), chromedp.WithPollingTimeout(5*time.Second)),
		chromedp.AttributeValue("html", "class", &classAfter, nil, chromedp.ByQuery),
		chromedp.Evaluate(`getComputedStyle(document.body).backgroundColor`, &colorAfter),
		chromedp.Evaluate(`getComputedStyle(document.querySelector('.theme-button .icon-light')).display`, &iconDisplay),
		chromedp.ActionFunc(func(ctx context.Context) error {
			cookies, err := network.GetCookies().WithURLs([]string{baseURL}).Do(ctx)
			if err != nil {
				return err
			}
			for _, cookie := range cookies {
				if cookie.Name == "theme" {
					themeCookieValue = cookie.Value
					themeCookieHTTPOnly = cookie.HTTPOnly
					return nil
				}
			}
			return fmt.Errorf("theme cookie was not stored")
		}),
	); err != nil {
		watcher.report(t, "/")
		t.Fatalf("toggling the theme with JavaScript: %v", err)
	}

	if themeClassPattern.FindString(classBefore) == themeClassPattern.FindString(classAfter) {
		t.Fatalf("theme class did not change: %q", classAfter)
	}
	if colorBefore == colorAfter {
		t.Errorf("theme changed from %q to %q but the computed body background stayed %q",
			classBefore, classAfter, colorAfter)
	}
	if iconDisplay == "none" {
		t.Error("light theme icon remains hidden after switching")
	}
	if themeCookieValue != "light" || !themeCookieHTTPOnly {
		t.Errorf("theme cookie after switching = value %q HttpOnly=%t, want light and HttpOnly", themeCookieValue, themeCookieHTTPOnly)
	}
	postMu.Lock()
	postCount := preferencePosts
	postMu.Unlock()
	if postCount == 0 {
		t.Fatal("theme switch did not POST the server preference form")
	}

	var persistedClass string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/"),
		chromedp.WaitVisible(".theme-toggle-form button[type=submit]", chromedp.ByQuery),
		chromedp.AttributeValue("html", "class", &persistedClass, nil, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("reloading the server-rendered theme: %v", err)
	}
	if themeClassPattern.FindString(persistedClass) != "theme-light" {
		t.Errorf("theme after reloading = %q, want theme-light persisted by server", persistedClass)
	}
}

func TestBrowserThemeToggleWaitsForPreferenceConsent(t *testing.T) {
	ctx := newBrowserContext(t)
	watcher := watchPage(t, ctx)
	var classBefore, classAfter, location string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/"),
		chromedp.WaitVisible(".theme-toggle-form button[type=submit]", chromedp.ByQuery),
		chromedp.AttributeValue("html", "class", &classBefore, nil, chromedp.ByQuery),
		chromedp.Click(".theme-toggle-form button[type=submit]", chromedp.ByQuery),
		chromedp.WaitVisible(".site-banner-warning[role=status]", chromedp.ByQuery),
		chromedp.Location(&location),
		chromedp.AttributeValue("html", "class", &classAfter, nil, chromedp.ByQuery),
	); err != nil {
		watcher.report(t, "/")
		t.Fatalf("submitting the theme toggle without Preferences consent: %v", err)
	}
	if !strings.Contains(location, "consent_required=1") {
		t.Errorf("theme toggle without consent ended at %q, want the consent notice", location)
	}
	if themeClassPattern.FindString(classBefore) != themeClassPattern.FindString(classAfter) {
		t.Errorf("theme changed without Preferences consent: before=%q after=%q", classBefore, classAfter)
	}
}

func TestBrowserEveryThemeRendersDistinctly(t *testing.T) {
	ctx := newBrowserContext(t)
	setBrowserPreferenceConsent(t, ctx)

	colors := map[string]string{}
	for _, theme := range []string{"dark", "light", "auto"} {
		var htmlClass, color string
		if err := chromedp.Run(ctx,
			chromedp.Navigate(fmt.Sprintf("%s/server/preferences/sync/import?theme=%s", baseURL, theme)),
			chromedp.WaitVisible("main", chromedp.ByQuery),
			chromedp.AttributeValue("html", "class", &htmlClass, nil, chromedp.ByQuery),
			chromedp.Evaluate(`getComputedStyle(document.body).backgroundColor`, &color),
		); err != nil {
			t.Fatalf("applying theme %s: %v", theme, err)
		}
		if want := "theme-" + theme; !strings.Contains(htmlClass, want) {
			t.Errorf("after importing theme %s the <html> class is %q, want it to include %q", theme, htmlClass, want)
		}
		if strings.TrimSpace(color) == "" {
			t.Errorf("theme %s produced no computed body background colour", theme)
		}
		colors[theme] = color
	}
	if colors["dark"] == colors["light"] {
		t.Errorf("dark and light themes both compute to background %q", colors["dark"])
	}
}

func TestBrowserAutoThemeTracksSystemColorScheme(t *testing.T) {
	ctx := newBrowserContext(t)
	var darkClass, lightClass, darkBackground, lightBackground, darkColorScheme, lightColorScheme string
	for _, state := range []struct {
		name        string
		class       *string
		background  *string
		colorScheme *string
	}{
		{name: "dark", class: &darkClass, background: &darkBackground, colorScheme: &darkColorScheme},
		{name: "light", class: &lightClass, background: &lightBackground, colorScheme: &lightColorScheme},
	} {
		if err := chromedp.Run(ctx,
			network.SetCookie("theme", "auto").WithURL(baseURL),
			emulation.SetEmulatedMedia().WithFeatures([]*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: state.name}}),
			chromedp.Navigate(baseURL+"/server/about?theme-check="+state.name),
			chromedp.WaitVisible("main", chromedp.ByQuery),
			chromedp.AttributeValue("html", "class", state.class, nil, chromedp.ByQuery),
			chromedp.Evaluate(`getComputedStyle(document.body).backgroundColor`, state.background),
			chromedp.Evaluate(`getComputedStyle(document.documentElement).colorScheme`, state.colorScheme),
		); err != nil {
			t.Fatalf("checking automatic theme with %s system preference: %v", state.name, err)
		}
	}
	if !strings.Contains(darkClass, "theme-auto") || !strings.Contains(lightClass, "theme-auto") {
		t.Errorf("automatic theme class changed with system preference: dark=%q light=%q", darkClass, lightClass)
	}
	if darkBackground == lightBackground || darkColorScheme != "dark" || lightColorScheme != "light" {
		t.Errorf("auto theme did not follow system colors: backgrounds dark=%q light=%q, color-scheme dark=%q light=%q", darkBackground, lightBackground, darkColorScheme, lightColorScheme)
	}
}

func TestBrowserLanguageSwitchingChangesRenderedStrings(t *testing.T) {
	ctx := newBrowserContext(t)
	setBrowserPreferenceConsent(t, ctx)

	var english, spanish, langAttr string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/server/preferences/sync/import?lang=en"),
		chromedp.Navigate(baseURL+"/"),
		chromedp.WaitVisible("h1", chromedp.ByQuery),
		chromedp.Text("h1", &english, chromedp.ByQuery),
		chromedp.Navigate(baseURL+"/server/preferences/sync/import?lang=es"),
		chromedp.Navigate(baseURL+"/"),
		chromedp.WaitVisible("h1", chromedp.ByQuery),
		chromedp.Text("h1", &spanish, chromedp.ByQuery),
		chromedp.AttributeValue("html", "lang", &langAttr, nil, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("switching language: %v", err)
	}
	if strings.TrimSpace(english) == strings.TrimSpace(spanish) {
		t.Errorf("landing heading is %q in both English and Spanish", english)
	}
	if langAttr != "es" {
		t.Errorf("<html lang> is %q after switching to Spanish", langAttr)
	}
	if strings.TrimSpace(spanish) != "Tu IP pública" {
		t.Errorf("Spanish landing heading is %q", spanish)
	}
}

func TestBrowserMobileViewportHasNoHorizontalScroll(t *testing.T) {
	ctx := newBrowserContext(t)
	if err := chromedp.Run(ctx, emulation.SetDeviceMetricsOverride(375, 812, 3, true)); err != nil {
		t.Fatalf("applying the 375x812 viewport: %v", err)
	}

	for _, page := range []string{"/", "/server/about", "/server/preferences", "/server/healthz"} {
		var overflow int64
		var navigationControlsVisible bool
		if err := chromedp.Run(ctx,
			chromedp.Navigate(baseURL+page),
			chromedp.WaitVisible("main", chromedp.ByQuery),
			chromedp.Evaluate(`document.documentElement.scrollWidth - document.documentElement.clientWidth`, &overflow),
			chromedp.Evaluate(`(() => {
				return !!document.querySelector('.nav-checkbox, .nav-toggle, .nav-panel, .nav-overlay');
			})()`, &navigationControlsVisible),
		); err != nil {
			t.Errorf("loading %s at 375x812: %v", page, err)
			continue
		}
		if overflow > 0 {
			t.Errorf("%s scrolls horizontally by %dpx at 375x812", page, overflow)
		}
		if navigationControlsVisible {
			t.Errorf("%s renders a drawer control for its single-link navigation at 375x812", page)
		}
	}
}

func TestBrowserHealthRuntimeSectionOrder(t *testing.T) {
	ctx := newBrowserContext(t)
	var ordered bool
	var databaseInVersion bool
	var runtimeFieldOrder string
	var lastCheckedCount int
	var lastUpdatedAfterStats bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/server/healthz"),
		chromedp.WaitVisible("#healthz-runtime-heading", chromedp.ByQuery),
		chromedp.Evaluate(`(() => {
		  const version = document.querySelector('#healthz-version-heading')?.parentElement;
		  const runtime = document.querySelector('#healthz-runtime-heading')?.parentElement;
		  if (!version || !runtime) return false;
		  return !!(version.compareDocumentPosition(runtime) & Node.DOCUMENT_POSITION_FOLLOWING);
		})()`, &ordered),
		chromedp.Evaluate(`document.querySelector('#healthz-version-heading').parentElement.textContent.toLowerCase().includes('sqlite') || document.querySelector('#healthz-version-heading').parentElement.textContent.toLowerCase().includes('libsql')`, &databaseInVersion),
		chromedp.Evaluate(`Array.from(document.querySelector('#healthz-runtime-heading')?.closest('section')?.querySelectorAll('dl [data-health-field]') || [], field => field.dataset.healthField).join(',')`, &runtimeFieldOrder),
		chromedp.Evaluate(`(document.body.innerText.match(/last checked/gi) || []).length`, &lastCheckedCount),
		chromedp.Evaluate(`(() => {
		  const stats = document.querySelector('#healthz-section-5')?.parentElement;
		  const updated = document.getElementById('healthz-auto-refresh');
		  return !!(stats && updated && (stats.compareDocumentPosition(updated) & Node.DOCUMENT_POSITION_FOLLOWING));
		})()`, &lastUpdatedAfterStats),
	); err != nil {
		t.Fatalf("loading health page runtime sections: %v", err)
	}
	if !ordered {
		t.Error("health runtime section does not follow the version section")
	}
	if databaseInVersion || runtimeFieldOrder != "uptime,mode,database,timestamp" || lastCheckedCount != 1 || !lastUpdatedAfterStats {
		t.Errorf("health fields are misplaced: version_database=%t runtime_order=%q last_checked_count=%d last_updated_after_stats=%t", databaseInVersion, runtimeFieldOrder, lastCheckedCount, lastUpdatedAfterStats)
	}
}

func TestBrowserHealthRefreshCountdownPauseResumePreservesLocaleOrder(t *testing.T) {
	ctx := newBrowserContext(t)
	var initial string
	var paused string
	var resumed string
	var pausedState string
	var resumeLabel string
	var resumedState string
	var pauseLabel string
	var countdownLive string
	var countdownHasLive bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/server/healthz?lang=zh"),
		chromedp.WaitVisible("#healthz-auto-refresh", chromedp.ByQuery),
		chromedp.Text("#countdown", &initial, chromedp.ByQuery),
		chromedp.AttributeValue("#countdown", "aria-live", &countdownLive, &countdownHasLive, chromedp.ByQuery),
		chromedp.Click("#healthz-refresh-toggle", chromedp.ByQuery),
		chromedp.AttributeValue("#healthz-refresh-toggle", "aria-pressed", &pausedState, nil, chromedp.ByQuery),
		chromedp.Text("#healthz-refresh-toggle", &resumeLabel, chromedp.ByQuery),
		chromedp.Text("#countdown", &paused, chromedp.ByQuery),
		chromedp.Sleep(1200*time.Millisecond),
		chromedp.Text("#countdown", &paused, chromedp.ByQuery),
		chromedp.Click("#healthz-refresh-toggle", chromedp.ByQuery),
		chromedp.AttributeValue("#healthz-refresh-toggle", "aria-pressed", &resumedState, nil, chromedp.ByQuery),
		chromedp.Text("#healthz-refresh-toggle", &pauseLabel, chromedp.ByQuery),
		chromedp.Sleep(1200*time.Millisecond),
		chromedp.Text("#countdown", &resumed, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("loading localized health countdown: %v", err)
	}
	if initial != "30" || paused != initial || resumed == paused || pausedState != "true" || resumeLabel != "恢复刷新" || resumedState != "false" || pauseLabel != "暂停刷新" || countdownHasLive {
		t.Fatalf("localized health countdown initial=%q paused=%q resumed=%q paused_state=%q resume_label=%q resumed_state=%q pause_label=%q aria_live=%q has_aria_live=%t", initial, paused, resumed, pausedState, resumeLabel, resumedState, pauseLabel, countdownLive, countdownHasLive)
	}
}

func TestBrowserHealthRefreshStartsPausedForReducedMotion(t *testing.T) {
	ctx := newBrowserContext(t)
	var pressed string
	var label string
	var initial string
	var updated string
	if err := chromedp.Run(ctx,
		emulation.SetEmulatedMedia().WithFeatures([]*emulation.MediaFeature{{Name: "prefers-reduced-motion", Value: "reduce"}}),
		chromedp.Navigate(baseURL+"/server/healthz"),
		chromedp.WaitVisible("#healthz-auto-refresh", chromedp.ByQuery),
		chromedp.AttributeValue("#healthz-refresh-toggle", "aria-pressed", &pressed, nil, chromedp.ByQuery),
		chromedp.Text("#healthz-refresh-toggle", &label, chromedp.ByQuery),
		chromedp.Text("#countdown", &initial, chromedp.ByQuery),
		chromedp.Sleep(1200*time.Millisecond),
		chromedp.Text("#countdown", &updated, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("loading health page with reduced motion: %v", err)
	}
	if pressed != "true" || label != "Resume refresh" || initial != "30" || updated != initial {
		t.Fatalf("reduced-motion refresh state pressed=%q label=%q initial=%q updated=%q", pressed, label, initial, updated)
	}
}

func TestBrowserAPIDocsPagesInitialise(t *testing.T) {
	ctx := newBrowserContext(t)

	var swaggerMount, swaggerOperations, swaggerDisclosure, graphiqlMount, graphiqlSampleValid, graphqlResponse bool
	var graphqlRequests []string
	var graphqlDirectResponse string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/server/docs/swagger"),
		chromedp.WaitVisible("#swagger-ui", chromedp.ByQuery),
		chromedp.WaitVisible(".swagger-ui .opblock", chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('#swagger-ui').dataset.specUrl !== undefined`, &swaggerMount),
		chromedp.Evaluate(`document.querySelectorAll('.swagger-ui .opblock').length > 0`, &swaggerOperations),
		chromedp.Evaluate(`(() => {
		  const control = document.querySelector('.opblock-summary-control');
		  const accessibleName = control?.getAttribute('aria-label') || control?.innerText || '';
		  return !!control && control.tagName === 'BUTTON' && control.tabIndex === 0 &&
		    (!control.hasAttribute('role') || control.getAttribute('role') === 'button') &&
		    (control.getAttribute('aria-expanded') === 'true' || control.getAttribute('aria-expanded') === 'false') &&
		    !!accessibleName.trim();
		})()`, &swaggerDisclosure),
		chromedp.Navigate(baseURL+"/server/docs/graphql"),
		chromedp.WaitVisible("#graphiql .graphiql-container", chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('#graphiql .graphiql-container') !== null`, &graphiqlMount),
		chromedp.WaitVisible("button.graphiql-execute-button", chromedp.ByQuery),
		chromedp.Poll(`document.querySelector('.graphiql-query-editor .CodeMirror-code')?.innerText.includes('health')`, nil, chromedp.WithPollingTimeout(10*time.Second)),
		chromedp.Evaluate(`(() => {
		  const query = document.querySelector('.graphiql-query-editor .CodeMirror-code')?.innerText || '';
		  return query.includes('v1Ip') && !query.includes('myIP');
		})()`, &graphiqlSampleValid),
		chromedp.Click("button.graphiql-execute-button", chromedp.ByQuery),
		chromedp.Sleep(2*time.Second),
		chromedp.Evaluate(`performance.getEntriesByType('resource').map(entry => entry.name).filter(name => name.includes('/graphql'))`, &graphqlRequests),
	); err != nil {
		t.Fatalf("loading the API documentation pages: %v", err)
	}
	queryResponse, err := http.Post(baseURL+"/api/v1/server/graphql", "application/json", bytes.NewBufferString(`{"query":"{ health { status version } }"}`))
	if err != nil {
		t.Fatalf("querying the GraphQL endpoint: %v", err)
	}
	queryBody, readErr := io.ReadAll(queryResponse.Body)
	closeErr := queryResponse.Body.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("reading GraphQL query response: read=%v close=%v", readErr, closeErr)
	}
	graphqlDirectResponse = string(queryBody)
	graphqlBrowserRequest := false
	for _, requestURL := range graphqlRequests {
		if strings.Contains(requestURL, "/api/v1/server/graphql") {
			graphqlBrowserRequest = true
			break
		}
	}
	graphqlResponse = graphqlBrowserRequest && queryResponse.StatusCode == http.StatusOK &&
		strings.Contains(graphqlDirectResponse, `"health"`) && strings.Contains(graphqlDirectResponse, `"status"`)
	if !swaggerMount || !swaggerOperations {
		t.Error("Swagger UI did not load documented operations from its OpenAPI spec")
	}
	if !swaggerDisclosure {
		t.Error("Swagger operation summaries lost keyboard disclosure semantics or an accessible label")
	}
	if !graphiqlMount {
		t.Error("GraphiQL page rendered without a GraphQL surface")
	}
	if !graphiqlSampleValid {
		t.Error("GraphiQL's sample query does not use the current IP field contract")
	}
	if !graphqlResponse {
		t.Errorf("running the sample GraphQL query did not return a health response: requests=%v direct=%q", graphqlRequests, graphqlDirectResponse)
	}
}

func TestBrowserOwnerTokenIssueAndLinkedTokenFormsWork(t *testing.T) {
	ctx := newBrowserContext(t)
	watcher := watchPage(t, ctx)
	var primaryShown, linkedShown bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/"),
		chromedp.WaitVisible(`[data-action="consent-accept"]`, chromedp.ByQuery),
		chromedp.Click(`[data-action="consent-accept"]`, chromedp.ByQuery),
		chromedp.WaitNotPresent("#consent-banner", chromedp.ByQuery),
		chromedp.Navigate(baseURL+"/server/preferences/tokens"),
		chromedp.WaitVisible(`form[action="/server/preferences/token/create"] button[type="submit"]`, chromedp.ByQuery),
		chromedp.Click(`form[action="/server/preferences/token/create"] button[type="submit"]`, chromedp.ByQuery),
		chromedp.WaitVisible("#primary-token-heading", chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('#primary code.copy-value')?.textContent.trim().length > 0`, &primaryShown),
	); err != nil {
		t.Fatalf("issuing an owner token in the browser: %v", err)
	}
	var linkedName string
	var linkedFormValid bool
	if err := chromedp.Run(ctx,
		chromedp.SendKeys("#linked-token-name", "e2e-browser-client", chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('form[action="/server/preferences/tokens"]').checkValidity()`, &linkedFormValid),
		chromedp.Evaluate(`document.querySelector('#linked-token-name').value`, &linkedName),
		chromedp.Click(`form[action="/server/preferences/tokens"] button[type="submit"]`, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("submitting the linked-token form in the browser: %v", err)
	}
	waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := chromedp.Run(waitCtx,
		chromedp.WaitVisible("#linked-token-list li", chromedp.ByQuery),
		chromedp.Evaluate(`document.body.innerText.includes('e2e-browser-client')`, &linkedShown),
	); err != nil {
		var location string
		var state struct {
			URL        string `json:"url"`
			TokenCount int    `json:"tokenCount"`
			HasName    bool   `json:"hasName"`
		}
		_ = chromedp.Run(ctx, chromedp.Location(&location), chromedp.Evaluate(`({url: location.href, tokenCount: document.querySelectorAll('#linked-token-list li').length, hasName: document.body.innerText.includes('e2e-browser-client')})`, &state))
		watcher.report(t, "owner-token browser flow")
		t.Fatalf("linked token was not rendered within 10s (location %q, input %q, form valid %t, tokens %d, name present %t): %v", location, linkedName, linkedFormValid, state.TokenCount, state.HasName, err)
	}
	if !primaryShown {
		t.Error("new owner token was not revealed once after issuance")
	}
	if !linkedShown {
		t.Error("linked-token form did not render the created token in the browser")
	}
}

func TestBrowserErrorPageIsThemedNotBlank(t *testing.T) {
	ctx := newBrowserContext(t)

	var title string
	var bodyLength int64
	var background string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/definitely-not-a-real-page"),
		chromedp.WaitVisible(".page-title", chromedp.ByQuery),
		chromedp.Text(".page-title", &title, chromedp.ByQuery),
		chromedp.Evaluate(`document.body.innerText.trim().length`, &bodyLength),
		chromedp.Evaluate(`getComputedStyle(document.body).backgroundColor`, &background),
	); err != nil {
		t.Fatalf("loading the 404 page: %v", err)
	}
	if !strings.HasPrefix(strings.TrimSpace(title), "404") {
		t.Errorf("404 page heading is %q", title)
	}
	if bodyLength < 20 {
		t.Errorf("404 page body holds only %d characters of text", bodyLength)
	}
	if strings.TrimSpace(background) == "" || background == "rgba(0, 0, 0, 0)" {
		t.Errorf("404 page is unthemed, computed background is %q", background)
	}
}

func TestBrowserDebug500UsesThemedErrorPage(t *testing.T) {
	ctx := newBrowserContext(t)
	if err := chromedp.Run(ctx, network.SetExtraHTTPHeaders(network.Headers{"Authorization": "Bearer " + e2eOperatorToken})); err != nil {
		t.Fatalf("setting the isolated debug bearer token: %v", err)
	}
	var title, body string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/debug/error500"),
		chromedp.WaitVisible(".page-title", chromedp.ByQuery),
		chromedp.Text(".page-title", &title, chromedp.ByQuery),
		chromedp.Text("main", &body, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("loading the protected 500 page: %v", err)
	}
	if !strings.Contains(title, "500") {
		t.Errorf("500 page heading is %q", title)
	}
	if strings.Contains(strings.ToLower(body), "goroutine") || strings.Contains(strings.ToLower(body), "stack trace") {
		t.Errorf("500 page exposed internal diagnostics: %q", body)
	}
}

func TestBrowserToggleTracksFitAtRequiredViewports(t *testing.T) {
	ctx := newBrowserContext(t)
	if err := chromedp.Run(ctx, network.SetExtraHTTPHeaders(network.Headers{"Authorization": "Bearer " + e2eOperatorToken})); err != nil {
		t.Fatalf("setting the isolated debug bearer token: %v", err)
	}

	pages := []string{"/server/preferences", "/debug/components"}
	viewports := []struct {
		width  int64
		height int64
	}{
		{width: 320, height: 640},
		{width: 768, height: 1024},
		{width: 1280, height: 800},
	}

	for _, page := range pages {
		for _, viewport := range viewports {
			var result struct {
				Count  int      `json:"count"`
				Issues []string `json:"issues"`
			}
			err := chromedp.Run(ctx,
				emulation.SetDeviceMetricsOverride(viewport.width, viewport.height, 1, false),
				chromedp.Navigate(baseURL+page),
				chromedp.WaitVisible("main", chromedp.ByQuery),
				chromedp.Evaluate(`(() => {
				  const tracks = [...document.querySelectorAll('.toggle-track')];
				  const issues = [];
				  tracks.forEach((track, index) => {
				    const box = track.getBoundingClientRect();
				    const thumb = track.querySelector('.toggle-thumb')?.getBoundingClientRect();
				    if (box.width < 40 || box.height < 24) issues.push('track ' + index + ' is smaller than 40x24 CSS px');
				    if (!thumb || thumb.width === 0 || thumb.height === 0 || thumb.left < box.left || thumb.top < box.top || thumb.right > box.right || thumb.bottom > box.bottom) {
				      issues.push('thumb ' + index + ' is missing, collapsed, or outside its track');
				    }
				  });
				  return {count: tracks.length, issues};
			})()`, &result),
			)
			if err != nil {
				t.Errorf("loading %s at %dx%d: %v", page, viewport.width, viewport.height, err)
				continue
			}
			if result.Count == 0 {
				t.Errorf("%s contains no toggle tracks at %dx%d", page, viewport.width, viewport.height)
			}
			for _, issue := range result.Issues {
				t.Errorf("%s at %dx%d: %s", page, viewport.width, viewport.height, issue)
			}
		}
	}
}

func TestBrowserComponentsAdaptToContainerWidth(t *testing.T) {
	ctx := newBrowserContext(t)
	if err := chromedp.Run(ctx, network.SetExtraHTTPHeaders(network.Headers{"Authorization": "Bearer " + e2eOperatorToken})); err != nil {
		t.Fatalf("setting the isolated debug bearer token: %v", err)
	}

	var result struct {
		InfoNarrowColumns int     `json:"infoNarrowColumns"`
		InfoWideColumns   int     `json:"infoWideColumns"`
		SearchNarrowWidth float64 `json:"searchNarrowWidth"`
		SearchWideWidth   float64 `json:"searchWideWidth"`
	}
	err := chromedp.Run(ctx,
		emulation.SetDeviceMetricsOverride(1280, 800, 1, false),
		chromedp.Navigate(baseURL+"/debug/components"),
		chromedp.WaitVisible(".section-card .info-list", chromedp.ByQuery),
		chromedp.Evaluate(`(() => {
		  const info = document.querySelector('.section-card .info-list');
		  const infoCard = info.closest('.section-card');
		  const search = document.querySelector('.section-card .search-form');
		  const searchCard = search.closest('.section-card');
		  const button = search.querySelector('.search-form-row .btn');
		  const columns = () => getComputedStyle(info).gridTemplateColumns.trim().split(/\s+/).length;
		  infoCard.style.width = '400px';
		  infoCard.style.maxWidth = 'none';
		  const infoNarrowColumns = columns();
		  infoCard.style.width = '600px';
		  const infoWideColumns = columns();
		  searchCard.style.width = '400px';
		  searchCard.style.maxWidth = 'none';
		  const searchNarrowWidth = button.getBoundingClientRect().width;
		  searchCard.style.width = '600px';
		  const searchWideWidth = button.getBoundingClientRect().width;
		  return {infoNarrowColumns, infoWideColumns, searchNarrowWidth, searchWideWidth};
		})()`, &result),
	)
	if err != nil {
		t.Fatalf("measuring component layouts at fixed viewport widths: %v", err)
	}
	if result.InfoNarrowColumns != 1 || result.InfoWideColumns < 2 {
		t.Errorf("info-list columns at 400px and 600px card widths are %d and %d, want 1 and at least 2", result.InfoNarrowColumns, result.InfoWideColumns)
	}
	if result.SearchNarrowWidth <= result.SearchWideWidth {
		t.Errorf("search button widths at 400px and 600px card widths are %.1fpx and %.1fpx, want a stacked narrow button and compact wide button", result.SearchNarrowWidth, result.SearchWideWidth)
	}
}
