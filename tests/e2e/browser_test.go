//go:build e2e

// Tier 3 of AI.md PART 28 "Browser E2E Testing": a real Chromium with
// JavaScript enabled. These tests cover the enhanced behaviour layered on top
// of the server-rendered pages, plus the universal requirements the spec puts
// on every project — zero console errors or warnings, zero failed asset requests, working
// theme switching with real computed-style changes, and a usable 375x812
// mobile layout.
package e2e

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

var browserPagePaths = []string{
	"/",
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
				parts = append(parts, string(arg.Value))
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

	if err := chromedp.Run(ctx, network.SetExtraHTTPHeaders(network.Headers{"Authorization": "Bearer " + e2eOperatorToken})); err != nil {
		t.Fatalf("setting the isolated debug bearer token: %v", err)
	}

	for _, page := range browserPagePaths {
		watcher.reset()
		var issues []string
		if err := chromedp.Run(ctx,
			chromedp.Navigate(baseURL+page),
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

func TestBrowserPageOverflowAcrossThemesAndViewports(t *testing.T) {
	ctx := newBrowserContext(t)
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
			for _, page := range browserPagePaths {
				var issues []string
				var componentIssues []string
				err := chromedp.Run(ctx,
					emulation.SetDeviceMetricsOverride(viewport.width, viewport.height, 1, false),
					chromedp.Navigate(baseURL+page),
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
					    const minimum = window.innerWidth < 768 ? 44 : 24;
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
			const brandName = logo ? logo.getAttribute('alt') : '';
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
		    footerHasBranding: footerRows.some(row => row.textContent.includes('Made with')),
		    footerHasCopyright: !!(footer && brandName && footer.textContent.includes('©') && footer.textContent.toLowerCase().includes(brandName.toLowerCase()) && footer.textContent.includes(String(new Date().getFullYear()))),
		    footerLastUpdateIsLast: !!(lastRow && lastRow.querySelector('a[href="/server/healthz"]')),
			  footerRowsFollowAIOrder: footerOrder.every((index, position) => position === 0 || footerOrder[position - 1] < index),
			  overlayRowsHaveAddresses,
			  pwaPromptIsOutsideFooter: !!(main && document.getElementById('pwa-install-btn') && main.contains(document.getElementById('pwa-install-btn'))),
		    headerPrecedesMain: !!(brand && main && (brand.compareDocumentPosition(main) & Node.DOCUMENT_POSITION_FOLLOWING))
		  };
		})()`, &homepageChecks),
	); err != nil {
		t.Fatalf("loading the landing page: %v", err)
	}
	if strings.TrimSpace(heading) != "ipgaze — your public IP" {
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
	if !homepageChecks["footerHasCopyright"] {
		t.Errorf("landing page footer text is missing required branding: %q", strings.TrimSpace(footerText))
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
		chromedp.Evaluate(`document.querySelector('.copy-btn').classList.contains('copied')`, &copiedClass),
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

	var classBefore, classAfter, colorBefore, colorAfter string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/"),
		chromedp.WaitVisible(".theme-toggle-form button[type=submit]", chromedp.ByQuery),
		chromedp.AttributeValue("html", "class", &classBefore, nil, chromedp.ByQuery),
		chromedp.Evaluate(`getComputedStyle(document.body).backgroundColor`, &colorBefore),
		chromedp.Click(".theme-toggle-form button[type=submit]", chromedp.ByQuery),
		chromedp.Sleep(500*time.Millisecond),
		chromedp.AttributeValue("html", "class", &classAfter, nil, chromedp.ByQuery),
		chromedp.Evaluate(`getComputedStyle(document.body).backgroundColor`, &colorAfter),
	); err != nil {
		t.Fatalf("toggling the theme with JavaScript: %v", err)
	}

	if themeClassPattern.FindString(classBefore) == themeClassPattern.FindString(classAfter) {
		t.Fatalf("theme class did not change: %q", classAfter)
	}
	if colorBefore == colorAfter {
		t.Errorf("theme changed from %q to %q but the computed body background stayed %q",
			classBefore, classAfter, colorAfter)
	}
}

func TestBrowserEveryThemeRendersDistinctly(t *testing.T) {
	ctx := newBrowserContext(t)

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

func TestBrowserLanguageSwitchingChangesRenderedStrings(t *testing.T) {
	ctx := newBrowserContext(t)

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
	if strings.TrimSpace(spanish) != "ipgaze — tu IP pública" {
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
		var burgerVisible bool
		if err := chromedp.Run(ctx,
			chromedp.Navigate(baseURL+page),
			chromedp.WaitVisible("main", chromedp.ByQuery),
			chromedp.Evaluate(`document.documentElement.scrollWidth - document.documentElement.clientWidth`, &overflow),
			chromedp.Evaluate(`(() => {
				const burger = document.querySelector('.nav-toggle');
				if (!burger) { return false; }
				const box = burger.getBoundingClientRect();
				return box.width > 0 && box.height > 0;
			})()`, &burgerVisible),
		); err != nil {
			t.Errorf("loading %s at 375x812: %v", page, err)
			continue
		}
		if overflow > 0 {
			t.Errorf("%s scrolls horizontally by %dpx at 375x812", page, overflow)
		}
		if !burgerVisible {
			t.Errorf("%s has no usable navigation control at 375x812", page)
		}
	}
}

func TestBrowserAPIDocsPagesInitialise(t *testing.T) {
	ctx := newBrowserContext(t)

	var swaggerMount, swaggerOperations, graphiqlMount, graphqlResponse bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/server/docs/swagger"),
		chromedp.WaitVisible("#swagger-ui", chromedp.ByQuery),
		chromedp.WaitVisible(".swagger-ui .opblock", chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('#swagger-ui').dataset.specUrl !== undefined`, &swaggerMount),
		chromedp.Evaluate(`document.querySelectorAll('.swagger-ui .opblock').length > 0`, &swaggerOperations),
		chromedp.Navigate(baseURL+"/server/docs/graphql"),
		chromedp.WaitVisible("#graphiql .graphiql-container", chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('#graphiql .graphiql-container') !== null`, &graphiqlMount),
		chromedp.WaitVisible("button.graphiql-execute-button", chromedp.ByQuery),
		chromedp.Click("button.graphiql-execute-button", chromedp.ByQuery),
		chromedp.Sleep(2*time.Second),
		chromedp.Evaluate(`document.querySelector('.graphiql-response')?.innerText.includes('"health"') && document.querySelector('.graphiql-response')?.innerText.includes('"status"')`, &graphqlResponse),
	); err != nil {
		t.Fatalf("loading the API documentation pages: %v", err)
	}
	if !swaggerMount || !swaggerOperations {
		t.Error("Swagger UI did not load documented operations from its OpenAPI spec")
	}
	if !graphiqlMount {
		t.Error("GraphiQL page rendered without a GraphQL surface")
	}
	if !graphqlResponse {
		t.Error("running the sample GraphQL query did not render a health response")
	}
}

func TestBrowserOwnerTokenIssueAndLinkedTokenFormsWork(t *testing.T) {
	ctx := newBrowserContext(t)
	watcher := watchPage(t, ctx)
	var primaryShown, linkedShown bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/"),
		chromedp.WaitVisible(".btn-accept", chromedp.ByQuery),
		chromedp.Click(".btn-accept", chromedp.ByQuery),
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
