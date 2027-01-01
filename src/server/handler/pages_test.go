package handler

import (
	"bufio"
	"container/list"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/privacysignal"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/db"
	"github.com/apimgr/ipgaze/src/email"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/apimgr/ipgaze/src/notify"
	"github.com/apimgr/ipgaze/src/security"
)

func TestPrivacySignalSuppressesGuestPreferences(t *testing.T) {
	h := newTestPagesHandler()
	r := newBrowserRequest("/server/preferences")
	r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true,"analytics":true}`)})
	r.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	r.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	r.AddCookie(&http.Cookie{Name: lookupWidgetPreferenceCookie, Value: "city"})
	r = privacysignal.WithSignal(r, privacysignal.GPC)

	if preferences, analytics := consentCategories(r); preferences || analytics {
		t.Fatalf("consentCategories() = (%t, %t), want both disabled", preferences, analytics)
	}
	if got := h.currentTheme(r); got != "dark" {
		t.Errorf("currentTheme() = %q, want default dark theme", got)
	}
	if got := i18n.DetectLocale(r); got == "fr" {
		t.Errorf("DetectLocale() = %q, want locale from request/header without preference cookie", got)
	}
	if got := currentLookupPreferences(r); len(got) != 0 {
		t.Errorf("currentLookupPreferences() = %#v, want empty preferences", got)
	}
	if got := h.NewPageData(r).PrivacySignalNotice; got == "" {
		t.Error("NewPageData() did not expose a privacy-signal notice to the template")
	}
	if got := h.NewPageData(r).DocsURL; got != "https://github.com/apimgr/ipgaze/tree/main/docs" {
		t.Errorf("NewPageData().DocsURL = %q, want canonical repository documentation URL", got)
	}
}

func TestPrivacySignalNoticesAreLocalized(t *testing.T) {
	for _, lang := range i18n.SupportedLocales {
		request := newBrowserRequest("/server/privacy").WithContext(i18n.WithLang(context.Background(), lang))
		gpc := privacySignalNotice(privacysignal.WithSignal(request, privacysignal.GPC))
		dnt := privacySignalNotice(privacysignal.WithSignal(request, privacysignal.DNT))
		if gpc == "" || dnt == "" {
			t.Errorf("privacy signal notices are empty for locale %q", lang)
		}
		if gpc == dnt {
			t.Errorf("GPC and DNT notices are identical for locale %q", lang)
		}
		if lang != "en" && (gpc == i18n.T(i18n.WithLang(context.Background(), "en"), "privacy.signal_gpc_received") || dnt == i18n.T(i18n.WithLang(context.Background(), "en"), "privacy.signal_dnt_received")) {
			t.Errorf("privacy signal notices fell back to English for locale %q", lang)
		}
	}
}

// browserUserAgent is a graphical-browser User-Agent. Frontend page tests that
// assert on rendered HTML must send one: under AI.md PART 14 a request with no
// User-Agent is classified as an HTTP tool and receives HTML2TextConverter
// output instead of the HTML document.
const browserUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"

// newBrowserRequest builds a GET request that the PART 14 dispatch classifies
// as a graphical browser.
func newBrowserRequest(target string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Header.Set("User-Agent", browserUserAgent)
	return req
}

var captchaExpression = regexp.MustCompile(`(\d+)\s*([+-])\s*(\d+)`)

func captchaAnswer(t *testing.T, question string) int {
	t.Helper()
	match := captchaExpression.FindStringSubmatch(question)
	if len(match) != 4 {
		t.Fatalf("captcha question %q has no arithmetic expression", question)
	}
	first, err := strconv.Atoi(match[1])
	if err != nil {
		t.Fatal(err)
	}
	second, err := strconv.Atoi(match[3])
	if err != nil {
		t.Fatal(err)
	}
	if match[2] == "-" {
		return first - second
	}
	return first + second
}

func newTestPagesHandler() *PagesHandler {
	return NewPagesHandler("1.0.0", "2024-01-01", netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""), func(w http.ResponseWriter, _ *http.Request, page string, data interface{}) error {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		//nolint:errcheck
		w.Write([]byte("<!-- template: " + page + " -->"))
		return nil
	})
}

func configureTestOrigin(t *testing.T, handler *PagesHandler) {
	t.Helper()
	t.Setenv("DOMAIN", "example.com")
	if handler.Config == nil {
		handler.Config = config.DefaultConfig()
	}
	handler.Trust.SetURLConfig(handler.Config)
}

func TestNewPagesHandler(t *testing.T) {
	h := newTestPagesHandler()
	if h.Version != "1.0.0" {
		t.Errorf("Version = %q, want %q", h.Version, "1.0.0")
	}
	if h.BuildDate != "2024-01-01" {
		t.Errorf("BuildDate = %q, want %q", h.BuildDate, "2024-01-01")
	}
	if h.Render == nil {
		t.Error("Render = nil, want non-nil")
	}
}

func TestHubRegistriesExposeEveryRegisteredPageInOrder(t *testing.T) {
	ctx := context.Background()
	helpPages := registeredHubPages(ctx, helpPageRegistry)
	preferencePages := preferencePageRegistry(ctx)
	registered := RegisteredHubPagePaths()
	if len(registered) != len(helpPages)+len(preferencePages) {
		t.Fatalf("RegisteredHubPagePaths() has %d paths, help/preferences expose %d pages", len(registered), len(helpPages)+len(preferencePages))
	}
	registeredSet := make(map[string]bool, len(registered))
	for _, path := range registered {
		if registeredSet[path] {
			t.Errorf("hub page %q is registered more than once", path)
		}
		registeredSet[path] = true
	}
	for _, page := range append(append([]HubPage(nil), helpPages...), preferencePages...) {
		if !registeredSet[page.Path] {
			t.Errorf("hub page %q is missing from RegisteredHubPagePaths", page.Path)
		}
		if page.Title == "" || page.Description == "" {
			t.Errorf("hub page %q has an empty title or description", page.Path)
		}
	}
	for name, pages := range map[string][]HubPage{"help": helpPages, "preferences": preferencePages} {
		for i := 1; i < len(pages); i++ {
			if pages[i-1].Order > pages[i].Order {
				t.Errorf("%s hub pages are not ordered: %q (%d) follows %q (%d)", name, pages[i].Path, pages[i].Order, pages[i-1].Path, pages[i-1].Order)
			}
		}
	}
	if got := (&PagesHandler{}).buildHelpResponse(ctx, "en").Pages; len(got) != len(helpPages) {
		t.Errorf("help JSON contains %d registered pages, want %d", len(got), len(helpPages))
	}
}

func TestFormatUserTimestamp(t *testing.T) {
	if got := formatUserTimestamp(nil, "2026-11-06T16:00:00Z", "en"); !strings.HasPrefix(got, "November 06, 2026 at ") {
		t.Errorf("formatUserTimestamp() = %q, want localized human-readable date", got)
	}
	if got := formatUserTimestamp(nil, "N/A", "en"); got != "N/A" {
		t.Errorf("formatUserTimestamp(N/A) = %q, want unchanged fallback", got)
	}
}

func TestServerRedirectHandler(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodGet, "/server", nil)
	w := httptest.NewRecorder()

	h.ServerRedirectHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusMovedPermanently {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusMovedPermanently)
	}
	loc := res.Header.Get("Location")
	if loc != "/server/about" {
		t.Errorf("Location = %q, want %q", loc, "/server/about")
	}
}

func TestBuildAboutResponse_DefaultVersion(t *testing.T) {
	h := NewPagesHandler("", "2024-01-01", netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""), nil)
	resp := h.buildAboutResponse("en")
	if resp.Version != "dev" {
		t.Errorf("Version = %q, want %q", resp.Version, "dev")
	}
}

func TestBuildAboutResponse_Fields(t *testing.T) {
	h := newTestPagesHandler()
	resp := h.buildAboutResponse("en")
	if resp.Name != "IPGaze" {
		t.Errorf("Name = %q, want %q", resp.Name, "IPGaze")
	}
	if len(resp.Features) == 0 {
		t.Error("Features is empty, want at least one entry")
	}
	for _, section := range []string{"## Features", "## Version", "## Links", "## Attribution"} {
		if !strings.Contains(resp.Content, section) {
			t.Errorf("About content is missing %q", section)
		}
	}
	if resp.Links.Repository == "" {
		t.Error("Links.Repository is empty")
	}
	if resp.Links.Website == "" {
		t.Error("Links.Website is empty")
	}
	if resp.Links.Docs != commonversion.DocsURL || !strings.Contains(resp.Content, "- Documentation: "+commonversion.DocsURL) {
		t.Errorf("canonical documentation link is missing: %#v", resp.Links)
	}
	linksJSON, err := json.Marshal(resp.Links)
	if err != nil {
		t.Fatalf("marshal about links: %v", err)
	}
	if !strings.Contains(string(linksJSON), `"docs":"`+commonversion.DocsURL+`"`) {
		t.Errorf("canonical documentation link is missing from JSON: %s", linksJSON)
	}
}

func TestOperatorContentFormatDefaultsAndRestrictions(t *testing.T) {
	for _, test := range []struct {
		name       string
		configured string
		want       string
		valid      bool
	}{
		{name: "about", want: "md", valid: true},
		{name: "privacy", configured: "TXT", want: "txt", valid: true},
		{name: "header", want: "html", valid: true},
		{name: "footer", want: "html", valid: true},
		{name: "header", configured: "md", want: "md", valid: false},
		{name: "footer", configured: "txt", want: "txt", valid: false},
		{name: "terms", configured: "xml", want: "xml", valid: false},
	} {
		t.Run(test.name+"/"+test.configured, func(t *testing.T) {
			got, valid := operatorContentFormat(test.name, test.configured)
			if got != test.want || valid != test.valid {
				t.Errorf("operatorContentFormat(%q, %q) = %q, %v; want %q, %v", test.name, test.configured, got, valid, test.want, test.valid)
			}
		})
	}
}

func TestServerAboutHandlerProvidesVersionAndProjectLinks(t *testing.T) {
	h := newTestPagesHandler()
	h.Config = &config.AppConfig{}
	h.Config.Server.Branding.Title = "Custom IPGaze"
	h.Config.Server.Branding.Tagline = config.LocalizedText{Text: "Project tagline"}
	h.Config.Server.Branding.Description = config.LocalizedText{Text: "Project description"}
	h.Render = func(_ http.ResponseWriter, _ *http.Request, page string, value interface{}) error {
		data, ok := value.(PageData)
		if !ok {
			t.Fatalf("template data has type %T, want PageData", value)
		}
		if page != "about.tmpl" {
			t.Errorf("page = %q, want about.tmpl", page)
		}
		if data.ProjectName != "Custom IPGaze" || data.About.Name != "Custom IPGaze" {
			t.Errorf("about name = %q / %q, want configured branding", data.ProjectName, data.About.Name)
		}
		if data.Version != "1.0.0" || data.About.Version != "1.0.0" {
			t.Errorf("about version = %q / %q, want 1.0.0", data.Version, data.About.Version)
		}
		if data.About.Tagline != "Project tagline" || data.About.Description != "Project description" {
			t.Errorf("about branding = %#v, want configured tagline and description", data.About)
		}
		if data.About.Links.Repository == "" || data.About.Links.Website == "" || data.About.Links.Docs != commonversion.DocsURL {
			t.Errorf("about links are incomplete: %#v", data.About.Links)
		}
		return nil
	}
	h.ServerAboutHandler(httptest.NewRecorder(), newBrowserRequest("/server/about"))
}

func TestServerAboutHandler_HTML(t *testing.T) {
	h := newTestPagesHandler()
	req := newBrowserRequest("/server/about")
	w := httptest.NewRecorder()

	h.ServerAboutHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
	}
	body := w.Body.String()
	if !strings.Contains(body, "about.tmpl") {
		t.Errorf("body does not reference about.tmpl: %q", body)
	}
}

func TestServerAboutHandler_RenderError(t *testing.T) {
	h := NewPagesHandler("1.0.0", "", netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""), func(w http.ResponseWriter, _ *http.Request, page string, data interface{}) error {
		return &testRenderError{}
	})
	req := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	w := httptest.NewRecorder()

	h.ServerAboutHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusInternalServerError {
		t.Errorf("StatusCode = %d, want %d on render error", res.StatusCode, http.StatusInternalServerError)
	}
}

type testRenderError struct{}

func (e *testRenderError) Error() string { return "template render failed" }

func TestAPIV1ServerAboutHandlerLocalizesContent(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/about?lang=es", nil)
	w := httptest.NewRecorder()
	h.APIV1ServerAboutHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("StatusCode = %d, want %d", w.Code, http.StatusOK)
	}
	for _, text := range []string{"Características", "Compatible con IPv4 e IPv6", "Sitio web", "Repositorio"} {
		if !strings.Contains(w.Body.String(), text) {
			t.Errorf("Spanish about response is missing %q", text)
		}
	}
	if strings.Contains(w.Body.String(), "## Features") {
		t.Error("Spanish about response contains the English Features heading")
	}
}

func TestAPIV1ServerAboutHandler(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/about", nil)
	w := httptest.NewRecorder()

	h.APIV1ServerAboutHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
	}
	ct := res.Header.Get("Content-Type")
	if ct != "application/json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/json")
	}

	var body APIResponse
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	if !body.OK {
		t.Fatal("OK = false, want success envelope")
	}
	data, ok := body.Data.(map[string]interface{})
	if !ok {
		t.Fatalf("Data type = %T, want object", body.Data)
	}
	if data["name"] != "IPGaze" {
		t.Errorf("Name = %v, want IPGaze", data["name"])
	}
	if data["version"] != "1.0.0" {
		t.Errorf("Version = %v, want 1.0.0", data["version"])
	}
	content, ok := data["content"].(string)
	if !ok || !strings.Contains(content, "## Features") {
		t.Errorf("Content = %T %v, want generated About markdown", data["content"], data["content"])
	}
}

func TestServerHelpHandler(t *testing.T) {
	h := newTestPagesHandler()
	req := newBrowserRequest("/server/help")
	w := httptest.NewRecorder()

	h.ServerHelpHandler(w, req)

	body := w.Body.String()
	if !strings.Contains(body, "help.tmpl") {
		t.Errorf("body does not reference help.tmpl: %q", body)
	}
}

func TestAPIV1ServerHelpHandler(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/help", nil)
	w := httptest.NewRecorder()

	h.APIV1ServerHelpHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
	}
	var body APIResponse
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	data, ok := body.Data.(map[string]interface{})
	if !body.OK || !ok || data["title"] == "" || data["content"] == "" || data["format"] != "markdown" {
		t.Error("success envelope has no title, Markdown content, or format")
		return
	}
	if _, ok := data["sections"]; ok {
		t.Error("help response unexpectedly exposes the removed sections field")
	}
	pages, ok := data["pages"].([]interface{})
	if !ok || len(pages) != 1 || pages[0].(map[string]interface{})["path"] != "/server/help/mcp" {
		t.Errorf("help pages = %#v, want the registered MCP page", data["pages"])
	}
}

func TestContactSuccessMessageUsesServerPagesConfig(t *testing.T) {
	h := &PagesHandler{Config: config.DefaultConfig()}
	h.Config.Server.Pages.Contact.SuccessMessage = "Configured receipt message."
	if got := h.contactSuccessMessage(context.Background()); got != "Configured receipt message." {
		t.Errorf("contactSuccessMessage() = %q, want configured message", got)
	}
}

func TestAPIV1ServerMCPHelpHandler(t *testing.T) {
	h := newTestPagesHandler()
	configureTestOrigin(t, h)
	h.Config = config.DefaultConfig()
	h.Config.Server.Pages.Help.MCP = "Configured MCP project guidance."
	h.MCPTools = func(*http.Request) []MCPToolDescription {
		return []MCPToolDescription{{Name: "lookup_ip", Description: "Look up an IP address"}}
	}
	req := httptest.NewRequest(http.MethodGet, "https://example.com/api/v1/server/help/mcp", nil)
	w := httptest.NewRecorder()
	h.APIV1ServerMCPHelpHandler(w, req)

	var body APIResponse
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	data, ok := body.Data.(map[string]interface{})
	if !body.OK || !ok {
		t.Fatalf("response data = %T, want success object", body.Data)
	}
	if data["url"] != "https://example.com/api/v1/server/mcp" {
		t.Errorf("url = %v, want request-aware MCP URL", data["url"])
	}
	if data["project"] != "Configured MCP project guidance." {
		t.Errorf("project guidance = %v, want configured Markdown", data["project"])
	}
	tools, ok := data["tools"].([]interface{})
	if !ok || len(tools) != 1 || tools[0].(map[string]interface{})["name"] != "lookup_ip" {
		t.Errorf("tools = %#v, want the registered tool", data["tools"])
	}
}

func TestAPIV1ServerMCPHelpHandlerGeneratesProjectFallback(t *testing.T) {
	h := newTestPagesHandler()
	h.Config = config.DefaultConfig()
	h.Config.Server.Pages.Help.MCP = ""
	h.MCPTools = func(*http.Request) []MCPToolDescription {
		return []MCPToolDescription{{Name: "lookupIP", Description: "Detailed tool description.", Summary: "Look up an IP address."}}
	}
	w := httptest.NewRecorder()
	h.APIV1ServerMCPHelpHandler(w, httptest.NewRequest(http.MethodGet, "/api/v1/server/help/mcp", nil))

	var body APIResponse
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	data, ok := body.Data.(map[string]interface{})
	if !body.OK || !ok {
		t.Fatalf("response data = %T, want success object", body.Data)
	}
	if got, want := data["project"], "- `lookupIP`: Look up an IP address.\n\nThe project has written no guidance yet."; got != want {
		t.Errorf("project fallback = %v, want %q", got, want)
	}
}

func TestAPIV1ServerMCPHelpHandlerAlwaysAvailable(t *testing.T) {
	h := newTestPagesHandler()
	w := httptest.NewRecorder()
	h.APIV1ServerMCPHelpHandler(w, httptest.NewRequest(http.MethodGet, "/api/v1/server/help/mcp", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}
	var body APIResponse
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !body.OK {
		t.Errorf("response = %#v, want success", body)
	}
}

func TestSecurityPolicyPageAndAPI(t *testing.T) {
	h := newTestPagesHandler()
	pageResponse := httptest.NewRecorder()
	h.ServerSecurityPolicyHandler(pageResponse, newBrowserRequest("/server/security/policy"))
	if !strings.Contains(pageResponse.Body.String(), "security_policy.tmpl") {
		t.Fatalf("page body = %q, want security policy template", pageResponse.Body.String())
	}

	apiResponse := httptest.NewRecorder()
	h.APIV1ServerSecurityPolicyHandler(apiResponse, httptest.NewRequest(http.MethodGet, "/api/v1/server/security/policy", nil))
	var envelope APIResponse
	if err := json.NewDecoder(apiResponse.Body).Decode(&envelope); err != nil {
		t.Fatalf("decode policy response: %v", err)
	}
	data, ok := envelope.Data.(map[string]interface{})
	if !envelope.OK || !ok || data["disclosure_window"] == "" || len(data["in_scope"].([]interface{})) == 0 {
		t.Fatalf("policy envelope = %#v, want populated policy", envelope)
	}

	localizedRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/security/policy", nil)
	localizedRequest.Header.Set("Accept-Language", "es")
	localizedResponse := httptest.NewRecorder()
	h.APIV1ServerSecurityPolicyHandler(localizedResponse, localizedRequest)
	var localizedEnvelope APIResponse
	if err := json.NewDecoder(localizedResponse.Body).Decode(&localizedEnvelope); err != nil {
		t.Fatalf("decode localized policy response: %v", err)
	}
	localizedData, ok := localizedEnvelope.Data.(map[string]interface{})
	if !localizedEnvelope.OK || !ok || !strings.HasPrefix(localizedData["disclosure_window"].(string), "Solicitamos") {
		t.Fatalf("localized policy envelope = %#v, want Spanish disclosure policy", localizedEnvelope)
	}
}

func TestSecurityThanksAPI(t *testing.T) {
	h := newTestPagesHandler()
	store, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	if err := db.EnsureSchema(store); err != nil {
		t.Fatal(err)
	}
	for _, report := range []struct {
		id, severity string
		created      int64
	}{{"older", "low", 1704067200}, {"newer", "critical", 1735689600}} {
		if _, err := store.Exec(`INSERT INTO security_reports
			(tracking_id, id_window, severity, component, body_enc, body_alg, token_hash, status, credit_pref, credit_name, created_at)
			VALUES (?, 1, ?, 'test', X'00', 'aes-256-gcm', 'hash', 'patching', 'anon', '', ?)`, report.id, report.severity, report.created); err != nil {
			t.Fatal(err)
		}
		status := "disclosed"
		if _, _, err := security.UpdateSecurityReport(store, report.id, &status, nil, nil, time.Unix(report.created, 0).UTC()); err != nil {
			t.Fatalf("disclose %s: %v", report.id, err)
		}
	}
	h.DB = store
	w := httptest.NewRecorder()
	h.APIV1ServerSecurityThanksHandler(w, httptest.NewRequest(http.MethodGet, "/api/v1/server/security/thanks", nil))
	var envelope APIResponse
	if err := json.NewDecoder(w.Body).Decode(&envelope); err != nil {
		t.Fatalf("decode acknowledgments response: %v", err)
	}
	data, ok := envelope.Data.(map[string]interface{})
	if !envelope.OK || !ok || len(data["entries"].([]interface{})) != 2 {
		t.Fatalf("acknowledgments envelope = %#v, want two entries", envelope)
	}
	entries := data["entries"].([]interface{})
	newest := entries[0].(map[string]interface{})
	if newest["date"] != "2025-01-01" || newest["severity"] != "critical" || newest["credit"] != "Anonymous Researcher #2" {
		t.Fatalf("newest acknowledgment = %#v, want disclosure date, severity, and stable anonymous credit", newest)
	}
}

func TestServerPrivacyHandler(t *testing.T) {
	h := newTestPagesHandler()
	req := newBrowserRequest("/server/privacy")
	w := httptest.NewRecorder()

	h.ServerPrivacyHandler(w, req)

	body := w.Body.String()
	if !strings.Contains(body, "privacy.tmpl") {
		t.Errorf("body does not reference privacy.tmpl: %q", body)
	}
}

func TestPrivacyResponseDisclosesOpenStreetMap(t *testing.T) {
	h := newTestPagesHandler()
	h.Config = config.DefaultConfig()
	privacy := h.buildPrivacyResponse(newBrowserRequest("/server/privacy"))
	for _, service := range privacy.ThirdParty.Services {
		if service.Name == "OpenStreetMap" {
			if service.Purpose == "" || service.DataSent == "" || service.PolicyURL != "https://operations.osmfoundation.org/policies/tiles/" {
				t.Fatalf("OpenStreetMap privacy entry = %#v, missing required service details", service)
			}
			return
		}
	}
	t.Fatal("privacy response omitted the homepage map service")
}

func TestAPIV1ServerPrivacyHandler(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/privacy", nil)
	w := httptest.NewRecorder()

	h.APIV1ServerPrivacyHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
	}
	var body APIResponse
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	data, ok := body.Data.(map[string]interface{})
	if !body.OK || !ok {
		t.Fatalf("response = %#v, want success envelope", body)
	}
	if extension, ok := data["extension"].(string); !ok || extension != "" {
		t.Errorf("extension = %#v, want an empty string when no operator content is configured", data["extension"])
	}
	summary, ok := data["summary"].(map[string]interface{})
	if !ok {
		t.Fatalf("summary = %#v, want object", data["summary"])
	}
	if summary["data_stored_on_server"].(bool) {
		t.Error("DataStoredOnServer = true, want false")
	}
	if summary["data_sold"].(bool) {
		t.Error("DataSold = true, want false")
	}
	if !summary["user_control"].(bool) {
		t.Error("UserControl = false, want true")
	}
}

func TestAPIV1ServerSecurityHandler(t *testing.T) {
	h := newTestPagesHandler()
	configureTestOrigin(t, h)
	h.PGPFingerprint = func() string { return strings.Repeat("a", 40) }
	w := httptest.NewRecorder()
	h.APIV1ServerSecurityHandler(w, httptest.NewRequest(http.MethodGet, "https://example.com/api/v1/server/security", nil))
	var envelope APIResponse
	if err := json.NewDecoder(w.Body).Decode(&envelope); err != nil {
		t.Fatal(err)
	}
	data, ok := envelope.Data.(map[string]interface{})
	if !envelope.OK || !ok || data["security_txt"] != "https://example.com/.well-known/security.txt" {
		t.Fatalf("security response = %#v, want request-aware security.txt URL", envelope)
	}
	if data["fingerprint"] != strings.Repeat("A", 40) {
		t.Fatalf("fingerprint = %v, want uppercase OpenPGP v4 fingerprint", data["fingerprint"])
	}
}

func TestSecurityReportStatusWithoutDatabaseReturnsNotFound(t *testing.T) {
	h := newTestPagesHandler()
	w := httptest.NewRecorder()
	h.ServerSecurityReportHandler(w, newBrowserRequest("/server/security/report/sec_missing?token=invalid"), "sec_missing")
	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", w.Code, http.StatusNotFound)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

func TestSecurityThanksDatabaseFailureReturnsAPIError(t *testing.T) {
	conn, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	h := newTestPagesHandler()
	h.DB = conn
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/security/thanks", nil)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("X-Request-ID", "test-request-id")
	response := httptest.NewRecorder()
	h.APIV1ServerSecurityThanksHandler(response, request)
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", response.Code)
	}
	var body struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.OK || body.Error != "SERVER_ERROR" || body.Message == "" {
		t.Errorf("error response = %+v, want canonical SERVER_ERROR", body)
	}
}

func TestSecurityReportStatusConsumesToken(t *testing.T) {
	conn, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := db.EnsureSchema(conn); err != nil {
		t.Fatal(err)
	}
	trackingID, err := security.NewSecurityTrackingID()
	if err != nil {
		t.Fatal(err)
	}
	token, tokenHash, err := security.NewSecurityAccessToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := security.StoreSecurityReport(conn, security.SecurityReportMetadata{
		TrackingID: trackingID, Ciphertext: []byte("encrypted report"), Encryption: "aes-256-gcm",
		Severity: "high", AccessTokenHash: tokenHash,
	}); err != nil {
		t.Fatal(err)
	}
	h := newTestPagesHandler()
	h.DB = conn
	request := newBrowserRequest("/server/security/report/" + trackingID + "?token=" + token)
	headRequest := request.Clone(request.Context())
	headRequest.Method = http.MethodHead
	headResponse := httptest.NewRecorder()
	h.ServerSecurityReportHandler(headResponse, headRequest, trackingID)
	if headResponse.Code != http.StatusOK {
		t.Fatalf("HEAD response status = %d, want %d", headResponse.Code, http.StatusOK)
	}
	response := httptest.NewRecorder()
	h.ServerSecurityReportHandler(response, request, trackingID)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "security_report_status.tmpl") {
		t.Fatalf("status response = %d %q, want rendered report status", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", response.Header().Get("Cache-Control"))
	}
	reused := httptest.NewRecorder()
	h.ServerSecurityReportHandler(reused, request, trackingID)
	if reused.Code != http.StatusNotFound {
		t.Errorf("reused token status = %d, want %d", reused.Code, http.StatusNotFound)
	}
}

func TestServerContactHandler_GET(t *testing.T) {
	h := newTestPagesHandler()
	req := newBrowserRequest("/server/contact")
	w := httptest.NewRecorder()

	h.ServerContactHandler(w, req)

	body := w.Body.String()
	if !strings.Contains(body, "contact.tmpl") {
		t.Errorf("body does not reference contact.tmpl: %q", body)
	}
}

func TestValidContactFieldsForType(t *testing.T) {
	tests := []struct {
		name   string
		values url.Values
		typeID string
		step   string
		want   bool
	}{
		{name: "abuse fields", typeID: "abuse", step: "submit", values: url.Values{"reported_url": {"https://example.test"}, "reason": {"terms_violation"}}, want: true},
		{name: "reject fields from another form", typeID: "privacy", step: "submit", values: url.Values{"reported_url": {"https://example.test"}}, want: false},
		{name: "confirm does not require captcha", typeID: "dmca", step: "confirm", values: url.Values{"review_token": {"token"}, "confirmed": {"true"}, "reported_url": {"https://example.test"}}, want: true},
		{name: "security fields", typeID: "security", step: "submit", values: url.Values{"security_id": {"sec_123"}, "severity": {"high"}}, want: true},
		{name: "security form omits type", typeID: "security", step: "submit", values: url.Values{"security_id": {"sec_123"}, "type": {"security"}}, want: false},
		{name: "unknown type", typeID: "support", step: "submit", values: url.Values{}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validContactFieldsForType(tt.values, tt.typeID, tt.step); got != tt.want {
				t.Errorf("validContactFieldsForType() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestServerContactHandler_DisabledReturnsNotFound(t *testing.T) {
	h := newTestPagesHandler()
	cfg := config.DefaultConfig()
	cfg.Server.Pages.Contact.Enabled = false
	h.Config = cfg
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		request := httptest.NewRequest(method, "/server/contact", nil)
		response := httptest.NewRecorder()
		h.ServerContactHandler(response, request)
		if response.Code != http.StatusNotFound {
			t.Errorf("%s status = %d, want 404", method, response.Code)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/contact", nil)
	response := httptest.NewRecorder()
	h.APIV1ServerContactHandler(response, request)
	if response.Code != http.StatusNotFound {
		t.Errorf("API status = %d, want 404", response.Code)
	}
}

func TestServerContactHandler_POST(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	w := httptest.NewRecorder()

	h.ServerContactHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("StatusCode = %d, want %d for an empty POST", res.StatusCode, http.StatusBadRequest)
	}
}

func TestAPIV1ServerContactHandler_POST(t *testing.T) {
	h := newTestPagesHandler()
	db, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')))`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE captcha_challenges (id VARCHAR(32) PRIMARY KEY, answer_hash VARCHAR(64) NOT NULL, expires_at TIMESTAMP NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	h.DB = db
	cfg := config.DefaultConfig()
	cfg.Server.Pages.Contact.Antispam.ReviewMinSeconds = 0
	cfg.Server.Pages.Contact.Antispam.MinFillSeconds = 0
	h.Config = cfg
	question, token, err := newSimpleCaptcha(context.Background(), db, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	answer := captchaAnswer(t, question)
	encoded, err := json.Marshal(ContactRequest{Name: "Example User", Email: "user@example.com", Type: "privacy", RequestKind: "access", Subject: "Question", Message: "hello", FormToken: h.newContactFormToken(time.Now().Add(-4 * time.Second)), CaptchaAnswer: strconv.Itoa(answer), CaptchaID: token})
	if err != nil {
		t.Fatal(err)
	}
	reqBody := strings.NewReader(string(encoded))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", reqBody)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	h.APIV1ServerContactHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
	}
	var body APIResponse
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	data, ok := body.Data.(map[string]interface{})
	if !body.OK || !ok || data["review"] == nil || data["review_token"] == nil {
		t.Errorf("response = %#v, want first-step review envelope (question %s)", body, question)
	}
	reqData := data["review"].(map[string]interface{})
	confirmRequest := ContactRequest{
		Name: "Example User", Email: "user@example.com", Type: "privacy", RequestKind: "access",
		Subject: "Question", Message: "hello", Step: "confirm", Confirmed: true,
		FormToken: data["form_token"].(string), ReviewToken: data["review_token"].(string),
	}
	if reqData["email"] != confirmRequest.Email {
		t.Fatal("review response did not identify the request email")
	}
	encoded, err = json.Marshal(confirmRequest)
	if err != nil {
		t.Fatal(err)
	}
	confirmReq := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(string(encoded)))
	confirmReq.Header.Set("Content-Type", "application/json")
	confirmResponse := httptest.NewRecorder()
	h.APIV1ServerContactHandler(confirmResponse, confirmReq)
	if confirmResponse.Code != http.StatusOK {
		t.Fatalf("confirm status = %d, body=%s", confirmResponse.Code, confirmResponse.Body.String())
	}
	var confirmed APIResponse
	if err := json.NewDecoder(confirmResponse.Body).Decode(&confirmed); err != nil {
		t.Fatal(err)
	}
	confirmedData, ok := confirmed.Data.(map[string]interface{})
	if !confirmed.OK || !ok || confirmedData["success"] != true {
		t.Fatalf("confirm response = %#v, want success", confirmed)
	}
}

func TestSimpleCaptcha_ValidWrongExpiredAndTampered(t *testing.T) {
	db, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')))`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE captcha_challenges (id VARCHAR(32) PRIMARY KEY, answer_hash VARCHAR(64) NOT NULL, expires_at TIMESTAMP NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.November, 6, 12, 0, 0, 0, time.UTC)
	question, token, err := newSimpleCaptcha(context.Background(), db, now)
	if err != nil {
		t.Fatal(err)
	}
	match := captchaExpression.FindStringSubmatch(question)
	if len(match) != 4 {
		t.Fatalf("captcha question %q has no arithmetic expression", question)
	}
	first, err := strconv.Atoi(match[1])
	if err != nil {
		t.Fatal(err)
	}
	second, err := strconv.Atoi(match[3])
	if err != nil {
		t.Fatal(err)
	}
	if first < 1 || first > 20 || second < 1 || second > 20 || match[2] == "-" && first < second {
		t.Fatalf("captcha operands/operator are outside the contract: %q", question)
	}
	if len(token) != 32 {
		t.Fatalf("captcha id length = %d, want 32", len(token))
	}
	answer := captchaAnswer(t, question)
	if !verifySimpleCaptcha(context.Background(), db, token, strconv.Itoa(answer), now) {
		t.Fatal("valid captcha answer was rejected")
	}
	if verifySimpleCaptcha(context.Background(), db, token, strconv.Itoa(answer+1), now) {
		t.Fatal("single-use captcha was accepted more than once")
	}
	wrongQuestion, wrongToken, err := newSimpleCaptcha(context.Background(), db, now)
	if err != nil {
		t.Fatal(err)
	}
	wrongAnswer := captchaAnswer(t, wrongQuestion)
	if verifySimpleCaptcha(context.Background(), db, wrongToken, strconv.Itoa(wrongAnswer+1), now) {
		t.Fatal("incorrect captcha answer was accepted")
	}
	if verifySimpleCaptcha(context.Background(), db, wrongToken, strconv.Itoa(wrongAnswer), now) {
		t.Fatal("captcha challenge was reusable after an incorrect answer")
	}
	expiredQuestion, expiredToken, err := newSimpleCaptcha(context.Background(), db, now)
	if err != nil {
		t.Fatal(err)
	}
	expiredAnswer := captchaAnswer(t, expiredQuestion)
	if verifySimpleCaptcha(context.Background(), db, expiredToken, strconv.Itoa(expiredAnswer), now.Add(11*time.Minute)) {
		t.Fatal("expired captcha token was accepted")
	}
	if verifySimpleCaptcha(context.Background(), db, token+"tampered", strconv.Itoa(answer), now) {
		t.Fatal("tampered captcha token was accepted")
	}
}

func TestSubmitSecurityReportEncryptedAndNotifies(t *testing.T) {
	conn, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := db.EnsureSchema(conn); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	securityID, err := security.CurrentSecurityID(conn, now)
	if err != nil {
		t.Fatal(err)
	}
	question, captchaToken, err := newSimpleCaptcha(context.Background(), conn, now)
	if err != nil {
		t.Fatal(err)
	}
	answer := captchaAnswer(t, question)
	host, port, messages := fakeTwoMessageSMTPServer(t)
	cfg := config.DefaultConfig()
	encryptionKey := make([]byte, 32)
	cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString(encryptionKey)
	cfg.Server.Contact.Security.Email = "security@example.com"
	cfg.Server.Contact.Security.Webhooks.Generic = "https://webhook.example.test/security"
	cfg.Server.Contact.Security.Webhooks.GenericSecret = "webhook-signing-secret"
	h := newTestPagesHandler()
	h.DB = conn
	h.Config = cfg
	h.EmailMgr = email.NewEmailManager(email.SMTPConfig{Enabled: true, Host: host, Port: port, From: "noreply@example.com", TLS: "none"}, "")
	var webhookTargets notify.DispatchTargets
	var webhookEvent notify.Event
	h.dispatchNotification = func(targets notify.DispatchTargets, event notify.Event) {
		webhookTargets, webhookEvent = targets, event
	}
	var auditEvent string
	var auditSeverity, auditResult string
	var auditDetails map[string]any
	h.SecurityAuditLogger = func(_ *http.Request, event, severity, result string, details map[string]any) {
		auditEvent, auditSeverity, auditResult, auditDetails = event, severity, result, details
	}
	req := ContactRequest{
		Name: "Reporter Name", Email: "reporter@example.net", SecurityID: securityID,
		FormToken:         h.newContactFormToken(now.Add(-4 * time.Second)),
		AffectedComponent: "API", Severity: "high", Summary: "Private vulnerability details",
		StepsToReproduce: "Private reproduction steps", Impact: "Private impact details",
		CreditPreference: "real_name", CoordinatedAgreement: true,
		CaptchaAnswer: strconv.Itoa(answer), CaptchaID: captchaToken,
	}
	submissionRequest := httptest.NewRequest(http.MethodPost, "https://example.test/api/v1/server/contact", nil)
	submissionRequest.Header.Set("User-Agent", "security-report-test-agent")
	trackingID, acknowledgmentSent, err := h.submitSecurityReport(submissionRequest, req)
	if err != nil {
		t.Fatalf("submitSecurityReport: %v", err)
	}
	if !strings.HasPrefix(trackingID, "sec_") {
		t.Fatalf("tracking ID = %q, want sec_ prefix", trackingID)
	}
	if !acknowledgmentSent {
		t.Fatal("successful researcher acknowledgment was not reported as sent")
	}
	var ciphertext []byte
	var encryption string
	var creditName string
	if err := conn.QueryRow(`SELECT body_enc, body_alg, credit_name FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&ciphertext, &encryption, &creditName); err != nil {
		t.Fatal(err)
	}
	if encryption != "aes-256-gcm" || strings.Contains(string(ciphertext), "Private vulnerability details") || strings.Contains(string(ciphertext), "reporter@example.net") {
		t.Fatalf("stored report encryption=%q body must not contain plaintext, got %q", encryption, ciphertext)
	}
	plain, err := security.DecryptWithSecret(encryptionKey, ciphertext, "security-reports")
	if err != nil || !strings.Contains(string(plain), "Private vulnerability details") || !strings.Contains(string(plain), "reporter@example.net") {
		t.Fatalf("stored encrypted payload did not decrypt to the private report: err=%v", err)
	}
	if strings.Contains(string(plain), `"security_id"`) || strings.Contains(string(plain), securityID) {
		t.Fatalf("stored encrypted report contains the one-shot security ID: %s", plain)
	}
	if creditName != "Reporter Name" {
		t.Fatalf("stored researcher credit = %q, want plaintext name", creditName)
	}
	if auditEvent != "security.report_received" || auditSeverity != "info" || auditResult != "success" {
		t.Errorf("security report audit = %q/%q/%q, want security.report_received/info/success", auditEvent, auditSeverity, auditResult)
	}
	if auditDetails["tracking_id"] != trackingID || auditDetails["notified"] != true || auditDetails["severity"] != "high" || auditDetails["component"] != "API" {
		t.Errorf("security report audit details = %#v", auditDetails)
	}
	if webhookTargets.Generic.URL != cfg.Server.Contact.Security.Webhooks.Generic || webhookEvent.Name != "security.report_received" || webhookEvent.Role != "security" || webhookEvent.TrackingID != trackingID {
		t.Errorf("security summary webhook targets/event = %+v / %+v", webhookTargets, webhookEvent)
	}
	for _, privateValue := range []string{"reporter@example.net", "Private vulnerability details", "Private reproduction steps", "Private impact details"} {
		if strings.Contains(webhookEvent.Body, privateValue) || strings.Contains(webhookEvent.Subject, privateValue) {
			t.Errorf("security summary webhook contains private value %q", privateValue)
		}
	}
	if strings.Contains(fmt.Sprint(auditDetails), "Private vulnerability details") || strings.Contains(fmt.Sprint(auditDetails), "reporter@example.net") {
		t.Errorf("security report audit contains report content or researcher PII: %#v", auditDetails)
	}
	firstMessage, secondMessage := <-messages, <-messages
	firstMessage = strings.ReplaceAll(firstMessage, "=\r\n", "")
	if !strings.Contains(firstMessage, "Security Report Received - "+cfg.Server.Branding.Title) || !strings.Contains(firstMessage, "/server/security/report/"+trackingID+"?token=3D") || !strings.Contains(firstMessage, "Tracking ID: "+trackingID) || !strings.Contains(secondMessage, trackingID+".enc") {
		t.Errorf("notification messages missing acknowledgment status URL or encrypted attachment")
	}
	if strings.Contains(firstMessage, "Private vulnerability details") || strings.Contains(firstMessage, "Private reproduction steps") || strings.Contains(firstMessage, "Private impact details") {
		t.Errorf("researcher acknowledgment contains private report content")
	}
	if !strings.Contains(firstMessage, "From: <noreply@example.com>") || strings.Contains(firstMessage, "Private vulnerability details") || strings.Contains(firstMessage, "Private reproduction steps") || strings.Contains(firstMessage, "Private impact details") {
		t.Errorf("researcher acknowledgment must use the configured sender and contain no report content")
	}
	if !strings.Contains(secondMessage, "From: <noreply@example.com>") {
		t.Errorf("maintainer notification did not use the configured sender")
	}
}

func TestSubmitSecurityReportAdminFallbackEmailContainsSummaryOnly(t *testing.T) {
	conn, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := db.EnsureSchema(conn); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	securityID, err := security.CurrentSecurityID(conn, now)
	if err != nil {
		t.Fatal(err)
	}
	question, captchaToken, err := newSimpleCaptcha(context.Background(), conn, now)
	if err != nil {
		t.Fatal(err)
	}
	host, port, messages := fakeTwoMessageSMTPServer(t)
	cfg := config.DefaultConfig()
	encryptionKey := make([]byte, 32)
	cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString(encryptionKey)
	cfg.Server.Contact.Security.Email = ""
	cfg.Server.Contact.Admin.Email = "admin@example.com"
	h := newTestPagesHandler()
	h.DB = conn
	h.Config = cfg
	h.EmailMgr = email.NewEmailManager(email.SMTPConfig{Enabled: true, Host: host, Port: port, From: "noreply@example.com", TLS: "none"}, "")
	var auditDetails map[string]any
	h.SecurityAuditLogger = func(_ *http.Request, _ string, _ string, _ string, details map[string]any) {
		auditDetails = details
	}
	req := ContactRequest{
		Name: "Reporter Name", Email: "reporter@example.net", SecurityID: securityID,
		FormToken:         h.newContactFormToken(now.Add(-4 * time.Second)),
		AffectedComponent: "API", Severity: "high", Summary: "Private vulnerability details",
		StepsToReproduce: "Private reproduction steps", Impact: "Private impact details",
		CreditPreference: "no", CoordinatedAgreement: true,
		CaptchaAnswer: strconv.Itoa(captchaAnswer(t, question)), CaptchaID: captchaToken,
	}
	trackingID, _, err := h.submitSecurityReport(httptest.NewRequest(http.MethodPost, "https://example.test/api/v1/server/contact", nil), req)
	if err != nil {
		t.Fatalf("submitSecurityReport: %v", err)
	}
	acknowledgment, summary := <-messages, <-messages
	if !strings.Contains(acknowledgment, "Tracking ID: "+trackingID) {
		t.Errorf("researcher acknowledgment missing tracking ID %q", trackingID)
	}
	if !strings.Contains(summary, trackingID) || strings.Contains(summary, trackingID+".enc") {
		t.Errorf("admin fallback email is not a summary: %s", summary)
	}
	for _, privateValue := range []string{"reporter@example.net", "Private vulnerability details", "Private reproduction steps", "Private impact details"} {
		if strings.Contains(summary, privateValue) {
			t.Errorf("admin fallback summary contains private value %q", privateValue)
		}
	}
	if auditDetails["notified"] != true {
		t.Errorf("security report audit notified = %#v, want true for summary email", auditDetails["notified"])
	}
}

func TestSecurityReportSuccessMessageReflectsAcknowledgmentDelivery(t *testing.T) {
	const trackingID = "sec_0123456789abcdef"
	withoutEmail := securityReportSuccessMessage("en", false, trackingID)
	if !strings.Contains(withoutEmail, trackingID) || strings.Contains(strings.ToLower(withoutEmail), "email") {
		t.Fatalf("message without acknowledgment = %q; want tracking ID and no email promise", withoutEmail)
	}
	withEmail := securityReportSuccessMessage("en", true, trackingID)
	if !strings.Contains(withEmail, trackingID) || !strings.Contains(strings.ToLower(withEmail), "email") {
		t.Fatalf("message with acknowledgment = %q; want tracking ID and email confirmation", withEmail)
	}
}

func TestInvalidSecurityIDWritesSanitizedAuditEvent(t *testing.T) {
	h := newTestPagesHandler()
	const supplied = "untrusted-security-id"
	var event, severity, result, userAgent string
	var details map[string]any
	h.SecurityAuditLogger = func(r *http.Request, gotEvent, gotSeverity, gotResult string, gotDetails map[string]any) {
		event, severity, result, userAgent, details = gotEvent, gotSeverity, gotResult, r.UserAgent(), gotDetails
	}
	request := httptest.NewRequest(http.MethodGet, "/server/contact?security_id="+url.QueryEscape(supplied), nil)
	request.Header.Set("User-Agent", "security-id-test-agent")
	h.logInvalidSecurityID(request, supplied)
	if event != "security.security_id_invalid" || severity != "warn" || result != "failure" {
		t.Fatalf("audit event = %q/%q/%q, want security.security_id_invalid/warn/failure", event, severity, result)
	}
	if userAgent != "security-id-test-agent" {
		t.Errorf("audit actor user_agent = %q", userAgent)
	}
	if _, ok := details["security_id_sha256_prefix"].(string); !ok || strings.Contains(fmt.Sprint(details), supplied) {
		t.Errorf("audit details = %#v, want only a hash prefix and no raw id", details)
	}
}

func TestContactFormTokenChecksSignatureAndAge(t *testing.T) {
	conn, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := db.EnsureSchema(conn); err != nil {
		t.Fatal(err)
	}
	h := newTestPagesHandler()
	h.DB = conn
	h.Config = config.DefaultConfig()
	now := time.Now().Truncate(time.Second)
	token := h.newContactFormToken(now.Add(-4 * time.Second))
	if !h.verifyContactFormToken(token, now) {
		t.Fatal("valid in-window contact form token was rejected")
	}
	if h.verifyContactFormToken(token, now) {
		t.Fatal("reused contact form token was accepted")
	}
	if h.verifyContactFormToken(token+"x", now) {
		t.Fatal("tampered contact form token was accepted")
	}
	if h.verifyContactFormToken(h.newContactFormToken(now), now) {
		t.Fatal("contact form token younger than min_fill_seconds was accepted")
	}
	if h.verifyContactFormToken(h.newContactFormToken(now.Add(-13*time.Hour)), now) {
		t.Fatal("expired contact form token was accepted")
	}
}

func TestContactReviewTokenBindsFieldsAndIsSingleUse(t *testing.T) {
	conn, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := db.EnsureSchema(conn); err != nil {
		t.Fatal(err)
	}
	h := newTestPagesHandler()
	h.DB = conn
	h.Config = config.DefaultConfig()
	now := time.Now().Truncate(time.Second)
	req := ContactRequest{Type: "privacy", Name: "Reporter", Email: "reporter@example.net", Subject: "Request", Message: "Please export my data", RequestKind: "export"}
	token, err := h.newContactReviewToken(req, "", now)
	if err != nil {
		t.Fatal(err)
	}
	changed := req
	changed.Message = "Changed after review"
	if _, err := h.consumeContactReviewToken(token, changed, now.Add(3*time.Second)); err == nil {
		t.Fatal("review token accepted changed fields")
	}
	changed = req
	changed.Message = "please export my data"
	if _, err := h.consumeContactReviewToken(token, changed, now.Add(3*time.Second)); err == nil {
		t.Fatal("review token accepted changed capitalization")
	}
	changed = req
	changed.Message = "Please  export my data"
	if _, err := h.consumeContactReviewToken(token, changed, now.Add(3*time.Second)); err == nil {
		t.Fatal("review token accepted changed whitespace")
	}
	if _, err := h.consumeContactReviewToken(token, req, now.Add(time.Second)); err == nil {
		t.Fatal("review token was accepted before review_min_seconds")
	}
	if _, err := h.consumeContactReviewToken(token, req, now.Add(3*time.Second)); err != nil {
		t.Fatalf("valid review token rejected: %v", err)
	}
	if _, err := h.consumeContactReviewToken(token, req, now.Add(4*time.Second)); !errors.Is(err, errContactFormReplay) {
		t.Fatalf("reused review token error = %v, want replay", err)
	}
}

func TestValidContactOrigin(t *testing.T) {
	h := newTestPagesHandler()
	configureTestOrigin(t, h)
	h.Config.Server.Port = "443"
	h.Config.Server.SSL.Enabled = config.SSLModeTrue
	h.Trust.SetURLConfig(h.Config)
	request := httptest.NewRequest(http.MethodPost, "https://example.com/server/contact", nil)
	if validContactOrigin(request, h) {
		t.Fatal("request without origin headers was accepted")
	}
	request.Header.Set("Origin", "https://attacker.net")
	if validContactOrigin(request, h) {
		t.Fatal("mismatched origin was accepted")
	}
	request.Header.Set("Origin", "https://example.com")
	if !validContactOrigin(request, h) {
		t.Fatal("same-origin browser post was rejected")
	}

	t.Setenv("DOMAIN", "")
	h.Config = config.DefaultConfig()
	h.Config.Server.Port = "64580"
	h.Trust.SetURLConfig(h.Config)
	loopbackRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:64580/server/contact", nil)
	loopbackRequest.Header.Set("Origin", "http://127.0.0.1:64580")
	if !validContactOrigin(loopbackRequest, h) {
		t.Fatal("loopback self-origin was rejected without a configured DOMAIN")
	}
	loopbackRequest.Header.Set("Origin", "http://evil.example:64580")
	if validContactOrigin(loopbackRequest, h) {
		t.Fatal("arbitrary request Host origin was accepted without a configured DOMAIN")
	}
}

func TestContactShapeRejectsHeaderInjectionAndMultipleRecipients(t *testing.T) {
	base := ContactRequest{
		Name: "Reporter", Email: "researcher@example.net", SecurityID: "sec_123",
		AffectedComponent: "API", Severity: "high", Summary: "Issue",
		StepsToReproduce: "Steps", Impact: "Impact", CreditPreference: "anonymous",
	}
	if !validateContactReportShape(base) {
		t.Fatal("valid security report shape was rejected")
	}
	withNewline := base
	withNewline.Name = "Reporter\r\nBcc: victim@example.net"
	if validateContactReportShape(withNewline) {
		t.Fatal("control characters in report fields were accepted")
	}
	withMultipleRecipients := base
	withMultipleRecipients.Email = "researcher@example.net, victim@example.net"
	if validateContactReportShape(withMultipleRecipients) {
		t.Fatal("multiple reporter addresses were accepted")
	}
	withZeroWidth := base
	withZeroWidth.Summary = "bug\u200btitle"
	if validateContactReportShape(withZeroWidth) {
		t.Fatal("zero-width characters in report fields were accepted")
	}
}

func TestContactFormRejectsUnknownFields(t *testing.T) {
	if !validContactFormFields(url.Values{"name": {"A"}, "form_token": {"token"}, "website": {""}}) {
		t.Fatal("known contact form fields were rejected")
	}
	if validContactFormFields(url.Values{"name": {"A"}, "admin": {"true"}}) {
		t.Fatal("unknown contact form field was accepted")
	}
}

func TestContactContentRulesAndDuplicateWindow(t *testing.T) {
	request := ContactRequest{Name: "Reporter", Email: "reporter@example.net", Subject: "Question", Message: "A normal message"}
	if contactContentBlocked(request, config.DefaultConfig().Server.Pages.Contact.Antispam) {
		t.Fatal("ordinary contact message was blocked")
	}
	blocked := config.DefaultConfig().Server.Pages.Contact.Antispam
	blocked.BlockedWords = []string{"not allowed"}
	request.Message = "This is NOT ALLOWED content"
	if !contactContentBlocked(request, blocked) {
		t.Fatal("blocked word match was accepted")
	}
	var links strings.Builder
	for index := 0; index < 11; index++ {
		fmt.Fprintf(&links, "https://host%d.example ", index)
	}
	request.Message = "See " + links.String()
	if !contactContentBlocked(request, config.DefaultConfig().Server.Pages.Contact.Antispam) {
		t.Fatal("message exceeding max_links was accepted")
	}
	request.Message = "A normal message"
	request.Email = "reporter@disposable.example"
	blocked = config.DefaultConfig().Server.Pages.Contact.Antispam
	blocked.BlockedEmailDomains = []string{"disposable.example"}
	if !contactContentBlocked(request, blocked) {
		t.Fatal("blocked email domain was accepted")
	}
	request.Email = "reporter@example.net"
	request.Message = "<a href=\"https://bad.example\">link</a>"
	if got := contactContentBlockReason(request, config.DefaultConfig().Server.Pages.Contact.Antispam); got != "markup" {
		t.Fatalf("HTML markup reason = %q, want markup", got)
	}
	request.Message = "[url=https://bad.example]link[/url]"
	if got := contactContentBlockReason(request, config.DefaultConfig().Server.Pages.Contact.Antispam); got != "markup" {
		t.Fatalf("BBCode reason = %q, want markup", got)
	}
	request.Message = "encoded &lt;b&gt;markup&lt;/b&gt;"
	if got := contactContentBlockReason(request, config.DefaultConfig().Server.Pages.Contact.Antispam); got != "markup" {
		t.Fatalf("encoded markup reason = %q, want markup", got)
	}
	request.Message = "Visit mgmarket10.shop, foo.example.net, and bar.test.org"
	if contactContentBlocked(request, config.DefaultConfig().Server.Pages.Contact.Antispam) {
		t.Fatal("three bare domains were over the configured max_links limit")
	}
	request.Message = "Visit a.subdomain.blocked.example"
	blocked = config.DefaultConfig().Server.Pages.Contact.Antispam
	blocked.BlockedLinkDomains = []string{"blocked.example"}
	if !contactContentBlocked(request, blocked) {
		t.Fatal("blocked link-domain suffix was accepted")
	}

	contactDuplicateState.Lock()
	contactDuplicateState.items = make(map[string]*list.Element)
	contactDuplicateState.lru.Init()
	contactDuplicateState.Unlock()
	t.Cleanup(func() {
		contactDuplicateState.Lock()
		contactDuplicateState.items = make(map[string]*list.Element)
		contactDuplicateState.lru.Init()
		contactDuplicateState.Unlock()
	})
	request = ContactRequest{Email: "REPORTER@example.net", Subject: "  Hello   World ", Message: "same\nmessage"}
	now := time.Now()
	if duplicateContactSubmission(request, now, time.Hour, false) {
		t.Fatal("first occurrence was reported as duplicate")
	}
	if duplicateContactSubmission(request, now, time.Hour, true) {
		t.Fatal("first stored occurrence was reported as duplicate")
	}
	normalized := request
	normalized.Email = "reporter@example.net"
	normalized.Subject = "hello world"
	normalized.Message = "same message"
	if !duplicateContactSubmission(normalized, now.Add(time.Minute), time.Hour, false) {
		t.Fatal("normalized repeat inside the duplicate window was not detected")
	}
	if duplicateContactSubmission(normalized, now.Add(2*time.Hour), time.Hour, false) {
		t.Fatal("expired duplicate was not removed")
	}
}

func TestContactFormFailureMessageUsesRequestLocale(t *testing.T) {
	h := newTestPagesHandler()
	h.Config = config.DefaultConfig()
	request := httptest.NewRequest(http.MethodPost, "https://example.test/server/contact", nil)
	request = request.WithContext(i18n.WithLang(request.Context(), "es"))
	result := h.processContactStep(request, ContactRequest{
		Name: "Reporter", Email: "reporter@example.net", Type: "privacy", RequestKind: "access",
		Subject: "Privacy request", Message: "Please export my data", FormToken: "invalid",
	})
	if result.Message != "Espere un momento y vuelva a enviar el formulario" {
		t.Fatalf("contact failure message = %q, want Spanish translation", result.Message)
	}
}

func TestContactTypesAndReportedURLRoutes(t *testing.T) {
	if validContactTypeShape(ContactRequest{Type: "general"}, false) || validContactTypeShape(ContactRequest{Type: "support"}, false) || validContactTypeShape(ContactRequest{Type: "bug"}, false) {
		t.Fatal("unsupported report type was accepted")
	}
	if validContactTypeShape(ContactRequest{Type: "abuse", Reason: "terms_violation"}, false) {
		t.Fatal("abuse report without a URL was accepted")
	}
	if validContactTypeShape(ContactRequest{Type: "dmca", ReportedURL: "https://example.test/item", CopyrightedWork: "Work"}, false) {
		t.Fatal("DMCA report missing required statements or signature was accepted")
	}
	h := newTestPagesHandler()
	configureTestOrigin(t, h)
	h.RouteMatch = func(method, path string) bool { return method == http.MethodGet && path == "/item/1" }
	r := httptest.NewRequest(http.MethodPost, "https://example.com/server/contact", nil)
	if !validReportedURL("https://example.com/item/1", h, r) {
		t.Fatal("reported URL matching an application route was rejected")
	}
	if validReportedURL("https://example.com/not-a-route", h, r) {
		t.Fatal("reported URL without an application route was accepted")
	}
	if validReportedURL("https://example.com/", h, r) {
		t.Fatal("root URL was accepted as a reported resource")
	}
	if validReportedURL("https://example.com/server/contact", h, r) {
		t.Fatal("contact route was accepted as a reported resource")
	}
	if validReportedURL("https://example.com/203.0.113.1", h, r) {
		t.Fatal("IP-shaped path without an active route was accepted")
	}
	securityRequest := ContactRequest{Type: "security", Name: "Researcher", Email: "r@example.net", Subject: "CVE at https://external.example", Message: "See https://external.example/advisory"}
	cfg := config.DefaultConfig().Server.Pages.Contact.Antispam
	cfg.BlockedWords = []string{"cve"}
	if got := contactContentBlockReasonForRequest(securityRequest, cfg, h, r); got != "" {
		t.Fatalf("security report content rules returned %q", got)
	}
}

func TestContactThirdStrikeBansIP(t *testing.T) {
	contactStrikeState.Lock()
	contactStrikeState.events = make(map[string][]time.Time)
	contactStrikeState.bans = make(map[string]time.Time)
	contactStrikeState.Unlock()
	t.Cleanup(func() {
		contactStrikeState.Lock()
		contactStrikeState.events = make(map[string][]time.Time)
		contactStrikeState.bans = make(map[string]time.Time)
		contactStrikeState.Unlock()
	})
	h := newTestPagesHandler()
	cfg := config.DefaultConfig()
	cfg.Server.Pages.Contact.Antispam.Strikes = 3
	cfg.Server.Pages.Contact.Antispam.BanHours = 2
	h.Config = cfg
	request := httptest.NewRequest(http.MethodPost, "https://example.test/api/v1/server/contact", nil)
	request.RemoteAddr = "192.0.2.99:12345"
	for attempt := 1; attempt <= 3; attempt++ {
		h.logContactBlock(request, "honeypot")
	}
	if retry := h.contactBan(h.clientIP(request), request, time.Now()); retry <= 0 {
		t.Fatal("third strike did not ban the IP")
	}
	response := httptest.NewRecorder()
	h.APIV1ServerContactHandler(response, request)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" {
		t.Fatalf("banned request status=%d Retry-After=%q", response.Code, response.Header().Get("Retry-After"))
	}
}

func TestContactHoneypotReviewSilentlyDropsWithoutDelivery(t *testing.T) {
	conn, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := db.EnsureSchema(conn); err != nil {
		t.Fatal(err)
	}
	h := newTestPagesHandler()
	h.DB = conn
	cfg := config.DefaultConfig()
	cfg.Server.Pages.Contact.Antispam.ReviewMinSeconds = 0
	cfg.Server.Pages.Contact.Antispam.MinFillSeconds = 0
	h.Config = cfg
	question, captchaToken, err := newSimpleCaptcha(context.Background(), conn, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	answer := captchaAnswer(t, question)
	request := httptest.NewRequest(http.MethodPost, "https://example.test/api/v1/server/contact", nil)
	req := ContactRequest{
		Website: "bot-filled", FormToken: h.newContactFormToken(time.Now().Add(-4 * time.Second)),
		Name: "Reporter", Email: "reporter@example.net", Type: "privacy", RequestKind: "access",
		Subject: "Privacy request", Message: "Export my data", CaptchaAnswer: strconv.Itoa(answer), CaptchaID: captchaToken,
	}
	first := h.processContactStep(request, req)
	if first.Kind != "review" || first.Flags != "d" {
		t.Fatalf("honeypot submit = %+v, want normal review carrying drop flag", first)
	}
	req.Website = ""
	req.Step, req.Confirmed, req.ReviewToken = "confirm", true, first.ReviewToken
	req.FormToken = first.FormToken
	if result := h.processContactStep(request, req); result.Kind != "done" {
		t.Fatalf("honeypot confirm = %+v, want silent success", result)
	}
	var count int
	if err := conn.QueryRow(`SELECT COUNT(*) FROM security_reports`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("honeypot stored %d reports, want none", count)
	}
}

func TestDispatchContactSubmissionUsesConfiguredFromAndReplyTo(t *testing.T) {
	host, port, messages := fakeTwoMessageSMTPServer(t)
	cfg := config.DefaultConfig()
	cfg.Server.Branding.Title = "Example App"
	cfg.Server.Contact.Abuse.Email = "abuse@example.test"
	h := newTestPagesHandler()
	h.Config = cfg
	h.EmailMgr = email.NewEmailManager(email.SMTPConfig{Enabled: true, Host: host, Port: port, From: "noreply@example.test", TLS: "none"}, "")
	h.dispatchContactSubmission(httptest.NewRequest(http.MethodPost, "https://example.test/server/contact", nil), ContactRequest{
		Type: "abuse", Name: "Reporter", Email: "reporter@example.net", Subject: "Terms violation",
		Message: "Please review this content", ReportedURL: "https://example.test/item/1", Reason: "terms_violation",
	})
	select {
	case message := <-messages:
		for _, want := range []string{"From: <noreply@example.test>", "Reply-To: reporter@example.net", "Subject: [Example App contact] Terms violation", "Content-Type: multipart/alternative", "Content-Type: text/plain; charset=UTF-8", "Content-Type: text/html; charset=UTF-8", "Reported URL: https://example.test/item/1"} {
			if !strings.Contains(message, want) {
				t.Errorf("contact email missing %q: %s", want, message)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("contact email was not sent")
	}
}

func TestPrivacyContactSubmissionUsesGeneralWebhooksWithDPOEmail(t *testing.T) {
	type dispatch struct {
		targets notify.DispatchTargets
		event   notify.Event
	}
	dispatched := make(chan dispatch, 1)
	cfg := config.DefaultConfig()
	cfg.Server.Branding.Title = "Example App"
	cfg.Server.Contact.DPO.Email = "dpo@example.test"
	cfg.Server.Contact.General.Webhooks.Generic = "https://webhook.example.test/hook"
	cfg.Server.Contact.General.Webhooks.GenericSecret = "test-secret"
	h := newTestPagesHandler()
	h.Config = cfg
	h.dispatchNotification = func(targets notify.DispatchTargets, event notify.Event) {
		dispatched <- dispatch{targets: targets, event: event}
	}
	h.dispatchContactSubmission(httptest.NewRequest(http.MethodPost, "https://example.test/server/contact", nil), ContactRequest{
		Type: "privacy", Name: "Reporter", Email: "reporter@example.net", Subject: "Access request", Message: "Export my data",
	})

	select {
	case received := <-dispatched:
		if received.targets.Generic.URL != cfg.Server.Contact.General.Webhooks.Generic || received.targets.Generic.Secret != "test-secret" {
			t.Errorf("general webhook target = %+v, want configured URL and secret", received.targets.Generic)
		}
		event := received.event
		if event.Role != "general" {
			t.Errorf("webhook role = %q, want general", event.Role)
		}
		if event.Name != "contact.privacy_submitted" {
			t.Errorf("webhook event = %q, want contact.privacy_submitted", event.Name)
		}
		if event.Subject != "[Example App contact] submission received" {
			t.Errorf("webhook subject = %q, want fixed summary", event.Subject)
		}
		if event.Body != "A contact form submission was received. Full content is omitted from webhook delivery." {
			t.Errorf("webhook body = %q, want fixed summary", event.Body)
		}
		encoded, err := json.Marshal(event)
		if err != nil {
			t.Fatalf("encode webhook event: %v", err)
		}
		for _, privateValue := range []string{"Reporter", "reporter@example.net", "Access request", "Export my data"} {
			if strings.Contains(string(encoded), privateValue) {
				t.Errorf("webhook event contains private contact content %q: %s", privateValue, encoded)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("privacy submission did not dispatch through the general webhook")
	}
}

func TestSecurityReportRateLimitsEmailAndGlobal(t *testing.T) {
	contactRateState.Lock()
	contactRateState.events = make(map[string][]time.Time)
	contactRateState.Unlock()
	t.Cleanup(func() {
		contactRateState.Lock()
		contactRateState.events = make(map[string][]time.Time)
		contactRateState.Unlock()
	})
	h := newTestPagesHandler()
	cfg := config.DefaultConfig()
	cfg.Server.Pages.Contact.Antispam.PerIP = 0
	cfg.Server.Pages.Contact.Antispam.PerEmail = 1
	cfg.Server.Pages.Contact.Antispam.Global = 2
	cfg.Server.Pages.Contact.Antispam.Window = "1h"
	h.Config = cfg
	r := httptest.NewRequest(http.MethodPost, "https://example.test/server/contact", nil)
	if limitErr := h.allowContactRate("192.0.2.1", "Researcher@example.net", r, time.Now()); limitErr != nil {
		t.Fatalf("first email submission rejected: %v", limitErr)
	}
	if limitErr := h.allowContactRate("192.0.2.2", "researcher@example.net", r, time.Now()); limitErr == nil || limitErr.Reason != "rate_email" {
		t.Fatalf("second case-insensitive email submission error = %v, want rate_email", limitErr)
	}
	if limitErr := h.allowContactRate("192.0.2.3", "other@example.net", r, time.Now()); limitErr != nil {
		t.Fatalf("second email submission rejected before global limit: %v", limitErr)
	}
	if limitErr := h.allowContactRate("192.0.2.4", "third@example.net", r, time.Now()); limitErr == nil || limitErr.Reason != "rate_global" {
		t.Fatalf("global limit error = %v, want rate_global", limitErr)
	}
}

func TestContactRateReservationRollsBackFailedSubmission(t *testing.T) {
	contactRateState.Lock()
	contactRateState.events = make(map[string][]time.Time)
	contactRateState.Unlock()
	t.Cleanup(func() {
		contactRateState.Lock()
		contactRateState.events = make(map[string][]time.Time)
		contactRateState.Unlock()
	})
	h := newTestPagesHandler()
	cfg := config.DefaultConfig()
	cfg.Server.Pages.Contact.Antispam.PerIP = 1
	cfg.Server.Pages.Contact.Antispam.PerEmail = 1
	cfg.Server.Pages.Contact.Antispam.Global = 1
	h.Config = cfg
	r := httptest.NewRequest(http.MethodPost, "https://example.test/server/contact", nil)
	now := time.Now()
	reservation, limitErr := h.reserveContactRate("192.0.2.20", "reporter@example.net", r, now)
	if limitErr != nil {
		t.Fatalf("reserve contact quota: %v", limitErr)
	}
	reservation.rollback()
	if limitErr := h.allowContactRate("192.0.2.20", "reporter@example.net", r, now.Add(time.Second)); limitErr != nil {
		t.Fatalf("rolled-back submission consumed its quota: %v", limitErr)
	}
	if limitErr := h.allowContactRate("192.0.2.20", "reporter@example.net", r, now.Add(2*time.Second)); limitErr == nil {
		t.Fatal("committed accepted submission did not consume its quota")
	}
}

func fakeTwoMessageSMTPServer(t *testing.T) (string, int, <-chan string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	messages := make(chan string, 2)
	go func() {
		for range 2 {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			serveFakeSMTPConnection(conn, messages)
		}
	}()
	host, portString, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portString)
	if err != nil {
		t.Fatal(err)
	}
	return host, port, messages
}

func serveFakeSMTPConnection(conn net.Conn, messages chan<- string) {
	defer func() { _ = conn.Close() }()
	write := func(response string) { _, _ = fmt.Fprint(conn, response) }
	reader := bufio.NewReader(conn)
	write("220 test.smtp.local ESMTP\r\n")
	var message strings.Builder
	inData := false
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		command := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case inData:
			if strings.TrimRight(line, "\r\n") == "." {
				messages <- message.String()
				inData = false
				write("250 OK queued\r\n")
			} else {
				message.WriteString(line)
			}
		case strings.HasPrefix(command, "EHLO"):
			write("250-test.smtp.local\r\n250 OK\r\n")
		case strings.HasPrefix(command, "MAIL FROM"), strings.HasPrefix(command, "RCPT TO"):
			write("250 OK\r\n")
		case command == "DATA":
			inData = true
			message.Reset()
			write("354 Start mail input\r\n")
		case command == "QUIT":
			write("221 Bye\r\n")
			return
		default:
			write("500 unrecognized command\r\n")
		}
	}
}

func TestAPIV1ServerContactHandler_EmptyBody_BadRequest(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	h.APIV1ServerContactHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("StatusCode = %d, want %d for empty email/message", res.StatusCode, http.StatusUnprocessableEntity)
	}
	var body APIResponse
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	if body.OK || body.Error != "VALIDATION_FAILED" {
		t.Errorf("response = %#v, want VALIDATION_FAILED error envelope", body)
	}
}

func TestAPIV1ServerContactHandler_CaptchaProviderFailureUsesMaintenanceCode(t *testing.T) {
	database, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	if err := db.EnsureSchema(database); err != nil {
		t.Fatal(err)
	}

	h := newTestPagesHandler()
	h.DB = database
	serverConfig := config.DefaultConfig()
	serverConfig.Server.Pages.Contact.Captcha = "hcaptcha"
	serverConfig.Server.Pages.Contact.CaptchaSiteKey = "test-site-key"
	serverConfig.Server.Pages.Contact.CaptchaSecretKey = "test-secret"
	serverConfig.Server.Pages.Contact.Antispam.MinFillSeconds = 0
	h.Config = serverConfig
	formToken := h.newContactFormToken(time.Now().Add(-4 * time.Second))
	body, err := json.Marshal(ContactRequest{
		Name: "Example User", Email: "user@example.com", Type: "privacy", RequestKind: "access",
		Subject: "Question", Message: "Hello", FormToken: formToken, CaptchaResponse: "test-response",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(string(body))).WithContext(ctx)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	h.APIV1ServerContactHandler(response, request)

	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d: %s", response.Code, http.StatusServiceUnavailable, response.Body.String())
	}
	var envelope APIResponse
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if envelope.Error != "MAINTENANCE" {
		t.Errorf("error code = %q, want MAINTENANCE", envelope.Error)
	}
}

func TestAPIV1ServerContactHandler_MethodNotAllowed(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPut, "/api/v1/server/contact", nil)
	w := httptest.NewRecorder()

	h.APIV1ServerContactHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("StatusCode = %d, want %d for PUT", res.StatusCode, http.StatusMethodNotAllowed)
	}
}

func TestAPIV1ServerContactHandler_GET(t *testing.T) {
	h := newTestPagesHandler()
	conn, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := db.EnsureSchema(conn); err != nil {
		t.Fatal(err)
	}
	h.DB = conn
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/contact", nil)
	w := httptest.NewRecorder()
	h.APIV1ServerContactHandler(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	var response struct {
		OK   bool                `json:"ok"`
		Data ContactFormResponse `json:"data"`
	}
	if err := json.NewDecoder(w.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	if !response.OK || len(response.Data.Fields) < 8 || response.Data.SecurityURL == "" || response.Data.Captcha.Provider == "" || response.Data.FormToken == "" {
		t.Errorf("contact form response is incomplete: %#v", response)
	}
	fieldLimits := make(map[string]*int, len(response.Data.Fields))
	for _, field := range response.Data.Fields {
		fieldLimits[field.Name] = field.MaxLength
	}
	if fieldLimits["name"] == nil || *fieldLimits["name"] != 100 || fieldLimits["email"] == nil || *fieldLimits["email"] != 254 {
		t.Errorf("contact field limits = %#v, want name 100 and email 254", fieldLimits)
	}
}

func TestAPIV1ServerContactHandler_RejectsOverlongUnicodeField(t *testing.T) {
	h := newTestPagesHandler()
	reqBody, err := json.Marshal(ContactRequest{Name: strings.Repeat("é", 101), Email: "user@example.com", Subject: "Question", Message: "Hello", FormToken: h.newContactFormToken(time.Now())})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(string(reqBody)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.APIV1ServerContactHandler(w, req)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422: %s", w.Code, w.Body.String())
	}
	var response APIResponse
	if err := json.NewDecoder(w.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	details, ok := response.Details.(map[string]any)
	if response.Error != "VALIDATION_FAILED" || !ok || details["field"] != "name" || details["rule"] != "max_length" {
		t.Errorf("validation response = %#v, want field-level max_length for name", response)
	}
}

func TestContactFieldLengthViolationSecurityFields(t *testing.T) {
	request := ContactRequest{ResearcherGPG: "https://" + strings.Repeat("a", 2041)}
	violation := contactFieldLengthViolation(request, true)
	if violation == nil || violation.Field != "researcher_gpg" || violation.MaxLength != 2048 {
		t.Errorf("URL key violation = %#v, want researcher_gpg max 2048", violation)
	}
	request.ResearcherGPG = strings.Repeat("a", 16384)
	if violation := contactFieldLengthViolation(request, true); violation != nil {
		t.Errorf("16384-character key was rejected: %#v", violation)
	}
	request.ResearcherGPG = strings.Repeat("a", 16385)
	if violation := contactFieldLengthViolation(request, true); violation == nil || violation.MaxLength != 16384 {
		t.Errorf("oversized key violation = %#v, want max 16384", violation)
	}
	request = ContactRequest{Handle: strings.Repeat("h", 101)}
	if violation := contactFieldLengthViolation(request, true); violation == nil || violation.Field != "credit_handle" || violation.MaxLength != 100 {
		t.Errorf("oversized handle violation = %#v, want max 100", violation)
	}
	request = ContactRequest{Name: strings.Repeat("界", 100)}
	if violation := contactFieldLengthViolation(request, true); violation != nil {
		t.Errorf("100 Unicode-character name was rejected: %#v", violation)
	}
	request.Name += "界"
	if violation := contactFieldLengthViolation(request, true); violation == nil || violation.Field != "name" || violation.MaxLength != 100 {
		t.Errorf("oversized Unicode name violation = %#v, want max 100", violation)
	}
}

func TestContactFormDefinitionSecurityReportLimits(t *testing.T) {
	conn, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := db.EnsureSchema(conn); err != nil {
		t.Fatal(err)
	}
	securityID, err := security.CurrentSecurityID(conn, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	h := newTestPagesHandler()
	h.DB = conn
	h.Config = config.DefaultConfig()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/contact?security_id="+url.QueryEscape(securityID), nil)
	form := h.ContactFormDefinition(req)
	limits := make(map[string]*int, len(form.Fields))
	required := make(map[string]bool, len(form.Fields))
	for _, field := range form.Fields {
		limits[field.Name] = field.MaxLength
		required[field.Name] = field.Required
	}
	for field, expected := range map[string]int{"name": 100, "email": 254, "credit_handle": 100, "researcher_gpg": 16384, "affected_component": 255, "affected_endpoint": 2048, "summary": 200, "steps_to_reproduce": 10000, "impact": 5000, "suggested_fix": 5000} {
		if limits[field] == nil || *limits[field] != expected {
			t.Errorf("field %s max_length = %v, want %d", field, limits[field], expected)
		}
	}
	for _, field := range []string{"name", "email", "captcha", "affected_component", "severity", "summary", "steps_to_reproduce", "impact", "credit_preference", "coordinated_disclosure_agreement"} {
		if !required[field] {
			t.Errorf("security form field %s is not marked required", field)
		}
	}
}

func TestServerTermsHandler(t *testing.T) {
	h := newTestPagesHandler()
	req := newBrowserRequest("/server/terms")
	w := httptest.NewRecorder()

	h.ServerTermsHandler(w, req)

	body := w.Body.String()
	if !strings.Contains(body, "terms.tmpl") {
		t.Errorf("body does not reference terms.tmpl: %q", body)
	}
}

func TestAPIV1ServerTermsHandler(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/terms?lang=es", nil)
	w := httptest.NewRecorder()

	h.APIV1ServerTermsHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
	}
	var body APIResponse
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	data, ok := body.Data.(map[string]interface{})
	if !body.OK || !ok || len(data["sections"].([]interface{})) == 0 {
		t.Error("success envelope has no terms sections")
	}
	if data["last_updated"] == "" {
		t.Error("LastUpdated is empty")
	}
	if data["title"] != "Términos de servicio" {
		t.Errorf("localized title = %v, want Spanish terms title", data["title"])
	}
	content, ok := data["content"].(string)
	if !ok || !strings.Contains(content, "## Aceptación") || strings.Contains(content, "## Acceptance") {
		t.Errorf("localized terms markdown = %v, want Spanish section heading", data["content"])
	}
	sections, ok := data["sections"].([]interface{})
	if !ok || len(sections) != 6 {
		t.Errorf("localized section count = %v, want six sections matching the terms page", data["sections"])
	}
}

func TestNewPageData_HTTP(t *testing.T) {
	h := newTestPagesHandler()
	configureTestOrigin(t, h)
	req := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	req.Host = "example.com"
	data := h.NewPageData(req)

	if data.Lang == "" {
		t.Error("Lang is empty")
	}
	if data.Dir == "" {
		t.Error("Dir is empty")
	}
	if data.Theme != "dark" {
		t.Errorf("Theme = %q, want %q", data.Theme, "dark")
	}
	if data.ToastPosition != "top-right" || data.ToastDuration != 3 || data.ToastWarningDuration != 5 {
		t.Errorf("toast settings = %s/%d/%d, want top-right/3/5", data.ToastPosition, data.ToastDuration, data.ToastWarningDuration)
	}
	if !strings.HasPrefix(data.CanonicalURL, "http://") {
		t.Errorf("CanonicalURL = %q, want http:// prefix", data.CanonicalURL)
	}
}

func TestMapVisibilityRequiresConfigurationAndProxyForOverlay(t *testing.T) {
	cfg := config.DefaultConfig()
	h := newTestPagesHandler()
	h.Config = cfg
	onionRequest := httptest.NewRequest(http.MethodGet, "http://service.onion/", nil)
	onionRequest.Host = "service.onion"
	if h.mapAllowed(onionRequest) {
		t.Fatal("direct map was allowed for an onion request")
	}
	cfg.ThirdParty.Maps.Proxy = true
	if !h.mapAllowed(onionRequest) {
		t.Fatal("proxied map was hidden for an onion request")
	}
	cfg.ThirdParty.Maps.Enabled = false
	if h.mapAllowed(onionRequest) {
		t.Fatal("map was allowed while third_party.maps.enabled is false")
	}
}

func TestPageCSSClass(t *testing.T) {
	for _, test := range []struct {
		path string
		want string
	}{
		{path: "/", want: "page-home"},
		{path: "/server/preferences/tokens", want: "page-preferences-tokens"},
		{path: "/server/about", want: "page-about"},
	} {
		t.Run(test.path, func(t *testing.T) {
			if got := pageCSSClass(test.path); got != test.want {
				t.Fatalf("pageCSSClass(%q) = %q, want %q", test.path, got, test.want)
			}
		})
	}
}

func TestPageContainerWidthClass(t *testing.T) {
	for _, test := range []struct {
		path string
		want string
	}{
		{path: "/", want: "container-lg"},
		{path: "/port", want: "container-xs"},
		{path: "/port/443", want: "container-xs"},
		{path: "/debug/components", want: ""},
		{path: "/server/healthz", want: ""},
		{path: "/healthz", want: ""},
		{path: "/server/contact", want: "container-md"},
		{path: "/server/preferences", want: "container-md"},
		{path: "/server/help/mcp", want: "container-md"},
		{path: "/server/about", want: "container-md"},
	} {
		t.Run(test.path, func(t *testing.T) {
			if got := pageContainerWidthClass(test.path); got != test.want {
				t.Fatalf("pageContainerWidthClass(%q) = %q, want %q", test.path, got, test.want)
			}
		})
	}
}

func TestNewPageData_UsesConfiguredToastSettings(t *testing.T) {
	h := newTestPagesHandler()
	cfg := config.DefaultConfig()
	cfg.Notify.WebUI = config.WebUINotificationsConfig{Position: "bottom-left", Duration: 0, WarningDuration: 8}
	h.Config = cfg
	data := h.NewPageData(httptest.NewRequest(http.MethodGet, "/server/about", nil))
	if data.ToastPosition != "bottom-left" || data.ToastDuration != 0 || data.ToastWarningDuration != 8 {
		t.Fatalf("toast settings = %s/%d/%d, want bottom-left/0/8", data.ToastPosition, data.ToastDuration, data.ToastWarningDuration)
	}
}

func TestNewPageData_HTTPS(t *testing.T) {
	h := newTestPagesHandler()
	configureTestOrigin(t, h)
	req := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	req.Host = "example.com"
	// Use a loopback peer so IsTrustedPeer returns true and X-Forwarded-Proto is honored.
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Forwarded-Proto", "https")
	data := h.NewPageData(req)

	if !strings.HasPrefix(data.CanonicalURL, "https://") {
		t.Errorf("CanonicalURL = %q, want https:// prefix", data.CanonicalURL)
	}
}

func TestServerHelpHandler_RenderError(t *testing.T) {
	h := NewPagesHandler("1.0.0", "", netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""), func(w http.ResponseWriter, _ *http.Request, page string, data interface{}) error {
		return &testRenderError{}
	})
	req := httptest.NewRequest(http.MethodGet, "/server/help", nil)
	w := httptest.NewRecorder()

	h.ServerHelpHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusInternalServerError {
		t.Errorf("StatusCode = %d, want %d on render error", res.StatusCode, http.StatusInternalServerError)
	}
}

func TestServerPrivacyHandler_RenderError(t *testing.T) {
	h := NewPagesHandler("1.0.0", "", netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""), func(w http.ResponseWriter, _ *http.Request, page string, data interface{}) error {
		return &testRenderError{}
	})
	req := httptest.NewRequest(http.MethodGet, "/server/privacy", nil)
	w := httptest.NewRecorder()

	h.ServerPrivacyHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusInternalServerError {
		t.Errorf("StatusCode = %d, want %d on render error", res.StatusCode, http.StatusInternalServerError)
	}
}

func TestServerContactHandler_RenderError(t *testing.T) {
	h := NewPagesHandler("1.0.0", "", netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""), func(w http.ResponseWriter, _ *http.Request, page string, data interface{}) error {
		return &testRenderError{}
	})
	req := httptest.NewRequest(http.MethodGet, "/server/contact", nil)
	w := httptest.NewRecorder()

	h.ServerContactHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusInternalServerError {
		t.Errorf("StatusCode = %d, want %d on render error", res.StatusCode, http.StatusInternalServerError)
	}
}

func TestServerTermsHandler_RenderError(t *testing.T) {
	h := NewPagesHandler("1.0.0", "", netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""), func(w http.ResponseWriter, _ *http.Request, page string, data interface{}) error {
		return &testRenderError{}
	})
	req := httptest.NewRequest(http.MethodGet, "/server/terms", nil)
	w := httptest.NewRecorder()

	h.ServerTermsHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusInternalServerError {
		t.Errorf("StatusCode = %d, want %d on render error", res.StatusCode, http.StatusInternalServerError)
	}
}

// consentCookieValue decodes the JSON cookie_consent cookie value set by ConsentHandler.
func consentCookieValue(t *testing.T, cookies []*http.Cookie) (found *http.Cookie, preferences, analytics bool) {
	t.Helper()
	for _, c := range cookies {
		if c.Name == "cookie_consent" {
			found = c
			break
		}
	}
	if found == nil {
		return nil, false, false
	}
	raw, err := url.PathUnescape(found.Value)
	if err != nil {
		t.Fatalf("cookie_consent value not valid URL-encoding: %v", err)
	}
	if found.Value != url.PathEscape(raw) {
		t.Fatalf("cookie_consent value = %q, want canonical path escaping", found.Value)
	}
	var decoded struct {
		Essential   bool  `json:"essential"`
		Preferences bool  `json:"preferences"`
		Analytics   bool  `json:"analytics"`
		Timestamp   int64 `json:"timestamp"`
	}
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		t.Fatalf("cookie_consent value not valid JSON: %v", err)
	}
	return found, decoded.Preferences, decoded.Analytics
}

func TestConsentHandler_Accept(t *testing.T) {
	h := newTestPagesHandler()
	var actorType, actorID, actorIP string
	var details map[string]any
	h.ConsentAuditLogger = func(_ *http.Request, gotType, gotID, gotIP string, gotDetails map[string]any) {
		actorType, actorID, actorIP, details = gotType, gotID, gotIP, gotDetails
	}
	req := httptest.NewRequest(http.MethodPost, "/consent", strings.NewReader("choice=accept"))
	req.RemoteAddr = "198.51.100.42:1234"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	h.ConsentHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusNoContent {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusNoContent)
	}
	found, preferences, analytics := consentCookieValue(t, res.Cookies())
	if found == nil {
		t.Fatal("cookie_consent cookie not set")
	}
	if !found.HttpOnly {
		t.Error("cookie_consent cookie must be HttpOnly")
	}
	if !preferences || !analytics {
		t.Errorf("cookie_consent preferences=%v analytics=%v, want both true", preferences, analytics)
	}
	if actorType != "anonymous" || actorID != "" || actorIP != "198.51.100.0" {
		t.Errorf("consent audit actor = %q/%q/%q, want anonymous/no id/anonymized IP", actorType, actorID, actorIP)
	}
	if details["consent_type"] != "cookie_consent" || details["policy_version"] != "1" {
		t.Errorf("consent audit details = %#v, want consent type and policy version", details)
	}
	value, ok := details["value"].(map[string]bool)
	if !ok || !value["essential"] || !value["preferences"] || !value["analytics"] {
		t.Errorf("consent audit value = %#v, want all consent categories enabled", details["value"])
	}
}

func TestConsentHandler_GPCOverridesAcceptedCategories(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/consent", strings.NewReader("choice=accept"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = privacysignal.WithSignal(req, privacysignal.GPC)
	w := httptest.NewRecorder()
	h.ConsentHandler(w, req)

	_, preferences, analytics := consentCookieValue(t, w.Result().Cookies())
	if preferences || analytics {
		t.Fatalf("consent categories = (%t, %t), want both disabled under GPC", preferences, analytics)
	}
}

func TestAnonymizeConsentIP(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{input: "198.51.100.42", want: "198.51.100.0"},
		{input: "2001:db8:abcd:1234:5678:9abc:def0:1234", want: "2001:db8:abcd::"},
		{input: "tor:1234", want: "tor:1234"},
		{input: "tor", want: "tor"},
	}
	for _, tt := range tests {
		if got := anonymizeConsentIP(tt.input); got != tt.want {
			t.Errorf("anonymizeConsentIP(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestConsentHandler_Decline(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/consent", strings.NewReader("choice=decline"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	h.ConsentHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusNoContent {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusNoContent)
	}
}

func TestConsentWithdrawalClearsPreferenceCookiesAndSiteData(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/consent", strings.NewReader("choice=decline"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true,"analytics":true}`)})
	req.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	req.AddCookie(&http.Cookie{Name: lookupWidgetPreferenceCookie, Value: "city"})
	w := httptest.NewRecorder()

	h.ConsentHandler(w, req)

	if got := w.Header().Get("Clear-Site-Data"); got != `"cache", "storage"` {
		t.Fatalf("Clear-Site-Data = %q, want cache and storage", got)
	}
	cookies := map[string]*http.Cookie{}
	for _, cookie := range w.Result().Cookies() {
		cookies[cookie.Name] = cookie
	}
	for _, name := range []string{"theme", lookupWidgetPreferenceCookie} {
		if cookie := cookies[name]; cookie == nil || cookie.MaxAge != -1 || !cookie.HttpOnly {
			t.Errorf("withdrawn preference cookie %q = %#v, want expired HttpOnly cookie", name, cookie)
		}
	}
	if consent := cookies["cookie_consent"]; consent == nil || consent.MaxAge <= 0 {
		t.Errorf("new consent cookie = %#v, want preserved decline choice", consent)
	}
}

func TestClearSiteDataHeaderUsesCanonicalConfig(t *testing.T) {
	h := newTestPagesHandler()
	if got := h.clearSiteDataHeader(true); got != `"cache", "storage"` {
		t.Fatalf("default revocation header = %q, want cache and storage", got)
	}
	cfg := config.DefaultConfig()
	cfg.Web.Headers.ClearSiteDataOnTokenRevocation = false
	cfg.Web.Headers.ClearSiteDataExecutionContexts = true
	h.Config = cfg
	if got := h.clearSiteDataHeader(true); got != "" {
		t.Errorf("disabled revocation header = %q, want empty", got)
	}
	cfg.Web.Headers.ClearSiteDataOnTokenRevocation = true
	h.Config = cfg
	if got := h.clearSiteDataHeader(true); got != `"cache", "storage", "executionContexts"` {
		t.Errorf("execution context header = %q, want opt-in directive", got)
	}
}

func TestConsentHandler_InvalidChoice_Defaults_Declined(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/consent", strings.NewReader("choice=bad"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	h.ConsentHandler(w, req)

	res := w.Result()
	_, preferences, analytics := consentCookieValue(t, res.Cookies())
	if preferences || analytics {
		t.Errorf("cookie_consent preferences=%v analytics=%v, want both false for invalid choice", preferences, analytics)
	}
}

func TestConsentHandler_MethodNotAllowed(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodGet, "/consent", nil)
	w := httptest.NewRecorder()

	h.ConsentHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusMethodNotAllowed)
	}
}

func TestConsentHandler_HTMLAccept_RedirectsToReferer(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/consent", strings.NewReader("choice=accepted"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Referer", "/some/page")
	w := httptest.NewRecorder()

	h.ConsentHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusSeeOther {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusSeeOther)
	}
	if loc := res.Header.Get("Location"); loc != "/some/page" {
		t.Errorf("Location = %q, want %q", loc, "/some/page")
	}
}

func TestConsentHandler_HTMLAccept_NoReferer_RedirectsToRoot(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/consent", strings.NewReader("choice=accepted"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()

	h.ConsentHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusSeeOther {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusSeeOther)
	}
	if loc := res.Header.Get("Location"); loc != "/" {
		t.Errorf("Location = %q, want %q", loc, "/")
	}
}

func TestCCPAHandler_OptOut(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/server/ccpa", strings.NewReader("choice=opt-out"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	h.CCPAHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusNoContent {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusNoContent)
	}
	var found *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == "ccpa_opt_out" {
			found = c
			break
		}
	}
	if found == nil {
		t.Fatal("ccpa_opt_out cookie not set")
	}
	if found.Value != "true" {
		t.Errorf("ccpa_opt_out = %q, want %q", found.Value, "true")
	}
	if !found.HttpOnly {
		t.Error("ccpa_opt_out cookie must be HttpOnly")
	}
}

func TestCCPAHandler_OptIn(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/server/ccpa", strings.NewReader("choice=opt-in"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	h.CCPAHandler(w, req)

	res := w.Result()
	for _, c := range res.Cookies() {
		if c.Name == "ccpa_opt_out" && c.Value != "false" {
			t.Errorf("ccpa_opt_out = %q, want %q", c.Value, "false")
		}
	}
}

func TestCCPAHandler_MethodNotAllowed(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodGet, "/server/ccpa", nil)
	w := httptest.NewRecorder()

	h.CCPAHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusMethodNotAllowed)
	}
}

func TestCCPAHandler_HTMLAccept_RedirectsToReferer(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/server/ccpa", strings.NewReader("choice=opt-out"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Referer", "/server/privacy")
	w := httptest.NewRecorder()

	h.CCPAHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusSeeOther {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusSeeOther)
	}
	if loc := res.Header.Get("Location"); loc != "/server/privacy" {
		t.Errorf("Location = %q, want %q", loc, "/server/privacy")
	}
}

func TestDismissAnnouncementHandler_NewID(t *testing.T) {
	h := newTestPagesHandler()
	cfg := config.DefaultConfig()
	h.WebUI = &cfg.Web.UI
	h.WebUI.Announcements.Enabled = true
	h.WebUI.Announcements.Messages = []config.AnnouncementMessage{{ID: "ann-1", Dismissible: true}}
	req := httptest.NewRequest(http.MethodPost, "/server/announcements/dismiss", strings.NewReader("id=ann-1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	h.DismissAnnouncementHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusNoContent {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusNoContent)
	}
	var found *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == "dismissed_announcements" {
			found = c
			break
		}
	}
	if found == nil {
		t.Fatal("dismissed_announcements cookie not set")
	}
	if !strings.Contains(found.Value, "ann-1") {
		t.Errorf("cookie value %q does not contain %q", found.Value, "ann-1")
	}
}

func TestDismissAnnouncementHandler_AppendsToPrior(t *testing.T) {
	h := newTestPagesHandler()
	cfg := config.DefaultConfig()
	h.WebUI = &cfg.Web.UI
	h.WebUI.Announcements.Enabled = true
	h.WebUI.Announcements.Messages = []config.AnnouncementMessage{{ID: "ann-1", Dismissible: true}, {ID: "ann-2", Dismissible: true}}
	req := httptest.NewRequest(http.MethodPost, "/server/announcements/dismiss", strings.NewReader("id=ann-2"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "dismissed_announcements", Value: "ann-1"})
	w := httptest.NewRecorder()

	h.DismissAnnouncementHandler(w, req)

	res := w.Result()
	var found *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == "dismissed_announcements" {
			found = c
			break
		}
	}
	if found == nil {
		t.Fatal("dismissed_announcements cookie not set")
	}
	if !strings.Contains(found.Value, "ann-1") || !strings.Contains(found.Value, "ann-2") {
		t.Errorf("cookie value %q does not contain both IDs", found.Value)
	}
}

func TestDismissAnnouncementHandler_NoDuplicates(t *testing.T) {
	h := newTestPagesHandler()
	cfg := config.DefaultConfig()
	h.WebUI = &cfg.Web.UI
	h.WebUI.Announcements.Enabled = true
	h.WebUI.Announcements.Messages = []config.AnnouncementMessage{{ID: "ann-1", Dismissible: true}}
	req := httptest.NewRequest(http.MethodPost, "/server/announcements/dismiss", strings.NewReader("id=ann-1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "dismissed_announcements", Value: "ann-1"})
	w := httptest.NewRecorder()

	h.DismissAnnouncementHandler(w, req)

	res := w.Result()
	for _, c := range res.Cookies() {
		if c.Name == "dismissed_announcements" {
			parts := strings.Split(c.Value, ",")
			count := 0
			for _, p := range parts {
				if strings.TrimSpace(p) == "ann-1" {
					count++
				}
			}
			if count > 1 {
				t.Errorf("ann-1 appears %d times in cookie, want 1", count)
			}
		}
	}
}

func TestDismissAnnouncementHandlerRejectsUnknownOrNonDismissibleID(t *testing.T) {
	for _, test := range []struct {
		name string
		id   string
	}{
		{name: "unknown", id: "attacker,configured-id"},
		{name: "not dismissible", id: "fixed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newTestPagesHandler()
			cfg := config.DefaultConfig()
			h.WebUI = &cfg.Web.UI
			h.WebUI.Announcements.Enabled = true
			h.WebUI.Announcements.Messages = []config.AnnouncementMessage{{ID: "fixed", Dismissible: false}}
			request := httptest.NewRequest(http.MethodPost, "/server/announcements/dismiss", strings.NewReader("id="+url.QueryEscape(test.id)))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			response := httptest.NewRecorder()
			h.DismissAnnouncementHandler(response, request)
			if response.Code != http.StatusBadRequest || len(response.Result().Cookies()) != 0 {
				t.Fatalf("response = %d, cookies=%v; want 400 without state", response.Code, response.Result().Cookies())
			}
		})
	}
}

func TestDismissAnnouncementHandler_EmptyID(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/server/announcements/dismiss", strings.NewReader("id="))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	h.DismissAnnouncementHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("StatusCode = %d, want %d for empty id", res.StatusCode, http.StatusBadRequest)
	}
}

func TestDismissAnnouncementHandler_MethodNotAllowed(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodGet, "/server/announcements/dismiss", nil)
	w := httptest.NewRecorder()

	h.DismissAnnouncementHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusMethodNotAllowed)
	}
}

func TestNewPageData_WithAnnouncements(t *testing.T) {
	h := newTestPagesHandler()
	h.WebUI = &config.WebUIConfig{
		Announcements: config.AnnouncementsConfig{
			Enabled: true,
			Messages: []config.AnnouncementMessage{
				{ID: "ann-1", Type: "info", Title: "Test", Message: "Hello", Dismissible: true},
			},
		},
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	data := h.NewPageData(req)

	if len(data.Announcements) != 1 {
		t.Errorf("Announcements len = %d, want 1", len(data.Announcements))
	}
	if data.Announcements[0].ID != "ann-1" {
		t.Errorf("Announcements[0].ID = %q, want %q", data.Announcements[0].ID, "ann-1")
	}
}

func TestNewPageData_DismissedAnnouncement_Excluded(t *testing.T) {
	h := newTestPagesHandler()
	h.WebUI = &config.WebUIConfig{
		Announcements: config.AnnouncementsConfig{
			Enabled: true,
			Messages: []config.AnnouncementMessage{
				{ID: "ann-1", Type: "info", Message: "Hello", Dismissible: true},
			},
		},
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "dismissed_announcements", Value: "ann-1"})
	data := h.NewPageData(req)

	if len(data.Announcements) != 0 {
		t.Errorf("Announcements len = %d, want 0 (dismissed)", len(data.Announcements))
	}
}

func TestNewPageData_ShowConsentBanner_WhenNoCookie(t *testing.T) {
	h := newTestPagesHandler()
	h.Privacy = &config.PrivacyConfig{}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	data := h.NewPageData(req)

	if !data.ShowConsentBanner {
		t.Error("ShowConsentBanner = false, want true when no cookie set")
	}
}

func TestNewPageData_HideConsentBanner_WhenCookiePresent(t *testing.T) {
	h := newTestPagesHandler()
	h.Privacy = &config.PrivacyConfig{}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: "accept"})
	data := h.NewPageData(req)

	if data.ShowConsentBanner {
		t.Error("ShowConsentBanner = true, want false when cookie present")
	}
}

func TestBuildPrivacyResponseUsesLocalizedRetentionAndSharingDefaults(t *testing.T) {
	h := newTestPagesHandler()
	cfg := config.DefaultConfig()
	h.Config = cfg
	h.Privacy = &cfg.Privacy
	req := httptest.NewRequest(http.MethodGet, "/server/privacy", nil)
	req.AddCookie(&http.Cookie{Name: "lang", Value: "en"})
	response := h.buildPrivacyResponse(req)
	if response.Retention.Period != "Resources you create are kept until they expire or you delete them with your owner token. Preferences are stored only in cookies in your browser. Operational logs are kept for up to 30 days. Anonymized analytics data may be retained for up to 12 months." {
		t.Errorf("localized retention period = %q", response.Retention.Period)
	}
	if len(response.Data.Sharing) != 3 {
		t.Errorf("default privacy sharing entries = %d, want 3", len(response.Data.Sharing))
	}
}

// testValidateTheme mirrors src/server/theme.go's ValidateTheme enum
// (light/dark/auto, default "dark") without importing package server, which
// would create an import cycle (see PagesHandler.ValidateTheme doc comment).
func testValidateTheme(theme string) string {
	switch theme {
	case "light", "dark", "auto":
		return theme
	default:
		return "dark"
	}
}

func TestServerPreferencesHandler_RendersCurrentValues(t *testing.T) {
	h := newTestPagesHandler()
	req := newBrowserRequest("/server/preferences")
	req.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	req.AddCookie(&http.Cookie{Name: lookupWidgetPreferenceCookie, Value: "city"})
	w := httptest.NewRecorder()

	h.ServerPreferencesHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
	}
	body := w.Body.String()
	if !strings.Contains(body, "preferences.tmpl") {
		t.Errorf("body = %q, want it to render preferences.tmpl", body)
	}
	if got := h.NewPageData(req).DefaultWidget; got != "city" {
		t.Errorf("NewPageData().DefaultWidget = %q, want city", got)
	}
}

func TestServerPreferencesHandlerMarksAutomaticLanguage(t *testing.T) {
	h := newTestPagesHandler()
	var got PreferencesPageData
	h.Render = func(_ http.ResponseWriter, _ *http.Request, _ string, data interface{}) error {
		got = data.(PreferencesPageData)
		return nil
	}
	req := newBrowserRequest("/server/preferences")
	req.Header.Set("Accept-Language", "es-MX,es;q=0.9,en;q=0.8")
	w := httptest.NewRecorder()
	h.ServerPreferencesHandler(w, req)
	if !got.LanguageAutomatic || got.Lang != "es" || got.DetectedLanguageNativeName != "Español" {
		t.Fatalf("automatic language state = automatic:%t lang:%q native:%q", got.LanguageAutomatic, got.Lang, got.DetectedLanguageNativeName)
	}

	req = newBrowserRequest("/server/preferences")
	req.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	w = httptest.NewRecorder()
	h.ServerPreferencesHandler(w, req)
	if got.LanguageAutomatic || got.Lang != "fr" || got.DetectedLanguageNativeName != "Français" {
		t.Fatalf("explicit language state = automatic:%t lang:%q native:%q", got.LanguageAutomatic, got.Lang, got.DetectedLanguageNativeName)
	}
}

func TestServerPreferencesUpdateHandlerClearsLanguageForAutomatic(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("lang=auto"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true}`)})
	w := httptest.NewRecorder()
	h.ServerPreferencesUpdateHandler(w, req)
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == "lang" {
			if cookie.MaxAge != -1 || cookie.Value != "" || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode {
				t.Fatalf("automatic language cookie = %#v, want expired lang cookie", cookie)
			}
			return
		}
	}
	t.Fatal("automatic language selection did not clear the lang cookie")
}

func TestServerPreferencesSyncPostImportsCodeAndRedirects(t *testing.T) {
	h := newTestPagesHandler()
	code := base64.RawURLEncoding.EncodeToString([]byte("theme=light&lang=fr&ipgaze_pref_widget=city"))
	req := httptest.NewRequest(http.MethodPost, "/server/preferences/sync", strings.NewReader("code="+url.QueryEscape(code)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", "https://example.com/server/preferences/sync")
	req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true}`)})
	w := httptest.NewRecorder()
	h.ServerPreferencesSyncHandler(w, req)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/server/preferences/sync" {
		t.Fatalf("response = %d %q, want 303 to sync page", w.Code, w.Header().Get("Location"))
	}
	got := map[string]string{}
	cookies := map[string]*http.Cookie{}
	for _, cookie := range w.Result().Cookies() {
		got[cookie.Name] = cookie.Value
		cookies[cookie.Name] = cookie
	}
	if got["theme"] != "light" || got["lang"] != "fr" || got[lookupWidgetPreferenceCookie] != "city" {
		t.Fatalf("imported cookies = %#v, want decoded preferences", got)
	}
	for _, name := range []string{"theme", "lang", lookupWidgetPreferenceCookie} {
		if cookie := cookies[name]; cookie == nil || !cookie.HttpOnly {
			t.Errorf("imported preference cookie %q = %#v, want HttpOnly", name, cookie)
		}
	}
}

func TestServerPreferencesSyncPostInvalidOrEmptyInputStillRedirects(t *testing.T) {
	for _, body := range []string{"", "code=%%%bad%%%", "theme=invalid"} {
		h := newTestPagesHandler()
		req := httptest.NewRequest(http.MethodPost, "/server/preferences/sync", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServerPreferencesSyncHandler(w, req)
		if w.Code != http.StatusSeeOther || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("body %q => status=%d body=%q cache=%q", body, w.Code, w.Body.String(), w.Header().Get("Cache-Control"))
		}
	}
}

func TestServerPreferencesSyncTextNegotiation(t *testing.T) {
	h := newTestPagesHandler()
	configureTestOrigin(t, h)
	req := httptest.NewRequest(http.MethodGet, "/server/preferences/sync", nil)
	req.Header.Set("Accept", "text/plain")
	w := httptest.NewRecorder()
	h.ServerPreferencesSyncHandler(w, req)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("response = %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	lines := strings.Split(strings.TrimSuffix(w.Body.String(), "\n"), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "URL: http://") || !strings.HasPrefix(lines[1], "Code: ") {
		t.Fatalf("text response = %q, want exactly URL and Code lines", w.Body.String())
	}
}

func TestServerPreferencesUpdateHandler_IgnoresSyncCodeAndWritesConsent(t *testing.T) {
	h := newTestPagesHandler()
	auditEvents := 0
	h.ConsentAuditLogger = func(_ *http.Request, actorType, actorID, actorIP string, details map[string]any) {
		auditEvents++
		if actorType != "anonymous" || actorID != "" || details["policy_version"] != "1" {
			t.Errorf("consent audit identity/version = %q/%q/%#v", actorType, actorID, details)
		}
	}
	code := base64.RawURLEncoding.EncodeToString([]byte("theme=light&ipgaze_pref_widget=city"))
	body := "theme=dark&ipgaze_pref_widget=asn&consent_form=1&consent_preferences=1&ccpa_opt_out=0&ccpa_opt_out=1&code=" + url.QueryEscape(code) + "&redirect=%2Fabout"
	req := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServerPreferencesUpdateHandler(w, req)
	res := w.Result()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/about?consent_required=1" {
		t.Fatalf("response = %d, location %q; want 303 with consent notice", res.StatusCode, res.Header.Get("Location"))
	}
	cookies := map[string]*http.Cookie{}
	for _, cookie := range res.Cookies() {
		cookies[cookie.Name] = cookie
	}
	if cookies["theme"] != nil || cookies[lookupWidgetPreferenceCookie] != nil {
		t.Errorf("preference save bypassed existing-consent gate: %#v", cookies)
	}
	if cookies["cookie_consent"] == nil || cookies["ccpa_opt_out"] == nil || cookies["ccpa_opt_out"].Value != "true" {
		t.Errorf("consent fields were not applied: %#v", cookies)
	} else if !cookies["cookie_consent"].HttpOnly || !cookies["ccpa_opt_out"].HttpOnly {
		t.Error("cookie_consent and ccpa_opt_out cookies must be HttpOnly")
	}
	if auditEvents != 1 {
		t.Errorf("consent audit events = %d, want 1", auditEvents)
	}
}

func TestServerPreferencesUpdateHandler_DoesNotWriteCCPAWithoutConsentMarker(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("ccpa_opt_out=1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServerPreferencesUpdateHandler(w, req)

	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == "ccpa_opt_out" {
			t.Fatalf("ccpa_opt_out cookie was written without consent_form=1: %#v", cookie)
		}
	}
}

func TestServerPreferencesUpdateHandler_ResetClearsNonCredentialCookies(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("action=reset&redirect=%2Fabout"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range []*http.Cookie{{Name: "theme", Value: "dark"}, {Name: "cookie_consent", Value: "{}"}, {Name: "ccpa_opt_out", Value: "true"}, {Name: "ipgaze_pref_token", Value: "custom"}, {Name: CSRFCookieName, Value: "csrf"}, {Name: "ipgaze_owner_token_abc123", Value: "secret"}} {
		req.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServerPreferencesUpdateHandler(w, req)
	res := w.Result()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/about" || res.Header.Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("reset response = %d, location=%q, clear-site-data=%q", res.StatusCode, res.Header.Get("Location"), res.Header.Get("Clear-Site-Data"))
	}
	cookies := map[string]*http.Cookie{}
	for _, cookie := range res.Cookies() {
		cookies[cookie.Name] = cookie
		if cookie.Name != CSRFCookieName && cookie.Name != "ipgaze_owner_token_abc123" && cookie.MaxAge != -1 {
			t.Errorf("cookie %q MaxAge = %d, want -1 (serialized Max-Age=0)", cookie.Name, cookie.MaxAge)
		}
	}
	if cookies[CSRFCookieName] != nil || cookies["ipgaze_owner_token_abc123"] != nil {
		t.Errorf("reset deleted credential cookies: %#v", cookies)
	}
	if cookies["theme"] == nil || cookies["cookie_consent"] == nil || cookies["ccpa_opt_out"] == nil || cookies["ipgaze_pref_token"] == nil {
		t.Errorf("reset did not expire request-present site cookies: %#v", cookies)
	}
	for _, name := range []string{"theme", "cookie_consent", "ccpa_opt_out", "ipgaze_pref_token"} {
		if cookie := cookies[name]; cookie != nil && !cookie.HttpOnly {
			t.Errorf("reset cookie %q is not HttpOnly like the preference cookie it expires", name)
		}
	}
}

func TestServerPreferencesUpdateHandler_SetsHttpOnlyGuestPreferences(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("theme=light&lang=fr&ipgaze_pref_widget=city"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true}`)})
	w := httptest.NewRecorder()

	h.ServerPreferencesUpdateHandler(w, req)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusSeeOther)
	}
	cookies := map[string]*http.Cookie{}
	for _, cookie := range w.Result().Cookies() {
		cookies[cookie.Name] = cookie
	}
	for name, value := range map[string]string{"theme": "light", "lang": "fr", lookupWidgetPreferenceCookie: "city"} {
		cookie := cookies[name]
		if cookie == nil || cookie.Value != value || cookie.MaxAge != 365*24*60*60 || !cookie.HttpOnly {
			t.Errorf("%s cookie = %#v, want HttpOnly one-year preference cookie with value %q", name, cookie, value)
		}
	}
}

func TestHeaderThemeToggleRequiresPreferenceConsent(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("theme=light"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	h.ServerPreferencesUpdateHandler(w, req)

	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/?consent_required=1" {
		t.Fatalf("response = %d, location=%q, want consent-required redirect", w.Code, w.Header().Get("Location"))
	}
	if cookies := w.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("theme toggle without consent wrote cookies: %#v", cookies)
	}
}

func TestAPIV1ServerPreferencesUpdateHandler_AppliesWidgetPreference(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", strings.NewReader(`{"prefs":{"widget":" json "}}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true}`)})
	w := httptest.NewRecorder()

	h.APIV1ServerPreferencesUpdateHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", w.Code, http.StatusOK, w.Body.String())
	}
	var response struct {
		Data PreferencesResponse `json:"data"`
	}
	if err := json.NewDecoder(w.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	if response.Data.Prefs["widget"] != "json" || !containsPreference(response.Data.Applied, lookupWidgetPreferenceCookie) {
		t.Errorf("response data = %#v, want widget=json applied", response.Data)
	}
}

func TestAPIV1ServerPreferencesUpdateHandler_RejectsNoValidValues(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", strings.NewReader(`{"prefs":{"widget":"invalid"}}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	h.APIV1ServerPreferencesUpdateHandler(w, req)

	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "VALIDATION_FAILED") {
		t.Errorf("status/body = %d %q, want 422 VALIDATION_FAILED", w.Code, w.Body.String())
	}
}

func TestAPIV1ServerPreferencesUpdateHandler_ReportsMalformedFields(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", strings.NewReader(`{"theme":"dark","lang":7,"prefs":{"widget":false},"unexpected":"value"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true}`)})
	w := httptest.NewRecorder()

	h.APIV1ServerPreferencesUpdateHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", w.Code, http.StatusOK, w.Body.String())
	}
	var response struct {
		Data PreferencesResponse `json:"data"`
	}
	if err := json.NewDecoder(w.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lang", "ipgaze_pref_widget", "unexpected"} {
		if !containsPreference(response.Data.Ignored, name) {
			t.Errorf("ignored = %#v, want %q", response.Data.Ignored, name)
		}
	}
	if !containsPreference(response.Data.Applied, "theme") {
		t.Errorf("applied = %#v, want theme", response.Data.Applied)
	}
}

func TestAPIV1ServerPreferencesHandler_ReturnsThemeAndLang(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences", nil)
	req.AddCookie(&http.Cookie{Name: "lang", Value: "es"})
	w := httptest.NewRecorder()

	h.APIV1ServerPreferencesHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
	}
	var resp struct {
		OK   bool                `json:"ok"`
		Data PreferencesResponse `json:"data"`
	}
	if err := json.NewDecoder(res.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !resp.OK {
		t.Error("OK = false, want true")
	}
	if resp.Data.Lang != "es" {
		t.Errorf("Lang = %q, want %q", resp.Data.Lang, "es")
	}
	if resp.Data.Theme != "dark" {
		t.Errorf("Theme = %q, want %q (default, no DetectTheme injected)", resp.Data.Theme, "dark")
	}
	if resp.Data.Prefs == nil || len(resp.Data.Prefs) != 0 {
		t.Errorf("Prefs = %#v, want an empty preference map", resp.Data.Prefs)
	}
}

func TestAPIV1ServerPreferencesSyncHandler_OnlyExportsThemeAndLang(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync", nil)
	req.AddCookie(&http.Cookie{Name: "lang", Value: "de"})
	req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: `{"essential":true}`})
	req.AddCookie(&http.Cookie{Name: "ccpa_opt_out", Value: "true"})
	req.AddCookie(&http.Cookie{Name: "ipgaze_build", Value: "build"})
	req.AddCookie(&http.Cookie{Name: "ipgaze_owner_token_abc123", Value: "credential"})
	w := httptest.NewRecorder()

	h.APIV1ServerPreferencesSyncHandler(w, req)

	body := w.Body.String()
	if strings.Contains(body, "cookie_consent") || strings.Contains(body, "ccpa_opt_out") || strings.Contains(body, "ipgaze_build") || strings.Contains(body, "owner_token") {
		t.Errorf("export body leaked non-exportable cookie name: %q", body)
	}
	if !strings.Contains(body, "theme=dark") || !strings.Contains(body, "lang=de") {
		t.Errorf("export body = %q, want it to contain theme=dark and lang=de", body)
	}
}

func TestAPIV1ServerPreferencesSyncHandler_ExportsWidgetPreference(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync", nil)
	req.AddCookie(&http.Cookie{Name: lookupWidgetPreferenceCookie, Value: "city"})
	w := httptest.NewRecorder()

	h.APIV1ServerPreferencesSyncHandler(w, req)

	var body struct {
		Data PreferencesExportResponse `json:"data"`
	}
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Data.Prefs["widget"] != "city" || !strings.Contains(body.Data.URL, "ipgaze_pref_widget=city") {
		t.Errorf("export = %#v, want widget=city in prefs and URL", body.Data)
	}
}

func TestServerPreferencesImportHandler_ValidValues_SetsCookiesAndRedirects(t *testing.T) {
	h := newTestPagesHandler()
	h.ValidateTheme = testValidateTheme
	req := httptest.NewRequest(http.MethodGet, "/server/preferences/sync/import?theme=light&lang=fr", nil)
	req.Header.Set("Referer", "/server/preferences")
	req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true}`)})
	w := httptest.NewRecorder()

	h.ServerPreferencesSyncImportHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusSeeOther {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusSeeOther)
	}
	if loc := res.Header.Get("Location"); loc != "/" {
		t.Errorf("Location = %q, want fallback %q for preferences route", loc, "/")
	}
	var gotTheme, gotLang string
	for _, c := range res.Cookies() {
		switch c.Name {
		case "theme":
			gotTheme = c.Value
		case "lang":
			gotLang = c.Value
		}
	}
	if gotTheme != "light" {
		t.Errorf("theme cookie = %q, want %q", gotTheme, "light")
	}
	if gotLang != "fr" {
		t.Errorf("lang cookie = %q, want %q", gotLang, "fr")
	}
}

func TestServerPreferencesImportHandler_InvalidValues_DroppedNotDefaulted(t *testing.T) {
	h := newTestPagesHandler()
	h.ValidateTheme = testValidateTheme
	req := httptest.NewRequest(http.MethodGet, "/server/preferences/sync/import?theme=not-a-theme&lang=not-a-lang", nil)
	w := httptest.NewRecorder()

	h.ServerPreferencesSyncImportHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusSeeOther {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusSeeOther)
	}
	for _, c := range res.Cookies() {
		if c.Name == "theme" || c.Name == "lang" {
			t.Errorf("cookie %q was set to %q, want no cookie for an invalid/malformed value", c.Name, c.Value)
		}
	}
}

func TestServerPreferencesImportHandler_ViaShortCode(t *testing.T) {
	i18n.SetLanguageConfig("en", i18n.SupportedLocales)
	t.Cleanup(func() { i18n.SetLanguageConfig("en", i18n.DefaultLocales()) })
	h := newTestPagesHandler()
	h.ValidateTheme = testValidateTheme
	code := base64.RawURLEncoding.EncodeToString([]byte("theme=light&lang=ja"))
	req := httptest.NewRequest(http.MethodGet, "/server/preferences/sync/import?code="+code, nil)
	req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true}`)})
	w := httptest.NewRecorder()

	h.ServerPreferencesSyncImportHandler(w, req)

	var gotTheme, gotLang string
	for _, c := range w.Result().Cookies() {
		switch c.Name {
		case "theme":
			gotTheme = c.Value
		case "lang":
			gotLang = c.Value
		}
	}
	if gotTheme != "light" || gotLang != "ja" {
		t.Errorf("theme=%q lang=%q, want theme=light lang=ja (decoded from short code)", gotTheme, gotLang)
	}
}

func TestServerPreferencesImportHandler_PaddedCodeAndDirectValuesWin(t *testing.T) {
	h := newTestPagesHandler()
	code := base64.URLEncoding.EncodeToString([]byte("theme=light&ipgaze_pref_widget=city"))
	req := httptest.NewRequest(http.MethodGet, "/server/preferences/sync/import?code="+url.QueryEscape(code)+"&theme=dark&ipgaze_pref_widget=asn", nil)
	req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true}`)})
	w := httptest.NewRecorder()

	h.ServerPreferencesSyncImportHandler(w, req)

	got := map[string]string{}
	for _, cookie := range w.Result().Cookies() {
		got[cookie.Name] = cookie.Value
	}
	if got["theme"] != "dark" || got[lookupWidgetPreferenceCookie] != "asn" {
		t.Errorf("imported cookies = %#v, want direct theme/widget values", got)
	}
}

func TestServerPreferencesImportHandler_AppliesWidgetPreference(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodGet, "/server/preferences/sync/import?ipgaze_pref_widget=asn", nil)
	req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true}`)})
	w := httptest.NewRecorder()

	h.ServerPreferencesSyncImportHandler(w, req)

	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == lookupWidgetPreferenceCookie {
			if cookie.Value != "asn" {
				t.Fatalf("widget preference cookie = %q, want asn", cookie.Value)
			}
			return
		}
	}
	t.Fatal("widget preference cookie missing")
}

func TestServerPreferencesImportHandler_MalformedCode_NoCookiesSet(t *testing.T) {
	h := newTestPagesHandler()
	h.ValidateTheme = testValidateTheme
	req := httptest.NewRequest(http.MethodGet, "/server/preferences/sync/import?code=%%%not-base64%%%", nil)
	w := httptest.NewRecorder()

	h.ServerPreferencesSyncImportHandler(w, req)

	if len(w.Result().Cookies()) != 0 {
		t.Errorf("cookies = %v, want none for a malformed code", w.Result().Cookies())
	}
}

func TestAPIV1ServerPreferencesSyncImportHandler_ReturnsAppliedValues(t *testing.T) {
	i18n.SetLanguageConfig("en", i18n.SupportedLocales)
	t.Cleanup(func() { i18n.SetLanguageConfig("en", i18n.DefaultLocales()) })
	h := newTestPagesHandler()
	h.ValidateTheme = testValidateTheme
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import?theme=auto&lang=zh", nil)
	req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true}`)})
	w := httptest.NewRecorder()

	h.APIV1ServerPreferencesSyncImportHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
	}
	var resp struct {
		OK   bool                      `json:"ok"`
		Data PreferencesImportResponse `json:"data"`
	}
	if err := json.NewDecoder(res.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Data.Theme != "auto" || resp.Data.Lang != "zh" {
		t.Errorf("Theme=%q Lang=%q, want auto/zh", resp.Data.Theme, resp.Data.Lang)
	}
}

func TestAPIV1ServerPreferencesSyncImportHandler_AppliesWidgetAndIgnoresConsent(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import?ipgaze_pref_widget=port&cookie_consent=accepted", nil)
	req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true}`)})
	w := httptest.NewRecorder()

	h.APIV1ServerPreferencesSyncImportHandler(w, req)

	var response struct {
		Data PreferencesImportResponse `json:"data"`
	}
	if err := json.NewDecoder(w.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	if response.Data.Prefs["widget"] != "port" || !containsPreference(response.Data.Applied, lookupWidgetPreferenceCookie) {
		t.Errorf("import response = %#v, want widget=port applied", response.Data)
	}
	if !containsPreference(response.Data.Ignored, "cookie_consent") {
		t.Errorf("ignored = %#v, want cookie_consent", response.Data.Ignored)
	}
}

func TestAPIV1ServerPreferencesSyncImportHandler_ConsentRequiredReturnsEffectiveState(t *testing.T) {
	h := newTestPagesHandler()
	h.ValidateTheme = testValidateTheme
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import?theme=auto&lang=zh&ipgaze_pref_widget=port", nil)
	req.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	req.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	req.AddCookie(&http.Cookie{Name: lookupWidgetPreferenceCookie, Value: "asn"})
	w := httptest.NewRecorder()

	h.APIV1ServerPreferencesSyncImportHandler(w, req)

	var response struct {
		Data PreferencesImportResponse `json:"data"`
	}
	if err := json.NewDecoder(w.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || !response.Data.ConsentRequired {
		t.Fatalf("response=%d %#v, want successful consent-required response", w.Code, response.Data)
	}
	if response.Data.Theme != "light" || response.Data.Lang != "fr" || response.Data.Prefs["widget"] != "asn" {
		t.Errorf("effective state = theme %q lang %q prefs %#v, want light/fr/widget=asn", response.Data.Theme, response.Data.Lang, response.Data.Prefs)
	}
	if len(response.Data.Applied) != 0 {
		t.Errorf("applied = %#v, want no values applied without consent", response.Data.Applied)
	}
	for _, key := range []string{"theme", "lang", lookupWidgetPreferenceCookie} {
		if !containsPreference(response.Data.Ignored, key) {
			t.Errorf("ignored = %#v, want %q", response.Data.Ignored, key)
		}
	}
	if len(w.Result().Cookies()) != 0 {
		t.Errorf("cookies = %#v, want no writes without consent", w.Result().Cookies())
	}
}

func TestPreferencesWritesRequireExistingPreferenceConsent(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", strings.NewReader(`{"theme":"light","lang":"fr","prefs":{"widget":"city"}}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.APIV1ServerPreferencesUpdateHandler(w, req)
	var response struct {
		Data PreferencesResponse `json:"data"`
	}
	if err := json.NewDecoder(w.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || !response.Data.ConsentRequired || len(response.Data.Applied) != 0 || len(w.Result().Cookies()) != 0 {
		t.Fatalf("response=%d %#v cookies=%#v, want no writes and consent_required", w.Code, response.Data, w.Result().Cookies())
	}
	for _, key := range []string{"theme", "lang", lookupWidgetPreferenceCookie} {
		if !containsPreference(response.Data.Ignored, key) {
			t.Errorf("ignored=%#v, want %q", response.Data.Ignored, key)
		}
	}
}

func TestAPIV1ServerPreferencesSyncImportHandler_UnvalidatedTheme_NoRedirect(t *testing.T) {
	h := newTestPagesHandler()
	h.ValidateTheme = testValidateTheme
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import?theme=bogus", nil)
	w := httptest.NewRecorder()

	h.APIV1ServerPreferencesSyncImportHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d (API path never redirects)", res.StatusCode, http.StatusOK)
	}
	if len(res.Cookies()) != 0 {
		t.Errorf("cookies = %v, want none for an invalid theme", res.Cookies())
	}
}

// TestResolveRobotsDirective covers the per-route robots meta value
// (AI.md PART 16 "Robots Directive"): explicitly public routes are
// indexable, everything else fails closed.
func TestResolveRobotsDirective(t *testing.T) {
	tests := map[string]string{
		"/":                          "index,follow",
		"/server/about":              "index,follow",
		"/server/about/":             "index,follow",
		"/server/help":               "index,follow",
		"/server/dpo":                "index,follow",
		"/server/security":           "index,follow",
		"/server/security/policy":    "index,follow",
		"/server/security/thanks":    "index,follow",
		"/server/security/report/id": "noindex,nofollow",
		"/server/healthz":            "noindex,nofollow",
		"/server/preferences":        "noindex,nofollow",
		"/api/v1/server/about":       "noindex,nofollow",
		"/debug/pprof":               "noindex,nofollow",
		"/8.8.8.8":                   "noindex,nofollow",
		"/server/preferences/sync":   "noindex,nofollow",
	}
	for path, want := range tests {
		if got := ResolveRobotsDirective(path); got != want {
			t.Errorf("ResolveRobotsDirective(%q) = %q, want %q", path, got, want)
		}
	}
}

// TestNextTheme covers the dark -> light -> auto -> dark cycle the theme
// toggle renders as its POST target (AI.md PART 16 "Theme Cycle Logic").
func TestNextTheme(t *testing.T) {
	tests := map[string]string{
		"dark":  "light",
		"light": "auto",
		"auto":  "dark",
		"":      "dark",
		"bogus": "dark",
	}
	for in, want := range tests {
		if got := NextTheme(in); got != want {
			t.Errorf("NextTheme(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRenderNegotiated_OurCLIGetsJSON(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	req.Header.Set("User-Agent", "ipgaze-cli/1.2.3")
	w := httptest.NewRecorder()

	h.ServerAboutHandler(w, req)

	res := w.Result()
	if ct := res.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/json")
	}
	var body APIResponse
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	data, ok := body.Data.(map[string]interface{})
	if !body.OK || !ok || data["name"] != "IPGaze" {
		t.Errorf("response = %#v, want IPGaze success envelope", body)
	}
}

func TestRenderNegotiated_HTTPToolGetsPlainText(t *testing.T) {
	h := NewPagesHandler("1.0.0", "2024-01-01", netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""), func(w http.ResponseWriter, _ *http.Request, page string, data interface{}) error {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		//nolint:errcheck
		w.Write([]byte("<html><body><h1>" + page + "</h1></body></html>"))
		return nil
	})
	req := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	req.Header.Set("User-Agent", "curl/8.5.0")
	w := httptest.NewRecorder()

	h.ServerAboutHandler(w, req)

	res := w.Result()
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type = %q, want text/plain", ct)
	}
	body := w.Body.String()
	if strings.Contains(body, "<h1>") {
		t.Errorf("body still contains HTML markup: %q", body)
	}
	// HTML2TextConverter renders an <h1> as an uppercase banner heading, so
	// match case-insensitively rather than on the raw template name.
	if !strings.Contains(strings.ToLower(body), "about.tmpl") {
		t.Errorf("body lost its content: %q", body)
	}
}

func TestRenderNegotiated_TextBrowserGetsHTML(t *testing.T) {
	h := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	req.Header.Set("User-Agent", "Lynx/2.9.0dev.10 libwww-FM/2.14")
	w := httptest.NewRecorder()

	h.ServerAboutHandler(w, req)

	res := w.Result()
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	if !strings.Contains(w.Body.String(), "about.tmpl") {
		t.Errorf("body does not reference about.tmpl: %q", w.Body.String())
	}
}

func TestRelevelOperatorHeadings(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{name: "markdown begins at h2", body: "<h2>About</h2><h4>Details</h4>", want: []string{"<h3>About</h3>", "<h4>Details</h4>"}},
		{name: "html headings are normalized", body: "<h1>About</h1><h4>Details</h4><h2>More</h2>", want: []string{"<h3>About</h3>", "<h4>Details</h4>", "<h4>More</h4>"}},
		{name: "no headings", body: "<p>About</p>", want: []string{"<p>About</p>"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := relevelOperatorHeadings(test.body)
			for _, expected := range test.want {
				if !strings.Contains(got, expected) {
					t.Errorf("relevelOperatorHeadings() = %q, want %q", got, expected)
				}
			}
			if strings.Contains(got, "<h1>") || strings.Contains(got, "<h2>") {
				t.Errorf("heading levels were not re-leveled: %q", got)
			}
		})
	}
}

func TestRenderOperatorContentSanitizesAndKeepsPrivacyExtensionSafe(t *testing.T) {
	source := `<h1>Policy</h1><script>alert(1)</script><p onclick="run()">Read safely.</p><a href="/server/contact?type=privacy">Contact</a><a href="javascript:run()">unsafe link</a>`
	got, err := renderOperatorContent("privacy", source, "html")
	if err != nil {
		t.Fatalf("renderOperatorContent() error = %v", err)
	}
	for _, want := range []string{"<h3>Policy</h3>", "<p>Read safely.</p>", "Contact", "unsafe link"} {
		if !strings.Contains(got, want) {
			t.Errorf("rendered operator content %q does not contain %q", got, want)
		}
	}
	for _, unsafe := range []string{"<script", "alert(1)", "onclick=", `href="/server/contact`, "javascript:"} {
		if strings.Contains(got, unsafe) {
			t.Errorf("rendered operator content contains unsafe fragment %q: %s", unsafe, got)
		}
	}
}

func TestStripOverlayExternalLinks(t *testing.T) {
	source := `<p><a href="https://example.org/policy">Policy</a> <a href="/privacy">Privacy</a> <a href="https://other.onion/about">Onion</a> <a href="http://site.b32.i2p/about">I2P</a> <a href="mailto:privacy@example.org">Email</a></p>`
	got := stripOverlayExternalLinks(source, "abc123.onion")
	for _, want := range []string{"Policy", `<a href="/privacy">Privacy</a>`, `<a href="https://other.onion/about">Onion</a>`, "I2P", "Email"} {
		if !strings.Contains(got, want) {
			t.Errorf("stripOverlayExternalLinks() = %q, want %q", got, want)
		}
	}
	for _, forbidden := range []string{"example.org", "site.b32.i2p", "mailto:"} {
		if strings.Contains(got, forbidden) {
			t.Errorf("stripOverlayExternalLinks() retained external target %q: %s", forbidden, got)
		}
	}
}
