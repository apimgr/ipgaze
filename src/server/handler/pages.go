// Package handler contains HTTP handlers organized by domain
// Per AI.md: handler/ for HTTP request handlers, route handlers, request/response logic
package handler

import (
	"bytes"
	"context"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/apimgr/ipgaze/src/common/httpretry"
	"github.com/apimgr/ipgaze/src/common/httputil"
	i18n "github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/privacysignal"
	"github.com/apimgr/ipgaze/src/common/urlutil"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/config"
	dbstore "github.com/apimgr/ipgaze/src/db"
	"github.com/apimgr/ipgaze/src/email"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/apimgr/ipgaze/src/notify"
	"github.com/apimgr/ipgaze/src/pgp"
	"github.com/apimgr/ipgaze/src/security"
	"github.com/apimgr/ipgaze/src/tor"
	"github.com/microcosm-cc/bluemonday"
	"github.com/yuin/goldmark"
	xhtml "golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// =============================================================================
// PUBLIC /server/* ROUTES (per AI.md PART 16 - Standard Pages)
// Content sourced from IDEA.md per spec - NO generic placeholders
// =============================================================================

// PagesHandler handles all /server/* public page routes.
type PagesHandler struct {
	Version              string
	BuildDate            string
	dispatchNotification func(notify.DispatchTargets, notify.Event)
	Trust                *netutil.TrustResolver
	// Render is the shared page renderer — clones layout+partials and executes the named template.
	Render func(w http.ResponseWriter, r *http.Request, page string, data interface{}) error
	// WebUI exposes announcement configuration for template rendering.
	WebUI *config.WebUIConfig
	// Privacy exposes consent configuration for the cookie consent banner.
	Privacy *config.PrivacyConfig
	// TorStatus reports Tor availability/running state for the footer onion
	// row (AI.md "Footer Customization"); nil means Tor not configured.
	TorStatus TorStatusProvider
	// I2PStatus reports I2P availability/running state for the footer eepsite
	// row (AI.md PART 31.2); nil means I2P not enabled (opt-in).
	I2PStatus I2PStatusProvider
	// Config is the live application config, used to resolve contact roles
	// (email + webhooks) per AI.md PART 12 on every dispatch. Re-read fresh
	// each request rather than cached, so a live config edit takes effect
	// immediately.
	Config *config.AppConfig
	// EmailMgr sends contact-form email once SMTP is configured; nil means
	// email delivery is disabled (webhook dispatch still applies).
	EmailMgr *email.EmailManager
	// DetectTheme resolves the active theme for a request. Injected by the
	// server package at construction time (src/server/theme.go) so this
	// package and src/server/http.go share one theme-detection
	// implementation without an import cycle (server already imports
	// handler; handler cannot import server back). Falls back to a local
	// default when unset (e.g. in tests that construct PagesHandler
	// directly without going through server.Server).
	DetectTheme func(*http.Request) string
	// ValidateTheme normalizes/validates a candidate theme value, returning
	// it unchanged when it is one of the recognized themes ("light", "dark",
	// "auto") or a safe default otherwise. Injected by the server package at
	// construction time (src/server/theme.go), same import-cycle rationale
	// as DetectTheme. Used by the preferences import endpoint to validate
	// the untrusted "theme" query parameter before writing the cookie.
	ValidateTheme func(string) string
	// RouteMatch checks whether a method/path pair resolves through the active router.
	RouteMatch func(method, path string) bool
	// CSRFToken resolves the CSRF token to embed in server-rendered forms.
	// Injected by the server package at construction time
	// (server.GetCSRFToken, src/server/middleware_csrf.go) so this package
	// can read the context value CSRFMiddleware sets for a request whose
	// csrf_token cookie was only just minted on THIS response (the request
	// itself never carried it) — same import-cycle rationale as DetectTheme.
	// Falls back to the request cookie when unset (e.g. tests constructing
	// PagesHandler directly).
	CSRFToken              func(*http.Request) string
	MCPTools               func(*http.Request) []MCPToolDescription
	MCPHelpTools           func() []MCPToolDescription
	PGPKeyAvailable        func() bool
	PGPFingerprint         func() string
	DB                     *dbstore.Store
	PGPPublicKeyPath       string
	SecurityLogger         func(message, ip string)
	SecurityAuditLogger    func(r *http.Request, event, severity, result string, details map[string]any)
	TokenAuditLogger       func(r *http.Request, event, source, ownerID, tokenPrefix string)
	TokenLookupInvalidator func(tokenHash string)
	ConsentAuditLogger     func(r *http.Request, actorType, actorID, actorIP string, details map[string]any)
	TokenOwnerRevokeLogger func(r *http.Request, source, ownerID, tokenPrefix string, tokens, resources int64)
	TokenRestoreFailed     func(r *http.Request)
	TokenRejected          func(r *http.Request, token string)
	ValidateBearerToken    func(string) bool
	ValidateOperatorToken  func(string) bool
	CommitID               string
}

// MCPToolDescription is the public name and description of a registered MCP tool.
type MCPToolDescription struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Summary     string `json:"-"`
}

// MCPHelpResponse is the information required to connect an MCP client.
type MCPHelpResponse struct {
	Enabled bool     `json:"enabled"`
	URL     string   `json:"url"`
	Aliases []string `json:"aliases"`
	Auth    struct {
		Scheme string `json:"scheme"`
	} `json:"auth"`
	Tools   []MCPToolDescription `json:"tools"`
	Project string               `json:"project"`
}

// NewPagesHandler creates a new PagesHandler with the provided renderer and trust resolver.
func NewPagesHandler(version, buildDate string, trust *netutil.TrustResolver, render func(http.ResponseWriter, *http.Request, string, interface{}) error) *PagesHandler {
	return &PagesHandler{
		Version:   version,
		BuildDate: buildDate,
		Trust:     trust,
		Render:    render,
	}
}

func (h *PagesHandler) resolveContactRole(r *http.Request, role string) config.ResolvedContact {
	if h.Config == nil {
		return config.ResolvedContact{}
	}
	return config.ResolveContactRoleForFQDN(h.Config, role, RequestFQDN(r, h.Trust))
}

func (h *PagesHandler) publicSecurityContact(r *http.Request) string {
	if h.Config == nil {
		return ""
	}
	return config.ResolvePublicSecurityContact(h.Config, RequestFQDN(r, h.Trust))
}

func RequestFQDN(r *http.Request, trust *netutil.TrustResolver) string {
	appURL, err := url.Parse(netutil.BuildURL(r, trust, ""))
	if err != nil || appURL == nil {
		return ""
	}
	return appURL.Hostname()
}

// PageData is the template context for simple public pages.
type PageData struct {
	Lang string
	// PrivacySignalNotice is populated for a request carrying an honored GPC
	// or DNT signal so the privacy and preferences pages can disclose it.
	PrivacySignalNotice  string
	APIVersion           string
	LanguageName         string
	Dir                  string
	RequestPath          string
	BaseURLPath          string
	MapAllowed           bool
	MapTileURL           string
	MapAttribution       string
	MapAttributionURL    string
	PageClass            string
	ToastPosition        string
	ToastDuration        int
	ToastWarningDuration int
	Theme                string
	AssetStamp           string
	SwaggerSpecURL       string
	SwaggerOperations    []DocumentedOperation
	GraphQLEndpoint      string
	DefaultWidget        string
	CanonicalURL         string
	// Robots is the per-route <meta name="robots"> directive computed by
	// ResolveRobotsDirective (AI.md PART 16 "Robots Directive"). Never
	// hardcoded in a template: every route that is not explicitly public
	// fails closed to "noindex,nofollow".
	Robots    string
	CSRFToken string
	// Announcements holds active operator announcements for the site banner per AI.md PART 16.
	Announcements []config.AnnouncementMessage
	// ShowConsentBanner is true when the user has not yet acknowledged the cookie consent.
	ShowConsentBanner  bool
	ReserveBannerSpace bool
	ConsentRequired    bool
	// ConsentMessage is the consent banner message text.
	ConsentMessage string
	// ConsentPolicyURL is the link shown in the consent banner.
	ConsentPolicyURL string
	// ConsentPolicyText is the link text shown in the consent banner.
	ConsentPolicyText string
	// ConsentDeclineText is the decline button label.
	ConsentDeclineText string
	// ConsentAcceptText is the accept button label.
	ConsentAcceptText string
	// ConsentPreferencesText is the preferences control label.
	ConsentPreferencesText string
	// CurrentYear is the current year for the footer copyright/build stamp row.
	CurrentYear int
	// About contains project-specific application identity, version and links.
	About AboutResponse
	// ProjectName is the display application name from branding config
	// (AI.md PART 16 project.name); used in nav/footer/titles instead of a
	// hardcoded literal. Falls back to the app default when unset.
	ProjectName     string
	Tagline         string
	TitleSeparator  string
	BrandingLogoURL string
	// ResourceLabelPlural comes from IDEA.md ## Project variables (default: items).
	ResourceLabelPlural string
	ContainerWidthClass string
	// Host is the request host, used to build the curl/API example commands
	// shown on help.tmpl (mirrors the Host field DefaultHandler already sets
	// from r.Host for index.tmpl). Was previously missing from this struct
	// entirely, so help.tmpl's {{.Host}} lookups failed template execution
	// mid-render (partial output already streamed to the client, followed by
	// a raw "Internal Server Error" append from the handler's error path).
	Host string
	// BaseURL is the request-aware origin used by copyable help examples.
	BaseURL string
	// OverlayRequest is true for a request served on its Tor or I2P address.
	OverlayRequest           bool
	PGPKeyAvailable          bool
	SecurityReportMode       bool
	SecurityID               string
	SecurityReportSubmitted  bool
	SecurityReportTrackingID string
	SecurityReportMessage    string
	CaptchaQuestion          string
	CaptchaToken             string
	ContactFormToken         string
	ContactForm              ContactRequest
	ContactTypes             []string
	ContactChooser           bool
	ContactReview            bool
	ContactReviewToken       string
	ContactReviewAfter       int
	ContactReviewMessage     string
	ContactSubmitted         bool
	CaptchaProvider          string
	CaptchaSiteKey           string
	ContactError             string
	// Version is the running application version (footer branding row).
	Version string
	// BuildDate is the compile-time build timestamp (footer "Last update" row).
	BuildDate string
	// RepoURL is the upstream repository link (footer branding row).
	RepoURL string
	// DocsURL is the canonical documentation host or repository documentation path.
	DocsURL string
	// TorEnabled is true when a Tor binary/manager is configured.
	TorEnabled bool
	// TorRunning is true when the Tor hidden service is currently running.
	TorRunning bool
	// OnionAddress is the .onion hostname, populated only when Tor is enabled and running.
	OnionAddress string
	// I2PEnabled is true when I2P is enabled and a provider is available (AI.md PART 31.2).
	I2PEnabled bool
	// I2PRunning is true when the I2P eepsite is currently running.
	I2PRunning bool
	// I2PAddress is the .b32.i2p hostname, populated only when I2P is enabled and running.
	I2PAddress string
	// ContactEmail is the resolved "general" contact role address (AI.md
	// PART 12); empty means no contact email is configured or reachable
	// (admin has none set either).
	ContactEmail string
	// SecurityEmail is the resolved "security" contact role address,
	// surfaced as the secondary/CC channel next to GitHub private
	// vulnerability reporting (AI.md PART 12).
	SecurityEmail string
	// AbuseEmail is server.contact.abuse.email, falling back only to
	// server.contact.general.email — never to admin (AI.md PART 16
	// "/server/contact" Abuse Reports section explicitly forbids ever
	// rendering server.contact.admin.email on this page, so this field is
	// resolved directly here rather than via ResolveContactRole("abuse"),
	// whose fallback chain also includes admin). Empty when neither is set.
	AbuseEmail string
	// OperatorContentFunc resolves sanitized operator content for this request.
	OperatorContentFunc func(string) template.HTML
	// Privacy is a pass-through of the live privacy config, so privacy.tmpl
	// can read .Privacy.Data/.Privacy.Cookies/.Privacy.Content/etc. and call
	// its Get*/Is* methods directly (AI.md PART 16 "/server/privacy").
	Privacy *config.PrivacyConfig
	// Tracking is a pass-through of the live analytics config, so
	// privacy.tmpl's "Analytics Cookies" section can name the configured
	// provider (AI.md PART 16 "/server/privacy").
	Tracking config.TrackingConfig
	// AnalyticsEnabled is true only when analytics is configured, consent allows
	// it, the request is not CCPA-opted-out, and CSP permits its script source.
	AnalyticsEnabled bool
	// AnalyticsNoScript is true when the consented Simple Analytics fallback
	// pixel is permitted by the effective img-src policy.
	AnalyticsNoScript bool
	// AnalyticsScriptURL is passed to the same-origin loader as data only; the
	// loader requests it after the server has checked consent and CSP policy.
	AnalyticsScriptURL string
	// CCPAOptedOut is true when the visitor has previously opted out of data
	// sales via the ccpa_opt_out cookie (AI.md PART 16 "/server/privacy").
	CCPAOptedOut bool
	// Code is the HTTP status code being rendered, populated only on the
	// themed error page (AI.md PART 16 "Error Pages (MUST Match Theme)");
	// zero on every other page.
	Code int
	// Title is the short status label shown next to Code on the error page
	// (e.g. "Not Found"), populated only on the themed error page.
	Title string
	// Message is the human-readable error message shown on the error page,
	// populated only on the themed error page.
	Message string
	// RequestID is the per-request correlation id shown on the error page
	// when available, populated only on the themed error page.
	RequestID string
	// Description is the resolved meta description: the operator's branding
	// description, falling back to the tagline, then the translated app
	// description (AI.md PART 24 "Where Branding Is Used").
	Description string
	// Keywords is the comma-joined server.seo.keywords list; empty when the
	// operator configured none, in which case the tag is not rendered.
	Keywords string
	// Author is server.seo.author, rendered as <meta name="author">.
	Author string
	// OGImage is the OpenGraph/Twitter card image URL (server.seo.og_image).
	OGImage string
	// TwitterHandle is the @handle credited on Twitter cards.
	TwitterHandle string
	// VerificationTags maps a <meta name="..."> attribute to its already
	// validated verification code. Built by ValidVerificationCodes, so an
	// invalid or over-length code never reaches the template (AI.md PART 24
	// "NEVER render").
	VerificationTags map[string]string
	// CustomVerificationTags holds the operator's extra verification tags,
	// already validated by ValidCustomTags.
	CustomVerificationTags []config.SEOCustomVerificationTag
}

func privacySignalNotice(r *http.Request) string {
	switch privacysignal.FromRequest(r) {
	case privacysignal.GPC:
		return i18n.T(r.Context(), "privacy.signal_gpc_received")
	case privacysignal.DNT:
		return i18n.T(r.Context(), "privacy.signal_dnt_received")
	default:
		return ""
	}
}

// publicIndexableRoutes is the explicit allowlist of routes that may carry
// "index,follow" per AI.md PART 16 "Robots Directive": the homepage plus the
// informational/documentation pages. Everything else — API paths, health,
// debug, preferences, and any future admin/auth page — falls through to the
// fail-closed default. Adding a route here is a deliberate SEO decision.
var publicIndexableRoutes = map[string]bool{
	"/":                       true,
	"/server/about":           true,
	"/server/help":            true,
	"/server/privacy":         true,
	"/server/terms":           true,
	"/server/dpo":             true,
	"/server/security":        true,
	"/server/security/policy": true,
	"/server/security/thanks": true,
}

// ResolveRobotsDirective returns the <meta name="robots"> value for a request
// path per AI.md PART 16 "Robots Directive". Public pages get "index,follow";
// every other route — including anything under /api, /debug, /server/healthz,
// and /server/preferences — fails closed to "noindex,nofollow".
func ResolveRobotsDirective(path string) string {
	// Trailing slashes are normalized away so "/server/about/" resolves the
	// same as "/server/about"; the bare root path is preserved.
	normalized := path
	if len(normalized) > 1 {
		normalized = strings.TrimRight(normalized, "/")
		if normalized == "" {
			normalized = "/"
		}
	}
	if publicIndexableRoutes[normalized] {
		return "index,follow"
	}
	return "noindex,nofollow"
}

// getCSRFToken reads the project-scoped CSRF token from the request cookie.
// The CSRF middleware always sets the cookie on GET/HEAD/OPTIONS responses,
// so it is available for templates that render forms.
func getCSRFToken(r *http.Request) string {
	c, err := r.Cookie(CSRFCookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

// dismissedAnnouncements parses the dismissed_announcements cookie into a slice of IDs.
func dismissedAnnouncements(r *http.Request) []string {
	c, err := r.Cookie("dismissed_announcements")
	if err != nil || c.Value == "" {
		return nil
	}
	var ids []string
	for _, id := range strings.Split(c.Value, ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

// hasConsentCookie returns true when the user has already responded to the cookie consent banner.
func hasConsentCookie(r *http.Request) bool {
	c, err := r.Cookie("cookie_consent")
	return err == nil && c.Value != ""
}

// hasCCPAOptOutCookie returns true when the visitor has opted out of data
// sales via the ccpa_opt_out cookie (AI.md PART 16 "/server/privacy" CCPA
// opt-out section).
func hasCCPAOptOutCookie(r *http.Request) bool {
	c, err := r.Cookie("ccpa_opt_out")
	return err == nil && c.Value == "true"
}

// formatUserTimestamp formats build timestamps with the user-facing format in AI.md PART 16.
func formatUserTimestamp(r *http.Request, value, lang string) string {
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return i18n.FormatTime(r, parsed, lang)
		}
	}
	return value
}

// NewPageData builds a PageData for the current request.
// Canonical URL is built via netutil.BuildURL which gates proxy headers on peer trust.
// Active announcements and consent banner visibility are computed from config + cookies.
// CSRFToken is read from the request context (set by CSRFMiddleware) or from the cookie.
func (h *PagesHandler) NewPageData(r *http.Request) PageData {
	lang := i18n.DetectLocale(r)
	dir := string(i18n.LocaleDirection(lang))
	canonicalURL := netutil.BuildURL(r, h.Trust, r.URL.Path)
	theme := "dark"
	if privacysignal.OptedOut(r) {
		theme = "dark"
	} else if h.DetectTheme != nil {
		theme = h.DetectTheme(r)
	} else if tc, err := r.Cookie("theme"); err == nil {
		switch tc.Value {
		case "light", "auto":
			theme = tc.Value
		}
	}
	csrfToken := getCSRFToken(r)
	if h.CSRFToken != nil {
		csrfToken = h.CSRFToken(r)
	}
	data := PageData{
		Lang:                 lang,
		PrivacySignalNotice:  privacySignalNotice(r),
		APIVersion:           h.apiVersion(),
		LanguageName:         nativeLanguageName(lang),
		Dir:                  dir,
		RequestPath:          r.URL.Path,
		BaseURLPath:          netutil.BaseURLPath(r, h.Trust),
		OverlayRequest:       netutil.IsTorRequest(r, h.Trust) || netutil.IsI2PRequest(r, h.Trust),
		MapAllowed:           h.mapAllowed(r),
		ConsentRequired:      normalizeTextInput(r.URL.Query().Get("consent_required")) == "1",
		PageClass:            pageCSSClass(r.URL.Path),
		ToastPosition:        "top-right",
		ToastDuration:        3,
		ToastWarningDuration: 5,
		Theme:                theme,
		DefaultWidget:        lookupWidgetPreference(r),
		CanonicalURL:         canonicalURL,
		Robots:               ResolveRobotsDirective(r.URL.Path),
		CSRFToken:            csrfToken,
		CurrentYear:          time.Now().Year(),
		Version:              h.Version,
		BuildDate:            formatUserTimestamp(r, h.BuildDate, lang),
		ProjectName:          "IPGaze",
		TitleSeparator:       " - ",
		BrandingLogoURL:      "/branding/logo",
		ResourceLabelPlural:  "items",
		ContainerWidthClass:  pageContainerWidthClass(r.URL.Path),
		RepoURL:              commonversion.RepositoryURL,
		DocsURL:              commonversion.DocsURL,
		Host:                 r.Host,
		BaseURL:              strings.TrimSuffix(netutil.BuildURL(r, h.Trust, ""), "/"),
	}
	if h.Config != nil {
		webui := h.Config.Notify.WebUI
		if webui.Position != "" {
			data.ToastPosition = webui.Position
		}
		data.ToastDuration = webui.Duration
		data.ToastWarningDuration = webui.WarningDuration
	}
	if h.PGPKeyAvailable != nil {
		data.PGPKeyAvailable = h.PGPKeyAvailable()
	}
	if h.Config != nil && h.Config.Server.Branding.Title != "" {
		data.ProjectName = h.Config.Server.Branding.Title
	}
	if h.WebUI != nil {
		data.Announcements = h.WebUI.Announcements.Active(dismissedAnnouncements(r))
	}
	if h.Privacy != nil {
		data.ShowConsentBanner = !hasConsentCookie(r)
		data.ConsentMessage = h.Privacy.GetConsentMessage()
		if data.ConsentMessage == "" {
			data.ConsentMessage = i18n.Translate(data.Lang, "privacy.consent.message")
		}
		data.ConsentPolicyURL = h.Privacy.Consent.PolicyURL
		data.ConsentPolicyText = h.Privacy.Consent.PolicyText
		if data.ConsentPolicyText == "" {
			data.ConsentPolicyText = i18n.Translate(data.Lang, "privacy.consent.policy_label")
		}
		data.ConsentDeclineText = h.Privacy.Consent.ButtonsDecline
		if data.ConsentDeclineText == "" {
			data.ConsentDeclineText = i18n.Translate(data.Lang, "privacy.consent.decline")
		}
		data.ConsentAcceptText = h.Privacy.Consent.ButtonsAccept
		if data.ConsentAcceptText == "" {
			data.ConsentAcceptText = i18n.Translate(data.Lang, "privacy.consent.accept")
		}
		data.ConsentPreferencesText = h.Privacy.Consent.PreferencesText
		if data.ConsentPreferencesText == "" {
			data.ConsentPreferencesText = i18n.Translate(data.Lang, "privacy.consent.preferences")
		}
		data.Privacy = h.Privacy
	}
	data.CCPAOptedOut = hasCCPAOptOutCookie(r)
	if privacysignal.FromRequest(r) == privacysignal.GPC {
		data.CCPAOptedOut = true
	}
	if h.Config != nil {
		data.Tracking = h.Config.Tracking
		data.AnalyticsEnabled, data.AnalyticsScriptURL = h.analyticsTracking(r)
		data.AnalyticsNoScript = data.AnalyticsEnabled && h.analyticsNoScriptAllowed(r)
		data.CaptchaProvider = h.contactCaptchaProvider(r)
		if data.CaptchaProvider != "simple" {
			data.CaptchaSiteKey = h.Config.Server.Pages.Contact.CaptchaSiteKey
		}
		// SEO metadata (AI.md PART 24 "SEO Meta Tags (Generated)"). The
		// description falls back branding.description -> branding.tagline so a
		// half-configured install still emits a meaningful og:description
		// rather than an empty attribute.
		defaultLanguage := h.Config.Server.I18n.DefaultLanguage
		data.Description = strings.TrimSpace(h.Config.Server.Branding.Description.ForLanguageWithFallback(lang, defaultLanguage))
		data.Tagline = strings.TrimSpace(h.Config.Server.Branding.Tagline.ForLanguageWithFallback(lang, defaultLanguage))
		if data.Description == "" {
			data.Description = data.Tagline
		}
		seo := h.Config.Server.SEO
		data.TitleSeparator = seo.TitleSeparator
		if data.TitleSeparator == "" {
			data.TitleSeparator = config.DefaultConfig().Server.SEO.TitleSeparator
		}
		data.Keywords = strings.Join(seo.Keywords, ", ")
		data.Author = seo.Author
		data.OGImage = seo.OGImage
		data.TwitterHandle = seo.TwitterHandle
		// Both accessors drop anything failing its documented format, so the
		// template never has to validate and can render what it is handed.
		data.VerificationTags = seo.Verification.ValidVerificationCodes()
		data.CustomVerificationTags = seo.Verification.ValidCustomTags()
	}
	if h.TorStatus != nil {
		data.TorEnabled = h.TorStatus.IsAvailable()
		data.TorRunning = h.TorStatus.IsRunning()
		if data.TorEnabled && data.TorRunning {
			// Read the hostname live from TorStatus (same source healthz uses),
			// not h.Trust.OnionAddress — that field is a one-time snapshot taken
			// in main.go via SetTrust() before the hidden service descriptor is
			// generated, so it stays empty for the process lifetime.
			data.OnionAddress = h.TorStatus.GetHostname()
		}
	}
	if h.I2PStatus != nil {
		data.I2PEnabled = h.I2PStatus.IsAvailable()
		data.I2PRunning = h.I2PStatus.IsRunning()
		if data.I2PEnabled && data.I2PRunning {
			data.I2PAddress = h.I2PStatus.GetHostname()
		}
	}
	data.ReserveBannerSpace = data.ShowConsentBanner && data.RequestPath != "/server/preferences" || len(data.Announcements) > 0
	if h.Config != nil {
		data.ContactEmail = h.resolveContactRole(r, "general").Email
		data.SecurityEmail = h.publicSecurityContact(r)
		abuse := h.Config.Server.Contact.Abuse.Email
		if abuse == "" {
			abuse = h.Config.Server.Contact.General.Email
		}
		data.AbuseEmail = abuse
	}
	operatorPage := data
	data.OperatorContentFunc = func(name string) template.HTML {
		return operatorHTML(requestWithOperatorPageData(r, operatorPage), name)
	}
	return data
}

// OperatorContent resolves one sanitized operator content fragment.
func (data PageData) OperatorContent(name string) template.HTML {
	if data.OperatorContentFunc == nil {
		return ""
	}
	return data.OperatorContentFunc(name)
}

func mapRequestAllowed(r *http.Request, trust *netutil.TrustResolver) bool {
	host := strings.ToLower(r.Host)
	if hostName, _, found := strings.Cut(host, ":"); found {
		host = hostName
	}
	return !netutil.IsTorRequest(r, trust) && !netutil.IsI2PRequest(r, trust) && !strings.HasSuffix(host, ".onion") && !strings.HasSuffix(host, ".i2p")
}

func (h *PagesHandler) mapAllowed(r *http.Request) bool {
	if h.Config == nil || !h.Config.ThirdParty.Maps.Enabled {
		return false
	}
	return mapRequestAllowed(r, h.Trust) || h.Config.ThirdParty.Maps.Proxy
}

func pageCSSClass(requestPath string) string {
	page := strings.Trim(requestPath, "/")
	page = strings.TrimPrefix(page, "server/")
	if page == "" {
		page = "home"
	}
	return "page-" + strings.ReplaceAll(page, "/", "-")
}

func pageContainerWidthClass(path string) string {
	if path == "/port" || strings.HasPrefix(path, "/port/") {
		return "container-xs"
	}
	if path == "/debug/components" {
		return ""
	}
	if path == "/healthz" || path == "/server/healthz" {
		return ""
	}
	switch path {
	case "/server/preferences", "/server/preferences/sync":
		return "container-md"
	case "/server/contact":
		return "container-md"
	case "/server/preferences/tokens":
		return ""
	case "/":
		return "container-lg"
	default:
		return "container-md"
	}
}

type operatorPageDataKey struct{}

var operatorContentWarnings sync.Map

func requestWithOperatorPageData(r *http.Request, page PageData) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), operatorPageDataKey{}, page))
}

func operatorHTML(r *http.Request, name string) template.HTML {
	source, format, ok := operatorSource(r, name)
	if !ok {
		return ""
	}
	content, err := renderOperatorContent(name, source, format)
	if err != nil {
		warnOperatorContentOnce("branding.content."+name+".body", "is invalid; built-in content will be used: "+err.Error())
		return ""
	}
	if strings.TrimSpace(content) == "" {
		warnOperatorContentOnce("branding.content."+name+".body", "has no renderable content; built-in content will be used")
		return ""
	}
	if page, ok := r.Context().Value(operatorPageDataKey{}).(PageData); ok && page.OverlayRequest {
		content = stripOverlayExternalLinks(content, page.Host)
	}
	return template.HTML(content)
}

func stripOverlayExternalLinks(source, requestHost string) string {
	context := &xhtml.Node{Type: xhtml.ElementNode, Data: "div", DataAtom: atom.Div}
	nodes, err := xhtml.ParseFragment(strings.NewReader(source), context)
	if err != nil {
		return source
	}
	requestURL, err := url.Parse("//" + requestHost)
	if err != nil {
		return source
	}
	requestOverlay := overlayHostname(requestURL.Hostname())
	if requestOverlay == "" {
		return source
	}
	var visit func(*xhtml.Node)
	visit = func(node *xhtml.Node) {
		for child := node.FirstChild; child != nil; {
			next := child.NextSibling
			if child.Type == xhtml.ElementNode && child.Data == "a" {
				for _, attribute := range child.Attr {
					if attribute.Key != "href" || overlayLinkAllowed(attribute.Val, requestURL.Hostname(), requestOverlay) {
						continue
					}
					for linkChild := child.FirstChild; linkChild != nil; {
						linkNext := linkChild.NextSibling
						child.RemoveChild(linkChild)
						node.InsertBefore(linkChild, child)
						linkChild = linkNext
					}
					node.RemoveChild(child)
					break
				}
			}
			if child.Parent == node {
				visit(child)
			}
			child = next
		}
	}
	var output bytes.Buffer
	for _, node := range nodes {
		visit(node)
		if err := xhtml.Render(&output, node); err != nil {
			return source
		}
	}
	return output.String()
}

func overlayLinkAllowed(raw, requestHost, requestOverlay string) bool {
	parsed, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if parsed.Scheme == "" && parsed.Host == "" {
		return true
	}
	if parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return false
	}
	if strings.EqualFold(parsed.Hostname(), requestHost) {
		return true
	}
	return overlayHostname(parsed.Hostname()) == requestOverlay
}

func overlayHostname(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	switch {
	case strings.HasSuffix(host, ".onion"):
		return "onion"
	case strings.HasSuffix(host, ".i2p"):
		return "i2p"
	default:
		return ""
	}
}

func warnOperatorContentOnce(key, message string) {
	if _, loaded := operatorContentWarnings.LoadOrStore(key, struct{}{}); !loaded {
		log.Printf("%s %s", key, message)
	}
}

func operatorSource(r *http.Request, name string) (string, string, bool) {
	cfg := config.GetCurrentServerConfig()
	if cfg == nil {
		return "", "", false
	}
	entry, found := cfg.Server.Branding.Content[name]
	if !found {
		return "", "", false
	}
	format, validFormat := operatorContentFormat(name, entry.Format)
	if !validFormat {
		warnOperatorContentOnce("branding.content."+name+".format", "has an unsupported value; built-in content will be used")
		return "", "", false
	}
	source, ok := entry.BodyForLanguage(i18n.DetectLocale(r))
	if !ok || len(source) > 256*1024 {
		warnOperatorContentOnce("branding.content."+name+".body", "has an unusable value; built-in content will be used")
		return "", "", false
	}
	if strings.TrimSpace(source) == "" {
		return "", "", false
	}
	page, _ := r.Context().Value(operatorPageDataKey{}).(PageData)
	return substituteFooterVariables(source, page), format, true
}

func operatorContentFormat(name, configured string) (string, bool) {
	format := strings.ToLower(strings.TrimSpace(configured))
	if format == "" {
		format = "md"
		if name == "header" || name == "footer" {
			format = "html"
		}
	}
	if name == "header" || name == "footer" {
		return format, format == "html"
	}
	return format, format == "md" || format == "html" || format == "txt"
}

func renderOperatorContent(name, source, format string) (string, error) {
	raw := source
	switch format {
	case "md":
		var rendered strings.Builder
		if err := goldmark.Convert([]byte(source), &rendered); err != nil {
			return "", err
		}
		raw = rendered.String()
	case "txt":
		raw = plainTextHTML(source)
	case "html":
	default:
		return "", fmt.Errorf("unsupported format %q", format)
	}
	raw = relevelOperatorHeadings(raw)
	raw = stripContactFormLinks(raw)
	if name == "header" || name == "footer" {
		if name == "footer" && strings.TrimSpace(raw) == "" {
			return "", nil
		}
		return config.ValidateFooterHTML(raw)
	}
	policy := bluemonday.UGCPolicy()
	policy.AllowElements("table", "thead", "tbody", "tr", "th", "td", "pre", "code", "blockquote", "hr", "dl", "dt", "dd", "sup", "sub")
	return policy.Sanitize(raw), nil
}

func relevelOperatorHeadings(source string) string {
	context := &xhtml.Node{Type: xhtml.ElementNode, Data: "div", DataAtom: atom.Div}
	nodes, err := xhtml.ParseFragment(strings.NewReader(source), context)
	if err != nil {
		return source
	}
	minimum := 7
	var findMinimum func(*xhtml.Node)
	findMinimum = func(node *xhtml.Node) {
		if level := operatorHeadingLevel(node.Data); node.Type == xhtml.ElementNode && level > 0 && level < minimum {
			minimum = level
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			findMinimum(child)
		}
	}
	for _, node := range nodes {
		findMinimum(node)
	}
	if minimum == 7 {
		return source
	}
	previous := 2
	var rewrite func(*xhtml.Node)
	rewrite = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode {
			if level := operatorHeadingLevel(node.Data); level > 0 {
				target := level - minimum + 3
				if target < 3 {
					target = 3
				}
				if target > previous+1 {
					target = previous + 1
				}
				if target > 6 {
					target = 6
				}
				node.Data = "h" + strconv.Itoa(target)
				node.DataAtom = atom.Lookup([]byte(node.Data))
				previous = target
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			rewrite(child)
		}
	}
	var rendered strings.Builder
	for _, node := range nodes {
		rewrite(node)
		if err := xhtml.Render(&rendered, node); err != nil {
			return source
		}
	}
	return rendered.String()
}

func operatorHeadingLevel(name string) int {
	if len(name) != 2 || name[0] != 'h' || name[1] < '1' || name[1] > '6' {
		return 0
	}
	return int(name[1] - '0')
}

func stripContactFormLinks(source string) string {
	context := &xhtml.Node{Type: xhtml.ElementNode, Data: "div", DataAtom: atom.Div}
	nodes, err := xhtml.ParseFragment(strings.NewReader(source), context)
	if err != nil {
		return source
	}
	var visit func(*xhtml.Node)
	visit = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode && node.Data == "a" {
			for index, attribute := range node.Attr {
				if attribute.Key != "href" {
					continue
				}
				parsed, parseErr := url.Parse(attribute.Val)
				if parseErr == nil && (parsed.Path == "/server/contact" || strings.HasPrefix(parsed.Path, "/server/contact/")) {
					node.Attr = append(node.Attr[:index], node.Attr[index+1:]...)
				}
				break
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	var output bytes.Buffer
	for _, node := range nodes {
		visit(node)
		if err := xhtml.Render(&output, node); err != nil {
			return source
		}
	}
	return output.String()
}

func plainTextHTML(source string) string {
	paragraphs := strings.Split(strings.TrimSpace(source), "\n\n")
	var output strings.Builder
	for _, paragraph := range paragraphs {
		paragraph = strings.TrimSpace(paragraph)
		if paragraph == "" {
			continue
		}
		output.WriteString("<p>")
		lines := strings.Split(paragraph, "\n")
		for index, line := range lines {
			if index > 0 {
				output.WriteString("<br>")
			}
			output.WriteString(template.HTMLEscapeString(line))
		}
		output.WriteString("</p>")
	}
	return output.String()
}

// substituteFooterVariables replaces the AI.md PART 16 "Available Footer
// Variables" placeholders in operator-supplied custom_html with live values,
// before sanitization. project_org is derived from RepoURL's path (the repo
// owner segment) rather than hardcoded, per the project's "never hardcode
// project_org" rule.
func substituteFooterVariables(html string, data PageData) string {
	projectOrg := ""
	if u, err := url.Parse(data.RepoURL); err == nil {
		if parts := strings.Split(strings.Trim(u.Path, "/"), "/"); len(parts) > 0 {
			projectOrg = parts[0]
		}
	}
	replacer := strings.NewReplacer(
		"{current_year}", fmt.Sprintf("%d", data.CurrentYear),
		"{project_name}", data.ProjectName,
		"{project_org}", projectOrg,
		"{project_version}", data.Version,
		"{build_datetime}", data.BuildDate,
		"{onion_address}", data.OnionAddress,
		"{i2p_address}", data.I2PAddress,
	)
	return replacer.Replace(html)
}

// ServerRedirectHandler redirects /server to /server/about (301)
func (h *PagesHandler) ServerRedirectHandler(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/server/about", http.StatusMovedPermanently)
}

// AboutResponse for JSON API
type AboutResponse struct {
	Title       string   `json:"title"`
	Content     string   `json:"content"`
	Format      string   `json:"format"`
	Name        string   `json:"name"`
	Tagline     string   `json:"tagline"`
	Description string   `json:"description"`
	Version     string   `json:"version"`
	BuildDate   string   `json:"build_date,omitempty"`
	Features    []string `json:"features"`
	Links       struct {
		Website    string `json:"website"`
		Repository string `json:"repository"`
		Docs       string `json:"docs,omitempty"`
	} `json:"links"`
}

// buildAboutResponse creates about info from IDEA.md content
func (h *PagesHandler) buildAboutResponse(language string) AboutResponse {
	version := h.Version
	if version == "" {
		version = "dev"
	}
	name := "IPGaze"
	tagline := ""
	description := i18n.Translate(language, "about.intro")
	if h.Config != nil {
		branding := h.Config.Server.Branding
		defaultLanguage := h.Config.Server.I18n.DefaultLanguage
		if branding.Title != "" {
			name = branding.Title
		}
		if resolved := branding.Tagline.ForLanguageWithFallback(language, defaultLanguage); resolved != "" {
			tagline = resolved
		}
		if resolved := branding.Description.ForLanguageWithFallback(language, defaultLanguage); resolved != "" {
			description = resolved
		}
	}
	response := AboutResponse{
		Title:       name,
		Format:      "markdown",
		Name:        name,
		Tagline:     tagline,
		Description: description,
		Version:     version,
		Features: []string{
			i18n.Translate(language, "about.feature_ip_support"),
			i18n.Translate(language, "about.feature_geoip"),
			i18n.Translate(language, "about.feature_rest_api"),
			i18n.Translate(language, "about.feature_network_detection"),
			i18n.Translate(language, "about.feature_port_check"),
			i18n.Translate(language, "about.feature_graphql"),
			i18n.Translate(language, "about.feature_pwa"),
			i18n.Translate(language, "about.feature_integrations"),
			i18n.Translate(language, "about.feature_no_tracking"),
			i18n.Translate(language, "about.feature_open_source"),
		},
		Links: struct {
			Website    string `json:"website"`
			Repository string `json:"repository"`
			Docs       string `json:"docs,omitempty"`
		}{
			Website:    "https://ifcfg.us",
			Repository: "https://github.com/apimgr/ipgaze",
			Docs:       commonversion.DocsURL,
		},
	}
	response.Content = buildAboutMarkdown(response, language)
	return response
}

func buildAboutMarkdown(about AboutResponse, language string) string {
	var content strings.Builder
	fmt.Fprintf(&content, "# %s\n\n", about.Name)
	if about.Tagline != "" {
		fmt.Fprintf(&content, "%s\n\n", about.Tagline)
	}
	fmt.Fprintf(&content, "%s\n\n", about.Description)
	fmt.Fprintf(&content, "## %s\n\n", i18n.Translate(language, "about.features"))
	for _, feature := range about.Features {
		fmt.Fprintf(&content, "- %s\n", feature)
	}
	fmt.Fprintf(&content, "\n## %s\n\n", i18n.Translate(language, "about.version"))
	fmt.Fprintf(&content, "%s\n", about.Version)
	fmt.Fprintf(&content, "\n## %s\n\n", i18n.Translate(language, "about.links"))
	fmt.Fprintf(&content, "- %s: %s\n", i18n.Translate(language, "about.website"), about.Links.Website)
	fmt.Fprintf(&content, "- %s: %s\n", i18n.Translate(language, "about.repository"), about.Links.Repository)
	if about.Links.Docs != "" {
		fmt.Fprintf(&content, "- %s: %s\n", i18n.Translate(language, "nav.docs"), about.Links.Docs)
	}
	fmt.Fprintf(&content, "\n## %s\n\n", i18n.Translate(language, "about.attribution_heading"))
	content.WriteString("- [IP Geolocation by DB-IP](https://db-ip.com/)\n")
	return content.String()
}

// ServerAboutHandler serves /server/about under the PART 14 frontend dispatch.
func (h *PagesHandler) ServerAboutHandler(w http.ResponseWriter, r *http.Request) {
	page := h.NewPageData(r)
	about := h.buildAboutResponse(page.Lang)
	if source, format, ok := operatorSource(requestWithOperatorPageData(r, page), "about"); ok {
		about.Content, about.Format = source, format
	}
	page.Version = about.Version
	page.About = about
	h.renderNegotiated(w, r, "about.tmpl", page, about)
}

// APIV1ServerAboutHandler serves /api/v1/server/about (JSON)
func (h *PagesHandler) APIV1ServerAboutHandler(w http.ResponseWriter, r *http.Request) {
	page := h.NewPageData(r)
	about := h.buildAboutResponse(page.Lang)
	if source, format, ok := operatorSource(requestWithOperatorPageData(r, page), "about"); ok {
		about.Content, about.Format = source, format
	}
	SendAPIResponseOK(w, about, nil)
}

// ServerHelpHandler serves /server/help under the PART 14 frontend dispatch.
func (h *PagesHandler) ServerHelpHandler(w http.ResponseWriter, r *http.Request) {
	page := h.NewPageData(r)
	response := h.buildHelpResponse(r.Context(), page.Lang)
	data := struct {
		PageData
		HelpPages []HubPage
		Title     string
		Content   string
	}{PageData: page, HelpPages: response.Pages, Title: response.Title, Content: response.Content}
	h.renderNegotiated(w, r, "help.tmpl", data, response)
}

// ServerMCPHelpHandler serves the MCP connection guide.
func (h *PagesHandler) ServerMCPHelpHandler(w http.ResponseWriter, r *http.Request) {
	response := h.buildMCPHelpResponse(r)
	data := struct {
		PageData
		MCPHelpResponse
	}{PageData: h.NewPageData(r), MCPHelpResponse: response}
	h.renderNegotiated(w, r, "help_mcp.tmpl", data, response)
}

// APIV1ServerMCPHelpHandler serves the MCP connection guide as a JSON envelope.
func (h *PagesHandler) APIV1ServerMCPHelpHandler(w http.ResponseWriter, r *http.Request) {
	SendAPIResponseOK(w, h.buildMCPHelpResponse(r), nil)
}

func (h *PagesHandler) buildMCPHelpResponse(r *http.Request) MCPHelpResponse {
	baseURL := netutil.BuildURL(r, h.Trust, "")
	tools := []MCPToolDescription{}
	if h.MCPHelpTools != nil {
		tools = h.MCPHelpTools()
	} else if h.MCPTools != nil {
		tools = h.MCPTools(r)
	}
	project := h.helpConfig().MCP
	if strings.TrimSpace(project) == "" && len(tools) > 0 {
		var generated strings.Builder
		for _, tool := range tools {
			summary := tool.Summary
			if summary == "" {
				summary = tool.Description
			}
			summary = strings.Join(strings.Fields(summary), " ")
			fmt.Fprintf(&generated, "- `%s`: %s\n", tool.Name, summary)
		}
		generated.WriteString("\nThe project has written no guidance yet.")
		project = generated.String()
	}
	response := MCPHelpResponse{
		Enabled: true,
		URL:     baseURL + "/api/" + h.apiVersion() + "/server/mcp",
		Aliases: []string{baseURL + "/api/mcp", baseURL + "/mcp"},
		Tools:   tools,
		Project: project,
	}
	response.Auth.Scheme = "Bearer"
	return response
}

// HelpResponse for JSON API
type HelpResponse struct {
	Title   string    `json:"title"`
	Content string    `json:"content"`
	Format  string    `json:"format"`
	Pages   []HubPage `json:"pages"`
}

type HubPage struct {
	Path        string `json:"path"`
	Title       string `json:"title"`
	Description string `json:"-"`
	Order       int    `json:"-"`
}

type hubPageDefinition struct {
	path        string
	titleKey    string
	description string
	order       int
	enabled     func() bool
}

var helpPageRegistry = []hubPageDefinition{{path: "/server/help/mcp", titleKey: "api_help.mcp_title", description: "help.mcp_description", order: 10}}

var preferencesPageRegistryDefinitions = []hubPageDefinition{
	{path: "/server/preferences/tokens", titleKey: "preferences.tokens_link", description: "preferences.tokens_description", order: 10},
	{path: "/server/preferences/sync", titleKey: "preferences.sync_link", description: "preferences.sync_description", order: 20},
}

func registeredHubPages(ctx context.Context, definitions []hubPageDefinition) []HubPage {
	pages := make([]HubPage, 0, len(definitions))
	for _, definition := range definitions {
		if definition.enabled != nil && !definition.enabled() {
			continue
		}
		pages = append(pages, HubPage{Path: definition.path, Title: i18n.T(ctx, definition.titleKey), Description: i18n.T(ctx, definition.description), Order: definition.order})
	}
	sort.SliceStable(pages, func(i, j int) bool {
		return pages[i].Order < pages[j].Order
	})
	return pages
}

func RegisteredHubPagePaths() []string {
	paths := make([]string, 0, len(helpPageRegistry)+len(preferencesPageRegistryDefinitions))
	for _, definition := range append(append([]hubPageDefinition(nil), helpPageRegistry...), preferencesPageRegistryDefinitions...) {
		paths = append(paths, definition.path)
	}
	return paths
}

const builtInHelpMarkdown = "## Getting started\n\nGet your public IP with `curl -q -LSsf https://ifcfg.us`. Requests to `/` and `/json` report the requesting address; request `/{ip}` to look up a specific address.\n\n## Features\n\nChoose IPv4 or IPv6 with `curl -4` or `curl -6`. GeoIP fields are included when their local databases are available.\n\n## Endpoints\n\nPublic IP: `/`, `/ip`, `/json`. GeoIP: `/country`, `/city`, `/asn`, `/coordinates`. API: `/api/v1/*`.\n\n## Output formats\n\nThe response format follows the `Accept` header. Append `.txt` for plain text or request `application/json` for JSON.\n\n## FAQ\n\n**Do I need an API key?** No. Public IP and GeoIP lookups are anonymous.\n\n**Why are GeoIP fields missing?** The corresponding local database may be unavailable; IP lookup still works.\n\n## Troubleshooting\n\n`429 Too Many Requests`: slow down and retry after the duration in `Retry-After`. `404 Not Found`: check that the route is supported."

func (h *PagesHandler) helpConfig() config.HelpPageConfig {
	if h != nil && h.Config != nil {
		return h.Config.Server.Pages.Help
	}
	return config.DefaultConfig().Server.Pages.Help
}

// buildHelpResponse returns the configured Markdown and registered page links.
func (h *PagesHandler) buildHelpResponse(ctx context.Context, language string) HelpResponse {
	return HelpResponse{
		Title:   i18n.T(ctx, "api_help.title"),
		Content: strings.ReplaceAll(h.helpConfig().ContentForLanguage(language, builtInHelpMarkdown), "/api/v1", "/api/"+h.apiVersion()),
		Format:  "markdown",
		Pages:   registeredHubPages(ctx, helpPageRegistry),
	}
}

func (h *PagesHandler) apiVersion() string {
	if h != nil && h.Config != nil && h.Config.Server.APIVersion != "" {
		return h.Config.Server.APIVersion
	}
	return "v1"
}

// APIV1ServerHelpHandler serves /api/v1/server/help (JSON)
func (h *PagesHandler) APIV1ServerHelpHandler(w http.ResponseWriter, r *http.Request) {
	help := h.buildHelpResponse(r.Context(), h.NewPageData(r).Lang)
	SendAPIResponseOK(w, help, nil)
}

// ServerPrivacyHandler serves /server/privacy under the PART 14 frontend dispatch.
func (h *PagesHandler) ServerPrivacyHandler(w http.ResponseWriter, r *http.Request) {
	h.renderNegotiated(w, r, "privacy.tmpl", h.NewPageData(r), h.buildPrivacyResponse(r))
}

// PrivacyResponse mirrors the AI.md PART 16 "/server/privacy" API example —
// a JSON view of the live root privacy and tracking config, sourced
// from h.Privacy/h.Config rather than hardcoded placeholder text.
type PrivacyResponse struct {
	Extension template.HTML `json:"extension"`
	Summary   struct {
		DataStoredOnServer bool `json:"data_stored_on_server"`
		DataSold           bool `json:"data_sold"`
		UserControl        bool `json:"user_control"`
	} `json:"summary"`
	Cookies struct {
		Essential   privacyCookieCategory `json:"essential"`
		Preferences privacyCookieCategory `json:"preferences"`
		Analytics   privacyCookieCategory `json:"analytics"`
	} `json:"cookies"`
	Data struct {
		Sold           bool                      `json:"sold"`
		StoredOnServer bool                      `json:"stored_on_server"`
		Sharing        []config.SharingCondition `json:"sharing"`
	} `json:"data"`
	Tracking struct {
		Enabled  bool   `json:"enabled"`
		Type     string `json:"type"`
		TypeName string `json:"type_name"`
	} `json:"tracking"`
	Retention struct {
		Period            string `json:"period"`
		ExportAvailable   bool   `json:"export_available"`
		DeletionAvailable bool   `json:"deletion_available"`
	} `json:"retention"`
	ThirdParty struct {
		Services []config.ThirdPartyService `json:"services"`
	} `json:"third_party"`
	CCPA struct {
		Applicable   bool   `json:"applicable"`
		OptOutURL    string `json:"opt_out_url"`
		UserOptedOut bool   `json:"user_opted_out"`
	} `json:"ccpa"`
	Content struct {
		ConsentMessage string `json:"consent_message"`
		DataUsage      string `json:"data_usage"`
	} `json:"content"`
}

// privacyCookieCategory is the JSON shape of a single cookie category entry.
type privacyCookieCategory struct {
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
}

// buildPrivacyResponse assembles the live privacy/tracking view shared by the
// /server/privacy page dispatch and its /api/{api_version}/server/privacy twin.
func (h *PagesHandler) buildPrivacyResponse(r *http.Request) PrivacyResponse {
	var privacy PrivacyResponse
	privacy.Summary.UserControl = true
	if h.Privacy != nil {
		p := h.Privacy
		privacy.Summary.DataStoredOnServer = p.Data.StoredOnServer
		privacy.Summary.DataSold = p.Data.Sold

		lang := i18n.DetectLocale(r)
		privacy.Cookies.Essential = privacyCookieCategory{Enabled: true, Description: i18n.Translate(lang, "privacy.cookies.essential")}
		privacy.Cookies.Preferences = privacyCookieCategory{Enabled: p.Cookies.PreferencesEnabled, Description: i18n.Translate(lang, "privacy.cookies.preferences")}
		privacy.Cookies.Analytics = privacyCookieCategory{Enabled: p.Cookies.AnalyticsEnabled, Description: p.GetAnalyticsDescription(lang)}

		privacy.Data.Sold = p.Data.Sold
		privacy.Data.StoredOnServer = p.Data.StoredOnServer
		privacy.Data.Sharing = p.Data.Sharing
		if privacy.Data.Sharing == nil {
			privacy.Data.Sharing = []config.SharingCondition{}
		}

		privacy.Retention.Period = p.GetRetentionPeriod(lang)
		privacy.Retention.ExportAvailable = p.Retention.ExportAvailable
		privacy.Retention.DeletionAvailable = p.Retention.DeletionAvailable

		privacy.ThirdParty.Services = p.ThirdParty.Services
		if privacy.ThirdParty.Services == nil {
			privacy.ThirdParty.Services = []config.ThirdPartyService{}
		}

		privacy.CCPA.Applicable = p.IsCCPAApplicable()
		privacy.CCPA.OptOutURL = "/server/privacy#ccpa-opt-out"
		privacy.CCPA.UserOptedOut = hasCCPAOptOutCookie(r)

		privacy.Content.ConsentMessage = p.GetConsentMessage()
		privacy.Content.DataUsage = p.GetDataUsageContent()
	} else {
		privacy.Data.Sharing = []config.SharingCondition{}
		privacy.ThirdParty.Services = []config.ThirdPartyService{}
		privacy.CCPA.OptOutURL = "/server/privacy#ccpa-opt-out"
	}
	if h.Config != nil && h.Config.ThirdParty.Maps.Enabled && h.Config.ThirdParty.Maps.Provider == "openstreetmap" {
		services := make([]config.ThirdPartyService, 0, len(privacy.ThirdParty.Services)+1)
		for _, service := range privacy.ThirdParty.Services {
			if !strings.EqualFold(service.Name, "OpenStreetMap") {
				services = append(services, service)
			}
		}
		dataSent := "When the map tile loads, the visitor's browser IP address, origin referrer, and requested tile coordinates are sent to OpenStreetMap"
		if h.Config.ThirdParty.Maps.Proxy {
			dataSent = "The server's IP address and requested tile coordinates are sent to OpenStreetMap; the visitor's IP address and referrer are not sent"
		}
		privacy.ThirdParty.Services = append(services, config.ThirdPartyService{
			Name:      "OpenStreetMap",
			Purpose:   "Display the homepage location map for available GeoIP coordinates",
			DataSent:  dataSent,
			PolicyURL: "https://operations.osmfoundation.org/policies/tiles/",
		})
	} else if h.Config != nil && h.Config.ThirdParty.Maps.Enabled && h.Config.ThirdParty.Maps.Provider == "custom" {
		maps := h.Config.ThirdParty.Maps
		parsed, err := url.Parse(strings.ReplaceAll(maps.TileURL, "{z}", "0"))
		if err == nil {
			for index := range privacy.ThirdParty.Services {
				service := &privacy.ThirdParty.Services[index]
				if !strings.EqualFold(service.Name, parsed.Hostname()) {
					continue
				}
				service.Purpose = "Display the homepage location map for available GeoIP coordinates"
				if maps.Proxy {
					service.DataSent = "The server requests map tiles for the visitor's approximate IP location; the provider does not receive the visitor's IP address"
				} else {
					service.DataSent = "The visitor's browser IP address, origin referrer, and requested tile coordinates are sent to the configured map provider"
				}
			}
		}
	}
	if h.Config != nil {
		t := h.Config.Tracking
		privacy.Tracking.Enabled = t.Type != "" && t.Type != "none"
		privacy.Tracking.Type = t.Type
		privacy.Tracking.TypeName = t.TypeName()
	}
	privacy.Extension = h.NewPageData(r).OperatorContent("privacy")
	return privacy
}

// APIV1ServerPrivacyHandler serves /api/{api_version}/server/privacy (JSON).
func (h *PagesHandler) APIV1ServerPrivacyHandler(w http.ResponseWriter, r *http.Request) {
	privacy := h.buildPrivacyResponse(r)

	SendAPIResponseOK(w, privacy, nil)
}

// ServerDPOHandler serves the public Data Protection Officer contact details.
func (h *PagesHandler) ServerDPOHandler(w http.ResponseWriter, r *http.Request) {
	response := h.buildDPOResponse()
	data := struct {
		PageData
		DPOResponse
	}{PageData: h.NewPageData(r), DPOResponse: response}
	h.renderNegotiated(w, r, "dpo.tmpl", data, response)
}

// APIV1ServerDPOHandler serves the public DPO contact details as JSON.
func (h *PagesHandler) APIV1ServerDPOHandler(w http.ResponseWriter, r *http.Request) {
	SendAPIResponseOK(w, h.buildDPOResponse(), nil)
}

type DPOResponse struct {
	Name       string `json:"name"`
	Email      string `json:"email"`
	PrivacyURL string `json:"privacy_url"`
}

func (h *PagesHandler) buildDPOResponse() DPOResponse {
	response := DPOResponse{PrivacyURL: "/server/privacy"}
	if h.Config == nil {
		return response
	}
	contact := h.Config.Server.Contact.DPO
	response.Name = strings.TrimSpace(contact.Name)
	response.Email = strings.TrimSpace(contact.Email)
	if response.Email == "" {
		response.Email = strings.TrimSpace(h.Config.Server.Contact.General.Email)
	}
	return response
}

type contactProcessResult struct {
	Kind                string
	Status              int
	Reason              string
	Message             string
	ReviewToken         string
	FormToken           string
	Flags               string
	ConfirmAfterSeconds int
	CaptchaProvider     string
	CaptchaQuestion     string
	CaptchaToken        string
	TrackingID          string
	SecurityAckSent     bool
}

func (h *PagesHandler) contactPageEnabled() bool {
	return h.Config == nil || h.Config.Server.Pages.Contact.Enabled
}

func (h *PagesHandler) prepareContactChallenge(r *http.Request, req ContactRequest, flags string, now time.Time) contactProcessResult {
	reviewToken, err := h.newContactReviewToken(req, flags, now)
	if err != nil {
		return contactProcessResult{Kind: "error", Status: http.StatusServiceUnavailable, Reason: "review"}
	}
	provider, question, challenge := h.newContactCaptcha(r, now)
	confirmAfter := h.contactAntispamConfig().ReviewMinSeconds
	if h.contactAntispamConfig().MinFillSeconds > confirmAfter {
		confirmAfter = h.contactAntispamConfig().MinFillSeconds
	}
	return contactProcessResult{
		Kind: "review", ReviewToken: reviewToken, FormToken: h.newContactFormToken(now), Flags: flags,
		ConfirmAfterSeconds: confirmAfter,
		CaptchaProvider:     provider, CaptchaQuestion: question, CaptchaToken: challenge,
	}
}

func (h *PagesHandler) processContactStep(r *http.Request, req ContactRequest) contactProcessResult {
	now := time.Now()
	step := strings.TrimSpace(req.Step)
	if step == "" {
		step = "submit"
	}
	securityMode := false
	if req.SecurityID != "" {
		valid, err := h.validSecurityID(req.SecurityID)
		securityMode = err == nil && valid
		if securityMode && req.Type == "" {
			req.Type = "security"
		}
	}
	if contactFieldLengthViolation(req, securityMode) != nil || !validStandardContactRequest(req) || !validateContactStandardShape(req) || !validContactTypeShape(req, securityMode) {
		h.logContactBlock(r, "shape")
		return contactProcessResult{Kind: "error", Status: http.StatusBadRequest, Reason: "shape"}
	}
	if _, err := h.consumeContactFormToken(req.FormToken, now); err != nil {
		reason := "fill_time"
		if errors.Is(err, errContactFormReplay) {
			reason = "replay"
		}
		if h.logContactBlock(r, reason) {
			return contactProcessResult{Kind: "error", Status: http.StatusTooManyRequests, Reason: reason, Message: contactRetryAfter(&contactRateLimitError{RetryAfter: time.Duration(h.contactAntispamConfig().BanHours) * time.Hour})}
		}
		return contactProcessResult{Kind: "error", Status: http.StatusBadRequest, Reason: reason, Message: i18n.T(r.Context(), "contact.wait_submit"), FormToken: h.newContactFormToken(now)}
	}
	if step == "edit" {
		provider, question, challenge := h.newContactCaptcha(r, now)
		return contactProcessResult{Kind: "form", FormToken: h.newContactFormToken(now), CaptchaProvider: provider, CaptchaQuestion: question, CaptchaToken: challenge}
	}
	if step == "submit" {
		validCaptcha, captchaErr := h.verifyContactCaptcha(r, req.CaptchaID, req.CaptchaAnswer, req.CaptchaResponse, now)
		if captchaErr != nil {
			return contactProcessResult{Kind: "error", Status: http.StatusServiceUnavailable, Reason: "captcha"}
		}
		if !validCaptcha {
			if h.logContactBlock(r, "captcha") {
				return contactProcessResult{Kind: "error", Status: http.StatusTooManyRequests, Reason: "captcha", Message: contactRetryAfter(&contactRateLimitError{RetryAfter: time.Duration(h.contactAntispamConfig().BanHours) * time.Hour})}
			}
			return contactProcessResult{Kind: "error", Status: http.StatusBadRequest, Reason: "captcha"}
		}
		honeypot := h.contactAntispamConfig().Honeypot && req.Website != ""
		flags := ""
		if honeypot {
			flags = "d"
			if h.logContactBlock(r, "honeypot") {
				return contactProcessResult{Kind: "error", Status: http.StatusTooManyRequests, Reason: "honeypot", Message: contactRetryAfter(&contactRateLimitError{RetryAfter: time.Duration(h.contactAntispamConfig().BanHours) * time.Hour})}
			}
		} else if req.Type != "security" {
			if reason := contactContentBlockReasonForRequest(req, h.contactAntispamConfig(), h, r); reason != "" {
				if h.logContactBlock(r, reason) {
					return contactProcessResult{Kind: "error", Status: http.StatusTooManyRequests, Reason: reason, Message: contactRetryAfter(&contactRateLimitError{RetryAfter: time.Duration(h.contactAntispamConfig().BanHours) * time.Hour})}
				}
				return contactProcessResult{Kind: "error", Status: http.StatusBadRequest, Reason: reason, Message: i18n.T(r.Context(), "contact.send_failed")}
			}
		}
		if rateErr := h.checkContactRate(h.clientIP(r), req.Email, r, now); rateErr != nil {
			return contactProcessResult{Kind: "error", Status: http.StatusTooManyRequests, Reason: rateErr.Reason, Message: contactRetryAfter(rateErr)}
		}
		return h.prepareContactChallenge(r, req, flags, now)
	}
	if step != "confirm" {
		h.logContactBlock(r, "shape")
		return contactProcessResult{Kind: "error", Status: http.StatusBadRequest, Reason: "shape"}
	}
	flags, reviewErr := h.consumeContactReviewToken(req.ReviewToken, req, now)
	if reviewErr != nil {
		reason := "review"
		if errors.Is(reviewErr, errContactFormReplay) {
			reason = "replay"
		}
		if h.logContactBlock(r, reason) {
			return contactProcessResult{Kind: "error", Status: http.StatusTooManyRequests, Reason: reason, Message: contactRetryAfter(&contactRateLimitError{RetryAfter: time.Duration(h.contactAntispamConfig().BanHours) * time.Hour})}
		}
		result := h.prepareContactChallenge(r, req, "", now)
		result.Message = i18n.T(r.Context(), "contact.confirm_details")
		return result
	}
	if !req.Confirmed {
		result := h.prepareContactChallenge(r, req, flags, now)
		result.Message = i18n.T(r.Context(), "contact.confirm_details")
		return result
	}
	if flags == "d" {
		if rateErr := h.allowContactRate(h.clientIP(r), req.Email, r, now); rateErr != nil {
			return contactProcessResult{Kind: "error", Status: http.StatusTooManyRequests, Reason: rateErr.Reason, Message: contactRetryAfter(rateErr)}
		}
		return contactProcessResult{Kind: "done"}
	}
	if req.Type == "security" {
		trackingID, acknowledgmentSent, err := h.submitSecurityReport(r, req)
		if err != nil {
			var rateErr *contactRateLimitError
			if errors.As(err, &rateErr) {
				return contactProcessResult{Kind: "error", Status: http.StatusTooManyRequests, Reason: rateErr.Reason, Message: contactRetryAfter(rateErr)}
			}
			return contactProcessResult{Kind: "error", Status: http.StatusBadRequest, Reason: "shape"}
		}
		return contactProcessResult{Kind: "done", TrackingID: trackingID, SecurityAckSent: acknowledgmentSent}
	}
	duplicateWindow := time.Duration(h.contactAntispamConfig().DuplicateWindowHours) * time.Hour
	if duplicateContactSubmission(req, now, duplicateWindow, false) {
		if h.logContactBlock(r, "duplicate") {
			return contactProcessResult{Kind: "error", Status: http.StatusTooManyRequests, Reason: "duplicate", Message: contactRetryAfter(&contactRateLimitError{RetryAfter: time.Duration(h.contactAntispamConfig().BanHours) * time.Hour})}
		}
		return contactProcessResult{Kind: "done"}
	}
	if rateErr := h.allowContactRate(h.clientIP(r), req.Email, r, now); rateErr != nil {
		return contactProcessResult{Kind: "error", Status: http.StatusTooManyRequests, Reason: rateErr.Reason, Message: contactRetryAfter(rateErr)}
	}
	duplicateContactSubmission(req, now, duplicateWindow, true)
	h.dispatchContactSubmission(r, req)
	return contactProcessResult{Kind: "done"}
}

// ServerContactHandler serves /server/contact (GET) and accepts POST submissions.
// Submissions are dispatched to the "general" contact role's configured
// email + webhooks per AI.md PART 12.
func (h *PagesHandler) ServerContactHandler(w http.ResponseWriter, r *http.Request) {
	if !h.contactPageEnabled() {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodPost {
		if retry := h.contactBan(h.clientIP(r), r, time.Now()); retry > 0 {
			w.Header().Set("Retry-After", contactRetryAfter(&contactRateLimitError{RetryAfter: retry}))
			h.logContactBlock(r, "banned")
			h.renderContactError(w, r, http.StatusTooManyRequests)
			return
		}
		if !validContactOrigin(r, h) {
			if h.logContactBlock(r, "origin") {
				w.Header().Set("Retry-After", fmt.Sprint(h.contactAntispamConfig().BanHours*3600))
				h.renderContactError(w, r, http.StatusTooManyRequests)
				return
			}
			w.Header().Set("X-Robots-Tag", "noindex, nofollow")
			result := contactProcessResult{Kind: "error", Status: http.StatusBadRequest, Message: i18n.T(r.Context(), "contact.same_site"), FormToken: h.newContactFormToken(time.Now())}
			h.renderContactProcessResult(w, r, ContactRequest{}, result)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxContactRequestBytes)
		if err := r.ParseForm(); err != nil {
			h.logContactBlock(r, "shape")
			h.renderContactError(w, r, http.StatusBadRequest)
			return
		}
		if !validContactFormFields(r.Form) {
			h.logContactBlock(r, "shape")
			h.renderContactError(w, r, http.StatusBadRequest)
			return
		}
		req := contactRequestFromForm(r, h.contactCaptchaProvider(r))
		if req.Type == "" && req.SecurityID != "" {
			if valid, err := h.validSecurityID(req.SecurityID); err == nil && valid {
				req.Type = "security"
			}
		}
		if !validContactFieldsForType(r.Form, req.Type, req.Step) {
			h.logContactBlock(r, "shape")
			h.renderContactError(w, r, http.StatusBadRequest)
			return
		}
		result := h.processContactStep(r, req)
		if result.Status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", result.Message)
		}
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		h.renderContactProcessResult(w, r, req, result)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, i18n.T(r.Context(), "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	data := h.NewPageData(r)
	securityID := normalizeTextInput(r.URL.Query().Get("security_id"))
	if valid, err := h.validSecurityID(securityID); err == nil && valid {
		data.SecurityReportMode = true
		data.SecurityID = securityID
	}
	data.ContactTypes = []string{"abuse", "dmca", "privacy"}
	if data.SecurityReportMode {
		data.ContactTypes = append(data.ContactTypes, "security")
	}
	contactType := normalizeTextInput(r.URL.Query().Get("type"))
	validContactType := false
	switch contactType {
	case "abuse", "dmca", "privacy":
		validContactType = true
	case "security":
		validContactType = data.SecurityReportMode
	}
	if !validContactType {
		data.ContactChooser = true
		data.ContactTypes = []string{"abuse", "dmca", "privacy"}
		if data.SecurityReportMode {
			data.ContactTypes = append(data.ContactTypes, "security")
		}
		h.renderNegotiated(w, r, "contact.tmpl", data, buildContactFormResponse())
		return
	}
	provider, question, captchaToken := h.newContactCaptcha(r, time.Now())
	req := ContactRequest{Type: contactType, Step: "submit", SecurityID: data.SecurityID}
	data.CaptchaProvider, data.CaptchaQuestion, data.CaptchaToken = provider, question, captchaToken
	data.ContactFormToken = h.newContactFormToken(time.Now())
	data.ContactForm = req
	form := h.buildContactPageResponse(r, req, data.ContactFormToken, provider, question, captchaToken)
	h.renderNegotiated(w, r, "contact.tmpl", data, form)
}

func (h *PagesHandler) buildContactPageResponse(r *http.Request, req ContactRequest, formToken, provider, question, captcha string) ContactFormResponse {
	form := buildContactFormResponse()
	form.Action = "/api/" + h.apiVersion() + "/server/contact"
	form.FormToken = formToken
	form.Types = []string{"abuse", "dmca", "privacy"}
	if req.SecurityID != "" {
		form.Types = append(form.Types, "security")
	}
	form.FieldNames = contactReportFieldNames(req.Type == "security" || req.SecurityID != "")
	form.Fields = contactFieldsForNames(form.FieldNames)
	form.CaptchaQuestion, form.CaptchaToken = question, captcha
	form.CaptchaProvider, form.CaptchaSiteKey = provider, ""
	form.Captcha = h.contactCaptchaDescriptor(provider, question, captcha)
	if provider != "simple" && h.Config != nil {
		form.CaptchaSiteKey = h.Config.Server.Pages.Contact.CaptchaSiteKey
	}
	form.SecurityReportMode = req.Type == "security" || req.SecurityID != ""
	form.SecurityURL = netutil.BuildURL(r, h.Trust, "/server/security")
	data := h.NewPageData(r)
	form.AbuseEmail = data.AbuseEmail
	return form
}

func (h *PagesHandler) renderContactProcessResult(w http.ResponseWriter, r *http.Request, req ContactRequest, result contactProcessResult) {
	if result.Kind == "done" {
		w.Header().Set("Cache-Control", "no-store")
		data := h.NewPageData(r)
		if req.Type == "security" && result.TrackingID != "" {
			data.SecurityReportSubmitted = true
			data.SecurityReportTrackingID = result.TrackingID
			data.SecurityReportMessage = securityReportSuccessMessage(i18n.DetectLocale(r), result.SecurityAckSent, result.TrackingID)
		} else {
			data.ContactSubmitted = true
		}
		form := h.buildContactPageResponse(r, req, h.newContactFormToken(time.Now()), result.CaptchaProvider, result.CaptchaQuestion, result.CaptchaToken)
		h.renderNegotiated(w, r, "contact.tmpl", data, form)
		return
	}
	if result.FormToken == "" {
		result.FormToken = h.newContactFormToken(time.Now())
	}
	if result.CaptchaProvider == "" {
		result.CaptchaProvider, result.CaptchaQuestion, result.CaptchaToken = h.newContactCaptcha(r, time.Now())
	}
	data := h.NewPageData(r)
	data.ContactForm = req
	data.ContactForm.Step = "submit"
	data.ContactForm.FormToken = result.FormToken
	data.ContactError = result.Message
	data.SecurityReportMode = req.Type == "security" || req.SecurityID != ""
	data.SecurityID = req.SecurityID
	data.ContactTypes = []string{"abuse", "dmca", "privacy"}
	if data.SecurityReportMode {
		data.ContactTypes = append(data.ContactTypes, "security")
	}
	data.CaptchaProvider, data.CaptchaQuestion, data.CaptchaToken = result.CaptchaProvider, result.CaptchaQuestion, result.CaptchaToken
	data.ContactFormToken = result.FormToken
	if result.Kind == "review" {
		data.ContactReview = true
		data.ContactReviewToken = result.ReviewToken
		data.ContactReviewAfter = result.ConfirmAfterSeconds
		data.ContactReviewMessage = result.Message
		data.ContactForm.Step = "confirm"
		data.ContactForm.ReviewToken = result.ReviewToken
		data.ContactForm.Confirmed = false
	}
	form := h.buildContactPageResponse(r, data.ContactForm, result.FormToken, result.CaptchaProvider, result.CaptchaQuestion, result.CaptchaToken)
	status := result.Status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	h.renderNegotiated(w, r, "contact.tmpl", data, form)
}

func contactRequestFromForm(r *http.Request, provider string) ContactRequest {
	captchaResponse := normalizeTextInput(r.FormValue("captcha_response"))
	switch provider {
	case "recaptcha":
		captchaResponse = normalizeTextInput(r.FormValue("g-recaptcha-response"))
	case "hcaptcha":
		captchaResponse = normalizeTextInput(r.FormValue("h-captcha-response"))
	}
	return ContactRequest{
		Name: normalizeTextInput(r.FormValue("name")), Handle: normalizeTextInput(r.FormValue("credit_handle")), Email: normalizeTextInput(r.FormValue("email")),
		Website: normalizeTextInput(r.FormValue("website")), FormToken: normalizeTextInput(r.FormValue("form_token")),
		Subject: normalizeTextInput(r.FormValue("subject")), Message: normalizeTextInput(r.FormValue("message")),
		Type: normalizeTextInput(r.FormValue("type")), ReportedURL: normalizeTextInput(r.FormValue("reported_url")), Reason: normalizeTextInput(r.FormValue("reason")),
		CopyrightedWork: normalizeTextInput(r.FormValue("copyrighted_work")), GoodFaith: isCheckboxChecked(r.FormValue("good_faith")), Accuracy: isCheckboxChecked(r.FormValue("accuracy")),
		Signature: normalizeTextInput(r.FormValue("signature")), RequestKind: normalizeTextInput(r.FormValue("request_kind")), Step: normalizeTextInput(r.FormValue("step")),
		ReviewToken: normalizeTextInput(r.FormValue("review_token")), Confirmed: isCheckboxChecked(r.FormValue("confirmed")),
		SecurityID: normalizeTextInput(r.FormValue("security_id")), ResearcherGPG: normalizeTextInput(r.FormValue("researcher_gpg")),
		AffectedComponent: normalizeTextInput(r.FormValue("affected_component")), AffectedEndpoint: normalizeTextInput(r.FormValue("affected_endpoint")),
		Severity: normalizeTextInput(r.FormValue("severity")), Summary: normalizeTextInput(r.FormValue("summary")),
		StepsToReproduce: normalizeTextInput(r.FormValue("steps_to_reproduce")), Impact: normalizeTextInput(r.FormValue("impact")),
		SuggestedFix: normalizeTextInput(r.FormValue("suggested_fix")), CVERequested: isCheckboxChecked(r.FormValue("cve_requested")),
		DisclosureDays: normalizeTextInput(r.FormValue("disclosure_days")), CreditPreference: normalizeTextInput(r.FormValue("credit_preference")),
		CoordinatedAgreement: isCheckboxChecked(r.FormValue("coordinated_disclosure_agreement")),
		CaptchaAnswer:        normalizeTextInput(r.FormValue("captcha_answer")), CaptchaID: normalizeTextInput(r.FormValue("captcha_id")),
		CaptchaResponse: captchaResponse,
	}
}

func (h *PagesHandler) logContactBlock(r *http.Request, reason string) bool {
	if h.strikeContact(h.clientIP(r), r, reason, time.Now()) > 0 {
		if h.SecurityLogger != nil {
			h.SecurityLogger("contact.spam_blocked reason="+reason, h.clientIP(r))
		}
		return true
	}
	if h.SecurityLogger != nil {
		h.SecurityLogger("contact.spam_blocked reason="+reason, h.clientIP(r))
	}
	return false
}

func validContactFormFields(values url.Values) bool {
	allowed := map[string]struct{}{
		"csrf_token": {}, "form_token": {}, "website": {}, "step": {}, "review_token": {}, "confirmed": {}, "name": {}, "credit_handle": {}, "email": {},
		"subject": {}, "message": {}, "captcha_answer": {}, "captcha_id": {}, "captcha_response": {}, "g-recaptcha-response": {},
		"h-captcha-response": {}, "security_id": {}, "researcher_gpg": {}, "affected_component": {},
		"affected_endpoint": {}, "severity": {}, "summary": {}, "steps_to_reproduce": {}, "impact": {},
		"suggested_fix": {}, "cve_requested": {}, "disclosure_days": {}, "credit_preference": {}, "type": {}, "reported_url": {},
		"reason": {}, "copyrighted_work": {}, "good_faith": {}, "accuracy": {}, "signature": {}, "request_kind": {},
		"coordinated_disclosure_agreement": {},
	}
	for name := range values {
		if _, ok := allowed[name]; !ok {
			return false
		}
	}
	return true
}

func validContactFieldsForType(values url.Values, reportType, step string) bool {
	common := map[string]struct{}{"csrf_token": {}, "form_token": {}, "website": {}, "step": {}, "name": {}, "email": {}}
	if step == "confirm" {
		common["review_token"] = struct{}{}
		common["confirmed"] = struct{}{}
	} else {
		common["captcha_answer"] = struct{}{}
		common["captcha_id"] = struct{}{}
		common["captcha_response"] = struct{}{}
		common["g-recaptcha-response"] = struct{}{}
		common["h-captcha-response"] = struct{}{}
	}
	switch reportType {
	case "abuse":
		common["subject"], common["message"], common["type"] = struct{}{}, struct{}{}, struct{}{}
		common["reported_url"], common["reason"] = struct{}{}, struct{}{}
	case "dmca":
		common["subject"], common["message"], common["type"] = struct{}{}, struct{}{}, struct{}{}
		common["reported_url"], common["copyrighted_work"], common["good_faith"], common["accuracy"], common["signature"] = struct{}{}, struct{}{}, struct{}{}, struct{}{}, struct{}{}
	case "privacy":
		common["subject"], common["message"], common["type"] = struct{}{}, struct{}{}, struct{}{}
		common["request_kind"] = struct{}{}
	case "security":
		for _, field := range []string{"security_id", "credit_handle", "researcher_gpg", "affected_component", "affected_endpoint", "severity", "summary", "steps_to_reproduce", "impact", "suggested_fix", "cve_requested", "disclosure_days", "credit_preference", "coordinated_disclosure_agreement"} {
			common[field] = struct{}{}
		}
	default:
		return false
	}
	for name := range values {
		if _, ok := common[name]; !ok {
			return false
		}
	}
	return true
}

// ContactFormResponse describes the contact form to a non-browser client, so
// our CLI can render the same submission form the HTML page offers. The field
// list mirrors the form fields ServerContactHandler's POST branch reads.
type ContactFormResponse struct {
	Method              string         `json:"-"`
	Action              string         `json:"-"`
	Fields              []ContactField `json:"fields"`
	Types               []string       `json:"types"`
	FieldNames          []string       `json:"-"`
	Captcha             ContactCaptcha `json:"captcha"`
	FormToken           string         `json:"form_token"`
	SecurityURL         string         `json:"security_url"`
	AbuseEmail          string         `json:"abuse_email"`
	CaptchaQuestion     string         `json:"-"`
	CaptchaToken        string         `json:"-"`
	CaptchaProvider     string         `json:"-"`
	CaptchaSiteKey      string         `json:"-"`
	SecurityReportMode  bool           `json:"-"`
	Review              *ContactReview `json:"review,omitempty"`
	ReviewToken         string         `json:"review_token,omitempty"`
	ConfirmAfterSeconds int            `json:"confirm_after_seconds,omitempty"`
}

type ContactReview struct {
	Type    string `json:"type"`
	Email   string `json:"email"`
	Subject string `json:"subject"`
}

type ContactField struct {
	Name          string                           `json:"name"`
	Type          string                           `json:"type"`
	Required      bool                             `json:"required"`
	MaxLength     *int                             `json:"max_length"`
	RequiredWhen  *ContactFieldCondition           `json:"required_when"`
	MaxLengthWhen []ContactFieldMaxLengthCondition `json:"max_length_when"`
	Options       []string                         `json:"options,omitempty"`
}

type ContactFieldCondition struct {
	Field  string   `json:"field"`
	Equals string   `json:"equals,omitempty"`
	In     []string `json:"in,omitempty"`
}

type ContactFieldMaxLengthCondition struct {
	Prefix    string `json:"prefix"`
	MaxLength int    `json:"max_length"`
}

type ContactCaptcha struct {
	Provider  string          `json:"provider"`
	SiteKey   string          `json:"site_key,omitempty"`
	CaptchaID string          `json:"captcha_id,omitempty"`
	Question  string          `json:"question,omitempty"`
	Fallback  *ContactCaptcha `json:"fallback,omitempty"`
}

// buildContactFormResponse returns the contact form description served to
// non-browser clients on GET /server/contact.
func buildContactFormResponse() ContactFormResponse {
	names := contactReportFieldNames(false)
	return ContactFormResponse{
		Method:     http.MethodPost,
		Action:     "/api/v1/server/contact",
		Fields:     contactFieldsForNames(names),
		FieldNames: names,
		Types:      []string{"abuse", "dmca", "privacy"},
	}
}

func contactReportFieldNames(securityMode bool) []string {
	if securityMode {
		return []string{"form_token", "website", "step", "review_token", "confirmed", "name", "email", "security_id", "researcher_gpg", "affected_component", "affected_endpoint", "severity", "summary", "steps_to_reproduce", "impact", "suggested_fix", "cve_requested", "disclosure_days", "credit_preference", "credit_handle", "coordinated_disclosure_agreement", "captcha"}
	}
	return []string{"form_token", "website", "step", "review_token", "confirmed", "name", "email", "subject", "message", "type", "reported_url", "reason", "copyrighted_work", "good_faith", "accuracy", "signature", "request_kind", "captcha"}
}

// ContactFormDefinition returns the request-specific public form metadata used
// by the REST and GraphQL renderings.
func (h *PagesHandler) ContactFormDefinition(r *http.Request) ContactFormResponse {
	data := h.NewPageData(r)
	provider, question, challenge := h.newContactCaptcha(r, time.Now())
	form := buildContactFormResponse()
	form.Action = "/api/" + h.apiVersion() + "/server/contact"
	form.FormToken = h.newContactFormToken(time.Now())
	form.Captcha = h.contactCaptchaDescriptor(provider, question, challenge)
	form.SecurityURL = netutil.BuildURL(r, h.Trust, "/server/security")
	form.AbuseEmail = data.AbuseEmail
	form.Types = append([]string(nil), form.Types...)
	if securityID := normalizeTextInput(r.URL.Query().Get("security_id")); securityID != "" {
		if valid, err := h.validSecurityID(securityID); err == nil && valid {
			form.Fields = contactFieldsForNames(contactReportFieldNames(true))
			form.Types = append(form.Types, "security")
		}
	}
	return form
}

func contactFieldsForNames(names []string) []ContactField {
	fields := make([]ContactField, 0, len(names))
	for _, name := range names {
		typeName, required := "text", false
		switch name {
		case "form_token", "name", "email", "subject", "message", "type", "captcha", "affected_component", "severity", "summary", "steps_to_reproduce", "impact", "credit_preference", "coordinated_disclosure_agreement":
			required = true
		}
		switch name {
		case "website":
			typeName = "hidden"
		case "form_token", "step", "review_token", "security_id":
			typeName = "hidden"
		case "email":
			typeName = "email"
		case "type", "reason", "request_kind", "severity", "credit_preference":
			typeName = "select"
		case "message", "summary", "steps_to_reproduce", "impact", "suggested_fix", "copyrighted_work":
			typeName = "textarea"
		case "cve_requested", "coordinated_disclosure_agreement", "good_faith", "accuracy", "confirmed":
			typeName = "checkbox"
		case "captcha":
			typeName = "captcha"
		}
		field := ContactField{Name: name, Type: typeName, Required: required, MaxLength: contactFieldMaxLength(name)}
		switch name {
		case "type":
			field.Options = []string{"abuse", "dmca", "privacy"}
			for _, fieldName := range names {
				if fieldName == "security_id" {
					field.Options = append(field.Options, "security")
					break
				}
			}
		case "reason":
			field.Options = []string{"illegal_content", "terms_violation", "harassment", "malware_phishing", "other"}
		case "request_kind":
			field.Options = []string{"access", "export", "deletion", "correction", "opt_out", "other"}
		case "severity":
			field.Options = []string{"critical", "high", "medium", "low", "informational"}
		case "credit_preference":
			field.Options = []string{"real_name", "handle", "no", "anonymous"}
		}
		switch name {
		case "reported_url":
			field.RequiredWhen = &ContactFieldCondition{Field: "type", In: []string{"abuse", "dmca"}}
		case "reason":
			field.RequiredWhen = &ContactFieldCondition{Field: "type", Equals: "abuse"}
		case "copyrighted_work", "good_faith", "accuracy", "signature":
			field.RequiredWhen = &ContactFieldCondition{Field: "type", Equals: "dmca"}
		case "request_kind":
			field.RequiredWhen = &ContactFieldCondition{Field: "type", Equals: "privacy"}
		case "credit_handle":
			field.RequiredWhen = &ContactFieldCondition{Field: "credit_preference", Equals: "handle"}
		case "researcher_gpg":
			field.MaxLengthWhen = []ContactFieldMaxLengthCondition{{Prefix: "https://", MaxLength: 2048}}
		}
		fields = append(fields, field)
	}
	return fields
}

func contactFieldMaxLength(name string) *int {
	var limit int
	switch name {
	case "name":
		limit = 100
	case "handle", "credit_handle":
		limit = 100
	case "email":
		limit = 254
	case "subject", "summary":
		limit = 200
	case "message":
		limit = 5000
	case "reported_url":
		limit = 2048
	case "copyrighted_work":
		limit = 2000
	case "signature":
		limit = 100
	case "researcher_gpg":
		limit = 16384
	case "affected_component":
		limit = 255
	case "affected_endpoint":
		limit = 2048
	case "steps_to_reproduce":
		limit = 10000
	case "impact", "suggested_fix":
		limit = 5000
	default:
		return nil
	}
	return &limit
}

type contactLengthViolation struct {
	Field     string `json:"field"`
	Rule      string `json:"rule"`
	MaxLength int    `json:"max_length"`
}

func contactFieldLengthViolation(req ContactRequest, securityMode bool) *contactLengthViolation {
	fields := []struct{ name, value string }{
		{"name", req.Name}, {"email", req.Email}, {"subject", req.Subject}, {"message", req.Message},
		{"reported_url", req.ReportedURL}, {"reason", req.Reason}, {"copyrighted_work", req.CopyrightedWork}, {"signature", req.Signature}, {"request_kind", req.RequestKind},
	}
	if securityMode {
		fields = append(fields,
			struct{ name, value string }{"credit_handle", req.Handle},
			struct{ name, value string }{"researcher_gpg", req.ResearcherGPG},
			struct{ name, value string }{"affected_component", req.AffectedComponent},
			struct{ name, value string }{"affected_endpoint", req.AffectedEndpoint},
			struct{ name, value string }{"summary", req.Summary},
			struct{ name, value string }{"steps_to_reproduce", req.StepsToReproduce},
			struct{ name, value string }{"impact", req.Impact},
			struct{ name, value string }{"suggested_fix", req.SuggestedFix},
		)
	} else {
		fields = append(fields, struct{ name, value string }{"subject", req.Subject}, struct{ name, value string }{"message", req.Message})
	}
	for _, field := range fields {
		limit := contactFieldMaxLength(field.name)
		if limit == nil {
			continue
		}
		value := strings.TrimSpace(field.value)
		maximum := *limit
		if field.name == "researcher_gpg" && strings.HasPrefix(value, "https://") && maximum > 2048 {
			maximum = 2048
		}
		if len([]rune(value)) > maximum {
			return &contactLengthViolation{Field: field.name, Rule: "max_length", MaxLength: maximum}
		}
	}
	return nil
}

// ContactRequest for POST submissions
type ContactRequest struct {
	Website              string `json:"website,omitempty"`
	FormToken            string `json:"form_token"`
	Name                 string `json:"name"`
	Handle               string `json:"credit_handle,omitempty"`
	Email                string `json:"email"`
	Subject              string `json:"subject"`
	Message              string `json:"message"`
	Type                 string `json:"type"`
	ReportedURL          string `json:"reported_url,omitempty"`
	Reason               string `json:"reason,omitempty"`
	CopyrightedWork      string `json:"copyrighted_work,omitempty"`
	GoodFaith            bool   `json:"good_faith,omitempty"`
	Accuracy             bool   `json:"accuracy,omitempty"`
	Signature            string `json:"signature,omitempty"`
	RequestKind          string `json:"request_kind,omitempty"`
	Step                 string `json:"step,omitempty"`
	ReviewToken          string `json:"review_token,omitempty"`
	Confirmed            bool   `json:"confirmed,omitempty"`
	SecurityID           string `json:"security_id,omitempty"`
	ResearcherGPG        string `json:"researcher_gpg,omitempty"`
	AffectedComponent    string `json:"affected_component,omitempty"`
	AffectedEndpoint     string `json:"affected_endpoint,omitempty"`
	Severity             string `json:"severity,omitempty"`
	Summary              string `json:"summary,omitempty"`
	StepsToReproduce     string `json:"steps_to_reproduce,omitempty"`
	Impact               string `json:"impact,omitempty"`
	SuggestedFix         string `json:"suggested_fix,omitempty"`
	CVERequested         bool   `json:"cve_requested,omitempty"`
	DisclosureDays       string `json:"disclosure_days,omitempty"`
	CreditPreference     string `json:"credit_preference,omitempty"`
	CoordinatedAgreement bool   `json:"coordinated_disclosure_agreement,omitempty"`
	CaptchaAnswer        string `json:"captcha_answer,omitempty"`
	CaptchaID            string `json:"captcha_id,omitempty"`
	CaptchaResponse      string `json:"captcha_response,omitempty"`
}

// ContactResponse for JSON API
type ContactResponse struct {
	Success    bool   `json:"success"`
	Message    string `json:"message"`
	TrackingID string `json:"tracking_id,omitempty"`
}

// APIV1ServerContactHandler handles POST /api/v1/server/contact
func (h *PagesHandler) APIV1ServerContactHandler(w http.ResponseWriter, r *http.Request) {
	if !h.contactPageEnabled() {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		SendAPIResponseOK(w, h.ContactFormDefinition(r), nil)
		return
	}
	if r.Method != http.MethodPost {
		SendAPIResponseErrorForRequest(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed", nil)
		return
	}
	if retry := h.contactBan(h.clientIP(r), r, time.Now()); retry > 0 {
		w.Header().Set("Retry-After", contactRetryAfter(&contactRateLimitError{RetryAfter: retry}))
		h.logContactBlock(r, "banned")
		SendAPIResponseErrorForRequest(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "errors.rate_limited", nil)
		return
	}
	var req ContactRequest
	r.Body = http.MaxBytesReader(w, r.Body, maxContactRequestBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		h.logContactBlock(r, "shape")
		SendAPIResponseErrorForRequest(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.bad_request", nil)
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		h.logContactBlock(r, "shape")
		SendAPIResponseErrorForRequest(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.bad_request", nil)
		return
	}
	req.Website = normalizeTextInput(req.Website)
	req.FormToken = normalizeTextInput(req.FormToken)
	req.Name = normalizeTextInput(req.Name)
	req.Email = normalizeTextInput(req.Email)
	req.Subject = normalizeTextInput(req.Subject)
	req.Message = normalizeTextInput(req.Message)
	req.Type = normalizeTextInput(req.Type)
	req.ReportedURL = normalizeTextInput(req.ReportedURL)
	req.Reason = normalizeTextInput(req.Reason)
	req.CopyrightedWork = normalizeTextInput(req.CopyrightedWork)
	req.Signature = normalizeTextInput(req.Signature)
	req.RequestKind = normalizeTextInput(req.RequestKind)
	req.Step = normalizeTextInput(req.Step)
	req.ReviewToken = normalizeTextInput(req.ReviewToken)
	req.SecurityID = normalizeTextInput(req.SecurityID)
	req.Handle = normalizeTextInput(req.Handle)
	req.ResearcherGPG = normalizeTextInput(req.ResearcherGPG)
	req.AffectedComponent = normalizeTextInput(req.AffectedComponent)
	req.AffectedEndpoint = normalizeTextInput(req.AffectedEndpoint)
	req.Severity = normalizeTextInput(req.Severity)
	req.Summary = normalizeTextInput(req.Summary)
	req.StepsToReproduce = normalizeTextInput(req.StepsToReproduce)
	req.Impact = normalizeTextInput(req.Impact)
	req.SuggestedFix = normalizeTextInput(req.SuggestedFix)
	req.DisclosureDays = normalizeTextInput(req.DisclosureDays)
	req.CreditPreference = normalizeTextInput(req.CreditPreference)
	req.CaptchaAnswer = normalizeTextInput(req.CaptchaAnswer)
	req.CaptchaID = normalizeTextInput(req.CaptchaID)
	req.CaptchaResponse = normalizeTextInput(req.CaptchaResponse)
	securityMode := false
	if req.SecurityID != "" && h.DB != nil {
		valid, err := h.validSecurityID(req.SecurityID)
		securityMode = err == nil && valid
		if securityMode && req.Type == "" {
			req.Type = "security"
		}
		if (err != nil || !valid) && h.SecurityLogger != nil {
			h.logInvalidSecurityID(r, req.SecurityID)
		}
	}
	if violation := contactFieldLengthViolation(req, securityMode); violation != nil {
		h.logContactBlock(r, "shape")
		SendAPIResponseErrorForRequest(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "errors.bad_request", map[string]any{
			"field": violation.Field, "rule": violation.Rule, "max_length": violation.MaxLength,
		})
		return
	}
	result := h.processContactStep(r, req)
	if result.FormToken == "" {
		result.FormToken = h.newContactFormToken(time.Now())
	}
	if result.CaptchaProvider == "" {
		result.CaptchaProvider, result.CaptchaQuestion, result.CaptchaToken = h.newContactCaptcha(r, time.Now())
	}
	if result.Status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", result.Message)
		SendAPIResponseErrorForRequest(w, r, result.Status, "RATE_LIMITED", "errors.rate_limited", nil)
		return
	}
	if result.Kind == "review" {
		SendAPIResponseOK(w, contactAPIReviewResponse{
			Review:              ContactReview{Type: req.Type, Email: req.Email, Subject: req.Subject},
			ReviewToken:         result.ReviewToken,
			FormToken:           result.FormToken,
			ConfirmAfterSeconds: result.ConfirmAfterSeconds,
			Captcha:             h.contactCaptchaDescriptor(result.CaptchaProvider, result.CaptchaQuestion, result.CaptchaToken),
		}, nil)
		return
	}
	if result.Kind == "done" {
		response := ContactResponse{Success: true, Message: h.contactSuccessMessage(r.Context()), TrackingID: result.TrackingID}
		if req.Type == "security" {
			response.Message = securityReportSuccessMessage(i18n.DetectLocale(r), result.SecurityAckSent, result.TrackingID)
		}
		SendAPIResponseOK(w, response, nil)
		return
	}
	if result.Kind == "form" {
		form := h.ContactFormDefinition(r)
		form.FormToken = result.FormToken
		SendAPIResponseOK(w, form, nil)
		return
	}
	if result.Status == 0 {
		result.Status = http.StatusBadRequest
	}
	if result.Status == http.StatusServiceUnavailable {
		SendAPIResponseErrorForRequest(w, r, result.Status, "MAINTENANCE", "errors.maintenance_mode", map[string]any{"form_token": result.FormToken})
		return
	}
	details := map[string]any{
		"form_token": result.FormToken,
		"captcha":    h.contactCaptchaDescriptor(result.CaptchaProvider, result.CaptchaQuestion, result.CaptchaToken),
	}
	status := result.Status
	if status == http.StatusBadRequest {
		status = http.StatusUnprocessableEntity
	}
	SendAPIResponseErrorForRequest(w, r, status, "VALIDATION_FAILED", "errors.bad_request", details)
}

func (h *PagesHandler) contactSuccessMessage(ctx context.Context) string {
	if h.Config != nil && strings.TrimSpace(h.Config.Server.Pages.Contact.SuccessMessage) != "" {
		return h.Config.Server.Pages.Contact.SuccessMessage
	}
	return i18n.T(ctx, "contact.success")
}

type contactAPIReviewResponse struct {
	Review              ContactReview  `json:"review"`
	ReviewToken         string         `json:"review_token"`
	FormToken           string         `json:"form_token"`
	ConfirmAfterSeconds int            `json:"confirm_after_seconds"`
	Captcha             ContactCaptcha `json:"captcha"`
}

func validStandardContactRequest(req ContactRequest) bool {
	if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.Email) == "" {
		return false
	}
	if req.Type != "security" && (strings.TrimSpace(req.Subject) == "" || strings.TrimSpace(req.Message) == "") {
		return false
	}
	_, err := mail.ParseAddress(req.Email)
	return err == nil
}

func (h *PagesHandler) validSecurityID(candidate string) (bool, error) {
	if candidate == "" || h.DB == nil {
		return false, nil
	}
	return security.IsValidSecurityID(h.DB, candidate, time.Now())
}

func (h *PagesHandler) logInvalidSecurityID(r *http.Request, supplied string) {
	digest := sha256.Sum256([]byte(supplied))
	userAgent := strings.TrimSpace(r.UserAgent())
	if len(userAgent) > 256 {
		userAgent = userAgent[:256]
	}
	prefix := hex.EncodeToString(digest[:4])
	if h.SecurityLogger != nil {
		h.SecurityLogger(fmt.Sprintf("security.security_id_invalid user_agent=%q security_id_sha256_prefix=%s", userAgent, prefix), h.clientIP(r))
	}
	if h.SecurityAuditLogger != nil {
		h.SecurityAuditLogger(r, "security.security_id_invalid", "warn", "failure", map[string]any{"security_id_sha256_prefix": prefix})
	}
}

func newSimpleCaptcha(parent context.Context, db *dbstore.Store, now time.Time) (string, string, error) {
	if db == nil {
		return "", "", fmt.Errorf("captcha secret database unavailable")
	}
	first, err := cryptorand.Int(cryptorand.Reader, big.NewInt(20))
	if err != nil {
		return "", "", err
	}
	second, err := cryptorand.Int(cryptorand.Reader, big.NewInt(20))
	if err != nil {
		return "", "", err
	}
	first.Add(first, big.NewInt(1))
	second.Add(second, big.NewInt(1))
	operator, err := cryptorand.Int(cryptorand.Reader, big.NewInt(2))
	if err != nil {
		return "", "", err
	}
	translationKey := "contact.captcha_addition"
	answerValue := new(big.Int).Add(first, second)
	if operator.Int64() == 1 {
		translationKey = "contact.captcha_subtraction"
		if first.Cmp(second) < 0 {
			first, second = second, first
		}
		answerValue.Sub(first, second)
	}
	tokenBytes := make([]byte, 24)
	if _, err := cryptorand.Read(tokenBytes); err != nil {
		return "", "", err
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	secret, err := security.GetOrCreateSecret(db, security.SecretCSRFTokenSecret)
	if err != nil {
		return "", "", err
	}
	answer := answerValue.String()
	answerHash := simpleCaptchaAnswerHash(secret, answer)
	cleanupCtx, cancelCleanup := context.WithTimeout(parent, 10*time.Second)
	_, err = db.ExecContext(cleanupCtx, `DELETE FROM captcha_challenges WHERE id IN (SELECT id FROM captcha_challenges WHERE expires_at <= ? LIMIT 500)`, now.UTC())
	cancelCleanup()
	if err != nil {
		return "", "", err
	}
	writeCtx, cancelWrite := context.WithTimeout(parent, 10*time.Second)
	defer cancelWrite()
	if _, err := db.ExecContext(writeCtx, `INSERT INTO captcha_challenges (id, answer_hash, expires_at)
VALUES (?, ?, ?)`, token, hex.EncodeToString(answerHash), now.UTC().Add(10*time.Minute)); err != nil {
		return "", "", err
	}
	return i18n.TranslateFormat(i18n.LangFromContext(parent), translationKey,
		"first", fmt.Sprintf("%d", first.Int64()),
		"second", fmt.Sprintf("%d", second.Int64())), token, nil
}

func verifySimpleCaptcha(parent context.Context, db *dbstore.Store, token, answer string, now time.Time) bool {
	if db == nil || token == "" || strings.TrimSpace(answer) == "" {
		return false
	}
	decodedID, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decodedID) != 24 || len(token) != 32 {
		return false
	}
	secret, err := security.GetOrCreateSecret(db, security.SecretCSRFTokenSecret)
	if err != nil {
		return false
	}
	var storedHash string
	writeCtx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	err = db.Write(writeCtx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(writeCtx, `SELECT answer_hash FROM captcha_challenges
WHERE id = ? AND expires_at > ?`, token, now.UTC()).Scan(&storedHash); err != nil {
			return err
		}
		result, err := tx.ExecContext(writeCtx, `DELETE FROM captcha_challenges
WHERE id = ? AND expires_at > ?`, token, now.UTC())
		if err != nil {
			return err
		}
		deleted, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if deleted != 1 {
			return sql.ErrNoRows
		}
		return nil
	})
	if err != nil {
		return false
	}
	answerHash := simpleCaptchaAnswerHash(secret, strings.TrimSpace(answer))
	return hmac.Equal([]byte(storedHash), []byte(hex.EncodeToString(answerHash)))
}

func simpleCaptchaAnswerHash(secret []byte, answer string) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(answer))
	return mac.Sum(nil)
}

func (h *PagesHandler) configuredContactCaptchaProvider() string {
	if h.Config == nil {
		return "simple"
	}
	provider := strings.ToLower(strings.TrimSpace(h.Config.Server.Pages.Contact.Captcha))
	switch provider {
	case "recaptcha", "hcaptcha":
		if strings.TrimSpace(h.Config.Server.Pages.Contact.CaptchaSiteKey) == "" || strings.TrimSpace(h.Config.Server.Pages.Contact.CaptchaSecretKey) == "" {
			return "simple"
		}
		return provider
	default:
		return "simple"
	}
}

func (h *PagesHandler) contactCaptchaProvider(r *http.Request) string {
	if netutil.IsTorRequest(r, h.Trust) || netutil.IsI2PRequest(r, h.Trust) {
		return "simple"
	}
	return h.configuredContactCaptchaProvider()
}

var errCaptchaProviderUnavailable = errors.New("captcha provider unavailable")

func (h *PagesHandler) newContactCaptcha(r *http.Request, now time.Time) (string, string, string) {
	provider := h.contactCaptchaProvider(r)
	question, token, _ := newSimpleCaptcha(r.Context(), h.DB, now)
	return provider, question, token
}

func (h *PagesHandler) contactCaptchaDescriptor(provider, question, token string) ContactCaptcha {
	descriptor := ContactCaptcha{Provider: provider}
	if provider == "simple" {
		descriptor.CaptchaID = token
		descriptor.Question = question
		return descriptor
	}
	if h.Config != nil {
		descriptor.SiteKey = h.Config.Server.Pages.Contact.CaptchaSiteKey
	}
	descriptor.Fallback = &ContactCaptcha{Provider: "simple", CaptchaID: token, Question: question}
	return descriptor
}

func (h *PagesHandler) verifyContactCaptcha(r *http.Request, captchaID, answer, responseToken string, now time.Time) (bool, error) {
	provider := h.contactCaptchaProvider(r)
	if responseToken == "" {
		return verifySimpleCaptcha(r.Context(), h.DB, captchaID, answer, now), nil
	}
	if provider == "simple" || h.Config == nil {
		return false, nil
	}
	endpoint := ""
	values := url.Values{}
	values.Set("secret", h.Config.Server.Pages.Contact.CaptchaSecretKey)
	values.Set("response", strings.TrimSpace(responseToken))
	switch provider {
	case "recaptcha":
		endpoint = "https://www.google.com/recaptcha/api/siteverify"
		if remoteIP := h.captchaRemoteIP(r); remoteIP != "" {
			values.Set("remoteip", remoteIP)
		}
	case "hcaptcha":
		endpoint = "https://api.hcaptcha.com/siteverify"
	default:
		return false, nil
	}
	request, err := http.NewRequestWithContext(r.Context(), http.MethodPost, endpoint, strings.NewReader(values.Encode()))
	if err != nil {
		return false, errCaptchaProviderUnavailable
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("User-Agent", commonversion.ServerUserAgent())
	if requestID := r.Header.Get("X-Request-ID"); requestID != "" {
		request.Header.Set("X-Request-ID", requestID)
	}
	client := tor.NewHTTPClient(5 * time.Second)
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	response, err := httpretry.Do(r.Context(), client, request, 3, time.Second, false)
	if err != nil {
		return false, errCaptchaProviderUnavailable
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return false, errCaptchaProviderUnavailable
	}
	var result struct {
		Success bool `json:"success"`
	}
	if json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&result) != nil {
		return false, errCaptchaProviderUnavailable
	}
	return result.Success, nil
}

func (h *PagesHandler) submitSecurityReport(r *http.Request, req ContactRequest) (string, bool, error) {
	if !validateContactReportShape(req) {
		h.logContactBlock(r, "shape")
		return "", false, fmt.Errorf("security report shape validation failed")
	}
	if contactFieldLengthViolation(req, true) != nil {
		h.logContactBlock(r, "shape")
		return "", false, fmt.Errorf("security report field exceeds the maximum length")
	}
	if h.DB == nil || h.Config == nil || req.Name == "" || req.Email == "" || req.AffectedComponent == "" ||
		req.Summary == "" || req.StepsToReproduce == "" || req.Impact == "" || !req.CoordinatedAgreement ||
		!validCreditPreference(req.CreditPreference) || req.CreditPreference == "handle" && req.Handle == "" || !validSecuritySeverity(req.Severity) {
		return "", false, fmt.Errorf("security report validation failed")
	}
	if _, err := mail.ParseAddress(req.Email); err != nil || strings.ContainsAny(req.Email, ",;<>\r\n") {
		return "", false, fmt.Errorf("invalid reporter email")
	}
	days := 90
	if req.DisclosureDays != "" {
		parsed, err := strconv.Atoi(req.DisclosureDays)
		if err != nil || parsed < 1 || parsed > 365 {
			return "", false, fmt.Errorf("invalid disclosure timeline")
		}
		days = parsed
	}
	idWindow, valid, err := security.SecurityIDWindow(h.DB, req.SecurityID, time.Now())
	if err != nil || !valid {
		return "", false, fmt.Errorf("security report token invalid")
	}
	var researcherKey []byte
	if req.ResearcherGPG != "" {
		if strings.HasPrefix(req.ResearcherGPG, "https://") {
			keyData, _, fetchErr := urlutil.FetchRemoteImage(r.Context(), req.ResearcherGPG, urlutil.FetchRemoteImageConfig{
				MaxSize: 1 << 20, Timeout: 15 * time.Second,
				AllowedTypes:   []string{"application/pgp-keys", "application/octet-stream", "text/plain"},
				AllowedSchemes: []string{"https"},
			})
			if fetchErr != nil {
				return "", false, fmt.Errorf("fetch researcher public key: %w", fetchErr)
			}
			researcherKey = keyData
		} else {
			researcherKey = []byte(req.ResearcherGPG)
		}
		if _, validateErr := pgp.EncryptFor(string(researcherKey), []byte("IPGaze security report acknowledgment key validation.")); validateErr != nil {
			return "", false, fmt.Errorf("invalid researcher public key: %w", validateErr)
		}
	}
	content := map[string]any{
		"name": req.Name, "email": req.Email, "researcher_gpg": string(researcherKey),
		"affected_component": req.AffectedComponent, "affected_endpoint": req.AffectedEndpoint,
		"severity": req.Severity, "summary": req.Summary, "steps_to_reproduce": req.StepsToReproduce,
		"impact": req.Impact, "suggested_fix": req.SuggestedFix, "cve_requested": req.CVERequested,
		"disclosure_days": days, "credit_preference": req.CreditPreference,
		"app_version": h.Version, "commit_hash": h.CommitID,
		"timestamp": time.Now().UTC().Format(time.RFC3339), "request_user_agent": r.UserAgent(),
	}
	plain, err := json.Marshal(content)
	if err != nil {
		return "", false, fmt.Errorf("encode report: %w", err)
	}
	trackingID, err := security.NewSecurityTrackingID()
	if err != nil {
		return "", false, err
	}
	accessToken, accessTokenHash, err := security.NewSecurityAccessToken()
	if err != nil {
		return "", false, err
	}
	resolved := h.resolveContactRole(r, "security")
	researcherLanguage := i18n.DetectLocaleFromCookieOrHeader(r)
	appURL := strings.TrimSuffix(netutil.BuildURL(r, h.Trust, ""), "/")
	statusURL := appURL + "/server/security/report/" + url.PathEscape(trackingID) + "?token=" + url.QueryEscape(accessToken)
	ackSubject, ackBody := "", ""
	if h.EmailMgr != nil && h.EmailMgr.IsEnabled() {
		appName := "IPGaze"
		if h.Config != nil && strings.TrimSpace(h.Config.Server.Branding.Title) != "" {
			appName = strings.TrimSpace(h.Config.Server.Branding.Title)
		}
		ackMessage := translateWithLocale(researcherLanguage, "security.report_email_body", "tracking_id", trackingID, "status_url", statusURL)
		ackSubject, ackBody, err = h.EmailMgr.RenderLocalizedTemplate("security_report_ack", researcherLanguage, map[string]string{
			"app_name": appName, "tracking_id": trackingID, "status_url": statusURL, "message": ackMessage,
		})
		if err != nil {
			ackBody = ""
		}
		if ackBody != "" && len(researcherKey) > 0 {
			ackBody, err = encryptResearcherAcknowledgment(string(researcherKey), ackBody)
			if err != nil {
				ackBody = ""
			}
		}
	}
	var ciphertext []byte
	encryption := "aes-256-gcm"
	usePGP := false
	if h.PGPPublicKeyPath != "" {
		_, statErr := os.Lstat(h.PGPPublicKeyPath)
		if statErr == nil {
			usePGP = true
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return "", false, fmt.Errorf("security report PGP key is unavailable")
		}
	}
	if !usePGP {
		key, decodeErr := base64.StdEncoding.DecodeString(h.Config.Security.EncryptionKey)
		if decodeErr != nil || len(key) != 32 {
			return "", false, fmt.Errorf("security report encryption key is unavailable")
		}
		ciphertext, err = security.EncryptWithSecret(key, plain, "security-reports")
		if err != nil {
			return "", false, fmt.Errorf("encrypt security report: %w", err)
		}
	}
	creditName := ""
	switch req.CreditPreference {
	case "real_name":
		creditName = req.Name
	case "handle":
		creditName = req.Handle
	}
	contactPlain, err := json.Marshal(security.SecurityReportContact{Email: req.Email, ResearcherGPG: string(researcherKey)})
	if err != nil {
		return "", false, fmt.Errorf("encode security report contact: %w", err)
	}
	contactKey, err := base64.StdEncoding.DecodeString(h.Config.Security.EncryptionKey)
	if err != nil || len(contactKey) != 32 {
		return "", false, fmt.Errorf("security report contact encryption key is unavailable")
	}
	contactCiphertext, err := security.EncryptWithSecret(contactKey, contactPlain, "security-report-contact")
	if err != nil {
		return "", false, fmt.Errorf("encrypt security report contact: %w", err)
	}
	rateReservation, rateErr := h.reserveContactRate(h.clientIP(r), req.Email, r, time.Now())
	if rateErr != nil {
		return "", false, rateErr
	}
	defer rateReservation.rollback()
	report := security.SecurityReportMetadata{
		TrackingID: trackingID, IDWindow: idWindow, Ciphertext: ciphertext, Encryption: encryption,
		ContactCiphertext: contactCiphertext, ResearcherLanguage: researcherLanguage,
		Severity: req.Severity, Component: req.AffectedComponent, AffectedComponent: req.AffectedComponent,
		CVERequested:     req.CVERequested,
		CreditPreference: req.CreditPreference, CreditName: creditName,
		AccessTokenHash: accessTokenHash,
	}
	if usePGP {
		ciphertext, err = pgp.EncryptAndStoreSecurityReport(r.Context(), h.DB, h.PGPPublicKeyPath, plain, report)
		if err != nil {
			return "", false, err
		}
		encryption = "pgp"
	} else if err := security.StoreSecurityReport(h.DB, report); err != nil {
		return "", false, err
	}
	rateReservation.commit()
	acknowledgmentSent := false
	if ackBody != "" && h.EmailMgr != nil && h.EmailMgr.IsEnabled() {
		if sendErr := h.EmailMgr.SendDirect(&email.Message{To: []string{req.Email}, Subject: ackSubject, Body: ackBody, PlainTextOnly: true}); sendErr != nil {
			if h.SecurityLogger != nil {
				h.SecurityLogger("security.report_acknowledgment_failed tracking_id="+trackingID, h.clientIP(r))
			}
		} else {
			acknowledgmentSent = true
		}
	}
	notified := false
	if resolved.Email != "" && h.EmailMgr != nil && h.EmailMgr.IsEnabled() {
		notification := &email.Message{To: []string{resolved.Email}, Subject: translateWithLocale("en", "security.report_notification_subject", "tracking_id", trackingID), Body: string(ciphertext)}
		if h.Config != nil && strings.TrimSpace(h.Config.Server.Contact.Security.Email) == "" {
			notification.Body = securityReportNotificationSummary(trackingID, req.Severity, req.AffectedComponent)
		} else if encryption == "aes-256-gcm" {
			notification.Body = translateWithLocale("en", "security.report_notification_body")
			notification.Attachments = []email.Attachment{{Filename: trackingID + ".enc", ContentType: "application/octet-stream", Data: ciphertext}}
		}
		if sendErr := h.EmailMgr.SendDirect(notification); sendErr != nil {
			if h.SecurityLogger != nil {
				h.SecurityLogger("security.report_notification_failed tracking_id="+trackingID, h.clientIP(r))
			}
		} else {
			notified = true
		}
	}
	targets := contactWebhookTargets(resolved)
	if contactWebhookTargetsConfigured(targets) {
		appName := strings.TrimSpace(h.Config.Server.Branding.Title)
		if appName == "" {
			appName = "IPGaze"
		}
		dispatch := h.dispatchNotification
		if dispatch == nil {
			dispatch = notify.Dispatch
		}
		dispatch(targets, notify.Event{
			Name:           "security.report_received",
			Subject:        fmt.Sprintf("[%s security] report received", appName),
			Body:           securityReportNotificationSummary(trackingID, req.Severity, req.AffectedComponent),
			Level:          notify.LevelInfo,
			Role:           "security",
			ProjectName:    appName,
			ProjectVersion: h.Version,
			TrackingID:     trackingID,
			RequestID:      r.Header.Get("X-Request-ID"),
		})
		notified = true
	}
	if h.SecurityLogger != nil {
		h.SecurityLogger(fmt.Sprintf("security.report_received tracking_id=%s notified=%t severity=%s component=%s", trackingID, notified, req.Severity, security.SanitizeReportComponent(req.AffectedComponent)), h.clientIP(r))
	}
	if h.SecurityAuditLogger != nil {
		h.SecurityAuditLogger(r, "security.report_received", "info", "success", map[string]any{
			"tracking_id": trackingID,
			"notified":    notified,
			"severity":    req.Severity,
			"component":   security.SanitizeReportComponent(req.AffectedComponent),
		})
	}
	return trackingID, acknowledgmentSent, nil
}

func securityReportNotificationSummary(trackingID, severity, component string) string {
	return fmt.Sprintf("Security report %s was received. Severity: %s. Affected component: %s. Full report content and researcher contact details are intentionally omitted.", trackingID, severity, security.SanitizeReportComponent(component))
}

func securityReportSuccessMessage(lang string, acknowledgmentSent bool, trackingID string) string {
	key := "contact.report_received_body"
	if acknowledgmentSent {
		key = "contact.report_received_ack_body"
	}
	return translateWithLocale(lang, key, "tracking_id", trackingID)
}

func encryptResearcherAcknowledgment(publicArmor, message string) (string, error) {
	data, err := pgp.EncryptFor(publicArmor, []byte(message))
	if err != nil {
		return "", fmt.Errorf("validate or encrypt researcher acknowledgment key: %w", err)
	}
	return string(data), nil
}

func validCreditPreference(value string) bool {
	switch value {
	case "real_name", "handle", "no", "anonymous":
		return true
	default:
		return false
	}
}

func validSecuritySeverity(value string) bool {
	switch value {
	case "critical", "high", "medium", "low", "informational":
		return true
	default:
		return false
	}
}

func (h *PagesHandler) renderContactError(w http.ResponseWriter, r *http.Request, status int) {
	h.renderContactErrorMessage(w, r, status, translateRequest(r, "contact.submit_error"))
}

func (h *PagesHandler) renderContactErrorMessage(w http.ResponseWriter, r *http.Request, status int, message string) {
	data := h.NewPageData(r)
	data.ContactFormToken = h.newContactFormToken(time.Now())
	data.ContactError = message
	if candidate := normalizeTextInput(r.FormValue("security_id")); candidate != "" {
		if valid, err := h.validSecurityID(candidate); err == nil && valid {
			data.SecurityReportMode = true
			data.SecurityID = candidate
		}
	}
	data.CaptchaProvider, data.CaptchaQuestion, data.CaptchaToken = h.newContactCaptcha(r, time.Now())
	if data.CaptchaProvider != "simple" && h.Config != nil {
		data.CaptchaSiteKey = h.Config.Server.Pages.Contact.CaptchaSiteKey
	}
	w.WriteHeader(status)
	form := buildContactFormResponse()
	form.FormToken = data.ContactFormToken
	form.CaptchaQuestion, form.CaptchaToken = data.CaptchaQuestion, data.CaptchaToken
	form.CaptchaProvider, form.CaptchaSiteKey = data.CaptchaProvider, data.CaptchaSiteKey
	form.SecurityReportMode = data.SecurityReportMode
	h.renderNegotiated(w, r, "contact.tmpl", data, form)
}

func translateRequest(r *http.Request, key string, replacements ...string) string {
	lang := i18n.DetectLocale(r)
	return translateWithLocale(lang, key, replacements...)
}

func translateWithLocale(lang, key string, replacements ...string) string {
	ctx := i18n.WithLang(context.Background(), lang)
	message := i18n.T(ctx, key)
	for index := 0; index+1 < len(replacements); index += 2 {
		message = strings.ReplaceAll(message, "{"+replacements[index]+"}", replacements[index+1])
	}
	return message
}

// clientIP uses the canonical trusted-proxy resolver for contact throttling,
// matching the identity used by the other per-client enforcement paths.
// captchaRemoteIP sends a validated network address, never a Tor circuit ID.
func (h *PagesHandler) captchaRemoteIP(r *http.Request) string {
	clientIP := netutil.GetClientIPWithResolver(r, h.Trust)
	if _, err := netip.ParseAddr(clientIP); err != nil {
		return ""
	}
	return clientIP
}

func (h *PagesHandler) clientIP(r *http.Request) string {
	return netutil.GetClientIdentifier(r, h.Trust)
}

// dispatchContactSubmission resolves the "general" contact role (AI.md PART
// 12) and sends req to its configured webhooks and, if SMTP is enabled, its
// email address. Webhook sends happen asynchronously in notify.Dispatch;
// email is sent synchronously but its result is not surfaced to the
// submitter, since the form submission itself has already succeeded from
// their perspective.
func (h *PagesHandler) dispatchContactSubmission(r *http.Request, req ContactRequest) {
	if h.Config == nil {
		return
	}
	role := "abuse"
	resolved := h.resolveContactRole(r, role)
	if req.Type == "privacy" {
		// DPO is a contact-only recipient. Privacy submissions use the
		// general role's webhook transports, with DPO email taking priority.
		role = "general"
		resolved = h.resolveContactRole(r, role)
		if dpoEmail := strings.TrimSpace(h.Config.Server.Contact.DPO.Email); dpoEmail != "" {
			resolved.Email = dpoEmail
		}
	}
	appURL := strings.TrimSuffix(netutil.BuildURL(r, h.Trust, ""), "/")

	appName := strings.TrimSpace(h.Config.Server.Branding.Title)
	if appName == "" {
		appName = "IPGaze"
	}
	subject := fmt.Sprintf("[%s contact] %s", appName, req.Subject)
	webhookSubject := fmt.Sprintf("[%s contact] submission received", appName)
	webhookBody := "A contact form submission was received. Full content is omitted from webhook delivery."
	body := fmt.Sprintf("Type: %s\nFrom: %s <%s>\nSubject: %s\n", req.Type, req.Name, req.Email, req.Subject)
	if req.ReportedURL != "" {
		body += "Reported URL: " + req.ReportedURL + "\n"
	}
	if req.Reason != "" {
		body += "Reason: " + req.Reason + "\n"
	}
	if req.CopyrightedWork != "" {
		body += "Copyrighted work: " + req.CopyrightedWork + "\nGood faith: " + strconv.FormatBool(req.GoodFaith) + "\nAccuracy: " + strconv.FormatBool(req.Accuracy) + "\nSignature: " + req.Signature + "\n"
	}
	if req.RequestKind != "" {
		body += "Privacy request: " + req.RequestKind + "\n"
	}
	body += "\n" + req.Message
	targets := contactWebhookTargets(resolved)
	event := notify.Event{
		Name:           "contact." + req.Type + "_submitted",
		Subject:        webhookSubject,
		Body:           webhookBody,
		Level:          notify.LevelInfo,
		Role:           role,
		ProjectName:    appName,
		ProjectVersion: h.Version,
		AppURL:         appURL,
		RequestID:      r.Header.Get("X-Request-ID"),
	}
	dispatch := h.dispatchNotification
	if dispatch == nil {
		dispatch = notify.Dispatch
	}
	dispatch(targets, event)

	if resolved.Email != "" && h.EmailMgr != nil && h.EmailMgr.IsEnabled() {
		if err := h.EmailMgr.SendDirect(&email.Message{
			To:            []string{resolved.Email},
			ReplyTo:       req.Email,
			Subject:       subject,
			Body:          body,
			PlainTextOnly: true,
		}); err != nil {
			log.Printf("contact email delivery failed: request_id=%s method=%s path=%s ip=%s err=%v",
				r.Header.Get("X-Request-ID"), r.Method, r.URL.Path, h.clientIP(r), err)
		}
	}
}

func contactWebhookTargets(resolved config.ResolvedContact) notify.DispatchTargets {
	customTargets := make(map[string]notify.WebhookTarget, len(resolved.CustomWebhooks))
	for name, target := range resolved.CustomWebhooks {
		customTargets[name] = notify.WebhookTarget{URL: target.URL, Secret: target.Secret}
	}
	return notify.DispatchTargets{
		Telegram:   notify.WebhookTarget{URL: resolved.Telegram, Secret: resolved.TelegramSecret},
		Discord:    notify.WebhookTarget{URL: resolved.Discord, Secret: resolved.DiscordSecret},
		Slack:      notify.WebhookTarget{URL: resolved.Slack, Secret: resolved.SlackSecret},
		Mattermost: notify.WebhookTarget{URL: resolved.Mattermost, Secret: resolved.MattermostSecret},
		Pushover:   notify.WebhookTarget{URL: resolved.Pushover, Secret: resolved.PushoverSecret},
		Gotify:     notify.WebhookTarget{URL: resolved.Gotify, Secret: resolved.GotifySecret},
		Generic:    notify.WebhookTarget{URL: resolved.Generic, Secret: resolved.GenericSecret},
		Custom:     customTargets,
	}
}

func contactWebhookTargetsConfigured(targets notify.DispatchTargets) bool {
	if targets.Telegram.URL != "" || targets.Discord.URL != "" || targets.Slack.URL != "" ||
		targets.Mattermost.URL != "" || targets.Pushover.URL != "" || targets.Gotify.URL != "" || targets.Generic.URL != "" {
		return true
	}
	for _, target := range targets.Custom {
		if target.URL != "" {
			return true
		}
	}
	return false
}

// ServerTermsHandler serves /server/terms under the PART 14 frontend dispatch.
func (h *PagesHandler) ServerTermsHandler(w http.ResponseWriter, r *http.Request) {
	page := h.NewPageData(r)
	terms := buildTermsResponse(page.Lang, h.BuildDate)
	if source, format, ok := operatorSource(requestWithOperatorPageData(r, page), "terms"); ok {
		terms.Content, terms.Format = source, format
	}
	h.renderNegotiated(w, r, "terms.tmpl", page, terms)
}

// TermsResponse for JSON API
type TermsResponse struct {
	Title    string `json:"title"`
	Content  string `json:"content"`
	Format   string `json:"format"`
	Sections []struct {
		Title   string `json:"title"`
		Content string `json:"content"`
	} `json:"sections"`
	LastUpdated string `json:"last_updated"`
}

// buildTermsResponse returns the terms sections shared by the /server/terms
// page dispatch and its /api/{api_version}/server/terms JSON twin.
func buildTermsResponse(lang, lastUpdated string) TermsResponse {
	response := TermsResponse{
		Title:       i18n.Translate(lang, "terms.title"),
		Format:      "markdown",
		LastUpdated: lastUpdated,
		Sections: []struct {
			Title   string `json:"title"`
			Content string `json:"content"`
		}{
			{Title: i18n.Translate(lang, "terms.acceptance"), Content: i18n.Translate(lang, "terms.acceptance_body")},
			{Title: i18n.Translate(lang, "terms.acceptable_use"), Content: i18n.Translate(lang, "terms.acceptable_use_body")},
			{Title: i18n.Translate(lang, "terms.no_warranty_heading"), Content: i18n.Translate(lang, "terms.no_warranty_body")},
			{Title: i18n.Translate(lang, "terms.rate_limiting_heading"), Content: i18n.Translate(lang, "terms.rate_limiting_body")},
			{Title: i18n.Translate(lang, "terms.changes"), Content: i18n.Translate(lang, "terms.changes_body")},
			{Title: i18n.Translate(lang, "terms.governing_law"), Content: i18n.Translate(lang, "terms.governing_law_body")},
		},
	}
	var content strings.Builder
	fmt.Fprintf(&content, "# %s\n\n", response.Title)
	for _, section := range response.Sections {
		fmt.Fprintf(&content, "## %s\n\n%s\n\n", section.Title, section.Content)
	}
	response.Content = strings.TrimSpace(content.String())
	return response
}

// APIV1ServerTermsHandler serves /api/v1/server/terms (JSON)
func (h *PagesHandler) APIV1ServerTermsHandler(w http.ResponseWriter, r *http.Request) {
	terms := buildTermsResponse(i18n.DetectLocale(r), h.BuildDate)
	if source, format, ok := operatorSource(requestWithOperatorPageData(r, h.NewPageData(r)), "terms"); ok {
		terms.Content, terms.Format = source, format
	}
	SendAPIResponseOK(w, terms, nil)
}

// ServerSecurityHandler serves /server/security under the PART 14 frontend dispatch.
func (h *PagesHandler) ServerSecurityHandler(w http.ResponseWriter, r *http.Request) {
	response := h.buildSecurityResponse(r)
	data := struct {
		PageData
		SecurityResponse
	}{PageData: h.NewPageData(r), SecurityResponse: response}
	h.renderNegotiated(w, r, "security.tmpl", data, response)
}

// ServerSecurityPolicyHandler serves the default coordinated-disclosure policy.
func (h *PagesHandler) ServerSecurityPolicyHandler(w http.ResponseWriter, r *http.Request) {
	pageData := h.NewPageData(r)
	response := buildSecurityPolicyResponse(pageData.Lang, h.securityPolicyMarkdown())
	data := struct {
		PageData
		SecurityPolicyResponse
	}{PageData: pageData, SecurityPolicyResponse: response}
	h.renderNegotiated(w, r, "security_policy.tmpl", data, response)
}

// APIV1ServerSecurityPolicyHandler serves the disclosure policy as JSON.
func (h *PagesHandler) APIV1ServerSecurityPolicyHandler(w http.ResponseWriter, r *http.Request) {
	SendAPIResponseOK(w, buildSecurityPolicyResponse(i18n.DetectLocale(r), h.securityPolicyMarkdown()), nil)
}

// SecurityPolicyResponse describes the official service's disclosure policy.
type SecurityPolicyResponse struct {
	DisclosureWindow string   `json:"disclosure_window"`
	InScope          []string `json:"in_scope"`
	OutOfScope       []string `json:"out_of_scope"`
	SafeHarbor       string   `json:"safe_harbor"`
	PolicyMarkdown   string   `json:"policy_markdown,omitempty"`
}

// buildSecurityPolicyResponse returns the public policy in the requested locale.
func buildSecurityPolicyResponse(lang, customPolicy string) SecurityPolicyResponse {
	ctx := i18n.WithLang(context.Background(), lang)
	if strings.TrimSpace(customPolicy) != "" {
		return SecurityPolicyResponse{PolicyMarkdown: customPolicy}
	}
	return SecurityPolicyResponse{
		DisclosureWindow: i18n.T(ctx, "security.policy_window"),
		InScope:          []string{i18n.T(ctx, "security.policy_scope_official")},
		OutOfScope: []string{
			i18n.T(ctx, "security.policy_out_scope_self_hosted"),
			i18n.T(ctx, "security.policy_out_scope_disruption"),
			i18n.T(ctx, "security.policy_out_scope_third_party"),
		},
		SafeHarbor: i18n.T(ctx, "security.policy_safe_harbor_text"),
	}
}

func (h *PagesHandler) securityPolicyMarkdown() string {
	if h.Config == nil {
		return ""
	}
	return h.Config.Web.Security.Policy
}

// ServerSecurityThanksHandler serves the current public acknowledgments list.
func (h *PagesHandler) ServerSecurityThanksHandler(w http.ResponseWriter, r *http.Request) {
	response, err := h.securityThanksResponse(r)
	if err != nil {
		h.renderErrorPage(w, r, http.StatusInternalServerError, i18n.T(r.Context(), "errors.server_error"))
		return
	}
	data := struct {
		PageData
		SecurityThanksResponse
	}{PageData: h.NewPageData(r), SecurityThanksResponse: response}
	h.renderNegotiated(w, r, "security_thanks.tmpl", data, response)
}

// APIV1ServerSecurityThanksHandler serves public acknowledgments as JSON.
func (h *PagesHandler) APIV1ServerSecurityThanksHandler(w http.ResponseWriter, r *http.Request) {
	response, err := h.securityThanksResponse(r)
	if err != nil {
		SendAPIResponseErrorForRequest(w, r, http.StatusInternalServerError, "SERVER_ERROR", "errors.server_error", nil)
		return
	}
	SendAPIResponseOK(w, response, nil)
}

func (h *PagesHandler) securityThanksResponse(r *http.Request) (SecurityThanksResponse, error) {
	response := SecurityThanksResponse{Entries: []SecurityAcknowledgment{}}
	if h.DB == nil {
		return response, nil
	}
	readCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	rows, err := h.DB.QueryContext(readCtx, `SELECT credit, strftime('%Y-%m-%d', disclosed_on), severity FROM security_thanks
		WHERE visible = TRUE ORDER BY disclosed_on DESC, tracking_id DESC`)
	if err != nil {
		return response, h.securityThanksError(r, fmt.Errorf("query disclosed acknowledgments: %w", err))
	}
	for rows.Next() {
		var credit, date, severity string
		if err := rows.Scan(&credit, &date, &severity); err != nil {
			_ = rows.Close()
			return response, h.securityThanksError(r, fmt.Errorf("scan disclosed acknowledgment: %w", err))
		}
		parsedDate, err := time.Parse("2006-01-02", date)
		if err != nil {
			_ = rows.Close()
			return response, h.securityThanksError(r, fmt.Errorf("parse disclosed acknowledgment date: %w", err))
		}
		if credit == "" {
			continue
		}
		response.Entries = append(response.Entries, SecurityAcknowledgment{Credit: credit, Date: date, Year: parsedDate.Year(), Severity: severity})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return response, h.securityThanksError(r, fmt.Errorf("iterate disclosed acknowledgments: %w", err))
	}
	if err := rows.Close(); err != nil {
		return response, h.securityThanksError(r, fmt.Errorf("close disclosed acknowledgments: %w", err))
	}
	return response, nil
}

func (h *PagesHandler) securityThanksError(r *http.Request, err error) error {
	log.Printf("security acknowledgments unavailable: request_id=%s method=%s path=%s ip=%s err=%v",
		r.Header.Get("X-Request-ID"), r.Method, r.URL.Path, h.clientIP(r), err)
	return err
}

// SecurityThanksResponse contains researchers who consented to public credit.
type SecurityThanksResponse struct {
	Entries []SecurityAcknowledgment `json:"entries"`
}

// SecurityAcknowledgment is a public, consented researcher credit.
type SecurityAcknowledgment struct {
	Credit   string `json:"credit"`
	Date     string `json:"date"`
	Severity string `json:"severity"`
	Year     int    `json:"-"`
}

// DocumentedOperation is a server-rendered summary of an OpenAPI operation.
type DocumentedOperation struct {
	Method  string
	Path    string
	Summary string
}

// SecurityResponse for JSON API
type SecurityResponse struct {
	SecurityEmail     string                   `json:"security_email,omitempty"`
	PolicyURL         string                   `json:"policy_url"`
	SecurityTxt       string                   `json:"security_txt"`
	ReportURL         string                   `json:"report_url"`
	ReportFormURL     string                   `json:"report_form_url,omitempty"`
	AbuseReportURL    string                   `json:"abuse_report_url,omitempty"`
	Expires           string                   `json:"expires"`
	EncryptionURL     string                   `json:"encryption_url,omitempty"`
	Fingerprint       string                   `json:"fingerprint,omitempty"`
	ReportingChannels []SecurityContactChannel `json:"reporting_channels"`
}

type SecurityContactChannel struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// buildSecurityResponse assembles the security-contact view shared by the
// /server/security page dispatch and its /api/{api_version}/server/security twin.
func (h *PagesHandler) buildSecurityResponse(r *http.Request) SecurityResponse {
	data := h.NewPageData(r)
	appURL := strings.TrimSuffix(netutil.BuildURL(r, h.Trust, ""), "/")
	reportURL := "https://github.com/apimgr/ipgaze/security/advisories/new"
	formURL := ""
	if h.contactPageEnabled() && h.DB != nil {
		if securityID, err := security.CurrentSecurityID(h.DB, time.Now()); err == nil && securityID != "" {
			formURL = appURL + "/server/contact?security_id=" + securityID
		}
	}
	expires := time.Now().UTC().AddDate(1, 0, 0).Format("2006-01-02T15:04:05.000Z")
	response := SecurityResponse{
		SecurityEmail:     data.SecurityEmail,
		PolicyURL:         appURL + "/server/security/policy",
		SecurityTxt:       appURL + "/.well-known/security.txt",
		ReportURL:         reportURL,
		Expires:           expires,
		ReportingChannels: []SecurityContactChannel{{Type: "GitHub private vulnerability reporting", URL: reportURL}},
	}
	if formURL != "" {
		response.ReportingChannels = append(response.ReportingChannels, SecurityContactChannel{Type: "Deployed instance security report form", URL: formURL})
		response.ReportFormURL = formURL
		response.AbuseReportURL = appURL + "/server/contact"
	}
	if data.SecurityEmail != "" {
		response.ReportingChannels = append(response.ReportingChannels, SecurityContactChannel{Type: "Email", URL: "mailto:" + data.SecurityEmail})
	}
	if data.PGPKeyAvailable {
		response.EncryptionURL = appURL + "/.well-known/pgp-key.asc"
	}
	if h.PGPFingerprint != nil {
		if fingerprint := h.PGPFingerprint(); isValidPGPFingerprint(fingerprint) {
			response.Fingerprint = strings.ToUpper(fingerprint)
		}
	}
	return response
}

// APIV1ServerSecurityHandler serves /api/v1/server/security (JSON)
func (h *PagesHandler) APIV1ServerSecurityHandler(w http.ResponseWriter, r *http.Request) {
	resp := h.buildSecurityResponse(r)
	SendAPIResponseOK(w, resp, nil)
}

// ServerSecurityReportHandler presents the current triage status after
// consuming the report owner's single-use-per-day access token.
func (h *PagesHandler) ServerSecurityReportHandler(w http.ResponseWriter, r *http.Request, trackingID string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if rejectJSONWithoutAPIPair(w, r) {
		return
	}
	if h.DB == nil {
		h.renderErrorPage(w, r, http.StatusNotFound, i18n.T(r.Context(), "errors.not_found"))
		return
	}
	var status security.SecurityReportStatus
	var err error
	if r.Method == http.MethodHead {
		status, err = security.ValidateSecurityAccessToken(h.DB, trackingID, normalizeTextInput(r.URL.Query().Get("token")), time.Now())
	} else {
		status, err = security.ConsumeSecurityAccessToken(h.DB, trackingID, normalizeTextInput(r.URL.Query().Get("token")), time.Now())
	}
	if err != nil {
		h.renderErrorPage(w, r, http.StatusNotFound, i18n.T(r.Context(), "errors.not_found"))
		return
	}
	data := struct {
		PageData
		SecurityReportStatus security.SecurityReportStatus
	}{PageData: h.NewPageData(r), SecurityReportStatus: status}
	h.renderNegotiated(w, r, "security_report_status.tmpl", data, nil)
}

// safeRedirectTarget validates a client-supplied redirect target (e.g. from the Referer
// header) and returns it only if it is a same-origin relative path, preventing open
// redirect attacks. Falls back to "/" for anything absolute, protocol-relative, or
// pointing at a different host.
func safeRedirectTarget(r *http.Request, target string) string {
	if target == "" || strings.ContainsAny(target, "\r\n") {
		return "/"
	}
	// Reject protocol-relative URLs ("//evil.com") and anything not starting with "/".
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.HasPrefix(target, "/\\") {
		return "/"
	}
	u, err := url.Parse(target)
	if err != nil {
		return "/"
	}
	// A bare relative path has no Host component; only allow an explicit Host if it
	// matches the current request's Host exactly.
	if u.Host != "" && u.Host != r.Host {
		return "/"
	}
	out := u.Path
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out
}

func preferencesRedirectTarget(r *http.Request, trust *netutil.TrustResolver) string {
	requested := normalizeTextInput(r.URL.Query().Get("redirect"))
	if requested == "" && r.PostForm != nil {
		requested = normalizeTextInput(r.PostForm.Get("redirect"))
	}
	if target, ok := validPreferencesRedirect(requested); ok {
		return target
	}
	if referer := r.Referer(); referer != "" {
		if strings.HasPrefix(referer, "/") {
			if target, ok := validPreferencesRedirect(referer); ok {
				return target
			}
		}
		ref, err := url.Parse(referer)
		if err == nil {
			origin, originErr := url.Parse(netutil.BuildURL(r, trust, "/"))
			if originErr == nil && strings.EqualFold(ref.Scheme, origin.Scheme) && strings.EqualFold(ref.Host, origin.Host) {
				candidate := ref.EscapedPath()
				if ref.RawQuery != "" {
					candidate += "?" + ref.RawQuery
				}
				if target, ok := validPreferencesRedirect(candidate); ok {
					return target
				}
			}
		}
	}
	return "/"
}

func validPreferencesRedirect(target string) (string, bool) {
	if target == "" || !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.HasPrefix(target, "/\\") || strings.ContainsAny(target, "\r\n") {
		return "", false
	}
	u, err := url.Parse(target)
	if err != nil || u.IsAbs() || u.Host != "" {
		return "", false
	}
	if u.Path == "/server/preferences" || u.Path == "/server/preferences/sync" || u.Path == "/server/preferences/sync/import" {
		return "", false
	}
	path := u.EscapedPath()
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	return path, true
}

// ConsentHandler records the user's cookie consent choice in the server-readable
// cookie and writes the compliance audit event required by AI.md PART 12.
func (h *PagesHandler) ConsentHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.renderErrorPage(w, r, http.StatusMethodNotAllowed, i18n.T(r.Context(), "errors.method_not_allowed"))
		return
	}
	// The preferences page submits granular=1 with one checkbox per category
	// (AI.md PART 16: consent categories must be changeable from
	// /server/preferences, not only from the first-visit banner). The banner
	// itself keeps submitting the coarse accept/decline choice.
	var preferences, analytics bool
	declined := false
	if normalizeTextInput(r.FormValue("granular")) != "" {
		preferences = isCheckboxChecked(r.FormValue("preferences"))
		analytics = isCheckboxChecked(r.FormValue("analytics"))
	} else {
		choice := normalizeTextInput(r.FormValue("choice"))
		if choice != "accept" && choice != "decline" {
			choice = "decline"
		}
		declined = choice == "decline"
		accepted := choice == "accept"
		preferences, analytics = accepted, accepted
	}
	if privacysignal.OptedOut(r) {
		preferences = false
		analytics = false
	}
	previousPreferences, previousAnalytics := consentCategories(r)
	if declined || (previousPreferences && !preferences) || (previousAnalytics && !analytics) {
		if value := h.clearSiteDataHeader(false); value != "" {
			w.Header().Set("Clear-Site-Data", value)
		}
	}
	if !preferences {
		h.clearPreferenceCookies(w, r)
	}
	h.logConsentUpdated(r, preferences, analytics)
	consent := struct {
		Essential   bool  `json:"essential"`
		Preferences bool  `json:"preferences"`
		Analytics   bool  `json:"analytics"`
		Timestamp   int64 `json:"timestamp"`
	}{
		Essential:   true,
		Preferences: preferences,
		Analytics:   analytics,
		Timestamp:   time.Now().Unix(),
	}
	value, err := json.Marshal(consent)
	if err != nil {
		h.renderErrorPage(w, r, http.StatusInternalServerError, i18n.T(r.Context(), "errors.server_error"))
		return
	}
	// Path-escape the compact JSON so it satisfies cookie-value grammar without
	// query-style plus-for-space encoding.
	http.SetCookie(w, &http.Cookie{
		Name:     "cookie_consent",
		Value:    url.PathEscape(string(value)),
		Path:     "/",
		MaxAge:   365 * 24 * 60 * 60,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isSecurePreferenceRequest(r, h.Trust),
	})
	// Browser form submissions use PRG; API clients receive an empty success response.
	if httputil.AcceptsMediaType(r.Header, "text/html") {
		ref := safeRedirectTarget(r, r.Referer())
		http.Redirect(w, r, ref, http.StatusSeeOther)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// CCPAHandler handles POST /server/ccpa — records the visitor's CCPA
// "Do Not Sell My Personal Information" choice (AI.md PART 16
// "/server/privacy" CCPA opt-out section). The value is stored in a
// first-party "ccpa_opt_out" cookie (1-year expiry, SameSite=Lax).
// JS path: responds 204 No Content so app.js can update the UI without a
// page reload. No-JS path: detects text/html Accept header and redirects
// (PRG pattern) back to referrer, mirroring ConsentHandler/ServerPreferencesUpdateHandler.
func (h *PagesHandler) CCPAHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.renderErrorPage(w, r, http.StatusMethodNotAllowed, i18n.T(r.Context(), "errors.method_not_allowed"))
		return
	}
	choice := normalizeTextInput(r.FormValue("choice"))
	optedOut := "false"
	if choice == "opt-out" || privacysignal.FromRequest(r) == privacysignal.GPC {
		optedOut = "true"
	}
	setCCPAOptOutCookie(w, r, h.Trust, optedOut == "true")
	if httputil.AcceptsMediaType(r.Header, "text/html") {
		ref := safeRedirectTarget(r, r.Referer())
		http.Redirect(w, r, ref, http.StatusSeeOther)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// NextTheme returns the next mode in the cycle: dark -> light -> auto -> dark
// (AI.md PART 16 "Theme Toggle" -> "Theme Cycle Logic"). It is called when
// rendering the toggle so the form's target is always derived from the theme
// actually in effect for this request, never a fixed value — a hardcoded
// target only works for the first click and then resubmits the same mode.
func NextTheme(current string) string {
	switch current {
	case "dark":
		return "light"
	case "light":
		return "auto"
	default:
		return "dark"
	}
}

// ServerPreferencesUpdateHandler handles POST /server/preferences — the target
// of both the theme toggle (AI.md PART 16 "Theme Toggle" -> "HTML Structure")
// and the preferences page's theme/language selectors (AI.md PART 16
// "Client-Side Preferences": the page must be editable, not read-only). Both
// are real form submits, so switching works identically with and without
// JavaScript; the JS enhancement intercepts the submit only to avoid a full
// page reload. A field that was not submitted is left untouched, so the theme
// toggle never resets the visitor's language and vice versa.
func (h *PagesHandler) ServerPreferencesUpdateHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.renderErrorPage(w, r, http.StatusMethodNotAllowed, i18n.T(r.Context(), "errors.method_not_allowed"))
		return
	}
	if err := r.ParseForm(); err != nil {
		ref := preferencesRedirectTarget(r, h.Trust)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Location", ref)
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	if normalizeTextInput(r.FormValue("action")) == "reset" {
		for _, cookie := range r.Cookies() {
			if isCredentialPreferenceCookie(cookie.Name) {
				continue
			}
			http.SetCookie(w, &http.Cookie{Name: cookie.Name, Value: "", Path: "/", MaxAge: -1, HttpOnly: isGuestPreferenceCookie(cookie.Name) || strings.EqualFold(cookie.Name, "cookie_consent") || strings.EqualFold(cookie.Name, "ccpa_opt_out"), SameSite: http.SameSiteLaxMode, Secure: isSecurePreferenceRequest(r, h.Trust)})
		}
		w.Header().Set("Clear-Site-Data", `"storage"`)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Location", preferencesRedirectTarget(r, h.Trust))
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	consentPreferences, _ := consentCategories(r)
	if normalizeTextInput(r.FormValue("consent_form")) == "1" && !isCheckboxChecked(r.FormValue("consent_preferences")) {
		consentPreferences = false
	}
	consentRequired := false
	if submitted := normalizeTextInput(r.FormValue("theme")); isValidTheme(submitted) {
		if !consentPreferences {
			consentRequired = true
		} else {
			setThemeCookie(w, r, h.Trust, normalizeThemeValue(submitted))
		}
	}
	if submitted := normalizeTextInput(r.FormValue("lang")); submitted != "" {
		if submitted == "auto" {
			if consentPreferences {
				clearLangPreferenceCookie(w, r, h.Trust)
			} else {
				consentRequired = true
			}
		} else if canonical := canonicalPreferenceLanguage(submitted); canonical != "" {
			if consentPreferences {
				setLangPreferenceCookie(w, r, h.Trust, canonical)
			} else {
				consentRequired = true
			}
		}
	}
	if submitted := normalizeTextInput(r.FormValue(lookupWidgetPreferenceCookie)); validLookupWidget(submitted) {
		if consentPreferences {
			setLookupWidgetPreference(w, r, h.Trust, submitted)
		} else {
			consentRequired = true
		}
	}
	if normalizeTextInput(r.FormValue("consent_form")) == "1" {
		preferences := isCheckboxChecked(r.FormValue("consent_preferences"))
		analytics := isCheckboxChecked(r.FormValue("consent_analytics"))
		if privacysignal.OptedOut(r) {
			preferences = false
			analytics = false
		}
		previousPreferences, previousAnalytics := consentCategories(r)
		if (previousPreferences && !preferences) || (previousAnalytics && !analytics) {
			if value := h.clearSiteDataHeader(false); value != "" {
				w.Header().Set("Clear-Site-Data", value)
			}
		}
		if !preferences {
			h.clearPreferenceCookies(w, r)
		}
		h.logConsentUpdated(r, preferences, analytics)
		writeConsentPreferenceCookie(w, r, h.Trust, preferences, analytics)
		if r.Form.Has("ccpa_opt_out") {
			optedOut := containsPreference(r.Form["ccpa_opt_out"], "1")
			if privacysignal.FromRequest(r) == privacysignal.GPC {
				optedOut = true
			}
			setCCPAOptOutCookie(w, r, h.Trust, optedOut)
		}
	}
	ref := preferencesRedirectTarget(r, h.Trust)
	if consentRequired {
		ref = addRedirectQuery(ref, "consent_required", "1")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", ref)
	w.WriteHeader(http.StatusSeeOther)
}

func addRedirectQuery(target, key, value string) string {
	u, err := url.Parse(target)
	if err != nil {
		return target
	}
	query := u.Query()
	query.Set(key, value)
	u.RawQuery = query.Encode()
	return u.String()
}

func (h *PagesHandler) logConsentUpdated(r *http.Request, preferences, analytics bool) {
	if h.ConsentAuditLogger == nil {
		return
	}
	actorType, actorID := "anonymous", ""
	if identity, err := h.ownerFromCookie(r); err == nil {
		actorType, actorID = "owner", identity.OwnerID
	}
	actorIP := anonymizeConsentIP(netutil.GetClientIdentifier(r, h.Trust))
	policyVersion := config.DefaultConfig().Privacy.Consent.PolicyVersion
	if h.Config != nil && h.Config.Privacy.Consent.PolicyVersion != "" {
		policyVersion = h.Config.Privacy.Consent.PolicyVersion
	}
	h.ConsentAuditLogger(r, actorType, actorID, actorIP, map[string]any{
		"consent_type":   "cookie_consent",
		"value":          map[string]bool{"essential": true, "preferences": preferences, "analytics": analytics},
		"policy_version": policyVersion,
	})
}

func anonymizeConsentIP(clientID string) string {
	addr, err := netip.ParseAddr(clientID)
	if err != nil {
		return clientID
	}
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(addr, bits).Masked().Addr().String()
}

func (h *PagesHandler) clearSiteDataHeader(onTokenRevocation bool) string {
	headers := config.DefaultConfig().Web.Headers
	if h.Config != nil {
		headers = h.Config.Web.Headers
	}
	if onTokenRevocation {
		if !headers.ClearSiteDataOnTokenRevocation {
			return ""
		}
		value := `"cache", "storage"`
		if headers.ClearSiteDataExecutionContexts {
			value += `, "executionContexts"`
		}
		return value
	}
	if headers.ClearSiteDataOnConsentWithdrawal {
		return `"cache", "storage"`
	}
	return ""
}

func (h *PagesHandler) clearPreferenceCookies(w http.ResponseWriter, r *http.Request) {
	for _, cookie := range r.Cookies() {
		if !isGuestPreferenceCookie(cookie.Name) {
			continue
		}
		http.SetCookie(w, &http.Cookie{
			Name: cookie.Name, Value: "", Path: "/", MaxAge: -1,
			HttpOnly: true, SameSite: http.SameSiteLaxMode,
			Secure: isSecurePreferenceRequest(r, h.Trust),
		})
	}
}

func isCredentialPreferenceCookie(name string) bool {
	name = strings.ToLower(name)
	return strings.Contains(name, "csrf") || strings.Contains(name, "session") ||
		strings.Contains(name, "owner_token") || strings.Contains(name, "access_token") ||
		strings.Contains(name, "auth_token") || name == "token"
}

func writeConsentPreferenceCookie(w http.ResponseWriter, r *http.Request, trust *netutil.TrustResolver, preferences, analytics bool) {
	consent := struct {
		Essential   bool  `json:"essential"`
		Preferences bool  `json:"preferences"`
		Analytics   bool  `json:"analytics"`
		Timestamp   int64 `json:"timestamp"`
	}{true, preferences, analytics, time.Now().Unix()}
	value, err := json.Marshal(consent)
	if err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(value)), Path: "/", MaxAge: 31536000, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: isSecurePreferenceRequest(r, trust)})
}

func setCCPAOptOutCookie(w http.ResponseWriter, r *http.Request, trust *netutil.TrustResolver, optedOut bool) {
	value := "false"
	if optedOut {
		value = "true"
	}
	http.SetCookie(w, &http.Cookie{Name: "ccpa_opt_out", Value: value, Path: "/", MaxAge: 31536000, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: isSecurePreferenceRequest(r, trust)})
}

// normalizeThemeValue validates a submitted theme against the allowed enum
// (AI.md PART 16 "Client-Side Preferences"), falling back to the project
// default for anything unknown or malformed.
func isValidTheme(theme string) bool {
	return theme == "light" || theme == "dark" || theme == "auto"
}

func normalizeThemeValue(theme string) string {
	switch theme {
	case "light", "dark", "auto":
		return theme
	default:
		return "dark"
	}
}

// setThemeCookie writes the visitor's theme cookie. Shared by the web form
// handler and its JSON API mirror so both persist the preference identically.
func setThemeCookie(w http.ResponseWriter, r *http.Request, trust *netutil.TrustResolver, theme string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "theme",
		Value:    theme,
		Path:     "/",
		MaxAge:   365 * 24 * 60 * 60,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isSecurePreferenceRequest(r, trust),
	})
}

func setLangPreferenceCookie(w http.ResponseWriter, r *http.Request, trust *netutil.TrustResolver, lang string) {
	http.SetCookie(w, &http.Cookie{
		Name: "lang", Value: lang, Path: "/", MaxAge: 365 * 24 * 60 * 60, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: isSecurePreferenceRequest(r, trust),
	})
}

func clearLangPreferenceCookie(w http.ResponseWriter, r *http.Request, trust *netutil.TrustResolver) {
	http.SetCookie(w, &http.Cookie{
		Name: "lang", Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: isSecurePreferenceRequest(r, trust),
	})
}

func nativeLanguageName(code string) string {
	for _, language := range i18n.AvailableLanguages() {
		if language.Code == code {
			return language.NativeName
		}
	}
	return code
}

// =============================================================================
// Client-side preference export/import (AI.md PART 16 "Client-Side
// Preferences" -> "Cross-device preference sync"). Stateless: only the
// theme/lang cookies feed the export, and import decodes -> validates ->
// sets cookies -> redirects in the one request. No DB row, no preferences
// table. cookie_consent, ccpa_opt_out, and {project_name}_build are NEVER
// exportable/importable through this feature.
// =============================================================================

// currentTheme resolves the visitor's active theme the same way NewPageData
// does, defaulting to "dark" when DetectTheme was never injected (e.g. tests
// constructing PagesHandler directly).
func (h *PagesHandler) currentTheme(r *http.Request) string {
	if privacysignal.OptedOut(r) {
		return "dark"
	}
	if h.DetectTheme != nil {
		return h.DetectTheme(r)
	}
	if cookie, err := r.Cookie("theme"); err == nil {
		switch cookie.Value {
		case "light", "auto":
			return cookie.Value
		}
	}
	return "dark"
}

// PreferencesPageData adds the registered sub-pages and consent controls used
// by the preferences hub and the export values used by its sync sub-page.
type PreferencesPageData struct {
	PageData
	PreferencesExportURL       string
	PreferencesExportCode      string
	PreferencePages            []HubPage
	CancelURL                  string
	LanguageAutomatic          bool
	DetectedLanguageNativeName string
	// ConsentPreferences and ConsentAnalytics are the visitor's current
	// cookie-consent category choices, so the page can render them as
	// pre-checked toggles the visitor can change here rather than only from
	// the first-visit banner (AI.md PART 16 "Client-Side Preferences").
	ConsentPreferences bool
	ConsentAnalytics   bool
}

// isCheckboxChecked reports whether a submitted checkbox field means "on".
// An unchecked box is omitted from the form body entirely, so the empty string
// is the normal "off" case; anything else goes through the project's shared
// truthy parser, and an unrecognized value fails closed.
func isCheckboxChecked(value string) bool {
	if value == "" {
		return false
	}
	checked, err := config.ParseBool(value, false)
	return err == nil && checked
}

// consentCategories reads the granular category flags out of the
// cookie_consent cookie. A missing, malformed, or URL-escaped-but-unparseable
// cookie reports both categories as off — the fail-closed default the consent
// banner itself starts from.
func consentCategories(r *http.Request) (preferences, analytics bool) {
	if privacysignal.OptedOut(r) {
		return false, false
	}
	c, err := r.Cookie("cookie_consent")
	if err != nil || c.Value == "" {
		return false, false
	}
	raw, err := url.PathUnescape(c.Value)
	if err != nil {
		return false, false
	}
	var stored struct {
		Preferences bool `json:"preferences"`
		Analytics   bool `json:"analytics"`
	}
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return false, false
	}
	return stored.Preferences, stored.Analytics
}

// ServerPreferencesHandler serves the guest preferences hub and save form.
func (h *PagesHandler) ServerPreferencesHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	base := h.NewPageData(r)
	export := h.buildPreferencesExport(r)
	consentPreferences, consentAnalytics := consentCategories(r)
	languageAutomatic := true
	if !privacysignal.OptedOut(r) {
		if cookie, err := r.Cookie("lang"); err == nil && canonicalPreferenceLanguage(cookie.Value) != "" {
			languageAutomatic = false
		}
	}
	data := PreferencesPageData{
		PageData:                   base,
		PreferencePages:            preferencePageRegistry(r.Context()),
		CancelURL:                  preferencesRedirectTarget(r, h.Trust),
		LanguageAutomatic:          languageAutomatic,
		DetectedLanguageNativeName: nativeLanguageName(base.Lang),
		ConsentPreferences:         consentPreferences,
		ConsentAnalytics:           consentAnalytics,
	}
	h.renderNegotiated(w, r, "preferences.tmpl", data, PreferencesResponse{
		Theme: export.Theme,
		Lang:  export.Lang,
		Prefs: export.Prefs,
	})
}

type OwnerTokensPageData struct {
	PageData
	RestoreError          bool
	HasOwner              bool
	IsOperator            bool
	PrimaryMasked         string
	RevealToken           string
	RevealTokenID         string
	NewToken              string
	NewTokenID            string
	ActionTokenID         string
	LinkedTokens          []OwnerLinkedTokenView
	TokenAction           string
	RevokeInvalid         bool
	RevokeLast4           string
	RevokeTokens          int64
	RevokeResources       int64
	RevokeCountsAvailable bool
}

func (h *PagesHandler) ServerPreferencesTokensHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if rejectJSONWithoutAPIPair(w, r) {
		return
	}
	card := h.consumeOwnerTokenViewCookie(w, r)
	action := normalizeTextInput(r.URL.Query().Get("status"))
	if card != "" {
		if token, err := h.ownerTokenForView(r, card); err == nil {
			if card == "primary" {
				if action == "revealed" {
					h.renderOwnerTokensPageState(w, r, token, "", action, "", "", "")
				} else {
					h.renderOwnerTokensPageState(w, r, "", token, action, "", "", "")
				}
				return
			}
			if action == "revealed" {
				h.renderOwnerTokensPageState(w, r, token, "", action, card, "", card)
			} else {
				h.renderOwnerTokensPageState(w, r, "", token, action, "", card, card)
			}
			return
		}
	}
	h.renderOwnerTokensPageState(w, r, "", "", action, "", "", normalizeTextInput(r.URL.Query().Get("token_id")))
}

func (h *PagesHandler) ServerPreferencesTokenRestoreHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/server/preferences/tokens?status=invalid", http.StatusSeeOther)
		return
	}
	token := normalizeTextInput(r.FormValue("token"))
	operator := h.validOperatorOwnerToken(token)
	if !operator && (!validOwnerPrimaryToken(token) || h.DB == nil) {
		if !operator && !validOwnerPrimaryToken(token) && h.TokenRestoreFailed != nil {
			h.TokenRestoreFailed(r)
		}
		http.Redirect(w, r, "/server/preferences/tokens?status=invalid", http.StatusSeeOther)
		return
	}
	var identity OwnerTokenIdentity
	var err error
	if operator {
		identity = operatorOwnerIdentity(token)
	} else {
		identity, err = h.findOwnerToken(r.Context(), token, "kind = 'primary'")
		if errors.Is(err, sql.ErrNoRows) && h.TokenRestoreFailed != nil {
			h.TokenRestoreFailed(r)
		}
	}
	if err != nil {
		http.Redirect(w, r, "/server/preferences/tokens?status=invalid", http.StatusSeeOther)
		return
	}
	if h.TokenAuditLogger != nil {
		h.TokenAuditLogger(r, "token.restored", "web", identity.OwnerID, identity.Prefix)
	}
	h.setOwnerTokenCookie(w, r, token)
	destination := "/server/preferences/tokens?status=restored"
	if referer := r.Referer(); referer != "" {
		destination = safeRedirectTarget(r, referer)
	}
	http.Redirect(w, r, destination, http.StatusSeeOther)
}

func ownerTokenCookieMaxAge(cfg *config.AppConfig) int {
	maxAge := 365 * 24 * time.Hour
	if cfg != nil && strings.TrimSpace(cfg.Tokens.CookieMaxAge) != "" {
		configured := strings.TrimSpace(cfg.Tokens.CookieMaxAge)
		unit := time.Duration(1)
		if strings.HasSuffix(configured, "y") {
			configured = strings.TrimSuffix(configured, "y")
			unit = 365 * 24 * time.Hour
		} else if strings.HasSuffix(configured, "d") {
			configured = strings.TrimSuffix(configured, "d")
			unit = 24 * time.Hour
		} else if duration, err := time.ParseDuration(configured); err == nil && duration > 0 {
			maxAge = duration
		}
		if unit > 1 {
			if count, err := strconv.Atoi(configured); err == nil && count > 0 {
				maxAge = time.Duration(count) * unit
			}
		}
	}
	return int(maxAge.Seconds())
}

// CSRFCookieName is the project-scoped cookie used by the frontend CSRF middleware.
const CSRFCookieName = "ipgaze_csrf"

const OwnerTokenCookieName = "ipgaze_owner_token_qzmtkvha"

const ownerTokenCookieName = OwnerTokenCookieName

func validOwnerPrimaryToken(token string) bool {
	if len(token) != len("own_")+32 || !strings.HasPrefix(token, "own_") {
		return false
	}
	for _, char := range token[len("own_"):] {
		isLower := char >= 'a' && char <= 'z'
		isUpper := char >= 'A' && char <= 'Z'
		isDigit := char >= '0' && char <= '9'
		if !isLower && !isUpper && !isDigit {
			return false
		}
	}
	return true
}

func preferencePageRegistry(ctx context.Context) []HubPage {
	return registeredHubPages(ctx, preferencesPageRegistryDefinitions)
}

// PreferencesResponse is the JSON shape for GET
// /api/{api_version}/server/preferences.
type PreferencesResponse struct {
	Theme           string            `json:"theme"`
	Lang            string            `json:"lang"`
	Prefs           map[string]string `json:"prefs"`
	Applied         []string          `json:"applied,omitempty"`
	Ignored         []string          `json:"ignored,omitempty"`
	ConsentRequired bool              `json:"consent_required,omitempty"`
}

// APIV1ServerPreferencesHandler serves /api/{api_version}/server/preferences (JSON).
func (h *PagesHandler) APIV1ServerPreferencesHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	export := h.buildPreferencesExport(r)
	SendAPIResponseOK(w, PreferencesResponse{
		Theme: export.Theme,
		Lang:  export.Lang,
		Prefs: export.Prefs,
	}, nil)
}

// APIV1ServerPreferencesUpdateHandler serves POST
// /api/{api_version}/server/preferences — the JSON mirror of the web form
// POST /server/preferences (AI.md PART 14 "Frontend Must Match Backend").
// It accepts either a JSON body or a form-encoded body, persists the theme
// cookie exactly as the web handler does, and answers with the updated
// preferences instead of a redirect.
func (h *PagesHandler) APIV1ServerPreferencesUpdateHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var submitted struct {
		Theme string            `json:"theme"`
		Lang  string            `json:"lang"`
		Prefs map[string]string `json:"prefs"`
	}
	ignored := []string{}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var fields map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&fields); err == nil && fields != nil {
			for key, raw := range fields {
				switch key {
				case "theme", "lang":
					var value string
					if err := json.Unmarshal(raw, &value); err != nil {
						ignored = append(ignored, key)
						continue
					}
					value = strings.TrimSpace(value)
					if key == "theme" {
						submitted.Theme = value
					} else {
						submitted.Lang = value
					}
				case "prefs":
					var values map[string]json.RawMessage
					if err := json.Unmarshal(raw, &values); err != nil || values == nil {
						ignored = append(ignored, key)
						continue
					}
					submitted.Prefs = make(map[string]string, len(values))
					for prefKey, prefRaw := range values {
						var value string
						if err := json.Unmarshal(prefRaw, &value); err != nil {
							ignored = append(ignored, "ipgaze_pref_"+prefKey)
							continue
						}
						submitted.Prefs[prefKey] = strings.TrimSpace(value)
					}
				default:
					ignored = append(ignored, key)
				}
			}
		} else {
			SendAPIResponseErrorForRequest(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.bad_request", nil)
			return
		}
	} else {
		submitted.Theme = normalizeTextInput(r.FormValue("theme"))
		submitted.Lang = normalizeTextInput(r.FormValue("lang"))
		if value := normalizeTextInput(r.FormValue(lookupWidgetPreferenceCookie)); value != "" {
			submitted.Prefs = map[string]string{"widget": value}
		}
	}
	theme, lang := h.currentTheme(r), i18n.DetectLocale(r)
	prefs := currentLookupPreferences(r)
	appliedNames := []string{}
	consentPreferences, _ := consentCategories(r)
	consentRequired := false
	if submitted.Theme != "" {
		if isValidTheme(submitted.Theme) {
			if consentPreferences {
				theme = submitted.Theme
				setThemeCookie(w, r, h.Trust, theme)
				appliedNames = append(appliedNames, "theme")
			} else {
				ignored = append(ignored, "theme")
				consentRequired = true
			}
		} else {
			ignored = append(ignored, "theme")
		}
	}
	if submitted.Lang != "" {
		if canonical := canonicalPreferenceLanguage(submitted.Lang); canonical != "" {
			if consentPreferences {
				lang = canonical
				setLangPreferenceCookie(w, r, h.Trust, lang)
				appliedNames = append(appliedNames, "lang")
			} else {
				ignored = append(ignored, "lang")
				consentRequired = true
			}
		} else {
			ignored = append(ignored, "lang")
		}
	}
	for key, value := range submitted.Prefs {
		if key == "widget" && validLookupWidget(value) {
			if consentPreferences {
				prefs[key] = value
				setLookupWidgetPreference(w, r, h.Trust, value)
				appliedNames = append(appliedNames, lookupWidgetPreferenceCookie)
			} else {
				ignored = append(ignored, lookupWidgetPreferenceCookie)
				consentRequired = true
			}
		} else {
			ignored = append(ignored, "ipgaze_pref_"+key)
		}
	}
	if len(appliedNames) == 0 && !consentRequired {
		SendAPIResponseErrorForRequest(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "errors.bad_request", nil)
		return
	}
	SendAPIResponseOK(w, PreferencesResponse{
		Theme: theme, Lang: lang, Prefs: prefs, Applied: appliedNames, Ignored: ignored, ConsentRequired: consentRequired,
	}, nil)
}

// preferencesExport holds the two representations of the visitor's
// exportable preferences (theme + lang only), shared by the web export page
// and its JSON API mirror.
type preferencesExport struct {
	Theme string
	Lang  string
	Prefs map[string]string
	URL   string
	Code  string
}

// buildPreferencesExport reads the visitor's current theme/lang cookies and
// renders both the full import URL and its base64url-encoded short code
// (AI.md PART 16 "Cross-device preference sync").
func (h *PagesHandler) buildPreferencesExport(r *http.Request) preferencesExport {
	return h.buildPreferencesExportFor(r, h.currentTheme(r), i18n.DetectLocale(r), currentLookupPreferences(r))
}

// buildPreferencesExportFor renders the export representations for an
// explicit theme/lang pair rather than the request's current cookies. The
// preference-update API mirror needs this: the cookie it just set is on the
// response, so re-reading the request would still report the old value.
func (h *PagesHandler) buildPreferencesExportFor(r *http.Request, theme, lang string, prefs map[string]string) preferencesExport {
	values := url.Values{"theme": {theme}, "lang": {lang}}
	for key, value := range prefs {
		if key == "widget" && validLookupWidget(value) {
			values.Set(lookupWidgetPreferenceCookie, value)
		}
	}
	query := values.Encode()
	fullURL := netutil.BuildURL(r, h.Trust, "/server/preferences/sync/import?"+query)
	code := base64.RawURLEncoding.EncodeToString([]byte(query))
	return preferencesExport{Theme: theme, Lang: lang, Prefs: prefs, URL: fullURL, Code: code}
}

type PreferencesExportResponse struct {
	Theme string            `json:"theme"`
	Lang  string            `json:"lang"`
	Prefs map[string]string `json:"prefs"`
	URL   string            `json:"url"`
	Code  string            `json:"code"`
}

func currentLookupPreferences(r *http.Request) map[string]string {
	if privacysignal.OptedOut(r) {
		return map[string]string{}
	}
	cookie, err := r.Cookie(lookupWidgetPreferenceCookie)
	if err != nil || !validLookupWidget(cookie.Value) {
		return map[string]string{}
	}
	return map[string]string{"widget": cookie.Value}
}

// decodePreferencesCode decodes a base64url short code produced by
// buildPreferencesExport back into its theme/lang query values. Returns an
// empty url.Values on any decode failure — malformed codes are simply
// treated as carrying no preferences to import, never a hard error.
func decodePreferencesCode(code string) url.Values {
	raw, err := base64.RawURLEncoding.DecodeString(code)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(code)
		if err != nil {
			return url.Values{}
		}
	}
	values, err := url.ParseQuery(string(raw))
	if err != nil {
		return url.Values{}
	}
	return values
}

// resolvePreferencesImport reads theme/lang from the request's explicit
// query params, falling back to a "code" param (a pasted short code, or the
// same short code with the full import URL prefix still attached — the
// import form strips that prefix client-side, but the server also tolerates
// it since url.ParseQuery on the trailing query string still works). Each
// value is validated against its normal allowlist; unknown/malformed values
// are dropped rather than defaulted, so an import never silently forces a
// theme/lang the visitor didn't ask for.
func (h *PagesHandler) resolvePreferencesImport(r *http.Request) (theme, lang string, prefs map[string]string, applied, ignored []string) {
	q := r.URL.Query()
	if code := normalizeTextInput(q.Get("code")); code != "" {
		if utf8.RuneCountInString(code) <= 2048 {
			if idx := strings.Index(code, "?"); idx >= 0 {
				code = code[idx+1:]
			}
			decoded := url.Values{}
			firstKey := strings.SplitN(code, "=", 2)[0]
			isPlainQuery := strings.Contains(code, "&") || firstKey == "theme" || firstKey == "lang" || strings.HasPrefix(firstKey, "ipgaze_pref_") || (strings.Contains(code, "=") && !strings.HasSuffix(code, "="))
			if isPlainQuery {
				decoded, _ = url.ParseQuery(code)
			} else if code != "" {
				decoded = decodePreferencesCode(code)
			}
			for key, values := range decoded {
				if _, exists := q[key]; !exists && len(values) > 0 {
					q.Set(key, values[0])
				}
			}
		}
	}
	keys := make([]string, 0, len(q))
	for key := range q {
		switch key {
		case "code", "redirect", "action", "csrf_token", "consent_form", "consent_preferences", "consent_analytics", "ccpa_opt_out":
			continue
		default:
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	if len(keys) > 32 {
		ignored = append(ignored, keys[32:]...)
		keys = keys[:32]
	}
	theme, lang = h.currentTheme(r), i18n.DetectLocale(r)
	prefs = currentLookupPreferences(r)
	for _, key := range keys {
		values := q[key]
		if len(values) == 0 {
			ignored = append(ignored, key)
			continue
		}
		value := values[0]
		if utf8.RuneCountInString(value) > 64 {
			ignored = append(ignored, key)
			continue
		}
		switch key {
		case "theme":
			if isValidTheme(value) {
				theme = value
				applied = append(applied, key)
			} else {
				ignored = append(ignored, key)
			}
		case "lang":
			canonical := canonicalPreferenceLanguage(value)
			if canonical != "" {
				lang = canonical
				applied = append(applied, key)
			} else {
				ignored = append(ignored, key)
			}
		case lookupWidgetPreferenceCookie:
			if validLookupWidget(value) {
				prefs["widget"] = value
				applied = append(applied, key)
			} else {
				ignored = append(ignored, key)
			}
		default:
			ignored = append(ignored, key)
		}
	}
	if applied == nil {
		applied = []string{}
	}
	if ignored == nil {
		ignored = []string{}
	}
	return theme, lang, prefs, applied, ignored
}

func canonicalPreferenceLanguage(candidate string) string {
	for _, supported := range i18n.AvailableLanguages() {
		if strings.EqualFold(candidate, supported.Code) {
			return supported.Code
		}
	}
	if base, _, ok := strings.Cut(candidate, "-"); ok {
		for _, supported := range i18n.AvailableLanguages() {
			if strings.EqualFold(base, supported.Code) {
				return supported.Code
			}
		}
	}
	return ""
}

func containsPreference(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func (h *PagesHandler) ServerPreferencesSyncHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	export := h.buildPreferencesExport(r)
	if r.Method == http.MethodGet &&
		!httputil.AcceptsMediaType(r.Header, "application/json") &&
		!httputil.AcceptsMediaType(r.Header, "text/html") &&
		httputil.AcceptsMediaType(r.Header, "text/plain") {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprintf(w, "URL: %s\nCode: %s\n", export.URL, export.Code)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err == nil {
			query := r.URL.Query()
			if code := normalizeTextInput(r.FormValue("code")); code != "" {
				query.Set("code", code)
			}
			r.URL.RawQuery = query.Encode()
			theme, lang, prefs, applied, _ := h.resolvePreferencesImport(r)
			consentPreferences, _ := consentCategories(r)
			consentRequired := len(applied) > 0 && !consentPreferences
			if consentPreferences && containsPreference(applied, "theme") {
				setThemeCookie(w, r, h.Trust, theme)
			}
			if consentPreferences && containsPreference(applied, "lang") {
				setLangPreferenceCookie(w, r, h.Trust, lang)
			}
			if consentPreferences && containsPreference(applied, lookupWidgetPreferenceCookie) {
				setLookupWidgetPreference(w, r, h.Trust, prefs["widget"])
			}
			if consentRequired {
				query := r.URL.Query()
				query.Set("consent_required", "1")
				r.URL.RawQuery = query.Encode()
			}
		}
		target := preferencesRedirectTarget(r, h.Trust)
		if target == "/" {
			target = "/server/preferences/sync"
		}
		w.Header().Set("Location", target)
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	data := PreferencesPageData{PageData: h.NewPageData(r), PreferencesExportURL: export.URL, PreferencesExportCode: export.Code, CancelURL: "/server/preferences"}
	h.renderNegotiated(w, r, "preferences_sync.tmpl", data, PreferencesExportResponse(export))
}

func (h *PagesHandler) ServerPreferencesSyncImportHandler(w http.ResponseWriter, r *http.Request) {
	theme, lang, prefs, applied, _ := h.resolvePreferencesImport(r)
	consentPreferences, _ := consentCategories(r)
	consentRequired := len(applied) > 0 && !consentPreferences
	mayWriteCookies := r.Method != http.MethodHead
	if mayWriteCookies && consentPreferences && containsPreference(applied, "theme") {
		setThemeCookie(w, r, h.Trust, theme)
	}
	if mayWriteCookies && consentPreferences && containsPreference(applied, "lang") {
		setLangPreferenceCookie(w, r, h.Trust, lang)
	}
	if mayWriteCookies && consentPreferences && containsPreference(applied, lookupWidgetPreferenceCookie) {
		if value := prefs["widget"]; value != "" {
			setLookupWidgetPreference(w, r, h.Trust, value)
		}
	}
	ref := preferencesRedirectTarget(r, h.Trust)
	if consentRequired {
		ref = addRedirectQuery(ref, "consent_required", "1")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", ref)
	w.WriteHeader(http.StatusSeeOther)
}

// PreferencesImportResponse is the JSON shape for GET
// /api/{api_version}/server/preferences/sync/import — confirms which values were
// actually applied (empty string means the corresponding param was missing,
// unknown, or malformed and was dropped).
type PreferencesImportResponse struct {
	Theme           string            `json:"theme"`
	Lang            string            `json:"lang"`
	Prefs           map[string]string `json:"prefs"`
	Applied         []string          `json:"applied"`
	Ignored         []string          `json:"ignored"`
	ConsentRequired bool              `json:"consent_required,omitempty"`
}

// APIV1ServerPreferencesSyncImportHandler applies a validated import and
// returns the resulting guest preference state as JSON.
func (h *PagesHandler) APIV1ServerPreferencesSyncImportHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	currentTheme := h.currentTheme(r)
	currentLang := i18n.DetectLocaleFromCookieOrHeader(r)
	currentPrefs := currentLookupPreferences(r)
	theme, lang, prefs, applied, ignored := h.resolvePreferencesImport(r)
	consentPreferences, _ := consentCategories(r)
	consentRequired := len(applied) > 0 && !consentPreferences
	if consentRequired {
		ignored = append(ignored, applied...)
		applied = []string{}
		theme, lang, prefs = currentTheme, currentLang, currentPrefs
	}
	mayWriteCookies := r.Method != http.MethodHead
	if mayWriteCookies && consentPreferences && containsPreference(applied, "theme") {
		setThemeCookie(w, r, h.Trust, theme)
	}
	if mayWriteCookies && consentPreferences && containsPreference(applied, "lang") {
		setLangPreferenceCookie(w, r, h.Trust, lang)
	}
	if mayWriteCookies && consentPreferences && containsPreference(applied, lookupWidgetPreferenceCookie) {
		if value := prefs["widget"]; value != "" {
			setLookupWidgetPreference(w, r, h.Trust, value)
		}
	}
	SendAPIResponseOK(w, PreferencesImportResponse{Theme: theme, Lang: lang, Prefs: prefs, Applied: applied, Ignored: ignored, ConsentRequired: consentRequired}, nil)
}

func (h *PagesHandler) APIV1ServerPreferencesSyncHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	SendAPIResponseOK(w, PreferencesExportResponse(h.buildPreferencesExport(r)), nil)
}

// DismissAnnouncementHandler handles POST /server/announcements/dismiss.
// Appends the given announcement ID to the "dismissed_announcements" cookie.
// JS path: responds 204 No Content so JS can remove the banner without a page reload.
// No-JS path: detects text/html Accept header and redirects (PRG pattern) back to referrer.
func (h *PagesHandler) DismissAnnouncementHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.renderErrorPage(w, r, http.StatusMethodNotAllowed, i18n.T(r.Context(), "errors.method_not_allowed"))
		return
	}
	id := normalizeTextInput(r.FormValue("id"))
	if id == "" {
		h.renderErrorPage(w, r, http.StatusBadRequest, i18n.T(r.Context(), "errors.bad_request"))
		return
	}
	validID := false
	if h.WebUI != nil && h.WebUI.Announcements.Enabled {
		for _, announcement := range h.WebUI.Announcements.Messages {
			if announcement.ID == id && announcement.Dismissible {
				validID = true
				break
			}
		}
	}
	if !validID {
		h.renderErrorPage(w, r, http.StatusBadRequest, i18n.T(r.Context(), "errors.bad_request"))
		return
	}
	existing := dismissedAnnouncements(r)
	alreadyDismissed := false
	for _, ex := range existing {
		if ex == id {
			alreadyDismissed = true
			break
		}
	}
	if !alreadyDismissed {
		existing = append(existing, id)
	}
	if !privacysignal.OptedOut(r) {
		http.SetCookie(w, &http.Cookie{
			Name:     "dismissed_announcements",
			Value:    strings.Join(existing, ","),
			Path:     "/",
			MaxAge:   365 * 24 * 60 * 60,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   r.TLS != nil,
		})
	}
	// PRG redirect for no-JS browser form submissions (Accept: text/html).
	// JS fetch does not set text/html in Accept, so it receives 204 and handles the UI update.
	if httputil.AcceptsMediaType(r.Header, "text/html") {
		ref := safeRedirectTarget(r, r.Referer())
		http.Redirect(w, r, ref, http.StatusSeeOther)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
