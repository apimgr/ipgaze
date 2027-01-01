package server

import (
	"bytes"
	"embed"
	"html/template"
	"io"
	"io/fs"
	"math"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	"github.com/apimgr/ipgaze/src/common/httputil"
	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/theme"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/apimgr/ipgaze/src/server/handler"
	"github.com/yuin/goldmark"
	xhtml "golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

//go:embed all:template
var templateFS embed.FS

//go:embed static/*
var staticFS embed.FS

// templateFuncMap returns the template.FuncMap exposing the "t"/"tf"/"tp"
// translation helpers (per AI.md PART 30), the "themeColor" helper (per
// AI.md PART 16 "Themes (NON-NEGOTIABLE)"), and the "asset" cache-busting
// helper (per AI.md PART 9 "Asset Version-Busting (REQUIRED)") to all page
// and layout templates. Templates call the translation helpers with a
// locale string (e.g. .Lang) rather than a context.Context.
//
// assetStamp is the running build's {project_version}-{short_commit} stamp
// (see Server.AssetStamp); every hand-written "/static/..." URL in a
// template must instead go through {{ asset "/static/..." }} so a stale
// browser cache never survives a deploy.
func templateFuncMap(assetStamp string) template.FuncMap {
	return template.FuncMap{
		"componentGalleryVariants": componentGalleryVariants,
		"javascriptEnabled":        func() bool { return true },
		"operatorHTML":             func(string) template.HTML { return "" },
		"shellQuote":               shellQuote,
		"locationMapTileURL":       locationMapTileURL,
		"locationMapX":             locationMapPixelX,
		"locationMapY":             locationMapPixelY,
		"t": func(lang, key string) string {
			return i18n.Translate(lang, key)
		},
		"tf": func(lang, key string, args ...string) string {
			return i18n.TranslateFormat(lang, key, args...)
		},
		"tp": func(lang, key string, count int) string {
			return i18n.TranslatePlural(lang, key, count)
		},
		// languages populates the native-language options on the Preferences
		// page, where visitors explicitly change their locale (AI.md PART 30).
		"languages": i18n.AvailableLanguages,
		// nextTheme renders the theme toggle's POST target as the next mode
		// after the one actually in effect for this request (AI.md PART 16
		// "Theme Toggle" -> "Theme Cycle Logic"). A hardcoded target would
		// only ever switch the theme once and then resubmit the same value.
		"nextTheme": handler.NextTheme,
		// themeColor resolves the <meta name="theme-color"> value from the
		// same src/common/theme palette the stylesheet variables come from,
		// so the browser chrome tint tracks the theme actually in effect
		// instead of a hardcoded literal (AI.md PART 16 "Themes
		// (NON-NEGOTIABLE)": never hardcode colors).
		"themeColor": func(name string) string {
			return theme.GetThemePalette(name).Background
		},
		// asset appends the build stamp as a "?v=" query param (or "&v=" if
		// the path already has a query string) so the static handler can
		// tell a current-release request from a stale one (AI.md PART 9).
		"asset": func(path string) string {
			if assetStamp == "" {
				return path
			}
			sep := "?"
			if strings.Contains(path, "?") {
				sep = "&"
			}
			return path + sep + "v=" + assetStamp
		},
		"path": func(path string) string { return path },
		// trackingScript emits only the consent-gated, same-origin generated
		// endpoint. The handler rechecks consent and overlay routing before
		// returning provider-specific JavaScript (AI.md PART 16).
		"trackingScript": func(tracking config.TrackingConfig, enabled bool, sourceURL string) template.HTML {
			if !enabled || sourceURL == "" || config.ValidateTracking(&tracking) != nil {
				return ""
			}
			return template.HTML(`<script defer src="/server/tracking.js"></script>`)
		},
		// markdownToHTML renders built-in Markdown content blocks
		// (privacy.content.*) to sanitized HTML for privacy.tmpl
		// (AI.md PART 16 "/server/privacy"). goldmark's default renderer
		// HTML-escapes raw HTML in the source by default, so this is safe
		// against operator-authored config content.
		"markdownToHTML": func(src string) template.HTML {
			var buf strings.Builder
			if err := goldmark.Convert([]byte(src), &buf); err != nil {
				return template.HTML(template.HTMLEscapeString(src))
			}
			return template.HTML(buf.String())
		},
		"markdownSections": markdownSections,
		// humanize converts a snake_case identifier (e.g. a
		// SharingCondition.Condition value like "user_initiated") into a
		// human-readable, title-cased label ("User Initiated") for
		// privacy.tmpl's "Data Storage & Third-Party Sharing" section
		// (AI.md PART 16 "/server/privacy").
		"humanize": func(s string) string {
			words := strings.Split(strings.ReplaceAll(s, "_", " "), " ")
			for i, w := range words {
				if w == "" {
					continue
				}
				words[i] = strings.ToUpper(w[:1]) + w[1:]
			}
			return strings.Join(words, " ")
		},
	}
}

type componentGalleryPageData struct {
	handler.PageData
	VariantID       string
	VariantLabelKey string
}

func componentGalleryVariants(data handler.PageData) []componentGalleryPageData {
	variants := []struct {
		theme string
		dir   string
		id    string
		label string
	}{
		{theme: "dark", dir: "ltr", id: "gallery-dark-ltr", label: "debug.components.variant_dark_ltr"},
		{theme: "dark", dir: "rtl", id: "gallery-dark-rtl", label: "debug.components.variant_dark_rtl"},
		{theme: "light", dir: "ltr", id: "gallery-light-ltr", label: "debug.components.variant_light_ltr"},
		{theme: "light", dir: "rtl", id: "gallery-light-rtl", label: "debug.components.variant_light_rtl"},
	}
	result := make([]componentGalleryPageData, 0, len(variants))
	for _, variant := range variants {
		page := data
		page.Theme = variant.theme
		page.Dir = variant.dir
		result = append(result, componentGalleryPageData{
			PageData:        page,
			VariantID:       variant.id,
			VariantLabelKey: variant.label,
		})
	}
	return result
}

func locationMapTileURL(latitude, longitude float64) string {
	x, y, _, _ := locationMapTilePosition(latitude, longitude)
	return "https://tile.openstreetmap.org/6/" + strconv.Itoa(x) + "/" + strconv.Itoa(y) + ".png"
}

func locationMapPixelX(latitude, longitude float64) int {
	_, _, x, _ := locationMapTilePosition(latitude, longitude)
	return x
}

func locationMapPixelY(latitude, longitude float64) int {
	_, _, _, y := locationMapTilePosition(latitude, longitude)
	return y
}

func locationMapTilePosition(latitude, longitude float64) (int, int, int, int) {
	const zoom = 6
	const tileSize = 256
	const maxLatitude = 85.05112878
	latitude = math.Max(-maxLatitude, math.Min(maxLatitude, latitude))
	longitude = math.Max(-180, math.Min(math.Nextafter(180, 0), longitude))
	scale := math.Exp2(zoom)
	worldX := (longitude + 180) / 360 * scale
	radians := latitude * math.Pi / 180
	worldY := (1 - math.Asinh(math.Tan(radians))/math.Pi) / 2 * scale
	tileX := int(math.Floor(worldX))
	tileY := int(math.Floor(worldY))
	pixelX := int(math.Floor((worldX - math.Floor(worldX)) * tileSize))
	pixelY := int(math.Floor((worldY - math.Floor(worldY)) * tileSize))
	maxTile := int(scale) - 1
	tileX = max(0, min(maxTile, tileX))
	tileY = max(0, min(maxTile, tileY))
	pixelX = max(0, min(tileSize-1, pixelX))
	pixelY = max(0, min(tileSize-1, pixelY))
	return tileX, tileY, pixelX, pixelY
}

// shellQuote escapes one value for use as a POSIX shell argument.
func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

type helpMarkdownSection struct {
	ID      string
	Title   string
	Content template.HTML
}

func markdownSections(src, fallbackTitle string) []helpMarkdownSection {
	var rendered strings.Builder
	if err := goldmark.Convert([]byte(src), &rendered); err != nil {
		return []helpMarkdownSection{{ID: "help-overview", Title: fallbackTitle, Content: template.HTML(template.HTMLEscapeString(src))}}
	}
	context := &xhtml.Node{Type: xhtml.ElementNode, Data: "div", DataAtom: atom.Div}
	nodes, err := xhtml.ParseFragment(strings.NewReader(rendered.String()), context)
	if err != nil {
		return []helpMarkdownSection{{ID: "help-overview", Title: fallbackTitle, Content: template.HTML(rendered.String())}}
	}
	sections := make([]helpMarkdownSection, 0, 4)
	title := fallbackTitle
	sawHeading := false
	var body strings.Builder
	ids := make(map[string]int)
	flush := func() {
		if body.Len() == 0 && len(sections) > 0 {
			return
		}
		base := markdownID(title)
		ids[base]++
		id := base
		if ids[base] > 1 {
			id += "-" + strconv.Itoa(ids[base])
		}
		sections = append(sections, helpMarkdownSection{ID: id, Title: title, Content: template.HTML(body.String())})
		body.Reset()
	}
	for _, node := range nodes {
		if node.Type == xhtml.ElementNode && (node.DataAtom == atom.H1 || node.DataAtom == atom.H2) {
			if body.Len() > 0 || sawHeading {
				flush()
			}
			title = strings.TrimSpace(markdownText(node))
			if title == "" {
				title = fallbackTitle
			}
			sawHeading = true
			continue
		}
		if err := xhtml.Render(&body, node); err != nil {
			return []helpMarkdownSection{{ID: "help-overview", Title: fallbackTitle, Content: template.HTML(template.HTMLEscapeString(src))}}
		}
	}
	if body.Len() > 0 || !sawHeading {
		flush()
	}
	return sections
}

func markdownID(value string) string {
	var id strings.Builder
	separator := false
	for _, r := range strings.ToLower(value) {
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			if separator && id.Len() > 0 {
				id.WriteByte('-')
			}
			id.WriteRune(r)
			separator = false
		} else {
			separator = true
		}
	}
	if id.Len() == 0 {
		return "help-section"
	}
	return "help-" + id.String()
}

func markdownText(node *xhtml.Node) string {
	var text strings.Builder
	var visit func(*xhtml.Node)
	visit = func(current *xhtml.Node) {
		if current.Type == xhtml.TextNode {
			text.WriteString(current.Data)
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(node)
	return text.String()
}

// InitTemplates validates that the embedded template FS is parseable.
// Per AI.md PART 16: All template files MUST use .tmpl extension.
// The result is discarded here; NewPageRenderer() creates per-request trees.
func InitTemplates() error {
	_, err := template.New("").Funcs(templateFuncMap("")).ParseFS(templateFS,
		"template/*.tmpl",
		"template/*/*.tmpl",
		"template/*/*/*.tmpl",
	)
	return err
}

// PageRenderer renders a named page template into w using the shared layout.
// The page argument is the filename (e.g. "about.tmpl") under template/page/.
// This avoids duplicate {{define}} conflicts when all page templates share the
// same "title" and "content" block names.
type PageRenderer func(w http.ResponseWriter, r *http.Request, page string, data interface{}) error

// buildBaseTemplate parses the shared layout+partials template set. Both
// NewPageRenderer (200 OK pages) and NewTemplateExecutor (the buffered,
// status-agnostic executor used by error.go's themed error-page path) clone
// this same base so the two never duplicate the ParseFS() call list.
func buildBaseTemplate(assetStamp string) *template.Template {
	return template.Must(template.New("").Funcs(templateFuncMap(assetStamp)).ParseFS(templateFS,
		"template/layout/base.tmpl",
		"template/layout/public.tmpl",
		"template/component/pwa.tmpl",
		"template/partial/head.tmpl",
		"template/partial/scripts.tmpl",
		"template/partial/public/header.tmpl",
		"template/partial/public/nav.tmpl",
		"template/partial/public/footer.tmpl",
		"template/partial/error.tmpl",
		"template/partial/announcement_banner.tmpl",
		"template/partial/consent_banner.tmpl",
	))
}

// NewPageRenderer returns a PageRenderer backed by the embedded template FS.
// Each call clones the layout+partials base and then parses only the requested
// page template on top, so per-page {{define "title"}} and {{define "content"}}
// blocks never conflict with one another. assetStamp is threaded into the
// "asset" template helper (AI.md PART 9 "Asset Version-Busting").
func NewPageRenderer(assetStamp string, trustResolvers ...*netutil.TrustResolver) PageRenderer {
	base := buildBaseTemplate(assetStamp)
	var trust *netutil.TrustResolver
	if len(trustResolvers) > 0 {
		trust = trustResolvers[0]
	}
	return func(w http.ResponseWriter, r *http.Request, page string, data interface{}) error {
		t, err := base.Clone()
		if err != nil {
			return err
		}
		prefix := netutil.BaseURLPath(r, trust)
		withPrefix := func(path string) string {
			if prefix == "/" || path == "" || strings.HasPrefix(path, "//") || strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
				return path
			}
			if path == prefix || strings.HasPrefix(path, prefix+"/") {
				return path
			}
			return prefix + "/" + strings.TrimLeft(path, "/")
		}
		t = t.Funcs(template.FuncMap{
			"operatorHTML": func(name string) template.HTML {
				if provider, ok := data.(interface{ OperatorContent(string) template.HTML }); ok {
					return provider.OperatorContent(name)
				}
				return ""
			},
			"path": withPrefix,
			"javascriptEnabled": func() bool {
				return !httputil.IsTextBrowser(r.UserAgent())
			},
			"asset": func(path string) string {
				path = withPrefix(path)
				if assetStamp == "" {
					return path
				}
				sep := "?"
				if strings.Contains(path, "?") {
					sep = "&"
				}
				return path + sep + "v=" + assetStamp
			},
			"trackingScript": func(tracking config.TrackingConfig, enabled bool, sourceURL string) template.HTML {
				if httputil.IsTextBrowser(r.UserAgent()) || !enabled || sourceURL == "" || config.ValidateTracking(&tracking) != nil {
					return ""
				}
				return template.HTML(`<script defer src="` + template.HTMLEscapeString(withPrefix("/server/tracking.js")) + `"></script>`)
			},
		})
		t, err = t.ParseFS(templateFS, "template/page/"+page)
		if err != nil {
			return err
		}
		var body bytes.Buffer
		if err := t.ExecuteTemplate(&body, "base", data); err != nil {
			return err
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// HTML documents are always fetched fresh (AI.md PART 9 "HTTP Cache
		// Headers") — the versioned static assets they reference are what
		// gets the long-lived cache instead. The ETag still lets an
		// intermediary that ignores no-store revalidate against the build.
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("ETag", `"`+assetStamp+`"`)
		// Version-change purge (AI.md PART 9 "Version-Change Purge
		// (Clear-Site-Data)"): evict a stale browser cache/service worker in
		// one shot when the client's build cookie disagrees with this build.
		applyVersionPurge(w, r, assetStamp, trust)
		_, err = w.Write(body.Bytes())
		return err
	}
}

// NewTemplateExecutor returns a function that renders a named page template
// (layout+partials+page) into an arbitrary io.Writer, without touching HTTP
// headers or the status line. error.go's themed error-page path (AI.md PART
// 16 "Error Pages (MUST Match Theme)") uses this to render into a buffer
// first and only commit the write to the real http.ResponseWriter once the
// render succeeds — the "guaranteed response" pattern: a template failure
// must never corrupt a partially-written response, so the caller falls back
// to the minimal plain-text response untouched on error.
func NewTemplateExecutor(assetStamp string, trustResolvers ...*netutil.TrustResolver) func(w io.Writer, r *http.Request, page string, data interface{}) error {
	base := buildBaseTemplate(assetStamp)
	var trust *netutil.TrustResolver
	if len(trustResolvers) > 0 {
		trust = trustResolvers[0]
	}
	return func(w io.Writer, r *http.Request, page string, data interface{}) error {
		t, err := base.Clone()
		if err != nil {
			return err
		}
		prefix := netutil.BaseURLPath(r, trust)
		withPrefix := func(path string) string {
			if prefix == "/" || path == "" || strings.HasPrefix(path, "//") || strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
				return path
			}
			if path == prefix || strings.HasPrefix(path, prefix+"/") {
				return path
			}
			return prefix + "/" + strings.TrimLeft(path, "/")
		}
		t = t.Funcs(template.FuncMap{
			"path": withPrefix,
			"javascriptEnabled": func() bool {
				return !httputil.IsTextBrowser(r.UserAgent())
			},
			"asset": func(path string) string {
				path = withPrefix(path)
				if assetStamp == "" {
					return path
				}
				sep := "?"
				if strings.Contains(path, "?") {
					sep = "&"
				}
				return path + sep + "v=" + assetStamp
			},
			"trackingScript": func(tracking config.TrackingConfig, enabled bool, sourceURL string) template.HTML {
				if httputil.IsTextBrowser(r.UserAgent()) || !enabled || sourceURL == "" || config.ValidateTracking(&tracking) != nil {
					return ""
				}
				return template.HTML(`<script defer src="` + template.HTMLEscapeString(withPrefix("/server/tracking.js")) + `"></script>`)
			},
		})
		t, err = t.ParseFS(templateFS, "template/page/"+page)
		if err != nil {
			return err
		}
		return t.ExecuteTemplate(w, "base", data)
	}
}

// StaticHandler serves embedded static files
func StaticHandler() http.Handler {
	// Strip the "static" prefix from the embedded FS
	staticContent, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	return http.FileServer(http.FS(staticContent))
}
