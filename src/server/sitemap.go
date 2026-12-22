package server

import (
	"encoding/xml"
	"net/http"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/apimgr/ipgaze/src/server/handler"
)

// sitemapURL is one <url> entry of the sitemaps.org 0.9 schema.
type sitemapURL struct {
	Loc        string `xml:"loc"`
	LastMod    string `xml:"lastmod"`
	ChangeFreq string `xml:"changefreq"`
	Priority   string `xml:"priority"`
}

// sitemapURLSet is the document root of a sitemaps.org 0.9 sitemap.
type sitemapURLSet struct {
	XMLName xml.Name     `xml:"urlset"`
	Xmlns   string       `xml:"xmlns,attr"`
	URLs    []sitemapURL `xml:"url"`
}

// sitemapNamespace is the fixed schema URI required by the sitemap protocol.
const sitemapNamespace = "http://www.sitemaps.org/schemas/sitemap/0.9"

// sitemapEntry describes one crawlable path before it is resolved against the
// request's own scheme and host.
type sitemapEntry struct {
	path       string
	changeFreq string
	priority   string
}

// sitemapEntries lists every path that AI.md PART 24 "Sitemap Generation Rules"
// allows in the sitemap: the homepage at priority 1.0/daily, the public
// informational pages at 0.8/weekly, and the API documentation pages at
// 0.7/weekly. Nothing under /api/ and no authenticated server-management page
// is ever listed.
var sitemapEntries = []sitemapEntry{
	{path: "/", changeFreq: "daily", priority: "1.0"},
	{path: "/server/about", changeFreq: "weekly", priority: "0.8"},
	{path: "/server/help", changeFreq: "weekly", priority: "0.8"},
	{path: "/server/privacy", changeFreq: "weekly", priority: "0.8"},
	{path: "/server/dpo", changeFreq: "weekly", priority: "0.8"},
	{path: "/server/terms", changeFreq: "weekly", priority: "0.8"},
	{path: "/server/security", changeFreq: "weekly", priority: "0.8"},
	{path: "/server/security/policy", changeFreq: "weekly", priority: "0.8"},
	{path: "/server/security/thanks", changeFreq: "weekly", priority: "0.8"},
	{path: "/server/docs/swagger", changeFreq: "weekly", priority: "0.7"},
	{path: "/server/docs/graphql", changeFreq: "weekly", priority: "0.7"},
}

// sitemapLastMod returns the W3C date used for every <lastmod>. The build
// timestamp is the moment the served content last changed; the process start
// time is the fallback for a binary built without the ldflag.
func (s *Server) sitemapLastMod() string {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05Z", "2006-01-02"} {
		if t, err := time.Parse(layout, s.BuildDate); err == nil {
			return t.UTC().Format("2006-01-02")
		}
	}
	if !s.StartTime.IsZero() {
		return s.StartTime.UTC().Format("2006-01-02")
	}
	return time.Now().UTC().Format("2006-01-02")
}

// sitemapHandler serves the dynamically generated /sitemap.xml required of
// every project by AI.md PART 24 and caps it at server.seo.sitemap.max_urls.
func (s *Server) sitemapHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		maxURLs := len(sitemapEntries)
		if s.config != nil && s.config.Server.SEO.Sitemap.MaxURLs > 0 && s.config.Server.SEO.Sitemap.MaxURLs < maxURLs {
			maxURLs = s.config.Server.SEO.Sitemap.MaxURLs
		}
		excluded := make(map[string]bool)
		for _, path := range handler.RegisteredHubPagePaths() {
			excluded[path] = true
		}
		lastMod := s.sitemapLastMod()
		set := sitemapURLSet{Xmlns: sitemapNamespace}
		added := 0
		robots := config.DefaultConfig().Web.Robots
		if s.config != nil {
			robots = s.config.Web.Robots
		}
		for _, entry := range sitemapEntries {
			if excluded[entry.path] || !pathAllowedByRobots(entry.path, robots.Allow, robots.Deny) || added >= maxURLs {
				continue
			}
			set.URLs = append(set.URLs, sitemapURL{
				Loc:        netutil.BuildURL(r, s.getTrust(), entry.path),
				LastMod:    lastMod,
				ChangeFreq: entry.changeFreq,
				Priority:   entry.priority,
			})
			added++
		}
		body, err := xml.MarshalIndent(set, "", "  ")
		if err != nil {
			// AI.md 24407/24415: a 500 is a theme-required error page, so the
			// response is negotiated rather than a bare http.Error body.
			writeNegotiatedError(w, r, http.StatusInternalServerError, "", i18n.T(r.Context(), "errors.server_error"))
			return
		}
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write([]byte(xml.Header))
		_, _ = w.Write(body)
		_, _ = w.Write([]byte("\n"))
	}
}

// sitemapFileHandler keeps the split-sitemap route mounted even when this
// project has too few public URLs to create child sitemap files.
func (s *Server) sitemapFileHandler() http.HandlerFunc {
	return http.NotFound
}

func pathAllowedByRobots(path string, allow, deny []string) bool {
	allowed := false
	for _, rule := range allow {
		rule = strings.TrimSpace(rule)
		if rule != "" && strings.HasPrefix(path, rule) {
			allowed = true
			break
		}
	}
	if !allowed {
		return false
	}
	for _, rule := range deny {
		rule = strings.TrimSpace(rule)
		if rule != "" && strings.HasPrefix(path, rule) {
			return false
		}
	}
	return true
}
