package server

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestSitemapXML asserts /sitemap.xml is served, carries the sitemaps.org
// namespace and the homepage entry, and never leaks an /api/ path
// (AI.md PART 24 "Sitemap Generation Rules").
func TestSitemapXML(t *testing.T) {
	log.SetOutput(io.Discard)
	srv := testServer()
	srv.BuildDate = "2026-12-22T12:00:00Z"
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	out, status, err := httpGet(ts.URL+"/sitemap.xml", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if !strings.Contains(out, sitemapNamespace) {
		t.Errorf("sitemap missing namespace: %s", out)
	}
	if !strings.Contains(out, "<priority>1.0</priority>") {
		t.Errorf("sitemap missing homepage entry: %s", out)
	}
	for _, path := range []string{"/server/dpo", "/server/security", "/server/security/policy", "/server/security/thanks"} {
		if !strings.Contains(out, path) {
			t.Errorf("sitemap missing public page %q: %s", path, out)
		}
	}
	if strings.Contains(out, "/api/") {
		t.Errorf("sitemap must never list an API path: %s", out)
	}
	if strings.Contains(out, "/server/contact") {
		t.Errorf("sitemap must never list the private report form: %s", out)
	}
	if strings.Contains(out, "<lastmod>") {
		t.Errorf("sitemap must omit lastmod when no authoritative page modification date exists: %s", out)
	}
}

func TestSplitSitemapRouteReturnsNotFoundWhenUnsplit(t *testing.T) {
	srv := testServer()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	for _, path := range []string{"/sitemap-1.xml", "/sitemap-0.xml", "/sitemap-invalid.xml"} {
		response, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s status = %d, want %d", path, response.StatusCode, http.StatusNotFound)
		}
	}
}

func TestPathAllowedByRobots(t *testing.T) {
	tests := []struct {
		path  string
		allow []string
		deny  []string
		want  bool
	}{
		{path: "/", allow: []string{"/"}, want: true},
		{path: "/server/help", allow: []string{"/"}, deny: []string{"/server"}, want: false},
		{path: "/server/help", allow: []string{"/server"}, want: true},
		{path: "/server/help", allow: []string{"/"}, deny: []string{"/private"}, want: true},
		{path: "/server/help", allow: []string{"/api"}, want: false},
	}
	for _, test := range tests {
		if got := pathAllowedByRobots(test.path, test.allow, test.deny); got != test.want {
			t.Errorf("pathAllowedByRobots(%q, %v, %v) = %t, want %t", test.path, test.allow, test.deny, got, test.want)
		}
	}
}

// TestAPITextSuffixForcesPlainText asserts the `.txt` suffix works on an
// arbitrary /api/v1 route, not only the endpoints that register a second
// literal path (AI.md PART 14 content-negotiation priority 1).
func TestAPITextSuffixForcesPlainText(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	out, status, err := httpGet(ts.URL+"/api/v1/ip.txt", "application/json", "")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if strings.Contains(out, "{") {
		t.Errorf("`.txt` request returned JSON: %s", out)
	}
	if !strings.Contains(out, "127.0.0.1") {
		t.Errorf("response missing IP: %s", out)
	}
}
