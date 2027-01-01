package blocklist

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/sourcehealth"
)

func newTestBlocklistManager(t *testing.T, dir string, sources []Source) *blocklistManager {
	t.Helper()
	manager := NewBlocklistManager(dir, sources)
	manager.testHTTPClient = &http.Client{Transport: http.DefaultTransport}
	return manager
}

func TestUpdateContextStopsBeforeStartingDownload(t *testing.T) {
	manager := newTestBlocklistManager(t, t.TempDir(), []Source{{Name: "test", Type: "ip", URL: "https://example.test/list", File: "test.txt"}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := manager.UpdateContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("UpdateContext error = %v, want context cancellation", err)
	}
}

// ---------------------------------------------------------------------------
// NewBlocklistManager
// ---------------------------------------------------------------------------

func TestNewBlocklistManager_DefaultSources(t *testing.T) {
	m := NewBlocklistManager("/tmp/testbl", nil)
	if len(m.sources) != len(DefaultSources) {
		t.Errorf("sources len = %d, want %d (defaults)", len(m.sources), len(DefaultSources))
	}
}

func TestNewBlocklistManager_CustomSources(t *testing.T) {
	custom := []Source{{Name: "test", URL: "http://example.com", File: "test.txt"}}
	m := NewBlocklistManager("/tmp/testbl", custom)
	if len(m.sources) != 1 || m.sources[0].Name != "test" {
		t.Errorf("sources = %+v, want custom source", m.sources)
	}
}

func TestNewBlocklistManager_EmptySources_FallsBackToDefaults(t *testing.T) {
	m := NewBlocklistManager("/tmp/testbl", []Source{})
	if len(m.sources) != len(DefaultSources) {
		t.Errorf("empty sources should fall back to defaults; got %d, want %d",
			len(m.sources), len(DefaultSources))
	}
}

func TestIsBlockedBlocklistIP(t *testing.T) {
	for _, raw := range []string{
		"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1",
		"168.63.129.16", "100.100.100.200", "192.0.2.1", "198.18.0.1",
		"2001:db8::1", "fd00::1", "fe80::1",
	} {
		if ip := net.ParseIP(raw); !isBlockedBlocklistIP(ip) {
			t.Errorf("isBlockedBlocklistIP(%s) = false, want true", raw)
		}
	}
	for _, raw := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if ip := net.ParseIP(raw); isBlockedBlocklistIP(ip) {
			t.Errorf("isBlockedBlocklistIP(%s) = true, want false", raw)
		}
	}
}

func TestNewBlocklistHTTPClientPinsValidatedAddress(t *testing.T) {
	lookupCalls := 0
	var dialAddress string
	client, err := newBlocklistHTTPClient("https://feeds.example.test/list", time.Second, func(_ context.Context, host string) ([]net.IP, error) {
		lookupCalls++
		if host != "feeds.example.test" {
			t.Fatalf("lookup host = %q", host)
		}
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}, func(_ context.Context, _, address string) (net.Conn, error) {
		dialAddress = address
		local, remote := net.Pipe()
		go func() {
			if err := remote.Close(); err != nil {
				t.Errorf("close peer connection: %v", err)
			}
		}()
		return local, nil
	})
	if err != nil {
		t.Fatalf("newBlocklistHTTPClient: %v", err)
	}
	transport := client.Transport.(*http.Transport)
	conn, err := transport.DialContext(context.Background(), "tcp", "feeds.example.test:443")
	if err != nil {
		t.Fatalf("pinned dial: %v", err)
	}
	_ = conn.Close()
	if lookupCalls != 1 {
		t.Errorf("lookup calls = %d, want one", lookupCalls)
	}
	if dialAddress != "93.184.216.34:443" {
		t.Errorf("dial address = %q, want validated address", dialAddress)
	}
}

func TestNewBlocklistHTTPClientRejectsProhibitedAndInsecureDestinations(t *testing.T) {
	for _, test := range []struct {
		name string
		url  string
		ip   net.IP
	}{
		{name: "HTTP", url: "http://feeds.example.test/list", ip: net.ParseIP("93.184.216.34")},
		{name: "private answer", url: "https://feeds.example.test/list", ip: net.ParseIP("10.0.0.4")},
		{name: "metadata answer", url: "https://feeds.example.test/list", ip: net.ParseIP("169.254.169.254")},
		{name: "metadata hostname", url: "https://metadata.google.internal/list", ip: net.ParseIP("93.184.216.34")},
	} {
		t.Run(test.name, func(t *testing.T) {
			lookupCalls := 0
			_, err := newBlocklistHTTPClient(test.url, time.Second, func(_ context.Context, _ string) ([]net.IP, error) {
				lookupCalls++
				return []net.IP{test.ip}, nil
			}, func(context.Context, string, string) (net.Conn, error) {
				t.Fatal("dial called for rejected destination")
				return nil, nil
			})
			if err == nil {
				t.Fatal("expected destination rejection")
			}
			if strings.Contains(strings.ToLower(test.name), "http") && lookupCalls != 0 {
				t.Errorf("insecure URL performed %d DNS lookups, want none", lookupCalls)
			}
		})
	}
}

func TestNewBlocklistHTTPClientPinsRedirectDestination(t *testing.T) {
	lookupCalls := 0
	var dialAddress string
	client, err := newBlocklistHTTPClient("https://feeds.example.test/list", time.Second, func(_ context.Context, _ string) ([]net.IP, error) {
		lookupCalls++
		if lookupCalls == 1 {
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		}
		return []net.IP{net.ParseIP("1.1.1.1")}, nil
	}, func(_ context.Context, _, address string) (net.Conn, error) {
		dialAddress = address
		local, remote := net.Pipe()
		go func() {
			if err := remote.Close(); err != nil {
				t.Errorf("close peer connection: %v", err)
			}
		}()
		return local, nil
	})
	if err != nil {
		t.Fatalf("newBlocklistHTTPClient: %v", err)
	}
	redirect := httptest.NewRequest(http.MethodGet, "https://mirror.example.test/list", nil)
	if err := client.CheckRedirect(redirect, []*http.Request{httptest.NewRequest(http.MethodGet, "https://feeds.example.test/list", nil)}); err != nil {
		t.Fatalf("check redirect: %v", err)
	}
	conn, err := client.Transport.(*http.Transport).DialContext(context.Background(), "tcp", "mirror.example.test:443")
	if err != nil {
		t.Fatalf("redirect pinned dial: %v", err)
	}
	_ = conn.Close()
	if lookupCalls != 2 {
		t.Errorf("lookup calls = %d, want one per URL", lookupCalls)
	}
	if dialAddress != "1.1.1.1:443" {
		t.Errorf("redirect dial address = %q, want validated redirect address", dialAddress)
	}
}

// ---------------------------------------------------------------------------
// Lookup.LoadDir — file parsing and Contains
// ---------------------------------------------------------------------------

// writeTxt writes a blocklist .txt file to dir.
func writeTxt(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatalf("writeTxt(%q): %v", name, err)
	}
}

func writeUpdatedMarker(t *testing.T, dir, id string, updated time.Time) {
	t.Helper()
	path := filepath.Join(dir, id+".last_updated")
	if err := os.WriteFile(path, []byte(updated.UTC().Format(time.RFC3339)+"\n"), 0o644); err != nil {
		t.Fatalf("write marker %q: %v", id, err)
	}
}

func TestLookup_LoadDir_EmptyDir_NoError(t *testing.T) {
	var l Lookup
	dir := t.TempDir()
	if err := l.LoadDir(dir); err != nil {
		t.Errorf("LoadDir on empty dir: %v", err)
	}
}

func TestLookupSummaryContainsCountsWithoutRules(t *testing.T) {
	dir := t.TempDir()
	writeTxt(t, dir, "zeta.txt", "192.0.2.1\ninvalid\n192.0.2.0/24\n")
	writeTxt(t, dir, "alpha.txt", "198.51.100.1\n")
	writeUpdatedMarker(t, dir, "alpha", time.Now())
	writeUpdatedMarker(t, dir, "zeta", time.Now())
	var lookup Lookup
	if err := lookup.LoadDir(dir); err != nil {
		t.Fatal(err)
	}
	summary := lookup.Summary()
	if summary.TotalRules != 3 || len(summary.Sources) != 2 {
		t.Fatalf("summary = %+v, want three rules from two sources", summary)
	}
	if summary.Sources[0].ID != "alpha" || summary.Sources[0].RuleCount != 1 || summary.Sources[0].UpdatedAt.IsZero() {
		t.Errorf("first source = %+v, want sorted alpha metadata", summary.Sources[0])
	}
	if summary.Sources[1].ID != "zeta" || summary.Sources[1].RuleCount != 2 {
		t.Errorf("second source = %+v, want zeta with two valid rules", summary.Sources[1])
	}
}

func TestLookup_LoadDir_NonExistentDir_NoError(t *testing.T) {
	var l Lookup
	if err := l.LoadDir("/tmp/this-dir-does-not-exist-ipgaze-test"); err != nil {
		t.Errorf("LoadDir on non-existent dir: %v", err)
	}
}

func TestLookup_HealthStatus(t *testing.T) {
	dir := t.TempDir()
	writeTxt(t, dir, "fresh.txt", "203.0.113.1\n")
	writeTxt(t, dir, "empty.txt", "# no entries\n")
	old := time.Now().Add(-(maxBlocklistAge + time.Hour))
	writeUpdatedMarker(t, dir, "fresh", old)
	writeUpdatedMarker(t, dir, "empty", time.Now())
	if err := os.Chtimes(filepath.Join(dir, "empty.txt"), time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	var l Lookup
	if got := l.HealthStatus("missing"); got != "degraded" {
		t.Fatalf("missing list status = %q, want degraded fail-open state", got)
	}
	if err := l.LoadDir(dir); err != nil {
		t.Fatal(err)
	}
	if !l.hasData() {
		t.Fatal("expected parsed list data")
	}
	if got := l.HealthStatus("fresh"); got != "degraded" {
		t.Errorf("stale list status = %q, want degraded", got)
	}
	if got := l.HealthStatus("empty"); got != "degraded" {
		t.Errorf("empty list status = %q, want degraded fail-open state", got)
	}
	writeTxt(t, dir, "fresh.txt", "203.0.113.1\n")
	writeUpdatedMarker(t, dir, "fresh", time.Now())
	if err := l.LoadDir(dir); err != nil {
		t.Fatal(err)
	}
	if got := l.HealthStatus("fresh"); got != "ok" {
		t.Errorf("fresh list status = %q, want ok", got)
	}
}

func TestLookup_HealthStatusFreshnessThreshold(t *testing.T) {
	dir := t.TempDir()
	writeTxt(t, dir, "recent.txt", "203.0.113.2\n")
	justFresh := time.Now().Add(-maxBlocklistAge + time.Minute)
	writeUpdatedMarker(t, dir, "recent", justFresh)
	var l Lookup
	if err := l.LoadDir(dir); err != nil {
		t.Fatal(err)
	}
	if got := l.HealthStatus("recent"); got != "ok" {
		t.Fatalf("list younger than 72 hours status = %q, want ok", got)
	}
	stale := time.Now().Add(-maxBlocklistAge - time.Minute)
	l.mu.Lock()
	l.healthUpdated["recent"] = stale
	l.mu.Unlock()
	if got := l.HealthStatus("recent"); got != "degraded" {
		t.Fatalf("list older than 72 hours status = %q, want degraded", got)
	}
}

func TestLookup_HealthStatusRequiresPerSourceMarker(t *testing.T) {
	dir := t.TempDir()
	writeTxt(t, dir, "source.txt", "203.0.113.3\n")
	var lookup Lookup
	if err := lookup.LoadDir(dir); err != nil {
		t.Fatal(err)
	}
	if got := lookup.HealthStatus("source"); got != "degraded" {
		t.Fatalf("source without its own freshness marker = %q, want degraded", got)
	}
}

func TestUpdateFailureDegradesLastGoodSourceImmediately(t *testing.T) {
	const sourceID = "update_failure"
	defer sourcehealth.Clear("blocklist_" + sourceID)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	dataDir := t.TempDir()
	source := Source{Name: sourceID, Type: "ip", URL: server.URL, File: sourceID + ".txt"}
	writeTxt(t, dataDir, source.File, "203.0.113.4\n")
	writeUpdatedMarker(t, dataDir, sourceID, time.Now())
	var lookup Lookup
	if err := lookup.LoadDir(dataDir); err != nil {
		t.Fatal(err)
	}
	if got := lookup.HealthStatus(sourceID); got != "ok" {
		t.Fatalf("initial source health = %q, want ok", got)
	}

	manager := newTestBlocklistManager(t, dataDir, []Source{source})
	manager.testHTTPClient = server.Client()
	if err := manager.UpdateContext(context.Background(), true); err == nil {
		t.Fatal("UpdateContext succeeded for an unauthorized source")
	}
	if got := lookup.HealthStatus(sourceID); got != "degraded" {
		t.Fatalf("source health after failed update = %q, want degraded", got)
	}
}

func TestLookup_Contains_SingleIP(t *testing.T) {
	dir := t.TempDir()
	writeTxt(t, dir, "ips.txt", "1.2.3.4\n192.168.0.1\n")

	var l Lookup
	if err := l.LoadDir(dir); err != nil {
		t.Fatalf("LoadDir: %v", err)
	}

	cases := []struct {
		ip   string
		want bool
	}{
		{"1.2.3.4", true},
		{"192.168.0.1", true},
		{"1.2.3.5", false},
		{"10.0.0.1", false},
	}
	for _, tc := range cases {
		ip := net.ParseIP(tc.ip)
		if got := l.Contains(ip); got != tc.want {
			t.Errorf("Contains(%q) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestLookup_Contains_CIDR(t *testing.T) {
	dir := t.TempDir()
	writeTxt(t, dir, "nets.txt", "10.0.0.0/8\n172.16.0.0/12\n")

	var l Lookup
	if err := l.LoadDir(dir); err != nil {
		t.Fatalf("LoadDir: %v", err)
	}

	cases := []struct {
		ip   string
		want bool
	}{
		{"10.1.2.3", true},
		{"10.0.0.0", true},
		{"10.255.255.255", true},
		{"172.20.0.1", true},
		{"192.168.0.1", false},
		{"11.0.0.1", false},
	}
	for _, tc := range cases {
		ip := net.ParseIP(tc.ip)
		if got := l.Contains(ip); got != tc.want {
			t.Errorf("Contains(%q) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestLookup_LoadDirWithConfigEnforcesCIDRFormat(t *testing.T) {
	dir := t.TempDir()
	writeTxt(t, dir, "feed.txt", "192.0.2.7\n198.51.100.0/24\n")
	var lookup Lookup
	if err := lookup.LoadDirWithConfig(dir, map[string]string{"feed": "ip"}, map[string]string{"feed": "cidr"}); err != nil {
		t.Fatal(err)
	}
	if lookup.Contains(net.ParseIP("192.0.2.7")) {
		t.Fatal("cidr source accepted a plain IP address")
	}
	if !lookup.Contains(net.ParseIP("198.51.100.10")) {
		t.Fatal("cidr source did not load its CIDR entry")
	}
}

// Comments and blank lines must be skipped.
func TestLookup_LoadDir_SkipsCommentsAndBlanks(t *testing.T) {
	dir := t.TempDir()
	writeTxt(t, dir, "mix.txt",
		"# this is a comment\n"+
			"; also a comment\n"+
			"\n"+
			"5.5.5.5\n"+
			"  \n"+
			"# another comment\n"+
			"6.6.6.6\n")

	var l Lookup
	if err := l.LoadDir(dir); err != nil {
		t.Fatalf("LoadDir: %v", err)
	}

	for _, ip := range []string{"5.5.5.5", "6.6.6.6"} {
		if !l.Contains(net.ParseIP(ip)) {
			t.Errorf("Contains(%q) = false, want true (comment/blank skipping broken)", ip)
		}
	}
}

// Inline comments after an IP/CIDR must be stripped.
func TestLookup_LoadDir_StripsInlineComments(t *testing.T) {
	dir := t.TempDir()
	writeTxt(t, dir, "inline.txt", "7.7.7.7 # some note\n8.8.0.0/16 ; another note\n")

	var l Lookup
	if err := l.LoadDir(dir); err != nil {
		t.Fatalf("LoadDir: %v", err)
	}

	if !l.Contains(net.ParseIP("7.7.7.7")) {
		t.Error("Contains(7.7.7.7) = false after stripping inline comment")
	}
	if !l.Contains(net.ParseIP("8.8.1.2")) {
		t.Error("Contains(8.8.1.2) = false after stripping inline comment from CIDR")
	}
}

// Non-.txt files in the directory must be ignored.
func TestLookup_LoadDir_IgnoresNonTxtFiles(t *testing.T) {
	dir := t.TempDir()
	writeTxt(t, dir, "bad.csv", "9.9.9.9\n")
	if err := os.WriteFile(filepath.Join(dir, "info.json"), []byte(`{"ip":"9.9.9.9"}`), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	var l Lookup
	if err := l.LoadDir(dir); err != nil {
		t.Fatalf("LoadDir: %v", err)
	}

	if l.Contains(net.ParseIP("9.9.9.9")) {
		t.Error("Contains(9.9.9.9) = true, but non-.txt file should be ignored")
	}
}

// Multiple .txt files must all be loaded.
func TestLookup_LoadDir_MultipleFiles(t *testing.T) {
	dir := t.TempDir()
	writeTxt(t, dir, "a.txt", "11.0.0.1\n")
	writeTxt(t, dir, "b.txt", "11.0.0.2\n")

	var l Lookup
	if err := l.LoadDir(dir); err != nil {
		t.Fatalf("LoadDir: %v", err)
	}

	for _, ip := range []string{"11.0.0.1", "11.0.0.2"} {
		if !l.Contains(net.ParseIP(ip)) {
			t.Errorf("Contains(%q) = false, want true", ip)
		}
	}
}

// LoadDir called a second time should replace (not accumulate) the previous data.
func TestLookup_LoadDir_Replaces_PreviousData(t *testing.T) {
	dir1 := t.TempDir()
	writeTxt(t, dir1, "a.txt", "20.0.0.1\n")

	dir2 := t.TempDir()
	writeTxt(t, dir2, "b.txt", "20.0.0.2\n")

	var l Lookup
	if err := l.LoadDir(dir1); err != nil {
		t.Fatalf("first LoadDir: %v", err)
	}
	if err := l.LoadDir(dir2); err != nil {
		t.Fatalf("second LoadDir: %v", err)
	}

	if l.Contains(net.ParseIP("20.0.0.1")) {
		t.Error("Contains(20.0.0.1) = true after reload: old data should be gone")
	}
	if !l.Contains(net.ParseIP("20.0.0.2")) {
		t.Error("Contains(20.0.0.2) = false: new data not loaded")
	}
}

// ---------------------------------------------------------------------------
// Lookup.Contains — edge cases
// ---------------------------------------------------------------------------

func TestLookup_Contains_NilIP(t *testing.T) {
	var l Lookup
	if l.Contains(nil) {
		t.Error("Contains(nil) = true, want false")
	}
}

func TestLookup_Contains_EmptyLookup(t *testing.T) {
	var l Lookup
	ip := net.ParseIP("1.2.3.4")
	if l.Contains(ip) {
		t.Error("Contains on zero-value Lookup returned true")
	}
}

func TestLookup_Contains_IPv6SingleIP(t *testing.T) {
	dir := t.TempDir()
	writeTxt(t, dir, "v6.txt", "2001:db8::1\n")

	var l Lookup
	if err := l.LoadDir(dir); err != nil {
		t.Fatalf("LoadDir: %v", err)
	}

	if !l.Contains(net.ParseIP("2001:db8::1")) {
		t.Error("Contains(2001:db8::1) = false, want true")
	}
	if l.Contains(net.ParseIP("2001:db8::2")) {
		t.Error("Contains(2001:db8::2) = true, want false")
	}
}

func TestLookup_Contains_IPv6CIDR(t *testing.T) {
	dir := t.TempDir()
	writeTxt(t, dir, "v6net.txt", "2001:db8::/32\n")

	var l Lookup
	if err := l.LoadDir(dir); err != nil {
		t.Fatalf("LoadDir: %v", err)
	}

	if !l.Contains(net.ParseIP("2001:db8::ffff")) {
		t.Error("Contains(2001:db8::ffff) = false for IP in covered CIDR")
	}
	if l.Contains(net.ParseIP("2001:db9::1")) {
		t.Error("Contains(2001:db9::1) = true for IP outside CIDR")
	}
}

// Malformed lines (invalid IPs/CIDRs) must be silently ignored.
func TestLookup_LoadDir_IgnoresMalformedLines(t *testing.T) {
	dir := t.TempDir()
	writeTxt(t, dir, "bad.txt",
		"not-an-ip\n"+
			"300.0.0.1\n"+
			"1.2.3.4/99\n"+
			"99.99.99.99\n")

	var l Lookup
	if err := l.LoadDir(dir); err != nil {
		t.Fatalf("LoadDir with malformed lines: %v", err)
	}

	// Only the valid IP should match.
	if !l.Contains(net.ParseIP("99.99.99.99")) {
		t.Error("Contains(99.99.99.99) = false; valid IP in file should be loaded")
	}
}

// ---------------------------------------------------------------------------
// blocklistManager.Update — success path using httptest
// ---------------------------------------------------------------------------

func TestUpdate_DownloadsAllSources(t *testing.T) {
	dir := t.TempDir()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		//nolint:errcheck
		w.Write([]byte("1.2.3.4\n10.0.0.0/8\n"))
	}))
	defer srv.Close()

	sources := []Source{
		{Name: "src1", URL: srv.URL, File: "src1.txt"},
		{Name: "src2", URL: srv.URL, File: "src2.txt"},
	}
	m := newTestBlocklistManager(t, dir, sources)

	if err := m.Update(); err != nil {
		t.Fatalf("Update() error: %v", err)
	}

	for _, src := range sources {
		p := filepath.Join(dir, src.File)
		if _, err := os.Stat(p); err != nil {
			t.Errorf("expected file %q not found after Update: %v", p, err)
		}
	}
}

func TestUpdate_ThrottleAndForce(t *testing.T) {
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		_, _ = w.Write([]byte("1.2.3.4\n"))
	}))
	defer srv.Close()

	m := newTestBlocklistManager(t, t.TempDir(), []Source{{Name: "throttle", Type: "ip", URL: srv.URL, File: "throttle.txt"}})
	for _, force := range []bool{false, false, true} {
		if err := m.Update(force); err != nil {
			t.Fatalf("Update(%v): %v", force, err)
		}
	}
	if requests != 2 {
		t.Fatalf("requests = %d, want 2 (throttled once, forced once)", requests)
	}
}

func TestCountValidEntries_Formats(t *testing.T) {
	cases := []struct {
		name, input, kind, format string
		want                      int
	}{
		{name: "plain addresses and cidrs", input: "1.2.3.4\n10.0.0.0/8\n", kind: "ip", format: "plain", want: 2},
		{name: "cidr rejects address", input: "1.2.3.4\n10.0.0.0/8\n", kind: "ip", format: "cidr", want: 1},
		{name: "hosts reads address column", input: "127.0.0.1 localhost\n192.0.2.5 example.test alias.test\n", kind: "ip", format: "hosts", want: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			valid, _, err := countValidEntries([]byte(tc.input), tc.kind, tc.format)
			if err != nil {
				t.Fatal(err)
			}
			if valid != tc.want {
				t.Fatalf("valid = %d, want %d", valid, tc.want)
			}
		})
	}
}

func TestUpdate_WritesPerSourceTimestampFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		//nolint:errcheck
		w.Write([]byte("1.1.1.1\n"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	sources := []Source{{Name: "s", URL: srv.URL, File: "s.txt"}}
	m := newTestBlocklistManager(t, dir, sources)

	if err := m.Update(); err != nil {
		t.Fatalf("Update() error: %v", err)
	}

	ts, err := os.ReadFile(filepath.Join(dir, "s.last_updated"))
	if err != nil {
		t.Fatalf("source marker not written: %v", err)
	}
	if _, err := time.Parse(time.RFC3339, strings.TrimSpace(string(ts))); err != nil {
		t.Errorf("source marker is not UTC RFC3339: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".last_updated")); !os.IsNotExist(err) {
		t.Errorf("legacy shared marker unexpectedly written: stat error = %v", err)
	}
}

func TestUpdateKeepsFreshnessMarkersIndependentPerSource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("1.1.1.1\n"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	writeTxt(t, dir, "bad.txt", "8.8.8.8\n")
	old := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
	writeUpdatedMarker(t, dir, "bad", old)
	sources := []Source{
		{Name: "bad", Type: "ip", URL: srv.URL + "/bad", File: "bad.txt"},
		{Name: "good", Type: "ip", URL: srv.URL + "/good", File: "good.txt"},
	}
	manager := newTestBlocklistManager(t, dir, sources)
	if err := manager.Update(true); err == nil {
		t.Fatal("Update() error = nil, want failed source error")
	}

	badMarker, err := os.ReadFile(filepath.Join(dir, "bad.last_updated"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(badMarker)) != old.Format(time.RFC3339) {
		t.Fatalf("failed source marker changed: %q", badMarker)
	}
	goodMarker, err := os.ReadFile(filepath.Join(dir, "good.last_updated"))
	if err != nil {
		t.Fatalf("successful source marker missing: %v", err)
	}
	if _, err := time.Parse(time.RFC3339, strings.TrimSpace(string(goodMarker))); err != nil {
		t.Fatalf("successful source marker is not RFC3339: %v", err)
	}
	badData, err := os.ReadFile(filepath.Join(dir, "bad.txt"))
	if err != nil || string(badData) != "8.8.8.8\n" {
		t.Fatalf("failed source data changed: data=%q err=%v", badData, err)
	}
}

func TestUpdate_CreatesDirIfMissing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		//nolint:errcheck
		w.Write([]byte("2.2.2.2\n"))
	}))
	defer srv.Close()

	base := t.TempDir()
	dir := filepath.Join(base, "nested", "blocklists")
	sources := []Source{{Name: "s", URL: srv.URL, File: "s.txt"}}
	m := newTestBlocklistManager(t, dir, sources)

	if err := m.Update(); err != nil {
		t.Fatalf("Update() error: %v", err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Errorf("dataDir was not created: %v", err)
	}
}

// Update must return the last error but continue downloading remaining sources.
func TestUpdate_PartialFailure_ReturnsLastError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "fail") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		//nolint:errcheck
		w.Write([]byte("3.3.3.3\n"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	sources := []Source{
		{Name: "ok", URL: srv.URL + "/ok", File: "ok.txt"},
		{Name: "fail", URL: srv.URL + "/fail", File: "fail.txt"},
	}
	m := newTestBlocklistManager(t, dir, sources)

	err := m.Update()
	if err == nil {
		t.Error("Update() with one failing source: expected error, got nil")
	}

	// The successful source must still be downloaded.
	if _, statErr := os.Stat(filepath.Join(dir, "ok.txt")); statErr != nil {
		t.Error("ok.txt not downloaded despite partial failure")
	}
}

func TestUpdate_RejectsEmptyReplacementAndKeepsLastGoodData(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "domains.txt")
	if err := os.WriteFile(path, []byte("kept.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("# comments only\n*.com\n"))
	}))
	defer srv.Close()
	manager := newTestBlocklistManager(t, dir, []Source{{Name: "domains", Type: "domain", URL: srv.URL, File: "domains.txt"}})
	if err := manager.Update(); err == nil {
		t.Fatal("Update() accepted a source with no valid entries")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "kept.example\n" {
		t.Fatalf("last good data was overwritten: %q", data)
	}
}

func TestUpdate_RejectsMalformedLineAndKeepsLastGoodData(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "domains.txt")
	if err := os.WriteFile(path, []byte("kept.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("valid.example\n" + strings.Repeat("x", 70<<10) + "\n"))
	}))
	defer srv.Close()
	manager := newTestBlocklistManager(t, dir, []Source{{Name: "domains", Type: "domain", URL: srv.URL, File: "domains.txt"}})
	if err := manager.Update(); err == nil {
		t.Fatal("Update() accepted a source with an overlong line")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "kept.example\n" {
		t.Fatalf("last good data was overwritten: %q", data)
	}
}

// ---------------------------------------------------------------------------
// DefaultSources — basic sanity
// ---------------------------------------------------------------------------

func TestDefaultSources_NotEmpty(t *testing.T) {
	if len(DefaultSources) == 0 {
		t.Error("DefaultSources is empty")
	}
}

func TestDefaultSources_FieldsNonEmpty(t *testing.T) {
	for _, src := range DefaultSources {
		if src.Name == "" {
			t.Errorf("DefaultSources entry has empty Name: %+v", src)
		}
		if src.URL == "" {
			t.Errorf("DefaultSources[%q] has empty URL", src.Name)
		}
		if src.File == "" {
			t.Errorf("DefaultSources[%q] has empty File", src.Name)
		}
		if !strings.HasSuffix(src.File, ".txt") {
			t.Errorf("DefaultSources[%q].File = %q, want *.txt suffix", src.Name, src.File)
		}
	}
}

func TestLookup_LoadDirWithDomainTypes(t *testing.T) {
	dir := t.TempDir()
	content := "example.com; feed annotation\n*.bad.example\nnot a domain\n"
	if err := os.WriteFile(filepath.Join(dir, "domains.txt"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	var lookup Lookup
	if err := lookup.loadDirWithTypes(dir, map[string]string{"domains": "domain"}); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"example.com", "sub.bad.example"} {
		if !lookup.containsDomain(host) {
			t.Errorf("containsDomain(%q) = false", host)
		}
	}
	for _, host := range []string{"bad.example", "other.example"} {
		if lookup.containsDomain(host) {
			t.Errorf("containsDomain(%q) = true", host)
		}
	}
}

func TestNormalizeDomain(t *testing.T) {
	tests := []struct {
		input string
		want  string
		ok    bool
	}{
		{input: "  https://User@ExAmPle.com.:8443/path ", want: "example.com", ok: true},
		{input: "münich.example", want: "xn--mnich-kva.example", ok: true},
		{input: "person@example.com", want: "example.com", ok: true},
		{input: "[2001:db8::1]:443", ok: false},
		{input: "not/a/domain", ok: false},
	}
	for _, tt := range tests {
		got, ok := NormalizeDomain(tt.input)
		if got != tt.want || ok != tt.ok {
			t.Errorf("NormalizeDomain(%q) = (%q, %v), want (%q, %v)", tt.input, got, ok, tt.want, tt.ok)
		}
	}
}

func TestLookup_DomainWildcardPublicSuffixAndSources(t *testing.T) {
	dir := t.TempDir()
	writeTxt(t, dir, "domains.txt", "*.com\n*.co.uk\n*.example.com\nexample.com\n")
	var lookup Lookup
	if err := lookup.loadDirWithTypes(dir, map[string]string{"domains": "domain"}); err != nil {
		t.Fatal(err)
	}
	if lookup.skippedCount("domains") != 2 {
		t.Fatalf("skipped count = %d, want 2", lookup.skippedCount("domains"))
	}
	for _, tc := range []struct {
		host string
		want bool
	}{{"example.com", true}, {"a.example.com", true}, {"co.uk", false}, {"evil.co.uk", false}, {"other.example.net", false}} {
		if got := lookup.containsDomain(tc.host); got != tc.want {
			t.Errorf("containsDomain(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
	if sources := lookup.MatchingDomainSources("a.example.com."); len(sources) != 1 || sources[0] != "domains" {
		t.Errorf("MatchingDomainSources() = %v, want [domains]", sources)
	}
}

func TestLookup_LoadDirWithoutTypes(t *testing.T) {
	dir := t.TempDir()
	writeTxt(t, dir, "ips.txt", "203.0.113.5\n")
	var lookup Lookup
	if err := lookup.LoadDir(dir); err != nil {
		t.Fatal(err)
	}
	if !lookup.Contains(net.ParseIP("203.0.113.5")) {
		t.Fatal("LoadDir did not load IP entries")
	}
}

func TestLookup_LoadDirWithTypesIgnoresUnconfiguredFiles(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"enabled.txt":  "203.0.113.10\n",
		"disabled.txt": "198.51.100.20\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var lookup Lookup
	if err := lookup.loadDirWithTypes(dir, map[string]string{"enabled": "ip"}); err != nil {
		t.Fatal(err)
	}
	if !lookup.Contains(net.ParseIP("203.0.113.10")) {
		t.Fatal("enabled source address was not loaded")
	}
	if lookup.Contains(net.ParseIP("198.51.100.20")) {
		t.Fatal("unconfigured source address was loaded")
	}
}
