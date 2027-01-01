package threat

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

func TestUpdateContextStopsBeforeDownloadAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	manager := NewManager(t.TempDir(), []Source{{Name: "test", URL: "https://example.test/list", File: "list.txt", Kind: "vpn"}})
	if err := manager.UpdateContext(ctx, &Lookup{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("UpdateContext error = %v, want context.Canceled", err)
	}
}

// writeFile creates a file with the given content under dir.
func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestKindSetContains(t *testing.T) {
	ks := kindSet{}
	_, ipnet, _ := net.ParseCIDR("10.0.0.0/8")
	ks.nets = append(ks.nets, ipnet)
	ks.singles = append(ks.singles, net.ParseIP("192.168.1.1"))

	cases := []struct {
		ip   string
		want bool
	}{
		{"10.1.2.3", true},
		{"192.168.1.1", true},
		{"172.16.0.1", false},
		{"8.8.8.8", false},
	}
	for _, c := range cases {
		ip := net.ParseIP(c.ip)
		got := ks.contains(ip)
		if got != c.want {
			t.Errorf("contains(%s) = %v, want %v", c.ip, got, c.want)
		}
	}
}

func TestLookupNil(t *testing.T) {
	l := &Lookup{}
	if l.IsTor(nil) {
		t.Error("IsTor(nil) should return false")
	}
	if l.IsVPN(nil) {
		t.Error("IsVPN(nil) should return false")
	}
	if l.IsProxy(nil) {
		t.Error("IsProxy(nil) should return false")
	}
}

func TestLoadDirAndLookup(t *testing.T) {
	dir := t.TempDir()

	// Write test lists.
	writeFile(t, dir, "tor.txt", "# comment\n1.2.3.4\n10.0.0.0/8\n")
	writeFile(t, dir, "vpn.txt", "; comment\n5.6.7.8\n172.16.0.0/12\n")
	writeFile(t, dir, "proxy.txt", "9.10.11.12\n192.168.0.0/16\n")

	sources := []Source{
		{Name: "tor", URL: "", File: "tor.txt", Kind: "tor"},
		{Name: "vpn", URL: "", File: "vpn.txt", Kind: "vpn"},
		{Name: "proxy", URL: "", File: "proxy.txt", Kind: "proxy"},
	}

	l := &Lookup{}
	if err := l.LoadDir(dir, sources); err != nil {
		t.Fatalf("LoadDir: %v", err)
	}

	// Tor matches.
	if !l.IsTor(net.ParseIP("1.2.3.4")) {
		t.Error("IsTor(1.2.3.4) should be true")
	}
	if !l.IsTor(net.ParseIP("10.5.5.5")) {
		t.Error("IsTor(10.5.5.5) should be true — in 10.0.0.0/8")
	}
	if l.IsTor(net.ParseIP("8.8.8.8")) {
		t.Error("IsTor(8.8.8.8) should be false")
	}

	// VPN matches.
	if !l.IsVPN(net.ParseIP("5.6.7.8")) {
		t.Error("IsVPN(5.6.7.8) should be true")
	}
	if !l.IsVPN(net.ParseIP("172.17.0.1")) {
		t.Error("IsVPN(172.17.0.1) should be true — in 172.16.0.0/12")
	}
	if l.IsVPN(net.ParseIP("8.8.8.8")) {
		t.Error("IsVPN(8.8.8.8) should be false")
	}

	// Proxy matches.
	if !l.IsProxy(net.ParseIP("9.10.11.12")) {
		t.Error("IsProxy(9.10.11.12) should be true")
	}
	if !l.IsProxy(net.ParseIP("192.168.5.5")) {
		t.Error("IsProxy(192.168.5.5) should be true — in 192.168.0.0/16")
	}
	if l.IsProxy(net.ParseIP("8.8.8.8")) {
		t.Error("IsProxy(8.8.8.8) should be false")
	}
}

func TestLoadDirMissingFile(t *testing.T) {
	dir := t.TempDir()
	// vpn.txt exists, tor.txt does not — should not error.
	writeFile(t, dir, "vpn.txt", "5.6.7.8\n")
	sources := []Source{
		{Name: "tor", URL: "", File: "tor.txt", Kind: "tor"},
		{Name: "vpn", URL: "", File: "vpn.txt", Kind: "vpn"},
	}
	l := &Lookup{}
	if err := l.LoadDir(dir, sources); err != nil {
		t.Fatalf("LoadDir with missing file: %v", err)
	}
	if !l.IsVPN(net.ParseIP("5.6.7.8")) {
		t.Error("IsVPN should still work when tor.txt is absent")
	}
}

func TestLoadDirUnknownKind(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "bad.txt", "1.2.3.4\n")
	sources := []Source{
		{Name: "bad", URL: "", File: "bad.txt", Kind: "unknown"},
	}
	l := &Lookup{}
	// Non-fatal: unknown kind logs and continues.
	_ = l.LoadDir(dir, sources)
}

func TestParseFileInlineCommentStrip(t *testing.T) {
	dir := t.TempDir()
	// Lines with trailing comments after whitespace.
	writeFile(t, dir, "tor.txt", "1.2.3.4 # tor exit\n10.0.0.0/8 some-label\n")
	sources := []Source{
		{Name: "tor", URL: "", File: "tor.txt", Kind: "tor"},
	}
	l := &Lookup{}
	if err := l.LoadDir(dir, sources); err != nil {
		t.Fatal(err)
	}
	if !l.IsTor(net.ParseIP("1.2.3.4")) {
		t.Error("IsTor(1.2.3.4) should be true after stripping inline comment")
	}
	if !l.IsTor(net.ParseIP("10.5.6.7")) {
		t.Error("IsTor(10.5.6.7) should be true after stripping label")
	}
}

func TestParseFileProxyIPWithPort(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "proxy.txt", "203.0.113.8:8080\n[2001:db8::8]:3128\nuser:pass@203.0.113.9:8080\n")
	l := &Lookup{}
	if err := l.LoadDir(dir, []Source{{Name: "proxy", File: "proxy.txt", Kind: "proxy"}}); err != nil {
		t.Fatal(err)
	}
	if !l.IsProxy(net.ParseIP("203.0.113.8")) || !l.IsProxy(net.ParseIP("2001:db8::8")) || !l.IsProxy(net.ParseIP("203.0.113.9")) {
		t.Fatal("proxy IPs with ports were not loaded")
	}
}

func TestNewManager(t *testing.T) {
	dir := t.TempDir()

	// Empty sources → defaults.
	m := NewManager(dir, nil)
	if len(m.sources) != len(DefaultSources) {
		t.Errorf("NewManager(nil) sources len = %d, want %d", len(m.sources), len(DefaultSources))
	}

	// Custom sources passed through.
	custom := []Source{{Name: "test", URL: "", File: "t.txt", Kind: "tor"}}
	m2 := NewManager(dir, custom)
	if len(m2.sources) != 1 {
		t.Errorf("NewManager(custom) sources len = %d, want 1", len(m2.sources))
	}
}

func TestManagerInitializeNoDownload(t *testing.T) {
	dir := t.TempDir()

	// Pre-populate files so Initialize does not attempt a download.
	writeFile(t, dir, "tor.txt", "1.2.3.4\n")
	sources := []Source{
		{Name: "tor", URL: "http://invalid.invalid/tor.txt", File: "tor.txt", Kind: "tor"},
	}

	m := NewManager(dir, sources)
	lk, err := m.Initialize()
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if !lk.IsTor(net.ParseIP("1.2.3.4")) {
		t.Error("IsTor(1.2.3.4) should be true after Initialize with pre-populated file")
	}
}

func TestManagerInitializeDownloadFail(t *testing.T) {
	dir := t.TempDir()
	// No pre-populated file, bad URL → download fails but Initialize returns a Lookup (empty).
	sources := []Source{
		{Name: "tor", URL: "http://invalid.invalid/tor.txt", File: "tor.txt", Kind: "tor"},
	}
	m := NewManager(dir, sources)
	// Should not panic; returns empty Lookup and no error (download failure is non-fatal).
	lk, _ := m.Initialize()
	if lk == nil {
		t.Error("Initialize should return a non-nil Lookup even when download fails")
	}
}

func TestManagerUpdateFromServer(t *testing.T) {
	// Serve a small IP list.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("# test\n2.3.4.5\n10.0.0.0/8\n"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	lk := &Lookup{}
	sources := []Source{
		{Name: "tor", URL: srv.URL, File: "tor.txt", Kind: "tor"},
	}
	m := NewManager(dir, sources)
	if err := m.Update(lk); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if !lk.IsTor(net.ParseIP("2.3.4.5")) {
		t.Error("IsTor(2.3.4.5) should be true after Update")
	}
	// Verify each source has an independent freshness marker.
	if _, err := os.Stat(filepath.Join(dir, "tor.last_updated")); err != nil {
		t.Error("Update did not write the source freshness marker")
	}
	if _, err := os.Stat(filepath.Join(dir, ".last_updated")); !os.IsNotExist(err) {
		t.Error("Update wrote a shared freshness marker")
	}
}

func TestHealthStatusUsesPerSourceFreshness(t *testing.T) {
	manager := NewManager(t.TempDir(), []Source{{Name: "test_health", File: "test.txt", Kind: "vpn"}})
	markerID := "threat_test_health"
	t.Cleanup(func() { sourcehealth.Clear(markerID) })
	writeFile(t, manager.dataDir, "test.txt", "198.51.100.1\n")

	if got := manager.HealthStatus("test_health"); got != "degraded" {
		t.Fatalf("HealthStatus without marker = %q, want degraded", got)
	}
	if err := writeSourceFreshness(manager.dataDir, "test_health", time.Now().UTC().Add(-71*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := manager.HealthStatus("test_health"); got != "ok" {
		t.Fatalf("HealthStatus with fresh marker = %q, want ok", got)
	}
	if err := writeSourceFreshness(manager.dataDir, "test_health", time.Now().UTC().Add(-73*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := manager.HealthStatus("test_health"); got != "degraded" {
		t.Fatalf("HealthStatus with stale marker = %q, want degraded", got)
	}
	if got := manager.HealthStatus("unknown"); got != "error" {
		t.Fatalf("HealthStatus for unknown source = %q, want error", got)
	}
}

func TestFailedUpdateKeepsThreatDataAndFreshnessMarker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	dir := t.TempDir()
	writeFile(t, dir, "test.txt", "198.51.100.2\n")
	markerTime := time.Now().UTC().Add(-time.Hour)
	if err := writeSourceFreshness(dir, "test_failure", markerTime); err != nil {
		t.Fatal(err)
	}
	manager := NewManager(dir, []Source{{Name: "test_failure", URL: srv.URL, File: "test.txt", Kind: "vpn"}})
	if err := manager.Update(&Lookup{}); err == nil {
		t.Fatal("Update succeeded after HTTP 500")
	}
	data, err := os.ReadFile(filepath.Join(dir, "test.txt"))
	if err != nil || string(data) != "198.51.100.2\n" {
		t.Fatalf("failed update replaced old data: data=%q err=%v", data, err)
	}
	updated, err := readSourceFreshness(dir, "test_failure")
	if err != nil || !updated.Equal(markerTime.Truncate(time.Second)) {
		t.Fatalf("failed update marker = %s, %v; want unchanged %s", updated, err, markerTime.Truncate(time.Second))
	}
	if got := manager.HealthStatus("test_failure"); got != "degraded" {
		t.Fatalf("HealthStatus after transient failure = %q, want degraded", got)
	}
}

func TestPermanentSourceFailuresAreErrorsAndKeepLastGoodData(t *testing.T) {
	cases := []struct {
		name   string
		status int
	}{
		{name: "not_found", status: http.StatusNotFound},
		{name: "gone", status: http.StatusGone},
		{name: "unauthorized", status: http.StatusUnauthorized},
		{name: "forbidden", status: http.StatusForbidden},
		{name: "method_not_allowed", status: http.StatusMethodNotAllowed},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			id := "test_permanent_" + test.name
			t.Cleanup(func() { sourcehealth.Clear("threat_" + id) })
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.status)
			}))
			defer server.Close()

			dir := t.TempDir()
			writeFile(t, dir, "test.txt", "198.51.100.8\n")
			markerTime := time.Now().UTC().Add(-time.Hour)
			if err := writeSourceFreshness(dir, id, markerTime); err != nil {
				t.Fatal(err)
			}
			manager := NewManager(dir, []Source{{Name: id, URL: server.URL, File: "test.txt", Kind: "vpn"}})
			if err := manager.Update(&Lookup{}); err == nil {
				t.Fatal("Update succeeded after permanent source failure")
			}
			if got := manager.HealthStatus(id); got != "error" {
				t.Fatalf("HealthStatus = %q, want error", got)
			}
			data, err := os.ReadFile(filepath.Join(dir, "test.txt"))
			if err != nil || string(data) != "198.51.100.8\n" {
				t.Fatalf("permanent failure replaced last good data: data=%q err=%v", data, err)
			}
			updated, err := readSourceFreshness(dir, id)
			if err != nil || !updated.Equal(markerTime.Truncate(time.Second)) {
				t.Fatalf("permanent failure changed freshness marker: updated=%s err=%v", updated, err)
			}
		})
	}
}

func TestEmptyThreatListDoesNotReplaceGoodCopy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("# no entries\nnot-an-ip\n"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	writeFile(t, dir, "test.txt", "198.51.100.4\n")
	markerTime := time.Now().UTC().Add(-time.Hour)
	if err := writeSourceFreshness(dir, "test_empty", markerTime); err != nil {
		t.Fatal(err)
	}
	err := downloadContext(context.Background(), srv.Client(), "test_empty", srv.URL, filepath.Join(dir, "test.txt"), "vpn")
	if err == nil {
		t.Fatal("download accepted a threat list without valid entries")
	}
	data, readErr := os.ReadFile(filepath.Join(dir, "test.txt"))
	if readErr != nil || string(data) != "198.51.100.4\n" {
		t.Fatalf("empty update replaced good data: data=%q err=%v", data, readErr)
	}
	updated, readErr := readSourceFreshness(dir, "test_empty")
	if readErr != nil || !updated.Equal(markerTime.Truncate(time.Second)) {
		t.Fatalf("empty update changed freshness marker: updated=%s err=%v", updated, readErr)
	}
}

func TestManagerUpdateHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	dir := t.TempDir()
	lk := &Lookup{}
	sources := []Source{
		{Name: "tor", URL: srv.URL, File: "tor.txt", Kind: "tor"},
	}
	m := NewManager(dir, sources)
	err := m.Update(lk)
	if err == nil {
		t.Error("Update should return error on HTTP 500")
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("error should mention HTTP 500, got: %v", err)
	}
}

func TestDefaultSourcesCount(t *testing.T) {
	if len(DefaultSources) != 5 {
		t.Errorf("DefaultSources len = %d, want 5", len(DefaultSources))
	}
	for _, s := range DefaultSources {
		if s.Name == "" || s.URL == "" || s.File == "" || s.Kind == "" {
			t.Errorf("DefaultSource has empty field: %+v", s)
		}
	}
}
