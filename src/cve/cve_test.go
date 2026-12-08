package cve

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// nvdPage renders one NVD CVE API 2.0 response envelope for tests.
func nvdPage(startIndex, total int, ids ...string) string {
	items := make([]string, 0, len(ids))
	for _, id := range ids {
		items = append(items, fmt.Sprintf(`{"cve":{"id":%q,"published":"2026-08-01T00:00:00.000",`+
			`"lastModified":"2026-08-20T00:00:00.000","vulnStatus":"Analyzed",`+
			`"descriptions":[{"lang":"es","value":"descripcion"},{"lang":"en","value":"english text"}],`+
			`"metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary",`+
			`"cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N","baseScore":9.8,"baseSeverity":"CRITICAL"}}]},`+
			`"references":[{"url":"https://example.com/adv","source":"nvd@nist.gov"}]}}`, id))
	}
	return fmt.Sprintf(`{"resultsPerPage":%d,"startIndex":%d,"totalResults":%d,"format":"NVD_CVE",`+
		`"version":"2.0","timestamp":"2026-08-31T00:00:00.000","vulnerabilities":[%s]}`,
		len(ids), startIndex, total, strings.Join(items, ","))
}

// newTestManager builds a manager pointed at a test server with the inter-page
// rate-limit pause disabled.
func newTestManager(dir, apiURL string) *CVEManager {
	m := NewCVEManager(dir, apiURL)
	m.requestDelay = 0
	return m
}

// mustTime parses an RFC3339 timestamp or fails the test.
func mustTime(t *testing.T, value string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		t.Fatalf("parse %q: %v", value, err)
	}
	return parsed
}

// loadRecords reads and decodes the NVD JSON array written by Update.
func loadRecords(t *testing.T, dir string) []json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "nvd.json"))
	if err != nil {
		t.Fatalf("ReadFile nvd.json: %v", err)
	}
	var records []json.RawMessage
	if err := json.Unmarshal(raw, &records); err != nil {
		t.Fatalf("decode nvd.json: %v", err)
	}
	return records
}

// ---------------------------------------------------------------------------
// NewCVEManager
// ---------------------------------------------------------------------------

func TestNewCVEManager_DefaultAPIURL(t *testing.T) {
	m := NewCVEManager("/tmp/testdir", "")
	if m.apiURL != NVDAPIURL {
		t.Errorf("default apiURL = %q, want %q", m.apiURL, NVDAPIURL)
	}
	if m.dataDir != "/tmp/testdir" {
		t.Errorf("dataDir = %q, want /tmp/testdir", m.dataDir)
	}
}

func TestNewCVEManager_CustomAPIURL(t *testing.T) {
	custom := "https://example.com/rest/json/cves/2.0"
	m := NewCVEManager("/tmp/testdir", custom)
	if m.apiURL != custom {
		t.Errorf("apiURL = %q, want %q", m.apiURL, custom)
	}
}

func TestNewCVEManager_EmptyDataDir(t *testing.T) {
	m := NewCVEManager("", "")
	if m == nil {
		t.Fatal("NewCVEManager returned nil")
	}
}

// NVDAPIURL must point at the REST API 2.0 endpoint, not the retired 1.1 feeds.
func TestNVDAPIURL_IsRESTAPIv2(t *testing.T) {
	if !strings.HasPrefix(NVDAPIURL, "https://") {
		t.Errorf("NVDAPIURL = %q, must start with https://", NVDAPIURL)
	}
	if !strings.Contains(NVDAPIURL, "/rest/json/cves/2.0") {
		t.Errorf("NVDAPIURL = %q, must use the CVE API 2.0 path", NVDAPIURL)
	}
	if strings.Contains(NVDAPIURL, "/feeds/json/cve/1.1") {
		t.Errorf("NVDAPIURL = %q still uses the retired 1.1 data feeds", NVDAPIURL)
	}
}

// ---------------------------------------------------------------------------
// pageURL — query parameter construction
// ---------------------------------------------------------------------------

func TestPageURL_SetsPaginationAndWindow(t *testing.T) {
	m := NewCVEManager("/tmp/testdir", "")
	raw, err := m.pageURL(mustTime(t, "2026-08-24T00:00:00Z"), mustTime(t, "2026-08-31T00:00:00Z"), 4000, true)
	if err != nil {
		t.Fatalf("pageURL: %v", err)
	}
	for _, want := range []string{
		"resultsPerPage=2000",
		"startIndex=4000",
		"lastModStartDate=2026-08-24T00%3A00%3A00.000Z",
		"lastModEndDate=2026-08-31T00%3A00%3A00.000Z",
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("pageURL = %q, missing %q", raw, want)
		}
	}
}

func TestPageURL_FullDownloadOmitsModificationWindow(t *testing.T) {
	m := NewCVEManager("/tmp/testdir", "")
	raw, err := m.pageURL(time.Time{}, time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Has("lastModStartDate") || u.Query().Has("lastModEndDate") {
		t.Fatalf("full download unexpectedly has date filters: %s", u.RawQuery)
	}
}

// ---------------------------------------------------------------------------
// Update — success path using a local httptest server
// ---------------------------------------------------------------------------

func TestUpdate_DownloadsAndWritesDatabase(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, nvdPage(0, 1, "CVE-2026-0001")) //nolint:errcheck
	}))
	defer srv.Close()

	dir := t.TempDir()
	m := newTestManager(dir, srv.URL)

	if err := m.Update(); err != nil {
		t.Fatalf("Update() error: %v", err)
	}

	records := loadRecords(t, dir)
	if len(records) != 1 {
		t.Fatalf("len(records) = %d, want 1", len(records))
	}
	var rec nvdCVE
	if err := json.Unmarshal(records[0], &rec); err != nil {
		t.Fatal(err)
	}
	if rec.ID != "CVE-2026-0001" || rec.Descriptions[1].Value != "english text" {
		t.Errorf("stored cve object = %+v, expected original NVD object", rec)
	}
}

// Update must follow the API's pagination until every result is collected.
func TestUpdate_FollowsPagination(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if r.URL.Query().Get("resultsPerPage") != "2000" {
			t.Errorf("resultsPerPage = %q, want 2000", r.URL.Query().Get("resultsPerPage"))
		}
		if r.URL.Query().Has("lastModStartDate") || r.URL.Query().Has("lastModEndDate") {
			t.Errorf("first run must request all CVEs; got query %s", r.URL.RawQuery)
		}
		switch n {
		case 1:
			if got := r.URL.Query().Get("startIndex"); got != "0" {
				t.Errorf("first startIndex = %q, want 0", got)
			}
			fmt.Fprint(w, nvdPage(0, 3, "CVE-2026-0001", "CVE-2026-0002")) //nolint:errcheck
		default:
			if got := r.URL.Query().Get("startIndex"); got != "2" {
				t.Errorf("second startIndex = %q, want 2", got)
			}
			fmt.Fprint(w, nvdPage(2, 3, "CVE-2026-0003")) //nolint:errcheck
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	m := newTestManager(dir, srv.URL)

	if err := m.Update(); err != nil {
		t.Fatalf("Update() error: %v", err)
	}
	if atomic.LoadInt32(&calls) != 2 {
		t.Errorf("request count = %d, want 2", calls)
	}
	records := loadRecords(t, dir)
	if len(records) != 3 {
		t.Errorf("record count = %d, want 3", len(records))
	}
}

func TestUpdate_IncrementalUsesAPIKeyAndMergesByID(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n == 1 {
			fmt.Fprint(w, strings.Replace(nvdPage(0, 1, "CVE-2026-0001"), "english text", "initial description", 1)) //nolint:errcheck
			return
		}
		if r.Header.Get("apiKey") != "test-key" {
			t.Errorf("apiKey header = %q, want configured key", r.Header.Get("apiKey"))
		}
		startValue, endValue := r.URL.Query().Get("lastModStartDate"), r.URL.Query().Get("lastModEndDate")
		if startValue == "" || endValue == "" {
			t.Errorf("incremental request missing date window: %s", r.URL.RawQuery)
		}
		start, startErr := time.Parse(nvdTimeLayout+"Z", startValue)
		end, endErr := time.Parse(nvdTimeLayout+"Z", endValue)
		if startErr != nil || endErr != nil || end.Sub(start) > maxUpdateWindow {
			t.Errorf("incremental date window exceeds 120 days: %q .. %q", startValue, endValue)
		}
		fmt.Fprint(w, strings.Replace(nvdPage(0, 2, "CVE-2026-0001", "CVE-2026-0002"), "english text", "updated description", 1)) //nolint:errcheck
	}))
	defer srv.Close()
	m := newTestManager(t.TempDir(), srv.URL)
	m.SetAPIKey("test-key")
	m.requestDelay = 0
	if err := m.Update(); err != nil {
		t.Fatalf("initial Update(): %v", err)
	}
	oldMarker := time.Now().Add(-250 * 24 * time.Hour).UTC().Format(time.RFC3339)
	if err := os.WriteFile(filepath.Join(m.dataDir, ".last_updated"), []byte(oldMarker), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.Update(); err != nil {
		t.Fatalf("incremental Update(): %v", err)
	}
	if got := atomic.LoadInt32(&calls); got != 4 {
		t.Fatalf("requests = %d, want 1 full + 3 incremental windows", got)
	}
	records := loadRecords(t, m.dataDir)
	if len(records) != 2 {
		t.Fatalf("merged record count = %d, want 2", len(records))
	}
	if got, _ := cveID(records[0]); got != "CVE-2026-0001" {
		t.Errorf("first id = %q", got)
	}
	if got, _ := cveID(records[1]); got != "CVE-2026-0002" {
		t.Errorf("second id = %q", got)
	}
	var replaced nvdCVE
	if err := json.Unmarshal(records[0], &replaced); err != nil {
		t.Fatal(err)
	}
	if replaced.Descriptions[1].Value != "updated description" {
		t.Errorf("incremental update did not replace the matching CVE: %q", replaced.Descriptions[1].Value)
	}
}

func TestUpdate_LegacyEnvelopeFullRefreshPreservesFileOnFailure(t *testing.T) {
	dir := t.TempDir()
	legacy := []byte(`{"source":"https://services.nvd.nist.gov/rest/json/cves/2.0","updated_at":"2026-01-01T00:00:00Z","range_start":"2025-12-25T00:00:00Z","range_end":"2026-01-01T00:00:00Z","count":1,"cves":[{"id":"CVE-2025-0001"}]}`)
	nvdPath := filepath.Join(dir, "nvd.json")
	if err := os.WriteFile(nvdPath, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	oldMarker := []byte("2026-01-01T00:00:00Z\n")
	if err := os.WriteFile(filepath.Join(dir, ".last_updated"), oldMarker, 0o600); err != nil {
		t.Fatal(err)
	}
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("lastModStartDate") || r.URL.Query().Has("lastModEndDate") {
			t.Errorf("legacy envelope refresh must be a full download: %s", r.URL.RawQuery)
		}
		if atomic.AddInt32(&calls, 1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		fmt.Fprint(w, nvdPage(0, 1, "CVE-2026-0001")) //nolint:errcheck
	}))
	defer srv.Close()
	m := newTestManager(dir, srv.URL)
	if err := m.Update(); err == nil {
		t.Fatal("first Update() should fail for 503")
	}
	got, err := os.ReadFile(nvdPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(legacy) {
		t.Fatal("failed full refresh modified the legacy database")
	}
	marker, err := os.ReadFile(filepath.Join(dir, ".last_updated"))
	if err != nil {
		t.Fatal(err)
	}
	if string(marker) != string(oldMarker) {
		t.Fatal("failed full refresh modified the freshness marker")
	}
	if err := m.Update(); err != nil {
		t.Fatalf("retry Update(): %v", err)
	}
	records := loadRecords(t, dir)
	if len(records) != 1 {
		t.Fatalf("refreshed record count = %d, want 1", len(records))
	}
	if got, _ := cveID(records[0]); got != "CVE-2026-0001" {
		t.Errorf("refreshed id = %q", got)
	}
}

func TestUpdate_InvalidMarkerFallsBackToFullDownload(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nvd.json"), []byte(`[{"id":"CVE-2025-0001"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".last_updated"), []byte("not-a-timestamp"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("lastModStartDate") || r.URL.Query().Has("lastModEndDate") {
			t.Errorf("invalid marker must trigger a full download: %s", r.URL.RawQuery)
		}
		fmt.Fprint(w, nvdPage(0, 1, "CVE-2026-0001")) //nolint:errcheck
	}))
	defer srv.Close()
	m := newTestManager(dir, srv.URL)
	if err := m.Update(); err != nil {
		t.Fatalf("Update(): %v", err)
	}
	records := loadRecords(t, dir)
	if len(records) != 1 {
		t.Fatalf("record count = %d, want 1 after full refresh", len(records))
	}
	if got, _ := cveID(records[0]); got != "CVE-2026-0001" {
		t.Errorf("record id = %q", got)
	}
}

func TestHealthStatusRequiresFreshUsableData(t *testing.T) {
	m := newTestManager(t.TempDir(), "https://example.test/nvd")
	if got := m.HealthStatus(); got != "error" {
		t.Fatalf("missing data status = %q, want error", got)
	}
	data := []byte(`[{"id":"CVE-2026-0001"}]`)
	if err := os.WriteFile(filepath.Join(m.dataDir, "nvd.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.dataDir, ".last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := m.HealthStatus(); got != "ok" {
		t.Fatalf("fresh data status = %q, want ok", got)
	}
	if err := os.WriteFile(filepath.Join(m.dataDir, ".last_updated"), []byte(time.Now().Add(-73*time.Hour).UTC().Format(time.RFC3339)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := m.HealthStatus(); got != "degraded" {
		t.Fatalf("stale data status = %q, want degraded", got)
	}
	if err := os.WriteFile(filepath.Join(m.dataDir, "nvd.json"), []byte(`{"cves":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.dataDir, ".last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
		t.Fatal(err)
	}
	m.validated.Store(false)
	m.usable.Store(false)
	if got := m.HealthStatus(); got != "error" {
		t.Fatalf("legacy envelope status = %q, want error", got)
	}
}

// Update must stop when a page comes back empty even if totalResults is larger.
func TestUpdate_RejectsIncompletePagination(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		fmt.Fprint(w, nvdPage(0, 99)) //nolint:errcheck
	}))
	defer srv.Close()

	dir := t.TempDir()
	m := newTestManager(dir, srv.URL)

	if err := m.Update(); err == nil {
		t.Fatal("Update() accepted incomplete pagination")
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Errorf("request count = %d, want 1", calls)
	}
	if _, err := os.Stat(filepath.Join(dir, "nvd.json")); !os.IsNotExist(err) {
		t.Errorf("incomplete update created nvd.json: err=%v", err)
	}
}

func TestUpdate_RejectsPagePastTotalResultsAndPreservesDatabase(t *testing.T) {
	const original = `[{"id":"CVE-2025-0001"}]`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nvd.json"), []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	marker := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	if err := os.WriteFile(filepath.Join(dir, ".last_updated"), []byte(marker), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, nvdPage(0, 1, "CVE-2026-0001", "CVE-2026-0002")) //nolint:errcheck
	}))
	defer srv.Close()

	m := newTestManager(dir, srv.URL)
	if err := m.Update(); err == nil {
		t.Fatal("Update() accepted more CVEs than totalResults")
	}
	got, err := os.ReadFile(filepath.Join(dir, "nvd.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != original {
		t.Errorf("failed update replaced the last-known-good database: got %s, want %s", got, original)
	}
}

// Update must write a .last_updated timestamp file on success.
func TestUpdate_WritesTimestampFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, nvdPage(0, 1, "CVE-2026-0001")) //nolint:errcheck
	}))
	defer srv.Close()

	dir := t.TempDir()
	m := newTestManager(dir, srv.URL)

	if err := m.Update(); err != nil {
		t.Fatalf("Update() error: %v", err)
	}

	ts, err := os.ReadFile(filepath.Join(dir, ".last_updated"))
	if err != nil {
		t.Fatalf(".last_updated not written: %v", err)
	}
	if strings.TrimSpace(string(ts)) == "" {
		t.Error(".last_updated is empty")
	}
}

// Update must create the dataDir if it does not exist.
func TestUpdate_CreatesDirIfMissing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, nvdPage(0, 1, "CVE-2026-0001")) //nolint:errcheck
	}))
	defer srv.Close()

	base := t.TempDir()
	dir := filepath.Join(base, "nested", "cve")
	m := newTestManager(dir, srv.URL)

	if err := m.Update(); err != nil {
		t.Fatalf("Update() error: %v", err)
	}

	if _, err := os.Stat(dir); err != nil {
		t.Errorf("dataDir was not created: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Update — error paths
// ---------------------------------------------------------------------------

// Update must return an error when the server responds with a non-200 status.
func TestUpdate_ServerError_ReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	dir := t.TempDir()
	m := newTestManager(dir, srv.URL)

	if err := m.Update(); err == nil {
		t.Error("Update() with 503 response: expected error, got nil")
	}
}

// A 403 (what the retired 1.1 feed URLs now return) must surface the status.
func TestUpdate_Forbidden_ErrorContainsStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	dir := t.TempDir()
	m := newTestManager(dir, srv.URL)

	err := m.Update()
	if err == nil {
		t.Fatal("expected error for 403, got nil")
	}
	if !strings.Contains(err.Error(), "403") {
		t.Errorf("error %q does not mention 403", err.Error())
	}
}

// Update must return an error when the API URL is unreachable.
// Port 1 is used because nothing listens there.
func TestUpdate_UnreachableURL_ReturnsError(t *testing.T) {
	dir := t.TempDir()
	m := newTestManager(dir, "http://127.0.0.1:1")

	if err := m.Update(); err == nil {
		t.Error("Update() with unreachable URL: expected error, got nil")
	}
}

// Update must not write the database when the server returns an error status.
func TestUpdate_ServerError_DoesNotWriteFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	dir := t.TempDir()
	m := newTestManager(dir, srv.URL)

	_ = m.Update()

	if _, err := os.Stat(filepath.Join(dir, "nvd.json")); err == nil {
		t.Error("nvd.json should not exist after a server-error response")
	}
}

// A malformed body must be reported as a decode failure, not written to disk.
func TestUpdate_InvalidJSON_ReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "not json") //nolint:errcheck
	}))
	defer srv.Close()

	dir := t.TempDir()
	m := newTestManager(dir, srv.URL)

	err := m.Update()
	if err == nil {
		t.Fatal("expected decode error, got nil")
	}
	if _, statErr := os.Stat(filepath.Join(dir, "nvd.json")); statErr == nil {
		t.Error("nvd.json should not exist after a decode failure")
	}
}

// ---------------------------------------------------------------------------
// Record normalization
// ---------------------------------------------------------------------------

func TestPrimaryMetric_PrefersNewestCVSSVersion(t *testing.T) {
	metrics := nvdMetrics{
		CVSSMetricV31: []nvdCVSSMetric{{CVSSData: nvdCVSSData{BaseScore: 7.5, BaseSeverity: "HIGH"}}},
		CVSSMetricV2:  []nvdCVSSMetric{{BaseSeverity: "MEDIUM"}},
	}
	metric, ok := primaryMetric(metrics)
	if !ok {
		t.Fatal("primaryMetric returned ok = false")
	}
	if metricSeverity(metric) != "HIGH" {
		t.Errorf("severity = %q, want HIGH", metricSeverity(metric))
	}
}

// CVSS v2 keeps baseSeverity beside cvssData rather than inside it.
func TestMetricSeverity_FallsBackToOuterField(t *testing.T) {
	metric := nvdCVSSMetric{BaseSeverity: "MEDIUM"}
	if got := metricSeverity(metric); got != "MEDIUM" {
		t.Errorf("metricSeverity = %q, want MEDIUM", got)
	}
}

func TestEnglishDescription_FallsBackToFirst(t *testing.T) {
	if got := englishDescription([]nvdDescription{{Lang: "fr", Value: "bonjour"}}); got != "bonjour" {
		t.Errorf("englishDescription = %q, want bonjour", got)
	}
	if got := englishDescription(nil); got != "" {
		t.Errorf("englishDescription(nil) = %q, want empty", got)
	}
}

// A record with no CVSS metrics at all must normalize without a severity.
func TestNewCVERecord_NoMetrics(t *testing.T) {
	rec := newCVERecord(nvdCVE{ID: "CVE-2026-9999"})
	if rec.ID != "CVE-2026-9999" {
		t.Errorf("ID = %q, want CVE-2026-9999", rec.ID)
	}
	if rec.Severity != "" || rec.BaseScore != 0 {
		t.Errorf("Severity/BaseScore = %q/%v, want empty/0", rec.Severity, rec.BaseScore)
	}
}
