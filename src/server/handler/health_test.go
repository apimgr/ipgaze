package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	commonformat "github.com/apimgr/ipgaze/src/common/format"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/scheduler"
	"github.com/apimgr/ipgaze/src/server/model"
	"github.com/mattn/go-runewidth"
)

// stubTorStatus is a minimal TorStatusProvider for tests.
type stubTorStatus struct {
	available bool
	running   bool
	status    string
	hostname  string
}

func (s *stubTorStatus) IsAvailable() bool   { return s.available }
func (s *stubTorStatus) IsRunning() bool     { return s.running }
func (s *stubTorStatus) Status() string      { return s.status }
func (s *stubTorStatus) GetHostname() string { return s.hostname }

// stubI2PStatus is a minimal I2PStatusProvider (plus I2PProviderNamer) for tests.
type stubI2PStatus struct {
	available bool
	running   bool
	status    string
	hostname  string
	provider  string
}

func (s *stubI2PStatus) IsAvailable() bool    { return s.available }
func (s *stubI2PStatus) IsRunning() bool      { return s.running }
func (s *stubI2PStatus) Status() string       { return s.status }
func (s *stubI2PStatus) GetHostname() string  { return s.hostname }
func (s *stubI2PStatus) ProviderName() string { return s.provider }

type stubSchedulerHeartbeat struct {
	running   bool
	heartbeat time.Time
	maxAge    time.Duration
}

func (s *stubSchedulerHeartbeat) Status() map[string]scheduler.TaskState { return nil }
func (s *stubSchedulerHeartbeat) IsRunning() bool                        { return s.running }
func (s *stubSchedulerHeartbeat) LastHeartbeat() time.Time               { return s.heartbeat }
func (s *stubSchedulerHeartbeat) HeartbeatMaxAge() time.Duration         { return s.maxAge }

func newTestHandler() *HealthHandler {
	return NewHealthHandler("1.2.3", "abc123", "2024-01-01", "production", time.Now().Add(-2*time.Hour))
}

func TestNewHealthHandler_Defaults(t *testing.T) {
	h := NewHealthHandler("", "", "", "", time.Now())
	if h.Version != "devel" {
		t.Errorf("Version = %q, want %q", h.Version, "devel")
	}
	if h.Mode != "production" {
		t.Errorf("Mode = %q, want %q", h.Mode, "production")
	}
}

func TestNewHealthHandler_Values(t *testing.T) {
	start := time.Now()
	h := NewHealthHandler("2.0.0", "deadbeef", "2025-01-01", "development", start)
	if h.Version != "2.0.0" {
		t.Errorf("Version = %q, want %q", h.Version, "2.0.0")
	}
	if h.CommitID != "deadbeef" {
		t.Errorf("CommitID = %q, want %q", h.CommitID, "deadbeef")
	}
	if h.BuildDate != "2025-01-01" {
		t.Errorf("BuildDate = %q, want %q", h.BuildDate, "2025-01-01")
	}
	if h.Mode != "development" {
		t.Errorf("Mode = %q, want %q", h.Mode, "development")
	}
	if !h.StartTime.Equal(start) {
		t.Errorf("StartTime = %v, want %v", h.StartTime, start)
	}
}

func TestCheckCacheReportsExternalFailureDuringRateLimitFallback(t *testing.T) {
	h := newTestHandler()
	h.CachePing = func(context.Context) error { return errors.New("cache unavailable") }
	h.CacheFallback = func() bool { return true }
	if got := h.checkCache(); got != "error" {
		t.Fatalf("checkCache() = %q, want error during fallback", got)
	}
	checks := model.ChecksInfo{Cache: "error"}
	if got := getOverallStatus(checks, false, h.CacheFallback()); got != "degraded" {
		t.Fatalf("getOverallStatus() = %q, want degraded during fallback", got)
	}
}

func TestFormatUptime(t *testing.T) {
	tests := []struct {
		d    time.Duration
		want string
	}{
		{30 * time.Second, "30s"},
		{59 * time.Second, "59s"},
		{61 * time.Second, "1m"},
		{90 * time.Minute, "1h 30m"},
		{25 * time.Hour, "1d 1h"},
		{48*time.Hour + 15*time.Minute, "2d 15m"},
		{24 * time.Hour, "1d"},
		{2 * time.Hour, "2h"},
	}
	for _, tt := range tests {
		got := formatUptime(tt.d)
		if got != tt.want {
			t.Errorf("formatUptime(%v) = %q, want %q", tt.d, got, tt.want)
		}
	}
}

func TestCheckTor_NilProvider(t *testing.T) {
	h := newTestHandler()
	h.TorStatus = nil
	if got := h.checkTor(); got != "" {
		t.Errorf("checkTor() = %q, want empty string", got)
	}
}

func TestCheckTor_NotAvailable(t *testing.T) {
	h := newTestHandler()
	h.TorStatus = &stubTorStatus{available: false}
	if got := h.checkTor(); got != "" {
		t.Errorf("checkTor() = %q, want empty string", got)
	}
}

func TestCheckTor_AvailableRunning(t *testing.T) {
	h := newTestHandler()
	h.TorStatus = &stubTorStatus{available: true, running: true, status: "healthy"}
	if got := h.checkTor(); got != "ok" {
		t.Errorf("checkTor() = %q, want %q", got, "ok")
	}
}

func TestCheckTor_AvailableNotRunning(t *testing.T) {
	h := newTestHandler()
	h.TorStatus = &stubTorStatus{available: true, running: false}
	if got := h.checkTor(); got != "degraded" {
		t.Errorf("checkTor() = %q, want %q", got, "degraded")
	}
}

func TestGetOverallStatus_Healthy(t *testing.T) {
	checks := model.ChecksInfo{
		Database:  "ok",
		Cache:     "ok",
		Disk:      "ok",
		Scheduler: "ok",
	}
	if got := getOverallStatus(checks, false); got != "healthy" {
		t.Errorf("getOverallStatus() = %q, want %q", got, "healthy")
	}
}

func TestGetOverallStatus_UnhealthyDatabase(t *testing.T) {
	checks := model.ChecksInfo{Database: "error", Cache: "ok", Disk: "ok", Scheduler: "ok"}
	if got := getOverallStatus(checks, false); got != "unhealthy" {
		t.Errorf("getOverallStatus() = %q, want %q", got, "unhealthy")
	}
}

func TestGetOverallStatus_DegradedDatabaseMirror(t *testing.T) {
	checks := model.ChecksInfo{Database: "degraded", Cache: "ok", Disk: "ok", Scheduler: "ok"}
	if got := getOverallStatus(checks, false); got != "degraded" {
		t.Fatalf("getOverallStatus() = %q, want degraded for database mirror fallback", got)
	}
}

func TestGetOverallStatus_CacheFailureIsDegraded(t *testing.T) {
	checks := model.ChecksInfo{Database: "ok", Cache: "error", Disk: "ok", Scheduler: "ok"}
	for _, cacheFallback := range []bool{false, true} {
		if got := getOverallStatus(checks, false, cacheFallback); got != "degraded" {
			t.Errorf("getOverallStatus(cacheFallback=%t) = %q, want %q", cacheFallback, got, "degraded")
		}
	}
}

func TestGetOverallStatus_UnhealthyDisk(t *testing.T) {
	checks := model.ChecksInfo{Database: "ok", Cache: "ok", Disk: "error", Scheduler: "ok"}
	if got := getOverallStatus(checks, false); got != "unhealthy" {
		t.Errorf("getOverallStatus() = %q, want %q", got, "unhealthy")
	}
}

func TestGetOverallStatus_UnhealthyScheduler(t *testing.T) {
	checks := model.ChecksInfo{Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "error"}
	if got := getOverallStatus(checks, false); got != "unhealthy" {
		t.Errorf("getOverallStatus() = %q, want %q", got, "unhealthy")
	}
}

// Tor is an optional feature (AI.md PART 31): a Tor failure degrades status
// but must never make the whole server report "unhealthy".
func TestGetOverallStatus_DegradedTor(t *testing.T) {
	checks := model.ChecksInfo{Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok", Tor: "error"}
	if got := getOverallStatus(checks, false); got != "degraded" {
		t.Errorf("getOverallStatus() = %q, want %q", got, "degraded")
	}
}

func TestHealthCheckRegistryCachesAndAggregatesDatasetResults(t *testing.T) {
	h := newTestHandler()
	status := "ok"
	h.RegisterHealthCheck("geoip_country", false, func() string { return status })
	h.RegisterHealthCheck("../../private/path", false, func() string { return "ok" })
	if got := h.HealthSnapshot().Checks.Datasets[0].Status; got != "ok" {
		t.Fatalf("initial dataset status = %q", got)
	}
	if got := healthCheckLabel("en", "blocklist_ads"); got != "🛡️ Blocklist: ads" {
		t.Fatalf("fallback dataset label = %q", got)
	}
	if got := healthCheckLabel("es", "geoip_country"); got != "Comprobación: geoip_country" {
		t.Fatalf("localized fallback dataset label = %q", got)
	}
	status = "degraded"
	if got := h.HealthSnapshot().Checks.Datasets[0].Status; got != "ok" {
		t.Fatalf("dataset check ran during request: %q", got)
	}
	h.RefreshHealthChecks()
	resp := h.HealthSnapshot()
	if got := resp.Checks.Datasets[0].Status; got != "degraded" {
		t.Fatalf("refreshed dataset status = %q", got)
	}
	if resp.Status != statusDegraded {
		t.Fatalf("overall status = %q, want degraded", resp.Status)
	}
	criticalStatus := "degraded"
	h.RegisterHealthCheck("core_data", true, func() string { return criticalStatus })
	h.RefreshHealthChecks()
	if got := h.HealthSnapshot().Status; got != statusDegraded {
		t.Fatalf("critical degraded status = %q, want degraded", got)
	}
	criticalStatus = "error"
	h.RefreshHealthChecks()
	if got := h.HealthSnapshot().Status; got != statusUnhealthy {
		t.Fatalf("critical failure status = %q, want unhealthy", got)
	}
}

func TestHealthCheckRegistryUnregistersDataset(t *testing.T) {
	h := newTestHandler()
	h.RegisterHealthCheck("blocklist_ads", false, func() string { return "ok" })
	if got := len(h.HealthSnapshot().Checks.Datasets); got != 1 {
		t.Fatalf("initial dataset checks = %d, want 1", got)
	}
	h.UnregisterHealthCheck("blocklist_ads")
	if got := len(h.HealthSnapshot().Checks.Datasets); got != 0 {
		t.Fatalf("dataset checks after unregister = %d, want 0", got)
	}
}

func TestHealthCheckLabelPublicIPHasLocalizedFiniteKey(t *testing.T) {
	for _, lang := range []string{"en", "es", "fr", "de", "it", "ar", "zh", "ja"} {
		if got := healthCheckLabel(lang, "public_ip"); got == "health.check.public_ip" || got == "Check: public_ip" {
			t.Errorf("healthCheckLabel(%q, public_ip) = %q, want a translated finite label", lang, got)
		}
	}
	if got := healthCheckLabel("en", "public_ip"); got != "🌐 Public IP lookup" {
		t.Fatalf("healthCheckLabel(en, public_ip) = %q, want localized finite label", got)
	}
}

func TestHealthChecksJSONKeepsCoreAndDatasetOrder(t *testing.T) {
	checks := model.ChecksInfo{
		Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok", Tor: "ok", I2P: "ok",
		Datasets: []model.DatasetCheck{{Key: "geoip_country", Status: "ok"}, {Key: "blocklist_ads", Status: "degraded"}},
	}
	encoded, err := json.Marshal(checks)
	if err != nil {
		t.Fatal(err)
	}
	body := string(encoded)
	keys := []string{`"database"`, `"cache"`, `"disk"`, `"scheduler"`, `"tor"`, `"i2p"`, `"geoip_country"`, `"blocklist_ads"`}
	last := -1
	for _, key := range keys {
		position := strings.Index(body, key)
		if position <= last {
			t.Fatalf("health checks JSON order invalid at %s: %s", key, body)
		}
		last = position
	}
}

func TestRequiredHealthProbesFailWhenUnavailable(t *testing.T) {
	h := newTestHandler()
	h.DBRequired = true
	h.SchedulerRequired = true
	h.DiskRequired = true
	h.DiskPath = "/data"
	h.DiskUsage = func(string) (uint64, int, error) { return 0, 0, errors.New("probe failed") }
	if got := h.checkDatabase(); got != "error" {
		t.Errorf("database status = %q", got)
	}
	if got := h.checkScheduler(); got != "error" {
		t.Errorf("scheduler status = %q", got)
	}
	if got := h.checkDisk(); got != "error" {
		t.Errorf("disk status = %q", got)
	}
}

func TestCheckSchedulerRequiresFreshHeartbeat(t *testing.T) {
	h := newTestHandler()
	h.SchedulerRequired = true
	probe := &stubSchedulerHeartbeat{running: true, heartbeat: time.Now(), maxAge: time.Minute}
	h.Scheduler = probe
	if got := h.checkScheduler(); got != "ok" {
		t.Fatalf("fresh scheduler heartbeat = %q, want ok", got)
	}
	probe.heartbeat = time.Now().Add(-2 * time.Minute)
	if got := h.checkScheduler(); got != "error" {
		t.Fatalf("stale scheduler heartbeat = %q, want error", got)
	}
	probe.heartbeat = time.Now()
	probe.running = false
	if got := h.checkScheduler(); got != "error" {
		t.Fatalf("stopped scheduler = %q, want error", got)
	}
}

func TestHealthSnapshotUsesCachedCoreChecks(t *testing.T) {
	h := newTestHandler()
	cacheCalls := 0
	h.CachePing = func(context.Context) error {
		cacheCalls++
		return nil
	}
	h.DiskPath = t.TempDir()
	diskCalls := 0
	h.DiskUsage = func(string) (uint64, int, error) {
		diskCalls++
		return 128 * 1024 * 1024, 10, nil
	}
	h.RefreshCoreChecks()
	if cacheCalls != 1 || diskCalls != 1 {
		t.Fatalf("initial core probe calls = cache %d, disk %d; want one each", cacheCalls, diskCalls)
	}
	if got := h.HealthSnapshot().Checks.Cache; got != "ok" {
		t.Fatalf("cached cache status = %q, want ok", got)
	}
	if cacheCalls != 1 || diskCalls != 1 {
		t.Fatalf("health request ran probes: cache %d, disk %d", cacheCalls, diskCalls)
	}
}

func TestCheckDiskUsesAbsoluteFreeSpaceThreshold(t *testing.T) {
	h := newTestHandler()
	h.DiskPath = t.TempDir()
	h.DiskUsage = func(string) (uint64, int, error) {
		return 128 * 1024 * 1024, 99, nil
	}
	if got := h.checkDisk(); got != "ok" {
		t.Fatalf("checkDisk() = %q with 128 MiB free, want ok", got)
	}
	h.DiskUsage = func(string) (uint64, int, error) {
		return 63 * 1024 * 1024, 10, nil
	}
	if got := h.checkDisk(); got != "error" {
		t.Fatalf("checkDisk() = %q with 63 MiB free, want error", got)
	}
}

func TestBuildHealthResponse_Basic(t *testing.T) {
	h := newTestHandler()
	h.ProjectName = "IPGaze"
	h.ProjectTagline = config.LocalizedText{Text: "Fast lookup"}
	h.ProjectDescription = config.LocalizedText{Text: "Test desc"}
	resp := h.buildHealthResponse()

	if resp.Version != "1.2.3" {
		t.Errorf("Version = %q, want %q", resp.Version, "1.2.3")
	}
	if resp.Build.Commit != "abc123" {
		t.Errorf("Build.Commit = %q, want %q", resp.Build.Commit, "abc123")
	}
	if resp.Mode != "production" {
		t.Errorf("Mode = %q, want %q", resp.Mode, "production")
	}
	if resp.DBType != "sqlite" || resp.DBLocality != "local" {
		t.Errorf("database = %s/%s, want sqlite/local", resp.DBType, resp.DBLocality)
	}
	if resp.Status != "healthy" {
		t.Errorf("Status = %q, want %q", resp.Status, "healthy")
	}
	if resp.Features.GeoIP != "active" {
		t.Errorf("Features.GeoIP = %q, want active", resp.Features.GeoIP)
	}
	if resp.Features.Tor.Enabled {
		t.Errorf("Features.Tor.Enabled = true, want false when TorStatus is nil")
	}
	if resp.Features.Tor.Status != "disabled" {
		t.Errorf("Features.Tor.Status = %q, want %q", resp.Features.Tor.Status, "disabled")
	}
	if resp.Checks.Database != "ok" {
		t.Errorf("Checks.Database = %q, want %q", resp.Checks.Database, "ok")
	}
	if resp.Project.Name != "IPGaze" {
		t.Errorf("Project.Name = %q, want %q", resp.Project.Name, "IPGaze")
	}
	if resp.Timestamp.Nanosecond() != 0 || resp.Timestamp.Location() != time.UTC {
		t.Errorf("Timestamp = %s, want whole-second UTC timestamp", resp.Timestamp.Format(time.RFC3339Nano))
	}
}

func TestHealthSnapshotResolvesBrandingForRequestLanguage(t *testing.T) {
	h := newTestHandler()
	h.ProjectTagline = config.LocalizedText{Values: map[string]string{"en": "Fast lookup", "fr": "Recherche rapide"}}
	h.ProjectDescription = config.LocalizedText{Values: map[string]string{"en": "Lookup service", "fr": "Service de recherche"}}
	h.ProjectDefaultLanguage = "en"

	response := h.HealthSnapshot("fr")
	if response.Project.Tagline != "Recherche rapide" || response.Project.Description != "Service de recherche" {
		t.Fatalf("French project branding = %#v, want localized tagline and description", response.Project)
	}
	response = h.HealthSnapshot("ja")
	if response.Project.Tagline != "Fast lookup" || response.Project.Description != "Lookup service" {
		t.Fatalf("fallback project branding = %#v, want configured English defaults", response.Project)
	}
}

func TestBuildHealthResponse_ReportsCredentialDegradation(t *testing.T) {
	h := newTestHandler()
	h.DegradedReasons = func() []string { return []string{"server_token_invalid"} }
	response := h.buildHealthResponse()
	response.Features.Database = &model.DatabaseInfo{Fallback: true}
	response.Project.Name = "IPGaze"
	if response.Status != statusDegraded {
		t.Fatalf("status = %q, want degraded", response.Status)
	}
	if len(response.DegradedReasons) != 1 || response.DegradedReasons[0] != "server_token_invalid" {
		t.Fatalf("degraded reasons = %#v", response.DegradedReasons)
	}

	apiText := httptest.NewRecorder()
	writeAPIHealthText(apiText, response, http.StatusServiceUnavailable)
	if !strings.Contains(apiText.Body.String(), "degraded_reasons: server_token_invalid") {
		t.Fatalf("API text omitted degraded reason: %s", apiText.Body.String())
	}
	if got := strings.Count(apiText.Body.String(), "features.database.fallback: true"); got != 1 {
		t.Fatalf("API text repeats database fallback field %d times, want once: %s", got, apiText.Body.String())
	}

	page := healthzPageData(PageData{Lang: "en"}, response, nil)
	if len(page.DegradedReasons) != 1 || !strings.Contains(page.DegradedReasons[0], "operator token") {
		t.Fatalf("localized degraded reasons = %#v", page.DegradedReasons)
	}

	frontendText := httptest.NewRecorder()
	writeFrontendHealthText(httptest.NewRequest(http.MethodGet, "/server/healthz", nil), frontendText, response, http.StatusOK)
	if !strings.Contains(frontendText.Body.String(), "operator token") {
		t.Fatalf("frontend text omitted localized degraded reason: %s", frontendText.Body.String())
	}

	html := httptest.NewRecorder()
	writeHealthHTMLFallback(html, httptest.NewRequest(http.MethodGet, "/server/healthz", nil), response, http.StatusOK)
	if !strings.Contains(html.Body.String(), "operator token") {
		t.Fatalf("HTML omitted localized degraded reason: %s", html.Body.String())
	}
	if !strings.Contains(html.Body.String(), "<title>IPGaze - Health Status</title>") || !strings.Contains(html.Body.String(), `<h1 class="page-title">IPGaze</h1>`) {
		t.Fatalf("HTML health page must identify the configured project in its heading: %s", html.Body.String())
	}
	if !strings.Contains(html.Body.String(), "Degraded reasons") {
		t.Fatalf("HTML omitted the degraded reasons heading: %s", html.Body.String())
	}

	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	frenchRequest.Header.Set("Accept-Language", "fr")
	frenchHTML := httptest.NewRecorder()
	writeHealthHTMLFallback(frenchHTML, frenchRequest, response, http.StatusOK)
	if !strings.Contains(frenchHTML.Body.String(), "<title>IPGaze - État de santé</title>") {
		t.Fatalf("French HTML health page title was not translated: %s", frenchHTML.Body.String())
	}
	for _, phrase := range []string{"Version and build information", "GeoIP is always active"} {
		if !strings.Contains(html.Body.String(), phrase) {
			t.Errorf("HTML fallback omitted complete translated phrase %q", phrase)
		}
	}
}

func TestBuildHealthResponse_WithTor(t *testing.T) {
	h := newTestHandler()
	h.TorExpose = true
	h.TorStatus = &stubTorStatus{
		available: true,
		running:   true,
		status:    "healthy",
		hostname:  "abc.onion",
	}

	resp := h.buildHealthResponse()

	if !resp.Features.Tor.Enabled {
		t.Errorf("Features.Tor.Enabled = false, want true")
	}
	if !resp.Features.Tor.Running {
		t.Errorf("Features.Tor.Running = false, want true")
	}
	if resp.Features.Tor.Hostname != "abc.onion" {
		t.Errorf("Features.Tor.Hostname = %q, want %q", resp.Features.Tor.Hostname, "abc.onion")
	}
	if resp.Checks.Tor != "ok" {
		t.Errorf("Checks.Tor = %q, want %q", resp.Checks.Tor, "ok")
	}
}

func TestBuildHealthResponse_HonorsOverlayExposureSettings(t *testing.T) {
	h := newTestHandler()
	h.TorStatus = &stubTorStatus{available: true, running: true, status: "healthy", hostname: "abc.onion"}
	h.I2PStatus = &stubI2PStatus{available: true, running: true, status: "healthy", hostname: "abc.b32.i2p", provider: "sam"}
	resp := h.buildHealthResponse()
	if resp.Features.Tor.Hostname != "" || resp.Features.I2P.Hostname != "" {
		t.Fatalf("health exposed addresses while disabled: tor=%q i2p=%q", resp.Features.Tor.Hostname, resp.Features.I2P.Hostname)
	}
	h.TorExpose = true
	h.I2PExpose = true
	resp = h.buildHealthResponse()
	if resp.Features.Tor.Hostname != "abc.onion" || resp.Features.I2P.Hostname != "abc.b32.i2p" {
		t.Fatalf("health omitted exposed overlay addresses: tor=%q i2p=%q", resp.Features.Tor.Hostname, resp.Features.I2P.Hostname)
	}
}

func TestHealthzPageDataNormalizesModeEnumForPresentation(t *testing.T) {
	page := healthzPageData(PageData{Lang: "en"}, model.HealthResponse{Mode: "development [debugging]"}, nil)
	if page.ModeClass != "development" || page.ModeText != "Development" {
		t.Fatalf("mode presentation = class %q, text %q; want development enum and label", page.ModeClass, page.ModeText)
	}
	page = healthzPageData(PageData{Lang: "en"}, model.HealthResponse{Mode: "unexpected"}, nil)
	if page.ModeClass != "production" || page.ModeText != "Production" {
		t.Fatalf("invalid mode presentation = class %q, text %q; want safe production fallback", page.ModeClass, page.ModeText)
	}
}

func TestBuildHealthResponse_I2PNoProvider(t *testing.T) {
	h := newTestHandler()
	h.I2PStatus = &stubI2PStatus{status: "no_provider", provider: "none"}

	resp := h.buildHealthResponse()
	if resp.Features.I2P.Enabled {
		t.Error("I2P must be disabled when no provider is available")
	}
	if resp.Features.I2P.Status != "disabled" || resp.Features.I2P.State != "no_provider" || resp.Features.I2P.Provider != "none" {
		t.Errorf("I2P no-provider health = %+v", resp.Features.I2P)
	}
	if resp.Checks.I2P != "" || resp.Status != statusHealthy {
		t.Errorf("no-provider I2P should not fail health: checks.i2p=%q status=%q", resp.Checks.I2P, resp.Status)
	}
}

func TestBuildHealthResponse_OverlayStatusContract(t *testing.T) {
	tests := []struct {
		name         string
		torStatus    string
		i2pStatus    string
		wantTor      string
		wantI2P      string
		wantTorCheck string
		wantI2PCheck string
	}{
		{name: "starting", torStatus: "starting", i2pStatus: "starting", wantTor: "starting", wantI2P: "starting", wantTorCheck: "ok", wantI2PCheck: "ok"},
		{name: "healthy", torStatus: "healthy", i2pStatus: "running", wantTor: "healthy", wantI2P: "healthy", wantTorCheck: "ok", wantI2PCheck: "ok"},
		{name: "unavailable", torStatus: "error:details must not leak", i2pStatus: "error", wantTor: "unavailable", wantI2P: "unavailable", wantTorCheck: "degraded", wantI2PCheck: "degraded"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newTestHandler()
			h.TorStatus = &stubTorStatus{available: true, status: tt.torStatus}
			h.I2PStatus = &stubI2PStatus{available: true, status: tt.i2pStatus, provider: "i2pd"}
			response := h.buildHealthResponse()
			if response.Features.Tor.Status != tt.wantTor || response.Features.I2P.Status != tt.wantI2P {
				t.Errorf("overlay statuses = (%q, %q), want (%q, %q)", response.Features.Tor.Status, response.Features.I2P.Status, tt.wantTor, tt.wantI2P)
			}
			if response.Checks.Tor != tt.wantTorCheck || response.Checks.I2P != tt.wantI2PCheck {
				t.Errorf("overlay checks = (%q, %q), want (%q, %q)", response.Checks.Tor, response.Checks.I2P, tt.wantTorCheck, tt.wantI2PCheck)
			}
			if strings.Contains(response.Features.Tor.Status, "details") || response.Status == statusUnhealthy {
				t.Errorf("overlay details leaked or made the service unhealthy: %+v", response)
			}
		})
	}
}

func TestBuildHealthResponse_PendingRestart(t *testing.T) {
	h := newTestHandler()
	h.PendingRestart = func() (bool, []string) {
		return true, []string{"port"}
	}

	resp := h.buildHealthResponse()

	if !resp.PendingRestart {
		t.Errorf("PendingRestart = false, want true")
	}
	if resp.Status != "restart_required" {
		t.Errorf("Status = %q, want %q", resp.Status, "restart_required")
	}
	if len(resp.RestartReason) == 0 || resp.RestartReason[0] != "port" {
		t.Errorf("RestartReason = %v, want [port]", resp.RestartReason)
	}
}

func TestBuildHealthResponse_NoPendingRestart(t *testing.T) {
	h := newTestHandler()
	h.PendingRestart = func() (bool, []string) {
		return false, nil
	}

	resp := h.buildHealthResponse()

	if resp.PendingRestart {
		t.Errorf("PendingRestart = true, want false")
	}
	if resp.Status != "healthy" {
		t.Errorf("Status = %q, want healthy", resp.Status)
	}
}

func TestHealthzHandler_JSON(t *testing.T) {
	h := newTestHandler()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()

	h.HealthzHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
	}
	ct := res.Header.Get("Content-Type")
	if ct != "application/json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/json")
	}

	var body model.HealthResponse
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode JSON: %v", err)
	}
	if body.Version != "1.2.3" {
		t.Errorf("body.Version = %q, want %q", body.Version, "1.2.3")
	}
	if body.Status != "healthy" {
		t.Errorf("body.Status = %q, want %q", body.Status, "healthy")
	}
}

func TestHealthzHandler_EmitsMaintenanceSelfHealingState(t *testing.T) {
	h := newTestHandler()
	h.MaintenanceActive = func() bool { return true }
	h.MaintenanceInfo = func() *model.MaintenanceInfo {
		return &model.MaintenanceInfo{
			Reason: "database_connection", Message: "Check database connectivity.", Since: "2026-01-02T03:04:05Z",
			SelfHealing: model.SelfHealingInfo{Enabled: false, Exhausted: true, Attempts: 3},
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	h.HealthzHandler(w, req)
	var body model.HealthResponse
	if err := json.NewDecoder(w.Result().Body).Decode(&body); err != nil {
		t.Fatalf("decode health response: %v", err)
	}
	if body.Status != "maintenance" || body.Maintenance == nil || body.Maintenance.Message != "Check database connectivity." || !body.Maintenance.SelfHealing.Exhausted || body.Maintenance.SelfHealing.NextAttempt != nil {
		t.Fatalf("maintenance response = %+v, want exhausted self-healing state", body)
	}
}

func TestFrontendHealthTextShowsSafeMaintenanceSummary(t *testing.T) {
	last := "2026-01-02T03:05:00Z"
	health := model.HealthResponse{
		Project: model.ProjectInfo{Name: "IPGaze", Tagline: "Lookup"},
		Status:  "maintenance", Version: "1.2.3", Build: model.BuildInfo{Commit: "abc1234", Date: "2026-01-02T03:00:00Z"},
		Uptime: "1m", Mode: "production", Timestamp: time.Date(2026, 1, 2, 3, 6, 0, 0, time.UTC),
		Maintenance: &model.MaintenanceInfo{Reason: "database_connection", Message: "Open /var/lib/ipgaze/db/server.db and inspect private configuration.", Since: "2026-01-02T03:04:05Z", SelfHealing: model.SelfHealingInfo{Enabled: true, Attempts: 1, LastAttempt: &last}},
	}
	req := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	w := httptest.NewRecorder()
	writeFrontendHealthText(req, w, health, http.StatusServiceUnavailable)
	body := w.Body.String()
	for _, want := range []string{"Maintenance: Maintenance in Progress", "Reason: Database connectivity", "Recovery: Automatic recovery is retrying."} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("frontend health text missing %q: %s", want, body)
		}
	}
	checkedStart := strings.Index(body, "Last checked:")
	maintenanceStart := strings.Index(body, "Maintenance:")
	featuresStart := strings.Index(body, "\nFeatures\n")
	if checkedStart < 0 || maintenanceStart <= checkedStart || featuresStart <= maintenanceStart {
		t.Fatalf("maintenance guidance must follow Checked and precede Features: %s", body)
	}
	if strings.Contains(body[featuresStart:], "Reason:") || strings.Contains(body, "database_connection") || strings.Contains(body, "/var/lib/ipgaze/") {
		t.Fatalf("maintenance details leaked into Features or exposed internal values: %s", body)
	}
}

func TestFrontendRestartReasonsAreTranslatedAndGrouped(t *testing.T) {
	reasons := []string{
		"server.port",
		"server.address",
		"ssl.cert",
		"server.ssl.min_version",
		"database.pool.max_open_connections",
		"db.driver",
		"custom.setting",
	}
	want := []string{"Server settings", "SSL settings", "Database settings", "Other settings"}
	if got := frontendRestartReasons("en", reasons); !reflect.DeepEqual(got, want) {
		t.Fatalf("frontendRestartReasons() = %v, want %v", got, want)
	}
	if got := frontendRestartReasons("es", []string{"server.port"}); !reflect.DeepEqual(got, []string{"Ajustes del servidor"}) {
		t.Fatalf("Spanish restart reason = %v, want localized server settings", got)
	}
}

func TestHealthzHandler_HTML(t *testing.T) {
	h := newTestHandler()
	h.ProjectName = "IPGaze"
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()

	h.HealthzHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
	}
	ct := res.Header.Get("Content-Type")
	if !strings.Contains(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	body := w.Body.String()
	if !strings.Contains(body, "<!DOCTYPE html>") {
		t.Errorf("response body missing DOCTYPE: %q", body[:min(200, len(body))])
	}
	for _, heading := range []string{
		`id="healthz-version-heading">Version and build information</h2>`,
		`id="healthz-runtime-heading">Runtime</h2>`,
		`id="healthz-features-heading">Features</h2>`,
		`id="healthz-components-heading">Component Status</h2>`,
		`id="healthz-statistics-heading">Server Statistics</h2>`,
	} {
		if !strings.Contains(body, heading) {
			t.Errorf("health page is missing the spec heading %q", heading)
		}
	}
	if !strings.Contains(body, `data-health-status="healthy"`) {
		t.Errorf("response body missing machine health state")
	}
	if count := strings.Count(body, "Last checked"); count != 1 {
		t.Errorf("fallback health page renders Last checked %d times, want once", count)
	}
	versionStart := strings.Index(body, `id="healthz-version-heading"`)
	runtimeStart := strings.Index(body, `id="healthz-runtime-heading"`)
	featuresStart := strings.Index(body, `id="healthz-features-heading"`)
	statisticsStart := strings.Index(body, `id="healthz-statistics-heading"`)
	databaseRow := strings.Index(body, `data-health-field="database"`)
	lastChecked := strings.Index(body, "Last checked")
	refreshIndicator := strings.Index(body, `id="healthz-auto-refresh"`)
	if versionStart < 0 || runtimeStart <= versionStart || databaseRow < runtimeStart || featuresStart <= runtimeStart || statisticsStart <= featuresStart || lastChecked <= statisticsStart || refreshIndicator <= lastChecked {
		t.Fatalf("database runtime details are not ordered in a separate runtime section")
	}
	runtimeSection := body[runtimeStart:featuresStart]
	lastField := -1
	for _, field := range []string{"uptime", "mode", "database", "timestamp"} {
		position := strings.Index(runtimeSection, `data-health-field="`+field+`"`)
		if position <= lastField {
			t.Errorf("runtime field %q is missing or out of order", field)
		}
		lastField = position
	}
}

func TestHealthzHandler_HTMLFallbackOmitsJavaScriptForTextBrowsers(t *testing.T) {
	h := newTestHandler()
	req := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("User-Agent", "Lynx/2.9.0")
	w := httptest.NewRecorder()

	h.HealthzHandler(w, req)

	body := w.Body.String()
	if strings.Contains(body, "<script") || strings.Contains(body, `id="toast-container"`) {
		t.Fatalf("text-browser health page includes JavaScript assets: %s", body)
	}
	if !strings.Contains(body, `id="main-content"`) {
		t.Fatalf("text-browser health page is missing its server-rendered content")
	}
}

func TestHealthzHandler_HTMLMaintenanceUsesHumanValues(t *testing.T) {
	h := newTestHandler()
	h.ProjectName = "IPGaze"
	h.Mode = "debug"
	h.DBType = "sqlite"
	h.DBLocality = "local"
	h.MaintenanceActive = func() bool { return true }
	h.MaintenanceInfo = func() *model.MaintenanceInfo {
		return &model.MaintenanceInfo{
			Reason: "database_connection", Message: "Open /var/lib/ipgaze/db/server.db and inspect private configuration.", Since: "2026-01-02T03:04:05Z",
			SelfHealing: model.SelfHealingInfo{Enabled: true, Attempts: 1234},
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	h.HealthzHandler(w, req)
	body := w.Body.String()
	for _, want := range []string{
		"Maintenance in Progress",
		"Database connectivity",
		"January 01, 2026 at 22:04:05 EST",
		`badge-debug">Debug</span>`,
		"SQLite (Local)",
		"GeoIP is always active",
		"Cache fallback: Disabled",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("health HTML missing human-readable value %q: %s", want, body)
		}
	}
	if strings.Contains(body, "database_connection") || strings.Contains(body, "/var/lib/ipgaze/") || strings.Contains(body, "Cache fallback: false") {
		t.Errorf("health HTML exposed a machine value: %s", body)
	}
	maintenanceStart := strings.Index(body, `id="healthz-maintenance-heading"`)
	versionStart := strings.Index(body, `id="healthz-version-heading"`)
	if maintenanceStart < 0 || versionStart <= maintenanceStart {
		t.Fatalf("maintenance guidance must follow status and precede health sections: %s", body)
	}
}

func TestHealthzHandler_HTMLWithTorRow(t *testing.T) {
	h := newTestHandler()
	h.TorStatus = &stubTorStatus{available: true, running: true, status: "healthy"}
	h.I2PStatus = &stubI2PStatus{available: true, running: true, status: "healthy", provider: "i2pd"}
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()

	h.HealthzHandler(w, req)

	body := w.Body.String()
	if !strings.Contains(body, `Tor</td><td><span class="status status-ok">OK</span>`) {
		t.Errorf("response body missing Tor component row")
	}
	for _, want := range []string{`class="status status-ok">✅ Healthy`, `I2P: <span class="status status-ok">✅ Healthy`} {
		if !strings.Contains(body, want) {
			t.Errorf("response body missing state-aware overlay status %q: %s", want, body)
		}
	}
}

func TestHealthFeatureStatusStyle(t *testing.T) {
	tests := []struct {
		status string
		class  string
		icon   string
	}{
		{status: "healthy", class: "status-ok", icon: "✅"},
		{status: "starting", class: "status-warning", icon: "⚠️"},
		{status: "unavailable", class: "status-error", icon: "❌"},
		{status: "disabled", class: "", icon: "—"},
	}
	for _, test := range tests {
		class, icon := healthFeatureStatusStyle(test.status)
		if class != test.class || icon != test.icon {
			t.Errorf("healthFeatureStatusStyle(%q) = (%q, %q), want (%q, %q)", test.status, class, icon, test.class, test.icon)
		}
	}
}

func TestHealthzHandlerHTMLAutoRefreshUsesLocalizedTemplate(t *testing.T) {
	h := newTestHandler()
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set("Accept-Language", "zh")
	response := httptest.NewRecorder()
	h.HealthzHandler(response, request)
	body := response.Body.String()
	if !strings.Contains(body, `data-auto-refresh-template="{seconds}秒后自动刷新"`) || !strings.Contains(body, `<span id="countdown">30</span>`) || !strings.Contains(body, `data-pause-label="暂停刷新" data-resume-label="恢复刷新"`) {
		t.Fatalf("health auto-refresh sentence does not follow the Chinese locale template: %s", body)
	}
	fallback := httptest.NewRecorder()
	writeHealthHTMLFallback(fallback, request, h.buildHealthResponse(), http.StatusOK)
	if !strings.Contains(fallback.Body.String(), `data-auto-refresh-template="{seconds}秒后自动刷新"`) || !strings.Contains(fallback.Body.String(), `<span id="countdown">30</span>`) || !strings.Contains(fallback.Body.String(), `data-pause-label="暂停刷新" data-resume-label="恢复刷新"`) {
		t.Fatalf("fallback health auto-refresh sentence does not follow the Chinese locale template: %s", fallback.Body.String())
	}
}

func TestHealthzHandler_PlainText(t *testing.T) {
	h := newTestHandler()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("Accept", "text/plain")
	w := httptest.NewRecorder()

	h.HealthzHandler(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
	}
	ct := res.Header.Get("Content-Type")
	if ct != "text/plain" {
		t.Errorf("Content-Type = %q, want %q", ct, "text/plain")
	}
	body := w.Body.String()
	if !strings.Contains(body, "Healthy") {
		t.Errorf("body missing human-readable healthy status: %q", body)
	}
	if !strings.Contains(body, "1.2.3") {
		t.Errorf("body missing human-readable version: %q", body)
	}
	databaseStart := strings.Index(body, "Database:")
	checkedStart := strings.Index(body, "Last checked:")
	featuresStart := strings.Index(body, "\nFeatures\n")
	if databaseStart < 0 || checkedStart <= databaseStart || featuresStart <= checkedStart {
		t.Fatalf("frontend health summary fields are out of order: %q", body)
	}
	lineEnd := strings.IndexByte(body[databaseStart:], '\n')
	if lineEnd < 0 || !strings.Contains(body[databaseStart:databaseStart+lineEnd], "SQLite (Local)") {
		t.Errorf("database summary is not human-readable: %q", body)
	}
}

func TestFrontendHealthTextLocalizesModeAndDatabaseLocality(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.Header.Set("Accept-Language", "es")
	health := model.HealthResponse{
		Project:    model.ProjectInfo{Name: "IPGaze"},
		Status:     statusHealthy,
		Mode:       "development",
		DBType:     "sqlite",
		DBLocality: "remote",
	}
	response := httptest.NewRecorder()
	writeFrontendHealthText(request, response, health, http.StatusOK)
	body := response.Body.String()
	if !strings.Contains(body, "Desarrollo") || !strings.Contains(body, "SQLite (Remoto)") {
		t.Fatalf("frontend health text did not localize mode and database locality: %s", body)
	}
}

func TestFrontendHealthTextFormatsFallbackFeaturesForPeople(t *testing.T) {
	health := model.HealthResponse{
		Project: model.ProjectInfo{Name: "IPGaze"}, Status: statusHealthy,
		Features: model.FeaturesInfo{
			GeoIP: "active", Cache: model.CacheInfo{Fallback: true},
			Database: &model.DatabaseInfo{Fallback: false},
		},
		Checks: model.ChecksInfo{Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok"},
	}
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	response := httptest.NewRecorder()
	writeFrontendHealthText(request, response, health, http.StatusOK)
	body := response.Body.String()
	for _, want := range []string{"Cache fallback: Enabled", "Database fallback: Disabled"} {
		if !strings.Contains(body, want) {
			t.Errorf("frontend health text missing human-readable feature %q: %s", want, body)
		}
	}
	if strings.Contains(body, "features.database.fallback:") || strings.Contains(body, "features.cache.fallback:") {
		t.Errorf("frontend health text contains API dot notation: %s", body)
	}
}

func TestHealthTextLabelPaddingUsesDisplayWidth(t *testing.T) {
	labels := []string{"ステータス:", "Go バージョン:", "最終確認："}
	width := 10
	for _, label := range labels {
		if labelWidth := runewidth.StringWidth(label); labelWidth > width {
			width = labelWidth
		}
	}
	var renderedWidths []int
	for _, label := range labels {
		rendered := label + strings.Repeat(" ", healthTextLabelPadding(label, width))
		renderedWidths = append(renderedWidths, runewidth.StringWidth(rendered))
	}
	for _, renderedWidth := range renderedWidths[1:] {
		if renderedWidth != renderedWidths[0] {
			t.Fatalf("Japanese health labels are not aligned by display width: %v", renderedWidths)
		}
	}
}

func TestHealthzHandler_PlainTextWithTor(t *testing.T) {
	h := newTestHandler()
	h.TorStatus = &stubTorStatus{available: true, running: true, status: "healthy"}
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("Accept", "text/plain")
	w := httptest.NewRecorder()

	h.HealthzHandler(w, req)

	body := w.Body.String()
	if !strings.Contains(body, "Tor:                   ok") {
		t.Errorf("body missing human-readable Tor check: %q", body)
	}
}

// TestHealthzHandler_FrontendNegotiation covers the AI.md PART 14 frontend
// ladder that PART 13 defers to for /server/healthz: HTML is the default,
// plain text is reserved for Accept: text/plain, a .txt path, and
// non-interactive HTTP tools, and our own CLI always gets JSON like every
// other frontend route.
func TestHealthzHandler_FrontendNegotiation(t *testing.T) {
	tests := []struct {
		name      string
		path      string
		accept    string
		userAgent string
		wantType  string
	}{
		{"empty accept and browser UA", "/healthz", "", "Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0", "text/html"},
		{"accept text/html", "/healthz", "text/html", "", "text/html"},
		{"accept wildcard from browser", "/healthz", "*/*", "Mozilla/5.0 (Macintosh) Safari/605.1", "text/html"},
		{"text browser gets HTML", "/healthz", "", "Lynx/2.9.0", "text/html"},
		{"accept text/plain", "/healthz", "text/plain", "", "text/plain"},
		{"txt path", "/healthz.txt", "", "Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0", "text/plain"},
		{"our cli", "/healthz", "", "ipgaze-cli/1.0", "application/json"},
		{"curl", "/healthz", "", "curl/8.5.0", "text/plain"},
		{"empty UA defaults to HTML", "/healthz", "", "", "text/html"},
		{"unsupported Accept with curl uses text fallback", "/healthz", "application/jsonp", "curl/8.5.0", "text/plain"},
		{"zero quality JSON with browser defaults to HTML", "/healthz", "application/json;q=0", "Mozilla/5.0", "text/html"},
		{"accept json", "/healthz", "application/json", "", "application/json"},
		{"explicit html beats CLI detection", "/healthz", "text/html", "ipgaze-cli/1.0", "text/html"},
		{"explicit text beats CLI detection", "/healthz", "text/plain", "ipgaze-cli/1.0", "text/plain"},
		{"explicit JSON beats curl detection", "/healthz", "application/json", "curl/8.5.0", "application/json"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newTestHandler()
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			if tt.accept != "" {
				req.Header.Set("Accept", tt.accept)
			}
			req.Header.Set("User-Agent", tt.userAgent)
			w := httptest.NewRecorder()

			h.HealthzHandler(w, req)

			res := w.Result()
			if res.StatusCode != http.StatusOK {
				t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
			}
			if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, tt.wantType) {
				t.Errorf("Content-Type = %q, want prefix %q", ct, tt.wantType)
			}
		})
	}
}

func TestHealthzFrontendAndAPIJSONShareRefreshSnapshot(t *testing.T) {
	h := newTestHandler()
	var samples int64
	h.Stats = func() (int64, int64, int) {
		samples++
		return samples, samples, int(samples)
	}
	requests := []struct {
		path    string
		handler http.HandlerFunc
	}{
		{path: "/server/healthz", handler: h.HealthzHandler},
		{path: "/api/v1/server/healthz", handler: h.APIV1HealthzHandler},
	}
	responses := make([]map[string]any, 0, len(requests))
	for _, request := range requests {
		req := httptest.NewRequest(http.MethodGet, request.path, nil)
		req.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		request.handler(response, req)
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", request.path, response.Code)
		}
		var body map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode GET %s: %v", request.path, err)
		}
		responses = append(responses, body)
	}
	firstStats := responses[0]["stats"].(map[string]any)
	secondStats := responses[1]["stats"].(map[string]any)
	if samples != 1 {
		t.Fatalf("stats snapshot sampled %d times, want once", samples)
	}
	if firstStats["active_connections"] != secondStats["active_connections"] {
		t.Fatalf("active_connections changed within one snapshot window: first=%v second=%v", firstStats["active_connections"], secondStats["active_connections"])
	}
	first, err := json.Marshal(responses[0])
	if err != nil {
		t.Fatal(err)
	}
	second, err := json.Marshal(responses[1])
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatalf("frontend and API health snapshots differ:\nfrontend: %s\nAPI: %s", first, second)
	}
}

// TestHealthzHandler_TextIncludesI2P verifies the human-readable frontend
// text format renders I2P as one feature line (AI.md PART 13).
func TestHealthzHandler_TextIncludesI2P(t *testing.T) {
	h := newTestHandler()
	h.I2PExpose = true
	h.I2PStatus = &stubI2PStatus{available: true, running: true, status: "healthy", hostname: "abc.b32.i2p", provider: "i2pd"}
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("Accept", "text/plain")
	w := httptest.NewRecorder()

	h.HealthzHandler(w, req)

	body := w.Body.String()
	for _, want := range []string{
		"I2P: Healthy - abc.b32.i2p (i2pd)",
		"I2P:",
		"ok",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q:\n%s", want, body)
		}
	}
}

// TestHealthzHandler_TextI2PDisabled verifies disabled I2P is one readable
// feature line and has no component check.
func TestHealthzHandler_TextI2PDisabled(t *testing.T) {
	h := newTestHandler()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("Accept", "text/plain")
	w := httptest.NewRecorder()

	h.HealthzHandler(w, req)

	body := w.Body.String()
	if !strings.Contains(body, "I2P: Disabled") {
		t.Errorf("body must show disabled I2P in one feature line:\n%s", body)
	}
	checksText := strings.SplitN(body, "Component Status\n", 2)
	if len(checksText) != 2 || strings.Contains(checksText[1], "I2P") {
		t.Errorf("checks.i2p must be omitted when I2P is disabled:\n%s", body)
	}
}

func TestHealthzFrontendFormatting(t *testing.T) {
	if got := commonformat.Duration(healthUptimeDuration("2d 5h 30m"), "en"); got != "2 days 5 hours" {
		t.Errorf("Duration() = %q, want %q", got, "2 days 5 hours")
	}
	if got := commonformat.Duration(healthUptimeDuration("45m"), "en"); got != "45 minutes" {
		t.Errorf("Duration() = %q, want %q", got, "45 minutes")
	}
	if got := commonformat.Duration(healthUptimeDuration("45s"), "en"); got != "45 seconds" {
		t.Errorf("Duration() = %q, want %q", got, "45 seconds")
	}
	if got := commonformat.Count(1234567, "en"); got != "1,234,567" {
		t.Errorf("Count() = %q, want %q", got, "1,234,567")
	}
	page := healthzPageData(PageData{Lang: "es"}, model.HealthResponse{
		Status: statusRestartRequired,
		Uptime: "2d 5h 30m",
		Build:  model.BuildInfo{Date: "2024-01-10T10:00:00Z"},
		Stats:  model.StatsInfo{RequestsTotal: 1234567},
	}, nil)
	if page.StatusClass != "status-warning" || page.StatusIcon != "🔄" || page.StatusMessageKey != "healthz.restart_required" {
		t.Errorf("restart-required display = (%q, %q, %q)", page.StatusClass, page.StatusIcon, page.StatusMessageKey)
	}
	if page.UptimeText != "2 días 5 horas" || page.BuildDateText != "10/01/2024 05:00:00 EST" || page.RequestsTotalText != "1.234.567" {
		t.Errorf("human-readable health fields = (%q, %q, %q)", page.UptimeText, page.BuildDateText, page.RequestsTotalText)
	}
}

// TestHealthzHandler_HTMLIncludesI2P verifies the inline HTML fallback renders
// the I2P feature with a copyable address, not machine-only field names.
func TestHealthzHandler_HTMLIncludesI2P(t *testing.T) {
	h := newTestHandler()
	h.I2PExpose = true
	h.I2PStatus = &stubI2PStatus{available: true, running: true, status: "healthy", hostname: "abc.b32.i2p", provider: "sam"}
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()

	h.HealthzHandler(w, req)

	body := w.Body.String()
	for _, want := range []string{
		`I2P: <span class="status status-ok">✅ Healthy</span>`,
		`class="i2p-address">abc.b32.i2p</code>`,
		`data-copy="abc.b32.i2p"`,
		"sam",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("HTML body missing %q", want)
		}
	}
}

// TestHealthStatusCodes verifies the AI.md PART 13 status/HTTP-code table on
// every health route and every format: unhealthy, maintenance, and
// shutting_down all answer 503 while the body still renders normally.
func TestHealthStatusCodes(t *testing.T) {
	// failing reports the handler shape that produces the given status.
	failing := map[string]func(h *HealthHandler){
		"unhealthy": func(h *HealthHandler) {
			h.Scheduler = nil
			h.DiskRequired = true
			h.DiskPath = "/data"
			h.DiskUsage = func(string) (uint64, int, error) { return 0, 99, nil }
		},
		"maintenance": func(h *HealthHandler) {
			h.MaintenanceActive = func() bool { return true }
		},
		"shutting_down": func(h *HealthHandler) {
			h.MarkShuttingDown()
		},
	}

	formats := []struct {
		name   string
		path   string
		accept string
		api    bool
	}{
		{"frontend json", "/healthz", "application/json", false},
		{"frontend html", "/healthz", "text/html", false},
		{"frontend text", "/healthz", "text/plain", false},
		{"api json", "/api/v1/server/healthz", "application/json", true},
		{"api text", "/api/v1/server/healthz.txt", "", true},
	}

	for status, apply := range failing {
		for _, f := range formats {
			t.Run(status+"/"+f.name, func(t *testing.T) {
				h := newTestHandler()
				apply(h)
				h.RefreshCoreChecks()
				req := httptest.NewRequest(http.MethodGet, f.path, nil)
				if f.accept != "" {
					req.Header.Set("Accept", f.accept)
				}
				w := httptest.NewRecorder()

				if f.api {
					h.APIV1HealthzHandler(w, req)
				} else {
					h.HealthzHandler(w, req)
				}

				res := w.Result()
				if res.StatusCode != http.StatusServiceUnavailable {
					t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusServiceUnavailable)
				}
				body := w.Body.String()
				if f.api || f.accept == "application/json" || f.accept == "text/html" {
					if !strings.Contains(body, status) {
						t.Errorf("body does not report status %q:\n%s", status, body)
					}
				} else if !strings.Contains(body, "Status:") {
					t.Errorf("human-readable body has no status line:\n%s", body)
				}
			})
		}
	}
}

// TestHealthStatusCodes_OK verifies the 200 half of the PART 13 table.
func TestHealthStatusCodes_OK(t *testing.T) {
	tests := []struct {
		name  string
		apply func(h *HealthHandler)
		want  string
	}{
		{"healthy", func(*HealthHandler) {}, "healthy"},
		{"degraded", func(h *HealthHandler) {
			h.TorStatus = &stubTorStatus{available: true, running: false, status: "error"}
		}, "degraded"},
		{"restart_required", func(h *HealthHandler) {
			h.PendingRestart = func() (bool, []string) { return true, []string{"port"} }
		}, "restart_required"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newTestHandler()
			tt.apply(h)
			req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
			req.Header.Set("Accept", "application/json")
			w := httptest.NewRecorder()

			h.HealthzHandler(w, req)

			if w.Result().StatusCode != http.StatusOK {
				t.Errorf("StatusCode = %d, want %d", w.Result().StatusCode, http.StatusOK)
			}
			var body model.HealthResponse
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatalf("failed to decode JSON: %v", err)
			}
			if body.Status != tt.want {
				t.Errorf("status = %q, want %q", body.Status, tt.want)
			}
		})
	}
}

// TestAPIV1HealthzHandler_JSONDefault verifies the /api/{api_version}/server/healthz
// content-negotiation JSON default per AI.md PART 14 priority order: browsers,
// our CLI, and Accept: application/json all receive JSON. Only
// .txt, Accept: text/plain, or a recognized non-interactive HTTP tool get plain text —
// covered by TestAPIV1HealthzHandler_TextNegotiation.
// The body is BARE, not enveloped: AI.md PART 13 exempts health from the PART 14
// {"ok":...,"data":...} wrapper on every health route in every state.
func TestAPIV1HealthzHandler_JSONDefault(t *testing.T) {
	h := newTestHandler()

	tests := []struct {
		name      string
		accept    string
		userAgent string
	}{
		{"text/html", "text/html", ""},
		{"application/json", "application/json", ""},
		{"explicit JSON beats curl detection", "application/json", "curl/8.5.0"},
		{"browser UA", "", "Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0"},
		{"empty User-Agent", "", ""},
		{"our client UA gets JSON", "", "ipgaze-cli/1.0"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
			if tt.accept != "" {
				req.Header.Set("Accept", tt.accept)
			}
			if tt.userAgent != "" {
				req.Header.Set("User-Agent", tt.userAgent)
			}
			w := httptest.NewRecorder()

			h.APIV1HealthzHandler(w, req)

			res := w.Result()
			if res.StatusCode != http.StatusOK {
				t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
			}
			ct := res.Header.Get("Content-Type")
			if ct != "application/json" {
				t.Errorf("Content-Type = %q, want %q", ct, "application/json")
			}

			raw := w.Body.Bytes()
			// Envelope exception (AI.md PART 13): no "ok"/"data" wrapper.
			var envelopeProbe map[string]json.RawMessage
			if err := json.Unmarshal(raw, &envelopeProbe); err != nil {
				t.Fatalf("failed to decode JSON: %v", err)
			}
			if _, wrapped := envelopeProbe["data"]; wrapped {
				t.Errorf("health body is enveloped, want bare: %s", raw)
			}
			if _, wrapped := envelopeProbe["ok"]; wrapped {
				t.Errorf("health body carries an \"ok\" key, want bare: %s", raw)
			}

			var body model.HealthResponse
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Fatalf("failed to decode health body: %v", err)
			}
			if body.Status != "healthy" {
				t.Errorf("status = %q, want %q", body.Status, "healthy")
			}
			if body.Version != "1.2.3" {
				t.Errorf("version = %q, want %q", body.Version, "1.2.3")
			}
		})
	}
}

func TestUnversionedAPIHealthzNegotiation(t *testing.T) {
	h := newTestHandler()
	req := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	req.Header.Set("Accept", "text/plain")
	req.Header.Set("User-Agent", "curl/8.5.0")
	w := httptest.NewRecorder()

	h.APIV1HealthzHandler(w, req)

	if got := w.Result().Header.Get("Content-Type"); !strings.HasPrefix(got, textMediaType) {
		t.Errorf("unversioned health alias content type = %q, want text/plain", got)
	}
	if !strings.Contains(w.Body.String(), "status: healthy") {
		t.Errorf("unversioned health alias text missing status: %s", w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "curl/8.5.0")
	w = httptest.NewRecorder()
	h.APIV1HealthzHandler(w, req)
	if got := w.Result().Header.Get("Content-Type"); !strings.HasPrefix(got, jsonMediaType) {
		t.Errorf("explicit JSON alias content type = %q, want application/json", got)
	}
	var body model.HealthResponse
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Status != statusHealthy {
		t.Errorf("explicit JSON alias body status = %q, error = %v", body.Status, err)
	}
}

// TestAPIV1HealthzHandler_TextNegotiation verifies the plain-text triggers on the
// API healthz route per the AI.md PART 14 priority order: .txt extension, an
// Accept: text/plain header, or a detected non-interactive HTTP tool — the full
// isHttpTool() list (curl/wget/httpie/libcurl/python-requests/go-http-client/
// axios/node-fetch). An empty User-Agent follows the default JSON behavior.
func TestAPIV1HealthzHandler_TextNegotiation(t *testing.T) {
	h := newTestHandler()

	tests := []struct {
		name      string
		path      string
		accept    string
		userAgent string
	}{
		{".txt extension", "/api/v1/server/healthz.txt", "", ""},
		{".txt overrides JSON Accept", "/api/v1/server/healthz.txt", "application/json", "curl/8.5.0"},
		{"accept text/plain", "/api/v1/server/healthz", "text/plain", ""},
		{"wildcard Accept is unsupported and curl gets text", "/api/v1/server/healthz", "*/*", "curl/8.5.0"},
		{"curl user-agent", "/api/v1/server/healthz", "", "curl/8.5.0"},
		{"wget user-agent", "/api/v1/server/healthz", "", "Wget/1.21.4"},
		{"httpie user-agent", "/api/v1/server/healthz", "", "HTTPie/3.2.2"},
		{"libcurl user-agent", "/api/v1/server/healthz", "", "libcurl/8.5.0"},
		{"python-requests user-agent", "/api/v1/server/healthz", "", "python-requests/2.31.0"},
		{"go-http-client user-agent", "/api/v1/server/healthz", "", "Go-http-client/1.1"},
		{"axios user-agent", "/api/v1/server/healthz", "", "axios/1.6.0"},
		{"node-fetch user-agent", "/api/v1/server/healthz", "", "node-fetch/3.3.0"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			if tt.accept != "" {
				req.Header.Set("Accept", tt.accept)
			}
			if tt.userAgent != "" {
				req.Header.Set("User-Agent", tt.userAgent)
			}
			w := httptest.NewRecorder()

			h.APIV1HealthzHandler(w, req)

			res := w.Result()
			if res.StatusCode != http.StatusOK {
				t.Errorf("StatusCode = %d, want %d", res.StatusCode, http.StatusOK)
			}
			ct := res.Header.Get("Content-Type")
			if ct != textMediaType {
				t.Errorf("Content-Type = %q, want %q", ct, textMediaType)
			}
			body := w.Body.String()
			if !strings.Contains(body, "status: healthy") {
				t.Errorf("text body missing %q, got:\n%s", "status: healthy", body)
			}
			fields := []string{"build.date:", "uptime:", "mode:", "db_type:", "db_locality:", "timestamp:", "features.tor:"}
			previous := -1
			for _, field := range fields {
				position := strings.Index(body, field)
				if position <= previous {
					t.Errorf("API text field %q is missing or out of order:\n%s", field, body)
				}
				previous = position
			}
		})
	}
}

// min returns the smaller of a and b (for safe string slicing in error messages).
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
