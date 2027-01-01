// Package handler contains HTTP handlers organized by domain
// Per AI.md: handler/ for HTTP request handlers, route handlers, request/response logic
package handler

import (
	"bytes"
	"context"
	"fmt"
	htmltemplate "html/template"
	"log"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	commonformat "github.com/apimgr/ipgaze/src/common/format"
	"github.com/apimgr/ipgaze/src/common/httputil"
	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/privacysignal"
	"github.com/apimgr/ipgaze/src/common/publicjson"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/config"
	dbstore "github.com/apimgr/ipgaze/src/db"
	"github.com/apimgr/ipgaze/src/scheduler"
	"github.com/apimgr/ipgaze/src/server/model"
	"github.com/mattn/go-runewidth"
)

const (
	jsonMediaType = "application/json"
	textMediaType = "text/plain"
)

// Health status values per AI.md PART 13 ("Health Status Values & HTTP Codes").
const (
	statusHealthy         = "healthy"
	statusDegraded        = "degraded"
	statusRestartRequired = "restart_required"
	statusUnhealthy       = "unhealthy"
	statusMaintenance     = "maintenance"
	statusShuttingDown    = "shutting_down"
)

// i2pProviderNone is the AI.md PART 13 value for features.i2p.provider when
// no eepsite backend is active.
const i2pProviderNone = "none"

// healthStatusCode maps a health status value to its HTTP status code per the
// AI.md PART 13 table. Applies to every health route and every format.
func healthStatusCode(status string) int {
	switch status {
	case statusUnhealthy, statusMaintenance, statusShuttingDown:
		return http.StatusServiceUnavailable
	default:
		return http.StatusOK
	}
}

// TorStatusProvider is satisfied by tor.Manager or any test stub.
// It allows the health handler to query Tor status without importing the tor package.
type TorStatusProvider interface {
	IsAvailable() bool
	IsRunning() bool
	Status() string
	GetHostname() string
}

// I2PStatusProvider is satisfied by i2p.I2PManager or any test stub.
// It allows the health handler to query I2P status without importing the i2p package.
type I2PStatusProvider interface {
	IsAvailable() bool
	IsRunning() bool
	Status() string
	GetHostname() string
}

// I2PProviderNamer is optionally implemented by an I2PStatusProvider that can
// name its active backend ("i2pd", "sam", or "none") for features.i2p.provider
// (AI.md PART 13). A provider that does not implement it reports "none".
type I2PProviderNamer interface {
	ProviderName() string
}

// HealthzPageData combines base page data with the health response for healthz.tmpl.
type HealthzPageData struct {
	PageData
	AssetStamp            string
	CurrentURL            string
	Health                model.HealthResponse
	RestartReasons        []string
	DegradedReasons       []string
	MaintenanceDisplay    HealthzMaintenanceDisplay
	DatasetChecks         []HealthCheckPageRow
	CoreChecks            []HealthCheckPageRow
	StatusClass           string
	StatusIcon            string
	StatusMessageKey      string
	ModeText              string
	ModeClass             string
	DatabaseSummaryText   string
	TorStatusText         string
	TorStatusClass        string
	TorStatusIcon         string
	I2PStatusText         string
	I2PStatusClass        string
	I2PStatusIcon         string
	UptimeText            string
	BuildDateText         string
	TimestampText         string
	RequestsTotalText     string
	Requests24hText       string
	ActiveConnectionsText string
}

type HealthCheckPageRow struct {
	Label  string
	Status string
	Class  string
}

type HealthzMaintenanceDisplay struct {
	MessageText     string
	ReasonText      string
	SinceText       string
	AttemptsText    string
	LastAttemptText string
	NextAttemptText string
}

// HealthHandler handles health check routes
type HealthHandler struct {
	healthSnapshotRefreshMu sync.Mutex
	healthSnapshotMu        sync.RWMutex
	healthSnapshot          model.HealthResponse
	healthReady             bool
	Version                 string
	CommitID                string
	BuildDate               string
	DBType                  string
	DBLocality              string
	Mode                    string
	StartTime               time.Time
	// Project branding
	ProjectName            string
	ProjectTagline         config.LocalizedText
	ProjectDescription     config.LocalizedText
	ProjectDefaultLanguage string
	// TorStatus is optional; nil means Tor not configured or binary not found.
	TorStatus TorStatusProvider
	TorExpose bool
	// I2PStatus is optional; nil means I2P not enabled (opt-in, AI.md PART 31.2).
	I2PStatus I2PStatusProvider
	I2PExpose bool
	// PendingRestart returns (pending, restartSettings) from the ConfigManager.
	// May be nil (treated as no pending restart).
	PendingRestart func() (bool, []string)
	// DegradedReasons reports credential problems that are not component checks.
	DegradedReasons func() []string
	// DB is the live database connection, pinged for checks.database.
	// Nil is treated as a missing (required) subsystem -> "error" (AI.md PART 10).
	DB         *dbstore.Store
	DBRequired bool
	// CachePing verifies the configured cache backend (AI.md PART 9).
	// Nil means no cache backend was wired -> reported "ok" (nothing to probe).
	CachePing     func(ctx context.Context) error
	CacheFallback func() bool
	// Scheduler exposes Status() for checks.scheduler (AI.md PART 18).
	// Nil is treated as the scheduler not running -> "error".
	Scheduler         SchedulerStatusProvider
	SchedulerRequired bool
	// DiskPath is the filesystem path checked by DiskUsage (typically data_dir).
	DiskPath string
	// DiskUsage returns free bytes and used-percent for DiskPath. Wired from
	// main.go using the existing diskFreeAndUsedPercent platform helper
	// (src/disk_space_unix.go / src/disk_space_other.go). Nil -> "ok" (can't probe).
	DiskUsage    func(path string) (freeBytes uint64, usedPercent int, err error)
	DiskRequired bool
	// Stats returns the lifetime request total, requests in the last 24h, and
	// current in-flight request count for the stats block (AI.md PART 13).
	Stats func() (total int64, last24h int64, active int)
	// Render renders a named page template. When set, HealthzHandler uses it for
	// text/html responses instead of the inline fallback HTML.
	Render func(w http.ResponseWriter, r *http.Request, page string, data interface{}) error
	// PageDataFunc builds base PageData for the current request (shared across handlers).
	// When set, HealthzHandler embeds the result in HealthzPageData.
	PageDataFunc func(r *http.Request) PageData
	// MaintenanceActive reports whether maintenance mode is currently active
	// (AI.md PART 13: status "maintenance", HTTP 503). Nil means never active.
	MaintenanceActive func() bool
	// MaintenanceInfo reports retry timing only while maintenance is active.
	MaintenanceInfo func() *model.MaintenanceInfo

	healthChecksMu  sync.RWMutex
	healthChecks    []registeredHealthCheck
	coreChecksMu    sync.RWMutex
	coreRefreshMu   sync.Mutex
	coreChecks      model.ChecksInfo
	coreChecksReady bool

	// shuttingDown is raised by MarkShuttingDown once graceful shutdown starts
	// (AI.md PART 13: status "shutting_down", HTTP 503).
	shuttingDown atomic.Bool
}

type registeredHealthCheck struct {
	key      string
	critical bool
	check    func() string
	status   string
}

// RegisterHealthCheck adds a cached data/dependency check in registration order.
// The checker runs once immediately; periodic refreshes run from the scheduler.
func (h *HealthHandler) RegisterHealthCheck(key string, critical bool, check func() string) {
	if h == nil || !validHealthCheckKey(key) || check == nil {
		return
	}
	status := normalizeHealthCheckStatus(check())
	h.healthChecksMu.Lock()
	defer h.healthChecksMu.Unlock()
	for i := range h.healthChecks {
		if h.healthChecks[i].key == key {
			h.healthChecks[i].critical, h.healthChecks[i].check, h.healthChecks[i].status = critical, check, status
			return
		}
	}
	h.healthChecks = append(h.healthChecks, registeredHealthCheck{key: key, critical: critical, check: check, status: status})
}

// UnregisterHealthCheck removes a previously registered dataset check.
func (h *HealthHandler) UnregisterHealthCheck(key string) {
	if h == nil || !validHealthCheckKey(key) {
		return
	}
	h.healthChecksMu.Lock()
	for i := range h.healthChecks {
		if h.healthChecks[i].key == key {
			h.healthChecks = append(h.healthChecks[:i], h.healthChecks[i+1:]...)
			h.healthChecksMu.Unlock()
			h.refreshHealthSnapshot()
			return
		}
	}
	h.healthChecksMu.Unlock()
}

func validHealthCheckKey(key string) bool {
	if key == "" || strings.Contains(key, "__") || strings.HasPrefix(key, "_") || strings.HasSuffix(key, "_") {
		return false
	}
	if key == "database" || key == "cache" || key == "disk" || key == "scheduler" || key == "tor" || key == "i2p" {
		return false
	}
	separator := false
	for _, char := range key {
		if char == '_' {
			separator = true
			continue
		}
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') {
			return false
		}
	}
	return separator && key[0] >= 'a' && key[0] <= 'z'
}

// RefreshHealthChecks refreshes registered values outside health request handling.
func (h *HealthHandler) RefreshHealthChecks() {
	if h == nil {
		return
	}
	h.healthChecksMu.Lock()
	for i := range h.healthChecks {
		h.healthChecks[i].status = normalizeHealthCheckStatus(h.healthChecks[i].check())
	}
	h.healthChecksMu.Unlock()
	h.refreshHealthSnapshot()
}

func normalizeHealthCheckStatus(status string) string {
	switch status {
	case "ok", "degraded", "error":
		return status
	default:
		return "error"
	}
}

func (h *HealthHandler) datasetChecks() []model.DatasetCheck {
	h.healthChecksMu.RLock()
	defer h.healthChecksMu.RUnlock()
	checks := make([]model.DatasetCheck, 0, len(h.healthChecks))
	for _, check := range h.healthChecks {
		checks = append(checks, model.DatasetCheck{Key: check.key, Status: check.status, Critical: check.critical})
	}
	return checks
}

// MarkShuttingDown records that graceful shutdown has begun, so every health
// route reports "shutting_down" with HTTP 503 while connections drain
// (AI.md PART 13). Safe to call from a signal handler goroutine.
func (h *HealthHandler) MarkShuttingDown() {
	h.shuttingDown.Store(true)
	h.refreshHealthSnapshot()
}

// isShuttingDown reports whether MarkShuttingDown has been called.
func (h *HealthHandler) isShuttingDown() bool {
	return h.shuttingDown.Load()
}

// SchedulerStatusProvider is satisfied by *scheduler.Scheduler or any test stub.
// It lets the health handler confirm the scheduler is running without depending
// on scheduler internals beyond the already-required Status() method (PART 18).
type SchedulerStatusProvider interface {
	Status() map[string]scheduler.TaskState
}

type SchedulerHeartbeatProvider interface {
	IsRunning() bool
	LastHeartbeat() time.Time
	HeartbeatMaxAge() time.Duration
}

// NewHealthHandler creates a new HealthHandler
func NewHealthHandler(version, commitID, buildDate, mode string, startTime time.Time) *HealthHandler {
	if version == "" {
		version = "devel"
	}
	if mode == "" {
		mode = "production"
	}
	return &HealthHandler{
		Version:    version,
		CommitID:   commitID,
		BuildDate:  buildDate,
		DBType:     "sqlite",
		DBLocality: "local",
		Mode:       mode,
		StartTime:  startTime,
	}
}

// formatUptime formats duration as human-readable string
func formatUptime(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	minutes := int(d.Minutes()) % 60

	if days > 0 {
		parts := []string{fmt.Sprintf("%dd", days)}
		if hours > 0 {
			parts = append(parts, fmt.Sprintf("%dh", hours))
		}
		if minutes > 0 {
			parts = append(parts, fmt.Sprintf("%dm", minutes))
		}
		return strings.Join(parts, " ")
	}
	if hours > 0 {
		if minutes == 0 {
			return fmt.Sprintf("%dh", hours)
		}
		return fmt.Sprintf("%dh %dm", hours, minutes)
	}
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if minutes == 0 {
		return "0s"
	}
	return fmt.Sprintf("%dm", minutes)
}

// healthCheckTimeout bounds each subsystem probe so a stuck backend never
// hangs the /server/healthz response.
const healthCheckTimeout = 2 * time.Second

const diskFreeErrorBytes = 64 * 1024 * 1024

// checkDatabase queries the live read and write handles and returns "ok" or "error"
// per AI.md PART 10/13. A nil DB (not wired, e.g. in a lightweight test
// handler) is not applicable and reports "ok".
func (h *HealthHandler) checkDatabase() string {
	return h.checkDatabaseContext(context.Background())
}

func (h *HealthHandler) checkDatabaseContext(parent context.Context) string {
	if h.DB == nil {
		if !h.DBRequired {
			return "ok"
		}
		return "error"
	}
	if h.DB.DatabaseFallback() {
		return "degraded"
	}
	ctx, cancel := context.WithTimeout(parent, healthCheckTimeout)
	defer cancel()
	if err := h.DB.ProbeContext(ctx); err != nil {
		if h.DB.DatabaseFallback() {
			return "degraded"
		}
		return "error"
	}
	return "ok"
}

// checkCache pings the configured cache backend (Valkey/Redis) per
// AI.md PART 9/13. When no cache backend is wired (CachePing is nil) the
// subsystem is not applicable and reports "ok".
func (h *HealthHandler) checkCache() string {
	return h.checkCacheContext(context.Background())
}

func (h *HealthHandler) checkCacheContext(parent context.Context) string {
	if h.CachePing == nil {
		return "ok"
	}
	ctx, cancel := context.WithTimeout(parent, time.Second)
	defer cancel()
	if err := h.CachePing(ctx); err != nil {
		return "error"
	}
	return "ok"
}

// checkScheduler confirms the scheduler (AI.md PART 18) is wired and
// responsive. A nil Scheduler (not wired, e.g. in a lightweight test
// handler) is not applicable and reports "ok".
func (h *HealthHandler) checkScheduler() string {
	if h.Scheduler == nil {
		if h.SchedulerRequired {
			return "error"
		}
		return "ok"
	}
	heartbeat, ok := h.Scheduler.(SchedulerHeartbeatProvider)
	if !ok || !heartbeat.IsRunning() {
		return "error"
	}
	lastHeartbeat := heartbeat.LastHeartbeat()
	maxAge := heartbeat.HeartbeatMaxAge()
	if lastHeartbeat.IsZero() || maxAge <= 0 || time.Since(lastHeartbeat) > maxAge {
		return "error"
	}
	return "ok"
}

// RefreshCoreChecks runs the core probes outside request handling.
// The scheduled health_probe task refreshes this snapshot every 30 seconds.
func (h *HealthHandler) RefreshCoreChecks() {
	h.RefreshCoreChecksContext(context.Background())
}

// RefreshCoreChecksContext refreshes cached core probes within the caller's
// deadline. Individual database and cache probes keep shorter local limits.
func (h *HealthHandler) RefreshCoreChecksContext(ctx context.Context) {
	if h == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	h.coreRefreshMu.Lock()
	defer h.coreRefreshMu.Unlock()
	checks := model.ChecksInfo{
		Database:  h.checkDatabaseContext(ctx),
		Cache:     h.checkCacheContext(ctx),
		Disk:      h.checkDisk(),
		Scheduler: h.checkScheduler(),
	}
	h.coreChecksMu.Lock()
	h.coreChecks = checks
	h.coreChecksReady = true
	h.coreChecksMu.Unlock()
	h.refreshHealthSnapshot()
}

func (h *HealthHandler) coreChecksSnapshot() model.ChecksInfo {
	h.coreChecksMu.RLock()
	checks, ready := h.coreChecks, h.coreChecksReady
	h.coreChecksMu.RUnlock()
	if ready {
		return checks
	}
	checks = model.ChecksInfo{Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok"}
	if h.DBRequired {
		checks.Database = "error"
	}
	if h.CachePing != nil {
		checks.Cache = "error"
	}
	if h.DiskRequired {
		checks.Disk = "error"
	}
	if h.SchedulerRequired {
		checks.Scheduler = "error"
	}
	return checks
}

// checkDisk reports an error when its probe fails or data storage has under
// 64 MiB free, as specified in AI.md PART 13.
func (h *HealthHandler) checkDisk() string {
	if h.DiskUsage == nil || h.DiskPath == "" {
		if !h.DiskRequired {
			return "ok"
		}
		return "error"
	}
	probe, err := os.CreateTemp(h.DiskPath, ".healthz-probe-*")
	if err != nil {
		return "error"
	}
	probePath := probe.Name()
	closeErr := probe.Close()
	removeErr := os.Remove(probePath)
	if closeErr != nil || removeErr != nil {
		return "error"
	}
	freeBytes, _, err := h.DiskUsage(h.DiskPath)
	if err != nil {
		return "error"
	}
	if freeBytes < diskFreeErrorBytes {
		return "error"
	}
	return "ok"
}

// checkTor returns the Tor subsystem status per AI.md PART 31.
// Returns "ok" when Tor is running, "error" when the binary was found but
// the hidden service is not running, and "" (empty) when Tor is unavailable
// so the field is omitted from the response.
func (h *HealthHandler) checkTor() string {
	if h.TorStatus == nil || !h.TorStatus.IsAvailable() {
		return ""
	}
	switch h.TorStatus.Status() {
	case "starting", "healthy":
		return "ok"
	case "disabled":
		return ""
	default:
		return "degraded"
	}
}

// checkI2P returns the I2P subsystem status per AI.md PART 31.2. Returns
// "ok" when the eepsite is running, "error" when enabled but not running,
// and "" (empty) when I2P is disabled/unavailable so the field is omitted.
func (h *HealthHandler) checkI2P() string {
	if h.I2PStatus == nil {
		return ""
	}
	state := h.I2PStatus.Status()
	if state == "disabled" || state == "no_provider" {
		return ""
	}
	if state == "starting" || state == "building" || state == "running" || state == "healthy" {
		return "ok"
	}
	return "degraded"
}

// getOverallStatus derives the overall status string from individual checks
// per AI.md PART 13's enum ("healthy", "unhealthy", "degraded"). A failure of
// a critical subsystem (database, disk, scheduler) yields "unhealthy". Cache
// failure alone is degraded because local rate-limit counters remain available
// (AI.md PART 13). Tor is an OPTIONAL feature (AI.md PART 31: missing or failed
// Tor is WARN, not an error, and the server continues), so a Tor failure only degrades status —
// it must never make the whole server report "unhealthy" and trip container
// restart loops. A low-disk warning with no hard errors also yields "degraded".
func getOverallStatus(checks model.ChecksInfo, degraded bool, cacheFallback ...bool) string {
	if checks.Database == "error" || checks.Disk == "error" || checks.Scheduler == "error" {
		return statusUnhealthy
	}
	if checks.Database == "degraded" {
		degraded = true
	}
	if checks.Cache == "error" {
		degraded = true
	}
	for _, dataset := range checks.Datasets {
		if dataset.Status == "error" && dataset.Critical {
			return statusUnhealthy
		}
		if dataset.Status == "degraded" || dataset.Status == "error" {
			degraded = true
		}
	}
	if degraded || checks.Tor == "error" || checks.I2P == "error" || checks.Tor == "degraded" || checks.I2P == "degraded" {
		return statusDegraded
	}
	return statusHealthy
}

// i2pProvider returns the features.i2p.provider value for the wired I2P
// provider ("i2pd", "sam", or "none" — AI.md PART 13).
func (h *HealthHandler) i2pProvider() string {
	namer, ok := h.I2PStatus.(I2PProviderNamer)
	if !ok {
		return i2pProviderNone
	}
	name := namer.ProviderName()
	if name == "" {
		return i2pProviderNone
	}
	return name
}

// HealthSnapshot returns the same health payload the REST endpoints render, so
// non-REST transports (GraphQL) report identical state instead of computing
// their own. Safe on a nil receiver, which reports an unconfigured server.
func (h *HealthHandler) HealthSnapshot(language ...string) model.HealthResponse {
	if h == nil {
		return model.HealthResponse{Status: statusUnhealthy}
	}
	h.healthSnapshotMu.RLock()
	response, ready := h.healthSnapshot, h.healthReady
	h.healthSnapshotMu.RUnlock()
	if !ready {
		h.refreshHealthSnapshot()
		h.healthSnapshotMu.RLock()
		response = h.healthSnapshot
		h.healthSnapshotMu.RUnlock()
	}
	resolvedLanguage := h.ProjectDefaultLanguage
	if len(language) > 0 && strings.TrimSpace(language[0]) != "" {
		resolvedLanguage = strings.TrimSpace(language[0])
	}
	response.Project.Tagline = h.ProjectTagline.ForLanguageWithFallback(resolvedLanguage, h.ProjectDefaultLanguage)
	response.Project.Description = h.ProjectDescription.ForLanguageWithFallback(resolvedLanguage, h.ProjectDefaultLanguage)
	return response
}

func (h *HealthHandler) refreshHealthSnapshot() {
	if h == nil {
		return
	}
	h.healthSnapshotRefreshMu.Lock()
	defer h.healthSnapshotRefreshMu.Unlock()
	response := h.buildHealthResponse()
	h.healthSnapshotMu.Lock()
	h.healthSnapshot = response
	h.healthReady = true
	h.healthSnapshotMu.Unlock()
}

// buildHealthResponse constructs the full health response per AI.md PART 13.
func (h *HealthHandler) buildHealthResponse() model.HealthResponse {
	torCheck := h.checkTor()
	i2pCheck := h.checkI2P()
	checks := h.coreChecksSnapshot()
	databaseFallback := h.DB != nil && h.DB.DatabaseFallback()
	if databaseFallback {
		checks.Database = "degraded"
	}
	checks.Tor = torCheck
	checks.I2P = i2pCheck
	checks.Datasets = h.datasetChecks()

	torInfo := model.TorInfo{State: "disabled", Status: "disabled"}
	if h.TorStatus != nil && h.TorStatus.IsAvailable() {
		torStatus := "unavailable"
		torState := h.TorStatus.Status()
		switch {
		case torState == "starting":
			torStatus = "starting"
		case torState == "running" || torState == "healthy":
			torState = "running"
			torStatus = "healthy"
		case torState == "building":
			torStatus = "starting"
		case strings.HasPrefix(torState, "error") || torState == "unavailable" || torState == "stopped":
			torState = "error"
		default:
			torState = "starting"
		}
		hostname := ""
		if h.TorExpose {
			hostname = h.TorStatus.GetHostname()
		}
		torInfo = model.TorInfo{
			Enabled:  true,
			Running:  h.TorStatus.IsRunning(),
			State:    torState,
			Status:   torStatus,
			Hostname: hostname,
		}
	}

	i2pInfo := model.I2PInfo{Status: "disabled", State: "disabled", Provider: i2pProviderNone}
	if h.I2PStatus != nil {
		state := h.I2PStatus.Status()
		status := ""
		switch state {
		case "disabled", "no_provider":
			status = "disabled"
		case "starting", "building":
			status = "starting"
		case "running", "healthy":
			status = "healthy"
		case "error":
			status = "unavailable"
		default:
			if state == "" {
				state, status = "disabled", "disabled"
			} else {
				status = "unavailable"
			}
		}
		hostname := ""
		if h.I2PExpose {
			hostname = h.I2PStatus.GetHostname()
		}
		i2pInfo = model.I2PInfo{
			Enabled:  state != "disabled" && state != "no_provider",
			Running:  h.I2PStatus.IsRunning(),
			Status:   status,
			State:    state,
			Hostname: hostname,
			Provider: h.i2pProvider(),
		}
	}

	resp := model.HealthResponse{
		Project: model.ProjectInfo{
			Name:        h.ProjectName,
			Tagline:     h.ProjectTagline.ForLanguageWithFallback(h.ProjectDefaultLanguage, h.ProjectDefaultLanguage),
			Description: h.ProjectDescription.ForLanguageWithFallback(h.ProjectDefaultLanguage, h.ProjectDefaultLanguage),
		},
		Status:    getOverallStatus(checks, databaseFallback, h.CacheFallback != nil && h.CacheFallback()),
		Version:   h.Version,
		GoVersion: runtime.Version(),
		Build: model.BuildInfo{
			Commit: h.CommitID,
			Date:   h.BuildDate,
		},
		DBType:     h.DBType,
		DBLocality: h.DBLocality,
		Uptime:     formatUptime(time.Since(h.StartTime)),
		Mode:       h.Mode,
		Timestamp:  time.Now().UTC().Truncate(time.Second),
		Features: model.FeaturesInfo{
			Tor:   torInfo,
			I2P:   i2pInfo,
			Cache: model.CacheInfo{Fallback: h.CacheFallback != nil && h.CacheFallback()},
			GeoIP: "active",
		},
		Checks: checks,
		Stats:  model.StatsInfo{},
	}
	if h.DegradedReasons != nil {
		resp.DegradedReasons = h.DegradedReasons()
		if len(resp.DegradedReasons) > 0 && resp.Status == statusHealthy {
			resp.Status = statusDegraded
		}
	}
	if h.DB != nil && h.DB.HasRemoteMirror() {
		resp.Features.Database = &model.DatabaseInfo{Fallback: databaseFallback}
	}
	if h.MaintenanceInfo != nil {
		resp.Maintenance = h.MaintenanceInfo()
	}
	for _, dataset := range checks.Datasets {
		if dataset.Status == "error" && dataset.Critical {
			resp.Status = statusUnhealthy
		} else if (dataset.Status == "error" || dataset.Status == "degraded") && resp.Status == statusHealthy {
			resp.Status = statusDegraded
		}
	}

	if h.Stats != nil {
		total, last24h, active := h.Stats()
		resp.Stats = model.StatsInfo{
			RequestsTotal: total,
			Requests24h:   last24h,
			ActiveConns:   active,
		}
	}

	// AI.md PART 13: "restart_required" means healthy but a config change needs
	// a restart, so it only replaces an otherwise-healthy status. A server that
	// is already degraded or unhealthy keeps the worse status; the pending
	// restart stays visible through PendingRestart/RestartReason either way.
	if h.PendingRestart != nil {
		if pending, settings := h.PendingRestart(); pending {
			resp.PendingRestart = true
			resp.RestartReason = settings
			if resp.Status == statusHealthy {
				resp.Status = statusRestartRequired
			}
		}
	}

	// Maintenance mode and graceful shutdown both override the check-derived
	// status (AI.md PART 13, both HTTP 503). Shutdown wins over maintenance:
	// once the process is draining, that is the fact a probe needs.
	if h.MaintenanceActive != nil && h.MaintenanceActive() {
		resp.Status = statusMaintenance
	}
	if h.isShuttingDown() {
		resp.Status = statusShuttingDown
	}
	if resp.Status != statusDegraded {
		resp.DegradedReasons = nil
	}
	if resp.Status != statusMaintenance {
		resp.Maintenance = nil
	}

	return resp
}

// HealthzHandler serves health check with content negotiation (JSON/text/HTML)
// healthzPageData adds human-readable values and the PART 13 status banner to
// the machine response without changing the JSON or API text representations.
func healthzPageData(pd PageData, health model.HealthResponse, r *http.Request) HealthzPageData {
	class, icon, messageKey := "status-error", "❌", "health.unhealthy"
	switch health.Status {
	case statusHealthy:
		class, icon, messageKey = "status-ok", "✅", "health.all_operational"
	case statusDegraded:
		class, icon, messageKey = "status-warning", "⚠️", "healthz.degraded_performance"
	case statusRestartRequired:
		class, icon, messageKey = "status-warning", "🔄", "healthz.restart_required"
	case statusMaintenance:
		class, icon, messageKey = "status-error", "🚧", "healthz.maintenance"
	case statusShuttingDown:
		class, icon, messageKey = "status-error", "🛑", "healthz.shutting_down"
	}
	buildDate := health.Build.Date
	if parsed, err := time.Parse(time.RFC3339, buildDate); err == nil {
		buildDate = frontendTimestamp(r, pd.Lang, parsed)
	}
	datasetRows := make([]HealthCheckPageRow, 0, len(health.Checks.Datasets))
	for _, check := range health.Checks.Datasets {
		datasetRows = append(datasetRows, HealthCheckPageRow{Label: healthCheckLabel(pd.Lang, check.Key), Status: i18n.Translate(pd.Lang, "health."+check.Status), Class: healthCheckClass(check.Status)})
	}
	coreChecks := []HealthCheckPageRow{
		{Label: i18n.Translate(pd.Lang, "healthz.check_database"), Status: translatedCheckStatus(pd.Lang, health.Checks.Database), Class: healthCheckClass(health.Checks.Database)},
		{Label: i18n.Translate(pd.Lang, "healthz.check_cache"), Status: translatedCheckStatus(pd.Lang, health.Checks.Cache), Class: healthCheckClass(health.Checks.Cache)},
		{Label: i18n.Translate(pd.Lang, "healthz.check_disk"), Status: translatedCheckStatus(pd.Lang, health.Checks.Disk), Class: healthCheckClass(health.Checks.Disk)},
		{Label: i18n.Translate(pd.Lang, "healthz.check_scheduler"), Status: translatedCheckStatus(pd.Lang, health.Checks.Scheduler), Class: healthCheckClass(health.Checks.Scheduler)},
	}
	if health.Checks.Tor != "" {
		coreChecks = append(coreChecks, HealthCheckPageRow{Label: i18n.Translate(pd.Lang, "healthz.check_tor"), Status: translatedCheckStatus(pd.Lang, health.Checks.Tor), Class: healthCheckClass(health.Checks.Tor)})
	}
	if health.Checks.I2P != "" {
		coreChecks = append(coreChecks, HealthCheckPageRow{Label: i18n.Translate(pd.Lang, "healthz.check_i2p"), Status: translatedCheckStatus(pd.Lang, health.Checks.I2P), Class: healthCheckClass(health.Checks.I2P)})
	}
	torClass, torIcon := healthFeatureStatusStyle(health.Features.Tor.Status)
	i2pClass, i2pIcon := healthFeatureStatusStyle(health.Features.I2P.Status)
	currentURL := "/server/healthz"
	if r != nil && r.URL != nil {
		currentURL = r.URL.RequestURI()
	}
	return HealthzPageData{
		PageData: pd, CurrentURL: currentURL, Health: health, RestartReasons: frontendRestartReasons(pd.Lang, health.RestartReason),
		DegradedReasons:    frontendDegradedReasons(pd.Lang, health.DegradedReasons),
		MaintenanceDisplay: healthzMaintenanceDisplay(r, pd.Lang, health.Maintenance),
		AssetStamp:         health.Version + "-" + health.Build.Commit,
		DatasetChecks:      datasetRows,
		CoreChecks:         coreChecks,
		StatusClass:        class, StatusIcon: icon, StatusMessageKey: messageKey,
		ModeText:            i18n.Translate(pd.Lang, "health."+healthModeName(health.Mode)),
		ModeClass:           healthModeName(health.Mode),
		DatabaseSummaryText: frontendDatabaseEngine(health.DBType) + " (" + i18n.Translate(pd.Lang, "health."+health.DBLocality) + ")",
		TorStatusText:       healthFeatureStatus(pd.Lang, health.Features.Tor.Status),
		TorStatusClass:      torClass,
		TorStatusIcon:       torIcon,
		I2PStatusText:       healthFeatureStatus(pd.Lang, health.Features.I2P.Status),
		I2PStatusClass:      i2pClass,
		I2PStatusIcon:       i2pIcon,
		UptimeText:          commonformat.Duration(healthUptimeDuration(health.Uptime), pd.Lang), BuildDateText: buildDate,
		TimestampText:         frontendTimestamp(r, pd.Lang, health.Timestamp),
		RequestsTotalText:     commonformat.Count(health.Stats.RequestsTotal, pd.Lang),
		Requests24hText:       commonformat.Count(health.Stats.Requests24h, pd.Lang),
		ActiveConnectionsText: commonformat.Count(int64(health.Stats.ActiveConns), pd.Lang),
	}
}

func translatedCheckStatus(lang, status string) string {
	if status == "" {
		return ""
	}
	return i18n.Translate(lang, "health."+status)
}

func healthModeName(mode string) string {
	mode = strings.TrimSpace(strings.SplitN(mode, " ", 2)[0])
	switch mode {
	case "production", "development", "debug":
		return mode
	default:
		return "production"
	}
}

func healthzMaintenanceDisplay(r *http.Request, lang string, maintenance *model.MaintenanceInfo) HealthzMaintenanceDisplay {
	if maintenance == nil {
		return HealthzMaintenanceDisplay{}
	}
	reasonKey := "healthz.maintenance_reason_unknown"
	switch maintenance.Reason {
	case "database_connection":
		reasonKey = "healthz.maintenance_reason_database_connection"
	case "data_directory_write":
		reasonKey = "healthz.maintenance_reason_data_directory_write"
	case "database_sync":
		reasonKey = "healthz.maintenance_reason_database_sync"
	}
	display := HealthzMaintenanceDisplay{
		MessageText:  i18n.Translate(lang, "healthz.maintenance"),
		ReasonText:   i18n.Translate(lang, reasonKey),
		SinceText:    frontendTimestampString(r, lang, maintenance.Since),
		AttemptsText: commonformat.Count(int64(maintenance.SelfHealing.Attempts), lang),
	}
	if maintenance.SelfHealing.LastAttempt != nil {
		display.LastAttemptText = frontendTimestampString(r, lang, *maintenance.SelfHealing.LastAttempt)
	}
	if maintenance.SelfHealing.NextAttempt != nil {
		display.NextAttemptText = frontendTimestampString(r, lang, *maintenance.SelfHealing.NextAttempt)
	}
	return display
}

func healthCheckClass(status string) string {
	switch status {
	case "ok":
		return "status-ok"
	case "degraded":
		return "status-warning"
	default:
		return "status-error"
	}
}

func healthCheckLabel(lang, key string) string {
	translated := i18n.Translate(lang, "health.check."+key)
	if translated != "health.check."+key {
		return translated
	}
	if kind, _, ok := strings.Cut(key, "_"); ok {
		translated = i18n.TranslateFormat(lang, "health.check_kind."+kind, "id", strings.TrimPrefix(key, kind+"_"))
		if translated != "health.check_kind."+kind {
			return translated
		}
	}
	return i18n.TranslateFormat(lang, "health.check.unknown", "key", key)
}

func healthFeatureStatus(lang, status string) string {
	if strings.HasPrefix(status, "error:") {
		return i18n.Translate(lang, "common.error") + strings.TrimPrefix(status, "error")
	}
	keys := map[string]string{
		"healthy":     "health.healthy",
		"starting":    "status_values.starting",
		"disabled":    "common.disabled",
		"unavailable": "healthz.unavailable",
		"error":       "common.error",
	}
	if key := keys[status]; key != "" {
		return i18n.Translate(lang, key)
	}
	return status
}

func healthFeatureStatusStyle(status string) (string, string) {
	switch status {
	case "healthy":
		return "status-ok", "✅"
	case "starting":
		return "status-warning", "⚠️"
	case "unavailable", "error":
		return "status-error", "❌"
	default:
		return "", "—"
	}
}

func frontendDatabaseEngine(engine string) string {
	switch strings.ToLower(engine) {
	case "sqlite":
		return "SQLite"
	case "libsql":
		return "libSQL"
	default:
		return engine
	}
}

func frontendTimestamp(r *http.Request, lang string, t time.Time) string {
	return i18n.FormatTime(r, t, lang)
}

func healthUptimeDuration(compact string) time.Duration {
	var elapsed time.Duration
	for _, field := range strings.Fields(compact) {
		if len(field) < 2 {
			return 0
		}
		count, err := strconv.Atoi(field[:len(field)-1])
		if err != nil || count < 0 {
			return 0
		}
		unit := time.Duration(0)
		switch field[len(field)-1] {
		case 'd':
			unit = 24 * time.Hour
		case 'h':
			unit = time.Hour
		case 'm':
			unit = time.Minute
		case 's':
			unit = time.Second
		default:
			return 0
		}
		elapsed += time.Duration(count) * unit
	}
	return elapsed
}

// Per PART 13: /healthz supports HTML, JSON, and text based on Accept header
func (h *HealthHandler) HealthzHandler(w http.ResponseWriter, r *http.Request) {
	health := h.HealthSnapshot(i18n.DetectLocale(r))
	code := healthStatusCode(health.Status)

	// JSON response for Accept: application/json
	if httputil.AcceptsMediaType(r.Header, jsonMediaType) {
		writeHealthJSON(r, w, health, code)
		return
	}

	// Explicit HTML preference wins over client detection, including our CLI.
	if httputil.AcceptsMediaType(r.Header, "text/html") {
		h.writeHealthHTML(w, r, health, code)
		return
	}

	// Explicit text and .txt preferences also precede User-Agent detection.
	if httputil.AcceptsMediaType(r.Header, textMediaType) || strings.HasSuffix(r.URL.Path, ".txt") {
		writeFrontendHealthText(r, w, health, code)
		return
	}

	// Our own CLI client is INTERACTIVE per AI.md PART 14's frontend rules —
	// it receives JSON and renders its own TUI, the same as every other
	// frontend route, even without an explicit Accept: application/json.
	if httputil.IsOurCliClient(r.Header.Get("User-Agent")) {
		writeHealthJSON(r, w, health, code)
		return
	}

	// Plain text only for the clients that cannot use HTML (see healthWantsText).
	if healthWantsText(r) {
		writeFrontendHealthText(r, w, health, code)
		return
	}

	h.writeHealthHTML(w, r, health, code)
}

func (h *HealthHandler) writeHealthHTML(w http.ResponseWriter, r *http.Request, health model.HealthResponse, code int) {
	// HTML response via template when renderer is available (preferred path)
	if h.Render != nil {
		var pd PageData
		if h.PageDataFunc != nil {
			pd = h.PageDataFunc(r)
		}
		data := healthzPageData(pd, health, r)
		// Buffer the render so a template failure cannot leave a half-written
		// body behind, and so the PART 13 status code is applied to a page that
		// actually rendered.
		buf := newBufferedResponse()
		if err := h.Render(buf, r, "healthz.tmpl", data); err != nil {
			log.Printf("health page render failed: status=%d method=%s path=%s err=%v", http.StatusInternalServerError, r.Method, r.URL.Path, err)
			writeHandlerFallback(w, r, http.StatusInternalServerError, i18n.T(r.Context(), "errors.server_error"), false, health.Version+"-"+health.Build.Commit)
			return
		}
		buf.flushTo(w, code)
		return
	}

	writeHealthHTMLFallback(w, r, health, code)
}

// writeHealthHTMLFallback renders the public health fields safely when a custom
// page renderer is unavailable.
func writeHealthHTMLFallback(w http.ResponseWriter, r *http.Request, health model.HealthResponse, code int) {
	lang := i18n.DetectLocale(r)
	themeName := "dark"
	if !privacysignal.OptedOut(r) {
		if cookie, err := r.Cookie("theme"); err == nil {
			switch cookie.Value {
			case "light", "auto":
				themeName = cookie.Value
			}
		}
	}
	page := healthzPageData(PageData{Lang: lang, LanguageName: nativeLanguageName(lang), Dir: string(i18n.LocaleDirection(lang)), Theme: themeName, ProjectName: health.Project.Name, CSRFToken: getCSRFToken(r), RepoURL: commonversion.RepositoryURL, DocsURL: commonversion.DocsURL}, health, r)
	const source = `<!DOCTYPE html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.ProjectName}} - {{t .Lang "healthz.page_title"}}</title><link rel="stylesheet" href="/static/css/common.css?v={{.AssetStamp}}"><link rel="stylesheet" href="/theme.css?v={{.AssetStamp}}"><link rel="stylesheet" href="/static/css/components.css?v={{.AssetStamp}}"><link rel="stylesheet" href="/static/css/public.css?v={{.AssetStamp}}"></head>
<body><a href="#main-content" class="skip-link">{{t .Lang "accessibility.skip_to_content"}}</a><a href="#navigation" class="skip-link">{{t .Lang "nav.skip_to_navigation"}}</a><div class="banner-dock"></div><header class="site-header" role="banner"><a href="/" class="site-brand" aria-label="{{tf .Lang "nav.home_aria" "app" .ProjectName}}">{{.ProjectName}}</a><nav id="navigation" class="nav-links" role="navigation" aria-label="{{t .Lang "nav.main_navigation"}}"><a class="nav-link" href="/">{{t .Lang "nav.home"}}</a></nav><div class="site-header-actions"><a href="/server/preferences" class="site-header-link" aria-label="{{t .Lang "nav.preferences"}}"><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="8" fill="none" stroke="currentColor" stroke-width="2"/></svg></a><form action="/server/preferences" method="post" class="theme-toggle-form"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><input type="hidden" name="theme" value="{{nextTheme .Theme}}"><button type="submit" class="btn btn-icon theme-button" aria-label="{{t .Lang "theme.toggle"}}" data-loading-text="{{t .Lang "common.loading"}}"><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="8" fill="none" stroke="currentColor" stroke-width="2"/></svg></button></form></div></header><main id="main-content" role="main" class="site-main page-healthz" tabindex="-1"><div class="container container-md"><header class="page-header"><h1 class="page-title">{{.Health.Project.Name}}</h1>{{if .Health.Project.Tagline}}<p class="page-lead">{{.Health.Project.Tagline}}</p>{{end}}{{if .Health.Project.Description}}<p>{{.Health.Project.Description}}</p>{{end}}</header>
<section class="section-card" aria-labelledby="healthz-status-heading"><h2 id="healthz-status-heading">{{t .Lang "health.status"}}</h2><div class="status-banner {{.StatusClass}}" data-health-status="{{.Health.Status}}"><span class="status-icon">{{.StatusIcon}}</span><span class="status-text">{{t .Lang .StatusMessageKey}}</span></div>{{if .DegradedReasons}}<h3>{{t .Lang "health.degraded_reasons_title"}}</h3>{{range .DegradedReasons}}<p>{{.}}</p>{{end}}{{end}}</section>
{{if .Health.PendingRestart}}<div class="status-banner status-warning"><span class="status-icon">🔄</span><span class="status-text">{{t .Lang "healthz.restart_pending"}} {{range .RestartReasons}}{{.}} {{end}}</span></div>{{end}}
{{if .Health.Maintenance}}<section class="section-card" aria-labelledby="healthz-maintenance-heading"><h2 id="healthz-maintenance-heading">{{t .Lang "healthz.maintenance_label"}}</h2><p>{{.MaintenanceDisplay.MessageText}}</p><dl class="info-list"><dt>{{t .Lang "healthz.reason_label"}}:</dt><dd>{{.MaintenanceDisplay.ReasonText}}</dd><dt>{{t .Lang "healthz.since_label"}}:</dt><dd><time datetime="{{.Health.Maintenance.Since}}">{{.MaintenanceDisplay.SinceText}}</time></dd><dt>{{t .Lang "healthz.recovery_label"}}:</dt><dd>{{if .Health.Maintenance.SelfHealing.Exhausted}}{{t .Lang "healthz.recovery_exhausted"}}{{else}}{{t .Lang "healthz.recovery_retrying"}}{{end}}</dd><dt>{{t .Lang "healthz.attempts_label"}}:</dt><dd>{{.MaintenanceDisplay.AttemptsText}}</dd>{{with .Health.Maintenance.SelfHealing.LastAttempt}}<dt>{{t $.Lang "healthz.last_attempt_label"}}:</dt><dd><time datetime="{{.}}">{{$.MaintenanceDisplay.LastAttemptText}}</time></dd>{{end}}{{with .Health.Maintenance.SelfHealing.NextAttempt}}<dt>{{t $.Lang "healthz.next_attempt_label"}}:</dt><dd><time datetime="{{.}}">{{$.MaintenanceDisplay.NextAttemptText}}</time></dd>{{end}}</dl></section>{{end}}
<section class="section-card" aria-labelledby="healthz-version-heading"><h2 id="healthz-version-heading">{{t .Lang "health.section.version"}}</h2><dl class="info-list"><dt>{{t .Lang "health.version"}}</dt><dd><code>{{.Health.Version}}</code></dd><dt>{{t .Lang "health.go_version"}}</dt><dd><code>{{.Health.GoVersion}}</code></dd><dt>{{t .Lang "healthz.commit_label"}}</dt><dd><code>{{.Health.Build.Commit}}</code></dd><dt>{{t .Lang "healthz.build_date_label"}}</dt><dd><time datetime="{{.Health.Build.Date}}">{{.BuildDateText}}</time></dd></dl></section>
<section class="section-card" aria-labelledby="healthz-runtime-heading"><h2 id="healthz-runtime-heading">{{t .Lang "health.section.runtime"}}</h2><dl class="info-list"><dt data-health-field="uptime">{{t .Lang "health.uptime"}}</dt><dd>{{.UptimeText}}</dd><dt data-health-field="mode">{{t .Lang "health.mode"}}</dt><dd><span class="badge badge-{{.ModeClass}}">{{.ModeText}}</span></dd><dt data-health-field="database">{{t .Lang "healthz.check_database"}}</dt><dd>{{.DatabaseSummaryText}}</dd><dt data-health-field="timestamp">{{t .Lang "healthz.timestamp_label"}}</dt><dd><time datetime="{{.Health.Timestamp}}">{{.TimestampText}}</time></dd></dl></section>
<section class="section-card" aria-labelledby="healthz-features-heading"><h2 id="healthz-features-heading">{{t .Lang "health.section.features"}}</h2><ul class="feature-list"><li class="{{if .Health.Features.Tor.Enabled}}feature-enabled{{else}}feature-disabled{{end}}">🧅 {{t .Lang "healthz.check_tor"}}: <span class="status {{.TorStatusClass}}">{{.TorStatusIcon}} {{.TorStatusText}}</span>{{if .Health.Features.Tor.Hostname}} - <code>{{.Health.Features.Tor.Hostname}}</code>{{end}}</li>{{if .Health.Features.I2P.Enabled}}<li class="feature-enabled">🔗 {{t .Lang "healthz.check_i2p"}}: <span class="status {{.I2PStatusClass}}">{{.I2PStatusIcon}} {{.I2PStatusText}}</span>{{if .Health.Features.I2P.Hostname}} - <code class="i2p-address">{{.Health.Features.I2P.Hostname}}</code> <button type="button" class="copy-btn" data-js-copy data-copy="{{.Health.Features.I2P.Hostname}}" data-copied-label="{{t .Lang "common.copied"}}" aria-live="polite" aria-label="{{t .Lang "common.copy_i2p_aria"}}">📋</button>{{end}} ({{.Health.Features.I2P.Provider}})</li>{{end}}<li class="feature-enabled">🌍 {{t .Lang "healthz.geoip_always_active"}}</li><li>{{t .Lang "healthz.cache_fallback"}}: {{if .Health.Features.Cache.Fallback}}{{t .Lang "common.enabled"}}{{else}}{{t .Lang "common.disabled"}}{{end}}</li>{{if .Health.Features.Database}}<li>{{t .Lang "healthz.database_fallback"}}: {{if .Health.Features.Database.Fallback}}{{t .Lang "common.enabled"}}{{else}}{{t .Lang "common.disabled"}}{{end}}</li>{{end}}</ul></section>
<section class="section-card" aria-labelledby="healthz-components-heading"><h2 id="healthz-components-heading">{{t .Lang "health.section.checks"}}</h2><div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">{{t .Lang "healthz.column_component"}}</th><th scope="col">{{t .Lang "health.status"}}</th></tr></thead><tbody><tr><td>{{t .Lang "healthz.check_database"}}</td><td><span class="status {{healthCheckClass .Health.Checks.Database}}">{{translatedCheckStatus .Lang .Health.Checks.Database}}</span></td></tr><tr><td>{{t .Lang "healthz.check_cache"}}</td><td><span class="status {{healthCheckClass .Health.Checks.Cache}}">{{translatedCheckStatus .Lang .Health.Checks.Cache}}</span></td></tr><tr><td>{{t .Lang "healthz.check_disk"}}</td><td><span class="status {{healthCheckClass .Health.Checks.Disk}}">{{translatedCheckStatus .Lang .Health.Checks.Disk}}</span></td></tr><tr><td>{{t .Lang "healthz.check_scheduler"}}</td><td><span class="status {{healthCheckClass .Health.Checks.Scheduler}}">{{translatedCheckStatus .Lang .Health.Checks.Scheduler}}</span></td></tr>{{if .Health.Checks.Tor}}<tr><td>{{t .Lang "healthz.check_tor"}}</td><td><span class="status {{healthCheckClass .Health.Checks.Tor}}">{{translatedCheckStatus .Lang .Health.Checks.Tor}}</span></td></tr>{{end}}{{if .Health.Checks.I2P}}<tr><td>{{t .Lang "healthz.check_i2p"}}</td><td><span class="status {{healthCheckClass .Health.Checks.I2P}}">{{translatedCheckStatus .Lang .Health.Checks.I2P}}</span></td></tr>{{end}}{{range .DatasetChecks}}<tr><td>{{.Label}}</td><td><span class="status {{.Class}}">{{.Status}}</span></td></tr>{{end}}</tbody></table></div></section>
<section class="section-card" aria-labelledby="healthz-statistics-heading"><h2 id="healthz-statistics-heading">{{t .Lang "health.section.stats"}}</h2><dl class="info-list stats-grid"><dt>{{t .Lang "health.total_requests"}}</dt><dd>{{.RequestsTotalText}}</dd><dt>{{t .Lang "health.requests_24h"}}</dt><dd>{{.Requests24hText}}</dd><dt>{{t .Lang "health.active_connections"}}</dt><dd>{{.ActiveConnectionsText}}</dd></dl></section>

<div class="text-muted"><p>{{t .Lang "health.last_checked"}} <time datetime="{{.Health.Timestamp}}">{{.TimestampText}}</time> · <a href="{{.CurrentURL}}">{{t .Lang "health.refresh"}}</a></p><p class="auto-refresh" id="healthz-auto-refresh" data-auto-refresh-template="{{t .Lang "health.auto_refresh"}}" data-auto-refresh-seconds="30" hidden><span id="countdown">30</span><button type="button" class="btn btn-secondary btn-sm" id="healthz-refresh-toggle" aria-pressed="false" data-pause-label="{{t .Lang "health.pause_refresh"}}" data-resume-label="{{t .Lang "health.resume_refresh"}}">{{t .Lang "health.pause_refresh"}}</button></p></div></div></main><footer class="site-footer" role="contentinfo"><p><a href="/server/about">{{t .Lang "nav.about"}}</a> · <a href="/server/privacy">{{t .Lang "nav.privacy"}}</a> · <a href="/server/terms">{{t .Lang "nav.terms"}}</a> · <a href="/server/help">{{t .Lang "nav.help"}}</a> · <a href="/server/docs/swagger">{{t .Lang "nav.api_docs"}}</a> · <a href="{{.DocsURL}}" target="_blank" rel="noopener noreferrer">{{t .Lang "nav.docs"}}</a> · <a href="/server/preferences">{{t .Lang "nav.preferences"}}</a> · <a href="/server/preferences#language">{{.LanguageName}}</a></p><p>{{.Health.Project.Name}} · {{.Health.Version}}</p></footer>{{if javascriptEnabled}}<div id="toast-container" class="toast-container" role="region" aria-live="polite" data-toast-position="top-right" data-toast-duration="3" data-toast-warning-duration="5"></div><script src="/static/js/app.js?v={{.AssetStamp}}"></script>{{end}}</body></html>`
	tmpl, err := htmltemplate.New("healthz").Funcs(htmltemplate.FuncMap{
		"t":                     i18n.Translate,
		"tf":                    i18n.TranslateFormat,
		"nextTheme":             NextTheme,
		"javascriptEnabled":     func() bool { return !httputil.IsTextBrowser(r.UserAgent()) },
		"healthCheckClass":      healthCheckClass,
		"translatedCheckStatus": translatedCheckStatus,
	}).Parse(source)
	if err != nil {
		log.Printf("health fallback template parse failed: %v", err)
		writeHandlerFallback(w, r, http.StatusInternalServerError, i18n.Translate(lang, "errors.server_error"), false, health.Version+"-"+health.Build.Commit)
		return
	}
	var body bytes.Buffer
	if err := tmpl.Execute(&body, page); err != nil {
		log.Printf("health fallback template render failed: %v", err)
		writeHandlerFallback(w, r, http.StatusInternalServerError, i18n.Translate(lang, "errors.server_error"), false, health.Version+"-"+health.Build.Commit)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("ETag", `"`+page.AssetStamp+`"`)
	w.Header().Set("Vary", "Accept-Language")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(body.Bytes())
}

func writeAPIHealthText(w http.ResponseWriter, health model.HealthResponse, code int) {
	w.Header().Set("Content-Type", textMediaType)
	w.WriteHeader(code)
	_, _ = fmt.Fprintf(w, "project.name: %s\nproject.tagline: %s\nproject.description: %s\nstatus: %s\n", health.Project.Name, health.Project.Tagline, health.Project.Description, health.Status)
	if len(health.DegradedReasons) > 0 {
		_, _ = fmt.Fprintf(w, "degraded_reasons: %s\n", strings.Join(health.DegradedReasons, ", "))
	}
	if health.PendingRestart {
		_, _ = fmt.Fprintf(w, "pending_restart: true\nrestart_reason: %s\n", strings.Join(health.RestartReason, ","))
	}
	if maintenance := health.Maintenance; maintenance != nil {
		_, _ = fmt.Fprintf(w, "maintenance.reason: %s\nmaintenance.message: %s\nmaintenance.since: %s\nmaintenance.self_healing.enabled: %t\nmaintenance.self_healing.exhausted: %t\nmaintenance.self_healing.attempts: %d\n",
			maintenance.Reason, maintenance.Message, maintenance.Since,
			maintenance.SelfHealing.Enabled, maintenance.SelfHealing.Exhausted, maintenance.SelfHealing.Attempts)
		if maintenance.SelfHealing.LastAttempt != nil {
			_, _ = fmt.Fprintf(w, "maintenance.self_healing.last_attempt: %s\n", *maintenance.SelfHealing.LastAttempt)
		} else {
			_, _ = fmt.Fprintln(w, "maintenance.self_healing.last_attempt: null")
		}
		if maintenance.SelfHealing.NextAttempt != nil {
			_, _ = fmt.Fprintf(w, "maintenance.self_healing.next_attempt: %s\n", *maintenance.SelfHealing.NextAttempt)
		} else {
			_, _ = fmt.Fprintln(w, "maintenance.self_healing.next_attempt: null")
		}
	}
	_, _ = fmt.Fprintf(w, "version: %s\ngo_version: %s\nbuild.commit: %s\nbuild.date: %s\nuptime: %s\nmode: %s\ndb_type: %s\ndb_locality: %s\ntimestamp: %s\n", health.Version, health.GoVersion, health.Build.Commit, health.Build.Date, health.Uptime, health.Mode, health.DBType, health.DBLocality, health.Timestamp.Format(time.RFC3339))
	_, _ = fmt.Fprintf(w, "features.tor: %s", health.Features.Tor.Status)
	if health.Features.Tor.Hostname != "" {
		_, _ = fmt.Fprintf(w, " %s", health.Features.Tor.Hostname)
	}
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintf(w, "features.i2p: %s", health.Features.I2P.Status)
	if health.Features.I2P.Hostname != "" {
		_, _ = fmt.Fprintf(w, " %s", health.Features.I2P.Hostname)
	}
	_, _ = fmt.Fprintf(w, " provider=%s state=%s\n", health.Features.I2P.Provider, health.Features.I2P.State)
	_, _ = fmt.Fprintf(w, "features.cache.fallback: %t\nfeatures.geoip: %s\n", health.Features.Cache.Fallback, health.Features.GeoIP)
	if health.Features.Database != nil {
		_, _ = fmt.Fprintf(w, "features.database.fallback: %t\n", health.Features.Database.Fallback)
	}
	_, _ = fmt.Fprintf(w, "checks.database: %s\nchecks.cache: %s\nchecks.disk: %s\nchecks.scheduler: %s\n", health.Checks.Database, health.Checks.Cache, health.Checks.Disk, health.Checks.Scheduler)
	if health.Checks.Tor != "" {
		_, _ = fmt.Fprintf(w, "checks.tor: %s\n", health.Checks.Tor)
	}
	if health.Checks.I2P != "" {
		_, _ = fmt.Fprintf(w, "checks.i2p: %s\n", health.Checks.I2P)
	}
	for _, check := range health.Checks.Datasets {
		_, _ = fmt.Fprintf(w, "checks.%s: %s\n", check.Key, check.Status)
	}
	_, _ = fmt.Fprintf(w, "stats.requests_total: %d\nstats.requests_24h: %d\nstats.active_connections: %d\n", health.Stats.RequestsTotal, health.Stats.Requests24h, health.Stats.ActiveConns)
}

// writeFrontendHealthText produces the human-readable frontend representation
// required for /server/healthz and the optional /healthz alias.
func writeFrontendHealthText(r *http.Request, w http.ResponseWriter, health model.HealthResponse, code int) {
	lang := i18n.DetectLocale(r)
	statusLabel := map[string]string{
		statusHealthy:         i18n.Translate(lang, "health.healthy"),
		statusDegraded:        i18n.Translate(lang, "healthz.degraded_performance"),
		statusRestartRequired: i18n.Translate(lang, "healthz.restart_required"),
		statusUnhealthy:       i18n.Translate(lang, "health.unhealthy"),
		statusMaintenance:     i18n.Translate(lang, "healthz.maintenance"),
		statusShuttingDown:    i18n.Translate(lang, "healthz.shutting_down"),
	}[health.Status]
	if statusLabel == "" {
		statusLabel = health.Status
	}
	w.Header().Set("Content-Type", textMediaType)
	w.WriteHeader(code)
	labels := []string{
		i18n.Translate(lang, "health.status") + ":",
		i18n.Translate(lang, "health.version") + ":",
		i18n.Translate(lang, "health.build") + ":",
		i18n.Translate(lang, "health.go_version") + ":",
		i18n.Translate(lang, "health.uptime") + ":",
		i18n.Translate(lang, "health.mode") + ":",
		i18n.Translate(lang, "healthz.check_database") + ":",
		i18n.Translate(lang, "health.last_checked"),
	}
	values := []string{
		statusLabel,
		health.Version,
		health.Build.Commit + " (" + frontendTimestampString(r, lang, health.Build.Date) + ")",
		health.GoVersion,
		commonformat.Duration(healthUptimeDuration(health.Uptime), lang),
		i18n.Translate(lang, "health."+healthModeName(health.Mode)),
		frontendDatabaseEngine(health.DBType) + " (" + i18n.Translate(lang, "health."+health.DBLocality) + ")",
		frontendTimestamp(r, lang, health.Timestamp),
	}
	labelWidth := healthTextLabelWidth(labels, 10)
	_, _ = fmt.Fprintf(w, "%s - %s\n\n", health.Project.Name, health.Project.Tagline)
	for i, label := range labels {
		padding := healthTextLabelPadding(label, labelWidth)
		_, _ = fmt.Fprintf(w, "%s%*s %s\n", label, padding, "", values[i])
		if i == 0 {
			for _, reason := range health.DegradedReasons {
				_, _ = fmt.Fprintf(w, "  %s\n", healthDegradedReason(lang, reason))
			}
		}
	}
	if health.PendingRestart {
		_, _ = fmt.Fprintf(w, "%s %s\n", i18n.Translate(lang, "healthz.restart_pending"), strings.Join(frontendRestartReasons(lang, health.RestartReason), ", "))
	}
	if maintenance := health.Maintenance; maintenance != nil {
		recoveryState := i18n.Translate(lang, "healthz.recovery_retrying")
		if maintenance.SelfHealing.Exhausted {
			recoveryState = i18n.Translate(lang, "healthz.recovery_exhausted")
		}
		display := healthzMaintenanceDisplay(r, lang, maintenance)
		_, _ = fmt.Fprintf(w, "%s: %s\n  %s: %s\n  %s: %s\n  %s: %s\n",
			i18n.Translate(lang, "healthz.maintenance_label"), display.MessageText,
			i18n.Translate(lang, "healthz.reason_label"), display.ReasonText,
			i18n.Translate(lang, "healthz.since_label"), frontendTimestampString(r, lang, maintenance.Since),
			i18n.Translate(lang, "healthz.recovery_label"), recoveryState)
		if maintenance.SelfHealing.NextAttempt != nil {
			_, _ = fmt.Fprintf(w, "  %s: %s\n", i18n.Translate(lang, "healthz.next_attempt_label"), frontendTimestampString(r, lang, *maintenance.SelfHealing.NextAttempt))
		}
	}
	_, _ = fmt.Fprintf(w, "\n%s\n", i18n.Translate(lang, "health.features"))
	cacheFallback := i18n.Translate(lang, "common.disabled")
	if health.Features.Cache.Fallback {
		cacheFallback = i18n.Translate(lang, "common.enabled")
	}
	_, _ = fmt.Fprintf(w, "  %s: %s\n", i18n.Translate(lang, "healthz.cache_fallback"), cacheFallback)
	if health.Features.Database != nil {
		databaseFallback := i18n.Translate(lang, "common.disabled")
		if health.Features.Database.Fallback {
			databaseFallback = i18n.Translate(lang, "common.enabled")
		}
		_, _ = fmt.Fprintf(w, "  %s: %s\n", i18n.Translate(lang, "healthz.database_fallback"), databaseFallback)
	}
	if health.Features.Tor.Enabled {
		_, _ = fmt.Fprintf(w, "  %s: %s", i18n.Translate(lang, "healthz.check_tor"), healthFeatureStatus(lang, health.Features.Tor.Status))
		if health.Features.Tor.Hostname != "" {
			_, _ = fmt.Fprintf(w, " - %s", health.Features.Tor.Hostname)
		}
		_, _ = fmt.Fprintln(w)
	} else {
		_, _ = fmt.Fprintf(w, "  %s: %s\n", i18n.Translate(lang, "healthz.check_tor"), i18n.Translate(lang, "common.disabled"))
	}
	if health.Features.I2P.Enabled {
		_, _ = fmt.Fprintf(w, "  %s: %s", i18n.Translate(lang, "healthz.check_i2p"), healthFeatureStatus(lang, health.Features.I2P.Status))
		if health.Features.I2P.Hostname != "" {
			_, _ = fmt.Fprintf(w, " - %s", health.Features.I2P.Hostname)
		}
		_, _ = fmt.Fprintf(w, " (%s)\n", health.Features.I2P.Provider)
	} else {
		_, _ = fmt.Fprintf(w, "  %s: %s\n", i18n.Translate(lang, "healthz.check_i2p"), i18n.Translate(lang, "common.disabled"))
	}
	featureState := health.Features.GeoIP
	_, _ = fmt.Fprintf(w, "  %s: %s\n\n%s\n", i18n.Translate(lang, "admin.geoip"), featureState, i18n.Translate(lang, "health.component_status"))
	checks := []struct{ name, value string }{
		{i18n.Translate(lang, "healthz.check_database"), health.Checks.Database},
		{i18n.Translate(lang, "healthz.check_cache"), health.Checks.Cache},
		{i18n.Translate(lang, "healthz.check_disk"), health.Checks.Disk},
		{i18n.Translate(lang, "healthz.check_scheduler"), health.Checks.Scheduler},
	}
	if health.Checks.Tor != "" {
		checks = append(checks, struct{ name, value string }{i18n.Translate(lang, "healthz.check_tor"), health.Checks.Tor})
	}
	if health.Checks.I2P != "" {
		checks = append(checks, struct{ name, value string }{i18n.Translate(lang, "healthz.check_i2p"), health.Checks.I2P})
	}
	for _, check := range health.Checks.Datasets {
		checks = append(checks, struct{ name, value string }{healthCheckLabel(lang, check.Key), i18n.Translate(lang, "health."+check.Status)})
	}
	checkLabels := make([]string, len(checks))
	for i, check := range checks {
		checkLabels[i] = check.name + ":"
	}
	checkLabelWidth := healthTextLabelWidth(checkLabels, 22)
	for i, check := range checks {
		writeHealthTextRow(w, "  ", checkLabels[i], check.value, checkLabelWidth)
	}
	statLabels := []string{i18n.Translate(lang, "health.total_requests") + ":", i18n.Translate(lang, "health.requests_24h") + ":", i18n.Translate(lang, "health.active_connections") + ":"}
	statValues := []string{commonformat.Count(health.Stats.RequestsTotal, lang), commonformat.Count(health.Stats.Requests24h, lang), commonformat.Count(int64(health.Stats.ActiveConns), lang)}
	_, _ = fmt.Fprintf(w, "\n%s\n", i18n.Translate(lang, "health.server_statistics"))
	statLabelWidth := healthTextLabelWidth(statLabels, 22)
	for i, label := range statLabels {
		writeHealthTextRow(w, "  ", label, statValues[i], statLabelWidth)
	}
}

func frontendDegradedReasons(lang string, reasons []string) []string {
	labels := make([]string, 0, len(reasons))
	for _, reason := range reasons {
		labels = append(labels, healthDegradedReason(lang, reason))
	}
	return labels
}

func healthDegradedReason(lang, reason string) string {
	key := "health.degraded_reasons." + reason
	if label := i18n.Translate(lang, key); label != key {
		return label
	}
	return reason
}

func frontendRestartReasons(lang string, reasons []string) []string {
	translated := make([]string, 0, len(reasons))
	seen := make(map[string]struct{}, len(reasons))
	for _, reason := range reasons {
		key := "healthz.restart_settings_other"
		switch {
		case strings.HasPrefix(reason, "db."), strings.HasPrefix(reason, "database."), strings.HasPrefix(reason, "server.database."):
			key = "healthz.restart_settings_database"
		case strings.HasPrefix(reason, "ssl."), strings.HasPrefix(reason, "server.ssl."):
			key = "healthz.restart_settings_ssl"
		case strings.HasPrefix(reason, "server."):
			key = "healthz.restart_settings_server"
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		translated = append(translated, i18n.Translate(lang, key))
	}
	return translated
}

func healthTextLabelWidth(labels []string, minimum int) int {
	width := minimum
	for _, label := range labels {
		if labelWidth := runewidth.StringWidth(label); labelWidth > width {
			width = labelWidth
		}
	}
	return width
}

func healthTextLabelPadding(label string, width int) int {
	return max(0, width-runewidth.StringWidth(label))
}

func writeHealthTextRow(w http.ResponseWriter, indent, label, value string, width int) {
	_, _ = fmt.Fprintf(w, "%s%s%*s %s\n", indent, label, healthTextLabelPadding(label, width), "", value)
}

func frontendTimestampString(r *http.Request, lang, value string) string {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return value
	}
	return frontendTimestamp(r, lang, parsed)
}

// apiHealthWantsText reports whether an /api/{api_version}/server/healthz request
// should receive the plain-text representation instead of the JSON envelope.
// Follows the AI.md PART 14 API content-negotiation priority order exactly:
//  1. `.txt` extension on the path -> text (always wins)
//  2. `Accept: application/json` -> JSON
//  3. `Accept: text/plain` -> text
//  4. An explicit non-text Accept value -> JSON
//  5. Non-interactive HTTP tool detected with no Accept header -> text
//  6. Default -> JSON
func apiHealthWantsText(r *http.Request) bool {
	if strings.HasSuffix(r.URL.Path, ".txt") {
		return true
	}
	if httputil.AcceptsMediaType(r.Header, jsonMediaType) {
		return false
	}
	if httputil.AcceptsMediaType(r.Header, textMediaType) {
		return true
	}
	return IsNonInteractiveHTTPTool(r.Header.Get("User-Agent"))
}

// IsNonInteractiveHTTPTool reports whether the User-Agent is one of the
// non-interactive HTTP tools (curl, wget, httpie, libcurl, python-requests,
// go-http-client, axios, or node-fetch) that AI.md PART 14
// says must receive pre-formatted text. It delegates to httputil.IsHttpTool
// so this list never drifts out of sync with the canonical detector used by
// the rest of the content-negotiation stack. Exported so other packages
// needing the same rule (e.g. server.NotFoundHandler's catch-all) reuse it
// instead of duplicating it.
func IsNonInteractiveHTTPTool(ua string) bool {
	return httputil.IsHttpTool(ua)
}

// APIV1HealthzHandler serves /api/v1/server/healthz and /api/healthz.
// AI.md PART 13 makes health an explicit exception to the PART 14 envelope:
// the body is BARE on every health route in every state, because probes and
// load balancers expect a flat document. The HTTP status code plus the
// top-level status field carry the health state.
func (h *HealthHandler) APIV1HealthzHandler(w http.ResponseWriter, r *http.Request) {
	health := h.HealthSnapshot(i18n.DetectLocale(r))
	code := healthStatusCode(health.Status)
	// API JSON preference overrides tool detection; text/plain and .txt remain explicit.
	if apiHealthWantsText(r) {
		writeAPIHealthText(w, health, code)
		return
	}
	writeHealthJSON(r, w, health, code)
}

// writeHealthJSON writes the bare (unwrapped) health document with the PART 13
// status code. Two-space indent per AI.md PART 14 JSON formatting rules.
func writeHealthJSON(r *http.Request, w http.ResponseWriter, health model.HealthResponse, code int) {
	b, err := publicjson.Marshal(health, false)
	if err != nil {
		// This path only ever serves JSON clients, so its fallback is the
		// canonical PART 9 envelope (AI.md 24426: the error path honors content
		// negotiation — JSON for API clients).
		SendAPIResponseErrorForRequest(w, r, http.StatusInternalServerError, "SERVER_ERROR", "errors.server_error", nil)
		return
	}
	w.Header().Set("Content-Type", jsonMediaType)
	w.WriteHeader(code)
	// Write errors are unrecoverable once headers are sent; log is not actionable here.
	//nolint:errcheck
	w.Write(b)
}

// healthWantsText reports whether a frontend health request should receive the
// plain-text representation. AI.md PART 13 defers to the PART 14 frontend
// negotiation ladder, whose default is HTML. Our own CLI client is handled
// earlier in HealthzHandler (it always gets JSON), so by the time this runs
// only text browsers, graphical browsers, and non-interactive HTTP tools
// remain:
//  1. Accept: text/html -> HTML
//  2. Accept: text/plain -> text
//  3. Text browser User-Agent -> HTML (renders it themselves)
//  4. Non-interactive HTTP tool -> text
//  5. Default -> HTML
//
// A `.txt` path is also honoured so the root alias behaves like the API route
// when a probe asks for it explicitly.
func healthWantsText(r *http.Request) bool {
	if httputil.AcceptsMediaType(r.Header, "text/html") {
		return false
	}
	if httputil.AcceptsMediaType(r.Header, textMediaType) {
		return true
	}
	if strings.HasSuffix(r.URL.Path, ".txt") {
		return true
	}
	ua := r.Header.Get("User-Agent")
	if httputil.IsTextBrowser(ua) {
		return false
	}
	return httputil.IsHttpTool(ua)
}

// bufferedResponse captures a rendered response in memory so the caller can
// decide the status code (and abandon a partial render) before anything
// reaches the client.
type bufferedResponse struct {
	header http.Header
	body   bytes.Buffer
}

// newBufferedResponse returns an empty bufferedResponse ready to be written to.
func newBufferedResponse() *bufferedResponse {
	return &bufferedResponse{header: make(http.Header)}
}

// Header implements http.ResponseWriter.
func (b *bufferedResponse) Header() http.Header { return b.header }

// Write implements http.ResponseWriter.
func (b *bufferedResponse) Write(p []byte) (int, error) { return b.body.Write(p) }

// WriteHeader implements http.ResponseWriter. The captured code is discarded:
// the health status code from AI.md PART 13 is authoritative and is supplied
// to flushTo instead.
func (b *bufferedResponse) WriteHeader(int) {}

// flushTo copies the captured headers and body to w under the given status code.
func (b *bufferedResponse) flushTo(w http.ResponseWriter, code int) {
	for k, v := range b.header {
		w.Header()[k] = v
	}
	w.WriteHeader(code)
	// Write errors are unrecoverable once headers are sent; log is not actionable here.
	//nolint:errcheck
	w.Write(b.body.Bytes())
}
