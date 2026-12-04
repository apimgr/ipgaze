package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/db"
	applog "github.com/apimgr/ipgaze/src/log"
	serverhandler "github.com/apimgr/ipgaze/src/server/handler"
)

func TestProbeCriticalSubsystemsTreatsMissingRequiredDatabaseAsFailure(t *testing.T) {
	srv := &Server{HealthHandler: &serverhandler.HealthHandler{DBRequired: true}}

	code, reason, guidance, err := srv.probeCriticalSubsystems()
	if err == nil {
		t.Fatal("probeCriticalSubsystems() error = nil, want required database failure")
	}
	if code != maintenanceCodeDatabase {
		t.Fatalf("maintenance code = %q, want %q", code, maintenanceCodeDatabase)
	}
	if !strings.Contains(reason, "database connection is unavailable") {
		t.Fatalf("maintenance reason = %q, want database connection guidance", reason)
	}
	if !strings.Contains(guidance, "retry the connection automatically") {
		t.Fatalf("maintenance guidance = %q, want automatic retry guidance", guidance)
	}
}

func TestMaintenanceSecurityAlertsHonorEventSettingAndDefaultLanguage(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Notifications.Email.Events.SecurityAlert = false
	if maintenanceSecurityAlertsEnabled(cfg) {
		t.Fatal("maintenance security alert is enabled when events.security_alert is false")
	}
	cfg.Server.Notifications.Email.Events.SecurityAlert = true
	cfg.Server.I18n.DefaultLanguage = "fr"
	if !maintenanceSecurityAlertsEnabled(cfg) {
		t.Fatal("maintenance security alert is disabled when events.security_alert is true")
	}
	if got := operatorEmailLanguage(cfg); got != "fr" {
		t.Fatalf("operator email language = %q, want configured default fr", got)
	}
	cfg.Server.I18n.DefaultLanguage = ""
	if got := operatorEmailLanguage(cfg); got != "en" {
		t.Fatalf("operator email language for empty default = %q, want en", got)
	}
}

func TestMaintenanceInfoReportsConfiguredRetryAndExhaustion(t *testing.T) {
	srv := &Server{config: config.DefaultConfig()}
	srv.config.Server.Maintenance.SelfHealing.RetryInterval = "5s"
	srv.maintenance.active.Store(true)
	srv.maintenance.code = maintenanceCodeDatabase
	srv.maintenance.guidance = "Verify database connectivity."
	srv.maintenance.since = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	srv.maintenance.attempts = 2
	srv.maintenance.exhausted = true
	srv.maintenance.lastAttempt = time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC)

	info := srv.maintenanceInfo()
	if info == nil || info.Reason != maintenanceCodeDatabase || info.Message != "Verify database connectivity." {
		t.Fatalf("maintenance info = %+v, want public maintenance guidance", info)
	}
	if !info.SelfHealing.Exhausted || info.SelfHealing.Enabled || info.SelfHealing.Attempts != 2 {
		t.Fatalf("self-healing info = %+v, want exhausted after two attempts", info.SelfHealing)
	}
	if info.SelfHealing.LastAttempt == nil || info.SelfHealing.NextAttempt != nil {
		t.Fatalf("retry timestamps = %+v, want last attempt and null next attempt", info.SelfHealing)
	}
}

func TestMaintenanceRecoveryFailureLogsOnlyOnTransition(t *testing.T) {
	dir := t.TempDir()
	manager, err := applog.NewManager(dir, applog.DefaultConfig())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer manager.Close()

	srv := &Server{
		HealthHandler: &serverhandler.HealthHandler{DBRequired: true},
		logManager:    manager,
	}
	for range 3 {
		srv.probeAndUpdateMaintenance()
	}

	contents, err := os.ReadFile(filepath.Join(dir, "error.log"))
	if err != nil {
		t.Fatalf("read error.log: %v", err)
	}
	if got := strings.Count(string(contents), "entering maintenance mode:"); got != 1 {
		t.Fatalf("maintenance transition log count = %d, want 1", got)
	}
}

func TestMaintenanceSelfHealingStopsAtConfiguredAttemptLimit(t *testing.T) {
	logDir := t.TempDir()
	manager, err := applog.NewManager(logDir, applog.DefaultConfig())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			manager.Close()
		}
	})
	srv := &Server{
		DataDir:       t.TempDir(),
		config:        config.DefaultConfig(),
		HealthHandler: &serverhandler.HealthHandler{DBRequired: true},
		logManager:    manager,
	}
	srv.config.Server.Maintenance.SelfHealing.MaxAttempts = 1
	// Keep this focused test from starting a background ticker goroutine.
	srv.maintenance.monitor.Do(func() {})
	srv.probeAndUpdateMaintenance()
	if !srv.MaintenanceActive() || !srv.maintenance.exhausted || srv.maintenance.attempts != 1 {
		t.Fatalf("maintenance state = active:%v exhausted:%v attempts:%d, want active/exhausted/1", srv.MaintenanceActive(), srv.maintenance.exhausted, srv.maintenance.attempts)
	}
	srv.probeAndUpdateMaintenance()
	if srv.maintenance.attempts != 1 {
		t.Fatalf("attempts after exhausted retry = %d, want unchanged at 1", srv.maintenance.attempts)
	}
	if !srv.hasMaintenanceExhaustionMarker() {
		t.Fatal("exhausted maintenance state was not persisted for the operator restart")
	}
	manager.Close()
	closed = true
	audit, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var foundExhaustion bool
	for _, line := range strings.Split(strings.TrimSpace(string(audit)), "\n") {
		var event applog.AuditEvent
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("decode audit event: %v", err)
		}
		if event.Event == "server.self_healing_exhausted" {
			foundExhaustion = true
			if event.Details["attempts"] != float64(1) || event.Details["reason"] != maintenanceCodeDatabase {
				t.Fatalf("exhaustion event details = %#v, want attempt 1 and database reason", event.Details)
			}
		}
	}
	if !foundExhaustion {
		t.Fatal("maintenance exhaustion did not write server.self_healing_exhausted audit event")
	}
}

func TestProbeCriticalSubsystemsAllowsUnconfiguredDatabase(t *testing.T) {
	srv := &Server{HealthHandler: &serverhandler.HealthHandler{}}

	code, reason, guidance, err := srv.probeCriticalSubsystems()
	if err != nil || code != "" || reason != "" || guidance != "" {
		t.Fatalf("probeCriticalSubsystems() = (%q, %q, %q, %v), want no failure", code, reason, guidance, err)
	}
}

func TestCleanupDiskPressureUsesConfiguredThreshold(t *testing.T) {
	srv := &Server{DataDir: t.TempDir(), config: config.DefaultConfig()}
	checks, cleanups := 0, 0
	srv.SetDiskUsageFunc(func(string) (uint64, int, error) {
		checks++
		return 0, 91, nil
	})
	srv.SetMaintenanceCleanup(func() (uint64, error) {
		cleanups++
		return 123, nil
	})

	srv.cleanupDiskPressure()
	if checks != 1 || cleanups != 1 {
		t.Fatalf("checks/cleanups = %d/%d, want 1/1 above the default threshold", checks, cleanups)
	}
	srv.config.Server.Maintenance.Cleanup.DiskThreshold = 95
	srv.cleanupDiskPressure()
	if checks != 2 || cleanups != 1 {
		t.Fatalf("checks/cleanups = %d/%d, want 2/1 below the configured threshold", checks, cleanups)
	}
}

func TestProbeCriticalSubsystemsRecoversRequiredDatabase(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig().Server.Database
	srv := &Server{HealthHandler: &serverhandler.HealthHandler{DBRequired: true}}
	srv.SetDatabaseRecovery(func() (*db.Store, error) {
		return db.NewDB(&cfg, dir)
	})

	code, reason, guidance, err := srv.probeCriticalSubsystems()
	if err != nil || code != "" || reason != "" || guidance != "" {
		t.Fatalf("probeCriticalSubsystems() = (%q, %q, %q, %v), want recovered", code, reason, guidance, err)
	}
	if srv.database() == nil {
		t.Fatal("database recovery did not attach the recovered database")
	}
	if srv.HealthHandler.DB != srv.database() {
		t.Fatal("database recovery did not update health database")
	}
	if err := srv.database().Close(); err != nil {
		t.Fatalf("close recovered database: %v", err)
	}
}
