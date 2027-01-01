package server

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/db"
	"github.com/apimgr/ipgaze/src/email"
	applog "github.com/apimgr/ipgaze/src/log"
	serverhandler "github.com/apimgr/ipgaze/src/server/handler"
)

func TestMaintenanceRecoveryEmailHonorsEventList(t *testing.T) {
	for _, test := range []struct {
		name      string
		cause     string
		marker    bool
		onExit    bool
		wantEmail bool
	}{
		{name: "self healing enabled", cause: "self_healing", onExit: true, wantEmail: true},
		{name: "operator restart enabled", cause: "operator_restart", marker: true, onExit: true, wantEmail: true},
		{name: "self healing disabled", cause: "self_healing"},
		{name: "operator restart disabled", cause: "operator_restart", marker: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen for SMTP: %v", err)
			}
			defer func() { _ = listener.Close() }()
			messages := make(chan string, 1)
			go serveMaintenanceTestSMTP(listener, messages)

			host, portText, err := net.SplitHostPort(listener.Addr().String())
			if err != nil {
				t.Fatalf("split SMTP address: %v", err)
			}
			port, err := strconv.Atoi(portText)
			if err != nil {
				t.Fatalf("parse SMTP port: %v", err)
			}
			dataDir := t.TempDir()
			logDir := t.TempDir()
			manager, err := applog.NewManager(logDir, applog.DefaultConfig())
			if err != nil {
				t.Fatalf("NewManager: %v", err)
			}
			defer manager.Close()
			cfg := config.DefaultConfig()
			cfg.Notify.Email.Events = cfg.Notify.Email.Events.Set("maintenance_recovered", test.onExit)
			cfg.Server.Contact.Admin.Email = "admin@example.test"
			srv := &Server{
				DataDir:       dataDir,
				HealthHandler: testServer().HealthHandler,
				config:        cfg,
				emailMgr: email.NewEmailManager(email.SMTPConfig{
					Enabled: true, Host: host, Port: port, From: "no-reply@example.test", TLS: "none",
				}, ""),
				logManager: manager,
			}
			srv.maintenance.active.Store(true)
			srv.maintenance.since = time.Now().Add(-time.Minute)
			srv.maintenance.code = maintenanceCodeDatabase
			episodeID := "018f0f7e-7b8c-7abc-8def-0123456789ab"
			episode := maintenanceEpisode{EpisodeID: episodeID, Reason: maintenanceCodeDatabase, Since: srv.maintenance.since.UTC().Format(time.RFC3339Nano), Phase: "open"}
			if err := srv.writeMaintenanceEpisode(episode); err != nil {
				t.Fatalf("write maintenance state: %v", err)
			}
			srv.maintenance.episodeID = episodeID
			srv.maintenance.episodeDisk = test.marker
			srv.maintenance.durable = true
			srv.ExitMaintenance()

			if test.wantEmail {
				select {
				case message := <-messages:
					if !strings.Contains(message, test.cause) {
						t.Fatalf("recovery email missing cause %q: %s", test.cause, message)
					}
					if !strings.Contains(message, "healthy") || !strings.Contains(message, "Recovery time:") {
						t.Fatalf("recovery email has incorrect health status or missing recovered_at value: %s", message)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("recovery email was not sent while maintenance_recovered was listed")
				}
			} else {
				select {
				case message := <-messages:
					t.Fatalf("recovery email sent while maintenance_recovered was not listed: %s", message)
				case <-time.After(100 * time.Millisecond):
				}
			}
			if _, err := os.Stat(srv.maintenanceStatePath()); !os.IsNotExist(err) {
				t.Fatalf("maintenance state remains after recovery: %v", err)
			}
		})
	}
}

func TestMaintenanceNotificationsUseDedicatedTemplates(t *testing.T) {
	for _, test := range []struct {
		name        string
		template    string
		vars        map[string]string
		wantSubject string
		wantBody    []string
	}{
		{
			name:        "entered",
			template:    "maintenance_entered",
			vars:        map[string]string{"reason": "database_unavailable", "since": "December 23, 2026"},
			wantSubject: "Maintenance Started - IPGaze",
			wantBody:    []string{"MAINTENANCE STARTED", "database_unavailable", "December 23, 2026"},
		},
		{
			name:        "self healing exhausted",
			template:    "self_healing_exhausted",
			vars:        map[string]string{"reason": "database_unavailable", "attempts": "3", "since": "December 23, 2026"},
			wantSubject: "Operator Action Needed - IPGaze",
			wantBody:    []string{"OPERATOR ACTION NEEDED", "database_unavailable", "Attempts: 3", "December 23, 2026"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen for SMTP: %v", err)
			}
			defer func() { _ = listener.Close() }()
			messages := make(chan string, 1)
			go serveMaintenanceTestSMTP(listener, messages)
			host, portText, err := net.SplitHostPort(listener.Addr().String())
			if err != nil {
				t.Fatalf("split SMTP address: %v", err)
			}
			port, err := strconv.Atoi(portText)
			if err != nil {
				t.Fatalf("parse SMTP port: %v", err)
			}
			cfg := config.DefaultConfig()
			cfg.Server.Branding.Title = "IPGaze"
			cfg.Server.Contact.Admin.Email = "admin@example.test"
			srv := &Server{
				config: cfg,
				emailMgr: email.NewEmailManager(email.SMTPConfig{
					Enabled: true, Host: host, Port: port, From: "no-reply@example.test", TLS: "none",
				}, ""),
			}
			srv.notifyMaintenanceTemplate(test.template, test.vars)
			select {
			case message := <-messages:
				if !strings.Contains(message, "To: admin@example.test") || !strings.Contains(message, "Subject: "+test.wantSubject) {
					t.Fatalf("maintenance message has wrong recipient or subject: %s", message)
				}
				for _, want := range test.wantBody {
					if !strings.Contains(message, want) {
						t.Errorf("maintenance message lacks %q: %s", want, message)
					}
				}
			case <-time.After(3 * time.Second):
				t.Fatal("maintenance email was not sent")
			}
		})
	}
}

func TestMaintenanceAdminRecipientDoesNotUseFallback(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Contact.Admin.Email = ""
	if got := maintenanceAdminRecipient(cfg); got != "" {
		t.Fatalf("maintenanceAdminRecipient() = %q, want empty for an unset admin address", got)
	}
	cfg.Server.Contact.Admin.Email = "admin@example.test"
	if got := maintenanceAdminRecipient(cfg); got != "admin@example.test" {
		t.Fatalf("maintenanceAdminRecipient() = %q, want configured admin address", got)
	}
}

func serveMaintenanceTestSMTP(listener net.Listener, messages chan<- string) {
	conn, err := listener.Accept()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	write := func(response string) { _, _ = fmt.Fprint(conn, response) }
	write("220 test.smtp.local ESMTP\r\n")
	var message strings.Builder
	inData := false
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		command := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case inData:
			if strings.TrimRight(line, "\r\n") == "." {
				messages <- message.String()
				inData = false
				write("250 OK queued\r\n")
			} else {
				message.WriteString(line)
			}
		case strings.HasPrefix(command, "EHLO"):
			write("250-test.smtp.local\r\n250 OK\r\n")
		case strings.HasPrefix(command, "MAIL FROM"), strings.HasPrefix(command, "RCPT TO"):
			write("250 OK\r\n")
		case command == "DATA":
			inData = true
			message.Reset()
			write("354 Start mail input\r\n")
		case command == "QUIT":
			write("221 Bye\r\n")
			return
		default:
			write("500 unrecognized command\r\n")
		}
	}
}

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

func TestMaintenanceMiddlewareKeepsHealthAvailableWithoutDatabase(t *testing.T) {
	srv := &Server{HealthHandler: &serverhandler.HealthHandler{DBRequired: true}}
	srv.maintenance.active.Store(true)
	srv.maintenance.code = maintenanceCodeDatabase
	nextCalls := 0
	middleware := srv.MaintenanceMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalls++
		w.WriteHeader(http.StatusOK)
	}))

	for _, path := range []string{"/server/healthz", "/api/v1/server/healthz"} {
		recorder := httptest.NewRecorder()
		middleware.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusOK {
			t.Errorf("health request %s status = %d, want %d", path, recorder.Code, http.StatusOK)
		}
	}
	recorder := httptest.NewRecorder()
	middleware.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/ip", nil))
	if recorder.Code != http.StatusServiceUnavailable {
		t.Errorf("database-backed route status = %d, want %d", recorder.Code, http.StatusServiceUnavailable)
	}
	if nextCalls != 2 {
		t.Errorf("next handler called %d times, want only the two health requests", nextCalls)
	}
}

func TestOperatorEmailLanguageUsesConfiguredDefault(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.I18n.DefaultLanguage = "fr"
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

func TestOperatorRestartRecoveryWritesAuditEventWhenEmailIsDisabled(t *testing.T) {
	logDir := t.TempDir()
	manager, err := applog.NewManager(logDir, applog.DefaultConfig())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer manager.Close()
	dataDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Notify.Email.Events = cfg.Notify.Email.Events.Set("maintenance_recovered", false)
	srv := &Server{DataDir: dataDir, config: cfg, logManager: manager}
	statePath := filepath.Join(dataDir, "maintenance-state.json")
	state := `{"episode_id":"018f0f7e-7b8c-7abc-8def-0123456789ab","reason":"database_connection","since":"2024-01-01T00:00:00Z","phase":"open"}`
	if err := os.WriteFile(statePath, []byte(state), 0o600); err != nil {
		t.Fatalf("write maintenance state: %v", err)
	}

	srv.notifyMaintenanceRecovered(false)
	srv.notifyMaintenanceRecovered(false)

	audit, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit.log: %v", err)
	}
	var event struct {
		Metadata struct {
			EventCode string `json:"event_code"`
		} `json:"metadata"`
		Actor struct {
			User struct {
				Type string `json:"type"`
			} `json:"user"`
		} `json:"actor"`
		Unmapped struct {
			Reason  string         `json:"reason"`
			Source  string         `json:"source"`
			Details map[string]any `json:"details"`
		} `json:"unmapped"`
		StatusID int `json:"status_id"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(audit))), &event); err != nil {
		t.Fatalf("parse audit event: %v", err)
	}
	if event.Metadata.EventCode != "server.maintenance_exited" || event.Actor.User.Type != "system" || event.Unmapped.Reason != "operator_restart" || event.StatusID != 1 {
		t.Fatalf("operator restart audit event = %+v", event)
	}
	if event.Unmapped.Source != "" {
		t.Fatalf("operator restart audit source = %q, want omitted for startup recovery", event.Unmapped.Source)
	}
	if event.Unmapped.Details["cause"] != "operator_restart" || event.Unmapped.Details["episode_id"] != "018f0f7e-7b8c-7abc-8def-0123456789ab" {
		t.Fatalf("operator restart audit details = %#v", event.Unmapped.Details)
	}
	count := 0
	for _, line := range strings.Split(strings.TrimSpace(string(audit)), "\n") {
		var recorded struct {
			Metadata struct {
				EventCode string `json:"event_code"`
			} `json:"metadata"`
		}
		if json.Unmarshal([]byte(line), &recorded) == nil && recorded.Metadata.EventCode == "server.maintenance_exited" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("operator restart audit event count = %d, want one", count)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("maintenance state remains after suppressed notification: stat error = %v", err)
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
	if _, err := os.Stat(srv.maintenanceStatePath()); err != nil {
		t.Fatalf("open maintenance state was not persisted: %v", err)
	}
	manager.Close()
	closed = true
	audit, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var foundExhaustion bool
	for _, line := range strings.Split(strings.TrimSpace(string(audit)), "\n") {
		var event struct {
			Metadata struct {
				EventCode string `json:"event_code"`
			} `json:"metadata"`
			Unmapped struct {
				Details map[string]any `json:"details"`
			} `json:"unmapped"`
		}
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("decode audit event: %v", err)
		}
		if event.Metadata.EventCode == "server.self_healing_exhausted" {
			foundExhaustion = true
			if event.Unmapped.Details["attempts"] != float64(1) || event.Unmapped.Details["reason"] != maintenanceCodeDatabase {
				t.Fatalf("exhaustion event details = %#v, want attempt 1 and database reason", event.Unmapped.Details)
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
	cfg := config.DefaultConfig().Database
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
