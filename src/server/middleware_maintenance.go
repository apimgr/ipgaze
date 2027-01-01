package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/publicjson"
	dbstore "github.com/apimgr/ipgaze/src/db"
	"github.com/apimgr/ipgaze/src/server/model"
)

// maintenanceProbeInterval is the self-healing retry cadence from AI.md PART 12
// "Self-Healing Process": while maintenance mode is active the server re-tests
// the failed subsystem every 30 seconds and leaves maintenance automatically
// once the condition clears.
const maintenanceProbeInterval = 30 * time.Second

// maintenanceState carries the current maintenance flag plus the operator
// guidance that goes with it. The flag is an atomic so the hot request path
// reads it without taking a lock; the strings are only touched on transitions.
type maintenanceState struct {
	active      atomic.Bool
	mu          sync.RWMutex
	code        string
	reason      string
	guidance    string
	since       time.Time
	attempts    int
	exhausted   bool
	lastAttempt time.Time
	nextAttempt time.Time
	episodeID   string
	episodeDisk bool
	durable     bool
	entering    bool
	monitor     sync.Once
}

// Maintenance reason codes are the stable, operator-facing tokens emitted in
// the `X-Maintenance-Reason` header and the error body's `details.reason`
// (AI.md PART 12 "API Responses in Maintenance Mode"). They are deliberately
// coarse: the full reason text names internal subsystems and stays in the logs.
const (
	maintenanceCodeDatabase     = "database_connection"
	maintenanceCodeDataDir      = "data_directory_write"
	maintenanceCodeDatabaseSync = "database_sync"
)

// MaintenanceActive reports whether the server is currently in maintenance mode.
func (s *Server) MaintenanceActive() bool {
	return s.maintenance.active.Load()
}

// MaintenanceReason returns the current reason and operator guidance, both
// empty when the server is healthy. Per AI.md PART 12 this text is for the
// operator-facing status endpoint and the logs, never for anonymous clients.
func (s *Server) MaintenanceReason() (string, string) {
	s.maintenance.mu.RLock()
	defer s.maintenance.mu.RUnlock()
	return s.maintenance.reason, s.maintenance.guidance
}

// MaintenanceCode returns the coarse reason code for the current maintenance
// state, empty when the server is healthy. Unlike MaintenanceReason it carries
// no internal detail, so it is safe to expose to anonymous clients.
func (s *Server) MaintenanceCode() string {
	s.maintenance.mu.RLock()
	defer s.maintenance.mu.RUnlock()
	return s.maintenance.code
}

func (s *Server) maintenanceInfo() *model.MaintenanceInfo {
	if !s.MaintenanceActive() {
		return nil
	}
	s.maintenance.mu.RLock()
	defer s.maintenance.mu.RUnlock()
	interval := maintenanceProbeInterval
	if s.config != nil {
		if configured, err := time.ParseDuration(strings.TrimSpace(s.config.Server.Maintenance.SelfHealing.RetryInterval)); err == nil && configured > 0 {
			interval = configured
		}
	}
	var lastAttempt, nextAttempt *string
	if !s.maintenance.lastAttempt.IsZero() {
		value := s.maintenance.lastAttempt.UTC().Format(time.RFC3339)
		lastAttempt = &value
	}
	if !s.maintenance.exhausted {
		next := s.maintenance.nextAttempt
		if next.IsZero() {
			next = time.Now().Add(interval)
		}
		value := next.UTC().Format(time.RFC3339)
		nextAttempt = &value
	}
	return &model.MaintenanceInfo{
		Reason:  s.maintenance.code,
		Message: s.maintenance.guidance,
		Since:   s.maintenance.since.UTC().Format(time.RFC3339),
		SelfHealing: model.SelfHealingInfo{
			Enabled:     !s.maintenance.exhausted,
			Exhausted:   s.maintenance.exhausted,
			Attempts:    s.maintenance.attempts,
			LastAttempt: lastAttempt,
			NextAttempt: nextAttempt,
		},
	}
}

// EnterMaintenance puts the server into read-only maintenance mode after one of
// the two critical errors of AI.md PART 12 — a database connection failure or a
// file-write failure. It never terminates the process: the whole point of
// maintenance mode is that a critical error degrades the server to read-only
// instead of taking it down, while the self-healing loop keeps retrying.
func (s *Server) EnterMaintenance(code, reason, guidance string) {
	s.maintenance.mu.Lock()
	s.maintenance.code = code
	s.maintenance.reason = reason
	s.maintenance.guidance = guidance
	starting := !s.maintenance.active.Load() && !s.maintenance.entering
	if starting {
		s.maintenance.entering = true
		s.maintenance.episodeID = ""
		s.maintenance.durable = false
		s.maintenance.since = time.Now().UTC()
		s.maintenance.attempts = 0
		s.maintenance.exhausted = false
		s.maintenance.lastAttempt = time.Time{}
		s.maintenance.nextAttempt = time.Now().Add(s.maintenanceInterval())
	}
	s.maintenance.mu.Unlock()

	if !starting {
		return
	}
	if err := s.openMaintenanceEpisode(code, s.maintenanceSince()); err != nil {
		log.Printf("maintenance: could not persist open episode: %v", err)
		s.maintenance.mu.Lock()
		s.maintenance.durable = false
		s.maintenance.entering = false
		s.maintenance.active.Store(true)
		s.maintenance.mu.Unlock()
	} else {
		s.maintenance.mu.Lock()
		s.maintenance.durable = true
		s.maintenance.entering = false
		s.maintenance.active.Store(true)
		s.maintenance.mu.Unlock()
	}
	if s.logManager != nil {
		s.logManager.WriteError("error", "entering maintenance mode: "+sanitizeLogValue(reason)+
			" - "+sanitizeLogValue(guidance))
	}
	if s.config == nil || s.config.Notify.Email.Events.Has("maintenance_entered") {
		s.notifyMaintenanceTemplate("maintenance_entered", map[string]string{
			"reason": code,
			"since":  i18n.FormatTimeInZone(s.maintenanceSince(), operatorEmailLanguage(s.config), i18n.ServerTimeZone()),
		})
	}
	s.recordMaintenanceFailure()
	s.StartMaintenanceMonitor()
}

// ExitMaintenance returns the server to normal operation once the critical
// condition has cleared.
func (s *Server) ExitMaintenance() {
	if !s.maintenance.active.Load() {
		return
	}
	s.maintenance.mu.Lock()
	code := s.maintenance.code
	duration := time.Since(s.maintenance.since).Round(time.Second).String()
	episodeDisk := s.maintenance.episodeDisk
	durable := s.maintenance.durable
	episodeID := s.maintenance.episodeID
	s.maintenance.mu.Unlock()
	if durable && !s.completeMaintenanceEpisode(episodeID, episodeDisk, code) {
		return
	}
	if !durable && s.DataDir != "" {
		log.Printf("maintenance: refusing recovery because the episode state is not durable")
		return
	}
	if !s.maintenance.active.CompareAndSwap(true, false) {
		return
	}
	s.maintenance.mu.Lock()
	s.maintenance.code = ""
	s.maintenance.reason = ""
	s.maintenance.guidance = ""
	s.maintenance.since = time.Time{}
	s.maintenance.attempts = 0
	s.maintenance.exhausted = false
	s.maintenance.lastAttempt = time.Time{}
	s.maintenance.nextAttempt = time.Time{}
	s.maintenance.episodeID = ""
	s.maintenance.episodeDisk = false
	s.maintenance.durable = false
	s.maintenance.entering = false
	s.maintenance.mu.Unlock()

	if s.logManager != nil {
		s.logManager.WriteServer("info", "issue resolved, exiting maintenance mode: "+sanitizeLogValue(code)+" after "+duration)
	}
}

// StartMaintenanceMonitor launches the single self-healing loop. It is safe to
// call repeatedly; only the first call starts the goroutine, which then runs
// for the life of the process and is idle while the server is healthy.
func (s *Server) StartMaintenanceMonitor() {
	s.maintenance.monitor.Do(func() {
		if err := s.resumeMaintenanceEpisode(); err != nil {
			log.Printf("maintenance: could not resume durable episode: %v", err)
		}
		go s.maintenanceMonitorLoop()
	})
}

// maintenanceMonitorLoop probes the two critical subsystems on every tick. It
// both enters maintenance when a probe starts failing and leaves it once every
// probe passes again (AI.md PART 12 "Self-Healing Process").
func (s *Server) maintenanceMonitorLoop() {
	ticker := time.NewTicker(s.maintenanceInterval())
	defer ticker.Stop()
	for range ticker.C {
		s.probeAndUpdateMaintenance()
	}
}

func (s *Server) probeAndUpdateMaintenance() {
	s.maintenance.mu.RLock()
	exhausted := s.maintenance.exhausted
	s.maintenance.mu.RUnlock()
	if exhausted {
		return
	}
	code, reason, guidance, err := s.probeCriticalSubsystems()
	if err != nil {
		wasActive := s.MaintenanceActive()
		// EnterMaintenance logs the transition once; failed retries do not
		// repeat the startup error every 30 seconds.
		s.EnterMaintenance(code, reason, guidance)
		if wasActive {
			s.recordMaintenanceFailure()
		}
		return
	}
	s.ExitMaintenance()
}

func (s *Server) recordMaintenanceFailure() {
	s.maintenance.mu.Lock()
	if s.maintenance.exhausted {
		s.maintenance.mu.Unlock()
		return
	}
	s.maintenance.attempts++
	s.maintenance.lastAttempt = time.Now().UTC()
	maxAttempts := 0
	if s.config != nil {
		maxAttempts = s.config.Server.Maintenance.SelfHealing.MaxAttempts
	}
	if maxAttempts > 0 && s.maintenance.attempts >= maxAttempts {
		s.maintenance.exhausted = true
		s.maintenance.nextAttempt = time.Time{}
	} else {
		s.maintenance.nextAttempt = time.Now().Add(s.maintenanceInterval())
	}
	newlyExhausted := s.maintenance.exhausted
	exhaustionReason := s.maintenance.code
	attempts := s.maintenance.attempts
	since := s.maintenance.since
	s.maintenance.mu.Unlock()
	if !newlyExhausted {
		return
	}
	if s.logManager != nil {
		s.logManager.WriteAuditEvent("server.self_healing_exhausted", "server.self_healing_exhausted", "server", "error", "failure", "", map[string]any{"reason": exhaustionReason, "attempts": attempts})
	}
	s.notifyMaintenanceTemplate("self_healing_exhausted", map[string]string{
		"reason":   exhaustionReason,
		"attempts": fmt.Sprintf("%d", attempts),
		"since":    i18n.FormatTimeInZone(since, operatorEmailLanguage(s.config), i18n.ServerTimeZone()),
	})
}

func (s *Server) maintenanceSince() time.Time {
	s.maintenance.mu.Lock()
	defer s.maintenance.mu.Unlock()
	return s.maintenance.since
}

func (s *Server) maintenanceInterval() time.Duration {
	if s.config != nil {
		if interval, err := time.ParseDuration(strings.TrimSpace(s.config.Server.Maintenance.SelfHealing.RetryInterval)); err == nil && interval > 0 {
			return interval
		}
	}
	return maintenanceProbeInterval
}

// probeCriticalSubsystems tests database connectivity and data-directory
// writability — the only two critical error classes in AI.md PART 12. It
// returns the reason code, the reason and the operator guidance alongside the
// error so both the log line and the maintenance status carry actionable text.
func (s *Server) probeCriticalSubsystems() (string, string, string, error) {
	s.cleanupDiskPressure()
	if dbstore.SchemaUpdateDegraded() {
		return maintenanceCodeDatabase,
			"database schema update failed",
			"Review the database schema error in the server logs and restart after resolving it.",
			errors.New("database schema update failed")
	}
	db := s.database()
	var databaseErr error
	if db != nil {
		databaseErr = db.DatabaseAnomaly()
		if databaseErr == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			databaseErr = db.PingContext(ctx)
			cancel()
		}
	} else if s.HealthHandler != nil && s.HealthHandler.DBRequired {
		databaseErr = errors.New("required database is unavailable")
	}
	if databaseErr != nil {
		s.dbMu.RLock()
		recoverDatabase := s.databaseRecovery
		s.dbMu.RUnlock()
		if recoverDatabase == nil {
			return maintenanceCodeDatabase,
				"database connection is unavailable: " + databaseErr.Error(),
				"Verify database connectivity; the server will retry the connection automatically.",
				databaseErr
		}
		recovered, err := recoverDatabase()
		if err != nil || recovered == nil {
			if err == nil {
				err = errors.New("database recovery returned no connection")
			}
			return maintenanceCodeDatabase,
				"database connection is unavailable: " + err.Error(),
				"Verify database connectivity; the server will retry the connection automatically.",
				err
		}
		oldDB := db
		s.SetDB(recovered)
		db = recovered
		if oldDB != nil && oldDB != recovered {
			_ = oldDB.Close()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = db.PingContext(ctx)
		cancel()
		if err != nil {
			return maintenanceCodeDatabase,
				"database connection failed after recovery: " + err.Error(),
				"Verify database connectivity; the server will retry the connection automatically.",
				err
		}
	}
	if db != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		writeErr := db.Write(ctx, func(tx *sql.Tx) error {
			key := fmt.Sprintf("maintenance-probe-%d", time.Now().UnixNano())
			if _, err := tx.ExecContext(ctx, `INSERT INTO server_state(key, value, updated_at) VALUES(?, 'ok', CURRENT_TIMESTAMP)`, key); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `DELETE FROM server_state WHERE key = ?`, key)
			return err
		})
		cancel()
		if writeErr != nil {
			return maintenanceCodeDatabase,
				"database read/write probe failed: " + writeErr.Error(),
				"Verify database connectivity and write permissions; the server will retry automatically.",
				writeErr
		}
	}
	if err := s.probeDataDirWritable(); err != nil {
		return maintenanceCodeDataDir,
			"data directory is not writable: " + err.Error(),
			"Check free disk space and the ownership and permissions of the data directory.",
			err
	}
	return "", "", "", nil
}

func (s *Server) cleanupDiskPressure() {
	if s.diskUsageFunc == nil || s.maintenanceCleanup == nil || s.DataDir == "" {
		return
	}
	_, usedPercent, err := s.diskUsageFunc(s.DataDir)
	if err != nil {
		log.Printf("maintenance: disk usage check failed: %v", err)
		return
	}
	threshold := 90
	if s.config != nil && s.config.Server.Maintenance.Cleanup.DiskThreshold > 0 {
		threshold = s.config.Server.Maintenance.Cleanup.DiskThreshold
	}
	if usedPercent <= threshold {
		return
	}
	freed, cleanupErr := s.maintenanceCleanup()
	if cleanupErr != nil {
		log.Printf("maintenance: disk-pressure cleanup freed %d bytes with errors: %v", freed, cleanupErr)
		return
	}
	log.Printf("maintenance: disk-pressure cleanup freed %d bytes", freed)
}

// probeDataDirWritable creates and removes a probe file so a full disk or a
// permissions change is detected before a real write fails.
func (s *Server) probeDataDirWritable() error {
	if s.DataDir == "" {
		return nil
	}
	probe := filepath.Join(s.DataDir, ".write-probe")
	file, err := os.OpenFile(probe, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := file.WriteString("ok\n")
	closeErr := file.Close()
	removeErr := os.Remove(probe)
	return errors.Join(writeErr, closeErr, removeErr)
}

// MaintenanceMiddleware rejects writes while maintenance mode is active. When
// the required database is unavailable, it also blocks non-health reads so no
// handler can reach an absent or incomplete schema.
func (s *Server) MaintenanceMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		database := s.database()
		databaseSyncing := database != nil && database.DatabaseSyncing()
		databaseUnavailable := database == nil && s.HealthHandler != nil && s.HealthHandler.DBRequired
		if databaseUnavailable && isHealthStatusPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		if (!s.MaintenanceActive() && !databaseSyncing && !databaseUnavailable) ||
			(isReadOnlyMethod(r.Method) && !databaseUnavailable) {
			next.ServeHTTP(w, r)
			return
		}
		retryAfter := "30"
		code := s.MaintenanceCode()
		if code == "" && databaseUnavailable {
			code = maintenanceCodeDatabase
		}
		if databaseSyncing {
			retryAfter = "5"
			code = maintenanceCodeDatabaseSync
		}
		w.Header().Set("Retry-After", retryAfter)
		w.Header().Set("X-Maintenance-Mode", "true")
		if code != "" {
			w.Header().Set("X-Maintenance-Reason", code)
		}
		writeMaintenanceRejection(w, r, code)
	})
}

func isHealthStatusPath(path string) bool {
	return path == "/server/healthz" || path == "/healthz" ||
		path == "/api/healthz" || isVersionedAPISuffix(path, "server/healthz")
}

// isReadOnlyMethod reports whether the method is safe under RFC 9110 and so is
// still permitted while the server is read-only.
func isReadOnlyMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	default:
		return false
	}
}

// writeMaintenanceRejection emits the content-negotiated 503 body. Browser
// requests use the shared error renderer, whose minimal fallback still
// guarantees a response if rendering fails (AI.md PART 16).
// The full reason string is deliberately omitted — it names internal subsystems
// and belongs in the logs and the authenticated status endpoint only; only the
// coarse reason code reaches the client, per AI.md PART 12.
func writeMaintenanceRejection(w http.ResponseWriter, r *http.Request, code string) {
	if detectClientType(r) == "html" {
		writeNegotiatedError(w, r, http.StatusServiceUnavailable, "MAINTENANCE", i18n.T(r.Context(), "errors.maintenance_mode"))
		return
	}
	w.Header().Set("Content-Type", jsonMediaType)
	response := map[string]any{
		"ok":      false,
		"error":   "MAINTENANCE",
		"message": i18n.T(r.Context(), "errors.maintenance_mode"),
	}
	if code != "" {
		response["details"] = map[string]any{"reason": code, "self_healing": true}
	}
	body, err := publicjson.Marshal(response, false)
	if err != nil {
		http.Error(w, i18n.T(r.Context(), "errors.maintenance_mode"), http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write(body)
}
