package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/config"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/google/uuid"
)

type maintenanceEpisode struct {
	EpisodeID string `json:"episode_id"`
	Reason    string `json:"reason"`
	Since     string `json:"since"`
	Phase     string `json:"phase"`
}

func (s *Server) maintenanceStatePath() string {
	if s.DataDir == "" {
		return ""
	}
	return filepath.Join(s.DataDir, "maintenance-state.json")
}

func maintenanceAdminRecipient(cfg *config.AppConfig) string {
	if cfg == nil || strings.TrimSpace(cfg.Server.Contact.Admin.Email) == "" {
		return ""
	}
	return config.ResolveContactRoleForFQDN(cfg, "admin", netutil.GetFQDN()).Email
}

func (s *Server) openMaintenanceEpisode(reason string, since time.Time) error {
	if s.DataDir == "" {
		return errors.New("data directory is unavailable")
	}
	id, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("create episode ID: %w", err)
	}
	episode := maintenanceEpisode{EpisodeID: id.String(), Reason: reason, Since: since.UTC().Format(time.RFC3339Nano), Phase: "open"}
	if err := s.writeMaintenanceEpisode(episode); err != nil {
		return err
	}
	s.maintenance.mu.Lock()
	s.maintenance.episodeID = episode.EpisodeID
	s.maintenance.episodeDisk = false
	s.maintenance.mu.Unlock()
	return nil
}

func (s *Server) resumeMaintenanceEpisode() error {
	if s.maintenance.active.Load() {
		return nil
	}
	path := s.maintenanceStatePath()
	if path == "" {
		return nil
	}
	episode, err := readMaintenanceEpisode(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		if _, statErr := os.Lstat(path); statErr == nil {
			s.maintenance.mu.Lock()
			s.maintenance.code = maintenanceCodeDatabase
			s.maintenance.reason = "durable maintenance state is unreadable"
			s.maintenance.guidance = "Repair the maintenance state file and resolve the critical health check."
			s.maintenance.durable = false
			s.maintenance.active.Store(true)
			s.maintenance.mu.Unlock()
		}
		return err
	}
	if episode.Phase == "notification_attempted" || episode.Phase == "notification_suppressed" {
		return s.removeMaintenanceEpisode()
	}
	if episode.Phase != "open" {
		return errors.New("maintenance episode phase is invalid")
	}
	parsedID, err := uuid.Parse(episode.EpisodeID)
	if err != nil || parsedID.Version() != 7 || episode.Reason == "" {
		return errors.New("maintenance episode state is invalid")
	}
	since, err := time.Parse(time.RFC3339Nano, episode.Since)
	if err != nil || since.After(time.Now().UTC()) {
		return errors.New("maintenance episode timestamp is invalid")
	}
	s.maintenance.mu.Lock()
	s.maintenance.code = episode.Reason
	s.maintenance.reason = "maintenance recovery after operator restart"
	s.maintenance.guidance = "Review the critical health checks and resolve the reported cause."
	s.maintenance.since = since
	s.maintenance.attempts = 0
	s.maintenance.exhausted = false
	s.maintenance.lastAttempt = time.Time{}
	s.maintenance.nextAttempt = time.Now().Add(s.maintenanceInterval())
	s.maintenance.episodeID = episode.EpisodeID
	s.maintenance.episodeDisk = true
	s.maintenance.durable = true
	s.maintenance.active.Store(true)
	s.maintenance.mu.Unlock()
	return nil
}

func readMaintenanceEpisode(path string) (maintenanceEpisode, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return maintenanceEpisode{}, err
	}
	var episode maintenanceEpisode
	if err := json.Unmarshal(data, &episode); err != nil {
		return maintenanceEpisode{}, fmt.Errorf("parse maintenance episode: %w", err)
	}
	return episode, nil
}

func (s *Server) writeMaintenanceEpisode(episode maintenanceEpisode) error {
	path := s.maintenanceStatePath()
	if path == "" {
		return errors.New("data directory is unavailable")
	}
	if err := os.MkdirAll(s.DataDir, 0o700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	data, err := json.Marshal(episode)
	if err != nil {
		return fmt.Errorf("encode maintenance episode: %w", err)
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(s.DataDir, ".maintenance-state-*")
	if err != nil {
		return fmt.Errorf("create maintenance state temporary file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace maintenance state: %w", err)
	}
	return syncMaintenanceDirectory(s.DataDir)
}

func syncMaintenanceDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}

func (s *Server) removeMaintenanceEpisode() error {
	path := s.maintenanceStatePath()
	if path == "" {
		return nil
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return syncMaintenanceDirectory(s.DataDir)
}

func (s *Server) completeMaintenanceEpisode(episodeID string, fromDisk bool, reason string) bool {
	path := s.maintenanceStatePath()
	if path == "" {
		return true
	}
	episode, err := readMaintenanceEpisode(path)
	if err != nil {
		log.Printf("maintenance: could not read durable episode state: %v", err)
		return false
	}
	if episodeID == "" {
		episodeID = episode.EpisodeID
	}
	if episodeID != episode.EpisodeID {
		log.Printf("maintenance: durable episode ID changed during recovery")
		return false
	}
	if episode.Phase != "open" && episode.Phase != "notification_attempted" && episode.Phase != "notification_suppressed" {
		log.Printf("maintenance: durable episode phase is invalid")
		return false
	}
	cause := "self_healing"
	if fromDisk {
		cause = "operator_restart"
	}
	since, _ := time.Parse(time.RFC3339Nano, episode.Since)
	details := map[string]any{"cause": cause, "episode_id": episodeID, "reason": reason}
	if !since.IsZero() {
		details["duration"] = time.Since(since).Round(time.Second).String()
	}
	if s.logManager == nil {
		log.Printf("maintenance: audit writer is unavailable; recovery remains pending")
		return false
	}
	if _, err := s.logManager.WriteAuditIfAbsent(applog.AuditEvent{
		Event: "server.maintenance_exited", Category: "server", Severity: "info",
		Actor: applog.AuditActor{Type: "system"}, Result: "success", Reason: cause, Details: details,
	}, "episode_id", episodeID); err != nil {
		log.Printf("maintenance: could not append recovery audit event: %v", err)
		return false
	}
	if episode.Phase == "open" {
		shouldNotify := s.config != nil && s.config.Notify.Email.Events.Has("maintenance_recovered") && s.emailMgr != nil && s.emailMgr.IsEnabled() && maintenanceAdminRecipient(s.config) != ""
		if shouldNotify {
			episode.Phase = "notification_attempted"
		} else {
			episode.Phase = "notification_suppressed"
		}
		if err := s.writeMaintenanceEpisode(episode); err != nil {
			log.Printf("maintenance: could not persist recovery notification phase: %v", err)
			return false
		}
		if shouldNotify {
			if !s.sendMaintenanceRecoveredEmail(cause) {
				log.Printf("maintenance: recovery email delivery failed; it will not be retried")
			}
		}
	}
	if err := s.removeMaintenanceEpisode(); err != nil {
		log.Printf("maintenance: could not clear completed episode state: %v", err)
		return false
	}
	return true
}

func (s *Server) notifyMaintenanceRecovered(_ bool) {
	if !s.completeMaintenanceEpisode("", true, "operator_restart") {
		log.Printf("maintenance: durable recovery remains pending")
	}
}

func (s *Server) sendMaintenanceRecoveredEmail(cause string) bool {
	if s.config != nil && !s.config.Notify.Email.Events.Has("maintenance_recovered") {
		return true
	}
	if s.emailMgr == nil || !s.emailMgr.IsEnabled() || s.config == nil {
		return true
	}
	recipient := maintenanceAdminRecipient(s.config)
	if recipient == "" {
		return true
	}
	appName := strings.TrimSpace(s.config.Server.Branding.Title)
	if appName == "" {
		appName = "IPGaze"
	}
	language := strings.TrimSpace(s.config.Server.I18n.DefaultLanguage)
	if language == "" {
		language = "en"
	}
	status := "degraded"
	if s.HealthHandler != nil && s.HealthHandler.HealthSnapshot().Status == "healthy" {
		status = "healthy"
	}
	if err := s.emailMgr.SendLocalizedTemplate("maintenance_recovered", language, []string{recipient}, map[string]string{
		"app_name":     appName,
		"cause":        cause,
		"recovered_at": i18n.FormatTimeInZone(time.Now(), language, i18n.ServerTimeZone()),
		"status":       status,
	}); err != nil {
		log.Printf("maintenance: recovery notification failed: %v", err)
		return false
	}
	return true
}

func (s *Server) notifyMaintenanceTemplate(templateName string, vars map[string]string) {
	if s.emailMgr == nil || !s.emailMgr.IsEnabled() || s.config == nil {
		return
	}
	recipient := maintenanceAdminRecipient(s.config)
	if recipient == "" {
		return
	}
	appName := strings.TrimSpace(s.config.Server.Branding.Title)
	if appName == "" {
		appName = "IPGaze"
	}
	resolvedURL, _ := netutil.BuildStartupURL("")
	vars["app_name"] = appName
	vars["app_url"] = resolvedURL
	if err := s.emailMgr.SendLocalizedTemplate(templateName, operatorEmailLanguage(s.config), []string{recipient}, vars); err != nil {
		log.Printf("maintenance: notification %s failed: %v", templateName, err)
	}
}

func operatorEmailLanguage(cfg *config.AppConfig) string {
	if cfg == nil {
		return "en"
	}
	if language := strings.TrimSpace(cfg.Server.I18n.DefaultLanguage); language != "" {
		return language
	}
	return "en"
}
