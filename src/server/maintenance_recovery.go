package server

import (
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
)

func (s *Server) maintenanceExhaustedPath() string {
	if s.DataDir == "" {
		return ""
	}
	return filepath.Join(s.DataDir, ".maintenance-exhausted")
}

func maintenanceAdminRecipient(cfg *config.AppConfig) string {
	if cfg == nil || strings.TrimSpace(cfg.Server.Contact.Admin.Email) == "" {
		return ""
	}
	return config.ResolveContactRoleForFQDN(cfg, "admin", netutil.GetFQDN()).Email
}

func (s *Server) hasMaintenanceExhaustionMarker() bool {
	path := s.maintenanceExhaustedPath()
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}

func (s *Server) markMaintenanceExhausted(attempts int, since time.Time) {
	path := s.maintenanceExhaustedPath()
	if path == "" {
		return
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		log.Printf("maintenance: could not persist exhausted state: %v", err)
		return
	}
	_, writeErr := fmt.Fprintf(file, "attempts=%d\nsince=%s\ntime=%s\n", attempts, since.UTC().Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339))
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		log.Printf("maintenance: could not persist exhausted state: %v", err)
	}
}

func (s *Server) notifyMaintenanceRecovered(auditAlreadyWritten bool) {
	path := s.maintenanceExhaustedPath()
	if path == "" {
		return
	}
	_, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		log.Printf("maintenance: could not read exhausted state: %v", err)
		return
	}
	if !auditAlreadyWritten && s.logManager != nil {
		details := map[string]any{"cause": "operator_restart"}
		if since := maintenanceMarkerSince(path); !since.IsZero() {
			details["duration"] = time.Since(since).Round(time.Second).String()
		}
		s.logManager.WriteAudit(applog.AuditEvent{
			Event: "server.maintenance_exited", Category: "server", Severity: "info",
			Actor: applog.AuditActor{Type: "system"}, Result: "success", Reason: "operator_restart",
			Details: details,
		})
	}
	delivered := s.sendMaintenanceRecoveredEmail("operator_restart")
	if !delivered {
		log.Printf("maintenance: recovery email delivery failed; it will not be retried")
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		log.Printf("maintenance: could not clear exhausted state: %v", err)
	}
}

func maintenanceMarkerSince(path string) time.Time {
	contents, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}
	}
	for _, line := range strings.Split(string(contents), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || key != "since" {
			continue
		}
		since, err := time.Parse(time.RFC3339, value)
		if err == nil && !since.After(time.Now()) {
			return since
		}
	}
	return time.Time{}
}

func (s *Server) sendMaintenanceRecoveredEmail(cause string) bool {
	if s.config != nil && !s.config.Server.Maintenance.Notify.OnExit {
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
