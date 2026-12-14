package server

import (
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/netutil"
)

func (s *Server) maintenanceExhaustedPath() string {
	if s.DataDir == "" {
		return ""
	}
	return filepath.Join(s.DataDir, ".maintenance-exhausted")
}

func (s *Server) hasMaintenanceExhaustionMarker() bool {
	path := s.maintenanceExhaustedPath()
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}

func (s *Server) markMaintenanceExhausted(attempts int) {
	path := s.maintenanceExhaustedPath()
	if path == "" {
		return
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		log.Printf("maintenance: could not persist exhausted state: %v", err)
		return
	}
	_, writeErr := fmt.Fprintf(file, "attempts=%d\ntime=%s\n", attempts, time.Now().UTC().Format(time.RFC3339))
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		log.Printf("maintenance: could not persist exhausted state: %v", err)
	}
}

func (s *Server) notifyMaintenanceRecovered() {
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
	if !s.sendMaintenanceRecoveredEmail("operator_restart") {
		return
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		log.Printf("maintenance: could not clear exhausted state: %v", err)
	}
}

func (s *Server) sendMaintenanceRecoveredEmail(cause string) bool {
	if s.emailMgr == nil || !s.emailMgr.IsEnabled() || s.config == nil {
		return true
	}
	recipient := config.ResolveContactRoleForFQDN(s.config, "admin", netutil.GetFQDN()).Email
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

func (s *Server) notifyMaintenanceEvent(event, message string) {
	if s.emailMgr == nil || !s.emailMgr.IsEnabled() || !maintenanceSecurityAlertsEnabled(s.config) {
		return
	}
	recipient := config.ResolveContactRoleForFQDN(s.config, "admin", netutil.GetFQDN()).Email
	if recipient == "" {
		return
	}
	appName := strings.TrimSpace(s.config.Server.Branding.Title)
	if appName == "" {
		appName = "IPGaze"
	}
	resolvedURL, _ := netutil.BuildStartupURL("")
	fqdn := ""
	if parsed, err := url.Parse(resolvedURL); err == nil && parsed != nil {
		fqdn = parsed.Hostname()
	}
	if err := s.emailMgr.SendLocalizedTemplate("security_alert", operatorEmailLanguage(s.config), []string{recipient}, map[string]string{
		"app_name": appName,
		"app_url":  resolvedURL,
		"fqdn":     fqdn,
		"event":    event,
		"ip":       "",
		"details":  message,
		"time":     i18n.FormatTimeInZone(time.Now(), operatorEmailLanguage(s.config), i18n.ServerTimeZone()),
	}); err != nil {
		log.Printf("maintenance: notification %s failed: %v", event, err)
	}
}

func maintenanceSecurityAlertsEnabled(cfg *config.AppConfig) bool {
	return cfg != nil && cfg.Notify.Email.Events.SecurityAlert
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
