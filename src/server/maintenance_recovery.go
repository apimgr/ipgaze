package server

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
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
	if s.config != nil && !s.config.Server.Maintenance.Notify.OnExit {
		if removeErr := os.Remove(path); removeErr != nil && !os.IsNotExist(removeErr) {
			log.Printf("maintenance: could not clear exhausted state: %v", removeErr)
		}
		return
	}
	if s.emailMgr != nil && s.emailMgr.IsEnabled() && s.config != nil && s.config.Server.Contact.Admin.Email != "" {
		appName := strings.TrimSpace(s.config.Server.Branding.Title)
		if appName == "" {
			appName = "IPGaze"
		}
		if err := s.emailMgr.SendTemplate("maintenance_recovered", []string{s.config.Server.Contact.Admin.Email}, map[string]string{
			"app_name": appName,
			"message":  "The operator restart restored the server. The service is healthy.",
			"time":     time.Now().UTC().Format(time.RFC3339),
		}); err != nil {
			log.Printf("maintenance: recovery notification failed: %v", err)
			return
		}
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		log.Printf("maintenance: could not clear exhausted state: %v", err)
	}
}

func (s *Server) notifyMaintenanceEvent(event, message string) {
	if s.emailMgr == nil || !s.emailMgr.IsEnabled() || s.config == nil || s.config.Server.Contact.Admin.Email == "" {
		return
	}
	appName := strings.TrimSpace(s.config.Server.Branding.Title)
	if appName == "" {
		appName = "IPGaze"
	}
	if err := s.emailMgr.SendLocalizedTemplate("security_alert", s.config.Lang, []string{s.config.Server.Contact.Admin.Email}, map[string]string{
		"app_name": appName,
		"app_url":  s.config.Server.BaseURL,
		"fqdn":     s.config.Server.FQDN,
		"event":    event,
		"ip":       "",
		"message":  message,
		"time":     time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		log.Printf("maintenance: notification %s failed: %v", event, err)
	}
}
