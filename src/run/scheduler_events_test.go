package run

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/scheduler"
)

func TestWriteSchedulerTaskFailureAudit(t *testing.T) {
	t.Run("records a task without a dedicated failure event", func(t *testing.T) {
		logDir := t.TempDir()
		manager, err := log.NewManager(logDir, log.DefaultConfig())
		if err != nil {
			t.Fatalf("create log manager: %v", err)
		}
		writeSchedulerTaskFailureAudit(manager, &scheduler.Task{ID: "token_cleanup", Name: "Token Cleanup"}, errors.New("database cleanup failed"))
		manager.Close()
		contents, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
		if err != nil {
			t.Fatalf("read audit log: %v", err)
		}
		if !strings.Contains(string(contents), `"event_code":"scheduler.task_failed"`) || !strings.Contains(string(contents), `"task_id":"token_cleanup"`) || !strings.Contains(string(contents), `"task_name":"Token Cleanup"`) || !strings.Contains(string(contents), `"error":"database cleanup failed"`) {
			t.Fatalf("scheduler failure audit event missing: %s", contents)
		}
	})

	for _, test := range []struct {
		taskID string
		name   string
	}{
		{taskID: "backup_daily", name: "Daily Backup"},
		{taskID: "backup_hourly", name: "Hourly Backup"},
	} {
		t.Run(test.taskID+" emits only subsystem failure audit", func(t *testing.T) {
			logDir := t.TempDir()
			manager, err := log.NewManager(logDir, log.DefaultConfig())
			if err != nil {
				t.Fatalf("create log manager: %v", err)
			}
			failure := backupTaskFailure(manager, test.taskID, errors.New("archive creation failed"))
			writeSchedulerTaskFailureAudit(manager, &scheduler.Task{ID: test.taskID, Name: test.name}, failure)
			manager.Close()
			contents, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
			if err != nil {
				t.Fatalf("read audit log: %v", err)
			}
			if !strings.Contains(string(contents), `"event_code":"backup.failed"`) {
				t.Fatalf("backup failure audit event missing: %s", contents)
			}
			if strings.Contains(string(contents), `"event_code":"scheduler.task_failed"`) {
				t.Fatalf("backup failure was duplicated by scheduler audit: %s", contents)
			}
		})
	}
}

func TestBackupDailyFailureWritesBackupFailureAudit(t *testing.T) {
	logDir := t.TempDir()
	manager, err := log.NewManager(logDir, log.DefaultConfig())
	if err != nil {
		t.Fatalf("create log manager: %v", err)
	}
	wantErr := errors.New("snapshot capture failed")
	gotErr := backupDailyFailure(manager, wantErr)
	manager.Close()
	if !errors.Is(gotErr, wantErr) {
		t.Fatalf("backupDailyFailure error = %v, want to wrap %v", gotErr, wantErr)
	}
	contents, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if !strings.Contains(string(contents), `"event_code":"backup.failed"`) || !strings.Contains(string(contents), "snapshot capture failed") {
		t.Fatalf("backup failure audit event missing its error: %s", contents)
	}
}

func TestSanitizeAuditErrorRedactsConfiguredSecrets(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Database.Password = "database-secret-value"
	err := errors.New("database failed with database-secret-value\nretry needed")
	if got := sanitizeAuditError(cfg, err); got != "database failed with xxxxx retry needed" {
		t.Fatalf("sanitizeAuditError() = %q, want redacted single-line message", got)
	}
}

func TestEmailTestSampleVariablesUseCanonicalRecoveryTime(t *testing.T) {
	variables := emailTestSampleVariables(config.DefaultConfig())
	if variables["recovered_at"] == "" {
		t.Fatal("maintenance recovery preview is missing recovered_at")
	}
	if _, exists := variables["recovery_time"]; exists {
		t.Fatal("maintenance recovery preview uses unsupported recovery_time")
	}
	if variables["reason"] != "signal" {
		t.Fatalf("shutdown preview reason = %q, want the permitted signal value", variables["reason"])
	}
}
