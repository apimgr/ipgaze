package run

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/common/httpretry"
	"github.com/apimgr/ipgaze/src/common/i18n"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/db"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/paths"
	"github.com/apimgr/ipgaze/src/scheduler"
)

// handleSchedulerMaintenance implements the scheduler inspection commands.
// A scheduler with registered task functions may be supplied by the server
// startup path to support the run command in this short-lived CLI process.
func handleSchedulerMaintenance(args []string, configDir, logsDir, pidFile string, cfg *config.AppConfig, portFlag, lang string) {
	handleSchedulerMaintenanceWithScheduler(args, configDir, logsDir, pidFile, cfg, nil, portFlag, false, lang)
}

func handleSchedulerMaintenanceWithScheduler(args []string, configDir, logsDir, pidFile string, cfg *config.AppConfig, taskScheduler *scheduler.Scheduler, portFlag string, authorizationChecked bool, lang string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, i18n.Translate(lang, "cli.scheduler_usage"))
		os.Exit(exUsage)
	}
	command := strings.ToLower(args[0])
	needsID := command != "list"
	if (needsID && len(args) != 2) || (!needsID && len(args) != 1) {
		fmt.Fprintln(os.Stderr, i18n.Translate(lang, "cli.scheduler_usage"))
		os.Exit(exUsage)
	}
	if command != "list" && command != "show" && command != "history" && command != "enable" && command != "disable" && command != "run" {
		fmt.Fprintln(os.Stderr, i18n.TranslateFormat(lang, "cli.scheduler_unknown", "command", command))
		os.Exit(exUsage)
	}
	if !authorizationChecked && !requireOperatorAuth(cfg, i18n.Translate(lang, "cli.scheduler_auth_prompt")) {
		fmt.Fprintln(os.Stderr, i18n.Translate(lang, "cli.scheduler_auth"))
		os.Exit(exNoPerm)
	}
	dbConn, err := openMaintenanceDB(cfg, paths.GetDirectories())
	if err != nil {
		fmt.Fprintln(os.Stderr, schedulerCLIError(lang, "open_database", err))
		os.Exit(exIoErr)
	}
	defer func() {
		if closeErr := dbConn.Close(); closeErr != nil {
			log.Printf("scheduler CLI: close database: %v", closeErr)
		}
	}()
	stateScheduler := taskScheduler
	if stateScheduler == nil {
		stateScheduler, err = scheduler.NewScheduler(dbConn, schedulerConfigFromConfig(cfg.Scheduler))
		if err != nil {
			fmt.Fprintln(os.Stderr, schedulerCLIError(lang, "initialize", err))
			os.Exit(exIoErr)
		}
	}
	if command == "enable" || command == "disable" {
		setEnabled := command == "enable"
		id := args[1]
		if !setEnabled && !schedulerCLITaskSkippable(id) {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(lang, "cli.scheduler_task_cannot_disable", "task", id))
			os.Exit(exNoPerm)
		}
		old, found, getErr := schedulerCLIEnabled(dbConn, id)
		if getErr != nil {
			fmt.Fprintln(os.Stderr, schedulerCLIError(lang, "read_task", getErr))
			os.Exit(exIoErr)
		}
		if !found {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(lang, "cli.scheduler_task_not_found", "task", id))
			os.Exit(exUsage)
		}
		if err := writeSchedulerEnabled(configDir, id, setEnabled); err != nil {
			fmt.Fprintln(os.Stderr, schedulerCLIError(lang, "update_config", err))
			os.Exit(exIoErr)
		}
		if _, updateErr := dbConn.Exec(`UPDATE scheduler_tasks SET enabled=? WHERE id=?`, setEnabled, id); updateErr != nil {
			if rollbackErr := writeSchedulerEnabled(configDir, id, old); rollbackErr != nil {
				fmt.Fprintln(os.Stderr, schedulerCLIError(lang, "rollback_config", rollbackErr))
			}
			fmt.Fprintln(os.Stderr, schedulerCLIError(lang, "update_database", updateErr))
			os.Exit(exIoErr)
		}
		if manager, logErr := newSchedulerAuditManager(logsDir, cfg); logErr == nil {
			event := "scheduler.task_enabled"
			if !setEnabled {
				event = "scheduler.task_disabled"
			}
			manager.WriteAuditEvent("", event, "scheduler", "info", "success", maintenanceOperatorIP(), map[string]any{"task": id, "source": "cli", "old_enabled": old, "new_enabled": setEnabled})
			manager.Close()
		} else {
			fmt.Fprintln(os.Stderr, schedulerCLIError(lang, "audit_logger", logErr))
			os.Exit(exIoErr)
		}
		statusKey := "cli.scheduler_status_disabled"
		if setEnabled {
			statusKey = "cli.scheduler_status_enabled"
		}
		fmt.Println(i18n.TranslateFormat(lang, "cli.scheduler_task_status", "task", id, "status", i18n.Translate(lang, statusKey)))
		return
	}

	if command == "list" {
		states, stateErr := stateScheduler.GetTaskStates()
		if stateErr != nil {
			fmt.Fprintln(os.Stderr, schedulerCLIError(lang, "list_tasks", stateErr))
			os.Exit(exIoErr)
		}
		fmt.Printf("%-24s %-24s %-12s %-20s %-20s %s\n", i18n.Translate(lang, "cli.scheduler_col_task"), i18n.Translate(lang, "cli.scheduler_col_schedule"), i18n.Translate(lang, "cli.scheduler_col_status"), i18n.Translate(lang, "cli.scheduler_col_last_run"), i18n.Translate(lang, "cli.scheduler_col_next_run"), i18n.Translate(lang, "cli.scheduler_col_runs_failures"))
		for _, state := range states {
			fmt.Printf("%-24s %-24s %-12s %-20s %-20s %d/%d\n", state.ID, state.Schedule, schedulerCLIStatus(lang, state), schedulerCLITime(state.LastRun, lang), schedulerCLITime(state.NextRun, lang), state.RunCount, state.FailCount)
		}
		return
	}
	if command == "show" {
		state, ok, stateErr := schedulerCLIState(dbConn, args[1])
		if stateErr != nil {
			fmt.Fprintln(os.Stderr, schedulerCLIError(lang, "show_task", stateErr))
			os.Exit(exIoErr)
		}
		if !ok {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(lang, "cli.scheduler_task_not_found", "task", args[1]))
			os.Exit(exUsage)
		}
		enabledLabel := i18n.Translate(lang, "cli.scheduler_status_disabled")
		if state.Enabled {
			enabledLabel = i18n.Translate(lang, "cli.scheduler_status_enabled")
		}
		fmt.Println(i18n.TranslateFormat(lang, "cli.scheduler_details", "name", state.Name, "id", state.ID, "enabled", enabledLabel, "schedule", state.Schedule, "status", schedulerCLIStatus(lang, state), "last_run", schedulerCLITime(state.LastRun, lang), "next_run", schedulerCLITime(state.NextRun, lang), "successes", fmt.Sprint(state.RunCount), "failures", fmt.Sprint(state.FailCount)))
		if state.LastError != "" {
			fmt.Println(i18n.TranslateFormat(lang, "cli.scheduler_last_error", "error", state.LastError))
		}
		return
	}
	if command == "history" {
		if err := schedulerCLIHistory(dbConn, args[1], lang); err != nil {
			fmt.Fprintln(os.Stderr, schedulerCLIError(lang, "history", err))
			os.Exit(exIoErr)
		}
		return
	}
	if command == "run" {
		var previousHistoryID int64
		if err := dbConn.QueryRow(`SELECT COALESCE(MAX(id),0) FROM scheduler_history WHERE task_id=?`, args[1]).Scan(&previousHistoryID); err != nil {
			fmt.Fprintln(os.Stderr, schedulerCLIError(lang, "read_history", err))
			os.Exit(exIoErr)
		}
		if taskScheduler != nil {
			taskScheduler.SetLockOwner(fmt.Sprintf("cli:%d", os.Getpid()))
			if err := taskScheduler.RunNow(args[1]); err != nil {
				fmt.Fprintln(os.Stderr, schedulerCLIError(lang, "run_task", err))
				os.Exit(exUsage)
			}
		} else {
			if !maintenanceServerRunning(pidFile, cfg, portFlag) {
				fmt.Fprintln(os.Stderr, i18n.Translate(lang, "cli.scheduler_run_requires_server"))
				os.Exit(exIoErr)
			}
			result, queueErr := dbConn.Exec(`UPDATE scheduler_tasks SET next_run=? WHERE id=? AND enabled=1 AND locked_by IS NULL`, time.Now().Unix(), args[1])
			if queueErr != nil {
				fmt.Fprintln(os.Stderr, schedulerCLIError(lang, "queue_run", queueErr))
				os.Exit(exIoErr)
			}
			changed, rowsErr := result.RowsAffected()
			if rowsErr != nil {
				fmt.Fprintln(os.Stderr, schedulerCLIError(lang, "queue_run", rowsErr))
				os.Exit(exIoErr)
			}
			if changed != 1 {
				state, found, stateErr := schedulerCLIState(dbConn, args[1])
				if stateErr != nil {
					fmt.Fprintln(os.Stderr, schedulerCLIError(lang, "read_task", stateErr))
					os.Exit(exIoErr)
				}
				if !found {
					fmt.Fprintln(os.Stderr, i18n.TranslateFormat(lang, "cli.scheduler_task_not_found", "task", args[1]))
					os.Exit(exUsage)
				}
				if !state.Enabled {
					fmt.Fprintln(os.Stderr, i18n.TranslateFormat(lang, "cli.scheduler_task_disabled", "task", args[1]))
					os.Exit(exUsage)
				}
				fmt.Fprintln(os.Stderr, i18n.TranslateFormat(lang, "cli.scheduler_task_running", "task", args[1]))
				os.Exit(exTempFail)
			}
		}
		status, err := waitSchedulerCLIRun(dbConn, args[1], previousHistoryID)
		if err != nil {
			fmt.Fprintln(os.Stderr, schedulerCLIError(lang, "run_task", err))
			os.Exit(exIoErr)
		}
		if manager, logErr := newSchedulerAuditManager(logsDir, cfg); logErr == nil {
			result := "success"
			if status != string(scheduler.TaskStatusSuccess) {
				result = "failure"
			}
			manager.WriteAuditEvent("", "scheduler.task_run", "scheduler", "info", result, maintenanceOperatorIP(), map[string]any{"task": args[1], "source": "cli", "status": status})
			manager.Close()
		} else {
			fmt.Fprintln(os.Stderr, schedulerCLIError(lang, "audit_logger", logErr))
			os.Exit(exIoErr)
		}
		fmt.Println(i18n.TranslateFormat(lang, "cli.scheduler_finished", "task", args[1], "status", schedulerCLITranslateStatus(lang, status)))
	}
}

func schedulerCLITaskSkippable(id string) bool {
	switch id {
	case "ssl_renewal", "security_cleanup", "keyserver_retry", "token_cleanup", "ip_block_cleanup", "log_rotation", "healthcheck_self", "health_probe", "tor_health", "i2p_health":
		return false
	default:
		return true
	}
}

func maintenanceServerRunning(pidFile string, cfg *config.AppConfig, portFlag string) bool {
	if running, _, err := paths.CheckPIDFile(pidFile); err == nil && running {
		port, _ := parsePortSpec(resolveServerPort(portFlag, cfg))
		return port != "" && checkHealth(port) == nil
	}
	port, _ := parsePortSpec(resolveServerPort(portFlag, cfg))
	return port != "" && checkHealth(port) == nil
}

func checkSchedulerFeatureHealth(ctx context.Context, portFlag string, cfg *config.AppConfig, feature string) (retErr error) {
	port, _ := parsePortSpec(resolveServerPort(portFlag, cfg))
	if port == "" {
		return errors.New("server health endpoint is unavailable")
	}
	client := &http.Client{Timeout: 5 * time.Second}
	request, requestErr := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%s/server/healthz", port), nil)
	if requestErr != nil {
		return requestErr
	}
	request.Header.Set("User-Agent", commonversion.ServerUserAgent())
	response, requestErr := httpretry.Do(ctx, client, request, 3, time.Second, true)
	if requestErr != nil {
		return fmt.Errorf("read server health: %w", requestErr)
	}
	defer func() {
		if closeErr := response.Body.Close(); closeErr != nil && retErr == nil {
			retErr = fmt.Errorf("close server health response: %w", closeErr)
		}
	}()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("server health returned HTTP %d", response.StatusCode)
	}
	var health struct {
		Checks map[string]string `json:"checks"`
	}
	if decodeErr := json.NewDecoder(response.Body).Decode(&health); decodeErr != nil {
		return fmt.Errorf("decode server health: %w", decodeErr)
	}
	status, exists := health.Checks[feature]
	if !exists || status != "ok" {
		return fmt.Errorf("%s health status is %q", feature, status)
	}
	return nil
}

func schedulerCLIState(dbConn *db.Store, id string) (scheduler.TaskState, bool, error) {
	var state scheduler.TaskState
	var lastRun, nextRun sql.NullInt64
	var status, lastError sql.NullString
	err := dbConn.QueryRow(`SELECT id,name,schedule,last_run,last_status,last_error,next_run,run_count,fail_count,enabled FROM scheduler_tasks WHERE id=?`, id).Scan(&state.ID, &state.Name, &state.Schedule, &lastRun, &status, &lastError, &nextRun, &state.RunCount, &state.FailCount, &state.Enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return state, false, nil
	}
	if err != nil {
		return state, false, err
	}
	if lastRun.Valid {
		value := time.Unix(lastRun.Int64, 0)
		state.LastRun = &value
	}
	if nextRun.Valid {
		value := time.Unix(nextRun.Int64, 0)
		state.NextRun = &value
	}
	if status.Valid {
		state.LastStatus = scheduler.TaskStatus(status.String)
	}
	if lastError.Valid {
		state.LastError = lastError.String
	}
	return state, true, nil
}

func schedulerCLIEnabled(dbConn *db.Store, id string) (bool, bool, error) {
	var enabled bool
	err := dbConn.QueryRow(`SELECT enabled FROM scheduler_tasks WHERE id=?`, id).Scan(&enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	return enabled, err == nil, err
}

func schedulerCLIHistory(dbConn *db.Store, id, lang string) (retErr error) {
	rows, err := dbConn.Query(`SELECT started_at,finished_at,status,error,duration_ms FROM scheduler_history WHERE task_id=? ORDER BY started_at DESC LIMIT 50`, id)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && retErr == nil {
			retErr = closeErr
		}
	}()
	fmt.Printf("%-20s %-14s %-12s %s\n", i18n.Translate(lang, "cli.scheduler_col_started"), i18n.Translate(lang, "cli.scheduler_col_duration"), i18n.Translate(lang, "cli.scheduler_col_status"), i18n.Translate(lang, "cli.scheduler_col_details"))
	for rows.Next() {
		var started int64
		var finished, duration sql.NullInt64
		var status string
		var detail sql.NullString
		if err := rows.Scan(&started, &finished, &status, &detail, &duration); err != nil {
			return err
		}
		elapsed := "-"
		if duration.Valid {
			elapsed = (time.Duration(duration.Int64) * time.Millisecond).String()
		}
		message := ""
		if detail.Valid {
			message = detail.String
		}
		fmt.Printf("%-20s %-14s %-12s %s\n", i18n.FormatClientTime(time.Unix(started, 0), lang), elapsed, schedulerCLITranslateStatus(lang, status), message)
	}
	return rows.Err()
}

func schedulerCLIStatus(lang string, state scheduler.TaskState) string {
	if state.LastStatus == scheduler.TaskStatusRunning {
		return i18n.Translate(lang, "cli.scheduler_status_running")
	}
	if !state.Enabled {
		return i18n.Translate(lang, "cli.scheduler_status_disabled")
	}
	if state.LastStatus == "" {
		return i18n.Translate(lang, "cli.scheduler_status_pending")
	}
	return schedulerCLITranslateStatus(lang, string(state.LastStatus))
}

func schedulerCLITranslateStatus(lang, status string) string {
	switch scheduler.TaskStatus(status) {
	case scheduler.TaskStatusRunning, scheduler.TaskStatusSuccess, scheduler.TaskStatusFailed, scheduler.TaskStatusSkipped, scheduler.TaskStatusInterrupted:
		return i18n.Translate(lang, "cli.scheduler_status_"+status)
	default:
		return i18n.Translate(lang, "cli.scheduler_status_unknown")
	}
}

func schedulerCLIError(lang, operation string, err error) string {
	return i18n.TranslateFormat(lang, "cli.scheduler_error", "operation", i18n.Translate(lang, "cli.scheduler_op_"+operation), "error", err.Error())
}

func schedulerCLITime(value *time.Time, lang string) string {
	if value == nil {
		return "-"
	}
	return i18n.FormatClientTime(*value, lang)
}

func waitSchedulerCLIRun(dbConn *db.Store, id string, previousHistoryID int64) (string, error) {
	deadline := time.Now().Add(24 * time.Hour)
	for time.Now().Before(deadline) {
		var historyID sql.NullInt64
		if err := dbConn.QueryRow(`SELECT MAX(id) FROM scheduler_history WHERE task_id=?`, id).Scan(&historyID); err != nil {
			return "", err
		}
		if historyID.Valid && historyID.Int64 > previousHistoryID {
			var status string
			var lockedBy sql.NullString
			if err := dbConn.QueryRow(`SELECT last_status,locked_by FROM scheduler_tasks WHERE id=?`, id).Scan(&status, &lockedBy); err != nil {
				return "", err
			}
			if !lockedBy.Valid {
				return status, nil
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return "", fmt.Errorf("timed out waiting for task lock to be released")
}

func writeSchedulerEnabled(configDir, taskID string, enabled bool) error {
	key := "scheduler." + taskID + ".enabled"
	return config.SetBooleanConfigValue(configDir, key, enabled)
}

func newSchedulerAuditManager(logsDir string, cfg *config.AppConfig) (*applog.Manager, error) {
	return applog.NewManager(logsDir, buildLogConfig(cfg))
}
