package run

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/db"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/paths"
	"github.com/apimgr/ipgaze/src/scheduler"
	"gopkg.in/yaml.v3"
)

// handleSchedulerMaintenance implements the scheduler inspection commands.
// A scheduler with registered task functions may be supplied by the server
// startup path to support the run command in this short-lived CLI process.
func handleSchedulerMaintenance(args []string, configDir, logsDir, pidFile string, cfg *config.AppConfig, portFlag string) {
	handleSchedulerMaintenanceWithScheduler(args, configDir, logsDir, pidFile, cfg, nil, portFlag, false)
}

func handleSchedulerMaintenanceWithScheduler(args []string, configDir, logsDir, pidFile string, cfg *config.AppConfig, taskScheduler *scheduler.Scheduler, portFlag string, authorizationChecked bool) {
	if len(args) == 0 {
		fmt.Println("Usage: --maintenance scheduler <list|show|history|enable|disable|run> [task-id]")
		os.Exit(exUsage)
	}
	command := strings.ToLower(args[0])
	needsID := command != "list"
	if (needsID && len(args) != 2) || (!needsID && len(args) != 1) {
		fmt.Println("Usage: --maintenance scheduler <list|show|history|enable|disable|run> [task-id]")
		os.Exit(exUsage)
	}
	if command != "list" && command != "show" && command != "history" && command != "enable" && command != "disable" && command != "run" {
		fmt.Printf("Unknown scheduler command: %s\n", command)
		os.Exit(exUsage)
	}
	if !authorizationChecked && !requireOperatorAuth(cfg, "Scheduler maintenance requires authorization. Enter operator token to confirm: ") {
		fmt.Println("Authorization required: run as root/administrator, or provide a valid operator token.")
		os.Exit(exNoPerm)
	}
	dbConn, err := openMaintenanceDB(cfg, paths.GetDirectories())
	if err != nil {
		fmt.Printf("scheduler: open database: %v\n", err)
		os.Exit(exIoErr)
	}
	defer dbConn.Close()
	stateScheduler := taskScheduler
	if stateScheduler == nil {
		stateScheduler, err = scheduler.NewScheduler(dbConn, schedulerConfigFromConfig(cfg.Server.Schedule))
		if err != nil {
			fmt.Printf("scheduler: initialize: %v\n", err)
			os.Exit(exIoErr)
		}
	}
	if command == "enable" || command == "disable" {
		setEnabled := command == "enable"
		id := args[1]
		if !setEnabled && !schedulerCLITaskSkippable(id) {
			fmt.Printf("Task cannot be disabled: %s\n", id)
			os.Exit(exNoPerm)
		}
		old, found, getErr := schedulerCLIEnabled(dbConn, id)
		if getErr != nil {
			fmt.Printf("scheduler: %v\n", getErr)
			os.Exit(exIoErr)
		}
		if !found {
			fmt.Printf("Task not found: %s\n", id)
			os.Exit(exUsage)
		}
		if err := writeSchedulerEnabled(configDir, id, setEnabled); err != nil {
			fmt.Printf("scheduler: update maintenance.yml: %v\n", err)
			os.Exit(exIoErr)
		}
		if _, updateErr := dbConn.Exec(`UPDATE scheduler_tasks SET enabled=? WHERE id=?`, setEnabled, id); updateErr != nil {
			if rollbackErr := writeSchedulerEnabled(configDir, id, old); rollbackErr != nil {
				fmt.Printf("scheduler: rollback maintenance.yml: %v\n", rollbackErr)
			}
			fmt.Printf("scheduler: update database state: %v\n", updateErr)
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
			fmt.Printf("scheduler: audit logger: %v\n", logErr)
			os.Exit(exIoErr)
		}
		fmt.Printf("Task %s %s.\n", id, map[bool]string{true: "enabled", false: "disabled"}[setEnabled])
		return
	}

	if command == "list" {
		states, stateErr := stateScheduler.GetTaskStates()
		if stateErr != nil {
			fmt.Printf("scheduler: list tasks: %v\n", stateErr)
			os.Exit(exIoErr)
		}
		fmt.Printf("%-24s %-24s %-8s %-20s %-20s %s\n", "TASK", "SCHEDULE", "STATUS", "LAST RUN", "NEXT RUN", "RUNS/FAILURES")
		for _, state := range states {
			fmt.Printf("%-24s %-24s %-8s %-20s %-20s %d/%d\n", state.ID, state.Schedule, schedulerCLIStatus(state), schedulerCLITime(state.LastRun), schedulerCLITime(state.NextRun), state.RunCount, state.FailCount)
		}
		return
	}
	if command == "show" {
		state, ok, stateErr := schedulerCLIState(dbConn, args[1])
		if stateErr != nil {
			fmt.Printf("scheduler: show task: %v\n", stateErr)
			os.Exit(exIoErr)
		}
		if !ok {
			fmt.Printf("Task not found: %s\n", args[1])
			os.Exit(exUsage)
		}
		fmt.Printf("Task: %s (%s)\nEnabled: %t\nSchedule: %s\nStatus: %s\nLast run: %s\nNext run: %s\nRuns: %d successful, %d failed\n", state.Name, state.ID, state.Enabled, state.Schedule, schedulerCLIStatus(state), schedulerCLITime(state.LastRun), schedulerCLITime(state.NextRun), state.RunCount, state.FailCount)
		if state.LastError != "" {
			fmt.Printf("Last error: %s\n", state.LastError)
		}
		return
	}
	if command == "history" {
		if err := schedulerCLIHistory(dbConn, args[1]); err != nil {
			fmt.Printf("scheduler: history: %v\n", err)
			os.Exit(exIoErr)
		}
		return
	}
	if command == "run" {
		var previousHistoryID int64
		if err := dbConn.QueryRow(`SELECT COALESCE(MAX(id),0) FROM scheduler_history WHERE task_id=?`, args[1]).Scan(&previousHistoryID); err != nil {
			fmt.Printf("scheduler: read task history: %v\n", err)
			os.Exit(exIoErr)
		}
		if taskScheduler != nil {
			taskScheduler.SetLockOwner(fmt.Sprintf("cli:%d", os.Getpid()))
			if err := taskScheduler.RunNow(args[1]); err != nil {
				fmt.Printf("scheduler: run task: %v\n", err)
				os.Exit(exUsage)
			}
		} else {
			if !maintenanceServerRunning(pidFile, cfg, portFlag) {
				fmt.Println("scheduler: run requires the server to be running so its registered task can execute")
				os.Exit(exIoErr)
			}
			result, queueErr := dbConn.Exec(`UPDATE scheduler_tasks SET next_run=? WHERE id=? AND enabled=1 AND locked_by IS NULL`, time.Now().Unix(), args[1])
			if queueErr != nil {
				fmt.Printf("scheduler: queue task run: %v\n", queueErr)
				os.Exit(exIoErr)
			}
			changed, rowsErr := result.RowsAffected()
			if rowsErr != nil {
				fmt.Printf("scheduler: queue task run: %v\n", rowsErr)
				os.Exit(exIoErr)
			}
			if changed != 1 {
				state, found, stateErr := schedulerCLIState(dbConn, args[1])
				if stateErr != nil {
					fmt.Printf("scheduler: read task: %v\n", stateErr)
					os.Exit(exIoErr)
				}
				if !found {
					fmt.Printf("Task not found: %s\n", args[1])
					os.Exit(exUsage)
				}
				if !state.Enabled {
					fmt.Printf("Task is disabled: %s\n", args[1])
					os.Exit(exUsage)
				}
				fmt.Printf("Task is already running: %s\n", args[1])
				os.Exit(exTempFail)
			}
		}
		status, err := waitSchedulerCLIRun(dbConn, args[1], previousHistoryID)
		if err != nil {
			fmt.Printf("scheduler: run task: %v\n", err)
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
			fmt.Printf("scheduler: audit logger: %v\n", logErr)
			os.Exit(exIoErr)
		}
		fmt.Printf("Task %s finished with status %s.\n", args[1], status)
	}
}

func schedulerCLITaskSkippable(id string) bool {
	switch id {
	case "ssl_renewal", "security_cleanup", "keyserver_retry", "token_cleanup", "ip_block_cleanup", "log_rotation", "healthcheck_self", "tor_health", "i2p_health":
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

func checkSchedulerFeatureHealth(portFlag string, cfg *config.AppConfig, feature string) error {
	port, _ := parsePortSpec(resolveServerPort(portFlag, cfg))
	if port == "" {
		return errors.New("server health endpoint is unavailable")
	}
	client := &http.Client{Timeout: 5 * time.Second}
	response, requestErr := client.Get(fmt.Sprintf("http://127.0.0.1:%s/server/healthz", port))
	if requestErr != nil {
		return fmt.Errorf("read server health: %w", requestErr)
	}
	defer response.Body.Close()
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

func schedulerCLIHistory(dbConn *db.Store, id string) error {
	rows, err := dbConn.Query(`SELECT started_at,finished_at,status,error,duration_ms FROM scheduler_history WHERE task_id=? ORDER BY started_at DESC LIMIT 50`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	fmt.Printf("%-20s %-14s %-10s %s\n", "STARTED", "DURATION", "STATUS", "DETAILS")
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
		fmt.Printf("%-20s %-14s %-10s %s\n", time.Unix(started, 0).Format(time.RFC3339), elapsed, status, message)
	}
	return rows.Err()
}

func schedulerCLIStatus(state scheduler.TaskState) string {
	if state.LastStatus == scheduler.TaskStatusRunning {
		return "running"
	}
	if !state.Enabled {
		return "disabled"
	}
	if state.LastStatus == "" {
		return "pending"
	}
	return string(state.LastStatus)
}

func schedulerCLITime(value *time.Time) string {
	if value == nil {
		return "-"
	}
	return value.Local().Format("2006-01-02 15:04:05")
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
	path := filepath.Join(configDir, "yaml.d", "maintenance.yml")
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	doc := yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return err
		}
		if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
			return fmt.Errorf("maintenance config root must be a mapping")
		}
	}
	root := doc.Content[0]
	server := schedulerYAMLMap(root, "server")
	sched := schedulerYAMLMap(server, "scheduler")
	tasks := schedulerYAMLMap(sched, "tasks")
	task := schedulerYAMLMap(tasks, taskID)
	value := "false"
	if enabled {
		value = "true"
	}
	schedulerYAMLSet(task, "enabled", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: value})
	encoded, err := yaml.Marshal(&doc)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".maintenance.yml-*")
	if err != nil {
		return err
	}
	tempPath := tmp.Name()
	defer os.Remove(tempPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(encoded); err != nil {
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
	return os.Rename(tempPath, path)
}

func schedulerYAMLMap(parent *yaml.Node, key string) *yaml.Node {
	if child := schedulerYAMLGet(parent, key); child != nil && child.Kind == yaml.MappingNode {
		return child
	}
	child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	schedulerYAMLSet(parent, key, child)
	return child
}

func schedulerYAMLGet(parent *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(parent.Content); i += 2 {
		if parent.Content[i].Value == key {
			return parent.Content[i+1]
		}
	}
	return nil
}

func schedulerYAMLSet(parent *yaml.Node, key string, value *yaml.Node) {
	for i := 0; i+1 < len(parent.Content); i += 2 {
		if parent.Content[i].Value == key {
			parent.Content[i+1] = value
			return
		}
	}
	parent.Content = append(parent.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func newSchedulerAuditManager(logsDir string, cfg *config.AppConfig) (*applog.Manager, error) {
	return applog.NewManager(logsDir, buildLogConfig(cfg))
}
