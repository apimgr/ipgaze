package scheduler

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/db"
)

// openTestDB opens an in-memory SQLite DB and creates the scheduler schema.
func openTestDB(t *testing.T) *db.Store {
	t.Helper()
	store, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open SQLite store: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	schema := []string{
		`CREATE TABLE IF NOT EXISTS scheduler_tasks (
			id          TEXT PRIMARY KEY,
			name        TEXT NOT NULL,
			enabled     INTEGER NOT NULL DEFAULT 1,
			schedule    TEXT NOT NULL,
			last_run    INTEGER,
			next_run    INTEGER,
			last_status TEXT,
			last_error  TEXT,
			run_count   INTEGER NOT NULL DEFAULT 0,
			fail_count  INTEGER NOT NULL DEFAULT 0,
			locked_by   TEXT,
			locked_at   INTEGER
		)`,
		`CREATE TABLE IF NOT EXISTS scheduler_history (
			id          INTEGER PRIMARY KEY AUTOINCREMENT,
			task_id     TEXT NOT NULL,
			started_at  INTEGER NOT NULL,
			finished_at INTEGER,
			status      TEXT NOT NULL,
			error       TEXT,
			duration_ms INTEGER
		)`,
	}
	for _, s := range schema {
		if _, err := store.Exec(s); err != nil {
			t.Fatalf("schema exec: %v", err)
		}
	}
	return store
}

// newDBScheduler creates a scheduler wired to an in-memory SQLite DB.
func newDBScheduler(t *testing.T) *Scheduler {
	t.Helper()
	db := openTestDB(t)
	s, err := NewScheduler(db, SchedulerRunConfig{
		Timezone:      "UTC",
		CatchUpWindow: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	t.Cleanup(s.Stop)
	return s
}

func TestRunTaskPanicIsRecordedAndDoesNotPreventLaterTask(t *testing.T) {
	s := newDBScheduler(t)
	panicking := &Task{ID: "panic", Name: "Panic", Schedule: "@daily", Enabled: true, Fn: func(ctx context.Context) error { panic("test panic") }}
	if err := s.AddTask(panicking); err != nil {
		t.Fatalf("AddTask(panic): %v", err)
	}
	s.runTask(panicking)

	var status, lastError string
	var failures int
	if err := s.db.QueryRow(`SELECT last_status, last_error, fail_count FROM scheduler_tasks WHERE id = 'panic'`).Scan(&status, &lastError, &failures); err != nil {
		t.Fatalf("read panic task state: %v", err)
	}
	if status != string(TaskStatusFailed) || failures != 1 || lastError == "" {
		t.Fatalf("panic task state = (%q, %q, %d), want failed, error, 1", status, lastError, failures)
	}

	ran := false
	later := &Task{ID: "later", Name: "Later", Schedule: "@daily", Enabled: true, Fn: func(ctx context.Context) error { ran = true; return nil }}
	if err := s.AddTask(later); err != nil {
		t.Fatalf("AddTask(later): %v", err)
	}
	s.runTask(later)
	if !ran {
		t.Fatal("later task did not run after panic was recovered")
	}
}

func TestRunTaskCallbackPanicsAreIsolatedAndDoNotChangeTaskResult(t *testing.T) {
	s := newDBScheduler(t)
	failureErr := errors.New("original task failure")
	failureCallbackReached := false
	s.OnFailure = func(_ *Task, got error) {
		failureCallbackReached = true
		if got != failureErr {
			t.Errorf("scheduler failure callback error = %v, want original %v", got, failureErr)
		}
	}
	failing := &Task{
		ID: "callback_failure", Name: "Callback Failure", Schedule: "@daily", Enabled: true,
		Fn: func(context.Context) error { return failureErr },
		OnFailure: func(error) {
			panic("task failure callback panic")
		},
	}
	if err := s.AddTask(failing); err != nil {
		t.Fatalf("AddTask(failing): %v", err)
	}
	s.runTask(failing)
	if !failureCallbackReached {
		t.Fatal("scheduler failure callback was suppressed by task callback panic")
	}
	var status, lastError string
	var failures int
	if err := s.db.QueryRow(`SELECT last_status, last_error, fail_count FROM scheduler_tasks WHERE id = ?`, failing.ID).Scan(&status, &lastError, &failures); err != nil {
		t.Fatalf("read failed task state: %v", err)
	}
	if status != string(TaskStatusFailed) || lastError != failureErr.Error() || failures != 1 {
		t.Fatalf("failed task state = (%q, %q, %d), want failed, original error, 1", status, lastError, failures)
	}

	successCallbackReached := false
	s.OnSuccess = func(*Task) {
		successCallbackReached = true
	}
	succeeding := &Task{
		ID: "callback_success", Name: "Callback Success", Schedule: "@daily", Enabled: true,
		Fn: func(context.Context) error { return nil },
		OnSuccess: func() {
			panic("task success callback panic")
		},
	}
	if err := s.AddTask(succeeding); err != nil {
		t.Fatalf("AddTask(succeeding): %v", err)
	}
	s.runTask(succeeding)
	if !successCallbackReached {
		t.Fatal("scheduler success callback was suppressed by task callback panic")
	}
	if err := s.db.QueryRow(`SELECT last_status FROM scheduler_tasks WHERE id = ?`, succeeding.ID).Scan(&status); err != nil {
		t.Fatalf("read successful task state: %v", err)
	}
	if status != string(TaskStatusSuccess) {
		t.Fatalf("successful task status = %q, want success", status)
	}
}

func TestDatasetFailureSeverityEscalatesAfterTwoConsecutiveFailures(t *testing.T) {
	s := newDBScheduler(t)
	for _, taskID := range []string{"geoip_update", "blocklist_update", "cve_update"} {
		t.Run(taskID, func(t *testing.T) {
			if got := s.taskFailureSeverity(taskID, true); got != "WARN" {
				t.Fatalf("first exhausted failure severity = %q, want WARN", got)
			}
			s.appendHistory(taskID, time.Now().Add(-2*time.Second), TaskStatusFailed, "first failure", 1)
			if got := s.taskFailureSeverity(taskID, true); got != "WARN" {
				t.Fatalf("second exhausted failure severity = %q, want WARN", got)
			}
			s.appendHistory(taskID, time.Now().Add(-time.Second), TaskStatusFailed, "second failure", 1)
			if got := s.taskFailureSeverity(taskID, true); got != "ERROR" {
				t.Fatalf("third exhausted failure severity = %q, want ERROR", got)
			}
			if got := s.taskFailureSeverity(taskID, false); got != "WARN" {
				t.Fatalf("non-exhausted failure severity after two failures = %q, want WARN", got)
			}
			s.appendHistory(taskID, time.Now(), TaskStatusSuccess, "", 1)
			if got := s.taskFailureSeverity(taskID, true); got != "WARN" {
				t.Fatalf("failure after success severity = %q, want WARN", got)
			}
			if got := s.taskFailureSeverity(taskID, false); got != "WARN" {
				t.Fatalf("non-exhausted failure severity = %q, want WARN", got)
			}
		})
	}
	if got := s.taskFailureSeverity("backup_daily", true); got != "ERROR" {
		t.Fatalf("non-dataset exhausted failure severity = %q, want ERROR", got)
	}
}

func TestRunTaskLockPreventsConcurrentRuns(t *testing.T) {
	first := newDBScheduler(t)
	second, err := NewScheduler(first.db, SchedulerRunConfig{Timezone: "UTC"})
	if err != nil {
		t.Fatalf("NewScheduler(second): %v", err)
	}
	t.Cleanup(second.Stop)

	started := make(chan struct{})
	release := make(chan struct{})
	runs := make(chan struct{}, 2)
	fn := func(context.Context) error {
		runs <- struct{}{}
		close(started)
		<-release
		return nil
	}
	task := &Task{ID: "locked", Name: "Locked", Schedule: "@daily", Enabled: true, Fn: fn}
	if err := first.AddTask(task); err != nil {
		t.Fatalf("AddTask(first): %v", err)
	}
	if err := second.AddTask(task); err != nil {
		t.Fatalf("AddTask(second): %v", err)
	}
	go first.runTask(task)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("first task did not start")
	}
	second.runTask(task)
	var skipped int
	if err := first.db.QueryRow(`SELECT COUNT(*) FROM scheduler_history WHERE task_id = ? AND status = 'skipped'`, task.ID).Scan(&skipped); err != nil {
		t.Fatalf("read skipped overlap history: %v", err)
	}
	if skipped != 1 {
		t.Fatalf("overlap skipped history count = %d, want 1", skipped)
	}
	var activeStatus string
	var activeLock sql.NullString
	if err := first.db.QueryRow(`SELECT last_status, locked_by FROM scheduler_tasks WHERE id = ?`, task.ID).Scan(&activeStatus, &activeLock); err != nil {
		t.Fatalf("read active task state after overlap: %v", err)
	}
	if activeStatus != string(TaskStatusRunning) || !activeLock.Valid {
		t.Fatalf("active task state after overlap = (%q, %v), want running with held lock", activeStatus, activeLock)
	}
	close(release)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var lock sql.NullString
		if err := first.db.QueryRow(`SELECT locked_by FROM scheduler_tasks WHERE id = 'locked'`).Scan(&lock); err != nil {
			t.Fatal(err)
		}
		if !lock.Valid {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := len(runs); got != 1 {
		t.Fatalf("task ran %d times while lock was held, want 1", got)
	}
}

func TestStopGraceExpiryKeepsTaskInterruptedAfterLateResult(t *testing.T) {
	s := newDBScheduler(t)
	s.taskGracePeriod = 20 * time.Millisecond
	started := make(chan struct{})
	release := make(chan struct{})
	returned := make(chan struct{})
	task := &Task{
		ID: "late-result", Name: "Late result", Schedule: "@every 1h", Enabled: true,
		Fn: func(context.Context) error {
			close(started)
			<-release
			close(returned)
			return nil
		},
	}
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask: %v", err)
	}
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := s.RunNow(task.ID); err != nil {
		t.Fatalf("RunNow: %v", err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("task did not start")
	}
	s.Stop()

	var status string
	var failures int
	if err := s.database().QueryRow(`SELECT last_status, fail_count FROM scheduler_tasks WHERE id = ?`, task.ID).Scan(&status, &failures); err != nil {
		t.Fatalf("read interrupted task state: %v", err)
	}
	if status != string(TaskStatusInterrupted) || failures != 0 {
		t.Fatalf("task state after grace expiry = (%q, %d), want interrupted, 0", status, failures)
	}

	close(release)
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("late task function did not return")
	}
	time.Sleep(10 * time.Millisecond)
	if err := s.database().QueryRow(`SELECT last_status, fail_count FROM scheduler_tasks WHERE id = ?`, task.ID).Scan(&status, &failures); err != nil {
		t.Fatalf("read task state after late result: %v", err)
	}
	if status != string(TaskStatusInterrupted) || failures != 0 {
		t.Fatalf("late task result overwrote interrupted state: (%q, %d)", status, failures)
	}
}

func TestRunTaskTimeoutRecordsFailureAndReleasesLockImmediately(t *testing.T) {
	s := newDBScheduler(t)
	started := make(chan context.Context, 1)
	release := make(chan struct{})
	returned := make(chan struct{})
	task := &Task{ID: "timeout", Name: "Timeout", Schedule: "@daily", Enabled: true, Timeout: 20 * time.Millisecond, Fn: func(ctx context.Context) error {
		started <- ctx
		<-release
		close(returned)
		return nil
	}}
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	if err := s.AddTask(task); err != nil {
		t.Fatal(err)
	}
	s.runTask(task)
	var runContext context.Context
	select {
	case runContext = <-started:
	default:
		t.Fatal("task function did not start")
	}
	var lock sql.NullString
	if err := s.db.QueryRow(`SELECT locked_by FROM scheduler_tasks WHERE id=?`, task.ID).Scan(&lock); err != nil {
		t.Fatal(err)
	}
	select {
	case <-runContext.Done():
	case <-time.After(time.Second):
		t.Fatal("task run context was not cancelled at the deadline")
	}
	if lock.Valid {
		t.Fatal("timed-out task lock remained held while the task function ignored cancellation")
	}
	var status, lastError string
	if err := s.db.QueryRow(`SELECT last_status,last_error FROM scheduler_tasks WHERE id=?`, task.ID).Scan(&status, &lastError); err != nil {
		t.Fatal(err)
	}
	if status != string(TaskStatusFailed) || !strings.Contains(lastError, "task exceeded its 20ms deadline") {
		t.Fatalf("timeout state = (%q, %q), want failed with the configured deadline", status, lastError)
	}
	close(release)
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("timed-out task function did not exit after release")
	}
}

func TestRunTaskTakesOverExpiredLock(t *testing.T) {
	s := newDBScheduler(t)
	ran := false
	task := &Task{ID: "stale", Name: "Stale", Schedule: "@daily", Enabled: true, Fn: func(ctx context.Context) error { ran = true; return nil }}
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask: %v", err)
	}
	if _, err := s.db.Exec(`UPDATE scheduler_tasks SET locked_by = 'dead-node', locked_at = ? WHERE id = 'stale'`, time.Now().Add(-3*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	s.runTask(task)
	if !ran {
		t.Fatal("task did not run after stale lock takeover")
	}
	var lock sql.NullString
	if err := s.db.QueryRow(`SELECT locked_by FROM scheduler_tasks WHERE id = 'stale'`).Scan(&lock); err != nil {
		t.Fatal(err)
	}
	if lock.Valid {
		t.Fatalf("lock remains held after task completion by %q", lock.String)
	}
}

// --- saveTaskState ---

func TestSaveTaskState_InsertsRow(t *testing.T) {
	s := newDBScheduler(t)
	task := &Task{ID: "t1", Name: "Task One", Schedule: "@daily", Enabled: true}

	if err := s.saveTaskState(task); err != nil {
		t.Fatalf("saveTaskState: %v", err)
	}

	var count int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM scheduler_tasks WHERE id = 't1'").Scan(&count); err != nil {
		t.Fatalf("query: %v", err)
	}
	if count != 1 {
		t.Errorf("expected 1 row, got %d", count)
	}
}

func TestScheduleTaskPersistsNextRun(t *testing.T) {
	s := newDBScheduler(t)
	task := runningTask("next-run", "Next Run", "@every 1h", func(context.Context) error { return nil })
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask: %v", err)
	}
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	var nextRun sql.NullInt64
	if err := s.db.QueryRow(`SELECT next_run FROM scheduler_tasks WHERE id = ?`, task.ID).Scan(&nextRun); err != nil {
		t.Fatal(err)
	}
	if !nextRun.Valid || nextRun.Int64 <= time.Now().Unix() {
		t.Fatalf("next_run = %v, want a future scheduled time", nextRun)
	}
}

func TestSaveTaskState_Upsert(t *testing.T) {
	s := newDBScheduler(t)
	task := &Task{ID: "t2", Name: "Original", Schedule: "@hourly", Enabled: true}

	if err := s.saveTaskState(task); err != nil {
		t.Fatalf("first save: %v", err)
	}

	task.Name = "Updated"
	if err := s.saveTaskState(task); err != nil {
		t.Fatalf("second save: %v", err)
	}

	var name string
	if err := s.db.QueryRow("SELECT name FROM scheduler_tasks WHERE id = 't2'").Scan(&name); err != nil {
		t.Fatalf("query: %v", err)
	}
	if name != "Updated" {
		t.Errorf("name = %q, want %q", name, "Updated")
	}
}

func TestSaveTaskState_NilDB_NoError(t *testing.T) {
	s, err := NewScheduler(nil, DefaultConfig())
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	defer s.Stop()
	task := &Task{ID: "t3", Name: "No DB Task", Schedule: "@daily", Enabled: true}
	if err := s.saveTaskState(task); err != nil {
		t.Errorf("saveTaskState with nil db: %v", err)
	}
}

// --- loadTaskStates ---

func TestLoadTaskStates_UpdatesEnabledFlag(t *testing.T) {
	s := newDBScheduler(t)

	task := &Task{ID: "load1", Name: "Load Test", Schedule: "@daily", Fn: func(ctx context.Context) error { return nil }, Enabled: true}
	s.tasks[task.ID] = task

	if _, err := s.db.Exec(
		`INSERT INTO scheduler_tasks (id, name, schedule, enabled) VALUES (?, ?, ?, ?)`,
		"load1", "Load Test", "@daily", 0,
	); err != nil {
		t.Fatalf("insert: %v", err)
	}

	if err := s.loadTaskStates(); err != nil {
		t.Fatalf("loadTaskStates: %v", err)
	}

	if s.tasks["load1"].Enabled {
		t.Error("expected Enabled=false after load, got true")
	}
}

func TestLoadTaskStates_EmptyTable_NoError(t *testing.T) {
	s := newDBScheduler(t)
	if err := s.loadTaskStates(); err != nil {
		t.Errorf("loadTaskStates on empty table: %v", err)
	}
}

// --- appendHistory ---

func TestAppendHistory_InsertsRecord(t *testing.T) {
	s := newDBScheduler(t)

	task := &Task{ID: "hist1", Name: "History Task", Schedule: "@daily", Enabled: true}
	if err := s.saveTaskState(task); err != nil {
		t.Fatalf("saveTaskState: %v", err)
	}

	s.appendHistory("hist1", time.Now(), TaskStatusSuccess, "", 42)

	var count int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM scheduler_history WHERE task_id = 'hist1'").Scan(&count); err != nil {
		t.Fatalf("query: %v", err)
	}
	if count != 1 {
		t.Errorf("expected 1 history row, got %d", count)
	}
}

func TestAppendHistory_WithError(t *testing.T) {
	s := newDBScheduler(t)

	task := &Task{ID: "hist2", Name: "Failing Task", Schedule: "@daily", Enabled: true}
	if err := s.saveTaskState(task); err != nil {
		t.Fatalf("saveTaskState: %v", err)
	}

	s.appendHistory("hist2", time.Now(), TaskStatusFailed, "something went wrong", 100)

	var errCol string
	if err := s.db.QueryRow("SELECT COALESCE(error,'') FROM scheduler_history WHERE task_id = 'hist2'").Scan(&errCol); err != nil {
		t.Fatalf("query: %v", err)
	}
	if errCol != "something went wrong" {
		t.Errorf("error = %q, want %q", errCol, "something went wrong")
	}
}

// --- updateTaskRun ---

func TestUpdateTaskRun_UpdatesRow(t *testing.T) {
	s := newDBScheduler(t)

	task := &Task{ID: "upd1", Name: "Update Run", Schedule: "@daily", Enabled: true}
	if err := s.saveTaskState(task); err != nil {
		t.Fatalf("saveTaskState: %v", err)
	}

	if _, err := s.db.Exec(`UPDATE scheduler_tasks SET locked_by=? WHERE id='upd1'`, s.nodeID); err != nil {
		t.Fatal(err)
	}
	s.updateTaskRun("upd1", s.nodeID, TaskStatusSuccess, "", true)

	var lastStatus string
	if err := s.db.QueryRow("SELECT COALESCE(last_status,'') FROM scheduler_tasks WHERE id = 'upd1'").Scan(&lastStatus); err != nil {
		t.Fatalf("query: %v", err)
	}
	if lastStatus != string(TaskStatusSuccess) {
		t.Errorf("last_status = %q, want %q", lastStatus, TaskStatusSuccess)
	}
}

func TestUpdateTaskRun_Failed(t *testing.T) {
	s := newDBScheduler(t)

	task := &Task{ID: "upd2", Name: "Fail Run", Schedule: "@daily", Enabled: true}
	if err := s.saveTaskState(task); err != nil {
		t.Fatalf("saveTaskState: %v", err)
	}

	if _, err := s.db.Exec(`UPDATE scheduler_tasks SET locked_by=? WHERE id='upd2'`, s.nodeID); err != nil {
		t.Fatal(err)
	}
	s.updateTaskRun("upd2", s.nodeID, TaskStatusFailed, "task error", true)

	var failCount int64
	if err := s.db.QueryRow("SELECT fail_count FROM scheduler_tasks WHERE id = 'upd2'").Scan(&failCount); err != nil {
		t.Fatalf("query: %v", err)
	}
	if failCount != 1 {
		t.Errorf("fail_count = %d, want 1", failCount)
	}
}

// --- GetTaskStates ---

func TestGetTaskStates_ReturnsInsertedRows(t *testing.T) {
	s := newDBScheduler(t)

	for _, task := range []*Task{
		{ID: "gs1", Name: "GS Task 1", Schedule: "@daily", Enabled: true},
		{ID: "gs2", Name: "GS Task 2", Schedule: "@hourly", Enabled: false},
	} {
		if err := s.saveTaskState(task); err != nil {
			t.Fatalf("saveTaskState %s: %v", task.ID, err)
		}
	}

	states, err := s.GetTaskStates()
	if err != nil {
		t.Fatalf("GetTaskStates: %v", err)
	}
	if len(states) != 2 {
		t.Errorf("len(states) = %d, want 2", len(states))
	}
}

func TestGetTaskStates_NilDB_ReturnsNil(t *testing.T) {
	s, err := NewScheduler(nil, DefaultConfig())
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	defer s.Stop()
	states, err := s.GetTaskStates()
	if err != nil {
		t.Errorf("GetTaskStates: %v", err)
	}
	if states != nil {
		t.Errorf("expected nil states, got %v", states)
	}
}

func TestGetTaskStates_PopulatesLastRunAndStatus(t *testing.T) {
	s := newDBScheduler(t)

	task := &Task{ID: "gs3", Name: "Run History", Schedule: "@daily", Enabled: true}
	if err := s.saveTaskState(task); err != nil {
		t.Fatalf("saveTaskState: %v", err)
	}
	if _, err := s.db.Exec(`UPDATE scheduler_tasks SET locked_by=? WHERE id='gs3'`, s.nodeID); err != nil {
		t.Fatal(err)
	}
	s.updateTaskRun("gs3", s.nodeID, TaskStatusSuccess, "", true)

	states, err := s.GetTaskStates()
	if err != nil {
		t.Fatalf("GetTaskStates: %v", err)
	}
	if len(states) != 1 {
		t.Fatalf("len(states) = %d, want 1", len(states))
	}
	if states[0].LastStatus != TaskStatusSuccess {
		t.Errorf("LastStatus = %q, want %q", states[0].LastStatus, TaskStatusSuccess)
	}
}

// --- checkMissedTasks ---

func TestCheckMissedTasks_RunsMissedTask(t *testing.T) {
	s := newDBScheduler(t)

	var ran bool
	task := &Task{
		ID: "missed1", Name: "Missed Task", Schedule: "@daily", Enabled: true,
		Fn: func(ctx context.Context) error { ran = true; return nil },
	}
	s.tasks[task.ID] = task

	// The next scheduled time is overdue but still inside the catch-up window.
	due := time.Now().Add(-30 * time.Minute).Unix()
	if _, err := s.db.Exec(
		`INSERT INTO scheduler_tasks (id, name, schedule, enabled, next_run) VALUES (?, ?, ?, ?, ?)`,
		"missed1", "Missed Task", "@daily", 1, due,
	); err != nil {
		t.Fatalf("insert: %v", err)
	}

	s.checkMissedTasks()

	// Allow async goroutine to complete.
	deadline := time.Now().Add(2 * time.Second)
	for !ran && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !ran {
		t.Error("expected missed task to run, but it did not")
	}
}

func TestStartRunsMissedTaskOnceAndAdvancesNextRun(t *testing.T) {
	s := newDBScheduler(t)
	ran := make(chan struct{}, 4)
	task := &Task{
		ID: "missed-on-start", Name: "Missed On Start", Schedule: "@every 10s", Enabled: true,
		Fn: func(ctx context.Context) error { ran <- struct{}{}; return nil },
	}
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask: %v", err)
	}
	due := time.Now().Add(-30 * time.Second).Unix()
	if _, err := s.db.Exec(`UPDATE scheduler_tasks SET next_run = ? WHERE id = ?`, due, task.ID); err != nil {
		t.Fatalf("set missed next run: %v", err)
	}
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	select {
	case <-ran:
	case <-time.After(2 * time.Second):
		t.Fatal("missed task did not run during catch-up")
	}
	time.Sleep(1200 * time.Millisecond)
	select {
	case <-ran:
		t.Fatal("missed task ran again from its stale next_run")
	default:
	}
	var nextRun sql.NullInt64
	var runCount int64
	if err := s.db.QueryRow(`SELECT next_run, run_count FROM scheduler_tasks WHERE id = ?`, task.ID).Scan(&nextRun, &runCount); err != nil {
		t.Fatalf("read task state: %v", err)
	}
	if !nextRun.Valid || nextRun.Int64 <= time.Now().Unix() {
		t.Fatalf("next_run = %v, want a future run after catch-up", nextRun)
	}
	if runCount != 1 {
		t.Fatalf("run_count = %d, want exactly one catch-up run", runCount)
	}
}

func TestCheckMissedTasks_IgnoresTasksOutsideCatchUpWindow(t *testing.T) {
	s := newDBScheduler(t)
	ran := make(chan struct{}, 1)
	task := &Task{ID: "old-missed", Name: "Old Missed", Schedule: "@daily", Enabled: true, Fn: func(ctx context.Context) error { ran <- struct{}{}; return nil }}
	s.tasks[task.ID] = task
	oldDue := time.Now().Add(-2 * s.CatchUpWindow).Unix()
	if _, err := s.db.Exec(`INSERT INTO scheduler_tasks(id, name, schedule, enabled, next_run) VALUES(?, ?, ?, 1, ?)`, task.ID, task.Name, task.Schedule, oldDue); err != nil {
		t.Fatal(err)
	}
	s.checkMissedTasks()
	select {
	case <-ran:
		t.Fatal("task outside the catch-up window ran")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestRecoverInterruptedTasksMarksStaleRunWithoutFailure(t *testing.T) {
	s := newDBScheduler(t)
	task := runningTask("interrupted", "Interrupted", "@daily", func(context.Context) error { return nil })
	s.tasks[task.ID] = task
	if _, err := s.db.Exec(`INSERT INTO scheduler_tasks(id, name, schedule, last_status, fail_count, locked_by, locked_at) VALUES(?, ?, ?, 'running', 2, 'dead-node', ?)`, task.ID, task.Name, task.Schedule, time.Now().Add(-3*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	s.recoverInterruptedTasks()
	var status string
	var failCount int
	var lockedBy sql.NullString
	if err := s.db.QueryRow(`SELECT last_status, fail_count, locked_by FROM scheduler_tasks WHERE id = ?`, task.ID).Scan(&status, &failCount, &lockedBy); err != nil {
		t.Fatal(err)
	}
	if status != string(TaskStatusInterrupted) || failCount != 2 || lockedBy.Valid {
		t.Fatalf("recovered state = (%q, %d, %v), want interrupted, 2, unlocked", status, failCount, lockedBy)
	}
}

func TestRecoverInterruptedTasksMarksRunWithNullOwner(t *testing.T) {
	s := newDBScheduler(t)
	task := runningTask("null-owner", "Null Owner", "@daily", func(context.Context) error { return nil })
	s.tasks[task.ID] = task
	if _, err := s.db.Exec(`INSERT INTO scheduler_tasks(id, name, schedule, last_status, locked_by, locked_at) VALUES(?, ?, ?, 'running', NULL, ?)`, task.ID, task.Name, task.Schedule, time.Now().Add(-3*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	s.recoverInterruptedTasks()
	var status string
	if err := s.db.QueryRow(`SELECT last_status FROM scheduler_tasks WHERE id = ?`, task.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != string(TaskStatusInterrupted) {
		t.Fatalf("status = %q, want %q", status, TaskStatusInterrupted)
	}
}

func TestInterruptedTaskRecoveryUpdateUsesPortablePredicates(t *testing.T) {
	nullQuery, nullArgs := interruptedTaskRecoveryUpdate("task-null", sql.NullString{})
	if strings.Contains(nullQuery, "IS ?") || !strings.Contains(nullQuery, "locked_by IS NULL") {
		t.Fatalf("null-owner query = %q, want literal IS NULL predicate", nullQuery)
	}
	if len(nullArgs) != 1 || nullArgs[0] != "task-null" {
		t.Fatalf("null-owner args = %#v, want task id only", nullArgs)
	}
	ownerQuery, ownerArgs := interruptedTaskRecoveryUpdate("task-owner", sql.NullString{String: "dead-node", Valid: true})
	if strings.Contains(ownerQuery, " IS ") || !strings.Contains(ownerQuery, "locked_by = ?") {
		t.Fatalf("owner query = %q, want equality predicate", ownerQuery)
	}
	if len(ownerArgs) != 2 || ownerArgs[0] != "task-owner" || ownerArgs[1] != "dead-node" {
		t.Fatalf("owner args = %#v, want task id and owner", ownerArgs)
	}
}

func TestRecoverInterruptedTasksMarksDeadCLIRun(t *testing.T) {
	s := newDBScheduler(t)
	task := runningTask("dead-cli", "Dead CLI", "@daily", func(context.Context) error { return nil })
	s.tasks[task.ID] = task
	if _, err := s.db.Exec(`INSERT INTO scheduler_tasks(id, name, schedule, last_status, fail_count, locked_by, locked_at) VALUES(?, ?, ?, 'running', 3, 'cli:2147483647', ?)`, task.ID, task.Name, task.Schedule, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	s.recoverInterruptedTasks()
	var status string
	var failCount int
	var lockedBy sql.NullString
	if err := s.db.QueryRow(`SELECT last_status, fail_count, locked_by FROM scheduler_tasks WHERE id=?`, task.ID).Scan(&status, &failCount, &lockedBy); err != nil {
		t.Fatal(err)
	}
	if status != string(TaskStatusInterrupted) || failCount != 3 || lockedBy.Valid {
		t.Fatalf("dead CLI state = (%q, %d, %v), want interrupted, 3, unlocked", status, failCount, lockedBy)
	}
}

func TestCheckMissedTasks_NilDB_NoOp(t *testing.T) {
	s, err := NewScheduler(nil, DefaultConfig())
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	defer s.Stop()
	s.checkMissedTasks()
}

// --- Start with DB ---

func TestStart_LoadsStateFromDB(t *testing.T) {
	s := newDBScheduler(t)

	task := &Task{
		ID: "start1", Name: "Start Task", Schedule: "@daily",
		Fn: func(ctx context.Context) error { return nil }, Enabled: true,
	}

	// Bypass AddTask (which upserts enabled=true) so the DB row remains disabled.
	s.tasks[task.ID] = task

	if _, err := s.db.Exec(
		`INSERT INTO scheduler_tasks (id, name, schedule, enabled) VALUES (?, ?, ?, ?)`,
		"start1", "Start Task", "@daily", 0,
	); err != nil {
		t.Fatalf("insert: %v", err)
	}

	// Start() calls loadTaskStates() which should set task.Enabled = false.
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if s.tasks["start1"].Enabled {
		t.Error("expected task disabled after loading DB state")
	}
}
