package scheduler

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// --- helpers ---------------------------------------------------------------

func newTestScheduler(t *testing.T) *Scheduler {
	t.Helper()
	s, err := NewScheduler(nil, SchedulerRunConfig{
		Timezone:      "UTC",
		CatchUpWindow: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	t.Cleanup(s.Stop)
	return s
}

func runningTask(id, name, schedule string, fn func(context.Context) error) *Task {
	return &Task{ID: id, Name: name, Schedule: schedule, Fn: fn, Enabled: true}
}

// --- DefaultConfig ---------------------------------------------------------

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Timezone == "" {
		t.Error("Timezone must not be empty")
	}
	if cfg.CatchUpWindow <= 0 {
		t.Error("CatchUpWindow must be positive")
	}
}

func TestDefaultTaskTimeoutUsesHalfScheduleInterval(t *testing.T) {
	tests := []struct {
		schedule string
		want     time.Duration
	}{
		{"@every 30s", 15 * time.Second},
		{"@every 10m", 5 * time.Minute},
		{"@every 15m", 7*time.Minute + 30*time.Second},
		{"0 * * * *", 30 * time.Minute},
		{"@daily", time.Hour},
		{"@every 10s", 10 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.schedule, func(t *testing.T) {
			if got := DefaultTaskTimeout(tt.schedule); got != tt.want {
				t.Fatalf("DefaultTaskTimeout(%q) = %s, want %s", tt.schedule, got, tt.want)
			}
		})
	}
}

// --- NewScheduler ----------------------------------------------------------

func TestNewScheduler_ValidTimezone(t *testing.T) {
	s, err := NewScheduler(nil, SchedulerRunConfig{Timezone: "America/New_York"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	s.Stop()
	if s.timezone == nil {
		t.Error("timezone must not be nil")
	}
}

func TestNewScheduler_InvalidTimezone_FallsBackToDefault(t *testing.T) {
	s, err := NewScheduler(nil, SchedulerRunConfig{Timezone: "Not/AReal/Zone"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	s.Stop()
	if got, want := s.timezone.String(), DefaultConfig().Timezone; got != want {
		t.Errorf("timezone fallback = %q, want default %q", got, want)
	}
}

func TestNewScheduler_ZeroCatchUp_DefaultsToHour(t *testing.T) {
	s, err := NewScheduler(nil, SchedulerRunConfig{CatchUpWindow: 0})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	s.Stop()
	if s.CatchUpWindow != time.Hour {
		t.Errorf("CatchUpWindow = %v, want 1h", s.CatchUpWindow)
	}
}

func TestNewScheduler_NilDB(t *testing.T) {
	s, err := NewScheduler(nil, DefaultConfig())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	s.Stop()
	if s.db != nil {
		t.Error("db must be nil when passed nil")
	}
}

// --- Start / Stop ----------------------------------------------------------

func TestStart_Then_Stop(t *testing.T) {
	s := newTestScheduler(t)

	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	s.mu.RLock()
	running := s.running
	s.mu.RUnlock()
	if !running {
		t.Error("scheduler should be marked running after Start")
	}

	s.Stop()

	s.mu.RLock()
	running = s.running
	s.mu.RUnlock()
	if running {
		t.Error("scheduler should not be marked running after Stop")
	}
}

func TestStart_AlreadyRunning_ReturnsError(t *testing.T) {
	s := newTestScheduler(t)

	if err := s.Start(); err != nil {
		t.Fatalf("first Start: %v", err)
	}
	if err := s.Start(); err == nil {
		t.Error("expected error on second Start, got nil")
	}
}

func TestStop_WhenNotRunning_IsNoop(t *testing.T) {
	s := newTestScheduler(t)
	// Must not panic
	s.Stop()
}

func TestStop_Idempotent(t *testing.T) {
	s := newTestScheduler(t)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	s.Stop()
	// Second call must not panic or block
	s.Stop()
}

func TestStopCancelsRunningTaskWithoutRecordingFailure(t *testing.T) {
	s := newTestScheduler(t)
	s.taskGracePeriod = 20 * time.Millisecond
	started := make(chan struct{})
	var failures atomic.Int32
	s.OnFailure = func(*Task, error) { failures.Add(1) }
	task := runningTask("shutdown-running", "Shutdown running", "@every 1h", func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})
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

	stopped := make(chan struct{})
	go func() {
		s.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("Stop did not cancel the running task promptly")
	}
	if got := failures.Load(); got != 0 {
		t.Fatalf("failure callback count = %d, want 0 for an interrupted task", got)
	}
}

func TestStopCancelsRetryDelay(t *testing.T) {
	s := newTestScheduler(t)
	s.taskGracePeriod = 20 * time.Millisecond
	firstAttempt := make(chan struct{})
	var calls atomic.Int32
	task := &Task{
		ID: "shutdown-retry", Name: "Shutdown retry", Schedule: "@every 1h", Enabled: true,
		RetryOnFail: true, RetryDelay: time.Hour,
		Fn: func(context.Context) error {
			if calls.Add(1) == 1 {
				close(firstAttempt)
			}
			return errors.New("temporary failure")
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
	case <-firstAttempt:
	case <-time.After(time.Second):
		t.Fatal("first task attempt did not start")
	}

	stopped := make(chan struct{})
	go func() {
		s.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("Stop did not cancel the retry delay promptly")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("task executions = %d, want no retry after shutdown", got)
	}
}

// --- AddTask ---------------------------------------------------------------

func TestAddTask_HappyPath(t *testing.T) {
	s := newTestScheduler(t)

	task := runningTask("t1", "Test Task", "@every 1h", func(context.Context) error { return nil })
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask: %v", err)
	}

	s.mu.RLock()
	_, ok := s.tasks["t1"]
	s.mu.RUnlock()
	if !ok {
		t.Error("task not stored after AddTask")
	}
}

func TestAddTask_MissingID_ReturnsError(t *testing.T) {
	s := newTestScheduler(t)
	err := s.AddTask(&Task{Schedule: "@hourly", Fn: func(ctx context.Context) error { return nil }})
	if err == nil {
		t.Error("expected error for missing task ID")
	}
}

func TestAddTask_MissingSchedule_ReturnsError(t *testing.T) {
	s := newTestScheduler(t)
	err := s.AddTask(&Task{ID: "t1", Fn: func(ctx context.Context) error { return nil }})
	if err == nil {
		t.Error("expected error for missing schedule")
	}
}

func TestAddTask_MissingFn_ReturnsError(t *testing.T) {
	s := newTestScheduler(t)
	err := s.AddTask(&Task{ID: "t1", Schedule: "@hourly"})
	if err == nil {
		t.Error("expected error for missing task function")
	}
}

func TestAddTask_DisabledTask_NotScheduled(t *testing.T) {
	s := newTestScheduler(t)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	task := &Task{ID: "disabled", Schedule: "@hourly", Fn: func(ctx context.Context) error { return nil }, Enabled: false}
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask: %v", err)
	}

	s.mu.RLock()
	_, inJobs := s.nextRuns["disabled"]
	s.mu.RUnlock()
	if inJobs {
		t.Error("disabled task must not have a next run")
	}
}

func TestAddTask_EnabledAfterStart_Scheduled(t *testing.T) {
	s := newTestScheduler(t)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	task := runningTask("enabled-at-start", "Enabled", "@every 1h", func(context.Context) error { return nil })
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask: %v", err)
	}

	s.mu.RLock()
	_, inJobs := s.nextRuns["enabled-at-start"]
	s.mu.RUnlock()
	if !inJobs {
		t.Error("enabled task must have a next run when scheduler is running")
	}
}

func TestConfigureTaskUpdatesSettingsAndSchedule(t *testing.T) {
	s := newTestScheduler(t)
	task := runningTask("reloadable", "Reloadable Task", "@every 1h", func(context.Context) error { return nil })
	task.Timeout = time.Hour
	task.RetryDelay = 5 * time.Minute
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask: %v", err)
	}
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	found, err := s.ConfigureTask("reloadable", "@every 2h", false, 3*time.Hour, true, 10*time.Minute)
	if err != nil || !found {
		t.Fatalf("ConfigureTask() = (%t, %v), want (true, nil)", found, err)
	}
	state := s.Status()["reloadable"]
	if state.Schedule != "@every 2h" || state.Enabled || state.NextRun != nil {
		t.Fatalf("configured task state = %+v, want updated disabled task without next run", state)
	}

	s.mu.RLock()
	configured := *s.tasks["reloadable"]
	s.mu.RUnlock()
	if configured.Timeout != 3*time.Hour || !configured.RetryOnFail || configured.RetryDelay != 10*time.Minute {
		t.Fatalf("task retry settings = timeout %s retry=%t delay=%s", configured.Timeout, configured.RetryOnFail, configured.RetryDelay)
	}

	found, err = s.ConfigureTask("reloadable", "@every 3h", true, 4*time.Hour, false, 15*time.Minute)
	if err != nil || !found {
		t.Fatalf("re-enable ConfigureTask() = (%t, %v), want (true, nil)", found, err)
	}
	state = s.Status()["reloadable"]
	if state.Schedule != "@every 3h" || !state.Enabled || state.NextRun == nil {
		t.Fatalf("re-enabled task state = %+v, want updated enabled task with next run", state)
	}
}

func TestConfigureTaskRejectsInvalidScheduleWithoutChangingTask(t *testing.T) {
	s := newTestScheduler(t)
	if err := s.AddTask(runningTask("reloadable", "Reloadable Task", "@every 1h", func(context.Context) error { return nil })); err != nil {
		t.Fatalf("AddTask: %v", err)
	}
	found, err := s.ConfigureTask("reloadable", "not a schedule", false, time.Hour, false, 5*time.Minute)
	if err == nil || !found {
		t.Fatalf("ConfigureTask() = (%t, %v), want found task and validation error", found, err)
	}
	state := s.Status()["reloadable"]
	if state.Schedule != "@every 1h" || !state.Enabled {
		t.Fatalf("invalid configuration changed task state: %+v", state)
	}
}

func TestUpdateRunConfigChangesTimezoneAndCatchUpWindow(t *testing.T) {
	s := newTestScheduler(t)
	if err := s.AddTask(runningTask("timezone", "Timezone Task", "0 8 * * *", func(context.Context) error { return nil })); err != nil {
		t.Fatalf("AddTask: %v", err)
	}
	if err := s.UpdateRunConfig(SchedulerRunConfig{Timezone: "America/Los_Angeles", CatchUpWindow: 2 * time.Hour}); err != nil {
		t.Fatalf("UpdateRunConfig: %v", err)
	}
	if got := s.timezone.String(); got != "America/Los_Angeles" {
		t.Fatalf("timezone = %q, want America/Los_Angeles", got)
	}
	if s.CatchUpWindow != 2*time.Hour {
		t.Fatalf("CatchUpWindow = %s, want 2h", s.CatchUpWindow)
	}
	if got := s.Status()["timezone"].NextRun; got == nil {
		t.Fatal("timezone task has no recalculated next run")
	}
}

func TestTaskTimezoneOverridesSchedulerTimezone(t *testing.T) {
	s, err := NewScheduler(nil, SchedulerRunConfig{Timezone: "Asia/Tokyo"})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	if err := s.AddTask(&Task{ID: "utc", Name: "UTC Task", Schedule: "0 0 * * *", Timezone: "UTC", Enabled: true, Fn: func(ctx context.Context) error { return nil }}); err != nil {
		t.Fatalf("AddTask: %v", err)
	}
	if err := s.UpdateRunConfig(SchedulerRunConfig{Timezone: "America/Los_Angeles", CatchUpWindow: time.Hour}); err != nil {
		t.Fatalf("UpdateRunConfig: %v", err)
	}
	nextRun := s.Status()["utc"].NextRun
	if nextRun == nil || nextRun.Location() != time.UTC {
		t.Fatalf("UTC task next run = %v, want UTC location", nextRun)
	}
}

// --- jobDefinition ---------------------------------------------------------

func TestJobDefinition_BuiltinAliases(t *testing.T) {
	aliases := []string{"@hourly", "@daily", "@weekly", "@monthly"}
	for _, a := range aliases {
		_, err := jobDefinition(a)
		if err != nil {
			t.Errorf("jobDefinition(%q): unexpected error %v", a, err)
		}
	}
}

func TestJobDefinition_EveryDuration_Valid(t *testing.T) {
	cases := []string{"@every 5m", "@every 1h", "@every 30s", "@every 24h"}
	for _, c := range cases {
		_, err := jobDefinition(c)
		if err != nil {
			t.Errorf("jobDefinition(%q): unexpected error %v", c, err)
		}
	}
}

func TestJobDefinition_EveryDuration_Invalid(t *testing.T) {
	_, err := jobDefinition("@every notaduration")
	if err == nil {
		t.Error("expected error for invalid @every duration")
	}
}

func TestJobDefinition_CronExpression(t *testing.T) {
	cases := []string{"0 * * * *", "*/5 * * * *", "0 0 * * 0"}
	for _, c := range cases {
		_, err := jobDefinition(c)
		if err != nil {
			t.Errorf("jobDefinition(%q): unexpected error %v", c, err)
		}
	}
}

func TestNextScheduledCronAndInterval(t *testing.T) {
	loc, _ := time.LoadLocation("UTC")
	after := time.Date(2026, time.January, 1, 1, 2, 30, 0, time.UTC)
	cron, err := nextScheduled("*/5 * * * *", after, loc)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, time.January, 1, 1, 5, 0, 0, time.UTC); !cron.Equal(want) {
		t.Fatalf("cron next = %s, want %s", cron, want)
	}
	interval, err := nextScheduled("@every 30s", after, loc)
	if err != nil {
		t.Fatal(err)
	}
	if want := after.Add(30 * time.Second); !interval.Equal(want) {
		t.Fatalf("interval next = %s, want %s", interval, want)
	}
}

// --- Status ----------------------------------------------------------------

func TestStatus_EmptyScheduler(t *testing.T) {
	s := newTestScheduler(t)
	st := s.Status()
	if len(st) != 0 {
		t.Errorf("Status: expected empty map, got %d entries", len(st))
	}
}

func TestSchedulerHeartbeatTracksLoop(t *testing.T) {
	s := newTestScheduler(t)
	if err := s.AddTask(runningTask("health_probe", "Health Probe", "@every 30s", func(context.Context) error { return nil })); err != nil {
		t.Fatalf("AddTask(health_probe): %v", err)
	}
	if got := s.HeartbeatMaxAge(); got != time.Minute {
		t.Fatalf("HeartbeatMaxAge() = %v, want 1m", got)
	}
	if s.IsRunning() {
		t.Fatal("scheduler reports running before Start")
	}
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !s.IsRunning() {
		t.Fatal("scheduler does not report running after Start")
	}
	heartbeat := s.LastHeartbeat()
	if heartbeat.IsZero() || time.Since(heartbeat) > s.HeartbeatMaxAge() {
		t.Fatalf("LastHeartbeat() = %v, want recent nonzero heartbeat", heartbeat)
	}
}

func TestStatus_ReturnsRegisteredTasks(t *testing.T) {
	s := newTestScheduler(t)

	tasks := []*Task{
		runningTask("a", "Alpha", "@every 1h", func(context.Context) error { return nil }),
		runningTask("b", "Beta", "@every 2h", func(context.Context) error { return nil }),
	}
	for _, task := range tasks {
		if err := s.AddTask(task); err != nil {
			t.Fatalf("AddTask(%s): %v", task.ID, err)
		}
	}

	st := s.Status()
	if len(st) != 2 {
		t.Errorf("Status: expected 2 entries, got %d", len(st))
	}
	for _, task := range tasks {
		entry, ok := st[task.ID]
		if !ok {
			t.Errorf("Status: missing entry for task %s", task.ID)
			continue
		}
		if entry.Name != task.Name {
			t.Errorf("Status[%s].Name = %q, want %q", task.ID, entry.Name, task.Name)
		}
		if entry.Schedule != task.Schedule {
			t.Errorf("Status[%s].Schedule = %q, want %q", task.ID, entry.Schedule, task.Schedule)
		}
		if entry.Enabled != task.Enabled {
			t.Errorf("Status[%s].Enabled = %v, want %v", task.ID, entry.Enabled, task.Enabled)
		}
	}
}

// --- GetTaskStates ---------------------------------------------------------

func TestGetTaskStates_NilDB_ReturnsNilNil(t *testing.T) {
	s := newTestScheduler(t)
	states, err := s.GetTaskStates()
	if err != nil {
		t.Errorf("GetTaskStates: unexpected error: %v", err)
	}
	if states != nil {
		t.Errorf("GetTaskStates: expected nil states, got %v", states)
	}
}

// --- EnableTask / DisableTask ----------------------------------------------

func TestEnableTask_UnknownID_ReturnsError(t *testing.T) {
	s := newTestScheduler(t)
	if err := s.EnableTask("nope"); err == nil {
		t.Error("expected error for unknown task ID")
	}
}

func TestDisableTask_UnknownID_ReturnsError(t *testing.T) {
	s := newTestScheduler(t)
	if err := s.DisableTask("nope"); err == nil {
		t.Error("expected error for unknown task ID")
	}
}

func TestDisableTask_RequiredTaskReturnsError(t *testing.T) {
	s := newTestScheduler(t)
	task := runningTask("required", "Required", "@daily", func(context.Context) error { return nil })
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask: %v", err)
	}
	if err := s.DisableTask(task.ID); err == nil {
		t.Fatal("DisableTask should reject a required task")
	}
	if !task.Enabled {
		t.Fatal("required task was disabled despite the rejected request")
	}
}

func TestEnableDisableTask_ToggleEnabled(t *testing.T) {
	s := newTestScheduler(t)

	task := &Task{ID: "tog", Name: "Toggle", Schedule: "@every 1h", Fn: func(ctx context.Context) error { return nil }, Enabled: false, Skippable: true}
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask: %v", err)
	}

	if err := s.EnableTask("tog"); err != nil {
		t.Fatalf("EnableTask: %v", err)
	}
	s.mu.RLock()
	if !s.tasks["tog"].Enabled {
		t.Error("task should be enabled after EnableTask")
	}
	s.mu.RUnlock()

	if err := s.DisableTask("tog"); err != nil {
		t.Fatalf("DisableTask: %v", err)
	}
	s.mu.RLock()
	if s.tasks["tog"].Enabled {
		t.Error("task should be disabled after DisableTask")
	}
	s.mu.RUnlock()
}

func TestDisableTask_RemovesNextRun(t *testing.T) {
	s := newTestScheduler(t)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	task := runningTask("rem", "Remove Me", "@every 1h", func(context.Context) error { return nil })
	task.Skippable = true
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask: %v", err)
	}

	s.mu.RLock()
	_, before := s.nextRuns["rem"]
	s.mu.RUnlock()
	if !before {
		t.Fatal("next run should exist after AddTask when scheduler is running")
	}

	if err := s.DisableTask("rem"); err != nil {
		t.Fatalf("DisableTask: %v", err)
	}

	s.mu.RLock()
	_, after := s.nextRuns["rem"]
	s.mu.RUnlock()
	if after {
		t.Error("next run must be removed after DisableTask")
	}
}

func TestEnableTask_AlreadyInJobs_DoesNotDuplicate(t *testing.T) {
	s := newTestScheduler(t)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	task := runningTask("dup", "Dup", "@every 1h", func(context.Context) error { return nil })
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask: %v", err)
	}

	// EnableTask on an already-enabled, already-scheduled task must not return an error
	if err := s.EnableTask("dup"); err != nil {
		t.Errorf("EnableTask on already-enabled task: %v", err)
	}
}

// --- RunNow ----------------------------------------------------------------

func TestRunNow_UnknownID_ReturnsError(t *testing.T) {
	s := newTestScheduler(t)
	if err := s.RunNow("unknown"); err == nil {
		t.Error("expected error for unknown task ID")
	}
}

func TestRunNow_DisabledTaskReturnsError(t *testing.T) {
	s := newTestScheduler(t)
	task := &Task{ID: "disabled", Name: "Disabled", Schedule: "@daily", Enabled: false, Fn: func(ctx context.Context) error { return nil }}
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask: %v", err)
	}
	if err := s.RunNow(task.ID); err == nil {
		t.Fatal("RunNow on a disabled task should return an error")
	}
}

func TestRunTaskRetriesFailuresThenSucceeds(t *testing.T) {
	s := newTestScheduler(t)
	var calls atomic.Int32
	task := &Task{
		ID: "retry", Name: "Retry", Schedule: "@daily", Enabled: true,
		RetryOnFail: true, RetryDelay: time.Millisecond,
		Fn: func(ctx context.Context) error {
			if calls.Add(1) < 4 {
				return errors.New("temporary failure")
			}
			return nil
		},
	}
	s.runTask(task)
	if got := calls.Load(); got != 4 {
		t.Fatalf("task executions = %d, want initial attempt plus three retries", got)
	}
}

func TestRunTaskRetryGetsFreshDeadlineAfterDelay(t *testing.T) {
	s := newTestScheduler(t)
	var calls atomic.Int32
	started := time.Now()
	task := &Task{
		ID: "retry-deadline", Name: "Retry deadline", Schedule: "@daily", Enabled: true,
		Timeout: 20 * time.Millisecond, RetryOnFail: true, RetryDelay: 30 * time.Millisecond,
		Fn: func(ctx context.Context) error {
			if calls.Add(1) == 1 {
				<-ctx.Done()
				return ctx.Err()
			}
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) < 10*time.Millisecond {
				return errors.New("retry did not receive a fresh deadline")
			}
			return nil
		},
	}
	s.runTask(task)
	if got := calls.Load(); got != 2 {
		t.Fatalf("task executions = %d, want initial attempt and retry", got)
	}
	if elapsed := time.Since(started); elapsed < 45*time.Millisecond {
		t.Fatalf("task completed in %s, want the timeout and separate retry delay", elapsed)
	}
}

func TestRunNow_ExecutesFnAsynchronously(t *testing.T) {
	s := newTestScheduler(t)

	var ran atomic.Bool
	done := make(chan struct{})
	task := runningTask("rn", "RunNow", "@every 1h", func(context.Context) error {
		ran.Store(true)
		close(done)
		return nil
	})
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask: %v", err)
	}

	if err := s.RunNow("rn"); err != nil {
		t.Fatalf("RunNow: %v", err)
	}

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("RunNow task did not execute within 3 seconds")
	}

	if !ran.Load() {
		t.Error("task function was not called")
	}
}

func TestRunNow_UsesManualFnWhenConfigured(t *testing.T) {
	s := newTestScheduler(t)
	regularRan := atomic.Bool{}
	manualDone := make(chan struct{})
	task := runningTask("manual", "Manual", "@every 1h", func(context.Context) error {
		regularRan.Store(true)
		return nil
	})
	task.ManualFn = func(context.Context) error {
		close(manualDone)
		return nil
	}
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask: %v", err)
	}
	if err := s.RunNow(task.ID); err != nil {
		t.Fatalf("RunNow: %v", err)
	}
	select {
	case <-manualDone:
	case <-time.After(3 * time.Second):
		t.Fatal("manual task function did not execute")
	}
	if regularRan.Load() {
		t.Fatal("RunNow executed the scheduled function instead of ManualFn")
	}
}

func TestRunNow_TaskReturnsError_DoesNotPanic(t *testing.T) {
	s := newTestScheduler(t)

	done := make(chan struct{})
	task := runningTask("fail", "Fail", "@every 1h", func(context.Context) error {
		defer close(done)
		return errors.New("expected task error")
	})
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask: %v", err)
	}

	if err := s.RunNow("fail"); err != nil {
		t.Fatalf("RunNow: %v", err)
	}

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("failing task did not execute within 3 seconds")
	}
}

func TestRunNow_TaskFails_InvokesOnFailure(t *testing.T) {
	s := newTestScheduler(t)

	done := make(chan struct{})
	var gotErr error
	var gotTaskName string
	s.OnFailure = func(task *Task, err error) {
		gotTaskName = task.Name
		gotErr = err
		close(done)
	}

	task := runningTask("fail-hook", "FailHook", "@every 1h", func(context.Context) error {
		return errors.New("expected task error")
	})
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask: %v", err)
	}

	if err := s.RunNow("fail-hook"); err != nil {
		t.Fatalf("RunNow: %v", err)
	}

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("OnFailure was not invoked within 3 seconds")
	}

	if gotTaskName != "FailHook" {
		t.Errorf("OnFailure task.Name = %q, want %q", gotTaskName, "FailHook")
	}
	if gotErr == nil || gotErr.Error() != "expected task error" {
		t.Errorf("OnFailure err = %v, want %q", gotErr, "expected task error")
	}
}

func TestTaskFailureSeverity(t *testing.T) {
	if got := taskFailureSeverity(false); got != "WARN" {
		t.Fatalf("ordinary task failure severity = %q, want WARN", got)
	}
	if got := taskFailureSeverity(true); got != "ERROR" {
		t.Fatalf("failure severity after retries are exhausted = %q, want ERROR", got)
	}
}

func TestRunNow_TaskSucceeds_DoesNotInvokeOnFailure(t *testing.T) {
	s := newTestScheduler(t)

	done := make(chan struct{})
	called := false
	s.OnFailure = func(task *Task, err error) {
		called = true
	}

	task := runningTask("ok-hook", "OKHook", "@every 1h", func(context.Context) error {
		defer close(done)
		return nil
	})
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask: %v", err)
	}

	if err := s.RunNow("ok-hook"); err != nil {
		t.Fatalf("RunNow: %v", err)
	}

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("task did not execute within 3 seconds")
	}
	// Give a brief moment in case OnFailure were (incorrectly) invoked async.
	time.Sleep(50 * time.Millisecond)

	if called {
		t.Error("OnFailure was invoked for a successful task run")
	}
}

// --- Concurrency -----------------------------------------------------------

func TestAddTask_ConcurrentCalls_NoPanic(t *testing.T) {
	s := newTestScheduler(t)

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		id := i
		go func() {
			defer wg.Done()
			task := runningTask(
				time.Now().String()+string(rune('A'+id)),
				"concurrent",
				"@every 1h",
				func(context.Context) error { return nil },
			)
			_ = s.AddTask(task)
		}()
	}
	wg.Wait()
}

func TestStatus_ConcurrentReads_NoPanic(t *testing.T) {
	s := newTestScheduler(t)
	if err := s.AddTask(runningTask("c", "C", "@every 1h", func(context.Context) error { return nil })); err != nil {
		t.Fatalf("AddTask: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.Status()
		}()
	}
	wg.Wait()
}

// --- TaskState fields ------------------------------------------------------

func TestTaskState_Fields(t *testing.T) {
	now := time.Now()
	state := TaskState{
		ID:         "x",
		Name:       "X Task",
		Schedule:   "0 * * * *",
		LastRun:    &now,
		LastStatus: TaskStatusSuccess,
		LastError:  "",
		NextRun:    &now,
		RunCount:   5,
		FailCount:  1,
		Enabled:    true,
	}

	if state.LastStatus != TaskStatusSuccess {
		t.Errorf("LastStatus = %q, want %q", state.LastStatus, TaskStatusSuccess)
	}
	if state.RunCount != 5 {
		t.Errorf("RunCount = %d, want 5", state.RunCount)
	}
	if state.FailCount != 1 {
		t.Errorf("FailCount = %d, want 1", state.FailCount)
	}
}

// Confirm all TaskStatus constants have distinct non-empty values.
func TestTaskStatusConstants(t *testing.T) {
	statuses := []TaskStatus{TaskStatusSuccess, TaskStatusFailed, TaskStatusSkipped, TaskStatusRunning}
	seen := make(map[TaskStatus]bool)
	for _, st := range statuses {
		if st == "" {
			t.Errorf("TaskStatus constant must not be empty")
		}
		if seen[st] {
			t.Errorf("duplicate TaskStatus value %q", st)
		}
		seen[st] = true
	}
}
