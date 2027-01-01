package scheduler

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"

	scheduleutil "github.com/apimgr/ipgaze/src/common/schedule"
	dbstore "github.com/apimgr/ipgaze/src/db"
)

// TaskStatus represents the status of a task run
type TaskStatus string

const (
	TaskStatusSuccess     TaskStatus = "success"
	TaskStatusFailed      TaskStatus = "failed"
	TaskStatusSkipped     TaskStatus = "skipped"
	TaskStatusRunning     TaskStatus = "running"
	TaskStatusInterrupted TaskStatus = "interrupted"
)

// TaskState represents the persistent state of a scheduled task.
// Field names match the AI.md PART 10 schema: id / name (not task_id / task_name).
type TaskState struct {
	ID         string
	Name       string
	Schedule   string
	LastRun    *time.Time
	LastStatus TaskStatus
	LastError  string
	NextRun    *time.Time
	RunCount   int64
	FailCount  int64
	Enabled    bool
}

// Task represents a scheduled task
type Task struct {
	ID          string
	Name        string
	Schedule    string
	Timezone    string
	Fn          func(context.Context) error
	ManualFn    func(context.Context) error
	OnSuccess   func()
	OnFailure   func(error)
	Enabled     bool
	Skippable   bool
	Timeout     time.Duration
	RetryOnFail bool
	RetryDelay  time.Duration
	// IsGlobal indicates this task runs on ONE node only (cluster mode)
	IsGlobal bool
}

// Scheduler evaluates configured schedules with the standard library ticker.
type Scheduler struct {
	tasks           map[string]*Task
	nextRuns        map[string]time.Time
	lastRuns        map[string]time.Time
	dbMu            sync.RWMutex
	db              *dbstore.Store
	nodeID          string
	timezone        *time.Location
	CatchUpWindow   time.Duration
	mu              sync.RWMutex
	resultMu        sync.Mutex
	running         bool
	lastHeartbeat   time.Time
	stopCh          chan struct{}
	loopDone        chan struct{}
	taskContext     context.Context
	cancelTasks     context.CancelFunc
	taskGracePeriod time.Duration
	taskWG          sync.WaitGroup
	// OnFailure, if set, is invoked after a task run fails (after the
	// history/state update). Kept as a caller-supplied hook rather than a
	// direct dependency so the scheduler package stays decoupled from the
	// notification subsystem (AI.md PART 17/18).
	OnFailure func(task *Task, err error)
	OnSuccess func(task *Task)
}

// SchedulerRunConfig holds scheduler configuration
type SchedulerRunConfig struct {
	Timezone      string
	CatchUpWindow time.Duration
}

// DefaultConfig returns default scheduler configuration
func DefaultConfig() SchedulerRunConfig {
	return SchedulerRunConfig{
		Timezone:      "America/New_York",
		CatchUpWindow: time.Hour,
	}
}

// NewScheduler creates a new scheduler with the given configuration.
func NewScheduler(db *dbstore.Store, cfg SchedulerRunConfig) (*Scheduler, error) {
	loc, err := time.LoadLocation(cfg.Timezone)
	if err != nil {
		defaultZone := DefaultConfig().Timezone
		loc, err = time.LoadLocation(defaultZone)
		if err != nil {
			loc = time.UTC
			log.Printf("WARN config: invalid scheduler.timezone %q; default %q unavailable, using UTC", cfg.Timezone, defaultZone)
		} else {
			log.Printf("WARN config: invalid scheduler.timezone %q; using default %q", cfg.Timezone, defaultZone)
		}
	}

	catchUp := cfg.CatchUpWindow
	if catchUp == 0 {
		catchUp = time.Hour
	}

	return &Scheduler{
		tasks:           make(map[string]*Task),
		nextRuns:        make(map[string]time.Time),
		lastRuns:        make(map[string]time.Time),
		db:              db,
		nodeID:          schedulerNodeID(),
		timezone:        loc,
		CatchUpWindow:   catchUp,
		taskGracePeriod: 20 * time.Second,
	}, nil
}

func schedulerNodeID() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}
	return fmt.Sprintf("node:%s:%d", host, os.Getpid())
}

// SetLockOwner identifies maintenance CLI task runs as cli:{pid} for recovery.
func (s *Scheduler) SetLockOwner(owner string) {
	if owner == "" {
		return
	}
	s.mu.Lock()
	s.nodeID = owner
	s.mu.Unlock()
}

// SetDB replaces the database connection used for persisted scheduler state.
func (s *Scheduler) SetDB(db *dbstore.Store) {
	s.dbMu.Lock()
	s.db = db
	s.dbMu.Unlock()
	if db == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running {
		return
	}
	if err := s.loadTaskStates(); err != nil {
		log.Printf("Scheduler: failed to load task states after database recovery: %v", err)
	}
	s.recoverInterruptedTasks()
	s.checkMissedTasks()
	for _, task := range s.tasks {
		if err := s.saveTaskState(task); err != nil {
			log.Printf("Scheduler: failed to persist task state after database recovery: %v", err)
		}
	}
}

func (s *Scheduler) database() *dbstore.Store {
	s.dbMu.RLock()
	defer s.dbMu.RUnlock()
	return s.db
}

// jobDefinition validates a schedule. Cron schedules use five standard fields.
func jobDefinition(expression string) (string, error) {
	return scheduleutil.Normalize(expression)
}

func nextScheduled(schedule string, after time.Time, loc *time.Location) (time.Time, error) {
	if strings.HasPrefix(schedule, "@every ") {
		d, err := time.ParseDuration(strings.TrimPrefix(schedule, "@every "))
		return after.Add(d), err
	}
	validated, err := jobDefinition(schedule)
	if err != nil {
		return time.Time{}, err
	}
	fields := strings.Fields(validated)
	domWildcard := fields[2] == "*"
	dowWildcard := fields[4] == "*"
	fields[3] = scheduleutil.NormalizeNames(fields[3], false)
	fields[4] = scheduleutil.NormalizeNames(fields[4], true)
	sets := make([][]bool, 5)
	for i, limits := range [][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}} {
		parsed, parseErr := scheduleutil.ParseField(fields[i], limits[0], limits[1])
		if parseErr != nil {
			return time.Time{}, parseErr
		}
		sets[i] = make([]bool, limits[1]+1)
		for value := range parsed {
			if value >= 0 && value < len(sets[i]) {
				sets[i][value] = true
			}
		}
	}
	candidate := after.In(loc).Truncate(time.Minute).Add(time.Minute)
	for i := 0; i < 366*5*24*60; i++ {
		local := candidate.In(loc)
		if scheduleFieldsMatch(sets, local, domWildcard, dowWildcard) {
			if repeatedLocalMinute(candidate, loc) {
				candidate = candidate.Add(time.Minute)
				continue
			}
			return candidate, nil
		}
		previousLocal := candidate.Add(-time.Minute).In(loc)
		previousWall := wallMinute(previousLocal)
		currentWall := wallMinute(local)
		if gap := currentWall.Sub(previousWall); gap > time.Minute {
			for skipped := previousWall.Add(time.Minute); skipped.Before(currentWall); skipped = skipped.Add(time.Minute) {
				if scheduleFieldsMatch(sets, skipped, domWildcard, dowWildcard) {
					return candidate, nil
				}
			}
		}
		candidate = candidate.Add(time.Minute)
	}
	return time.Time{}, fmt.Errorf("no occurrence found for schedule %q", schedule)
}

func scheduleFieldsMatch(sets [][]bool, local time.Time, domWildcard, dowWildcard bool) bool {
	weekday := int(local.Weekday())
	dayMatch := sets[2][local.Day()]
	weekdayMatch := sets[4][weekday] || weekday == 0 && sets[4][7]
	if domWildcard && dowWildcard {
		dayMatch = true
	} else if domWildcard {
		dayMatch = weekdayMatch
	} else if !dowWildcard {
		dayMatch = dayMatch || weekdayMatch
	}
	return sets[0][local.Minute()] && sets[1][local.Hour()] && dayMatch && sets[3][int(local.Month())]
}

func wallMinute(value time.Time) time.Time {
	return time.Date(value.Year(), value.Month(), value.Day(), value.Hour(), value.Minute(), 0, 0, time.UTC)
}

func repeatedLocalMinute(candidate time.Time, location *time.Location) bool {
	wall := wallMinute(candidate.In(location))
	for delta := time.Minute; delta <= 3*time.Hour; delta += time.Minute {
		if wallMinute(candidate.Add(-delta).In(location)).Equal(wall) {
			return true
		}
	}
	return false
}

// DefaultTaskTimeout returns half the gap between the next two scheduled runs,
// capped at one hour and floored at ten seconds in the local timezone.
func DefaultTaskTimeout(schedule string) time.Duration {
	return DefaultTaskTimeoutInLocation(schedule, time.Local)
}

// DefaultTaskTimeoutInLocation calculates the default deadline in the schedule timezone.
func DefaultTaskTimeoutInLocation(schedule string, location *time.Location) time.Duration {
	return defaultTaskTimeoutAt(schedule, location, time.Now())
}

func defaultTaskTimeoutAt(schedule string, location *time.Location, now time.Time) time.Duration {
	if location == nil {
		location = time.Local
	}
	first, err := nextScheduled(schedule, now, location)
	if err != nil {
		return time.Hour
	}
	second, err := nextScheduled(schedule, first, location)
	if err != nil || !second.After(first) {
		return time.Hour
	}
	timeout := second.Sub(first) / 2
	if timeout > time.Hour {
		return time.Hour
	}
	if timeout < 10*time.Second {
		return 10 * time.Second
	}
	return timeout
}

// scheduleTask initializes the next run using the standard library.
func (s *Scheduler) scheduleTask(task *Task) error {
	if _, err := jobDefinition(task.Schedule); err != nil {
		return err
	}
	if existing := s.nextRuns[task.ID]; !existing.IsZero() {
		return nil
	}
	next, err := nextScheduled(task.Schedule, time.Now(), taskLocation(task, s.timezone))
	if err != nil {
		return err
	}
	s.nextRuns[task.ID] = next
	s.persistNextRun(task.ID, next)
	return nil
}

func taskLocation(task *Task, fallback *time.Location) *time.Location {
	if task != nil && task.Timezone == "UTC" {
		return time.UTC
	}
	return fallback
}

// AddTask adds a new scheduled task.
// Schedule supports: cron format, @hourly, @daily, @weekly, @monthly, @every Xm/Xh
func (s *Scheduler) AddTask(task *Task) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if task.ID == "" {
		return fmt.Errorf("task ID is required")
	}
	if task.Schedule == "" {
		return fmt.Errorf("task schedule is required")
	}
	if task.Fn == nil {
		return fmt.Errorf("task function is required")
	}

	// Store task
	s.tasks[task.ID] = task

	// If scheduler is running, initialize the next run immediately.
	if s.running && task.Enabled {
		if err := s.scheduleTask(task); err != nil {
			return err
		}
	}

	// Save state to database
	if s.database() != nil {
		if err := s.saveTaskState(task); err != nil {
			log.Printf("Scheduler: failed to save task state: %v", err)
		}
	}

	return nil
}

// ConfigureTask applies file-backed task settings without replacing its work
// functions. The caller resolves omitted values to the task's built-in defaults.
func (s *Scheduler) ConfigureTask(taskID, schedule string, enabled bool, timeout time.Duration, retryOnFail bool, retryDelay time.Duration) (bool, error) {
	if taskID == "" {
		return false, fmt.Errorf("task ID is required")
	}
	s.mu.RLock()
	_, found := s.tasks[taskID]
	s.mu.RUnlock()
	if !found {
		return false, nil
	}
	if schedule == "" {
		return true, fmt.Errorf("task schedule is required")
	}
	if timeout <= 0 || retryDelay <= 0 {
		return true, fmt.Errorf("task timeout and retry delay must be positive")
	}
	if _, err := jobDefinition(schedule); err != nil {
		return true, fmt.Errorf("invalid schedule for task %s: %w", taskID, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	task, ok := s.tasks[taskID]
	if !ok {
		return false, nil
	}
	changedSchedule := task.Schedule != schedule
	wasEnabled := task.Enabled
	if !changedSchedule && wasEnabled == enabled && task.Timeout == timeout && task.RetryOnFail == retryOnFail && task.RetryDelay == retryDelay && enabled && !s.nextRuns[taskID].IsZero() {
		return true, nil
	}
	var next time.Time
	needsNextRun := enabled && (!wasEnabled || changedSchedule || s.nextRuns[taskID].IsZero())
	if needsNextRun {
		var err error
		next, err = nextScheduled(schedule, time.Now(), taskLocation(task, s.timezone))
		if err != nil {
			return true, fmt.Errorf("schedule next run for task %s: %w", taskID, err)
		}
	}

	task.Schedule = schedule
	task.Enabled = enabled
	task.Timeout = timeout
	task.RetryOnFail = retryOnFail
	task.RetryDelay = retryDelay
	if !enabled {
		delete(s.nextRuns, taskID)
		s.clearNextRun(taskID)
	} else if needsNextRun {
		s.nextRuns[taskID] = next
		s.persistNextRun(taskID, next)
	}
	if err := s.saveTaskState(task); err != nil {
		log.Printf("Scheduler: failed to persist configuration for task %s: %v", taskID, err)
	}
	return true, nil
}

// UpdateRunConfig reloads timezone and catch-up settings and recalculates the
// next run for every enabled task before publishing the new scheduler state.
func (s *Scheduler) UpdateRunConfig(cfg SchedulerRunConfig) error {
	if cfg.Timezone == "" {
		cfg.Timezone = DefaultConfig().Timezone
	}
	location, err := time.LoadLocation(cfg.Timezone)
	if err != nil {
		fallback := DefaultConfig().Timezone
		location, err = time.LoadLocation(fallback)
		if err != nil {
			location = time.UTC
			log.Printf("WARN config: invalid scheduler.timezone %q; default %q unavailable, using UTC", cfg.Timezone, fallback)
		} else {
			log.Printf("WARN config: invalid scheduler.timezone %q; using default %q", cfg.Timezone, fallback)
		}
	}
	catchUp := cfg.CatchUpWindow
	if catchUp <= 0 {
		catchUp = DefaultConfig().CatchUpWindow
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	nextRuns := make(map[string]time.Time, len(s.tasks))
	for id, task := range s.tasks {
		if !task.Enabled {
			continue
		}
		next, nextErr := nextScheduled(task.Schedule, time.Now(), taskLocation(task, location))
		if nextErr != nil {
			return fmt.Errorf("schedule next run for task %s: %w", id, nextErr)
		}
		nextRuns[id] = next
	}
	s.timezone = location
	s.CatchUpWindow = catchUp
	s.nextRuns = nextRuns
	for id, next := range nextRuns {
		s.persistNextRun(id, next)
	}
	return nil
}

func (s *Scheduler) clearNextRun(taskID string) {
	db := s.database()
	if db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := db.ExecContext(ctx, `UPDATE scheduler_tasks SET next_run = NULL WHERE id = ?`, taskID); err != nil {
		log.Printf("Scheduler: failed to clear next run for task %s: %v", taskID, err)
	}
}

// saveTaskState saves or updates task state in database
func (s *Scheduler) saveTaskState(task *Task) error {
	db := s.database()
	if db == nil {
		return nil
	}

	query := `
INSERT INTO scheduler_tasks (id, name, schedule, enabled)
VALUES (?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    name     = excluded.name,
    schedule = excluded.schedule,
    enabled  = excluded.enabled
`
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := db.ExecContext(ctx, query, task.ID, task.Name, task.Schedule, task.Enabled)
	return err
}

// Start begins the scheduler
func (s *Scheduler) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.running {
		return fmt.Errorf("scheduler already running")
	}

	// Load task states from database
	if s.database() != nil {
		if err := s.loadTaskStates(); err != nil {
			log.Printf("Scheduler: failed to load task states: %v", err)
		}
		s.recoverInterruptedTasks()

		// Check for missed tasks within catch-up window
		s.checkMissedTasks()
	}

	// Schedule all enabled tasks
	for _, task := range s.tasks {
		if task.Enabled {
			if next := s.nextRuns[task.ID]; !next.IsZero() && next.Before(time.Now().Add(-s.CatchUpWindow)) {
				if upcoming, err := nextScheduled(task.Schedule, time.Now(), taskLocation(task, s.timezone)); err == nil {
					s.nextRuns[task.ID] = upcoming
				}
			}
			if err := s.scheduleTask(task); err != nil {
				log.Printf("Scheduler: failed to schedule task '%s': %v", task.Name, err)
			}
		}
	}

	s.running = true
	s.lastHeartbeat = time.Now().UTC()
	s.taskContext, s.cancelTasks = context.WithCancel(context.Background())
	s.stopCh = make(chan struct{})
	s.loopDone = make(chan struct{})
	go s.schedulerLoop(s.stopCh, s.loopDone)

	registered := make([]string, 0, len(s.tasks))
	for _, task := range s.tasks {
		if task.Enabled {
			registered = append(registered, task.ID)
		}
	}
	sort.Strings(registered)
	log.Printf("INFO scheduler started; registered tasks: %s", strings.Join(registered, ", "))
	return nil
}

func (s *Scheduler) schedulerLoop(stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-ticker.C:
			s.refreshTaskControls()
			s.mu.Lock()
			if !s.running {
				s.mu.Unlock()
				return
			}
			s.lastHeartbeat = now.UTC()
			for id, task := range s.tasks {
				next := s.nextRuns[id]
				if task.Enabled && !next.IsZero() && !next.After(now) {
					s.lastRuns[id] = next
					following, err := nextScheduled(task.Schedule, next, taskLocation(task, s.timezone))
					if err != nil {
						log.Printf("Scheduler: invalid schedule for %s: %v", id, err)
						delete(s.nextRuns, id)
					} else {
						s.nextRuns[id] = following
						s.persistNextRun(id, following)
					}
					s.taskWG.Add(1)
					go func(t *Task) { defer s.taskWG.Done(); s.runTask(t) }(task)
				}
			}
			s.mu.Unlock()
		}
	}
}

// refreshTaskControls applies enable/disable and immediate-run requests made by
// the maintenance CLI through the persistent scheduler row.
func (s *Scheduler) refreshTaskControls() {
	db := s.database()
	if db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	rows, err := db.QueryContext(ctx, `SELECT id, enabled, next_run FROM scheduler_tasks`)
	if err != nil {
		cancel()
		log.Printf("Scheduler: failed to refresh persisted task controls: %v", err)
		return
	}
	type control struct {
		id      string
		enabled bool
		next    sql.NullInt64
	}
	var controls []control
	for rows.Next() {
		var item control
		if err := rows.Scan(&item.id, &item.enabled, &item.next); err != nil {
			log.Printf("Scheduler: failed to read persisted task control: %v", err)
			continue
		}
		controls = append(controls, item)
	}
	rowsErr := rows.Err()
	closeErr := rows.Close()
	cancel()
	if rowsErr != nil {
		log.Printf("Scheduler: failed to finish reading persisted task controls: %v", rowsErr)
		return
	}
	if closeErr != nil {
		log.Printf("Scheduler: failed to close persisted task controls: %v", closeErr)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, item := range controls {
		task, ok := s.tasks[item.id]
		if !ok {
			continue
		}
		if !item.enabled && !task.Skippable {
			log.Printf("Scheduler: ignored disable request for required task %s", task.ID)
			continue
		}
		if task.Enabled != item.enabled {
			task.Enabled = item.enabled
			if !item.enabled {
				delete(s.nextRuns, item.id)
			} else if next, err := nextScheduled(task.Schedule, time.Now(), taskLocation(task, s.timezone)); err == nil {
				s.nextRuns[item.id] = next
				s.persistNextRun(item.id, next)
			}
		}
		if task.Enabled && item.next.Valid {
			persisted := time.Unix(item.next.Int64, 0)
			if current := s.nextRuns[item.id]; current.IsZero() || persisted.Before(current) {
				s.nextRuns[item.id] = persisted
			}
		}
	}
}

func (s *Scheduler) recoverInterruptedTasks() {
	db := s.database()
	if db == nil {
		return
	}
	now := time.Now().Unix()
	host, err := os.Hostname()
	if err != nil {
		log.Printf("Scheduler: failed to determine hostname while recovering interrupted tasks: %v", err)
		host = ""
	}
	for _, task := range s.tasks {
		timeout := task.Timeout
		if timeout <= 0 {
			timeout = time.Hour
		}
		lease := 2 * timeout
		if lease < 10*time.Minute {
			lease = 10 * time.Minute
		}
		cutoff := now - int64(lease.Seconds())
		var lockedBy sql.NullString
		var lockedAt sql.NullInt64
		var status sql.NullString
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := db.QueryRowContext(ctx, `SELECT locked_by, locked_at, last_status FROM scheduler_tasks WHERE id = ?`, task.ID).Scan(&lockedBy, &lockedAt, &status)
		cancel()
		if err != nil {
			if err != sql.ErrNoRows {
				log.Printf("Scheduler: failed to inspect interrupted task %s: %v", task.ID, err)
			}
			continue
		}
		if !status.Valid || status.String != string(TaskStatusRunning) {
			continue
		}
		deadOwner := !lockedBy.Valid
		if lockedAt.Valid && lockedAt.Int64 < cutoff {
			deadOwner = true
		}
		if lockedBy.Valid {
			if pid, ok := schedulerOwnerPID(lockedBy.String, host); ok && pid > 0 {
				if !schedulerProcessExists(pid) {
					deadOwner = true
				}
			}
		}
		if !deadOwner {
			continue
		}
		ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		query, args := interruptedTaskRecoveryUpdate(task.ID, lockedBy)
		_, err = db.ExecContext(ctx, query, args...)
		cancel()
		if err != nil {
			log.Printf("Scheduler: failed to recover task %s state: %v", task.ID, err)
		}
	}
}

func interruptedTaskRecoveryUpdate(taskID string, lockedBy sql.NullString) (string, []any) {
	query := `UPDATE scheduler_tasks SET last_status = 'interrupted', locked_by = NULL, locked_at = NULL WHERE id = ? AND last_status = 'running' AND locked_by IS NULL`
	args := []any{taskID}
	if lockedBy.Valid {
		query = `UPDATE scheduler_tasks SET last_status = 'interrupted', locked_by = NULL, locked_at = NULL WHERE id = ? AND last_status = 'running' AND locked_by = ?`
		args = append(args, lockedBy.String)
	}
	return query, args
}

func schedulerProcessExists(pid int) bool {
	return processExists(pid)
}

func schedulerOwnerPID(owner, hostname string) (int, bool) {
	parts := strings.Split(owner, ":")
	if len(parts) == 2 && parts[0] == "cli" {
		pid, err := strconv.Atoi(parts[1])
		return pid, err == nil
	}
	if len(parts) == 3 && parts[0] == "node" && parts[1] == hostname {
		pid, err := strconv.Atoi(parts[2])
		return pid, err == nil
	}
	return 0, false
}

// Stop stops the scheduler and waits for running jobs to complete.
func (s *Scheduler) Stop() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.running = false
	cancelTasks := s.cancelTasks
	s.mu.Unlock()

	close(s.stopCh)
	select {
	case <-s.loopDone:
	case <-time.After(5 * time.Second):
		log.Printf("Scheduler: loop did not stop within 5 seconds")
	}
	done := make(chan struct{})
	go func() { s.taskWG.Wait(); close(done) }()
	gracePeriod := s.taskGracePeriod
	if gracePeriod <= 0 {
		gracePeriod = 20 * time.Second
	}
	graceExpired := false
	select {
	case <-done:
	case <-time.After(gracePeriod):
		graceExpired = true
		log.Printf("Scheduler: task shutdown grace period exceeded; marking running tasks interrupted")
	}
	// Serialize cancellation with result persistence. If a result already owns
	// the lock it finishes first; later results see cancellation and are dropped.
	s.resultMu.Lock()
	if cancelTasks != nil {
		cancelTasks()
	}
	s.resultMu.Unlock()
	if graceExpired {
		// Give context-aware task wrappers a chance to return before releasing
		// their database locks as interrupted.
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	}
	s.interruptOwnedTasks()
	log.Println("Scheduler: Stopped")
}

func (s *Scheduler) interruptOwnedTasks() {
	if db := s.database(); db != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := db.ExecContext(ctx, `UPDATE scheduler_tasks SET last_status='interrupted', locked_by=NULL, locked_at=NULL WHERE locked_by=?`, s.nodeID)
		cancel()
		if err != nil {
			log.Printf("Scheduler: failed to release locks during shutdown: %v", err)
		}
	}
}

// loadTaskStates loads task states from database
func (s *Scheduler) loadTaskStates() error {
	query := `
SELECT id, last_run, next_run, last_status, run_count, fail_count, enabled
FROM scheduler_tasks
`
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := s.database().QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var taskID string
		var lastRun, nextRun sql.NullInt64
		var lastStatus sql.NullString
		var runCount, failCount int64
		var enabled bool

		if err := rows.Scan(&taskID, &lastRun, &nextRun, &lastStatus, &runCount, &failCount, &enabled); err != nil {
			continue
		}

		// Update task if we have it
		if task, ok := s.tasks[taskID]; ok {
			task.Enabled = enabled
			if nextRun.Valid {
				s.nextRuns[taskID] = time.Unix(nextRun.Int64, 0)
			}
		}
	}

	return rows.Err()
}

// checkMissedTasks checks for tasks that should have run while the app was down
func (s *Scheduler) checkMissedTasks() {
	db := s.database()
	if db == nil {
		return
	}

	cutoff := time.Now().Add(-s.CatchUpWindow).Unix()
	now := time.Now().Unix()
	query := `SELECT id, next_run, last_status FROM scheduler_tasks WHERE enabled = 1`
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		log.Printf("Scheduler: failed to check missed tasks: %v", err)
		return
	}
	defer func() { _ = rows.Close() }()

	type missedTask struct {
		task      *Task
		scheduled int64
		nextRun   sql.NullInt64
	}
	var missedTasks []missedTask
	for rows.Next() {
		var taskID string
		var nextRun sql.NullInt64
		var lastStatus sql.NullString

		if err := rows.Scan(&taskID, &nextRun, &lastStatus); err != nil {
			continue
		}

		if task, ok := s.tasks[taskID]; ok && task.Enabled {
			interrupted := lastStatus.Valid && lastStatus.String == string(TaskStatusInterrupted)
			due := nextRun.Valid && nextRun.Int64 <= now && nextRun.Int64 >= cutoff
			if interrupted {
				scheduled := cutoff
				if nextRun.Valid {
					scheduled = nextRun.Int64
				}
				missedTasks = append(missedTasks, missedTask{task: task, scheduled: scheduled, nextRun: nextRun})
			} else if due {
				missedTasks = append(missedTasks, missedTask{task: task, scheduled: nextRun.Int64, nextRun: nextRun})
			}
		}
	}
	rowsErr := rows.Err()
	_ = rows.Close()
	if rowsErr != nil {
		log.Printf("Scheduler: failed to read missed tasks: %v", rowsErr)
		return
	}
	sort.Slice(missedTasks, func(i, j int) bool { return missedTasks[i].scheduled < missedTasks[j].scheduled })
	for _, missed := range missedTasks {
		if missed.nextRun.Valid && missed.nextRun.Int64 > now {
			s.nextRuns[missed.task.ID] = time.Unix(missed.nextRun.Int64, 0)
			continue
		}
		next, nextErr := nextScheduled(missed.task.Schedule, time.Now(), taskLocation(missed.task, s.timezone))
		if nextErr != nil {
			log.Printf("Scheduler: failed to advance missed task %s: %v", missed.task.ID, nextErr)
			continue
		}
		s.nextRuns[missed.task.ID] = next
		s.persistNextRun(missed.task.ID, next)
	}

	// Run missed tasks serially in the order of their original due time.
	if len(missedTasks) > 0 {
		s.taskWG.Add(1)
		go func() {
			defer s.taskWG.Done()
			for _, missed := range missedTasks {
				log.Printf("Scheduler: Running missed task '%s'", missed.task.Name)
				s.runTask(missed.task)
			}
		}()
	}
}

func (s *Scheduler) persistNextRun(taskID string, nextRun time.Time) {
	db := s.database()
	if db == nil || nextRun.IsZero() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := db.ExecContext(ctx, `UPDATE scheduler_tasks SET next_run = ? WHERE id = ?`, nextRun.Unix(), taskID); err != nil {
		log.Printf("Scheduler: failed to persist next run for task %s: %v", taskID, err)
	}
}

// runTask executes a task and records the result in scheduler_history per AI.md PART 10.
func (s *Scheduler) runTask(task *Task) {
	activeTask := *task
	s.mu.RLock()
	if configured, ok := s.tasks[task.ID]; ok {
		activeTask.Schedule = configured.Schedule
		activeTask.Enabled = configured.Enabled
		activeTask.Skippable = configured.Skippable
		activeTask.Timeout = configured.Timeout
		activeTask.RetryOnFail = configured.RetryOnFail
		activeTask.RetryDelay = configured.RetryDelay
	}
	s.mu.RUnlock()
	task = &activeTask
	acquired, contended := s.acquireTaskLock(task)
	if !acquired {
		if contended {
			s.recordSkippedOccurrence(task)
		}
		return
	}
	s.mu.RLock()
	parentCtx := s.taskContext
	s.mu.RUnlock()
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	startTime := time.Now()
	log.Printf("DEBUG scheduler task started: %s", task.ID)

	// Record Prometheus metrics for observability (AI.md PART 18)
	RecordTaskStart(task.ID)

	// Execute each attempt in an isolated panic boundary and enforce its configured deadline.
	var err error
	maxRetries := 0
	if task.RetryOnFail {
		maxRetries = 3
	}
	retryDelay := task.RetryDelay
	if retryDelay <= 0 {
		retryDelay = 5 * time.Minute
	}
	timeout := task.Timeout
	if timeout <= 0 {
		timeout = time.Hour
	}
	retriesExhausted := false
	interrupted := false
	for attempt := 0; ; attempt++ {
		runCtx, cancelRun := context.WithTimeout(parentCtx, timeout)
		result := make(chan error, 1)
		go func() {
			var attemptErr error
			defer func() {
				if r := recover(); r != nil {
					attemptErr = fmt.Errorf("panic: %v", r)
					log.Printf("Scheduler: Task '%s' panicked: %v\n%s", task.Name, r, debug.Stack())
				}
				result <- attemptErr
			}()
			attemptErr = task.Fn(runCtx)
		}()
		select {
		case err = <-result:
		case <-runCtx.Done():
			if errors.Is(parentCtx.Err(), context.Canceled) {
				interrupted = true
			} else {
				err = fmt.Errorf("task exceeded its %s deadline", timeout)
			}
		}
		if !interrupted && errors.Is(parentCtx.Err(), context.Canceled) {
			interrupted = true
		}
		if !interrupted && runCtx.Err() != nil {
			err = fmt.Errorf("task exceeded its %s deadline", timeout)
		}
		cancelRun()
		if interrupted {
			break
		}
		if err == nil {
			break
		}
		if attempt >= maxRetries {
			retriesExhausted = task.RetryOnFail
			break
		}
		delay := retryDelay
		if task.ID == "cve_update" {
			delay *= time.Duration(1 << attempt)
		}
		log.Printf("WARN scheduler task retry: %s attempt %d/%d in %s: %v", task.ID, attempt+1, maxRetries, delay, err)
		retryTimer := time.NewTimer(delay)
		select {
		case <-retryTimer.C:
		case <-parentCtx.Done():
			if !retryTimer.Stop() {
				select {
				case <-retryTimer.C:
				default:
				}
			}
			interrupted = true
		}
		if interrupted {
			break
		}
	}
	s.resultMu.Lock()
	if parentCtx.Err() != nil {
		interrupted = true
	}
	if interrupted {
		s.resultMu.Unlock()
		RecordTaskInterrupted(task.ID)
		return
	}

	duration := time.Since(startTime)
	durationMs := duration.Milliseconds()
	RecordTaskEnd(task.ID, duration, err)

	// Determine status
	status := TaskStatusSuccess
	errMsg := ""
	if err != nil {
		status = TaskStatusFailed
		errMsg = err.Error()
		log.Printf("%s scheduler task failed: %s: %v", s.taskFailureSeverity(task.ID, retriesExhausted), task.ID, err)
	} else {
		log.Printf("DEBUG scheduler task completed: %s (took %v)", task.ID, time.Since(startTime))
	}

	if s.database() != nil {
		// Update the task summary row
		if !s.updateTaskRun(task.ID, s.nodeID, status, errMsg, true) {
			s.resultMu.Unlock()
			log.Printf("WARN scheduler task result discarded after lock ownership changed: %s", task.ID)
			return
		}
		s.resultMu.Unlock()
		// Append a row to scheduler_history (AI.md PART 10)
		s.appendHistory(task.ID, startTime, status, errMsg, durationMs)
		s.mu.RLock()
		nextRun := s.nextRuns[task.ID]
		s.mu.RUnlock()
		s.persistNextRun(task.ID, nextRun)
	} else {
		s.resultMu.Unlock()
	}

	switch status {
	case TaskStatusFailed:
		if task.OnFailure != nil {
			invokeSchedulerCallback(task.ID, "task failure", func() { task.OnFailure(err) })
		}
		if s.OnFailure != nil {
			invokeSchedulerCallback(task.ID, "scheduler failure", func() { s.OnFailure(task, err) })
		}
	case TaskStatusSuccess:
		if task.OnSuccess != nil {
			invokeSchedulerCallback(task.ID, "task success", task.OnSuccess)
		}
		if s.OnSuccess != nil {
			invokeSchedulerCallback(task.ID, "scheduler success", func() { s.OnSuccess(task) })
		}
	}
}

func invokeSchedulerCallback(taskID, callbackType string, callback func()) {
	defer func() {
		if recovered := recover(); recovered != nil {
			log.Printf("ERROR scheduler: task %s %s callback panicked: %v\n%s", taskID, callbackType, recovered, debug.Stack())
		}
	}()
	callback()
}

func taskFailureSeverity(retriesExhausted bool) string {
	if retriesExhausted {
		return "ERROR"
	}
	return "WARN"
}

func (s *Scheduler) taskFailureSeverity(taskID string, retriesExhausted bool) string {
	if !retriesExhausted {
		return "WARN"
	}
	if taskID != "geoip_update" && taskID != "blocklist_update" && taskID != "cve_update" {
		return "ERROR"
	}
	db := s.database()
	if db == nil {
		return "WARN"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := db.QueryContext(ctx, `SELECT status FROM scheduler_history WHERE task_id = ? AND status IN ('success', 'failed') ORDER BY id DESC LIMIT 2`, taskID)
	if err != nil {
		log.Printf("WARN scheduler: could not read recent outcomes for %s before selecting failure severity: %v", taskID, err)
		return "WARN"
	}
	defer func() { _ = rows.Close() }()
	consecutiveFailures := 0
	for rows.Next() {
		var status string
		if err := rows.Scan(&status); err != nil {
			log.Printf("WARN scheduler: could not scan recent outcomes for %s before selecting failure severity: %v", taskID, err)
			return "WARN"
		}
		if status != string(TaskStatusFailed) {
			break
		}
		consecutiveFailures++
	}
	if err := rows.Err(); err != nil {
		log.Printf("WARN scheduler: could not finish reading recent outcomes for %s before selecting failure severity: %v", taskID, err)
		return "WARN"
	}
	if consecutiveFailures < 2 {
		return "WARN"
	}
	return "ERROR"
}

func (s *Scheduler) acquireTaskLock(task *Task) (bool, bool) {
	db := s.database()
	if db == nil {
		return true, false
	}
	timeout := task.Timeout
	if timeout <= 0 {
		timeout = time.Hour
	}
	lease := 2 * timeout
	if lease < 10*time.Minute {
		lease = 10 * time.Minute
	}
	now := time.Now().Unix()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := db.ExecContext(ctx, `UPDATE scheduler_tasks
SET locked_by = ?, locked_at = ?, last_status = CASE WHEN locked_by IS NOT NULL THEN 'interrupted' ELSE last_status END
WHERE id = ? AND (locked_by IS NULL OR locked_at < ? - ?)`, s.nodeID, now, task.ID, now, int64(lease.Seconds()))
	if err != nil {
		log.Printf("Scheduler: failed to acquire lock for task %s: %v", task.ID, err)
		return false, false
	}
	changed, err := result.RowsAffected()
	if err != nil {
		log.Printf("Scheduler: failed to confirm lock for task %s: %v", task.ID, err)
		return false, false
	}
	if changed != 1 {
		var exists int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scheduler_tasks WHERE id = ?`, task.ID).Scan(&exists); err != nil {
			log.Printf("Scheduler: failed to confirm contention for task %s: %v", task.ID, err)
			return false, false
		}
		return false, exists == 1
	}
	if _, err := db.ExecContext(ctx, `UPDATE scheduler_tasks SET last_status = 'running', last_error = NULL WHERE id = ? AND locked_by = ?`, task.ID, s.nodeID); err != nil {
		log.Printf("Scheduler: failed to mark task %s running: %v", task.ID, err)
		if _, cleanupErr := db.ExecContext(ctx, `UPDATE scheduler_tasks SET locked_by = NULL, locked_at = NULL WHERE id = ? AND locked_by = ?`, task.ID, s.nodeID); cleanupErr != nil {
			log.Printf("Scheduler: failed to release lock for task %s after initialization error: %v", task.ID, cleanupErr)
		}
		return false, false
	}
	return true, false
}

func (s *Scheduler) recordSkippedOccurrence(task *Task) {
	log.Printf("DEBUG scheduler task skipped while prior run is active: %s", task.ID)
	if s.database() == nil {
		return
	}
	s.appendHistory(task.ID, time.Now(), TaskStatusSkipped, "", 0)
}

// appendHistory inserts a run record into scheduler_history.
func (s *Scheduler) appendHistory(taskID string, startedAt time.Time, status TaskStatus, errMsg string, durationMs int64) {
	var errArg interface{}
	if errMsg != "" {
		errArg = errMsg
	}
	query := `
INSERT INTO scheduler_history (task_id, started_at, finished_at, status, error, duration_ms)
VALUES (?, ?, strftime('%s', 'now'), ?, ?, ?)
`
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := s.database().ExecContext(ctx, query, taskID, startedAt.Unix(), string(status), errArg, durationMs); err != nil {
		log.Printf("Scheduler: failed to append history for task %s: %v", taskID, err)
	}
}

// updateTaskRun updates the task run status in database
func (s *Scheduler) updateTaskRun(taskID, lockOwner string, status TaskStatus, errMsg string, releaseLock bool) bool {
	var query string
	var args []interface{}

	if status == TaskStatusSuccess {
		query = `
UPDATE scheduler_tasks SET
    last_run    = strftime('%s', 'now'),
    last_status = ?,
    last_error  = NULL,
    run_count   = run_count + 1,
    locked_by   = NULL,
    locked_at   = NULL
WHERE id = ? AND locked_by = ?
`
		args = []interface{}{status, taskID, lockOwner}
	} else if releaseLock {
		query = `
UPDATE scheduler_tasks SET
    last_run    = strftime('%s', 'now'),
    last_status = ?,
    last_error  = ?,
    fail_count  = fail_count + 1,
    locked_by   = NULL,
    locked_at   = NULL
WHERE id = ? AND locked_by = ?
`
		args = []interface{}{status, errMsg, taskID, lockOwner}
	} else {
		query = `
UPDATE scheduler_tasks SET
    last_run    = strftime('%s', 'now'),
    last_status = ?,
    last_error  = ?,
    fail_count  = fail_count + 1
WHERE id = ? AND locked_by = ?
`
		args = []interface{}{status, errMsg, taskID, lockOwner}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := s.database().ExecContext(ctx, query, args...)
	if err != nil {
		log.Printf("Scheduler: failed to update task run state: %v", err)
		return false
	}
	changed, err := result.RowsAffected()
	return err == nil && changed == 1
}

// EnableTask enables a task
func (s *Scheduler) EnableTask(taskID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	task, ok := s.tasks[taskID]
	if !ok {
		return fmt.Errorf("task not found: %s", taskID)
	}

	task.Enabled = true

	// Initialize the next run if scheduler is running.
	if s.running {
		if _, exists := s.nextRuns[taskID]; !exists {
			if err := s.scheduleTask(task); err != nil {
				return err
			}
		}
	}

	// Update database (best-effort; in-memory task state is authoritative)
	if s.database() != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := s.database().ExecContext(ctx, "UPDATE scheduler_tasks SET enabled = 1 WHERE id = ?", taskID); err != nil {
			log.Printf("Scheduler: failed to persist enabled task %s: %v", taskID, err)
		}
	}

	return nil
}

// DisableTask disables a task
func (s *Scheduler) DisableTask(taskID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	task, ok := s.tasks[taskID]
	if !ok {
		return fmt.Errorf("task not found: %s", taskID)
	}
	if !task.Skippable {
		return fmt.Errorf("task cannot be disabled: %s", taskID)
	}

	task.Enabled = false

	delete(s.nextRuns, taskID)

	// Update database (best-effort; in-memory task state is authoritative)
	if s.database() != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := s.database().ExecContext(ctx, "UPDATE scheduler_tasks SET enabled = 0 WHERE id = ?", taskID); err != nil {
			log.Printf("Scheduler: failed to persist disabled task %s: %v", taskID, err)
		}
	}

	return nil
}

// RunNow runs a task immediately in a goroutine
func (s *Scheduler) RunNow(taskID string) error {
	s.mu.RLock()
	task, ok := s.tasks[taskID]
	if !ok {
		s.mu.RUnlock()
		return fmt.Errorf("task not found: %s", taskID)
	}
	if !task.Enabled {
		s.mu.RUnlock()
		return fmt.Errorf("task is disabled: %s", taskID)
	}

	manualTask := *task
	if s.running {
		s.taskWG.Add(1)
	}
	tracked := s.running
	s.mu.RUnlock()
	if manualTask.ManualFn != nil {
		manualTask.Fn = manualTask.ManualFn
	}
	go func() {
		if tracked {
			defer s.taskWG.Done()
		}
		s.runTask(&manualTask)
	}()
	return nil
}

// Status returns a map of task ID to TaskState for all registered tasks.
// Populates NextRun and LastRun from the scheduler state.
func (s *Scheduler) Status() map[string]TaskState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make(map[string]TaskState, len(s.tasks))
	for id, task := range s.tasks {
		state := TaskState{
			ID:       task.ID,
			Name:     task.Name,
			Schedule: task.Schedule,
			Enabled:  task.Enabled,
		}
		if next := s.nextRuns[id]; !next.IsZero() {
			state.NextRun = &next
		}
		if last := s.lastRuns[id]; !last.IsZero() {
			state.LastRun = &last
		}
		out[id] = state
	}
	return out
}

// IsRunning reports whether the scheduler loop is active.
func (s *Scheduler) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

// LastHeartbeat returns the most recent scheduler-loop tick.
func (s *Scheduler) LastHeartbeat() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastHeartbeat
}

// HeartbeatMaxAge returns twice the shortest configured task interval. Cron
// tasks have minute granularity; @every tasks can run more frequently.
func (s *Scheduler) HeartbeatMaxAge() time.Duration {
	s.mu.RLock()
	defer s.mu.RUnlock()
	shortest := time.Minute
	for _, task := range s.tasks {
		if !task.Enabled || !strings.HasPrefix(task.Schedule, "@every ") {
			continue
		}
		interval, err := time.ParseDuration(strings.TrimPrefix(task.Schedule, "@every "))
		if err == nil && interval > 0 && interval < shortest {
			shortest = interval
		}
	}
	return 2 * shortest
}

// GetTaskStates returns the state of all tasks from the database
func (s *Scheduler) GetTaskStates() ([]TaskState, error) {
	if s.database() == nil {
		return nil, nil
	}

	query := `
SELECT id, name, schedule, last_run, last_status, last_error,
       next_run, run_count, fail_count, enabled
FROM scheduler_tasks
ORDER BY name
`
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := s.database().QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var states []TaskState
	for rows.Next() {
		var state TaskState
		var lastRun, nextRun sql.NullInt64
		var lastStatus, lastError sql.NullString

		err := rows.Scan(
			&state.ID,
			&state.Name,
			&state.Schedule,
			&lastRun,
			&lastStatus,
			&lastError,
			&nextRun,
			&state.RunCount,
			&state.FailCount,
			&state.Enabled,
		)
		if err != nil {
			continue
		}

		if lastRun.Valid {
			t := time.Unix(lastRun.Int64, 0)
			state.LastRun = &t
		}
		if lastStatus.Valid {
			state.LastStatus = TaskStatus(lastStatus.String)
		}
		if lastError.Valid {
			state.LastError = lastError.String
		}
		if nextRun.Valid {
			t := time.Unix(nextRun.Int64, 0)
			state.NextRun = &t
		}

		states = append(states, state)
	}

	return states, rows.Err()
}
