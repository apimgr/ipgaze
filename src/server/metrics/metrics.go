package metrics

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// RecordDBQuery updates the bounded-cardinality database metrics for one SQL
// operation. Table names are taken only from the app's static SQL statements.
func RecordDBQuery(query string, duration time.Duration, err error) {
	operation, table := classifyDBStatement(query)
	DBQueriesTotal.WithLabelValues(operation, table).Inc()
	DBQueryDuration.WithLabelValues(operation, table).Observe(duration.Seconds())
	if err != nil {
		DBErrorsTotal.WithLabelValues(operation, classifyDBError(err)).Inc()
	}
}

// RecordAuthAttempt records only the authentication mechanism and outcome;
// credentials and caller identifiers are never metric labels.
func RecordAuthAttempt(method, status string) {
	AuthAttemptsTotal.WithLabelValues(method, status).Inc()
}

// RecordDBBusyRetry records one SQLite write retry caused by SQLITE_BUSY or
// SQLITE_LOCKED.
func RecordDBBusyRetry() { DBBusyTotal.Inc() }

// ObserveDBWriteWait records time spent waiting for the serialized SQLite
// write handle and file lock.
func ObserveDBWriteWait(duration time.Duration) {
	DBWriteWait.Observe(duration.Seconds())
}

func classifyDBStatement(query string) (string, string) {
	fields := strings.Fields(strings.TrimSpace(query))
	if len(fields) == 0 {
		return "other", "unknown"
	}
	op := strings.ToLower(strings.Trim(fields[0], "(\"`"))
	if op == "with" {
		for _, field := range fields[1:] {
			candidate := strings.ToLower(strings.Trim(field, "(\"`"))
			if candidate == "select" || candidate == "insert" || candidate == "update" || candidate == "delete" {
				op = candidate
				break
			}
		}
	}
	if op != "select" && op != "insert" && op != "update" && op != "delete" {
		op = "other"
	}
	for i, field := range fields {
		key := strings.ToLower(strings.Trim(field, "(\"`"))
		if key != "from" && key != "into" && (op != "update" || i != 0) {
			continue
		}
		if key == "from" || key == "into" || i == 0 {
			if i+1 >= len(fields) {
				break
			}
			table := strings.Trim(fields[i+1], "(\"`[];,)")
			table = strings.TrimSuffix(table, ";")
			table = strings.TrimPrefix(strings.ToLower(table), "srv_")
			if isKnownDBTable(table) {
				return op, strings.ToLower(table)
			}
		}
	}
	return op, "unknown"
}

func isKnownDBTable(table string) bool {
	switch strings.ToLower(table) {
	case "rate_limits", "audit_log", "server_state", "scheduler_tasks", "scheduler_history", "update_check_state", "backups", "owners", "api_tokens", "token_view_nonces", "app_secrets", "pgp_keypairs", "security_pgp_key_metadata", "ip_blocks", "security_reports", "security_thanks", "captcha_challenges":
		return true
	default:
		return false
	}
}

func classifyDBError(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "timeout"):
		return "timeout"
	case strings.Contains(message, "unique"), strings.Contains(message, "duplicate"):
		return "duplicate"
	case strings.Contains(message, "constraint"):
		return "constraint"
	case strings.Contains(message, "connection"), strings.Contains(message, "database is closed"):
		return "connection"
	default:
		return "other"
	}
}

// StartDBStatsUpdater periodically exports database/sql pool statistics until stop closes.
func StartDBStatsUpdater(db interface{ Stats() sql.DBStats }, stop <-chan struct{}) {
	if db == nil {
		return
	}
	StartDBStatsProvider(db.Stats, stop)
}

// StartDBStatsProvider periodically exports pool stats from the current DB.
// The provider can follow database reconnections without spawning more updaters.
func StartDBStatsProvider(provider func() sql.DBStats, stop <-chan struct{}) {
	if provider == nil {
		return
	}
	update := func() {
		stats := provider()
		DBConnectionsOpen.Set(float64(stats.OpenConnections))
		DBConnectionsInUse.Set(float64(stats.InUse))
	}
	update()
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				update()
			}
		}
	}()
}

// StartOwnerTokenMetricsUpdater refreshes the active primary and linked token
// counts until stop is closed. Query failures leave the last good gauges intact.
func StartOwnerTokenMetricsUpdater(provider func() (int64, int64, error), stop <-chan struct{}) {
	if provider == nil {
		return
	}
	update := func() {
		primary, linked, err := provider()
		if err != nil {
			slog.Warn("metrics: failed to refresh active owner token counts", "error", err)
			return
		}
		OwnerTokensActive.WithLabelValues("primary").Set(float64(primary))
		OwnerTokensActive.WithLabelValues("linked").Set(float64(linked))
	}
	update()
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				update()
			}
		}
	}()
}

var (
	// App info
	AppInfo = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ipgaze_app_info",
		Help: "Application information.",
	}, []string{"version", "commit", "build_date", "go_version"})

	AppUptime = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ipgaze_app_uptime_seconds",
		Help: "Application uptime in seconds.",
	})

	AppStartTime = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ipgaze_app_start_timestamp",
		Help: "Unix timestamp when the application started.",
	})

	// HTTP metrics
	HTTPRequestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipgaze_http_requests_total",
		Help: "Total number of HTTP requests.",
	}, []string{"method", "path", "status"})

	HTTPRequestDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "ipgaze_http_request_duration_seconds",
		Help:    "HTTP request duration in seconds.",
		Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
	}, []string{"method", "path"})

	HTTPRequestSize = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "ipgaze_http_request_size_bytes",
		Help:    "HTTP request size in bytes.",
		Buckets: []float64{100, 1000, 10000, 100000, 1000000, 10000000},
	}, []string{"method", "path"})

	HTTPResponseSize = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "ipgaze_http_response_size_bytes",
		Help:    "HTTP response size in bytes.",
		Buckets: []float64{100, 1000, 10000, 100000, 1000000, 10000000},
	}, []string{"method", "path"})

	HTTPActiveRequests = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ipgaze_http_active_requests",
		Help: "Number of HTTP requests currently being processed.",
	})

	// Database metrics
	DBQueriesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipgaze_db_queries_total",
		Help: "Total number of database queries.",
	}, []string{"operation", "table"})

	DBQueryDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "ipgaze_db_query_duration_seconds",
		Help:    "Database query duration in seconds.",
		Buckets: []float64{0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1},
	}, []string{"operation", "table"})

	DBConnectionsOpen = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ipgaze_db_connections_open",
		Help: "Number of open database connections.",
	})

	DBConnectionsInUse = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ipgaze_db_connections_in_use",
		Help: "Number of database connections currently in use.",
	})

	DBErrorsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipgaze_db_errors_total",
		Help: "Total number of database errors.",
	}, []string{"operation", "error_type"})

	DBBusyTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "ipgaze_db_busy_total",
		Help: "SQLite writes that hit a busy or locked error and were retried.",
	})

	DBWriteWait = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "ipgaze_db_write_wait_seconds",
		Help:    "Time a SQLite write waited for the single write handle and file lock.",
		Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
	})

	// Cache metrics
	CacheHitsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipgaze_cache_hits_total",
		Help: "Total number of cache hits.",
	}, []string{"cache"})

	CacheMissesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipgaze_cache_misses_total",
		Help: "Total number of cache misses.",
	}, []string{"cache"})

	CacheEvictionsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipgaze_cache_evictions_total",
		Help: "Total number of cache evictions.",
	}, []string{"cache"})

	CacheSize = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ipgaze_cache_size",
		Help: "Current number of items in the cache.",
	}, []string{"cache"})

	CacheBytes = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ipgaze_cache_bytes",
		Help: "Current size of the cache in bytes.",
	}, []string{"cache"})

	// Scheduler metrics
	SchedulerTasksTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipgaze_scheduler_tasks_total",
		Help: "Total number of scheduler task runs.",
	}, []string{"task", "status"})

	SchedulerTaskDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "ipgaze_scheduler_task_duration_seconds",
		Help:    "Scheduler task duration in seconds.",
		Buckets: []float64{0.1, 0.5, 1, 5, 10, 30, 60, 300, 600},
	}, []string{"task"})

	SchedulerTasksRunning = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ipgaze_scheduler_tasks_running",
		Help: "Number of currently running scheduler tasks.",
	}, []string{"task"})

	SchedulerLastRunTimestamp = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ipgaze_scheduler_last_run_timestamp",
		Help: "Unix timestamp of the last task run.",
	}, []string{"task"})

	// Authentication metrics (REQUIRED per AI.md PART 20)
	AuthAttemptsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipgaze_auth_attempts_total",
		Help: "Total number of authentication attempts.",
	}, []string{"method", "status"})

	OwnerTokensActive = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ipgaze_owner_tokens_active",
		Help: "Number of active owner tokens by kind.",
	}, []string{"kind"})

	// Rate limiting metrics are always emitted because rate limiting is always on.
	RateLimitRequestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipgaze_ratelimit_requests_total",
		Help: "Total rate-limited requests processed.",
	}, []string{"limit", "status"})

	RateLimitBlockedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipgaze_ratelimit_blocked_total",
		Help: "Total requests blocked by rate limiter.",
	}, []string{"limit"})

	// Tor metrics (if Tor enabled — registered always so /metrics is always consistent)
	TorEnabled = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ipgaze_tor_enabled",
		Help: "1 if Tor hidden service support is enabled, 0 otherwise.",
	})

	TorRunning = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ipgaze_tor_running",
		Help: "1 if the Tor process is currently running, 0 otherwise.",
	})

	TorCircuitEstablished = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ipgaze_tor_circuit_established",
		Help: "1 if a Tor circuit is established, 0 otherwise.",
	})

	TorRequestsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "ipgaze_tor_requests_total",
		Help: "Total requests received via the Tor hidden service.",
	})

	// System metrics (registered only when include_system: true)
	SystemCPUUsagePercent    prometheus.Gauge
	SystemMemoryUsagePercent prometheus.Gauge
	SystemMemoryUsedBytes    prometheus.Gauge
	SystemMemoryTotalBytes   prometheus.Gauge
	SystemDiskUsagePercent   *prometheus.GaugeVec
	SystemDiskUsedBytes      *prometheus.GaugeVec
	SystemDiskTotalBytes     *prometheus.GaugeVec

	// Go runtime metrics (registered only when include_runtime: true)
	GoGoroutines    prometheus.Gauge
	GoMemAllocBytes prometheus.Gauge
	GoMemSysBytes   prometheus.Gauge
	GoGCRunsTotal   prometheus.Counter
	GoGCPauseTotal  prometheus.Counter
)

func init() {
	OwnerTokensActive.WithLabelValues("primary").Set(0)
	OwnerTokensActive.WithLabelValues("linked").Set(0)
}

var httpBucketsMu sync.Mutex

// ConfigureHTTPHistogramBuckets replaces the startup-default HTTP histograms
// before the server begins accepting requests. Histogram bucket changes are
// not applied during config reload because replacement resets observations.
func ConfigureHTTPHistogramBuckets(durationBuckets, sizeBuckets []float64) error {
	if err := validateHistogramBuckets("duration", durationBuckets); err != nil {
		return err
	}
	if err := validateHistogramBuckets("size", sizeBuckets); err != nil {
		return err
	}

	httpBucketsMu.Lock()
	defer httpBucketsMu.Unlock()

	previousDuration, previousRequestSize, previousResponseSize := HTTPRequestDuration, HTTPRequestSize, HTTPResponseSize
	registerer := prometheus.DefaultRegisterer
	registerer.Unregister(previousDuration)
	registerer.Unregister(previousRequestSize)
	registerer.Unregister(previousResponseSize)

	duration, requestSize, responseSize, err := registerHTTPHistogramCollectors(registerer, durationBuckets, sizeBuckets)
	if err != nil {
		restoredDuration, restoredRequestSize, restoredResponseSize, restoreErr := registerHTTPHistogramCollectors(registerer, defaultHTTPDurationBuckets, defaultHTTPSizeBuckets)
		if restoreErr == nil {
			HTTPRequestDuration = restoredDuration
			HTTPRequestSize = restoredRequestSize
			HTTPResponseSize = restoredResponseSize
		} else {
			HTTPRequestDuration, HTTPRequestSize, HTTPResponseSize = previousDuration, previousRequestSize, previousResponseSize
			return fmt.Errorf("register HTTP histogram buckets: %w (restore defaults: %v)", err, restoreErr)
		}
		return err
	}
	HTTPRequestDuration, HTTPRequestSize, HTTPResponseSize = duration, requestSize, responseSize
	return nil
}

var defaultHTTPDurationBuckets = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}
var defaultHTTPSizeBuckets = []float64{100, 1000, 10000, 100000, 1000000, 10000000}

func validateHistogramBuckets(name string, buckets []float64) error {
	if len(buckets) == 0 {
		return fmt.Errorf("%s histogram buckets must not be empty", name)
	}
	for i, bucket := range buckets {
		if bucket <= 0 || math.IsNaN(bucket) || math.IsInf(bucket, 0) || (i > 0 && bucket <= buckets[i-1]) {
			return fmt.Errorf("%s histogram buckets must be finite, positive, and strictly increasing", name)
		}
	}
	return nil
}

func registerHTTPHistogramCollectors(registerer prometheus.Registerer, durationBuckets, sizeBuckets []float64) (*prometheus.HistogramVec, *prometheus.HistogramVec, *prometheus.HistogramVec, error) {
	duration := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "ipgaze_http_request_duration_seconds",
		Help:    "HTTP request duration in seconds.",
		Buckets: append([]float64(nil), durationBuckets...),
	}, []string{"method", "path"})
	requestSize := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "ipgaze_http_request_size_bytes",
		Help:    "HTTP request size in bytes.",
		Buckets: append([]float64(nil), sizeBuckets...),
	}, []string{"method", "path"})
	responseSize := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "ipgaze_http_response_size_bytes",
		Help:    "HTTP response size in bytes.",
		Buckets: append([]float64(nil), sizeBuckets...),
	}, []string{"method", "path"})
	registered := make([]prometheus.Collector, 0, 3)
	for _, collector := range []prometheus.Collector{duration, requestSize, responseSize} {
		if err := registerer.Register(collector); err != nil {
			for _, previous := range registered {
				registerer.Unregister(previous)
			}
			return nil, nil, nil, err
		}
		registered = append(registered, collector)
	}
	return duration, requestSize, responseSize, nil
}

// InitAppInfo sets the app info gauge and start time. Call once at startup.
func InitAppInfo(version, commit, buildDate string) {
	AppInfo.With(prometheus.Labels{
		"version":    version,
		"commit":     commit,
		"build_date": buildDate,
		"go_version": runtime.Version(),
	}).Set(1)
	AppStartTime.Set(float64(time.Now().Unix()))
}

// RegisterSystemMetrics registers system-level gauges (CPU, memory, disk) into the
// default registry. Only call this when include_system is true — calling it twice panics.
func RegisterSystemMetrics() {
	SystemCPUUsagePercent = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ipgaze_system_cpu_usage_percent",
		Help: "Current CPU usage percentage (0-100).",
	})
	SystemMemoryUsagePercent = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ipgaze_system_memory_usage_percent",
		Help: "Current memory usage percentage (0-100).",
	})
	SystemMemoryUsedBytes = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ipgaze_system_memory_used_bytes",
		Help: "Memory currently in use (bytes).",
	})
	SystemMemoryTotalBytes = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ipgaze_system_memory_total_bytes",
		Help: "Total system memory (bytes).",
	})
	SystemDiskUsagePercent = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ipgaze_system_disk_usage_percent",
		Help: "Disk usage percentage for the data directory.",
	}, []string{"path"})
	SystemDiskUsedBytes = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ipgaze_system_disk_used_bytes",
		Help: "Disk space used (bytes).",
	}, []string{"path"})
	SystemDiskTotalBytes = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ipgaze_system_disk_total_bytes",
		Help: "Total disk space (bytes).",
	}, []string{"path"})
}

// RegisterRuntimeMetrics registers the Go runtime metrics into the default registry.
// Only call this when include_runtime is true — calling it twice will panic.
func RegisterRuntimeMetrics() {
	GoGoroutines = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ipgaze_go_goroutines",
		Help: "Number of goroutines currently running.",
	})
	GoMemAllocBytes = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ipgaze_go_mem_alloc_bytes",
		Help: "Number of bytes allocated and still in use.",
	})
	GoMemSysBytes = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ipgaze_go_mem_sys_bytes",
		Help: "Number of bytes obtained from the OS.",
	})
	GoGCRunsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "ipgaze_go_gc_runs_total",
		Help: "Total number of completed GC cycles.",
	})
	GoGCPauseTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "ipgaze_go_gc_pause_total_seconds",
		Help: "Total time spent in GC stop-the-world pauses.",
	})
}
