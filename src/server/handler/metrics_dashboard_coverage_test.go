package handler

import (
	"strings"
	"testing"
)

func TestGrafanaDashboardCoversPart20MetricInventory(t *testing.T) {
	var expressions strings.Builder
	for _, panel := range grafanaPanelSpecs("ipgaze") {
		expressions.WriteString(panel.expr)
		expressions.WriteByte('\n')
	}

	metrics := []string{
		"app_info", "app_uptime_seconds", "app_start_timestamp",
		"http_requests_total", "http_request_duration_seconds_bucket",
		"http_request_size_bytes_sum", "http_response_size_bytes_sum", "http_active_requests",
		"db_queries_total", "db_query_duration_seconds_bucket", "db_connections_open",
		"db_connections_in_use", "db_errors_total", "db_busy_total", "db_write_wait_seconds_bucket",
		"cache_hits_total", "cache_misses_total", "cache_evictions_total", "cache_size", "cache_bytes",
		"scheduler_tasks_total", "scheduler_task_duration_seconds_bucket", "scheduler_tasks_running",
		"scheduler_last_run_timestamp", "ratelimit_requests_total", "ratelimit_blocked_total",
		"system_cpu_usage_percent", "system_memory_usage_percent", "system_memory_used_bytes",
		"system_memory_total_bytes", "system_disk_usage_percent", "system_disk_used_bytes",
		"system_disk_total_bytes", "go_goroutines", "go_mem_alloc_bytes", "go_mem_sys_bytes",
		"go_gc_runs_total", "go_gc_pause_total_seconds", "auth_attempts_total", "owner_tokens_active",
		"tor_enabled", "tor_running", "tor_circuit_established", "tor_requests_total",
	}
	for _, metric := range metrics {
		if !strings.Contains(expressions.String(), "ipgaze_"+metric) {
			t.Errorf("Grafana dashboard has no panel query for %s", metric)
		}
	}
}
