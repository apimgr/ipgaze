package sourcehealth

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestMarkGoneLogsOncePerSourcePerDayAndClears(t *testing.T) {
	previous := slog.Default()
	var output bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() {
		slog.SetDefault(previous)
		sourceStates.Lock()
		delete(sourceStates.states, "test_source")
		delete(sourceStates.warned, "test_source")
		sourceStates.Unlock()
	})

	now := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	markGoneAt("test_source", "https://example.test/list?token=sensitive", 404, "error", now)
	markGoneAt("test_source", "https://example.test/list?token=sensitive", 410, "error", now.Add(time.Hour))
	if got := strings.Count(output.String(), "Data source test_source is gone:"); got != 1 {
		t.Fatalf("daily warning count = %d, want 1: %s", got, output.String())
	}
	if strings.Contains(output.String(), "sensitive") || !strings.Contains(output.String(), "token=xxxxx") {
		t.Fatalf("warning did not redact URL credentials: %s", output.String())
	}
	if status, ok := Status("test_source"); !ok || status != "error" {
		t.Fatalf("source state = %q, %v; want error, true", status, ok)
	}

	markGoneAt("test_source", "https://example.test/list", 404, "error", now.Add(24*time.Hour))
	if got := strings.Count(output.String(), "Data source test_source is gone:"); got != 2 {
		t.Fatalf("next-day warning count = %d, want 2", got)
	}
	Clear("test_source")
	if _, ok := Status("test_source"); ok {
		t.Fatal("successful source recovery did not clear permanent failure state")
	}
}

func TestMarkGoneIgnoresTransientStatuses(t *testing.T) {
	if MarkGone("test_transient", "https://example.test/list", 503, "error") {
		t.Fatal("transient status was classified as a gone source")
	}
	if _, ok := Status("test_transient"); ok {
		t.Fatal("transient status changed source health")
	}
}

func TestWarnOutdatedLogsOncePerSourcePerDay(t *testing.T) {
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	id := "geoip_test_outdated"
	WarnOutdated(id)
	WarnOutdated(id)
	if got := strings.Count(output.String(), "GeoIP database outdated"); got != 1 {
		t.Fatalf("warning count = %d, want 1; output: %s", got, output.String())
	}
}
