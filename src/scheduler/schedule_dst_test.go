package scheduler

import (
	"testing"
	"time"
)

func TestNextScheduledRunsSpringGapAtFirstValidInstant(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	after := time.Date(2026, time.March, 8, 1, 59, 0, 0, location)
	next, err := nextScheduled("30 2 * * *", after, location)
	if err != nil {
		t.Fatal(err)
	}
	local := next.In(location)
	if local.Year() != 2026 || local.Month() != time.March || local.Day() != 8 || local.Hour() != 3 || local.Minute() != 0 {
		t.Fatalf("spring-gap run = %s, want 2026-03-08 03:00 local", local.Format(time.RFC3339))
	}
}

func TestNextScheduledSkipsSecondFallOverlapOccurrence(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	after := time.Date(2026, time.November, 1, 5, 1, 0, 0, time.UTC).In(location)
	next, err := nextScheduled("0 1 * * *", after, location)
	if err != nil {
		t.Fatal(err)
	}
	local := next.In(location)
	if local.Year() != 2026 || local.Month() != time.November || local.Day() != 2 || local.Hour() != 1 || local.Minute() != 0 {
		t.Fatalf("fall-overlap run = %s, want 2026-11-02 01:00 local", local.Format(time.RFC3339))
	}
}

func TestDefaultTaskTimeoutUsesConfiguredTimezoneAcrossDST(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.November, 1, 0, 1, 0, 0, location)
	localDeadline := defaultTaskTimeoutAt("0 * * * *", location, now)
	utcDeadline := defaultTaskTimeoutAt("0 * * * *", time.UTC, now)
	if localDeadline != time.Hour {
		t.Fatalf("New York DST deadline = %s, want 1h", localDeadline)
	}
	if utcDeadline != 30*time.Minute {
		t.Fatalf("UTC deadline = %s, want 30m", utcDeadline)
	}
}
