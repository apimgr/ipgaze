package run

import (
	"strconv"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
)

func TestRandomizedThirdPartyScheduleUsesAllowedWindow(t *testing.T) {
	for _, weekly := range []bool{false, true} {
		schedule, err := randomizedThirdPartySchedule(weekly)
		if err != nil {
			t.Fatalf("randomizedThirdPartySchedule(%t): %v", weekly, err)
		}
		fields := strings.Fields(schedule)
		if len(fields) != 5 {
			t.Fatalf("schedule %q has %d fields, want five", schedule, len(fields))
		}
		minute, err := strconv.Atoi(fields[0])
		if err != nil || minute < 0 || minute > 59 {
			t.Fatalf("schedule %q has invalid minute", schedule)
		}
		hour, err := strconv.Atoi(fields[1])
		if err != nil || hour < 3 || hour > 5 {
			t.Fatalf("schedule %q is outside the 03:00-05:59 window", schedule)
		}
		wantWeekday := "*"
		if weekly {
			wantWeekday = "0"
		}
		if fields[2] != "*" || fields[3] != "*" || fields[4] != wantWeekday {
			t.Fatalf("schedule %q has wrong calendar fields for weekly=%t", schedule, weekly)
		}
	}
}

func TestInitializeRandomizedSchedulerSchedulesPersistsDefaultsOnlyOnce(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Scheduler.BlocklistUpdate.Schedule = "0 4 * * *"
	cfg.Scheduler.CVEUpdate.Schedule = "14 4 * * *"
	saved := make(map[string]string)
	persist := func(key, value string) error {
		saved[key] = value
		return nil
	}
	if err := initializeRandomizedSchedulerSchedules(cfg, persist); err != nil {
		t.Fatalf("initializeRandomizedSchedulerSchedules: %v", err)
	}
	if len(saved) != 3 {
		t.Fatalf("persisted %d schedules, want missing GeoIP/update-check and legacy blocklist defaults", len(saved))
	}
	if cfg.Scheduler.CVEUpdate.Schedule != "14 4 * * *" {
		t.Fatalf("operator schedule changed to %q", cfg.Scheduler.CVEUpdate.Schedule)
	}
	if cfg.Scheduler.BlocklistUpdate.Schedule != saved["scheduler.blocklist_update.schedule"] {
		t.Fatalf("blocklist schedule %q does not match persisted value %q", cfg.Scheduler.BlocklistUpdate.Schedule, saved["scheduler.blocklist_update.schedule"])
	}
	if cfg.Scheduler.GeoIPUpdate.Schedule == "" || cfg.Scheduler.UpdateCheck.Schedule == "" {
		t.Fatal("missing task schedules were not initialized")
	}
	for key, value := range saved {
		if !strings.Contains(key, "schedule") || value == "" {
			t.Fatalf("invalid persistence request %q=%q", key, value)
		}
	}
	if err := initializeRandomizedSchedulerSchedules(cfg, persist); err != nil {
		t.Fatalf("initializeRandomizedSchedulerSchedules second time: %v", err)
	}
	if len(saved) != 3 {
		t.Fatalf("second initialization persisted new values, got %d saved schedules", len(saved))
	}
}
