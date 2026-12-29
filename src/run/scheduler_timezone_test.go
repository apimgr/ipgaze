package run

import (
	"testing"
	"time"
)

func TestTaskScheduleLocationUsesConfiguredTimezone(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skipf("timezone data unavailable: %v", err)
	}
	if got := taskScheduleLocationFor("America/New_York"); got.String() != location.String() {
		t.Fatalf("location = %q, want %q", got, location)
	}
}

func TestTaskScheduleLocationFallsBackForEmptyOrInvalidTimezone(t *testing.T) {
	for _, timezone := range []string{"", "Invalid/Timezone"} {
		if got := taskScheduleLocationFor(timezone); got != time.Local {
			t.Errorf("location for %q = %v, want process-local fallback %v", timezone, got, time.Local)
		}
	}
}
