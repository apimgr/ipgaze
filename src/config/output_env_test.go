package config

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestOutputPreferenceFromEnvironmentUsesBooleanConfigFallback(t *testing.T) {
	previousLogger := slog.Default()
	var logs bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })

	t.Setenv("IPGAZE_OUTPUT_COLOR", "invalid")
	fallback := true
	if got := outputPreferenceFromEnvironment("IPGAZE_OUTPUT_COLOR", &fallback); got != &fallback || !*got {
		t.Fatalf("invalid environment preference = %v, want configured true fallback", got)
	}
	if got := outputPreferenceFromEnvironment("IPGAZE_OUTPUT_COLOR", nil); got != nil {
		t.Fatalf("invalid environment preference with auto config = %v, want nil", got)
	}
	if got := strings.Count(logs.String(), "setting=IPGAZE_OUTPUT_COLOR"); got != 1 {
		t.Fatalf("invalid preference warning count = %d, want one per setting; logs=%q", got, logs.String())
	}
}

func TestParseBoolOrDefaultWarnsOncePerSetting(t *testing.T) {
	previousLogger := slog.Default()
	var logs bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })
	for range 2 {
		if got := ParseBoolOrDefault("test_boolean_warn_once", "invalid", true); !got {
			t.Fatal("invalid value did not retain the supplied default")
		}
	}
	if got := strings.Count(logs.String(), "setting=test_boolean_warn_once"); got != 1 {
		t.Fatalf("warning count = %d, want one; logs=%q", got, logs.String())
	}
}
