package svcmgr

import (
	"errors"
	"reflect"
	"testing"
)

func TestRestartLaunchdPropagatesStopFailure(t *testing.T) {
	stopErr := errors.New("launchctl unload failed")
	var calls []string
	err := restartLaunchd(
		func() error { calls = append(calls, "stop"); return stopErr },
		func() error { calls = append(calls, "start"); return nil },
	)
	if !errors.Is(err, stopErr) {
		t.Fatalf("restartLaunchd() error = %v, want %v", err, stopErr)
	}
	if want := []string{"stop"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("restart calls = %v, want %v", calls, want)
	}
}

func TestLaunchdProcessStatus(t *testing.T) {
	tests := []struct {
		name  string
		input string
		state string
		pid   string
	}{
		{name: "running", input: `"PID" = 431;` + "\n", state: "running", pid: "431"},
		{name: "loaded but stopped", input: `"PID" = 0;` + "\n", state: "stopped"},
		{name: "no pid", input: `"LastExitStatus" = 0;` + "\n", state: "stopped"},
		{name: "malformed pid", input: `"PID" = unknown;` + "\n", state: "stopped"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			state, pid := launchdProcessStatus(test.input)
			if state != test.state || pid != test.pid {
				t.Fatalf("launchdProcessStatus() = %q, %q; want %q, %q", state, pid, test.state, test.pid)
			}
		})
	}
}

func TestLaunchdDisableUsesLoadedStateRatherThanRunningState(t *testing.T) {
	if !shouldUnloadLaunchd(SystemServiceStatusInfo{Loaded: true, State: "stopped", AutoStart: "disabled"}) {
		t.Fatal("loaded stopped launchd job should remain eligible for unload")
	}
	if shouldUnloadLaunchd(SystemServiceStatusInfo{Loaded: false, State: "stopped", AutoStart: "enabled"}) {
		t.Fatal("unloaded launchd job should not be unloaded again")
	}
}

func TestLaunchdServiceEnabledParsesPersistentOverride(t *testing.T) {
	label := "io.github.apimgr.ipgaze"
	tests := []struct {
		name   string
		value  string
		wantOn bool
	}{
		{name: "launchctl disabled true", value: "true", wantOn: false},
		{name: "launchctl enabled false", value: "false", wantOn: true},
		{name: "legacy disabled", value: "disabled", wantOn: false},
		{name: "legacy enabled", value: "enabled", wantOn: true},
		{name: "absent override defaults enabled", value: "", wantOn: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			output := "disabled services = {\n"
			if test.value != "" {
				output += `  "` + label + `" => ` + test.value + ";\n"
			}
			output += "}\n"
			if got := launchdServiceEnabled(output, label); got != test.wantOn {
				t.Fatalf("launchdServiceEnabled() = %t, want %t", got, test.wantOn)
			}
		})
	}
}
