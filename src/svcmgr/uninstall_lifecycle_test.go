package svcmgr

import (
	"errors"
	"reflect"
	"testing"
)

func TestPrepareServiceUninstallOrdersRunningEnabledService(t *testing.T) {
	var calls []string
	err := prepareServiceUninstall(SystemServiceStatusInfo{Installed: true, State: "running", AutoStart: "enabled"},
		func() error { calls = append(calls, "stop"); return nil },
		func() error { calls = append(calls, "disable"); return nil },
	)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"stop", "disable"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("lifecycle calls = %#v, want %#v", calls, want)
	}
}

func TestPrepareServiceUninstallSkipsStopForStoppedService(t *testing.T) {
	var calls []string
	err := prepareServiceUninstall(SystemServiceStatusInfo{Installed: true, State: "stopped", AutoStart: "disabled"},
		func() error { calls = append(calls, "stop"); return nil },
		func() error { calls = append(calls, "disable"); return nil },
	)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"disable"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("lifecycle calls = %#v, want %#v", calls, want)
	}
}

func TestPrepareServiceUninstallStopsRunningAndDisablesService(t *testing.T) {
	var calls []string
	err := prepareServiceUninstall(SystemServiceStatusInfo{Installed: true, State: "running", AutoStart: "disabled"},
		func() error { calls = append(calls, "stop"); return nil },
		func() error { calls = append(calls, "disable"); return nil },
	)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"stop", "disable"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("lifecycle calls = %#v, want %#v", calls, want)
	}
}

func TestPrepareServiceUninstallStopsBeforeReturningStopFailure(t *testing.T) {
	wantErr := errors.New("stop failed")
	disabled := false
	err := prepareServiceUninstall(SystemServiceStatusInfo{Installed: true, State: "running", AutoStart: "enabled"},
		func() error { return wantErr },
		func() error { disabled = true; return nil },
	)
	if !errors.Is(err, wantErr) {
		t.Fatalf("uninstall error = %v, want %v", err, wantErr)
	}
	if disabled {
		t.Fatal("disable ran after stop failed")
	}
}

func TestPrepareServiceUninstallAbortsOnDisableFailure(t *testing.T) {
	wantErr := errors.New("disable failed")
	err := prepareServiceUninstall(SystemServiceStatusInfo{Installed: true, State: "stopped", AutoStart: "enabled"},
		func() error { t.Fatal("stop called for stopped service"); return nil },
		func() error { return wantErr },
	)
	if !errors.Is(err, wantErr) {
		t.Fatalf("uninstall error = %v, want %v", err, wantErr)
	}
}

func TestPrepareServiceUninstallSkipsMissingService(t *testing.T) {
	calls := 0
	err := prepareServiceUninstall(SystemServiceStatusInfo{Installed: false, State: "unknown", AutoStart: "unknown"},
		func() error { calls++; return nil },
		func() error { calls++; return nil },
	)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("lifecycle callbacks = %d for missing service", calls)
	}
}
