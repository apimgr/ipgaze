//go:build windows

package svcmgr

import (
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/paths"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func TestWindowsDaemonizeWarnsWithInstallCommand(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stderr
	os.Stderr = write
	defer func() { os.Stderr = previous }()
	if err := Daemonize("en"); err != nil {
		t.Fatalf("Daemonize() error = %v", err)
	}
	if err := write.Close(); err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(read)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(output), "--service --install") || !strings.Contains(string(output), "it also enables and starts it") {
		t.Fatalf("Daemonize() warning = %q, want the documented service-install command", output)
	}
}

func TestWindowsServiceDirectoriesUseResolvedPaths(t *testing.T) {
	dirs := paths.Directories{
		Config:   `C:\Custom\Config`,
		Data:     `D:\Custom\Data`,
		Logs:     `E:\Custom\Logs`,
		Cache:    `F:\Custom\Cache`,
		SSL:      `C:\Custom\Config\ssl`,
		Security: `C:\Custom\Config\security`,
		DB:       `G:\Custom\Database`,
		Backup:   `H:\Custom\Backups`,
		PID:      `D:\Custom\Run\ipgaze.pid`,
	}
	want := []string{
		dirs.Config, dirs.Data, dirs.Logs, dirs.Cache,
		dirs.SSL, dirs.Security, dirs.DB, dirs.Backup, `D:\Custom\Run`,
	}
	if got := windowsServiceDirectories(dirs); !reflect.DeepEqual(got, want) {
		t.Fatalf("windowsServiceDirectories() = %#v, want %#v", got, want)
	}
}

func TestWindowsUserTaskCreateUsesCurrentUserLogon(t *testing.T) {
	got := windowsUserTaskCreateArgs(`C:\Users\Alice\AppData\Local\IPGaze\ipgaze.exe`)
	want := []string{"/Create", "/SC", "ONLOGON", "/TN", appName,
		"/TR", `"C:\Users\Alice\AppData\Local\IPGaze\ipgaze.exe"`, "/F"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("windowsUserTaskCreateArgs() = %#v, want %#v", got, want)
	}
}

func TestParseWindowsTaskStatus(t *testing.T) {
	tests := []struct {
		name       string
		output     string
		wantRun    bool
		wantEnable bool
	}{
		{name: "ready", output: "TaskName: \\ipgaze\nStatus: Ready\n", wantEnable: true},
		{name: "running", output: "TaskName: \\ipgaze\nStatus: Running\n", wantRun: true, wantEnable: true},
		{name: "disabled", output: "TaskName: \\ipgaze\nStatus: Disabled\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			running, enabled := parseWindowsTaskStatus(test.output)
			if running != test.wantRun || enabled != test.wantEnable {
				t.Fatalf("parseWindowsTaskStatus() = (%t, %t), want (%t, %t)", running, enabled, test.wantRun, test.wantEnable)
			}
		})
	}
}

func TestUniqueWindowsProcessIDForPath(t *testing.T) {
	path := `C:\Users\Alice\AppData\Local\IPGaze\ipgaze.exe`
	tests := []struct {
		name      string
		processes []windowsProcessIdentity
		want      string
	}{
		{name: "one exact executable", processes: []windowsProcessIdentity{{PID: 321, Path: path}}, want: "321"},
		{name: "different executable", processes: []windowsProcessIdentity{{PID: 321, Path: `C:\Other\ipgaze.exe`}}},
		{name: "ambiguous exact executables", processes: []windowsProcessIdentity{{PID: 321, Path: path}, {PID: 322, Path: path}}},
		{name: "ignore zero PID", processes: []windowsProcessIdentity{{PID: 0, Path: path}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := uniqueWindowsProcessIDForPath(path, test.processes); got != test.want {
				t.Fatalf("uniqueWindowsProcessIDForPath() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestWindowsDaemonizeUsesSelectedLanguage(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stderr
	os.Stderr = write
	defer func() { os.Stderr = previous }()
	if err := Daemonize("es"); err != nil {
		t.Fatalf("Daemonize() error = %v", err)
	}
	if err := write.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stderr = previous
	output, err := io.ReadAll(read)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(output), "Advertencia") || !strings.Contains(string(output), "--service --install") {
		t.Fatalf("Spanish Daemonize() warning = %q", output)
	}
}

func TestRestartWindowsServiceWaitsForSCMTransitions(t *testing.T) {
	states := []svc.State{svc.Running, svc.StopPending, svc.Stopped, svc.Stopped, svc.StartPending, svc.Running}
	queries := 0
	query := func() (svc.Status, error) {
		state := states[queries]
		queries++
		return svc.Status{State: state}, nil
	}
	stopped := false
	started := false
	stop := func() error {
		stopped = true
		return nil
	}
	start := func() error {
		started = true
		return nil
	}

	if err := restartWindowsServiceWith(query, stop, start, time.Second, time.Millisecond); err != nil {
		t.Fatalf("restartWindowsServiceWith() error = %v", err)
	}
	if !stopped || !started || queries != len(states) {
		t.Fatalf("restart transitions = stopped:%t started:%t queries:%d; want both actions and %d queries", stopped, started, queries, len(states))
	}
}

func TestStartWindowsServiceWaitsForRunningState(t *testing.T) {
	states := []svc.State{svc.Stopped, svc.StartPending, svc.Running}
	queries := 0
	query := func() (svc.Status, error) {
		state := states[queries]
		queries++
		return svc.Status{State: state}, nil
	}
	started := false
	start := func() error {
		started = true
		return nil
	}
	if err := startWindowsServiceWith(query, start, time.Second, time.Millisecond); err != nil {
		t.Fatalf("startWindowsServiceWith() error = %v", err)
	}
	if !started || queries != len(states) {
		t.Fatalf("start transition = started:%t queries:%d; want start and %d queries", started, queries, len(states))
	}
}

func TestStartWindowsServiceWaitsForStopPendingState(t *testing.T) {
	states := []svc.State{svc.StopPending, svc.Stopped, svc.Stopped, svc.StartPending, svc.Running}
	queries := 0
	query := func() (svc.Status, error) {
		state := states[queries]
		queries++
		return svc.Status{State: state}, nil
	}
	started := false
	start := func() error {
		started = true
		return nil
	}
	if err := startWindowsServiceWith(query, start, time.Second, time.Millisecond); err != nil {
		t.Fatalf("startWindowsServiceWith() error = %v", err)
	}
	if !started || queries != len(states) {
		t.Fatalf("start transition = started:%t queries:%d; want start after stop completes and %d queries", started, queries, len(states))
	}
}

func TestStopWindowsServiceSkipsAlreadyStoppedService(t *testing.T) {
	queries := 0
	query := func() (svc.Status, error) {
		queries++
		return svc.Status{State: svc.Stopped}, nil
	}
	stop := func() error { t.Fatal("stopped service received another stop command"); return nil }
	if err := stopWindowsServiceWith(query, stop, time.Second, time.Millisecond); err != nil {
		t.Fatalf("stopWindowsServiceWith() error = %v", err)
	}
	if queries != 1 {
		t.Fatalf("SCM queried %d times, want 1", queries)
	}
}

func TestStopWindowsServiceWaitsForStartPendingState(t *testing.T) {
	states := []svc.State{svc.StartPending, svc.Running, svc.Running, svc.StopPending, svc.Stopped}
	queries := 0
	query := func() (svc.Status, error) {
		state := states[queries]
		queries++
		return svc.Status{State: state}, nil
	}
	stopped := false
	stop := func() error {
		stopped = true
		return nil
	}
	if err := stopWindowsServiceWith(query, stop, time.Second, time.Millisecond); err != nil {
		t.Fatalf("stopWindowsServiceWith() error = %v", err)
	}
	if !stopped || queries != len(states) {
		t.Fatalf("stop transition = stopped:%t queries:%d; want stop after start completes and %d queries", stopped, queries, len(states))
	}
}

func TestStopWindowsServiceAcceptsStartupFailure(t *testing.T) {
	states := []svc.State{svc.StartPending, svc.Stopped, svc.Stopped}
	queries := 0
	query := func() (svc.Status, error) {
		state := states[queries]
		queries++
		return svc.Status{State: state}, nil
	}
	stop := func() error { t.Fatal("stopped service received a stop command"); return nil }
	if err := stopWindowsServiceWith(query, stop, time.Second, time.Millisecond); err != nil {
		t.Fatalf("stopWindowsServiceWith() error = %v", err)
	}
	if queries != len(states) {
		t.Fatalf("SCM queried %d times, want %d", queries, len(states))
	}
}

func TestRestartWindowsServicePropagatesStopFailure(t *testing.T) {
	wantErr := errors.New("SCM stop failed")
	query := func() (svc.Status, error) { return svc.Status{State: svc.Running}, nil }
	stop := func() error { return wantErr }
	start := func() error { t.Fatal("service started after stop failed"); return nil }
	if err := restartWindowsServiceWith(query, stop, start, time.Second, time.Millisecond); !errors.Is(err, wantErr) {
		t.Fatalf("restartWindowsServiceWith() error = %v, want %v", err, wantErr)
	}
}

func TestWindowsServiceConfigNeedsUpdate(t *testing.T) {
	current := mgr.Config{
		BinaryPathName:   `"C:\Program Files\apimgr\ipgaze\ipgaze.exe"`,
		DisplayName:      windowsServiceDisplayName,
		StartType:        mgr.StartAutomatic,
		ServiceStartName: `NT SERVICE\ipgaze`,
	}
	if windowsServiceConfigNeedsUpdate(current, current) {
		t.Fatal("matching SCM configuration requested a refresh")
	}
	changed := current
	changed.BinaryPathName = `"C:\ipgaze.exe"`
	if !windowsServiceConfigNeedsUpdate(current, changed) {
		t.Fatal("different binary path did not request an SCM refresh")
	}
}

func TestWindowsServiceBinaryPathQuotesSpaces(t *testing.T) {
	got := windowsServiceBinaryPath(`C:\Program Files\apimgr\ipgaze\ipgaze.exe`)
	want := `"C:\Program Files\apimgr\ipgaze\ipgaze.exe"`
	if got != want {
		t.Fatalf("windowsServiceBinaryPath() = %q, want %q", got, want)
	}
}
