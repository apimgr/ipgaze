package run

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/apimgr/ipgaze/src/paths"
	"github.com/apimgr/ipgaze/src/svcmgr"
)

func TestHasUserServiceInstallPath(t *testing.T) {
	tests := []struct {
		name        string
		goos        string
		serviceType svcmgr.ServiceType
		want        bool
	}{
		{name: "Linux systemd", goos: "linux", serviceType: svcmgr.ServiceSystemd, want: true},
		{name: "Linux OpenRC has no user service", goos: "linux", serviceType: svcmgr.ServiceOpenRC},
		{name: "Linux runit has no user service", goos: "linux", serviceType: svcmgr.ServiceRunit},
		{name: "macOS launchd", goos: "darwin", serviceType: svcmgr.ServiceLaunchd, want: true},
		{name: "Windows Task Scheduler user service", goos: "windows", serviceType: svcmgr.ServiceWindows, want: true},
		{name: "BSD rc.d has no user service", goos: "freebsd", serviceType: svcmgr.ServiceBSDRC},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := hasUserServiceInstallPath(test.goos, test.serviceType); got != test.want {
				t.Fatalf("hasUserServiceInstallPath(%q, %v) = %t, want %t", test.goos, test.serviceType, got, test.want)
			}
		})
	}
}

func TestPrepareSystemServiceInstallWithRunsAccountAndOwnershipBeforeRepair(t *testing.T) {
	root := t.TempDir()
	dirs := paths.Directories{
		Config:   filepath.Join(root, "config"),
		Data:     filepath.Join(root, "data"),
		Logs:     filepath.Join(root, "logs"),
		Cache:    filepath.Join(root, "cache"),
		PID:      filepath.Join(root, "run", "ipgaze.pid"),
		SSL:      filepath.Join(root, "ssl"),
		Security: filepath.Join(root, "security"),
		DB:       filepath.Join(root, "db"),
		Backup:   filepath.Join(root, "backup"),
	}
	var events []string
	err := prepareSystemServiceInstallWith(
		dirs,
		true,
		func(name, home string) (int, int, error) {
			events = append(events, "account")
			if name != projectName || home != dirs.Data {
				t.Fatalf("ensure user got (%q, %q)", name, home)
			}
			return 101, 102, nil
		},
		func(got paths.Directories) error {
			events = append(events, "directories")
			if got != dirs {
				t.Fatalf("ensure directories got %+v, want %+v", got, dirs)
			}
			return nil
		},
		func(path string, uid, gid int) error {
			events = append(events, "ownership")
			if uid != 101 || gid != 102 {
				t.Fatalf("ownership IDs = (%d, %d), want (101, 102)", uid, gid)
			}
			return nil
		},
		func(path string, uid, gid int) error { return nil },
		func(got paths.Directories, systemMode bool) error {
			events = append(events, "permissions")
			if got != dirs || !systemMode {
				t.Fatalf("repair got dirs=%+v systemMode=%t", got, systemMode)
			}
			return nil
		},
	)
	if err != nil {
		t.Fatalf("prepareSystemServiceInstallWith: %v", err)
	}
	if len(events) < 4 || events[0] != "account" || events[1] != "directories" || events[len(events)-1] != "permissions" {
		t.Fatalf("preparation order = %v", events)
	}
	for _, event := range events[2 : len(events)-1] {
		if event != "ownership" {
			t.Fatalf("unexpected event before permissions: %v", events)
		}
	}
}

func TestPrepareSystemServiceInstallWithLeavesUserServiceUnprivileged(t *testing.T) {
	called := false
	err := prepareSystemServiceInstallWith(paths.Directories{}, false,
		func(string, string) (int, int, error) { called = true; return 0, 0, nil },
		func(paths.Directories) error { called = true; return nil },
		func(string, int, int) error { called = true; return nil },
		func(string, int, int) error { called = true; return nil },
		func(paths.Directories, bool) error { called = true; return nil },
	)
	if err != nil || called {
		t.Fatalf("user install err=%v called=%t", err, called)
	}
}

func TestPrepareSystemServiceInstallWithStopsAtPrerequisiteFailure(t *testing.T) {
	wantErr := errors.New("account lookup failed")
	called := false
	err := prepareSystemServiceInstallWith(paths.Directories{}, true,
		func(string, string) (int, int, error) { return 0, 0, wantErr },
		func(paths.Directories) error { called = true; return nil },
		func(string, int, int) error { called = true; return nil },
		func(string, int, int) error { called = true; return nil },
		func(paths.Directories, bool) error { called = true; return nil },
	)
	if !errors.Is(err, wantErr) || called {
		t.Fatalf("err=%v called=%t", err, called)
	}

	var order []string
	ensureErr := errors.New("directory setup failed")
	err = prepareSystemServiceInstallWith(paths.Directories{}, true,
		func(string, string) (int, int, error) { order = append(order, "account"); return 101, 102, nil },
		func(paths.Directories) error { order = append(order, "directories"); return ensureErr },
		func(string, int, int) error { order = append(order, "ownership"); return nil },
		func(string, int, int) error { return nil },
		func(paths.Directories, bool) error { order = append(order, "permissions"); return nil },
	)
	if !errors.Is(err, ensureErr) || !reflect.DeepEqual(order, []string{"account", "directories"}) {
		t.Fatalf("err=%v order=%v", err, order)
	}
}
