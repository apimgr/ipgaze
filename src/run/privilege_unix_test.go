//go:build !windows

package run

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func TestRunSystemAccountCommandsRollsBackCreatedResources(t *testing.T) {
	commandErr := errors.New("user setup failed")
	commands := []systemAccountCommand{
		{args: []string{"groupadd", "ipgaze"}, rollback: []string{"groupdel", "ipgaze"}},
		{args: []string{"useradd", "ipgaze"}, rollback: []string{"userdel", "ipgaze"}},
		{args: []string{"set-shell", "ipgaze"}},
	}
	var calls []string
	err := runSystemAccountCommandsWith(commands, func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		if len(calls) == 3 {
			return []byte("provider failure"), commandErr
		}
		return nil, nil
	})
	if !errors.Is(err, commandErr) {
		t.Fatalf("runSystemAccountCommandsWith() error = %v, want %v", err, commandErr)
	}
	want := []string{"groupadd ipgaze", "useradd ipgaze", "set-shell ipgaze", "userdel ipgaze", "groupdel ipgaze"}
	if strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("account command sequence = %v, want %v", calls, want)
	}
}

func TestIsElevated_MatchesGeteuid(t *testing.T) {
	want := os.Geteuid() == 0
	if got := isElevated(); got != want {
		t.Errorf("isElevated() = %v, want %v", got, want)
	}
}

func TestEscalationMethods_PerGOOS(t *testing.T) {
	methods := escalationMethods()
	if len(methods) == 0 {
		t.Fatal("escalationMethods() returned an empty list")
	}

	var want []string
	switch runtime.GOOS {
	case "darwin":
		want = []string{"sudo", "osascript"}
	case "freebsd", "netbsd", "openbsd", "dragonfly":
		want = []string{"doas", "sudo", "su"}
	default:
		want = []string{"sudo", "doas", "pkexec", "su"}
	}

	if len(methods) != len(want) {
		t.Fatalf("escalationMethods() = %v, want %v", methods, want)
	}
	for i, m := range methods {
		if m != want[i] {
			t.Errorf("escalationMethods()[%d] = %q, want %q", i, m, want[i])
		}
	}
}

func TestShellJoin_QuotesAndEscapesArgs(t *testing.T) {
	got := shellJoin([]string{"plain", "with space", "it's"})
	want := `'plain' 'with space' 'it'\''s'`
	if got != want {
		t.Errorf("shellJoin() = %q, want %q", got, want)
	}
}

func TestShellJoin_Empty(t *testing.T) {
	if got := shellJoin(nil); got != "" {
		t.Errorf("shellJoin(nil) = %q, want empty", got)
	}
}

func TestOsaQuote_EscapesBackslashesAndQuotes(t *testing.T) {
	got := osaQuote(`say "hi" \ there`)
	want := `"say \"hi\" \\ there"`
	if got != want {
		t.Errorf("osaQuote() = %q, want %q", got, want)
	}
}

func TestBuildElevationCmd_Su(t *testing.T) {
	cmd := buildElevationCmd("su", []string{"echo", "hi there"})
	if cmd.Path == "" || !strings.HasSuffix(cmd.Path, "su") {
		t.Errorf("buildElevationCmd(su).Path = %q, want a path ending in su", cmd.Path)
	}
	if len(cmd.Args) != 3 || cmd.Args[1] != "-c" {
		t.Fatalf("buildElevationCmd(su).Args = %v, want [su -c <joined>]", cmd.Args)
	}
	want := shellJoin([]string{"echo", "hi there"})
	if cmd.Args[2] != want {
		t.Errorf("buildElevationCmd(su).Args[2] = %q, want %q", cmd.Args[2], want)
	}
}

func TestBuildElevationCmd_Osascript(t *testing.T) {
	cmd := buildElevationCmd("osascript", []string{"echo", "hi"})
	if len(cmd.Args) != 3 || cmd.Args[1] != "-e" {
		t.Fatalf("buildElevationCmd(osascript).Args = %v, want [osascript -e <script>]", cmd.Args)
	}
	if !strings.Contains(cmd.Args[2], "with administrator privileges") {
		t.Errorf("buildElevationCmd(osascript) script = %q, want it to request administrator privileges", cmd.Args[2])
	}
}

func TestBuildElevationCmd_Default(t *testing.T) {
	for _, method := range []string{"sudo", "pkexec", "doas"} {
		cmd := buildElevationCmd(method, []string{"a", "b"})
		if len(cmd.Args) != 3 || cmd.Args[1] != "a" || cmd.Args[2] != "b" {
			t.Errorf("buildElevationCmd(%s).Args = %v, want [%s a b]", method, cmd.Args, method)
		}
	}
}

func TestDropPrivileges_UnknownUser(t *testing.T) {
	err := dropPrivileges("no-such-user-ipgaze-test")
	if err == nil {
		t.Error("dropPrivileges() with unknown user: want error, got nil")
	}
}

func TestCanEscalate_DoesNotPanic(t *testing.T) {
	// canEscalate shells out to `sudo`/checks group membership; the exact
	// result depends on the host running the test, so only assert it
	// completes without panicking and returns a bool.
	_ = canEscalate()
}

func TestBusyBoxAddUserArgs_UsesResolvedHomeDirectory(t *testing.T) {
	args := busyBoxAddUserArgs(877, "ipgaze", "/srv/ipgaze data")
	want := []string{"-S", "-D", "-H", "-u", "877", "-G", "ipgaze", "-h", "/srv/ipgaze data",
		"-s", "/sbin/nologin", "-g", "ipgaze service account", "ipgaze"}
	if len(args) != len(want) {
		t.Fatalf("busyBoxAddUserArgs() = %v, want %v", args, want)
	}
	for i := range want {
		if args[i] != want[i] {
			t.Fatalf("busyBoxAddUserArgs()[%d] = %q, want %q", i, args[i], want[i])
		}
	}
}

func TestReservedSystemIDs_ContainsDocumentedRanges(t *testing.T) {
	for _, id := range []int{65534, 999, 980, 101, 110, 170, 179} {
		if !reservedSystemIDs[id] {
			t.Errorf("reservedSystemIDs[%d] = false, want true (documented in AI.md PART 23)", id)
		}
	}
	if reservedSystemIDs[500] {
		t.Error("reservedSystemIDs[500] = true, want false (mid-range safe ID)")
	}
}

func TestFindAvailableIDRequiresDefinitiveUnusedUIDAndGID(t *testing.T) {
	unknownUID := func(string) (*user.User, error) { return nil, user.UnknownUserIdError(899) }
	unknownGID := func(string) (*user.Group, error) { return nil, user.UnknownGroupIdError("899") }
	usedUID := func(id string) (*user.User, error) {
		if id == "899" {
			return &user.User{Uid: id}, nil
		}
		return nil, user.UnknownUserIdError(898)
	}
	usedGID := func(id string) (*user.Group, error) {
		if id == "899" {
			return &user.Group{Gid: id}, nil
		}
		return nil, user.UnknownGroupIdError(id)
	}

	id, err := findAvailableID(899, 898, nil, unknownUID, unknownGID, "no free ID")
	if err != nil || id != 899 {
		t.Fatalf("known-unused ID = (%d, %v), want (899, nil)", id, err)
	}
	id, err = findAvailableID(899, 898, nil, usedUID, unknownGID, "no free ID")
	if err != nil || id != 898 {
		t.Fatalf("used UID should skip ID: got (%d, %v), want (898, nil)", id, err)
	}
	id, err = findAvailableID(899, 898, nil, unknownUID, usedGID, "no free ID")
	if err != nil || id != 898 {
		t.Fatalf("used GID should skip ID: got (%d, %v), want (898, nil)", id, err)
	}

	lookupErr := errors.New("NSS unavailable")
	id, err = findAvailableID(899, 898, nil, func(string) (*user.User, error) {
		return nil, lookupErr
	}, unknownGID, "no free ID")
	if id != 0 || !errors.Is(err, lookupErr) {
		t.Fatalf("UID lookup failure = (%d, %v), want wrapped NSS error", id, err)
	}
	id, err = findAvailableID(899, 898, nil, unknownUID, func(string) (*user.Group, error) {
		return nil, lookupErr
	}, "no free ID")
	if id != 0 || !errors.Is(err, lookupErr) {
		t.Fatalf("GID lookup failure = (%d, %v), want wrapped NSS error", id, err)
	}
}

func TestFindAvailableSystemID_ReturnsIDInSafeRange(t *testing.T) {
	id, err := findAvailableSystemID()
	if err != nil {
		t.Fatalf("findAvailableSystemID() error = %v", err)
	}
	if id < 200 || id > 899 {
		t.Errorf("findAvailableSystemID() = %d, want in range [200, 899]", id)
	}
	if reservedSystemIDs[id] {
		t.Errorf("findAvailableSystemID() = %d, want a non-reserved ID", id)
	}
	if _, lookErr := user.LookupId(strconv.Itoa(id)); lookErr == nil {
		t.Errorf("findAvailableSystemID() = %d, but UID already in use", id)
	}
}

func TestFindAvailableMacOSSystemID_ReturnsIDInSafeRange(t *testing.T) {
	id, err := findAvailableMacOSSystemID()
	if err != nil {
		t.Fatalf("findAvailableMacOSSystemID() error = %v", err)
	}
	if id < 200 || id > 399 {
		t.Errorf("findAvailableMacOSSystemID() = %d, want in range [200, 399]", id)
	}
	if reservedSystemIDs[id] {
		t.Errorf("findAvailableMacOSSystemID() = %d, want a non-reserved ID", id)
	}
	if _, lookupErr := user.LookupId(strconv.Itoa(id)); lookupErr == nil {
		t.Errorf("findAvailableMacOSSystemID() = %d, but UID already in use", id)
	}
	if _, lookupErr := user.LookupGroupId(strconv.Itoa(id)); lookupErr == nil {
		t.Errorf("findAvailableMacOSSystemID() = %d, but GID already in use", id)
	}
}

func TestEnsureServiceAccountIdentityCreatesIndependentEntries(t *testing.T) {
	t.Run("create user in existing group", func(t *testing.T) {
		created := false
		uid, gid, userCreated, groupCreated, err := ensureServiceAccountIdentity(
			"ipgaze", false, 0, 0, true, 450,
			func(int) (bool, error) { return true, nil },
			func(int) (bool, error) { return false, nil },
			func() (int, error) { t.Fatal("find ID called with existing group"); return 0, nil },
			func(int) error { t.Fatal("create group called with existing group"); return nil },
			func(gotUID, gotGID int) error {
				created = gotUID == 450 && gotGID == 450
				return nil
			},
			func(int) error { t.Fatal("create pair called with existing group"); return nil },
		)
		if err != nil || uid != 450 || gid != 450 || !userCreated || groupCreated || !created {
			t.Fatalf("identity = (%d, %d, %t, %t, %v), created=%t", uid, gid, userCreated, groupCreated, err, created)
		}
	})

	t.Run("create group at existing user's primary GID", func(t *testing.T) {
		created := 0
		uid, gid, userCreated, groupCreated, err := ensureServiceAccountIdentity(
			"ipgaze", true, 430, 431, false, 0,
			func(int) (bool, error) { t.Fatal("UID lookup called for existing user"); return false, nil },
			func(id int) (bool, error) { return id == 431, nil },
			func() (int, error) { t.Fatal("find ID called for existing user"); return 0, nil },
			func(id int) error { created = id; return nil },
			func(int, int) error { t.Fatal("create user called for existing user"); return nil },
			func(int) error { t.Fatal("create pair called for existing user"); return nil },
		)
		if err != nil || uid != 430 || gid != 431 || userCreated || !groupCreated || created != 431 {
			t.Fatalf("identity = (%d, %d, %t, %t, %v), created GID=%d", uid, gid, userCreated, groupCreated, err, created)
		}
	})
}

func TestEnsureServiceAccountIdentityRefusesOccupiedIDs(t *testing.T) {
	createCalled := false
	uid, gid, userCreated, groupCreated, err := ensureServiceAccountIdentity(
		"ipgaze", false, 0, 0, true, 450,
		func(int) (bool, error) { return false, nil },
		func(int) (bool, error) { return false, nil },
		func() (int, error) { t.Fatal("find ID called with existing group"); return 0, nil },
		func(int) error { createCalled = true; return nil },
		func(int, int) error { createCalled = true; return nil },
		func(int) error { createCalled = true; return nil },
	)
	if err == nil || uid != 0 || gid != 0 || userCreated || groupCreated || createCalled {
		t.Fatalf("conflicting group identity = (%d, %d, %t, %t, %v), createCalled=%t", uid, gid, userCreated, groupCreated, err, createCalled)
	}
	createCalled = false
	uid, gid, userCreated, groupCreated, err = ensureServiceAccountIdentity(
		"ipgaze", true, 430, 431, false, 0,
		func(int) (bool, error) { t.Fatal("UID lookup called for existing user"); return false, nil },
		func(int) (bool, error) { return false, nil },
		func() (int, error) { t.Fatal("find ID called for existing user"); return 0, nil },
		func(int) error { createCalled = true; return nil },
		func(int, int) error { createCalled = true; return nil },
		func(int) error { createCalled = true; return nil },
	)
	if err == nil || uid != 0 || gid != 0 || userCreated || groupCreated || createCalled {
		t.Fatalf("conflicting primary GID = (%d, %d, %t, %t, %v), createCalled=%t", uid, gid, userCreated, groupCreated, err, createCalled)
	}
}

func TestEnsureSystemUser_ExistingUserPreservesIDs(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Skipf("user.Current() unavailable: %v", err)
	}
	wantUID, _ := strconv.Atoi(current.Uid)
	wantGID, _ := strconv.Atoi(current.Gid)
	shell, shellErr := lookupAccountShell(current.Username)
	if shellErr != nil {
		t.Skipf("cannot inspect current account shell: %v", shellErr)
	}

	uid, gid, err := ensureSystemUser(current.Username, current.HomeDir)
	policyErr := validateExistingServiceAccount(current.Username, wantUID, wantGID, shell)
	if policyErr != nil {
		if err == nil {
			t.Fatalf("ensureSystemUser(%q) unexpectedly accepted account: %v", current.Username, policyErr)
		}
		return
	}
	if err != nil {
		t.Fatalf("ensureSystemUser(%q) error = %v", current.Username, err)
	}
	if uid != wantUID || gid != wantGID {
		t.Errorf("ensureSystemUser(%q) = (%d, %d), want (%d, %d)", current.Username, uid, gid, wantUID, wantGID)
	}
}

func TestValidateExistingServiceAccount(t *testing.T) {
	tests := []struct {
		name    string
		uid     int
		gid     int
		shell   string
		wantErr bool
	}{
		{name: "different system IDs are preserved", uid: 200, gid: 201, shell: "/usr/sbin/nologin"},
		{name: "false shell accepted", uid: 200, gid: 200, shell: "/usr/bin/false"},
		{name: "root UID rejected", uid: 0, gid: 0, shell: "/usr/sbin/nologin", wantErr: true},
		{name: "root group rejected", uid: 200, gid: 0, shell: "/usr/sbin/nologin", wantErr: true},
		{name: "human UID rejected", uid: 1000, gid: 100, shell: "/usr/sbin/nologin", wantErr: true},
		{name: "human GID rejected", uid: 200, gid: 1000, shell: "/usr/sbin/nologin", wantErr: true},
		{name: "login shell rejected", uid: 200, gid: 200, shell: "/bin/sh", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateExistingServiceAccount("example", test.uid, test.gid, test.shell)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateExistingServiceAccount() error = %v, wantErr %t", err, test.wantErr)
			}
		})
	}
}

func TestChownRecursive_EmptyPath_NoError(t *testing.T) {
	if err := chownRecursive("", 0, 0); err != nil {
		t.Errorf("chownRecursive(\"\") error = %v, want nil", err)
	}
}

func TestChownRecursive_SetsOwnershipOnTreeToOwnUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown to arbitrary owner requires root")
	}
	dir := t.TempDir()
	nested := filepath.Join(dir, "sub")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	file := filepath.Join(nested, "f.txt")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if err := chownRecursive(dir, os.Getuid(), os.Getgid()); err != nil {
		t.Fatalf("chownRecursive() error = %v", err)
	}

	for _, p := range []string{dir, nested, file} {
		info, statErr := os.Stat(p)
		if statErr != nil {
			t.Fatalf("Stat(%s): %v", p, statErr)
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			t.Fatalf("Stat(%s).Sys() not *syscall.Stat_t", p)
		}
		if int(st.Uid) != os.Getuid() || int(st.Gid) != os.Getgid() {
			t.Errorf("chownRecursive() left %s owned by %d:%d, want %d:%d", p, st.Uid, st.Gid, os.Getuid(), os.Getgid())
		}
	}
}

func TestChownRecursiveResolvesAppLinkAndSkipsNestedLinks(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown to arbitrary owner requires root")
	}
	root := t.TempDir()
	target := filepath.Join(root, "target")
	nested := filepath.Join(target, "nested")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(nested, "regular")
	if err := os.WriteFile(regular, []byte("owned"), 0o644); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(t.TempDir(), "external")
	if err := os.WriteFile(external, []byte("linked"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(nested, "linked")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(target, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(regular, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(external, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	appPath := filepath.Join(root, "app-data")
	if err := os.Symlink(target, appPath); err != nil {
		t.Fatal(err)
	}

	if err := chownRecursive(appPath, 0, 0); err != nil {
		t.Fatalf("chownRecursive() error = %v", err)
	}
	for _, path := range []string{target, nested, regular} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		stat := info.Sys().(*syscall.Stat_t)
		if stat.Uid != 0 || stat.Gid != 0 {
			t.Errorf("%s owner = %d:%d, want 0:0", path, stat.Uid, stat.Gid)
		}
	}
	info, err := os.Stat(external)
	if err != nil {
		t.Fatal(err)
	}
	stat := info.Sys().(*syscall.Stat_t)
	if stat.Uid != 65534 || stat.Gid != 65534 {
		t.Errorf("nested link target owner = %d:%d, want unchanged 65534:65534", stat.Uid, stat.Gid)
	}
}

func TestChownDirectoryResolvesAppLinkWithoutChangingContents(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown to arbitrary owner requires root")
	}
	root := t.TempDir()
	target := filepath.Join(root, "backup")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(target, "operator-archive.tar.gz")
	if err := os.WriteFile(archive, []byte("archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(target, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(archive, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	appPath := filepath.Join(root, "backup-link")
	if err := os.Symlink(target, appPath); err != nil {
		t.Fatal(err)
	}

	if err := chownDirectory(appPath, 0, 0); err != nil {
		t.Fatalf("chownDirectory() error = %v", err)
	}
	for path, wantUID := range map[string]int{target: 0, archive: 65534} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		stat := info.Sys().(*syscall.Stat_t)
		if int(stat.Uid) != wantUID {
			t.Errorf("%s owner = %d, want %d", path, stat.Uid, wantUID)
		}
	}
}
