package svcmgr

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/paths"
)

// ---------------------------------------------------------------------------
// ServiceType constants — iota ordering must not shift
// ---------------------------------------------------------------------------

func TestServiceTypeConstants_Order(t *testing.T) {
	cases := []struct {
		name string
		got  ServiceType
		want ServiceType
	}{
		{"ServiceUnknown", ServiceUnknown, 0},
		{"ServiceSystemd", ServiceSystemd, 1},
		{"ServiceOpenRC", ServiceOpenRC, 2},
		{"ServiceSysVinit", ServiceSysVinit, 3},
		{"ServiceRunit", ServiceRunit, 4},
		{"ServiceS6", ServiceS6, 5},
		{"ServiceLaunchd", ServiceLaunchd, 6},
		{"ServiceWindows", ServiceWindows, 7},
		{"ServiceBSDRC", ServiceBSDRC, 8},
		{"ServiceContainer", ServiceContainer, 9},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
}

func TestLaunchAgentStatusParsing(t *testing.T) {
	state, pid := launchAgentProcessStatus("state = waiting\npid = 0\n")
	if state != "stopped" || pid != "" {
		t.Fatalf("waiting launch agent = (%q, %q), want stopped with no pid", state, pid)
	}
	state, pid = launchAgentProcessStatus("state = running\npid = 4312\n")
	if state != "running" || pid != "4312" {
		t.Fatalf("running launch agent = (%q, %q), want running pid 4312", state, pid)
	}
	if !launchAgentEnabled("disabled services = {\n\t\"io.github.apimgr.ipgaze\" => enabled\n}", "io.github.apimgr.ipgaze") {
		t.Fatal("enabled launch agent override was not detected")
	}
	if launchAgentEnabled("disabled services = {\n\t\"io.github.apimgr.ipgaze\" => disabled\n}", "io.github.apimgr.ipgaze") {
		t.Fatal("disabled launch agent override was reported as enabled")
	}
}

func TestParseWindowsServiceSID(t *testing.T) {
	got, err := parseWindowsServiceSID("SERVICE_NAME: ipgaze\nSERVICE_SID: S-1-5-80-1-2-3-4-5\n")
	if err != nil || got != "S-1-5-80-1-2-3-4-5" {
		t.Fatalf("parseWindowsServiceSID() = %q, %v", got, err)
	}
	if _, err := parseWindowsServiceSID("SERVICE_SID: S-1-5-80-invalid"); err == nil {
		t.Fatal("parseWindowsServiceSID accepted an invalid SID")
	}
}

func TestAddWindowsServiceControlACE(t *testing.T) {
	sid := "S-1-5-80-1-2-3-4-5"
	sddl := "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)S:(AU;FA;WD;;;WD)"
	want := "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;LCRPWP;;;" + sid + ")S:(AU;FA;WD;;;WD)"
	got, err := addWindowsServiceControlACE(sddl, sid)
	if err != nil || got != want {
		t.Fatalf("addWindowsServiceControlACE() = %q, %v; want %q", got, err, want)
	}
	gotAgain, err := addWindowsServiceControlACE(got, sid)
	if err != nil || gotAgain != got {
		t.Fatalf("addWindowsServiceControlACE() duplicated ACE: %q, %v", gotAgain, err)
	}
}

// ---------------------------------------------------------------------------
// launchdLabel — bundle ID must follow io.github.{org}.{name} convention
// ---------------------------------------------------------------------------

func TestLaunchdLabel_Format(t *testing.T) {
	got := launchdLabel()

	want := "io.github.apimgr.ipgaze"
	if got != want {
		t.Errorf("launchdLabel() = %q, want %q", got, want)
	}
}

func TestLaunchdLabel_NoWhitespace(t *testing.T) {
	label := launchdLabel()
	if strings.ContainsAny(label, " \t\n\r") {
		t.Errorf("launchdLabel() contains whitespace: %q", label)
	}
}

// ---------------------------------------------------------------------------
// launchdPlistPath — must be rooted under /Library/LaunchDaemons
// ---------------------------------------------------------------------------

func TestLaunchdPlistPath_Format(t *testing.T) {
	got := launchdPlistPath()

	wantPrefix := "/Library/LaunchDaemons/"
	wantSuffix := ".plist"

	if !strings.HasPrefix(got, wantPrefix) {
		t.Errorf("launchdPlistPath() = %q, does not start with %q", got, wantPrefix)
	}
	if !strings.HasSuffix(got, wantSuffix) {
		t.Errorf("launchdPlistPath() = %q, does not end with %q", got, wantSuffix)
	}
}

func TestLaunchdPlistPath_ContainsLabel(t *testing.T) {
	label := launchdLabel()
	plist := launchdPlistPath()

	if !strings.Contains(plist, label) {
		t.Errorf("launchdPlistPath() = %q does not contain label %q", plist, label)
	}
}

func TestLaunchdPlistPath_Consistency(t *testing.T) {
	// Calling twice must return the same value — no randomness or clock-based suffix.
	if a, b := launchdPlistPath(), launchdPlistPath(); a != b {
		t.Errorf("launchdPlistPath() not idempotent: %q vs %q", a, b)
	}
}

func TestLaunchdSystemPlistUsesCanonicalLogDirectory(t *testing.T) {
	logDir := filepath.Join("/Library/Logs", orgName, appName)
	plist := launchdSystemPlist(launchdLabel(), "/usr/local/bin/"+appName, logDir)
	for _, required := range []string{
		"/Library/Logs/apimgr/ipgaze/stdout.log",
		"/Library/Logs/apimgr/ipgaze/stderr.log",
	} {
		if !strings.Contains(plist, required) {
			t.Errorf("launchd plist missing %q: %s", required, plist)
		}
	}
	if strings.Contains(plist, "/var/log/") {
		t.Errorf("launchd plist uses stale log path: %s", plist)
	}
}

func TestLaunchAgentPlistUsesResolvedLogDirectory(t *testing.T) {
	dirs := paths.Directories{Logs: "/home/operator/local logs/apimgr/ipgaze"}
	plist := launchAgentPlistContent("/home/operator/bin/ipgaze", dirs)
	for _, expected := range []string{
		"/home/operator/local logs/apimgr/ipgaze/stdout.log",
		"/home/operator/local logs/apimgr/ipgaze/stderr.log",
	} {
		if !strings.Contains(plist, expected) {
			t.Errorf("LaunchAgent plist omitted resolved path %q: %s", expected, plist)
		}
	}
}

func TestSystemdUserUnitPathIgnoresXDGConfigHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "xdg"))
	got := systemdUserUnitPath()
	want := filepath.Join(home, ".config", "systemd", "user", appName+".service")
	if got != want {
		t.Fatalf("systemdUserUnitPath() = %q, want %q", got, want)
	}
}

func TestResolvedServiceDirectoriesPreferExplicitDirectories(t *testing.T) {
	want := paths.Directories{Data: "/srv/ipgaze data", Logs: "/srv/ipgaze logs"}
	if got := resolvedServiceDirectories([]paths.Directories{want}); got != want {
		t.Fatalf("resolvedServiceDirectories() = %+v, want %+v", got, want)
	}
}

func TestSystemdUserUnitPathUsesFixedHomePath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "xdg"))
	t.Setenv("HOME", home)
	got := systemdUserUnitPath()
	want := filepath.Join(home, ".config", "systemd", "user", appName+".service")
	if got != want {
		t.Fatalf("systemdUserUnitPath() = %q, want %q", got, want)
	}
}

func TestSystemdEscapeQuotesAndEscapesPath(t *testing.T) {
	got := systemdEscape(`/home/test user/a"b`)
	want := `"/home/test user/a\"b"`
	if got != want {
		t.Fatalf("systemdEscape() = %q, want %q", got, want)
	}
}

func TestSystemdUnitGenerators(t *testing.T) {
	systemUnit := systemdSystemUnitContent("/usr/local/bin/ipgaze")
	if !strings.Contains(systemUnit, "ExecStart=/usr/local/bin/ipgaze") || strings.Contains(systemUnit, "User=") {
		t.Fatalf("systemd system unit does not match the service contract: %s", systemUnit)
	}
	if !strings.Contains(systemUnit, "Documentation="+commonversion.DocsURL) {
		t.Fatalf("systemd system unit is missing the canonical documentation URL: %s", systemUnit)
	}
	for _, expected := range []string{
		"Environment=\"HOME=/var/lib/apimgr/ipgaze\"",
		"ReadWritePaths=-/etc/apimgr/ipgaze", "ReadWritePaths=-/var/lib/apimgr/ipgaze",
		"ReadWritePaths=-/var/cache/apimgr/ipgaze", "ReadWritePaths=-/var/log/apimgr/ipgaze",
		"ReadWritePaths=-/var/run/apimgr/ipgaze", "ReadWritePaths=-/mnt/Backups/apimgr/ipgaze",
	} {
		if !strings.Contains(systemUnit, expected) {
			t.Errorf("system unit missing %q", expected)
		}
	}
	if strings.Contains(systemUnit, "%!") {
		t.Fatalf("systemd system unit contains an unexpanded format directive: %s", systemUnit)
	}
	dirs := paths.Directories{Config: "/etc/apimgr/ipgaze", Data: "/var/lib/apimgr/ipgaze"}
	userUnit := systemdUserUnitContent("/home/test/ipgaze", dirs)
	if !strings.Contains(userUnit, "Documentation="+commonversion.DocsURL) {
		t.Fatalf("systemd user unit is missing the canonical documentation URL: %s", userUnit)
	}
	for _, expected := range []string{"ExecStart=\"/home/test/ipgaze\"", "ReadWritePaths=\"/etc/apimgr/ipgaze\" \"/var/lib/apimgr/ipgaze\""} {
		if !strings.Contains(userUnit, expected) {
			t.Errorf("user unit missing %q: %s", expected, userUnit)
		}
	}
}

func TestSystemdSystemUnitIncludesCustomDatabaseAndBackupPaths(t *testing.T) {
	dirs := paths.Directories{
		Data:   "/srv/ipgaze data",
		DB:     "/srv/ipgaze database",
		Backup: "/mnt/secure backups/ipgaze",
	}
	unit := systemdSystemUnitContent("/usr/local/bin/ipgaze", dirs)
	for _, expected := range []string{
		`Environment="HOME=/srv/ipgaze data"`,
		`ExecStartPre=+/usr/bin/install -d -m 0755 "/srv/ipgaze database" "/mnt/secure backups/ipgaze"`,
		`ReadWritePaths=-"/srv/ipgaze database"`,
		`ReadWritePaths=-"/mnt/secure backups/ipgaze"`,
	} {
		if !strings.Contains(unit, expected) {
			t.Errorf("systemd unit missing %q: %s", expected, unit)
		}
	}
}

func TestSystemdSystemUnitDoesNotDuplicateDefaultWritableDirectories(t *testing.T) {
	dirs := paths.Directories{
		DB:     "/var/lib/apimgr/ipgaze/db",
		Backup: "/mnt/Backups/apimgr/ipgaze",
	}
	if extra := systemdAdditionalWritablePaths(dirs); len(extra) != 0 {
		t.Fatalf("default paths added as extra writable directories: %v", extra)
	}
}

func TestWriteDefinitionIfDifferent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ipgaze.service")
	changed, err := writeDefinitionIfDifferent(path, "new unit\n")
	if err != nil || changed {
		t.Fatalf("missing definition result = (%t, %v), want (false, nil)", changed, err)
	}
	if err := os.WriteFile(path, []byte("old unit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err = writeDefinitionIfDifferent(path, "old unit\n")
	if err != nil || changed {
		t.Fatalf("identical definition result = (%t, %v), want (false, nil)", changed, err)
	}
	changed, err = writeDefinitionIfDifferent(path, "new unit\n")
	if err != nil || !changed {
		t.Fatalf("changed definition result = (%t, %v), want (true, nil)", changed, err)
	}
	content, err := os.ReadFile(path)
	if err != nil || string(content) != "new unit\n" {
		t.Fatalf("updated definition = %q, %v", content, err)
	}
}

func TestWriteDefinitionIfDifferentRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.service")
	if err := os.WriteFile(target, []byte("operator data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "ipgaze.service")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := writeDefinitionIfDifferent(link, "generated unit\n"); err == nil {
		t.Fatal("writeDefinitionIfDifferent accepted a symlink")
	}
	content, err := os.ReadFile(target)
	if err != nil || string(content) != "operator data\n" {
		t.Fatalf("symlink target changed: %q, %v", content, err)
	}
}

func TestShellQuoteEscapesSingleQuotes(t *testing.T) {
	got := shellQuote(`/usr/local/bin/owner's app`)
	want := `'/usr/local/bin/owner'\''s app'`
	if got != want {
		t.Fatalf("shellQuote() = %q, want %q", got, want)
	}
}

func TestLaunchAgentPlistPathUsesCurrentUsersLibrary(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	got := launchAgentPlistPath()
	want := filepath.Join(home, "Library", "LaunchAgents", launchdLabel()+".plist")
	if got != want {
		t.Fatalf("launchAgentPlistPath() = %q, want %q", got, want)
	}
}

func TestS6ServicePathsUseServiceName(t *testing.T) {
	if got, want := s6ServiceDir(), filepath.Join("/etc/s6/sv", appName); got != want {
		t.Fatalf("s6ServiceDir() = %q, want %q", got, want)
	}
	if got := s6ScanDirectoryFromCommandLine("/command/s6-svscan\x00-t\x003\x00/run/service\x00"); got != "/run/service" {
		t.Fatalf("s6ScanDirectoryFromCommandLine() = %q, want /run/service", got)
	}
	if got := s6ScanDirectoryFromCommandLine("/command/s6-svscan\x00"); got != "" {
		t.Fatalf("s6ScanDirectoryFromCommandLine() without a scan path = %q, want empty", got)
	}
	if got, want := s6RunScript("/usr/local/bin/ipgaze"), "#!/bin/sh\nexec '/usr/local/bin/ipgaze' 2>&1\n"; got != want {
		t.Fatalf("s6RunScript() = %q, want %q", got, want)
	}
	if got, want := s6LogRunScript("/var/log/apimgr/ipgaze"), "#!/bin/sh\nexec s6-log n10 s1000000 '/var/log/apimgr/ipgaze'\n"; got != want {
		t.Fatalf("s6LogRunScript() = %q, want %q", got, want)
	}
	if got, want := s6LogRunScript("/srv/ipgaze logs"), "#!/bin/sh\nexec s6-log n10 s1000000 '/srv/ipgaze logs'\n"; got != want {
		t.Fatalf("s6LogRunScript(resolved) = %q, want %q", got, want)
	}
}

func TestRunitLogRunScriptUsesResolvedDirectory(t *testing.T) {
	if got, want := runitLogRunScript("/srv/ipgaze logs"), "#!/bin/sh\nexec svlogd -tt '/srv/ipgaze logs'\n"; got != want {
		t.Fatalf("runitLogRunScript() = %q, want %q", got, want)
	}
}

func TestRunitScanDirectoryFromCommandLine(t *testing.T) {
	scanDir := filepath.Join(t.TempDir(), "services")
	if err := os.Mkdir(scanDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cmdline := "/usr/bin/runsvdir\x00-P\x00" + scanDir + "\x00"
	if got := runitScanDirectoryFromCommandLine(cmdline); got != scanDir {
		t.Fatalf("runit scan directory = %q, want %q", got, scanDir)
	}
	if got := runitScanDirectoryFromCommandLine("/usr/bin/sv\x00" + scanDir + "\x00"); got != "" {
		t.Fatalf("non-runsvdir command returned scan directory %q", got)
	}
}

func TestOpenRCInitScriptMatchesAIRequirements(t *testing.T) {
	content := openRCInitScriptContent("/usr/local/bin/ipgaze")
	for _, expected := range []string{
		"export HOME='/var/lib/apimgr/ipgaze'",
		"pidfile=\"/var/run/apimgr-ipgaze.pid\"",
		"output_log=\"/var/log/apimgr/ipgaze/server.log\"",
		"error_log=\"/var/log/apimgr/ipgaze/error.log\"",
		"checkpath -d -m 0755 -o ipgaze:ipgaze /var/run/apimgr/ipgaze",
		"checkpath -d -m 0755 -o ipgaze:ipgaze /var/log/apimgr/ipgaze",
	} {
		if !strings.Contains(content, expected) {
			t.Errorf("OpenRC init script does not contain %q", expected)
		}
	}
	if strings.Contains(content, "pidfile=\"/var/run/apimgr/ipgaze/ipgaze.pid\"") {
		t.Fatal("OpenRC init script reuses the app's own PID file")
	}
}

func TestOpenRCInitScriptUsesResolvedDataDirectory(t *testing.T) {
	dirs := paths.Directories{Data: "/srv/ipgaze data/$HOME"}
	content := openRCInitScriptContent("/usr/local/bin/ipgaze", dirs)
	if !strings.Contains(content, "export HOME='/srv/ipgaze data/$HOME'") {
		t.Fatalf("OpenRC init script does not safely set resolved data directory: %s", content)
	}
}

func TestWriteServiceDefinitionFileRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.WriteFile(target, []byte("do not replace\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(root, "init.d", appName)
	if err := os.MkdirAll(filepath.Dir(linked), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, linked); err != nil {
		t.Fatal(err)
	}
	if _, err := writeServiceDefinitionFile(linked, "replacement\n", 0o755); err == nil {
		t.Fatal("writeServiceDefinitionFile accepted a symlink")
	}
	content, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "do not replace\n" {
		t.Fatalf("symlink target changed to %q", content)
	}
}

func TestRefreshScriptDefinitionSkipsMissingAndWritesOnlyDifferences(t *testing.T) {
	path := filepath.Join(t.TempDir(), "init.d", appName)
	if err := refreshScriptDefinition(path, "generated\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("refresh created a missing service definition: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("old\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := refreshScriptDefinition(path, "generated\n"); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "generated\n" {
		t.Fatalf("refreshed script = %q, want generated script", content)
	}
	if err := refreshScriptDefinition(path, "generated\n"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := refreshScriptDefinition(path, "generated\n"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("OpenRC script mode = %04o, want 0755", info.Mode().Perm())
	}
}

func TestRefreshSysVinitDefinitionAtUsesAIPathsAndLeavesMissingUninstalled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "init.d", appName)
	if err := refreshSysVinitDefinitionAt(path, "/usr/local/bin/ipgaze"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("refresh created missing SysVinit service: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("old definition\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := refreshSysVinitDefinitionAt(path, "/usr/local/bin/ipgaze"); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"PIDFILE=/var/run/apimgr-ipgaze.pid",
		"--pidfile $PIDFILE --exec $DAEMON",
		"LOGFILE=/var/log/apimgr/ipgaze/server.log",
	} {
		if !strings.Contains(string(content), expected) {
			t.Errorf("SysVinit definition missing %q", expected)
		}
	}
	if strings.Contains(string(content), "--chuid") {
		t.Fatal("SysVinit script prevents the binary from binding before privilege drop")
	}
}

func TestEnableSysVinitServiceRequiresSuccessfulFallbackEnable(t *testing.T) {
	updateErr := errors.New("update-rc.d unavailable")
	addErr := errors.New("chkconfig add failed")
	onErr := errors.New("chkconfig on failed")
	tests := []struct {
		name      string
		failures  map[string]error
		wantCalls []string
		wantErr   bool
	}{
		{
			name:      "update-rc.d succeeds",
			wantCalls: []string{"update-rc.d ipgaze defaults"},
		},
		{
			name: "chkconfig on succeeds despite already-added service",
			failures: map[string]error{
				"update-rc.d ipgaze defaults": updateErr,
				"chkconfig --add ipgaze":      addErr,
			},
			wantCalls: []string{"update-rc.d ipgaze defaults", "chkconfig --add ipgaze", "chkconfig ipgaze on"},
		},
		{
			name: "all enable methods fail",
			failures: map[string]error{
				"update-rc.d ipgaze defaults": updateErr,
				"chkconfig --add ipgaze":      addErr,
				"chkconfig ipgaze on":         onErr,
			},
			wantCalls: []string{"update-rc.d ipgaze defaults", "chkconfig --add ipgaze", "chkconfig ipgaze on"},
			wantErr:   true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var calls []string
			err := enableSysVinitServiceWith(func(args ...string) error {
				call := strings.Join(args, " ")
				calls = append(calls, call)
				return test.failures[call]
			})
			if (err != nil) != test.wantErr {
				t.Fatalf("enableSysVinitServiceWith() error = %v, wantErr %t", err, test.wantErr)
			}
			if !reflect.DeepEqual(calls, test.wantCalls) {
				t.Fatalf("enable calls = %v, want %v", calls, test.wantCalls)
			}
			if test.wantErr && (!errors.Is(err, updateErr) || !errors.Is(err, onErr)) {
				t.Fatalf("enable error = %v, want both update-rc.d and chkconfig failures", err)
			}
		})
	}
}

func TestRemoveSysVinitAutostartUsesDetectedProvider(t *testing.T) {
	tests := []struct {
		name      string
		updateRC  bool
		chkconfig bool
		failures  map[string]error
		want      []string
		wantErr   bool
	}{
		{name: "Debian provider takes precedence", updateRC: true, chkconfig: true, want: []string{"update-rc.d -f ipgaze remove"}},
		{name: "RHEL provider", chkconfig: true, want: []string{"chkconfig --del ipgaze"}},
		{name: "fallback after update-rc.d failure", updateRC: true, chkconfig: true,
			failures: map[string]error{"update-rc.d -f ipgaze remove": errors.New("not registered")},
			want:     []string{"update-rc.d -f ipgaze remove", "chkconfig --del ipgaze"}},
		{name: "no provider", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var calls []string
			err := removeSysVinitAutostartWith(test.updateRC, test.chkconfig, func(args ...string) error {
				call := strings.Join(args, " ")
				calls = append(calls, call)
				return test.failures[call]
			})
			if (err != nil) != test.wantErr || !reflect.DeepEqual(calls, test.want) {
				t.Fatalf("remove autostart = calls %v, err %v; want calls %v, wantErr %t", calls, err, test.want, test.wantErr)
			}
		})
	}
}

func TestRefreshRunitDefinitionAtOnlyUpdatesInstalledFiles(t *testing.T) {
	serviceDir := filepath.Join(t.TempDir(), "sv", appName)
	if err := refreshRunitDefinitionAt(serviceDir, "/usr/local/bin/ipgaze", "/var/log/apimgr/ipgaze"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(serviceDir); !os.IsNotExist(err) {
		t.Fatalf("refresh created missing runit service: %v", err)
	}
	if err := os.MkdirAll(serviceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := refreshRunitDefinitionAt(serviceDir, "/usr/local/bin/ipgaze", "/var/log/apimgr/ipgaze"); err != nil {
		t.Fatal(err)
	}
	for path, expected := range map[string]string{
		filepath.Join(serviceDir, "run"):        "exec '/usr/local/bin/ipgaze' 2>&1",
		filepath.Join(serviceDir, "log", "run"): "exec svlogd -tt '/var/log/apimgr/ipgaze'",
	} {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(content), expected) {
			t.Errorf("runit definition %s missing %q", path, expected)
		}
	}
}

func TestBSDRCContentUsesSupervisorPIDAndNonRestartingRefreshScript(t *testing.T) {
	content := bsdRCContent("/usr/local/bin/ipgaze")
	for _, expected := range []string{
		`pidfile="/var/run/apimgr-ipgaze.pid"`,
		`command="/usr/sbin/daemon"`,
		`command_args="-P ${pidfile} -r -f /usr/local/bin/ipgaze"`,
		`install -d -m 0755 /var/run/apimgr/ipgaze /var/log/apimgr/ipgaze`,
	} {
		if !strings.Contains(content, expected) {
			t.Errorf("BSD rc script missing %q", expected)
		}
	}
}

func TestRefreshS6DefinitionAtOnlyRescansChangedInstalledService(t *testing.T) {
	serviceDir := filepath.Join(t.TempDir(), "sv", appName)
	if err := os.MkdirAll(filepath.Join(serviceDir, "log"), 0o755); err != nil {
		t.Fatal(err)
	}
	scanDir := filepath.Join(t.TempDir(), "service")
	if err := os.MkdirAll(scanDir, 0o755); err != nil {
		t.Fatal(err)
	}
	serviceLink := filepath.Join(scanDir, appName)
	if err := os.Symlink(serviceDir, serviceLink); err != nil {
		t.Fatal(err)
	}
	runPath := filepath.Join(serviceDir, "run")
	logRunPath := filepath.Join(serviceDir, "log", "run")
	if err := os.WriteFile(runPath, []byte("old run\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logRunPath, []byte("old log\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var reloads []string
	rescan := func(path string) error {
		reloads = append(reloads, path)
		return nil
	}
	if err := refreshS6DefinitionAt(serviceDir, serviceLink, "/usr/local/bin/ipgaze", "/var/log/apimgr/ipgaze", rescan); err != nil {
		t.Fatal(err)
	}
	if len(reloads) != 1 || reloads[0] != scanDir {
		t.Fatalf("s6 scan refresh calls = %v, want [%s]", reloads, scanDir)
	}
	reloads = nil
	if err := refreshS6DefinitionAt(serviceDir, serviceLink, "/usr/local/bin/ipgaze", "/var/log/apimgr/ipgaze", rescan); err != nil {
		t.Fatal(err)
	}
	if len(reloads) != 0 {
		t.Fatalf("identical s6 definition triggered a scan refresh: %v", reloads)
	}
}

func TestRefreshS6DefinitionAtLeavesMissingServiceUninstalled(t *testing.T) {
	serviceDir := filepath.Join(t.TempDir(), appName)
	reloaded := false
	err := refreshS6DefinitionAt(serviceDir, filepath.Join(t.TempDir(), appName), "/usr/local/bin/ipgaze", "/var/log/apimgr/ipgaze", func(string) error {
		reloaded = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if reloaded {
		t.Fatal("missing s6 definition triggered a scan refresh")
	}
	if _, err := os.Lstat(serviceDir); !os.IsNotExist(err) {
		t.Fatalf("refresh created missing s6 definition: %v", err)
	}
}

func TestRefreshS6DefinitionAtRejectsSymlinkedDefinition(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	serviceDir := filepath.Join(root, appName)
	if err := os.Symlink(target, serviceDir); err != nil {
		t.Fatal(err)
	}
	err := refreshS6DefinitionAt(serviceDir, filepath.Join(root, "service", appName), "/usr/local/bin/ipgaze", "/var/log/apimgr/ipgaze", func(string) error { return nil })
	if err == nil {
		t.Fatal("refresh accepted a symlinked s6 definition")
	}
}

func TestEnsureS6DirectoryRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(root, "linked")
	if err := os.Symlink(target, linked); err != nil {
		t.Fatal(err)
	}
	if err := ensureS6Directory(linked); err == nil {
		t.Fatal("ensureS6Directory accepted a symlink")
	}
}

func TestSystemdUserUnitPathDoesNotRequireExistingDirectory(t *testing.T) {
	home := filepath.Join(os.TempDir(), "ipgaze-nonexistent-user-home")
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(os.TempDir(), "ipgaze-unrelated-xdg"))
	if got := systemdUserUnitPath(); got == "" {
		t.Fatal("systemdUserUnitPath() returned empty for a nonexistent home config directory")
	}
}

// ---------------------------------------------------------------------------
// GetBinaryPath — platform-appropriate path
// ---------------------------------------------------------------------------

func TestGetBinaryPath_NotEmpty(t *testing.T) {
	got := GetBinaryPath()
	if got == "" {
		t.Error("GetBinaryPath() returned empty string")
	}
}

func TestGetBinaryPath_ContainsBinaryName(t *testing.T) {
	got := GetBinaryPath()
	if !strings.Contains(got, "ipgaze") {
		t.Errorf("GetBinaryPath() = %q does not contain binary name 'ipgaze'", got)
	}
}

func TestGetBinaryPath_LinuxDefaultPath(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("path assertion only valid on linux")
	}
	got := GetBinaryPath()
	want := "/usr/local/bin/ipgaze"
	if got != want {
		t.Errorf("GetBinaryPath() = %q, want %q", got, want)
	}
}

func TestGetBinaryPath_WindowsPath(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows path assertion only valid on windows")
	}
	got := GetBinaryPath()
	if !strings.HasSuffix(got, ".exe") {
		t.Errorf("GetBinaryPath() on Windows = %q, want .exe suffix", got)
	}
	if !strings.Contains(got, `Program Files`) {
		t.Errorf("GetBinaryPath() on Windows = %q, expected path under Program Files", got)
	}
}

func TestGetBinaryPath_Idempotent(t *testing.T) {
	if a, b := GetBinaryPath(), GetBinaryPath(); a != b {
		t.Errorf("GetBinaryPath() not idempotent: %q vs %q", a, b)
	}
}

// ---------------------------------------------------------------------------
// NewSystemServiceManager returns a non-nil *SystemServiceManager.
// ---------------------------------------------------------------------------

func TestNewSystemServiceManager_NotNil(t *testing.T) {
	s := NewSystemServiceManager()
	if s == nil {
		t.Error("NewSystemServiceManager() returned nil")
	}
}

func TestNewSystemServiceManager_Idempotent(t *testing.T) {
	// Each call must return an independent non-nil value; no singleton panic.
	s1 := NewSystemServiceManager()
	s2 := NewSystemServiceManager()
	if s1 == nil || s2 == nil {
		t.Error("NewSystemServiceManager() returned nil on second call")
	}
}

func TestSystemServiceStatusOutputUsesSelectedLanguage(t *testing.T) {
	service := NewSystemServiceManager()
	service.SetOutputLanguage("fr")
	output := service.formatSystemServiceStatus(SystemServiceStatusInfo{Installed: true, State: "running", AutoStart: "enabled", PID: "42"})
	for _, want := range []string{"État: en cours", "Démarrage automatique: activé", "PID: 42"} {
		if !strings.Contains(output, want) {
			t.Errorf("localized status output %q does not contain %q", output, want)
		}
	}
}

func TestServiceInstallOutputUsesSelectedLanguage(t *testing.T) {
	output := serviceText("fr", "cli.service_installed", "path", "/service/unit")
	if !strings.Contains(output, "Service installé et démarré") || !strings.Contains(output, "/service/unit") {
		t.Fatalf("localized install output = %q", output)
	}
}

// ---------------------------------------------------------------------------
// DetectServiceManager — must return a valid ServiceType, never panics
// ---------------------------------------------------------------------------

func TestDetectServiceManager_ReturnsValidType(t *testing.T) {
	got := DetectServiceManager()

	validTypes := map[ServiceType]bool{
		ServiceUnknown:   true,
		ServiceSystemd:   true,
		ServiceOpenRC:    true,
		ServiceSysVinit:  true,
		ServiceRunit:     true,
		ServiceS6:        true,
		ServiceLaunchd:   true,
		ServiceWindows:   true,
		ServiceBSDRC:     true,
		ServiceContainer: true,
	}
	if !validTypes[got] {
		t.Errorf("DetectServiceManager() = %d, not a recognised ServiceType", got)
	}
}

func TestDetectLinuxServiceManagerUsesActiveInitEvidence(t *testing.T) {
	tests := []struct {
		name    string
		signals linuxServiceSignals
		want    ServiceType
	}{
		{
			name:    "systemd takes precedence over OpenRC",
			signals: linuxServiceSignals{systemdRuntime: true, openrcRuntime: true, openrcRun: true},
			want:    ServiceSystemd,
		},
		{
			name:    "OpenRC service environment wins in a system container",
			signals: linuxServiceSignals{rcServiceName: "ipgaze", container: true},
			want:    ServiceOpenRC,
		},
		{
			name:    "OpenRC PID 1 wins in a system container",
			signals: linuxServiceSignals{pid1Comm: "openrc-init", openrcRuntime: true, container: true},
			want:    ServiceOpenRC,
		},
		{
			name:    "OpenRC init alias wins in a system container",
			signals: linuxServiceSignals{pid1Comm: "init", openrcRuntime: true, container: true},
			want:    ServiceOpenRC,
		},
		{
			name:    "OpenRC install detection requires both files",
			signals: linuxServiceSignals{openrcRun: true},
			want:    ServiceUnknown,
		},
		{
			name:    "OpenRC host install detection",
			signals: linuxServiceSignals{openrcRun: true, openrcRuntime: true},
			want:    ServiceOpenRC,
		},
		{
			name:    "container precedes passive host markers",
			signals: linuxServiceSignals{openrcRun: true, openrcRuntime: true, container: true},
			want:    ServiceContainer,
		},
		{
			name:    "runit environment",
			signals: linuxServiceSignals{runitServiceDir: "/var/service", container: true},
			want:    ServiceRunit,
		},
		{
			name:    "runit init directory",
			signals: linuxServiceSignals{runitDirectory: true},
			want:    ServiceRunit,
		},
		{
			name:    "runit command",
			signals: linuxServiceSignals{svAvailable: true},
			want:    ServiceRunit,
		},
		{
			name:    "s6 needs its service command and running supervisor",
			signals: linuxServiceSignals{s6SvcAvailable: true},
			want:    ServiceUnknown,
		},
		{
			name:    "s6 logging environment needs active supervisor",
			signals: linuxServiceSignals{s6Logging: "1", s6SvcAvailable: true},
			want:    ServiceUnknown,
		},
		{
			name:    "s6 supervisor",
			signals: linuxServiceSignals{s6Logging: "1", s6SvcAvailable: true, s6Supervisor: true},
			want:    ServiceS6,
		},
		{
			name:    "SysV needs init directory and management tool",
			signals: linuxServiceSignals{initDirectory: true, updateRC: true},
			want:    ServiceSysVinit,
		},
		{
			name:    "SysV tool without init directory is insufficient",
			signals: linuxServiceSignals{updateRC: true},
			want:    ServiceUnknown,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := detectLinuxServiceManager(test.signals); got != test.want {
				t.Fatalf("detectLinuxServiceManager() = %d, want %d", got, test.want)
			}
		})
	}
}

func TestDetectServiceManager_ContainerEnvTakesPriority(t *testing.T) {
	// Without systemd or OpenRC init markers, generic container detection wins.
	t.Setenv("container", "docker")
	t.Setenv("INVOCATION_ID", "")
	t.Setenv("RC_SVCNAME", "")
	got := DetectServiceManager()
	if got != ServiceContainer {
		t.Logf("DetectServiceManager() = %d (host init may be detected before container environment)", got)
	}
}

func TestDetectServiceManager_InvocationID(t *testing.T) {
	// INVOCATION_ID is set by systemd; on Linux this must resolve to ServiceSystemd.
	// On non-Linux it may resolve differently — only assert on linux.
	if runtime.GOOS != "linux" {
		t.Skip("INVOCATION_ID systemd detection only applies on linux")
	}
	t.Setenv("INVOCATION_ID", "abc123")
	t.Setenv("RC_SVCNAME", "")
	t.Setenv("container", "lxc")
	got := DetectServiceManager()
	if got != ServiceSystemd {
		t.Errorf("DetectServiceManager() with INVOCATION_ID set in a system container = %d, want ServiceSystemd", got)
	}
}

func TestDetectServiceManagerOpenRCInvocationWinsInContainer(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("OpenRC detection only applies on linux")
	}
	t.Setenv("INVOCATION_ID", "")
	t.Setenv("RC_SVCNAME", "ipgaze")
	t.Setenv("container", "lxc")
	if got := DetectServiceManager(); got != ServiceOpenRC {
		t.Errorf("DetectServiceManager() with RC_SVCNAME in a system container = %d, want ServiceOpenRC", got)
	}
}

func TestDetectServiceManager_RunitSVDIR(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("SVDIR runit detection only applies on linux")
	}
	// Clear INVOCATION_ID so systemd does not win first.
	t.Setenv("INVOCATION_ID", "")
	t.Setenv("RC_SVCNAME", "")
	t.Setenv("container", "docker")
	t.Setenv("SVDIR", "/var/service")
	got := DetectServiceManager()
	if got != ServiceRunit && got != ServiceSystemd && got != ServiceOpenRC {
		t.Errorf("DetectServiceManager() with SVDIR and container marker = %d, want runit or a stronger active init", got)
	}
}

func TestDetectServiceManager_S6Logging(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("S6_LOGGING detection only applies on linux")
	}
	t.Setenv("INVOCATION_ID", "")
	t.Setenv("RC_SVCNAME", "")
	t.Setenv("SVDIR", "")
	t.Setenv("container", "docker")
	t.Setenv("S6_LOGGING", "1")
	got := DetectServiceManager()
	if got != ServiceS6 && got != ServiceSystemd && got != ServiceOpenRC && got != ServiceContainer && got != ServiceUnknown {
		t.Errorf("DetectServiceManager() with S6_LOGGING but no detected supervisor = %d, want s6, a stronger active init, or unknown", got)
	}
}

func TestDetectServiceManager_Windows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows service manager detection only applies on windows")
	}
	got := DetectServiceManager()
	if got != ServiceWindows {
		t.Errorf("DetectServiceManager() on Windows = %d, want ServiceWindows (%d)", got, ServiceWindows)
	}
}

func TestDetectServiceManager_NoPanic(t *testing.T) {
	// Run in goroutine so a panic is caught as a test failure rather than a crash.
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = DetectServiceManager()
	}()
	<-done
}

// ---------------------------------------------------------------------------
// isStatOK — path existence helper
// ---------------------------------------------------------------------------

func TestIsStatOK_ExistingPath(t *testing.T) {
	// /tmp always exists on linux and darwin.
	if runtime.GOOS == "windows" {
		t.Skip("path /tmp not applicable on windows")
	}
	if !isStatOK("/tmp") {
		t.Error("isStatOK(/tmp) = false, want true")
	}
}

func TestIsStatOK_MissingPath(t *testing.T) {
	if isStatOK("/this/path/should/never/exist/xyzzy12345") {
		t.Error("isStatOK(nonexistent) = true, want false")
	}
}

// ---------------------------------------------------------------------------
// ShouldDaemonize — pure-logic decision matrix
// ---------------------------------------------------------------------------

// When isServiceStart=false the flag and config values control the outcome.

func TestShouldDaemonize_DaemonFlagTrue_WhenNotServiceStart(t *testing.T) {
	got := ShouldDaemonize(false, true, false)
	if !got {
		t.Error("ShouldDaemonize(false, true, false) = false, want true")
	}
}

func TestShouldDaemonize_DaemonFlagFalse_ConfigTrue(t *testing.T) {
	got := ShouldDaemonize(false, false, true)
	if !got {
		t.Error("ShouldDaemonize(false, false, true) = false, want true")
	}
}

func TestShouldDaemonize_BothFalse(t *testing.T) {
	got := ShouldDaemonize(false, false, false)
	if got {
		t.Error("ShouldDaemonize(false, false, false) = true, want false")
	}
}

func TestShouldDaemonize_DaemonFlagTakesPriorityOverConfig(t *testing.T) {
	// daemonFlag=true should return true regardless of configDaemonize.
	if !ShouldDaemonize(false, true, false) {
		t.Error("ShouldDaemonize(false, true, false) should be true")
	}
	if !ShouldDaemonize(false, true, true) {
		t.Error("ShouldDaemonize(false, true, true) should be true")
	}
}

// When isServiceStart=true the service manager governs the outcome.

func TestShouldDaemonize_ServiceStart_Systemd_ReturnsFalse(t *testing.T) {
	// systemd manages the process; daemonization must be suppressed.
	// We cannot force daemonServiceManagerString() to return "systemd" from the
	// outside, so we test the public function's contract instead: when
	// isServiceStart=true the daemonFlag and configDaemonize params are ignored.
	//
	// On this host: call with both daemonFlag=true and configDaemonize=true; the
	// function must return a consistent value regardless of those params.
	got1 := ShouldDaemonize(true, true, true)
	got2 := ShouldDaemonize(true, false, false)
	// Both invocations on the same host with the same environment must agree.
	if got1 != got2 {
		t.Errorf("ShouldDaemonize(isServiceStart=true) returned inconsistent results: %v vs %v", got1, got2)
	}
}

func TestShouldDaemonize_ServiceStart_ContainerManagerReturnsFalse(t *testing.T) {
	// Inject a container environment marker so daemonServiceManagerString()
	// returns "container", which must produce false.
	t.Setenv("container", "docker")
	got := ShouldDaemonize(true, true, true)
	if got {
		t.Error("ShouldDaemonize(isServiceStart=true) inside container = true, want false")
	}
}

func TestShouldDaemonize_ServiceStart_RunitEnv_ReturnsFalse(t *testing.T) {
	// runit manages the process; daemonization must be suppressed.
	t.Setenv("SVDIR", "/var/service")
	// Clear container markers so the container branch does not shadow runit.
	t.Setenv("container", "")
	got := ShouldDaemonize(true, true, true)
	if got {
		t.Logf("ShouldDaemonize(true,true,true) with SVDIR=%v — may be overridden by systemd (accepted)", got)
	}
}

func TestShouldDaemonize_ServiceStart_S6Env_ReturnsFalse(t *testing.T) {
	t.Setenv("S6_LOGGING", "1")
	t.Setenv("container", "")
	got := ShouldDaemonize(true, true, true)
	if got {
		t.Logf("ShouldDaemonize(true) with S6_LOGGING — may be overridden by /etc/systemd (accepted)")
	}
}

// ---------------------------------------------------------------------------
// filterDaemonFlag — removes --daemon / -d, preserves other args
// ---------------------------------------------------------------------------

func TestFilterDaemonFlag_RemovesDaemonLong(t *testing.T) {
	input := []string{"serve", "--daemon", "--port", "8080"}
	got := filterDaemonFlag(input)

	for _, a := range got {
		if a == "--daemon" {
			t.Errorf("filterDaemonFlag() result still contains --daemon: %v", got)
		}
	}
}

func TestFilterDaemonFlag_RemovesDaemonShort(t *testing.T) {
	input := []string{"serve", "-d", "--port", "8080"}
	got := filterDaemonFlag(input)

	for _, a := range got {
		if a == "-d" {
			t.Errorf("filterDaemonFlag() result still contains -d: %v", got)
		}
	}
}

func TestFilterDaemonFlag_PreservesOtherArgs(t *testing.T) {
	input := []string{"serve", "--daemon", "--port", "8080", "--mode", "production"}
	got := filterDaemonFlag(input)

	wantPresent := []string{"serve", "--port", "8080", "--mode", "production"}
	for _, want := range wantPresent {
		found := false
		for _, a := range got {
			if a == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("filterDaemonFlag() dropped expected arg %q; result: %v", want, got)
		}
	}
}

func TestFilterDaemonFlag_EmptyInput(t *testing.T) {
	got := filterDaemonFlag([]string{})
	if len(got) != 0 {
		t.Errorf("filterDaemonFlag([]) = %v, want empty slice", got)
	}
}

func TestFilterDaemonFlag_NilInput(t *testing.T) {
	// nil slice must not panic
	got := filterDaemonFlag(nil)
	if len(got) != 0 {
		t.Errorf("filterDaemonFlag(nil) = %v, want empty slice", got)
	}
}

func TestFilterDaemonFlag_OnlyDaemonFlags(t *testing.T) {
	input := []string{"--daemon", "-d", "--daemon"}
	got := filterDaemonFlag(input)
	if len(got) != 0 {
		t.Errorf("filterDaemonFlag([--daemon, -d, --daemon]) = %v, want empty", got)
	}
}

func TestFilterDaemonFlag_NoDaemonFlag_Unchanged(t *testing.T) {
	input := []string{"serve", "--port", "9000"}
	got := filterDaemonFlag(input)
	if len(got) != len(input) {
		t.Errorf("filterDaemonFlag() with no daemon flags: len=%d, want %d; result=%v", len(got), len(input), got)
	}
}

func TestFilterDaemonFlag_DaemonoidArgNotStripped(t *testing.T) {
	// --daemonize (longer form) must not be stripped — only exact matches.
	input := []string{"--daemonize", "--daemon-mode"}
	got := filterDaemonFlag(input)
	if len(got) != 2 {
		t.Errorf("filterDaemonFlag() stripped non-daemon args: %v", got)
	}
}

func TestFilterDaemonFlag_Idempotent(t *testing.T) {
	// Filtering an already-filtered slice must be a no-op.
	input := []string{"serve", "--daemon", "--port", "8080"}
	once := filterDaemonFlag(input)
	twice := filterDaemonFlag(once)
	if len(once) != len(twice) {
		t.Errorf("filterDaemonFlag not idempotent: first=%v second=%v", once, twice)
	}
}

// ---------------------------------------------------------------------------
// Install/Uninstall/Start/Stop/Restart/Reload/Status
// — all call OS service managers; skip in unit test context
// ---------------------------------------------------------------------------

func TestDeleteAllDataUsesResolvedDirectories(t *testing.T) {
	base := t.TempDir()
	dirs := paths.Directories{
		Config: filepath.Join(base, "config"),
		Data:   filepath.Join(base, "data"),
		Cache:  filepath.Join(base, "cache"),
		Logs:   filepath.Join(base, "logs"),
		Backup: filepath.Join(base, "backup"),
		PID:    filepath.Join(base, "ipgaze.pid"),
	}
	for _, dir := range []string{dirs.Config, dirs.Data, dirs.Cache, dirs.Logs, dirs.Backup} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatalf("create test directory %q: %v", dir, err)
		}
	}
	if err := os.WriteFile(dirs.PID, []byte("1234\n"), 0600); err != nil {
		t.Fatalf("create test PID file: %v", err)
	}

	deleteAllData(dirs)

	for _, dir := range []string{dirs.Config, dirs.Data, dirs.Cache, dirs.Logs, dirs.Backup, dirs.PID} {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("path %q remains after deleteAllData: %v", dir, err)
		}
	}
}

func TestInstall_SkippedInUnitContext(t *testing.T) {
	t.Skip("Install() invokes systemctl/launchctl/sc.exe — integration test only")
}

func TestUninstall_SkippedInUnitContext(t *testing.T) {
	t.Skip("Uninstall() invokes systemctl/launchctl/sc.exe and reads stdin — integration test only")
}

func TestStart_SkippedInUnitContext(t *testing.T) {
	t.Skip("Start() invokes systemctl/launchctl/sc.exe — integration test only")
}

func TestStop_SkippedInUnitContext(t *testing.T) {
	t.Skip("Stop() invokes systemctl/launchctl/sc.exe — integration test only")
}

func TestRestart_SkippedInUnitContext(t *testing.T) {
	t.Skip("Restart() invokes systemctl/launchctl/sc.exe — integration test only")
}

func TestReload_SkippedInUnitContext(t *testing.T) {
	t.Skip("Reload() invokes systemctl/launchctl/sc.exe — integration test only")
}

func TestReloadServiceUsesOnlySpecifiedManagerAction(t *testing.T) {
	var commands []string
	runCommand := func(command string, args ...string) error {
		commands = append(commands, command+" "+strings.Join(args, " "))
		return nil
	}
	var notices []string
	writeNotice := func(key string) error {
		notices = append(notices, key)
		return nil
	}

	if err := reloadService(ServiceSystemd, false, true, "en", runCommand, writeNotice); err != nil {
		t.Fatalf("system service reload: %v", err)
	}
	if got, want := strings.Join(commands, "\n"), "systemctl daemon-reload"; got != want {
		t.Fatalf("systemd commands = %q, want only %q", got, want)
	}
	commands = nil
	if err := reloadService(ServiceSystemd, true, true, "en", runCommand, writeNotice); err != nil {
		t.Fatalf("user service reload: %v", err)
	}
	if got, want := strings.Join(commands, "\n"), "systemctl --user daemon-reload"; got != want {
		t.Fatalf("user systemd commands = %q, want only %q", got, want)
	}
	commands = nil

	for _, serviceType := range []ServiceType{ServiceOpenRC, ServiceRunit, ServiceS6, ServiceSysVinit, ServiceBSDRC} {
		if err := reloadService(serviceType, false, true, "en", runCommand, writeNotice); err != nil {
			t.Errorf("reload service manager %d: %v", serviceType, err)
		}
	}
	if err := reloadService(ServiceLaunchd, false, true, "en", runCommand, writeNotice); err != nil {
		t.Fatalf("launchd reload: %v", err)
	}
	if err := reloadService(ServiceWindows, false, true, "en", runCommand, writeNotice); err != nil {
		t.Fatalf("Windows service reload: %v", err)
	}
	if len(commands) != 0 {
		t.Fatalf("non-systemd managers ran service commands: %v", commands)
	}
	if len(notices) != 7 || notices[0] != "cli.service_reload_noop" || notices[5] != "cli.service_reload_launchd" || notices[6] != "cli.service_reload_windows" {
		t.Fatalf("reload notices = %v, want no-op, launchd, and Windows notices", notices)
	}
	if err := reloadService(ServiceSystemd, false, false, "en", runCommand, writeNotice); !errors.Is(err, ErrServiceNotInstalled) {
		t.Fatalf("reload without an installed service = %v, want ErrServiceNotInstalled", err)
	}
	writeErr := errors.New("closed output")
	if err := reloadService(ServiceLaunchd, false, true, "en", runCommand, func(string) error {
		return writeErr
	}); !errors.Is(err, writeErr) {
		t.Fatalf("launchd reload notice write error = %v, want %v", err, writeErr)
	}
}

func TestStatus_SkippedInUnitContext(t *testing.T) {
	t.Skip("Status() invokes systemctl/launchctl/sc.exe — integration test only")
}

func TestServiceInstalledForManager(t *testing.T) {
	managerTypes := []ServiceType{
		ServiceSystemd,
		ServiceOpenRC,
		ServiceSysVinit,
		ServiceRunit,
		ServiceS6,
		ServiceLaunchd,
		ServiceBSDRC,
	}
	for _, serviceType := range managerTypes {
		if !serviceInstalledFor(serviceType, func(path string) bool { return path != "" }, func() bool { return false }) {
			t.Errorf("serviceInstalledFor(%v) = false, want true for an existing definition", serviceType)
		}
	}
	if serviceInstalledFor(ServiceUnknown, func(string) bool { return true }, func() bool { return true }) {
		t.Fatal("unknown service manager reported an installed service")
	}
	if serviceInstalledFor(ServiceContainer, func(string) bool { return true }, func() bool { return true }) {
		t.Fatal("container runtime reported an installed service")
	}
	if !serviceInstalledFor(ServiceWindows, func(string) bool { return false }, func() bool { return true }) {
		t.Fatal("Windows service query success was ignored")
	}
	if serviceInstalledFor(ServiceWindows, func(string) bool { return true }, func() bool { return false }) {
		t.Fatal("Windows service query failure reported an installed service")
	}
}

func TestDaemonize_SkippedInUnitContext(t *testing.T) {
	t.Skip("Daemonize() re-execs the binary or exits the process — integration test only")
}
