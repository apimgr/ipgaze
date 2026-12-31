package display

import (
	"os"
	"testing"
)

// TestDisplayModeString covers the String() method for every defined constant
// and the default/unknown branch.
func TestDisplayModeString(t *testing.T) {
	tests := []struct {
		mode DisplayMode
		want string
	}{
		{DisplayModeHeadless, "headless"},
		{DisplayModeCLI, "cli"},
		{DisplayModeTUI, "tui"},
		{DisplayModeGUI, "gui"},
		{DisplayMode(99), "unknown"},
	}
	for _, tt := range tests {
		got := tt.mode.String()
		if got != tt.want {
			t.Errorf("DisplayMode(%d).String() = %q, want %q", tt.mode, got, tt.want)
		}
	}
}

// TestAutoDetectDisplayModePredicates confirms the four Is* helpers agree with
// the Mode field. Each is a pure predicate on a value receiver so we can
// construct DisplayEnv directly without touching the OS.
func TestAutoDetectDisplayModePredicates(t *testing.T) {
	tests := []struct {
		name         string
		mode         DisplayMode
		wantGUI      bool
		wantTUI      bool
		wantCLI      bool
		wantHeadless bool
	}{
		{"gui", DisplayModeGUI, true, false, false, false},
		{"tui", DisplayModeTUI, false, true, false, false},
		{"cli", DisplayModeCLI, false, false, true, false},
		{"headless", DisplayModeHeadless, false, false, false, true},
	}
	for _, tt := range tests {
		env := DisplayEnv{Mode: tt.mode}
		if got := env.IsAutoDetectDisplayModeGUI(); got != tt.wantGUI {
			t.Errorf("%s: IsAutoDetectDisplayModeGUI() = %v, want %v", tt.name, got, tt.wantGUI)
		}
		if got := env.IsAutoDetectDisplayModeTUI(); got != tt.wantTUI {
			t.Errorf("%s: IsAutoDetectDisplayModeTUI() = %v, want %v", tt.name, got, tt.wantTUI)
		}
		if got := env.IsAutoDetectDisplayModeCLI(); got != tt.wantCLI {
			t.Errorf("%s: IsAutoDetectDisplayModeCLI() = %v, want %v", tt.name, got, tt.wantCLI)
		}
		if got := env.IsAutoDetectDisplayModeHeadless(); got != tt.wantHeadless {
			t.Errorf("%s: IsAutoDetectDisplayModeHeadless() = %v, want %v", tt.name, got, tt.wantHeadless)
		}
	}
}

// TestIsHeadless and TestSupportsTUI cover the pointer-receiver helpers.
func TestIsHeadless(t *testing.T) {
	headless := &DisplayEnv{Mode: DisplayModeHeadless}
	if !headless.IsHeadless() {
		t.Error("IsHeadless() = false for DisplayModeHeadless")
	}

	tui := &DisplayEnv{Mode: DisplayModeTUI}
	if tui.IsHeadless() {
		t.Error("IsHeadless() = true for DisplayModeTUI")
	}
}

func TestIsDumbTerminal(t *testing.T) {
	dumb := &DisplayEnv{TerminalType: "dumb"}
	if !dumb.IsDumbTerminal() {
		t.Error("IsDumbTerminal() = false for TerminalType=dumb")
	}

	xterm := &DisplayEnv{TerminalType: "xterm"}
	if xterm.IsDumbTerminal() {
		t.Error("IsDumbTerminal() = true for TerminalType=xterm")
	}
}

func TestSupportsUnicodeRequiresTUIPreferenceAndTerminal(t *testing.T) {
	if (DisplayEnv{IsTerminal: true, TerminalType: "xterm"}).SupportsUnicode() {
		t.Fatal("Unicode was enabled without the TUI preference")
	}
	if (DisplayEnv{UnicodeEnabled: true, TerminalType: "xterm"}).SupportsUnicode() {
		t.Fatal("Unicode was enabled without a terminal")
	}
	if (DisplayEnv{UnicodeEnabled: true, IsTerminal: true, TerminalType: "dumb"}).SupportsUnicode() {
		t.Fatal("Unicode was enabled for a dumb terminal")
	}
}

func TestCanUseANSI(t *testing.T) {
	tests := []struct {
		name    string
		env     *DisplayEnv
		noColor string
		want    bool
	}{
		{"dumb terminal", &DisplayEnv{TerminalType: "dumb", IsTerminal: true}, "", false},
		{"no_color does not disable terminal controls", &DisplayEnv{TerminalType: "xterm", IsTerminal: true}, "1", true},
		{"not a tty", &DisplayEnv{TerminalType: "xterm", IsTerminal: false}, "", false},
		{"tty and no dumb/no_color", &DisplayEnv{TerminalType: "xterm", IsTerminal: true}, "", true},
	}
	for _, tt := range tests {
		t.Setenv("NO_COLOR", tt.noColor)
		if got := CanUseANSI(tt.env); got != tt.want {
			t.Errorf("%s: CanUseANSI() = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestSupportsTUI(t *testing.T) {
	tests := []struct {
		name string
		env  DisplayEnv
		want bool
	}{
		{"tui non-dumb", DisplayEnv{Mode: DisplayModeTUI, TerminalType: "xterm-256color"}, true},
		{"tui dumb", DisplayEnv{Mode: DisplayModeTUI, TerminalType: "dumb"}, false},
		{"gui mode", DisplayEnv{Mode: DisplayModeGUI}, false},
		{"headless", DisplayEnv{Mode: DisplayModeHeadless}, false},
		{"cli mode", DisplayEnv{Mode: DisplayModeCLI}, false},
	}
	for _, tt := range tests {
		env := tt.env
		if got := env.SupportsTUI(); got != tt.want {
			t.Errorf("%s: SupportsTUI() = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// TestSupportsColor exercises SupportsColor across mode, TERM, NO_COLOR, and
// IsTerminal combinations.
func TestSupportsColor(t *testing.T) {
	SetOutputPreferences(nil, nil)
	t.Cleanup(func() { SetOutputPreferences(nil, nil) })
	tests := []struct {
		name    string
		env     DisplayEnv
		noColor string
		want    bool
	}{
		{"headless mode", DisplayEnv{Mode: DisplayModeHeadless, IsTerminal: false}, "", false},
		{"cli mode", DisplayEnv{Mode: DisplayModeCLI, IsTerminal: true}, "", true},
		{"tui dumb term", DisplayEnv{Mode: DisplayModeTUI, IsTerminal: true, TerminalType: "dumb"}, "", false},
		{"tui no-color env", DisplayEnv{Mode: DisplayModeTUI, IsTerminal: true, TerminalType: "xterm"}, "1", false},
		{"configured color cannot override no-color", DisplayEnv{Mode: DisplayModeTUI, IsTerminal: true, TerminalType: "xterm"}, "1", false},
		{"tui not a tty", DisplayEnv{Mode: DisplayModeTUI, IsTerminal: false, TerminalType: "xterm"}, "", false},
		{"gui not a tty", DisplayEnv{Mode: DisplayModeGUI, IsTerminal: false, TerminalType: "xterm"}, "", false},
	}
	for _, tt := range tests {
		t.Setenv("NO_COLOR", tt.noColor)
		if tt.name == "configured color cannot override no-color" {
			forceColor := true
			SetOutputPreferences(&forceColor, nil)
		} else {
			SetOutputPreferences(nil, nil)
		}
		env := tt.env
		if got := env.SupportsColor(); got != tt.want {
			t.Errorf("%s: SupportsColor() = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// TestColorEnabled covers terminal, flag, config and environment precedence.
func TestColorEnabled(t *testing.T) {
	SetOutputPreferences(nil, nil)
	t.Cleanup(func() { SetOutputPreferences(nil, nil) })
	forceOn := true
	forceOff := false
	tests := []struct {
		name        string
		colorFlag   string
		noColor     string
		term        string
		isTerminal  bool
		configColor *bool
		want        bool
	}{
		{"non-terminal remains plain", "yes", "", "xterm", false, &forceOn, false},
		{"explicit off wins over config", "off", "", "xterm", true, &forceOn, false},
		{"NO_COLOR cannot be overridden by flag", "on", "1", "dumb", true, nil, false},
		{"explicit on overrides dumb", "on", "", "dumb", true, nil, true},
		{"dumb disables config color", "auto", "", "dumb", true, &forceOn, false},
		{"NO_COLOR disables configured color", "auto", "1", "xterm", true, &forceOn, false},
		{"config no disables color", "auto", "", "xterm", true, &forceOff, false},
		{"no-color disables auto", "auto", "1", "xterm", true, nil, false},
		{"auto enables on terminal", "auto", "", "xterm", true, nil, true},
		{"truthy values enable", "enabled", "", "xterm", true, nil, true},
		{"all shared truthy values enable", "aye", "", "xterm", true, nil, true},
		{"falsey values disable", "0", "", "xterm", true, nil, false},
		{"all shared falsey values disable", "never", "", "xterm", true, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("NO_COLOR", tt.noColor)
			t.Setenv("TERM", tt.term)
			SetOutputPreferences(tt.configColor, nil)
			if got := colorEnabled(tt.colorFlag, tt.isTerminal); got != tt.want {
				t.Errorf("colorEnabled(%q, %v) = %v, want %v", tt.colorFlag, tt.isTerminal, got, tt.want)
			}
		})
	}
}

// TestEmojiEnabled verifies the TERM=dumb, config and NO_COLOR precedence.
func TestEmojiEnabled(t *testing.T) {
	SetOutputPreferences(nil, nil)
	t.Cleanup(func() { SetOutputPreferences(nil, nil) })
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	// With TERM=dumb, emoji must be false even when color flag is "yes".
	t.Setenv("TERM", "dumb")
	if emojiEnabled(true) {
		t.Error("EmojiEnabled with TERM=dumb = true, want false")
	}

	// With a usable terminal, emoji is enabled by default regardless of color flags.
	t.Setenv("TERM", "xterm-256color")
	if !emojiEnabled(true) {
		t.Error("EmojiEnabled with xterm-256color = false, want true")
	}
	if emojiEnabled(false) {
		t.Error("EmojiEnabled for non-terminal output = true, want false")
	}

	// NO_COLOR disables emoji.
	t.Setenv("NO_COLOR", "1")
	if emojiEnabled(true) {
		t.Error("EmojiEnabled with NO_COLOR=1 = true, want false")
	}
	forceEmoji := true
	SetOutputPreferences(nil, &forceEmoji)
	if emojiEnabled(true) {
		t.Error("configured emoji=true with NO_COLOR = true, want false")
	}
	t.Setenv("TERM", "dumb")
	if emojiEnabled(true) {
		t.Error("configured emoji=true with TERM=dumb = true, want false")
	}
	forceEmoji = false
	SetOutputPreferences(nil, &forceEmoji)
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "")
	if emojiEnabled(true) {
		t.Error("configured emoji=false = true, want false")
	}
}

// TestAutoDetectDisplayMode_Logic tests autoDetectDisplayMode() via the
// exported DetectDisplayEnv path by constructing controlled DisplayEnv
// values and calling the method directly.
// These cases don't require a real TTY.
func TestAutoDetectDisplayMode_Logic(t *testing.T) {
	tests := []struct {
		name     string
		env      DisplayEnv
		wantMode DisplayMode
	}{
		{
			"no terminal no display → headless",
			DisplayEnv{IsTerminal: false, HasDisplay: false, TerminalType: "xterm"},
			DisplayModeHeadless,
		},
		{
			"dumb term with terminal → cli",
			DisplayEnv{IsTerminal: true, HasDisplay: false, TerminalType: "dumb"},
			DisplayModeCLI,
		},
		{
			"has display no ssh → gui",
			DisplayEnv{IsTerminal: false, HasDisplay: true, IsSSH: false, IsMosh: false, TerminalType: "xterm"},
			DisplayModeGUI,
		},
		{
			"has display over ssh → tui (not gui)",
			DisplayEnv{IsTerminal: true, HasDisplay: true, IsSSH: true, IsMosh: false, TerminalType: "xterm"},
			DisplayModeTUI,
		},
		{
			"has display over mosh → tui (not gui)",
			DisplayEnv{IsTerminal: true, HasDisplay: true, IsSSH: false, IsMosh: true, TerminalType: "xterm"},
			DisplayModeTUI,
		},
		{
			"is terminal no display → tui",
			DisplayEnv{IsTerminal: true, HasDisplay: false, TerminalType: "xterm"},
			DisplayModeTUI,
		},
		{
			"no terminal no display dumb → headless (dumb check after no-terminal check)",
			DisplayEnv{IsTerminal: false, HasDisplay: false, TerminalType: "dumb"},
			DisplayModeHeadless,
		},
	}
	for _, tt := range tests {
		env := tt.env
		got := env.autoDetectDisplayMode()
		if got != tt.wantMode {
			t.Errorf("%s: autoDetectDisplayMode() = %v (%s), want %v (%s)",
				tt.name, got, got.String(), tt.wantMode, tt.wantMode.String())
		}
	}
}

func TestWindowsDisplayState(t *testing.T) {
	tests := []struct {
		name         string
		sessionID    uint32
		sessionKnown bool
		hasConsole   bool
		sessionName  string
		wantDisplay  bool
		wantType     string
	}{
		{name: "service session", sessionID: 0, sessionKnown: true, hasConsole: true, wantType: "none"},
		{name: "remote desktop", sessionID: 2, sessionKnown: true, sessionName: "RDP-Tcp#0", wantDisplay: true, wantType: "windows-rdp"},
		{name: "console session name", sessionID: 2, sessionKnown: true, hasConsole: true, sessionName: "Console", wantDisplay: true, wantType: "windows"},
		{name: "interactive desktop without console window", sessionID: 2, sessionKnown: true, sessionName: "Other", wantDisplay: true, wantType: "windows"},
		{name: "interactive console", sessionID: 1, sessionKnown: true, hasConsole: true, wantDisplay: true, wantType: "windows"},
		{name: "interactive GUI process without console", sessionID: 1, sessionKnown: true, wantDisplay: true, wantType: "windows"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotDisplay, gotType := windowsDisplayState(tt.sessionID, tt.sessionKnown, tt.hasConsole, tt.sessionName)
			if gotDisplay != tt.wantDisplay || gotType != tt.wantType {
				t.Errorf("windowsDisplayState() = (%v, %q), want (%v, %q)", gotDisplay, gotType, tt.wantDisplay, tt.wantType)
			}
		})
	}
}

func TestMacOSDisplayState(t *testing.T) {
	tests := []struct {
		name        string
		isSSH       bool
		bundleID    string
		managerName string
		wantDisplay bool
	}{
		{name: "bundle session", bundleID: "com.apple.Terminal", wantDisplay: true},
		{name: "aqua manager", managerName: "Aqua", wantDisplay: true},
		{name: "background manager", managerName: "Background"},
		{name: "ssh aqua manager", isSSH: true, managerName: "Aqua"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotDisplay, gotType := macOSDisplayState(tt.isSSH, tt.bundleID, tt.managerName)
			if gotDisplay != tt.wantDisplay {
				t.Errorf("macOS display state = %v, want %v", gotDisplay, tt.wantDisplay)
			}
			wantType := "none"
			if tt.wantDisplay {
				wantType = "macos"
			}
			if gotType != wantType {
				t.Errorf("macOS display type = %q, want %q", gotType, wantType)
			}
		})
	}
}

func TestUsesUnixDisplayEnvironment(t *testing.T) {
	tests := []struct {
		goos string
		want bool
	}{
		{goos: "linux", want: true},
		{goos: "freebsd", want: true},
		{goos: "netbsd", want: true},
		{goos: "openbsd", want: true},
		{goos: "dragonfly", want: true},
		{goos: "darwin", want: false},
		{goos: "windows", want: false},
	}
	for _, test := range tests {
		t.Run(test.goos, func(t *testing.T) {
			if got := usesUnixDisplayEnvironment(test.goos); got != test.want {
				t.Errorf("usesUnixDisplayEnvironment(%q) = %t, want %t", test.goos, got, test.want)
			}
		})
	}
}

// TestDetectUnixDisplay exercises detectUnixDisplay() with controlled DISPLAY
// and WAYLAND_DISPLAY values; this environment-variable logic is platform-agnostic.
func TestDetectUnixDisplay_WaylandPreferred(t *testing.T) {
	t.Setenv("WAYLAND_DISPLAY", "wayland-0")
	t.Setenv("DISPLAY", "")
	env := DisplayEnv{}
	env.detectUnixDisplay()
	if !env.HasDisplay {
		t.Error("HasDisplay = false, want true when WAYLAND_DISPLAY is set")
	}
	if env.DisplayType != "wayland" {
		t.Errorf("DisplayType = %q, want %q", env.DisplayType, "wayland")
	}
}

func TestDetectUnixDisplay_X11Fallback(t *testing.T) {
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("DISPLAY", ":0")
	env := DisplayEnv{}
	env.detectUnixDisplay()
	if !env.HasDisplay {
		t.Error("HasDisplay = false, want true when DISPLAY is set")
	}
	if env.DisplayType != "x11" {
		t.Errorf("DisplayType = %q, want %q", env.DisplayType, "x11")
	}
}

func TestDetectUnixDisplay_None(t *testing.T) {
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("DISPLAY", "")
	env := DisplayEnv{}
	env.detectUnixDisplay()
	if env.HasDisplay {
		t.Error("HasDisplay = true, want false when no display env vars set")
	}
	if env.DisplayType != "none" {
		t.Errorf("DisplayType = %q, want %q", env.DisplayType, "none")
	}
}

// TestDetectMacOSDisplay tests the macOS detection helpers without executing
// on macOS — we just call the method directly.
func TestDetectMacOSDisplay_SSHBlocks(t *testing.T) {
	t.Setenv("__CFBundleIdentifier", "com.apple.Terminal")
	t.Setenv("TERM_PROGRAM", "Apple_Terminal")
	env := DisplayEnv{IsSSH: true}
	env.detectMacOSDisplay()
	if env.HasDisplay {
		t.Error("HasDisplay = true over SSH on macOS, want false")
	}
	if env.DisplayType != "none" {
		t.Errorf("DisplayType = %q, want %q", env.DisplayType, "none")
	}
}

func TestDetectMacOSDisplay_CFBundle(t *testing.T) {
	t.Setenv("__CFBundleIdentifier", "com.apple.Terminal")
	env := DisplayEnv{IsSSH: false}
	env.detectMacOSDisplay()
	if !env.HasDisplay {
		t.Error("HasDisplay = false, want true when __CFBundleIdentifier is set")
	}
	if env.DisplayType != "macos" {
		t.Errorf("DisplayType = %q, want %q", env.DisplayType, "macos")
	}
}

// TestDetectContainer checks env-var-based container detection.
func TestDetectContainer_ContainerEnvVar(t *testing.T) {
	t.Setenv("container", "podman")
	got := detectContainer()
	if !got {
		t.Error("detectContainer() = false, want true when container env var is set")
	}
}

func TestDetectContainer_EmptyEnvVar(t *testing.T) {
	t.Setenv("container", "")
	// /.dockerenv and /proc/1/cgroup may or may not indicate a container in CI;
	// we only assert the env-var path by setting it to empty and checking the
	// function doesn't panic.
	_ = detectContainer()
}

// TestDetectDisplayEnv_Smoke exercises the full DetectDisplayEnv() call path.
// In a headless CI environment (no DISPLAY, no TTY) it must return a
// DisplayEnv whose Mode is at most DisplayModeTUI (never panics, returns
// consistent data).
func TestDetectDisplayEnv_Smoke(t *testing.T) {
	got := DetectDisplayEnv()

	// Mode must be a valid defined constant.
	switch got.Mode {
	case DisplayModeHeadless, DisplayModeCLI, DisplayModeTUI, DisplayModeGUI:
		// valid
	default:
		t.Errorf("DetectDisplayEnv().Mode = %d, not a recognised DisplayMode", got.Mode)
	}

	// DisplayType must be a non-empty string.
	if got.DisplayType == "" {
		t.Error("DetectDisplayEnv().DisplayType is empty")
	}

	// TerminalType should match $TERM.
	if got.TerminalType != os.Getenv("TERM") {
		t.Errorf("TerminalType = %q, want %q", got.TerminalType, os.Getenv("TERM"))
	}

	// Predicate consistency: exactly one mode predicate must be true.
	count := 0
	if got.IsAutoDetectDisplayModeGUI() {
		count++
	}
	if got.IsAutoDetectDisplayModeTUI() {
		count++
	}
	if got.IsAutoDetectDisplayModeCLI() {
		count++
	}
	if got.IsAutoDetectDisplayModeHeadless() {
		count++
	}
	if count != 1 {
		t.Errorf("expected exactly 1 mode predicate true, got %d (mode=%s)", count, got.Mode.String())
	}
}

// TestDetectDisplayEnv_SSHVarsRecognised confirms SSH env-var detection.
func TestDetectDisplayEnv_SSHVarsRecognised(t *testing.T) {
	t.Setenv("SSH_TTY", "/dev/pts/0")
	t.Setenv("SSH_CLIENT", "")
	t.Setenv("SSH_CONNECTION", "")
	got := DetectDisplayEnv()
	if !got.IsSSH {
		t.Error("IsSSH = false, want true when SSH_TTY is set")
	}
}

func TestDetectDisplayEnv_SSHConnectionRecognised(t *testing.T) {
	t.Setenv("SSH_TTY", "")
	t.Setenv("SSH_CLIENT", "")
	t.Setenv("SSH_CONNECTION", "192.0.2.1 4242 192.0.2.2 22")
	got := DetectDisplayEnv()
	if !got.IsSSH {
		t.Error("IsSSH = false, want true when SSH_CONNECTION is set")
	}
}

func TestDetectDisplayEnv_MoshVarRecognised(t *testing.T) {
	t.Setenv("MOSH", "yes")
	got := DetectDisplayEnv()
	if !got.IsMosh {
		t.Error("IsMosh = false, want true when MOSH env var is set")
	}
}

func TestDetectDisplayEnv_MoshSessionVarsRecognised(t *testing.T) {
	for _, name := range []string{"MOSH_IP", "MOSH_KEY"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("MOSH", "")
			t.Setenv("TERM", "xterm-256color")
			t.Setenv("MOSH_IP", "")
			t.Setenv("MOSH_KEY", "")
			t.Setenv(name, "present")
			if got := DetectDisplayEnv(); !got.IsMosh {
				t.Errorf("IsMosh = false, want true when %s is set", name)
			}
		})
	}
}
