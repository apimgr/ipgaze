package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/client/api"
	cliout "github.com/apimgr/ipgaze/src/client/cli"
	"github.com/apimgr/ipgaze/src/client/paths"
	"github.com/apimgr/ipgaze/src/client/setup"
	"github.com/apimgr/ipgaze/src/common/display"
	"github.com/apimgr/ipgaze/src/common/i18n"
)

func TestClientShellCompletionRejectsPOSIXShells(t *testing.T) {
	for _, shell := range []string{"sh", "dash", "ksh"} {
		if code := printClientCompletions(shell, "ipgaze-cli", "en"); code != 2 {
			t.Errorf("printClientCompletions(%q) = %d, want exit code 2", shell, code)
		}
	}
}

func TestGetBinaryNameUsesExecutableBaseName(t *testing.T) {
	previous := os.Args
	os.Args = []string{"/usr/local/bin/renamed-cli"}
	defer func() { os.Args = previous }()
	if got := GetBinaryName(); got != "renamed-cli" {
		t.Errorf("GetBinaryName() = %q, want renamed-cli", got)
	}
}

func TestClientShellInitIsHarmlessForPOSIXShells(t *testing.T) {
	for _, shell := range []string{"sh", "dash", "ksh"} {
		if code := printClientInit(shell, "ipgaze-cli", "en"); code != exitSuccess {
			t.Errorf("printClientInit(%q) = %d, want exit code %d", shell, code, exitSuccess)
		}
	}
}

func TestPersistCLIFlags_NilConfig_NoPanic(t *testing.T) {
	persistCLIFlags(nil, "https://example.com", "tok", paths.ConfigFile(), "", time.Second)
}

func TestPersistCLIFlags_NoFlags_NoChange(t *testing.T) {
	cfg := &setup.CLIConfig{}
	persistCLIFlags(cfg, "", "", paths.ConfigFile(), "", time.Second)
	if cfg.Server.Primary != "" || cfg.Auth.Token != "" {
		t.Errorf("expected no change, got %+v", cfg)
	}
}

func TestPersistCLIFlags_EmptyCurrent_FlagSaved(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	cfg := &setup.CLIConfig{}
	server := newTokenCheckServer(t, map[string]int{"mytoken": http.StatusOK})
	persistCLIFlags(cfg, "https://example.com", "mytoken", paths.ConfigFile(), server.URL, time.Second)
	if cfg.Server.Primary != "https://example.com" {
		t.Errorf("Server.Primary = %q, want %q", cfg.Server.Primary, "https://example.com")
	}
	if cfg.Auth.Token != "mytoken" {
		t.Errorf("Auth.Token = %q, want %q", cfg.Auth.Token, "mytoken")
	}
}

func TestPersistCLIFlags_ValidCurrent_NotOverwritten(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	cfg := &setup.CLIConfig{
		Server: setup.ServerConfig{Primary: "https://existing.example.com"},
		Auth:   setup.AuthConfig{Token: "existing-token"},
	}
	server := newTokenCheckServer(t, map[string]int{"existing-token": http.StatusOK})
	persistCLIFlags(cfg, "https://flag.example.com", "flag-token", paths.ConfigFile(), server.URL, time.Second)
	if cfg.Server.Primary != "https://existing.example.com" {
		t.Errorf("Server.Primary was overwritten: got %q", cfg.Server.Primary)
	}
	if cfg.Auth.Token != "existing-token" {
		t.Errorf("Auth.Token was overwritten: got %q", cfg.Auth.Token)
	}
}

func TestPersistCLIFlags_InvalidCurrent_FlagReplacesIt(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	cfg := &setup.CLIConfig{
		Server: setup.ServerConfig{Primary: "not-a-url"},
	}
	persistCLIFlags(cfg, "https://flag.example.com", "", paths.ConfigFile(), "", time.Second)
	if cfg.Server.Primary != "https://flag.example.com" {
		t.Errorf("Server.Primary = %q, want %q", cfg.Server.Primary, "https://flag.example.com")
	}
}

func TestPersistCLIFlags_InvalidFlag_NotSaved(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	cfg := &setup.CLIConfig{}
	persistCLIFlags(cfg, "not-a-valid-url", "", paths.ConfigFile(), "", time.Second)
	if cfg.Server.Primary != "" {
		t.Errorf("expected invalid flag not saved, got %q", cfg.Server.Primary)
	}
}

func TestPersistCLIFlags_WritesToExplicitConfigPath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	target := filepath.Join(paths.ConfigDir(), "work.yml")
	cfg := &setup.CLIConfig{}
	persistCLIFlags(cfg, "https://example.com", "", target, "", time.Second)
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("expected config written to %s: %v", target, err)
	}
}

func TestPersistCLIFlagsReplacesConfiguredTokenOnlyAfterUnauthorizedCheck(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	cfg := &setup.CLIConfig{Auth: setup.AuthConfig{Token: "expired-token"}}
	server := newTokenCheckServer(t, map[string]int{
		"expired-token": http.StatusUnauthorized,
		"replacement":   http.StatusOK,
	})
	persistCLIFlags(cfg, "", "replacement", paths.ConfigFile(), server.URL, time.Second)
	if cfg.Auth.Token != "replacement" {
		t.Fatalf("Auth.Token = %q, want the confirmed-valid replacement", cfg.Auth.Token)
	}
}

func TestPersistCLIFlagsKeepsConfiguredTokenWhenValidityIsIndeterminate(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	cfg := &setup.CLIConfig{Auth: setup.AuthConfig{Token: "current-token"}}
	server := newTokenCheckServer(t, map[string]int{"current-token": http.StatusServiceUnavailable})
	persistCLIFlags(cfg, "", "replacement", paths.ConfigFile(), server.URL, time.Second)
	if cfg.Auth.Token != "current-token" {
		t.Fatalf("Auth.Token = %q, want unchanged token after an indeterminate check", cfg.Auth.Token)
	}
}

func TestPersistCLIFlagsDoesNotSaveUnconfirmedToken(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	cfg := &setup.CLIConfig{}
	server := newTokenCheckServer(t, map[string]int{"candidate": http.StatusUnauthorized})
	persistCLIFlags(cfg, "", "candidate", paths.ConfigFile(), server.URL, time.Second)
	if cfg.Auth.Token != "" {
		t.Fatalf("Auth.Token = %q, want empty when candidate token is unauthorized", cfg.Auth.Token)
	}
}

func newTokenCheckServer(t *testing.T, statuses map[string]int) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true,"api_version":"v1"}`)
			return
		}
		if r.URL.Path != "/api/v1/server/auth/check" {
			http.NotFound(w, r)
			return
		}
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		status, ok := statuses[token]
		if !ok {
			status = http.StatusUnauthorized
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(server.Close)
	return server
}

func TestExitCodeForError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"connection", &api.ConnectionError{URL: "https://x", Err: errors.New("dial")}, exitConnection},
		{"unauthorized", &api.APIError{StatusCode: http.StatusUnauthorized}, exitAuth},
		{"forbidden", &api.APIError{StatusCode: http.StatusForbidden}, exitAuth},
		{"not found", &api.APIError{StatusCode: http.StatusNotFound}, exitNotFound},
		{"invalid data", &api.APIError{StatusCode: http.StatusBadRequest}, exitData},
		{"unprocessable data", &api.APIError{StatusCode: http.StatusUnprocessableEntity}, exitData},
		{"server error", &api.APIError{StatusCode: http.StatusInternalServerError}, exitGeneral},
		{"plain", errors.New("boom"), exitGeneral},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := exitCodeForError(tc.err); got != tc.want {
				t.Errorf("exitCodeForError(%v) = %d, want %d", tc.err, got, tc.want)
			}
		})
	}
}

func TestExitCodeValues(t *testing.T) {
	want := map[string]int{
		"success": 0, "general": 1, "data": 65, "config": 78,
		"connection": 69, "auth": 77, "notfound": 66, "usage": 2,
	}
	got := map[string]int{
		"success": exitSuccess, "general": exitGeneral, "data": exitData, "config": exitConfig,
		"connection": exitConnection, "auth": exitAuth,
		"notfound": exitNotFound, "usage": exitUsage,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("exit code %s = %d, want %d", k, got[k], v)
		}
	}
}

func TestTruthyFlag_LocaleForms(t *testing.T) {
	cases := map[string]bool{
		"true": true, "yes": true, "on": true, "1": true,
		"oui": true, "si": true, "da": true, "enabled": true,
		"false": false, "no": false, "off": false, "0": false,
		"non": false, "niet": false, "disabled": false,
	}
	for input, want := range cases {
		var f truthyFlag
		if err := f.Set(input); err != nil {
			t.Fatalf("Set(%q) returned error: %v", input, err)
		}
		if f.Bool() != want {
			t.Errorf("Set(%q).Bool() = %v, want %v", input, f.Bool(), want)
		}
		if !f.set {
			t.Errorf("Set(%q) did not mark the flag as set", input)
		}
	}
}

func TestTruthyFlag_IsBoolFlag(t *testing.T) {
	var f truthyFlag
	if !f.IsBoolFlag() {
		t.Error("truthyFlag must report IsBoolFlag so --debug works without a value")
	}
	if f.Bool() {
		t.Error("unset truthyFlag must be false")
	}
	if f.String() != "false" {
		t.Errorf("unset String() = %q, want \"false\"", f.String())
	}
}

func TestTruthyFlag_InvalidValueErrors(t *testing.T) {
	var f truthyFlag
	if err := f.Set("banana"); err == nil {
		t.Error("expected an error for a non-boolean value")
	}
}

func TestEnvOr(t *testing.T) {
	t.Setenv("IPGAZE_TEST_ENVOR", "from-env")
	if got := envOr("from-flag", "IPGAZE_TEST_ENVOR"); got != "from-flag" {
		t.Errorf("flag value must win, got %q", got)
	}
	if got := envOr("", "IPGAZE_TEST_ENVOR"); got != "from-env" {
		t.Errorf("env value must be used when flag empty, got %q", got)
	}
	if got := envOr("", "IPGAZE_TEST_ENVOR_UNSET"); got != "" {
		t.Errorf("unset env must yield empty, got %q", got)
	}
}

func TestResolveOutputColorPriority(t *testing.T) {
	cfg := &setup.CLIConfig{Output: setup.OutputConfig{Color: "no"}}
	t.Setenv("IPGAZE_OUTPUT_COLOR", "yes")
	if got := resolveOutputColor("auto", cfg); got != "auto" {
		t.Fatalf("flag color = %q, want flag value", got)
	}
	if got := resolveOutputColor("", cfg); got != "yes" {
		t.Fatalf("environment color = %q, want environment value", got)
	}
	t.Setenv("IPGAZE_OUTPUT_COLOR", "")
	if got := resolveOutputColor("", cfg); got != "no" {
		t.Fatalf("configured color = %q, want config value", got)
	}
}

func TestResolveOutputEmojiPriority(t *testing.T) {
	configured := false
	cfg := &setup.CLIConfig{Output: setup.OutputConfig{Emoji: &configured}}
	t.Setenv("IPGAZE_OUTPUT_EMOJI", "yes")
	got, err := resolveOutputEmoji(cfg)
	if err != nil || got == nil || !*got {
		t.Fatalf("environment emoji preference = %v, %v; want true", got, err)
	}
	t.Setenv("IPGAZE_OUTPUT_EMOJI", "")
	got, err = resolveOutputEmoji(cfg)
	if err != nil || got == nil || *got {
		t.Fatalf("configured emoji preference = %v, %v; want false", got, err)
	}
	t.Setenv("IPGAZE_OUTPUT_EMOJI", "invalid")
	got, err = resolveOutputEmoji(cfg)
	if err == nil || got == nil || *got {
		t.Fatalf("invalid environment fallback = %v, %v; want configured false and error", got, err)
	}
}

func TestResolveTimeout_EnvOverridesConfig(t *testing.T) {
	cfg := &setup.CLIConfig{Server: setup.ServerConfig{Timeout: "45s"}}
	if got := resolveTimeout(cfg); got != 45*time.Second {
		t.Errorf("config timeout = %v, want 45s", got)
	}
	t.Setenv("IPGAZE_SERVER_TIMEOUT", "5s")
	if got := resolveTimeout(cfg); got != 5*time.Second {
		t.Errorf("env timeout = %v, want 5s", got)
	}
	t.Setenv("IPGAZE_SERVER_TIMEOUT", "12")
	if got := resolveTimeout(cfg); got != 12*time.Second {
		t.Errorf("bare-seconds env timeout = %v, want 12s", got)
	}
	t.Setenv("IPGAZE_SERVER_TIMEOUT", "nonsense")
	if got := resolveTimeout(cfg); got != 45*time.Second {
		t.Errorf("invalid env must fall back to config, got %v", got)
	}
}

func TestResolveDebug_ParsesEnvironmentBooleanAndFallsBackWhenInvalid(t *testing.T) {
	cases := []struct {
		name   string
		config bool
		env    string
		want   bool
	}{
		{name: "truthy spelling", config: false, env: "yes", want: true},
		{name: "falsey spelling", config: true, env: "no", want: false},
		{name: "invalid keeps config", config: true, env: "maybe", want: true},
		{name: "unset keeps config", config: false, env: "", want: false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := resolveDebug(test.config, test.env); got != test.want {
				t.Errorf("resolveDebug(%t, %q) = %t, want %t", test.config, test.env, got, test.want)
			}
		})
	}
}

func TestResolveToken_Priority(t *testing.T) {
	dir := t.TempDir()
	flagFile := filepath.Join(dir, "flag-token")
	if err := os.WriteFile(flagFile, []byte("file-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(dir, "cfg-token")
	if err := os.WriteFile(cfgFile, []byte("cfg-file-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &setup.CLIConfig{Auth: setup.AuthConfig{Token: "cfg-token", TokenFile: cfgFile}}

	t.Setenv("IPGAZE_TOKEN", "env-token")
	t.Setenv("TOKEN", "generic-env-token")

	if got := resolveToken("flag-token", flagFile, cfg, "en"); got != "flag-token" {
		t.Errorf("--token must win, got %q", got)
	}
	if got := resolveToken("", flagFile, cfg, "en"); got != "file-token" {
		t.Errorf("--token-file must beat env, got %q", got)
	}
	if got := resolveToken("", "", cfg, "en"); got != "env-token" {
		t.Errorf("env must beat auth.token, got %q", got)
	}

	t.Setenv("IPGAZE_TOKEN", "")
	if got := resolveToken("", "", cfg, "en"); got != "generic-env-token" {
		t.Errorf("TOKEN must follow IPGAZE_TOKEN and beat auth.token, got %q", got)
	}
	t.Setenv("TOKEN", "")
	if got := resolveToken("", "", cfg, "en"); got != "cfg-token" {
		t.Errorf("auth.token must be used, got %q", got)
	}

	cfg.Auth.Token = ""
	if got := resolveToken("", "", cfg, "en"); got != "cfg-file-token" {
		t.Errorf("auth.token_file must be the last tier, got %q", got)
	}
}

func TestResolveToken_NoSourcesReturnsEmpty(t *testing.T) {
	t.Setenv("IPGAZE_TOKEN", "")
	if got := resolveToken("", "", &setup.CLIConfig{}, "en"); got != "" {
		t.Errorf("expected empty token, got %q", got)
	}
}

func TestDetectMode_ValueFlagWithSpaceSyntax(t *testing.T) {
	args := []string{"ipgaze-cli", "--server", "https://example.com"}
	if got := detectMode(args, "tui"); got != "tui" {
		t.Errorf("--server URL must not be read as a positional arg, got %q", got)
	}
	args = []string{"ipgaze-cli", "--config", "work", "--token", "abc"}
	if got := detectMode(args, "tui"); got != "tui" {
		t.Errorf("config-only value flags must stay in TUI mode, got %q", got)
	}
}

func TestDetectMode_ForcedTUILeavesUnavailableCheckToCaller(t *testing.T) {
	t.Setenv("TERM", "dumb")

	if got := detectMode([]string{"ipgaze-cli"}, "tui"); got != "tui" {
		t.Errorf("TERM=dumb with configured TUI mode = %q, want tui error path", got)
	}
}

func TestDetectMode_PositionalArgForcesCLI(t *testing.T) {
	args := []string{"ipgaze-cli", "--server", "https://example.com", "8.8.8.8"}
	if got := detectMode(args, "tui"); got != "cli" {
		t.Errorf("positional IP must force CLI mode, got %q", got)
	}
}

func TestDetectMode_ActionFlagForcesCLI(t *testing.T) {
	args := []string{"ipgaze-cli", "--field", "country"}
	if got := detectMode(args, "tui"); got != "cli" {
		t.Errorf("action flag must force CLI mode, got %q", got)
	}
}

func TestDetectModeFor_HeadlessAndGUIUnavailable(t *testing.T) {
	headless := display.DisplayEnv{Mode: display.DisplayModeHeadless}
	if got := detectModeFor([]string{"ipgaze-cli"}, "auto", headless, false); got != "headless" {
		t.Errorf("no command in headless mode = %q, want headless", got)
	}
	if got := detectModeFor([]string{"ipgaze-cli", "8.8.8.8"}, "auto", headless, false); got != "cli" {
		t.Errorf("command in headless mode = %q, want cli", got)
	}
	localDisplay := display.DisplayEnv{Mode: display.DisplayModeGUI}
	if got := detectModeFor([]string{"ipgaze-cli"}, "auto", localDisplay, false); got != "headless" {
		t.Errorf("GUI environment without GUI support or terminal = %q, want headless", got)
	}
	localDisplay.IsTerminal = true
	if got := detectModeFor([]string{"ipgaze-cli"}, "auto", localDisplay, false); got != "tui" {
		t.Errorf("GUI environment without GUI support and with a terminal = %q, want tui", got)
	}
	if got := detectModeFor([]string{"ipgaze-cli"}, "gui", localDisplay, false); got != "gui" {
		t.Errorf("forced GUI mode = %q, want gui for unavailable-mode error", got)
	}
	if got := detectModeFor([]string{"ipgaze-cli"}, "tui", headless, false); got != "tui" {
		t.Errorf("forced TUI mode without a terminal = %q, want tui for unavailable-mode error", got)
	}
}

func TestConfigLangDefault_AutoTreatedAsUnset(t *testing.T) {
	cfg := &setup.CLIConfig{Defaults: setup.DefaultsConfig{Lang: "auto"}}
	if got := configLangDefault(cfg); got != "" {
		t.Errorf("auto must resolve to empty, got %q", got)
	}
	cfg.Defaults.Lang = "fr"
	if got := configLangDefault(cfg); got != "fr" {
		t.Errorf("configured lang = %q, want fr", got)
	}
}

func TestBuildEpoch_DerivesBuildDate(t *testing.T) {
	if buildEpoch() != 0 {
		t.Errorf("default BuildEpoch must parse to 0, got %d", buildEpoch())
	}
	if BuildDate != "N/A" {
		t.Errorf("BuildDate = %q, want N/A for an unset BuildEpoch", BuildDate)
	}
	if Version != "devel" || CommitID != "N/A" {
		t.Errorf("build defaults = %q/%q, want devel/N/A", Version, CommitID)
	}
}

func TestPrintVersionAlwaysWritesServerFormat(t *testing.T) {
	originalArgs := os.Args
	os.Args = []string{"renamed-ipgaze-cli"}
	t.Cleanup(func() { os.Args = originalArgs })

	shortCommit := CommitID
	if len(shortCommit) > 7 {
		shortCommit = shortCommit[:7]
	}
	wantLines := []string{
		"renamed-ipgaze-cli " + Version + " (" + shortCommit + ")",
		"Built: " + BuildDate,
		"Go: " + runtime.Version(),
		"OS/Arch: " + runtime.GOOS + "/" + runtime.GOARCH,
	}

	for _, serverURL := range []string{"", "http://127.0.0.1:0"} {
		output := captureClientVersionOutput(t, func() { printVersion("renamed-ipgaze-cli", serverURL, "en") })
		lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
		if len(lines) < len(wantLines) {
			t.Fatalf("printVersion(%q) emitted %d lines, want at least %d:\n%s", serverURL, len(lines), len(wantLines), output)
		}
		for i, want := range wantLines {
			if lines[i] != want {
				t.Errorf("printVersion(%q) line %d = %q, want %q", serverURL, i+1, lines[i], want)
			}
		}
	}
}

func TestEnforceVersionPolicyReportsAvailableUpdateInNonInteractiveMode(t *testing.T) {
	platform := runtime.GOOS + "-" + runtime.GOARCH
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"data":{"name":"ipgaze","version":"1.2.0","api":{"current_version":"v1"},"cli_versions":{"`+platform+`":{"version":"1.2.0","sha256":"fixture"}}}}`)
	}))
	defer server.Close()

	input, inputWriter, err := os.Pipe()
	if err != nil {
		t.Fatalf("create non-interactive stdin: %v", err)
	}
	if err := inputWriter.Close(); err != nil {
		t.Fatalf("close non-interactive stdin writer: %v", err)
	}
	originalStdin := os.Stdin
	os.Stdin = input
	t.Cleanup(func() {
		os.Stdin = originalStdin
		_ = input.Close()
	})

	originalVersion := Version
	Version = "1.0.0"
	t.Cleanup(func() { Version = originalVersion })

	client := api.NewAPIClient(server.URL, "", "ipgaze-test/1", "en")
	contents := captureClientVersionOutput(t, func() {
		enforceVersionPolicy(context.Background(), client, &setup.CLIConfig{}, "en", nil)
	})
	if !strings.Contains(contents, "Update available: 1.0.0 to 1.2.0") {
		t.Fatalf("non-interactive startup did not report the available update: %q", contents)
	}
}

func TestPrintVersionAppendsReachableServerDetails(t *testing.T) {
	originalArgs := os.Args
	os.Args = []string{"renamed-ipgaze-cli"}
	t.Cleanup(func() { os.Args = originalArgs })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"ipgaze","version":"9.8.7"}}`))
	}))
	t.Cleanup(server.Close)

	output := captureClientVersionOutput(t, func() { printVersion("renamed-ipgaze-cli", server.URL, "en") })
	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
	shortCommit := CommitID
	if len(shortCommit) > 7 {
		shortCommit = shortCommit[:7]
	}
	wantLines := []string{
		"renamed-ipgaze-cli " + Version + " (" + shortCommit + ")",
		"Built: " + BuildDate,
		"Go: " + runtime.Version(),
		"OS/Arch: " + runtime.GOOS + "/" + runtime.GOARCH,
	}
	if len(lines) < len(wantLines)+2 {
		t.Fatalf("printVersion did not append reachable-server details:\n%s", output)
	}
	for i, want := range wantLines {
		if lines[i] != want {
			t.Errorf("printVersion line %d = %q, want %q", i+1, lines[i], want)
		}
	}
	if !strings.Contains(output, server.URL) || !strings.Contains(output, "9.8.7") {
		t.Errorf("printVersion output lacks reachable-server details:\n%s", output)
	}
}

func TestPrintVersionWarnsOnlyWhenServerMajorDiffers(t *testing.T) {
	originalVersion := Version
	Version = "1.2.3"
	t.Cleanup(func() { Version = originalVersion })

	tests := []struct {
		name          string
		serverVersion string
		wantWarning   bool
	}{
		{name: "same major", serverVersion: "1.9.8"},
		{name: "different major", serverVersion: "2.0.0", wantWarning: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var autodiscoverCalls int
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/autodiscover" {
					http.NotFound(w, r)
					return
				}
				autodiscoverCalls++
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"ipgaze","version":"` + tt.serverVersion + `"}}`))
			}))
			t.Cleanup(server.Close)

			output := captureClientVersionOutput(t, func() {
				printVersion("ipgaze-cli", server.URL, "en")
			})
			if autodiscoverCalls != 1 {
				t.Fatalf("autodiscover calls = %d, want 1 before displaying compatibility", autodiscoverCalls)
			}
			if !strings.Contains(output, "Server Version: "+tt.serverVersion) {
				t.Fatalf("version output does not contain server version %q:\n%s", tt.serverVersion, output)
			}

			gotWarning := strings.Contains(output, "Warning: client major version 1.2.3 differs from server major version 2.0.0.")
			if gotWarning != tt.wantWarning {
				t.Errorf("major-version warning present = %v, want %v:\n%s", gotWarning, tt.wantWarning, output)
			}
		})
	}
}

func TestResolveVersionServerURLDoesNotCreateFirstRunConfig(t *testing.T) {
	configRoot := t.TempDir()
	t.Setenv("HOME", configRoot)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "ignored-xdg"))
	t.Setenv("IPGAZE_SERVER_PRIMARY", "")
	t.Setenv("DOMAIN", "")
	t.Setenv("PORT", "")
	originalSite := OfficialSite
	OfficialSite = ""
	t.Cleanup(func() { OfficialSite = originalSite })

	if got := resolveVersionServerURL(context.Background(), "", "", "en"); got != "" {
		t.Fatalf("resolveVersionServerURL() = %q, want no configured server", got)
	}
	if _, err := os.Stat(paths.ConfigDir()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("version lookup created the config directory: stat error = %v", err)
	}
}

func captureClientVersionOutput(t *testing.T, run func()) string {
	t.Helper()

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stdout pipe: %v", err)
	}
	originalStdout := os.Stdout
	os.Stdout = writer
	defer func() { os.Stdout = originalStdout }()

	run()
	if err := writer.Close(); err != nil {
		t.Fatalf("close stdout pipe: %v", err)
	}
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read captured stdout: %v", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("close captured stdout: %v", err)
	}
	return string(output)
}

func TestClientTranslationsExistForEveryLocale(t *testing.T) {
	for _, locale := range i18n.SupportedLocales {
		for _, key := range []string{"client.format_flag", "client.screen_reader_help", "client.err_headless", "client.err_invalid_color", "client.warn_create_dirs", "client.warn_file_permissions", "client.warn_save_config", "client.shell_init_no_completion",
			"client.warn_version_major_mismatch", "client.prefix_ok", "client.prefix_error", "client.prefix_warning", "client.prefix_info",
			"client.example_port_check", "client.err_port_usage", "client.err_invalid_port", "client.err_stdout_write", "client.port_ip_label", "client.port_number_label", "client.port_status_label", "client.port_reachable", "client.port_unreachable"} {
			if got := i18n.Translate(locale, key); got == key {
				t.Errorf("locale %q has no translation for %s", locale, key)
			}
		}
		translated := i18n.TranslateFormat(locale, "client.err_stdout_write", "reason", "reason-marker")
		if !strings.Contains(translated, "reason-marker") || strings.Contains(translated, "{reason}") {
			t.Errorf("locale %q stdout-write message does not substitute reason: %q", locale, translated)
		}
	}
}

func TestRunCLIPortCheck(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true,"data":{"name":"ipgaze","version":"1.2.3","api":{"current_version":"v1"}}}`)
			return
		}
		if r.URL.Path != "/api/v1/port/443" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"data":{"ip":"203.0.113.4","port":443,"reachable":true}}`)
	}))
	defer server.Close()

	client := api.NewAPIClient(server.URL, "", "test/1", "en")
	contents := captureClientVersionOutput(t, func() {
		output := cliout.NewOutput("never", "en")
		if code := runCLI(context.Background(), client, output, []string{"port-check", "443"}, "plain", "", "en"); code != exitSuccess {
			t.Fatalf("runCLI port-check exit code = %d, want %d", code, exitSuccess)
		}
	})
	for _, want := range []string{"203.0.113.4", "443", "reachable"} {
		if !strings.Contains(contents, want) {
			t.Errorf("port-check output %q does not include %q", contents, want)
		}
	}
}

func TestRunCLIOutputWriteFailureUsesIOExitCode(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true,"data":{"name":"ipgaze","version":"1.2.3","api":{"current_version":"v1"}}}`)
			return
		}
		switch r.URL.Path {
		case "/ip":
			_, _ = io.WriteString(w, "203.0.113.4\n")
		case "/api/v1/port/443":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true,"data":{"ip":"203.0.113.4","port":443,"reachable":true}}`)
		case "/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ip":"203.0.113.4"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := api.NewAPIClient(server.URL, "", "test/1", "en")
	for _, test := range []struct {
		name   string
		args   []string
		format string
		field  string
	}{
		{name: "port check", args: []string{"port-check", "443"}, format: "plain"},
		{name: "field", field: "ip"},
		{name: "record", format: "json"},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatalf("create stdout pipe: %v", err)
			}
			if err := reader.Close(); err != nil {
				t.Fatalf("close stdout pipe reader: %v", err)
			}
			stderr, err := os.CreateTemp(t.TempDir(), "stderr-*.txt")
			if err != nil {
				t.Fatalf("create stderr capture: %v", err)
			}
			originalStdout, originalStderr := os.Stdout, os.Stderr
			os.Stdout, os.Stderr = writer, stderr
			output := cliout.NewOutput("never", "en")
			code := runCLI(context.Background(), client, output, test.args, test.format, test.field, "en")
			os.Stdout, os.Stderr = originalStdout, originalStderr
			if err := writer.Close(); err != nil {
				t.Fatalf("close stdout pipe writer: %v", err)
			}
			if code != exitIOErr {
				t.Fatalf("runCLI output-write exit code = %d, want %d", code, exitIOErr)
			}
			if _, err := stderr.Seek(0, 0); err != nil {
				t.Fatalf("rewind stderr capture: %v", err)
			}
			contents, err := io.ReadAll(stderr)
			if err != nil {
				t.Fatalf("read stderr capture: %v", err)
			}
			messageStart := strings.Index(string(contents), "cannot write to standard output:")
			if messageStart < 0 || strings.TrimSpace(string(contents)[messageStart+len("cannot write to standard output:"):]) == "" {
				t.Fatalf("stderr = %q, want required message and underlying reason", contents)
			}
			_ = stderr.Close()
			_ = reader.Close()
		})
	}
}

func TestClientHelpUsesCanonicalFormatFlag(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "client-help-*.txt")
	if err != nil {
		t.Fatal(err)
	}
	if err := printUsage(file, "ipgaze-cli", "en"); err != nil {
		t.Fatalf("printUsage() error = %v", err)
	}
	if _, err := file.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	contents, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "--format FORMAT") || !strings.Contains(string(contents), "port-check PORT") ||
		!strings.Contains(string(contents), "--shell completions [SHELL]") || !strings.Contains(string(contents), "--shell init [SHELL]") ||
		!strings.Contains(string(contents), "--update [check|yes]") ||
		!strings.Contains(string(contents), "Screen-reader access: use the CLI commands and options") || strings.Contains(string(contents), "--output") {
		t.Fatalf("client help does not use the canonical --format flag:\n%s", contents)
	}
	if !strings.Contains(string(contents), "Exit Codes (0 success, 1 error, 2 usage):") ||
		!strings.Contains(string(contents), "65  invalid input data") ||
		!strings.Contains(string(contents), "74  I/O error") ||
		!strings.Contains(string(contents), "78  configuration cannot be used") {
		t.Fatalf("client help does not document its exit codes:\n%s", contents)
	}
}

func TestClientCompletionsUseCanonicalFormatFlag(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		t.Run(shell, func(t *testing.T) {
			contents := captureClientVersionOutput(t, func() {
				if code := printClientCompletions(shell, "ipgaze-cli", "en"); code != exitSuccess {
					t.Fatalf("printClientCompletions(%q) exit code = %d", shell, code)
				}
			})
			formatFlag := "--format"
			if shell == "fish" {
				formatFlag = "-l format"
			}
			if !strings.Contains(contents, formatFlag) || !strings.Contains(contents, "port-check") || strings.Contains(contents, "--output") || strings.Contains(contents, "yaml") || strings.Contains(contents, "csv") {
				t.Fatalf("%s completions do not follow the client format contract:\n%s", shell, contents)
			}
		})
	}
}

func TestValidClientColorMode(t *testing.T) {
	for _, value := range []string{"auto", "yes", "no", "on", "off", "true", "false", "enabled", "disabled", "never", "always"} {
		if !validClientColorMode(value) {
			t.Errorf("validClientColorMode(%q) = false", value)
		}
	}
	for _, value := range []string{"", "invalid"} {
		if validClientColorMode(value) {
			t.Errorf("validClientColorMode(%q) = true", value)
		}
	}
}

func TestInvalidOutputEmojiWarningIsLocalized(t *testing.T) {
	for _, locale := range i18n.SupportedLocales {
		message := i18n.Translate(locale, "client.warn_invalid_output_emoji")
		if message == "client.warn_invalid_output_emoji" || strings.TrimSpace(message) == "" {
			t.Errorf("locale %q has no invalid output emoji warning", locale)
		}
	}
}

func TestPrintVersionHeaderUsesRequestedLanguage(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdout
	os.Stdout = write
	printVersionHeader("ipgaze-cli", "fr")
	os.Stdout = previous
	if err := write.Close(); err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(read)
	if err != nil {
		t.Fatal(err)
	}
	if err := read.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(output), i18n.TranslateFormat("fr", "version.built", "build_date", BuildDate)) {
		t.Fatalf("version header did not use French labels: %q", output)
	}
}
