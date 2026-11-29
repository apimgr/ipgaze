package run

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/db"
	"github.com/apimgr/ipgaze/src/paths"
	"github.com/apimgr/ipgaze/src/scheduler"
)

func TestRuntimeLogWriterKeepsNormalActivityOffConsole(t *testing.T) {
	var console bytes.Buffer
	writer := runtimeLogWriter{stderr: &console}
	message := "ipgaze: main.go:1: scheduler: task completed\n"
	if n, err := writer.Write([]byte(message)); err != nil || n != len(message) {
		t.Fatalf("Write() = (%d, %v), want (%d, nil)", n, err, len(message))
	}
	if console.Len() != 0 {
		t.Fatalf("normal scheduler activity reached console: %q", console.String())
	}
	if _, err := writer.Write([]byte("ipgaze: main.go:2: Warning: scheduler task skipped\n")); err != nil {
		t.Fatalf("Write warning: %v", err)
	}
	if !strings.Contains(console.String(), "Warning: scheduler task skipped") {
		t.Fatalf("warning was not surfaced to console: %q", console.String())
	}
}

func TestConfiguredBlocklistSourcesHonorEnabledSettings(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Security.Blocklists.ExtraSources = []config.BlocklistSourceConfig{
		{ID: "enabled_list", Type: "ip", URL: "https://example.com/enabled.txt"},
		{ID: "disabled_list", Type: "domain", URL: "https://example.com/disabled.txt", Enabled: boolPointer(false)},
	}
	sources := configuredBlocklistSources(cfg)
	if len(sources) != 2 || sources[0].Name != "firehol_level1" || sources[1].Name != "enabled_list" {
		t.Fatalf("configured sources = %+v, want built-in and enabled source", sources)
	}
	if got := configuredBlocklistTypes(cfg); len(got) != 2 || got["enabled_list"] != "ip" {
		t.Fatalf("configured source types = %+v, want built-in and enabled source", got)
	}
	cfg.Server.Security.Blocklists.Enabled = false
	if got := configuredBlocklistSources(cfg); len(got) != 0 {
		t.Fatalf("disabled configured sources = %+v, want none", got)
	}
	if got := configuredBlocklistTypes(cfg); len(got) != 0 {
		t.Fatalf("disabled configured source types = %+v, want none", got)
	}
}

func TestCleanupSecurityDataRetentionAndRetiredKeys(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	conn, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if _, err := conn.Exec(`CREATE TABLE security_reports (tracking_id TEXT PRIMARY KEY, id_window INTEGER NOT NULL, closed_at INTEGER)`); err != nil {
		t.Fatal(err)
	}
	for _, report := range []struct {
		id       string
		closedAt any
	}{{"expired", now.Add(-48 * time.Hour).Unix()}, {"recent", now.Add(-12 * time.Hour).Unix()}, {"open", nil}} {
		if _, err := conn.Exec(`INSERT INTO security_reports (tracking_id, id_window, closed_at) VALUES (?, 0, ?)`, report.id, report.closedAt); err != nil {
			t.Fatal(err)
		}
	}

	configDir := t.TempDir()
	securityDir := filepath.Join(configDir, "security")
	archiveDir := filepath.Join(securityDir, "archive")
	if err := os.MkdirAll(archiveDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(securityDir, "pgp.priv.old.asc.enc")
	if err := os.WriteFile(oldPath, []byte("retired"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := now.Add(-31 * 24 * time.Hour)
	if err := os.Chtimes(oldPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	retainedPath := filepath.Join(securityDir, "pgp.priv.old.asc.enc.new")
	if err := os.WriteFile(retainedPath, []byte("recent"), 0o600); err != nil {
		t.Fatal(err)
	}
	expiredArchive := filepath.Join(archiveDir, strings.Repeat("a", 40)+"."+fmt.Sprint(now.Add(-time.Second).Unix())+".priv.asc.enc")
	if err := os.WriteFile(expiredArchive, []byte("expired"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := cleanupSecurityData(context.Background(), conn, configDir, 1, now); err != nil {
		t.Fatal(err)
	}
	rows, err := conn.Query(`SELECT tracking_id FROM security_reports ORDER BY tracking_id`)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := rows.Close(); err != nil {
			t.Errorf("close report rows: %v", err)
		}
	})
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ids, ","); got != "open,recent" {
		t.Fatalf("remaining reports = %q, want open,recent", got)
	}
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatalf("expired retired key stat error = %v, want not-exist", err)
	}
	if _, err := os.Stat(retainedPath); err != nil {
		t.Fatalf("recent key file was removed: %v", err)
	}
	if _, err := os.Stat(expiredArchive); !os.IsNotExist(err) {
		t.Fatalf("expired archived key stat error = %v, want not-exist", err)
	}
}

func boolPointer(value bool) *bool {
	return &value
}

func TestResolvePIDFilePathPrecedence(t *testing.T) {
	t.Setenv("PID_FILE", "/env/ipgaze.pid")
	if got := resolvePIDFilePath("/flag/ipgaze.pid", "/default/ipgaze.pid"); got != "/flag/ipgaze.pid" {
		t.Errorf("flag PID path = %q", got)
	}
	if got := resolvePIDFilePath("", "/default/ipgaze.pid"); got != "/env/ipgaze.pid" {
		t.Errorf("environment PID path = %q", got)
	}
	t.Setenv("PID_FILE", "")
	if got := resolvePIDFilePath("", "/default/ipgaze.pid"); got != "/default/ipgaze.pid" {
		t.Errorf("default PID path = %q", got)
	}
}

func TestParsePortSpec(t *testing.T) {
	tests := []struct {
		input, httpPort, httpsPort string
	}{
		{"", "", ""},
		{"  ", "", ""},
		{"8080", "8080", ""},
		{" 8090 , 8443 ", "8090", "8443"},
		{",8443", "", "8443"},
		{"8090,", "8090", ""},
	}
	for _, test := range tests {
		httpPort, httpsPort := parsePortSpec(test.input)
		if httpPort != test.httpPort || httpsPort != test.httpsPort {
			t.Errorf("parsePortSpec(%q) = (%q, %q), want (%q, %q)", test.input, httpPort, httpsPort, test.httpPort, test.httpsPort)
		}
	}
}

func TestResolveServerPortPrecedence(t *testing.T) {
	t.Setenv("PORT", " 9090 ")
	if got := resolveServerPort(" 8080 ", &config.AppConfig{}); got != "8080" {
		t.Errorf("flag port = %q, want 8080", got)
	}
	if got := resolveServerPort("", &config.AppConfig{Server: config.ServerConfig{Port: " 7000 "}}); got != "9090" {
		t.Errorf("environment port = %q, want 9090", got)
	}
	t.Setenv("PORT", "")
	if got := resolveServerPort("", &config.AppConfig{Server: config.ServerConfig{Port: " 7000 "}}); got != "7000" {
		t.Errorf("persisted port = %q, want 7000", got)
	}
	t.Setenv("PORT", "9090")
	if got := resolveServerPort("", nil); got != "9090" {
		t.Errorf("nil config environment port = %q, want 9090", got)
	}
	t.Setenv("PORT", "")
	if got := resolveServerPort("", nil); got != "" {
		t.Errorf("empty port = %q, want empty", got)
	}
}

func TestApplyModeString(t *testing.T) {
	if err := applyModeString(&config.AppConfig{}, "invalid"); err == nil {
		t.Fatal("invalid mode was accepted")
	}
	production := &config.AppConfig{}
	if err := applyModeString(production, "production"); err != nil {
		t.Fatalf("apply production mode: %v", err)
	}
	if production.Server.Mode != "production" {
		t.Errorf("production mode = %q", production.Server.Mode)
	}

	previous, wasSet := os.LookupEnv("DEBUG")
	if err := os.Unsetenv("DEBUG"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if wasSet {
			_ = os.Setenv("DEBUG", previous)
		} else {
			_ = os.Unsetenv("DEBUG")
		}
	})
	debug := &config.AppConfig{}
	if err := applyModeString(debug, "debug"); err != nil {
		t.Fatalf("apply debug mode: %v", err)
	}
	if debug.Server.Mode != "debug" {
		t.Errorf("debug alias mode = %q, want debug", debug.Server.Mode)
	}
	if os.Getenv("DEBUG") != "true" {
		t.Errorf("DEBUG = %q, want true for debug alias", os.Getenv("DEBUG"))
	}
}

// ---------------------------------------------------------------------------
// parseDurationOrDefault
// ---------------------------------------------------------------------------

func TestParseDurationOrDefault_ValidDuration(t *testing.T) {
	d := parseDurationOrDefault("30s", 10*time.Second)
	if d != 30*time.Second {
		t.Errorf("got %v, want 30s", d)
	}
}

func TestParseDurationOrDefault_EmptyString_ReturnsFallback(t *testing.T) {
	d := parseDurationOrDefault("", 45*time.Second)
	if d != 45*time.Second {
		t.Errorf("got %v, want 45s", d)
	}
}

func TestParseDurationOrDefault_InvalidString_ReturnsFallback(t *testing.T) {
	d := parseDurationOrDefault("notaduration", 15*time.Second)
	if d != 15*time.Second {
		t.Errorf("got %v, want 15s", d)
	}
}

func TestParseDurationOrDefault_ZeroDuration_ReturnsFallback(t *testing.T) {
	d := parseDurationOrDefault("0s", 5*time.Second)
	if d != 5*time.Second {
		t.Errorf("got %v, want 5s (zero duration rejected)", d)
	}
}

func TestParseDurationOrDefault_NegativeDuration_ReturnsFallback(t *testing.T) {
	d := parseDurationOrDefault("-1s", 5*time.Second)
	if d != 5*time.Second {
		t.Errorf("got %v, want 5s (negative duration rejected)", d)
	}
}

func TestParseDurationOrDefault_MinuteDuration(t *testing.T) {
	d := parseDurationOrDefault("2m", time.Minute)
	if d != 2*time.Minute {
		t.Errorf("got %v, want 2m", d)
	}
}

// ---------------------------------------------------------------------------
// getLanguage
// ---------------------------------------------------------------------------

func TestGetLanguage_FlagLangTakesPriority(t *testing.T) {
	t.Setenv("LANG", "fr_FR.UTF-8")
	t.Setenv("LC_ALL", "de_DE.UTF-8")
	got := getLanguage("es")
	if got != "es" {
		t.Errorf("got %q, want es", got)
	}
}

func TestGetLanguage_LCAllOverLANG(t *testing.T) {
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	t.Setenv("LANG", "de_DE.UTF-8")
	got := getLanguage("")
	if got != "zh" {
		t.Errorf("got %q, want zh", got)
	}
}

func TestGetLanguage_LANGWhenNoLCAll(t *testing.T) {
	t.Setenv("LC_ALL", "")
	t.Setenv("LANG", "fr_FR.UTF-8")
	got := getLanguage("")
	if got != "fr" {
		t.Errorf("got %q, want fr", got)
	}
}

func TestGetLanguage_DefaultsToEn(t *testing.T) {
	t.Setenv("LC_ALL", "")
	t.Setenv("LANG", "")
	got := getLanguage("")
	if got != "en" {
		t.Errorf("got %q, want en", got)
	}
}

func TestGetLanguage_UnsupportedFlagLang_FallsBackToEn(t *testing.T) {
	got := getLanguage("xx")
	if got != "en" {
		t.Errorf("got %q, want en for unsupported lang", got)
	}
}

func TestGetLanguage_UnsupportedLCAll_FallsBackToEn(t *testing.T) {
	t.Setenv("LC_ALL", "xx_XX.UTF-8")
	t.Setenv("LANG", "")
	got := getLanguage("")
	if got != "en" {
		t.Errorf("got %q, want en for unsupported LC_ALL", got)
	}
}

// ---------------------------------------------------------------------------
// validateLang
// ---------------------------------------------------------------------------

func TestValidateLang_SupportedLanguages(t *testing.T) {
	for _, lang := range i18n.SupportedLocales {
		got := validateLang(lang)
		if got != lang {
			t.Errorf("validateLang(%q) = %q, want %q", lang, got, lang)
		}
	}
}

func TestValidateLang_Uppercase_Normalised(t *testing.T) {
	got := validateLang("EN")
	if got != "en" {
		t.Errorf("validateLang(EN) = %q, want en", got)
	}
}

func TestValidateLang_UnsupportedReturnsEn(t *testing.T) {
	got := validateLang("klingon")
	if got != "en" {
		t.Errorf("validateLang(klingon) = %q, want en", got)
	}
}

func TestValidateLang_WhitespaceTrimmed(t *testing.T) {
	got := validateLang("  fr  ")
	if got != "fr" {
		t.Errorf("validateLang('  fr  ') = %q, want fr", got)
	}
}

// ---------------------------------------------------------------------------
// scheduleFor
// ---------------------------------------------------------------------------

func TestScheduleFor_EmptyOverride_ReturnsDefault(t *testing.T) {
	cfg := config.TaskScheduleConfig{}
	got := scheduleFor("0 3 * * *", cfg)
	if got != "0 3 * * *" {
		t.Errorf("got %q, want %q", got, "0 3 * * *")
	}
}

func TestScheduleFor_NonEmptyOverride_ReturnsOverride(t *testing.T) {
	cfg := config.TaskScheduleConfig{Schedule: "@hourly"}
	got := scheduleFor("0 3 * * *", cfg)
	if got != "@hourly" {
		t.Errorf("got %q, want @hourly", got)
	}
}

// ---------------------------------------------------------------------------
// enabledFor
// ---------------------------------------------------------------------------

func TestEnabledFor_NilPointer_ReturnsDefault(t *testing.T) {
	cfg := config.TaskScheduleConfig{}
	if got := enabledFor(true, cfg); !got {
		t.Error("enabledFor(true, nil) = false, want true")
	}
	if got := enabledFor(false, cfg); got {
		t.Error("enabledFor(false, nil) = true, want false")
	}
}

func TestEnabledFor_Pointer_ReturnsPointerValue(t *testing.T) {
	tr := true
	fa := false
	cfgTrue := config.TaskScheduleConfig{Enabled: &tr}
	cfgFalse := config.TaskScheduleConfig{Enabled: &fa}

	if got := enabledFor(false, cfgTrue); !got {
		t.Error("enabledFor(false, &true) = false, want true")
	}
	if got := enabledFor(true, cfgFalse); got {
		t.Error("enabledFor(true, &false) = true, want false")
	}
}

// ---------------------------------------------------------------------------
// randomPort
// ---------------------------------------------------------------------------

func TestRandomPort_InRange(t *testing.T) {
	maxSeen := 0
	for i := 0; i < 2000; i++ {
		port := randomPort()
		if len(port) == 0 {
			t.Fatal("randomPort() returned empty string")
		}
		n := 0
		for _, c := range port {
			if c < '0' || c > '9' {
				t.Fatalf("randomPort() = %q is not numeric", port)
			}
			n = n*10 + int(c-'0')
		}
		if n < 64000 || n > 64999 {
			t.Errorf("randomPort() = %d, want 64000-64999", n)
		}
		if n > maxSeen {
			maxSeen = n
		}
	}
	// guard against the single-byte truncation bug that capped the range at
	// 64255: over 2000 draws the upper sub-range must be reachable
	if maxSeen <= 64255 {
		t.Errorf("randomPort() never exceeded 64255 over 2000 draws (max=%d); upper range unreachable", maxSeen)
	}
}

// ---------------------------------------------------------------------------
// writePIDFile / removePIDFile
// ---------------------------------------------------------------------------

func TestWritePIDFile_CreatesFileWithPID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.pid")
	writePIDFile(path)
	if paths.IsRunningInContainer() {
		// AI.md PART 8 "PID File Handling": containers get no PID file.
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("expected no PID file in container, got err=%v", err)
		}
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	content := strings.TrimSpace(string(data))
	if content == "" {
		t.Error("PID file is empty")
	}
	for _, c := range content {
		if c < '0' || c > '9' {
			t.Errorf("PID file contains non-numeric char %q: %q", c, content)
		}
	}
}

func TestWritePIDFile_CreatesParentDir(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "deep", "test.pid")
	writePIDFile(path)
	if paths.IsRunningInContainer() {
		// AI.md PART 8 "PID File Handling": containers get no PID file.
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("expected no PID file in container, got err=%v", err)
		}
		return
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("PID file not created at nested path: %v", err)
	}
}

func TestRemovePIDFile_RemovesExistingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.pid")
	// Write current PID so paths.RemovePIDFile agrees to remove it (ownership check).
	if err := os.WriteFile(path, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	removePIDFile(path)
	if paths.IsRunningInContainer() {
		// AI.md PART 8 "PID File Handling": containers skip PID file
		// checking/removal entirely, so the file we planted stays put.
		if _, err := os.Stat(path); err != nil {
			t.Errorf("expected planted PID file to remain untouched in container: %v", err)
		}
		return
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("PID file still exists after removePIDFile()")
	}
}

func TestRemovePIDFile_NonExistentFile_NoError(t *testing.T) {
	removePIDFile("/tmp/apimgr-nonexistent-pid-file-xyz.pid")
}

// ---------------------------------------------------------------------------
// checkStalePID
// ---------------------------------------------------------------------------

func TestCheckStalePID_NoFile_NoOp(t *testing.T) {
	checkStalePID("/tmp/apimgr-nosuchpidfile-xyz.pid")
}

func TestCheckStalePID_InvalidPIDContent_RemovesFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.pid")
	if err := os.WriteFile(path, []byte("not-a-pid\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	checkStalePID(path)
	if paths.IsRunningInContainer() {
		// AI.md PART 8 "PID File Handling": containers skip PID file
		// checking entirely, so the planted file stays put.
		if _, err := os.Stat(path); err != nil {
			t.Errorf("expected planted PID file to remain untouched in container: %v", err)
		}
		return
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("PID file with invalid content should be removed")
	}
}

func TestCheckStalePID_DeadPID_RemovesFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dead.pid")
	// PID 999999 is very unlikely to exist on any system
	if err := os.WriteFile(path, []byte("999999\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	checkStalePID(path)
	if paths.IsRunningInContainer() {
		// AI.md PART 8 "PID File Handling": containers skip PID file
		// checking entirely, so the planted file stays put.
		if _, err := os.Stat(path); err != nil {
			t.Errorf("expected planted PID file to remain untouched in container: %v", err)
		}
		return
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("PID file pointing to dead process should be removed")
	}
}

func TestCheckStalePID_CurrentProcess_DifferentProgram(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "other.pid")
	pid := os.Getpid()
	if err := os.WriteFile(path, []byte(fmt.Sprintf("%d\n", pid)), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	// The test binary is not named "ipgaze", so checkStalePID should remove the file.
	checkStalePID(path)
	// After the call the file is either removed (different program) or it still exists
	// if the current process happens to be ipgaze (won't happen in tests).
	// We only care that the function doesn't panic.
}

// ---------------------------------------------------------------------------
// printHelp
// ---------------------------------------------------------------------------

func captureStdout(fn func()) string {
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	fn()
	_ = w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	io.Copy(&buf, r) //nolint:errcheck
	return buf.String()
}

func TestPrintHelp_ContainsUsage(t *testing.T) {
	out := captureStdout(func() { printHelp("testbinary") })
	if !strings.Contains(out, "testbinary") {
		t.Errorf("printHelp() output missing binary name, got:\n%s", out)
	}
	if !strings.Contains(out, "Usage") {
		t.Errorf("printHelp() output missing Usage section, got:\n%s", out)
	}
}

func TestPrintHelp_ContainsFlags(t *testing.T) {
	out := captureStdout(func() { printHelp("ipgaze") })
	flags := []string{"--port", "--address", "--config", "--debug", "--service", "--version", "--shell --help", "--service --help", "--maintenance --help", "--update --help"}
	for _, f := range flags {
		if !strings.Contains(out, f) {
			t.Errorf("printHelp() missing flag %q", f)
		}
	}
	locales := i18n.DefaultLocales()
	wantLanguages := fmt.Sprintf("supported (%d): %s", len(locales), strings.Join(locales, ", "))
	if !strings.Contains(out, wantLanguages) {
		t.Errorf("printHelp() missing registry locale list %q", wantLanguages)
	}
}

// ---------------------------------------------------------------------------
// printShellCompletions
// ---------------------------------------------------------------------------

func TestPrintShellCompletions_Bash(t *testing.T) {
	out := captureStdout(func() { _ = printShellCompletions("testbin", "bash", "en") })
	if !strings.Contains(out, "testbin") {
		t.Errorf("bash completions missing binary name, got:\n%s", out)
	}
	if !strings.Contains(out, "complete") {
		t.Errorf("bash completions missing 'complete' keyword, got:\n%s", out)
	}
}

func TestPrintShellCompletions_Zsh(t *testing.T) {
	out := captureStdout(func() { _ = printShellCompletions("testbin", "zsh", "en") })
	if !strings.Contains(out, "testbin") {
		t.Errorf("zsh completions missing binary name, got:\n%s", out)
	}
	if !strings.Contains(out, "_arguments") {
		t.Errorf("zsh completions missing '_arguments', got:\n%s", out)
	}
}

func TestPrintShellCompletions_Fish(t *testing.T) {
	out := captureStdout(func() { _ = printShellCompletions("testbin", "fish", "en") })
	if !strings.Contains(out, "testbin") {
		t.Errorf("fish completions missing binary name, got:\n%s", out)
	}
	if !strings.Contains(out, "complete") {
		t.Errorf("fish completions missing 'complete' keyword, got:\n%s", out)
	}
}

func TestPrintShellCompletionsRejectsPOSIXShells(t *testing.T) {
	for _, shell := range []string{"sh", "dash", "ksh"} {
		err := printShellCompletions("testbin", shell, "en")
		if err == nil || ExitCode(err, 0) != 2 {
			t.Errorf("printShellCompletions(%q) error = %v, want exit code 2", shell, err)
		}
		if err != nil && !strings.Contains(err.Error(), "no programmable completion") {
			t.Errorf("printShellCompletions(%q) error = %q, want translated reason", shell, err)
		}
	}
}

// ---------------------------------------------------------------------------
// printShellInit
// ---------------------------------------------------------------------------

func TestPrintShellInit_Bash(t *testing.T) {
	var printErr error
	out := captureStdout(func() { printErr = printShellInit("mybin", "bash") })
	if printErr != nil {
		t.Fatalf("printShellInit(bash): %v", printErr)
	}
	if !strings.Contains(out, "mybin") {
		t.Errorf("bash init missing binary name, got:\n%s", out)
	}
}

func TestPrintShellInit_Zsh(t *testing.T) {
	var printErr error
	out := captureStdout(func() { printErr = printShellInit("mybin", "zsh") })
	if printErr != nil {
		t.Fatalf("printShellInit(zsh): %v", printErr)
	}
	if !strings.Contains(out, "mybin") {
		t.Errorf("zsh init missing binary name, got:\n%s", out)
	}
}

func TestPrintShellInit_Fish(t *testing.T) {
	var printErr error
	out := captureStdout(func() { printErr = printShellInit("mybin", "fish") })
	if printErr != nil {
		t.Fatalf("printShellInit(fish): %v", printErr)
	}
	if !strings.Contains(out, "mybin") {
		t.Errorf("fish init missing binary name, got:\n%s", out)
	}
}

func TestPrintShellInitDoesNothingForPOSIXShells(t *testing.T) {
	for _, shell := range []string{"sh", "dash", "ksh"} {
		out := captureStdout(func() {
			if err := printShellInit("testbin", shell); err != nil {
				t.Fatalf("printShellInit(%q): %v", shell, err)
			}
		})
		if !strings.Contains(out, "has no programmable completion, nothing to load") {
			t.Errorf("printShellInit(%q) = %q, want harmless comment", shell, out)
		}
	}
}

// ---------------------------------------------------------------------------
// handleI2PCommand
// ---------------------------------------------------------------------------

func TestHandleI2PCommand_NoArgsShowsUsage(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.AppConfig{}
	out := captureStdout(func() { handleI2PCommand(nil, dir, dir, dir, cfg) })
	if !strings.Contains(out, "Usage: ipgaze i2p") {
		t.Errorf("handleI2PCommand(nil) output missing usage, got:\n%s", out)
	}
}

func TestHandleI2PCommand_HelpFlagShowsUsage(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.AppConfig{}
	out := captureStdout(func() { handleI2PCommand([]string{"--help"}, dir, dir, dir, cfg) })
	if !strings.Contains(out, "Subcommands:") {
		t.Errorf("handleI2PCommand([--help]) output missing subcommands, got:\n%s", out)
	}
}

func TestHandleI2PCommand_StatusDisabled(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.AppConfig{}
	cfg.Server.I2P.Enabled = false
	out := captureStdout(func() { handleI2PCommand([]string{"status"}, dir, dir, dir, cfg) })
	if !strings.Contains(out, "I2P Eepsite: Disabled") {
		t.Errorf("handleI2PCommand([status]) with I2P disabled, got:\n%s", out)
	}
}

func TestHandleI2PCommand_StatusEnabledNoProvider(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.AppConfig{}
	cfg.Server.I2P.Enabled = true
	cfg.Server.I2P.Binary = "/nonexistent/i2pd"
	cfg.Server.I2P.SAMAddress = "127.0.0.1:1"
	out := captureStdout(func() { handleI2PCommand([]string{"status"}, dir, dir, dir, cfg) })
	if !strings.Contains(out, "No Provider") {
		t.Errorf("handleI2PCommand([status]) with no provider, got:\n%s", out)
	}
}

func TestBannerDisplayHost(t *testing.T) {
	tests := []struct {
		name           string
		configuredFQDN string
		bindAddress    string
		want           string
	}{
		{name: "configured hostname", configuredFQDN: " example.test ", bindAddress: "0.0.0.0", want: "example.test"},
		{name: "specific bind address", bindAddress: "192.0.2.10", want: "192.0.2.10"},
		{name: "IPv6 address is bracketed", configuredFQDN: "2001:db8::10", want: "[2001:db8::10]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := bannerDisplayHost(tt.configuredFQDN, tt.bindAddress); got != tt.want {
				t.Errorf("bannerDisplayHost(%q, %q) = %q, want %q", tt.configuredFQDN, tt.bindAddress, got, tt.want)
			}
		})
	}
}

func TestBannerPortSuffix(t *testing.T) {
	tests := []struct {
		proto string
		port  string
		want  string
	}{
		{proto: "http", port: "", want: ""},
		{proto: "http", port: "80", want: ""},
		{proto: "https", port: "443", want: ""},
		{proto: "https", port: "8443", want: ":8443"},
	}
	for _, tt := range tests {
		if got := bannerPortSuffix(tt.proto, tt.port); got != tt.want {
			t.Errorf("bannerPortSuffix(%q, %q) = %q, want %q", tt.proto, tt.port, got, tt.want)
		}
	}
}

func TestApplyI2PEnablementPrecedence(t *testing.T) {
	tests := []struct {
		name       string
		configured bool
		flagValue  bool
		flagSet    bool
		envValue   string
		want       bool
		wantErr    bool
	}{
		{name: "config fallback", configured: true, want: true},
		{name: "environment enables", envValue: "yes", want: true},
		{name: "environment disables", configured: true, envValue: "false", want: false},
		{name: "flag enables over environment", flagValue: true, flagSet: true, envValue: "false", want: true},
		{name: "flag disables over environment", configured: true, flagSet: true, envValue: "true", want: false},
		{name: "invalid environment preserves config", configured: true, envValue: "sometimes", want: true, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.Server.I2P.Enabled = tt.configured
			err := applyI2PEnablement(cfg, tt.flagValue, tt.flagSet, tt.envValue)
			if (err != nil) != tt.wantErr {
				t.Fatalf("applyI2PEnablement() error = %v, wantErr %v", err, tt.wantErr)
			}
			if got := cfg.Server.I2P.Enabled; got != tt.want {
				t.Errorf("I2P enabled = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSchedulerConfigFromConfig(t *testing.T) {
	cfg := config.ScheduleConfig{Timezone: "Asia/Tokyo", CatchUpWindow: "45m"}
	got := schedulerConfigFromConfig(cfg)
	if got.Timezone != cfg.Timezone || got.CatchUpWindow != 45*time.Minute {
		t.Fatalf("scheduler config = (%q, %s), want (%q, 45m)", got.Timezone, got.CatchUpWindow, cfg.Timezone)
	}

	cfg.CatchUpWindow = "invalid"
	got = schedulerConfigFromConfig(cfg)
	if got.CatchUpWindow != scheduler.DefaultConfig().CatchUpWindow {
		t.Fatalf("invalid catch-up window = %s, want default %s", got.CatchUpWindow, scheduler.DefaultConfig().CatchUpWindow)
	}
}
