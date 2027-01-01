package run

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/db"
	appmode "github.com/apimgr/ipgaze/src/mode"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/apimgr/ipgaze/src/paths"
	"github.com/apimgr/ipgaze/src/scheduler"
	"github.com/apimgr/ipgaze/src/svcmgr"
	"github.com/apimgr/ipgaze/src/updater"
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
	if _, err := writer.Write([]byte("ipgaze: main.go:2: WARN scheduler task failed: expected error\n")); err != nil {
		t.Fatalf("Write warning: %v", err)
	}
	if console.Len() != 0 {
		t.Fatalf("scheduler warning reached console: %q", console.String())
	}
	if _, err := writer.Write([]byte("ipgaze: main.go:3: Warning: unrelated configuration value ignored\n")); err != nil {
		t.Fatalf("Write non-scheduler warning: %v", err)
	}
	if !strings.Contains(console.String(), "Warning: unrelated configuration value ignored") {
		t.Fatalf("non-scheduler warning was not surfaced to console: %q", console.String())
	}
}

type fakeSchedulerOverlayHealthManager struct {
	checkErr     error
	requestCount int
}

func (m *fakeSchedulerOverlayHealthManager) HealthCheckContext(context.Context) error {
	return m.checkErr
}

func (m *fakeSchedulerOverlayHealthManager) RequestRestartContext(context.Context, error) {
	m.requestCount++
}

func TestRunSchedulerOverlayHealthRequestsRestartWithoutWaiting(t *testing.T) {
	wantErr := errors.New("overlay is unhealthy")
	manager := &fakeSchedulerOverlayHealthManager{checkErr: wantErr}
	started := time.Now()
	if got := runSchedulerOverlayHealth(context.Background(), manager); !errors.Is(got, wantErr) {
		t.Fatalf("runSchedulerOverlayHealth() error = %v, want %v", got, wantErr)
	}
	if manager.requestCount != 1 {
		t.Fatalf("restart requests = %d, want 1", manager.requestCount)
	}
	if elapsed := time.Since(started); elapsed >= time.Second {
		t.Fatalf("health task waited %s for restart request", elapsed)
	}
}

func TestRuntimeLogMessageLevelHonorsExplicitSchedulerSeverity(t *testing.T) {
	for _, test := range []struct {
		message string
		want    string
	}{
		{"ipgaze: scheduler.go:1: WARN scheduler task failed: temporary error", "WARN"},
		{"ipgaze: scheduler.go:2: ERROR scheduler task failed: retries exhausted", "ERROR"},
	} {
		if got := runtimeLogMessageLevel(test.message); got != test.want {
			t.Errorf("runtimeLogMessageLevel(%q) = %q, want %q", test.message, got, test.want)
		}
	}
}

func TestMaintenanceUsageErrorOutputIncludesHint(t *testing.T) {
	got := maintenanceUsageErrorOutput("en", "ipgaze", "Usage: ipgaze command\nMore details")
	want := "Usage: ipgaze command\nRun ipgaze --help for usage."
	if got != want {
		t.Fatalf("maintenanceUsageErrorOutput() = %q, want %q", got, want)
	}
}

func TestMaintenanceUsageErrorOutputIncludesHintAndOnlyFirstUsageLine(t *testing.T) {
	got := maintenanceUsageErrorOutput("en", "ipgaze", "Usage: ipgaze command\nMore details", "Available: one, two")
	want := "Usage: ipgaze command\nAvailable: one, two\nRun ipgaze --help for usage."
	if got != want {
		t.Fatalf("maintenanceUsageErrorOutput() = %q, want %q", got, want)
	}
}

func TestPersistUpdateBranchReturnsWriteFailureWithoutChangingConfig(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("update:\n  branch: stable\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfigFromFile(configPath)
	if err != nil {
		t.Fatalf("LoadConfigFromFile(): %v", err)
	}
	if err := os.Chmod(configPath, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := persistUpdateBranch(filepath.Dir(configPath), cfg, "beta"); err == nil {
		t.Fatal("persistUpdateBranch() succeeded for a read-only config")
	}
	if cfg.Update.Branch != "stable" {
		t.Fatalf("in-memory branch = %q after failed write, want stable", cfg.Update.Branch)
	}
}

func TestCheckSchedulerSelfHealthUsesBasePathAndVersionedHealthRoute(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mounted/api/v2/server/healthz" {
			t.Errorf("health path = %q, want /mounted/api/v2/server/healthz", r.URL.Path)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	if err := checkSchedulerSelfHealth(context.Background(), server.Listener, false, "/mounted/", "v2"); err != nil {
		t.Fatalf("maintenance health response should succeed: %v", err)
	}
}

func TestCheckSchedulerSelfHealthDoesNotRetryFailedResponse(t *testing.T) {
	requests := make(chan struct{}, 3)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- struct{}{}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	if err := checkSchedulerSelfHealth(context.Background(), server.Listener, false, "", "v1"); err == nil {
		t.Fatal("HTTP 500 health response succeeded")
	}
	if got := len(requests); got != 1 {
		t.Fatalf("health check requests = %d, want exactly one GET", got)
	}
}

func TestCheckSchedulerSelfHealthHonorsCanceledContext(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := checkSchedulerSelfHealth(ctx, listener, false, "", "v1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("checkSchedulerSelfHealth() error = %v, want context.Canceled", err)
	}
}

func TestUpdateRollbackEmailVarsUseTemplateVariablesAndIncludeBothVersions(t *testing.T) {
	vars := updateRollbackEmailVars(&updater.UpdateRollback{
		PreviousVersion:  "1.2.3",
		AttemptedVersion: "1.2.4",
		FailureStage:     "rollback",
		Reason:           "restore_failed",
	})
	if vars["version"] != "1.2.4" || vars["stage"] != "replace" {
		t.Fatalf("update_failed template variables = %#v, want attempted version and replace stage", vars)
	}
	if vars["reason"] != "previous_version=1.2.3; failure_stage=rollback; reason=restore_failed" {
		t.Fatalf("update_failed reason = %q, want both versions and failure details", vars["reason"])
	}
	if len(vars) != 3 {
		t.Fatalf("update_failed variables = %#v, want only the documented template variables", vars)
	}
}

func TestDatabaseRecoveredEmailVarsUseDocumentedFields(t *testing.T) {
	since := time.Date(2026, 12, 3, 11, 0, 0, 0, time.UTC)
	recoveredAt := since.Add(90 * time.Second)
	vars := databaseRecoveredEmailVars(since, recoveredAt, 3, 2)
	want := map[string]string{
		"since":     "2026-12-03T11:00:00Z",
		"duration":  "1m30s",
		"replayed":  "3",
		"conflicts": "2",
	}
	if !reflect.DeepEqual(vars, want) {
		t.Fatalf("database recovery email variables = %#v, want %#v", vars, want)
	}
}

func TestUpdateFailureEmailVarsUseDocumentedStagesAndSanitizeReasons(t *testing.T) {
	tests := []struct {
		name        string
		version     string
		failure     error
		wantVersion string
		wantStage   string
		wantReason  string
	}{
		{
			name:        "checksum failure",
			version:     "1.2.4",
			failure:     fmt.Errorf("checksum mismatch: private details"),
			wantVersion: "1.2.4",
			wantStage:   "checksum",
			wantReason:  "release checksum verification failed",
		},
		{
			name:        "download failure",
			version:     "1.2.4",
			failure:     fmt.Errorf("download failed: https://example.invalid/update?token=secret"),
			wantVersion: "1.2.4",
			wantStage:   "checksum",
			wantReason:  "release binary download or checksum retrieval failed",
		},
		{
			name:        "replacement failure",
			failure:     fmt.Errorf("replace /tmp/private/update failed"),
			wantVersion: "unknown",
			wantStage:   "replace",
			wantReason:  "staged update could not be installed",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			vars := updateFailureEmailVars(test.version, test.failure)
			if vars["version"] != test.wantVersion || vars["stage"] != test.wantStage || vars["reason"] != test.wantReason {
				t.Fatalf("update_failed variables = %#v; want version=%q stage=%q reason=%q", vars, test.wantVersion, test.wantStage, test.wantReason)
			}
			if len(vars) != 3 {
				t.Fatalf("update_failed variables = %#v, want only the documented template variables", vars)
			}
		})
	}
}

func TestConfiguredBlocklistSourcesHonorEnabledSettings(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Security.Blocklists.ExtraSources = []config.BlocklistSourceConfig{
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
	formats := configuredBlocklistFormats(cfg)
	if len(formats) != 2 || formats["firehol_level1"] != "plain" || formats["enabled_list"] != "auto" {
		t.Fatalf("configured source formats = %+v, want built-in plain and enabled auto source", formats)
	}
	cfg.Security.Blocklists.Enabled = false
	if got := configuredBlocklistSources(cfg); len(got) != 0 {
		t.Fatalf("disabled configured sources = %+v, want none", got)
	}
	if got := configuredBlocklistTypes(cfg); len(got) != 0 {
		t.Fatalf("disabled configured source types = %+v, want none", got)
	}
	if got := configuredBlocklistFormats(cfg); len(got) != 0 {
		t.Fatalf("disabled configured source formats = %+v, want none", got)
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
	if _, err := conn.Exec(`CREATE TABLE security_reports (tracking_id TEXT PRIMARY KEY, id_window INTEGER NOT NULL, closed_at TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`CREATE TABLE audit_log (timestamp INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for _, report := range []struct {
		id       string
		closedAt any
	}{{"expired", now.Add(-48 * time.Hour)}, {"recent", now.Add(-12 * time.Hour)}, {"open", nil}} {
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

	if err := cleanupSecurityData(context.Background(), conn, configDir, 1, config.DefaultConfig(), now); err != nil {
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

func TestShouldUsePIDFile(t *testing.T) {
	disabled := config.DefaultConfig()
	disabled.Server.PIDFile = false
	tests := []struct {
		name        string
		cfg         *config.AppConfig
		goos        string
		inContainer bool
		want        bool
	}{
		{name: "enabled on Unix host", cfg: config.DefaultConfig(), goos: "linux", want: true},
		{name: "disabled by config", cfg: disabled, goos: "linux"},
		{name: "ignored on Windows", cfg: config.DefaultConfig(), goos: "windows"},
		{name: "ignored in container", cfg: config.DefaultConfig(), goos: "linux", inContainer: true},
		{name: "missing config", goos: "linux"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := shouldUsePIDFile(tt.cfg, tt.goos, tt.inContainer); got != tt.want {
				t.Errorf("shouldUsePIDFile() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestCheckStartupPIDFileHonorsPlatformAndSetting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing.pid")
	if err := os.WriteFile(path, []byte("invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name        string
		enabled     bool
		goos        string
		inContainer bool
	}{
		{name: "disabled", goos: "linux"},
		{name: "windows", enabled: true, goos: "windows"},
		{name: "container", enabled: true, goos: "linux", inContainer: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := checkStartupPIDFile(path, tt.enabled, tt.goos, tt.inContainer); err != nil {
				t.Fatalf("checkStartupPIDFile() error = %v", err)
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("PID file should be untouched when handling is skipped: %v", err)
			}
		})
	}
}

func TestCheckStartupPIDFileRejectsCurrentProcess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows startup is supervised by SCM and does not use PID files")
	}
	path := filepath.Join(t.TempDir(), "running.pid")
	if err := os.WriteFile(path, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	err := checkStartupPIDFile(path, true, runtime.GOOS, false)
	if !errors.Is(err, paths.ErrPIDFileAlreadyRunning) {
		t.Fatalf("checkStartupPIDFile() error = %v, want ErrPIDFileAlreadyRunning", err)
	}
}

func TestCheckEarlyPIDFileUsesMergedDropIns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows startup is supervised by SCM and does not use PID files")
	}
	root := t.TempDir()
	configPath := filepath.Join(root, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  pid_file: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropinDir := filepath.Join(root, "server.d")
	if err := os.Mkdir(dropinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropinDir, "10-disable.yml"), []byte("server:\n  pid_file: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(root, "ipgaze.pid")
	if err := os.WriteFile(pidPath, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkEarlyPIDFile(configPath, pidPath, true, runtime.GOOS, false); err != nil {
		t.Fatalf("checkEarlyPIDFile() error = %v, want drop-in to disable the PID check", err)
	}
	if _, err := os.Stat(pidPath); err != nil {
		t.Fatalf("drop-in-disabled PID file should remain untouched: %v", err)
	}
}

func TestCheckEarlyPIDFileRejectsRunningInstanceBeforeFullLoad(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows startup is supervised by SCM and does not use PID files")
	}
	root := t.TempDir()
	configPath := filepath.Join(root, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  pid_file: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(root, "ipgaze.pid")
	if err := os.WriteFile(pidPath, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	err := checkEarlyPIDFile(configPath, pidPath, true, runtime.GOOS, false)
	if !errors.Is(err, paths.ErrPIDFileAlreadyRunning) {
		t.Fatalf("checkEarlyPIDFile() error = %v, want ErrPIDFileAlreadyRunning", err)
	}
}

func TestResolveTorDirectoryPathsUsesResolvedNestedTargets(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	configTarget := filepath.Join(root, "external", "tor-config")
	dataTarget := filepath.Join(root, "external", "tor-data")
	configLink := filepath.Join(configDir, "tor")
	dataLink := filepath.Join(dataDir, "tor")
	if err := os.Symlink(configTarget, configLink); err != nil {
		t.Skipf("create Tor config link: %v", err)
	}
	if err := os.Symlink(dataTarget, dataLink); err != nil {
		t.Skipf("create Tor data link: %v", err)
	}
	got, err := resolveTorDirectoryPaths(configDir, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if got.config != configTarget || got.data != dataTarget || got.site != filepath.Join(dataTarget, "site") || got.vanity != filepath.Join(dataTarget, "vanity") {
		t.Fatalf("resolved Tor directories = %+v", got)
	}
	for _, link := range []string{configLink, dataLink} {
		info, err := os.Lstat(link)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("Tor app path %s was replaced", link)
		}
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

func TestRejectUnexpectedServerArgs(t *testing.T) {
	if err := rejectUnexpectedServerArgs(nil, false); err != nil {
		t.Fatalf("empty args: %v", err)
	}
	if err := rejectUnexpectedServerArgs([]string{"run"}, true); err != nil {
		t.Fatalf("scheduler run args: %v", err)
	}
	err := rejectUnexpectedServerArgs([]string{"unknown", "extra"}, false)
	if ResolveExitCode(err, 1) != exUsage || !strings.Contains(err.Error(), `"unknown"`) {
		t.Fatalf("unexpected args error = %v, want usage error naming first argument", err)
	}
}

func TestStatusProbeUsesTLSOnlyForSingleHTTPSListener(t *testing.T) {
	tests := []struct {
		name                string
		httpPort, httpsPort string
		sslEnabled, wantTLS bool
	}{
		{name: "443 is HTTPS only", httpPort: "443", wantTLS: true},
		{name: "configured SSL is HTTPS only", httpPort: "8443", sslEnabled: true, wantTLS: true},
		{name: "dual listener probes HTTP", httpPort: "8080", httpsPort: "8443", sslEnabled: true},
		{name: "plain HTTP listener", httpPort: "8080"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := statusProbeUsesTLS(test.httpPort, test.httpsPort, test.sslEnabled); got != test.wantTLS {
				t.Errorf("statusProbeUsesTLS() = %t, want %t", got, test.wantTLS)
			}
		})
	}
}

func TestResolveListenerAddresses(t *testing.T) {
	tests := []struct {
		name, address, portSpec, wantHTTP, wantHTTPS string
		configuredSSL                                config.SSLMode
		autoTLS                                      bool
		wantSSLEnabled                               bool
	}{
		{name: "single HTTP", address: "127.0.0.1", portSpec: "8080", wantHTTP: "127.0.0.1:8080"},
		{name: "single port 443 is HTTPS only", address: "127.0.0.1", portSpec: "443", wantHTTPS: "127.0.0.1:443", wantSSLEnabled: true},
		{name: "configured SSL uses selected port", address: "127.0.0.1", portSpec: "8080", wantHTTPS: "127.0.0.1:8080", configuredSSL: config.SSLModeTrue, wantSSLEnabled: true},
		{name: "auto without certificate uses HTTP", address: "127.0.0.1", portSpec: "8080", configuredSSL: config.SSLModeAuto, wantHTTP: "127.0.0.1:8080"},
		{name: "auto with certificate uses HTTPS", address: "127.0.0.1", portSpec: "8080", configuredSSL: config.SSLModeAuto, autoTLS: true, wantHTTPS: "127.0.0.1:8080", wantSSLEnabled: true},
		{name: "dual ports", address: "127.0.0.1", portSpec: "8080,8443", wantHTTP: "127.0.0.1:8080", wantHTTPS: "127.0.0.1:8443", wantSSLEnabled: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gotHTTP, gotHTTPS, gotSSLEnabled := resolveListenerAddresses(test.address, test.portSpec, test.configuredSSL, test.autoTLS)
			if gotHTTP != test.wantHTTP || gotHTTPS != test.wantHTTPS || gotSSLEnabled != test.wantSSLEnabled {
				t.Errorf("resolveListenerAddresses() = (%q, %q, %t), want (%q, %q, %t)", gotHTTP, gotHTTPS, gotSSLEnabled, test.wantHTTP, test.wantHTTPS, test.wantSSLEnabled)
			}
		})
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

func TestDefaultServerPortForApplicationContainer(t *testing.T) {
	if got := defaultServerPort(true); got != "80" {
		t.Fatalf("defaultServerPort(true) = %q, want 80", got)
	}
	if got := defaultServerPortForMode(true, true); got != "80" {
		t.Fatalf("system container default port = %q, want 80", got)
	}
	userPort, err := strconv.Atoi(defaultServerPortForMode(true, false))
	if err != nil || userPort < 64000 || userPort > 64999 {
		t.Fatalf("user container default port = %d, %v; want 64000-64999", userPort, err)
	}
}

func TestEffectiveSystemModeSurvivesPrivilegeDrop(t *testing.T) {
	if !effectiveSystemMode(true, false) {
		t.Fatal("effectiveSystemMode() = false after an elevated start and privilege drop, want true")
	}
	if effectiveSystemMode(false, false) {
		t.Fatal("effectiveSystemMode() = true for a user-mode start, want false")
	}
}

func TestValidateUnprivilegedPortSelection(t *testing.T) {
	tests := []struct {
		name       string
		port       string
		goos       string
		systemMode bool
		wantErr    bool
	}{
		{name: "user low port rejected", port: "80", goos: "linux", wantErr: true},
		{name: "user dual port rejected", port: "8080,443", goos: "linux", wantErr: true},
		{name: "user high port accepted", port: "8080", goos: "linux"},
		{name: "system low port accepted", port: "80", goos: "linux", systemMode: true},
		{name: "windows low port accepted", port: "80", goos: "windows"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateUnprivilegedPortSelection(test.port, test.goos, test.systemMode)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateUnprivilegedPortSelection() error = %v, wantErr %t", err, test.wantErr)
			}
		})
	}
}

func TestShouldDaemonizeManualStart(t *testing.T) {
	tests := []struct {
		name           string
		inContainer    bool
		managedService bool
		flag           bool
		configured     bool
		want           bool
	}{
		{name: "explicit manual flag", flag: true, want: true},
		{name: "manual config", configured: true, want: true},
		{name: "container ignores explicit flag", inContainer: true, flag: true},
		{name: "service ignores explicit flag", managedService: true, flag: true},
		{name: "container ignores config", inContainer: true, configured: true},
		{name: "service ignores config", managedService: true, configured: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := shouldDaemonizeManualStart(test.inContainer, test.managedService, test.flag, test.configured)
			if got != test.want {
				t.Errorf("shouldDaemonizeManualStart() = %t, want %t", got, test.want)
			}
		})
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
	if appmode.GetCurrentAppMode() != appmode.AppModeDebug || !appmode.IsDebugEnabled() {
		t.Fatalf("debug alias mode state = %q/%t, want debug/true", appmode.GetCurrentAppMode(), appmode.IsDebugEnabled())
	}
	if os.Getenv("DEBUG") != "true" {
		t.Errorf("DEBUG = %q, want true for debug alias", os.Getenv("DEBUG"))
	}
	t.Setenv("DEBUG", "")
	if err := applyModeString(debug, "debug"); err != nil {
		t.Fatalf("apply debug mode with empty DEBUG: %v", err)
	}
	if os.Getenv("DEBUG") != "true" {
		t.Errorf("empty DEBUG = %q, want true for debug alias", os.Getenv("DEBUG"))
	}
	t.Setenv("DEBUG", "false")
	if err := applyModeString(debug, "debug"); err != nil {
		t.Fatalf("apply debug mode with explicit DEBUG=false: %v", err)
	}
	if os.Getenv("DEBUG") != "false" {
		t.Errorf("explicit DEBUG = %q, want false for debug alias", os.Getenv("DEBUG"))
	}
}

func TestApplyResolvedDebugModeUsesFinalModeAndPrecedence(t *testing.T) {
	tests := []struct {
		name          string
		mode          string
		debugFlagSet  bool
		debugFlag     bool
		debugEnvValue string
		debugEnvSet   bool
		impliedDebug  bool
		want          string
		wantSet       bool
		wantDebug     bool
	}{
		{name: "debug mode from CLI or environment defaults on", mode: "debug", impliedDebug: true, want: "true", wantSet: true, wantDebug: true},
		{name: "persisted debug mode does not enable debug flag", mode: "debug"},
		{name: "production mode clears implied debug", mode: "production"},
		{name: "explicit environment false", mode: "debug", debugEnvValue: "false", debugEnvSet: true, impliedDebug: true, want: "false", wantSet: true},
		{name: "explicit environment true", mode: "production", debugEnvValue: "yes", debugEnvSet: true, want: "yes", wantSet: true, wantDebug: true},
		{name: "invalid environment uses explicit mode default", mode: "debug", debugEnvValue: "not-a-boolean", debugEnvSet: true, impliedDebug: true, want: "not-a-boolean", wantSet: true, wantDebug: true},
		{name: "flag false wins", mode: "debug", debugFlagSet: true, impliedDebug: true, want: "false", wantSet: true},
		{name: "flag true wins", mode: "production", debugFlagSet: true, debugFlag: true, want: "true", wantSet: true, wantDebug: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := os.Unsetenv("DEBUG"); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Unsetenv("DEBUG") })
			if err := applyResolvedDebugMode(test.mode, test.debugFlagSet, test.debugFlag, test.debugEnvValue, test.debugEnvSet, test.impliedDebug); err != nil {
				t.Fatalf("applyResolvedDebugMode: %v", err)
			}
			got, gotSet := os.LookupEnv("DEBUG")
			if gotSet != test.wantSet || got != test.want {
				t.Errorf("DEBUG = (%q, %t), want (%q, %t)", got, gotSet, test.want, test.wantSet)
			}
			if appmode.IsDebugEnabled() != test.wantDebug {
				t.Errorf("mode.IsDebugEnabled() = %t, want %t", appmode.IsDebugEnabled(), test.wantDebug)
			}
		})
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
	got := getLanguage("es", "fr")
	if got != "es" {
		t.Errorf("got %q, want es", got)
	}
}

func TestGetLanguage_ConfigLangTakesPriorityOverEnvironment(t *testing.T) {
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	t.Setenv("LANG", "de_DE.UTF-8")
	if got := getLanguage("", "es"); got != "es" {
		t.Errorf("configured language got %q, want es", got)
	}
}

func TestGetLanguage_LCAllOverLANG(t *testing.T) {
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	t.Setenv("LANG", "de_DE.UTF-8")
	got := getLanguage("", "it")
	if got != "it" {
		t.Errorf("configured language got %q, want it", got)
	}
	got = getLanguage("", "auto")
	if got != "zh" {
		t.Errorf("got %q, want zh", got)
	}
}

func TestGetLanguage_LANGWhenNoLCAll(t *testing.T) {
	t.Setenv("LC_ALL", "")
	t.Setenv("LANG", "fr_FR.UTF-8")
	got := getLanguage("", "")
	if got != "fr" {
		t.Errorf("got %q, want fr", got)
	}
}

func TestGetLanguage_DefaultsToEn(t *testing.T) {
	t.Setenv("LC_ALL", "")
	t.Setenv("LANG", "")
	got := getLanguage("", "")
	if got != "en" {
		t.Errorf("got %q, want en", got)
	}
}

func TestGetLanguage_UnsupportedFlagLang_FallsBackToEn(t *testing.T) {
	got := getLanguage("xx", "es")
	if got != "en" {
		t.Errorf("got %q, want en for unsupported lang", got)
	}
}

func TestGetLanguage_UnsupportedLCAll_FallsBackToEn(t *testing.T) {
	t.Setenv("LC_ALL", "xx_XX.UTF-8")
	t.Setenv("LANG", "")
	got := getLanguage("", "")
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

func TestRunDatasetUpdateWithRefreshAlwaysRefreshesAndOnlyInvalidatesOnSuccess(t *testing.T) {
	tests := []struct {
		name      string
		updateErr error
		wantCalls []string
	}{
		{name: "success", wantCalls: []string{"update", "invalidate", "refresh"}},
		{name: "failure", updateErr: errors.New("update failed"), wantCalls: []string{"update", "refresh"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.WithValue(context.Background(), struct{ purpose string }{"dataset refresh"}, "expected")
			var calls []string
			gotErr := runDatasetUpdateWithRefresh(ctx,
				func(gotCtx context.Context) error {
					calls = append(calls, "update")
					if gotCtx != ctx {
						t.Fatal("update context was not preserved")
					}
					return test.updateErr
				},
				func() { calls = append(calls, "invalidate") },
				func() { calls = append(calls, "refresh") },
			)
			if !errors.Is(gotErr, test.updateErr) {
				t.Fatalf("update error = %v, want %v", gotErr, test.updateErr)
			}
			if !reflect.DeepEqual(calls, test.wantCalls) {
				t.Fatalf("calls = %v, want %v", calls, test.wantCalls)
			}
		})
	}
}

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
	if err := writePIDFile(path); err != nil {
		t.Fatalf("writePIDFile: %v", err)
	}
	if !shouldUsePIDFile(config.DefaultConfig(), runtime.GOOS, paths.IsRunningInContainer()) {
		// AI.md PART 8 "PID File Handling": containers and Windows use no PID file.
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
	if err := writePIDFile(path); err != nil {
		t.Fatalf("writePIDFile: %v", err)
	}
	if !shouldUsePIDFile(config.DefaultConfig(), runtime.GOOS, paths.IsRunningInContainer()) {
		// AI.md PART 8 "PID File Handling": containers and Windows use no PID file.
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
	if !shouldUsePIDFile(config.DefaultConfig(), runtime.GOOS, paths.IsRunningInContainer()) {
		// AI.md PART 8 "PID File Handling": containers and Windows skip PID file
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
	if err := checkStalePID("/tmp/apimgr-nosuchpidfile-xyz.pid"); err != nil {
		t.Fatalf("checkStalePID() error: %v", err)
	}
}

func TestCheckStalePID_InvalidPIDContent_RemovesFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.pid")
	if err := os.WriteFile(path, []byte("not-a-pid\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := checkStalePID(path); err != nil {
		t.Fatalf("checkStalePID() error: %v", err)
	}
	if !shouldUsePIDFile(config.DefaultConfig(), runtime.GOOS, paths.IsRunningInContainer()) {
		// AI.md PART 8 "PID File Handling": containers and Windows skip PID file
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
	if err := checkStalePID(path); err != nil {
		t.Fatalf("checkStalePID() error: %v", err)
	}
	if !shouldUsePIDFile(config.DefaultConfig(), runtime.GOOS, paths.IsRunningInContainer()) {
		// AI.md PART 8 "PID File Handling": containers and Windows skip PID file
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
	if err := checkStalePID(path); err != nil {
		t.Fatalf("checkStalePID() error: %v", err)
	}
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
	//nolint:errcheck
	io.Copy(&buf, r)
	return buf.String()
}

func TestWarnMissingAdminEmail(t *testing.T) {
	t.Setenv("DOMAIN", "")
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previous) })
	warnMissingAdminEmail(config.DefaultConfig())
	if !strings.Contains(output.String(), "INFO: no operator email recipient is available") {
		t.Fatalf("missing admin email info = %q", output.String())
	}
	output.Reset()
	cfg := config.DefaultConfig()
	cfg.Server.Contact.Admin.Email = "admin@example.test"
	warnMissingAdminEmail(cfg)
	if output.Len() != 0 {
		t.Fatalf("configured admin email emitted warning: %q", output.String())
	}
}

func TestVersionHeaderIncludesShortCommit(t *testing.T) {
	if got, want := versionHeader("ipgaze-custom", "1.2.3", "123456789abcdef"), "ipgaze-custom 1.2.3 (1234567)"; got != want {
		t.Fatalf("version header = %q, want %q", got, want)
	}
}

func TestVersionInfoLinesUseRequestedLanguage(t *testing.T) {
	lines := versionInfoLines("fr", "2026-12-29", "go1.25.0", "linux", "amd64")
	if len(lines) != 3 || lines[0] != "Compilé le : 2026-12-29" || lines[1] != "Go : go1.25.0" || lines[2] != "SE/Arch : linux/amd64" {
		t.Fatalf("French version info = %#v", lines)
	}
}

func TestEarlyUsageErrorIncludesLocalizedHint(t *testing.T) {
	err := &ExitCodeError{Code: exUsage, Err: fmt.Errorf("unknown shell: zshx")}
	got := earlyUsageErrorMessage("ipgaze", "en", err)
	want := "ipgaze: unknown shell: zshx\nRun ipgaze --help for usage."
	if got != want {
		t.Fatalf("earlyUsageErrorMessage() = %q, want %q", got, want)
	}
}

func TestSMTPFromDefaultsUsePublicApplicationIdentity(t *testing.T) {
	t.Setenv("DOMAIN", "app.example.com")
	cfg := config.DefaultConfig()
	cfg.Server.Branding.Title = "Example"
	from, name := smtpFromDefaults(cfg)
	if from != "no-reply@app.example.com" || name != "Example" {
		t.Fatalf("SMTP identity = (%q, %q), want (%q, %q)", from, name, "no-reply@app.example.com", "Example")
	}
}

func TestSMTPDefaultFromAddressRequiresResolvedFQDN(t *testing.T) {
	if got := smtpDefaultFromAddress("", ""); got != "" {
		t.Fatalf("SMTP default sender without FQDN = %q, want empty", got)
	}
	if got, want := smtpDefaultFromAddress("alerts@example.test", ""), "alerts@example.test"; got != want {
		t.Fatalf("configured sender without FQDN = %q, want %q", got, want)
	}
	if got, want := smtpDefaultFromAddress("", "app.example.test"), "no-reply@app.example.test"; got != want {
		t.Fatalf("SMTP default sender = %q, want %q", got, want)
	}
}

func TestValidateStartupDNSCredentialsWhenDNSChallengeSelected(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.SSL.LetsEncrypt.Challenge = "dns-01"
	if err := validateStartupDNSCredentials(cfg); err == nil || !strings.Contains(err.Error(), "no DNS provider configured") {
		t.Fatalf("DNS-01 startup validation error = %v, want missing-provider error", err)
	}

	cfg.Server.SSL.LetsEncrypt.Challenge = "http-01"
	if err := validateStartupDNSCredentials(cfg); err != nil {
		t.Fatalf("HTTP-01 startup should not validate DNS credentials: %v", err)
	}
}

func TestResolveCertificateDomainsUsesResolvedHostAndAllConfiguredDomains(t *testing.T) {
	t.Setenv("DOMAIN", "app.example.test,api.example.test")
	cfg := config.DefaultConfig()
	domains := resolveCertificateDomains(cfg)
	contains := func(want string) bool {
		for _, domain := range domains {
			if domain == want {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"app.example.test", "api.example.test"} {
		if !contains(want) {
			t.Errorf("certificate domains %v do not include DOMAIN value %q", domains, want)
		}
	}
	cfg.Server.SSL.LetsEncrypt.Domains = []string{"cert.example.test", "www.cert.example.test"}
	if got := resolveCertificateDomains(cfg); len(got) != 4 || got[0] != "app.example.test" || got[1] != "api.example.test" || got[2] != "cert.example.test" || got[3] != "www.cert.example.test" {
		t.Fatalf("certificate domains = %v, want DOMAIN hosts followed by configured extras", got)
	}
}

func TestOperatorEmailUsesAdminOnlyAndResolvedApplicationHost(t *testing.T) {
	t.Setenv("DOMAIN", "app.example.com")
	cfg := config.DefaultConfig()
	cfg.Server.BasePath = "/ipgaze/"
	cfg.Server.SSL.Enabled = config.SSLModeTrue
	cfg.Notify.Email.From.Email = "no-reply@app.example.com"
	if got := operatorRecipients(cfg); len(got) != 1 || got[0] != "webmaster@app.example.com" {
		t.Fatalf("default recipients = %v, want FQDN-derived admin mailbox", got)
	}
	cfg.Server.Contact.Admin.Email = "admin@example.test"
	if got := operatorRecipients(cfg); len(got) != 1 || got[0] != "admin@example.test" {
		t.Fatalf("recipients = %v, want configured admin", got)
	}
	vars := operatorEmailVars(cfg, map[string]string{"fqdn": "certificate.example.test", "app_url": "/wrong", "event": "test"})
	if vars["fqdn"] != "app.example.com" || vars["app_url"] != "https://app.example.com/ipgaze" || vars["event"] != "test" {
		t.Fatalf("operator email vars = %v, want public FQDN and event preserved", vars)
	}
	for _, key := range []string{"app_name", "onion_url", "onion_address", "i2p_url", "i2p_address", "notification_reply_to", "timestamp", "year"} {
		if _, ok := vars[key]; !ok {
			t.Errorf("operator email vars omit global template variable %q", key)
		}
	}
}

func TestAbuseDetectionEmailIgnoresIPBlockedSettingAndRedactsIdentity(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Notify.Email.Events = cfg.Notify.Email.Events.Set("ip_blocked", false)
	called := 0
	if !sendAbuseDetectionEmail(cfg, func(template string, vars map[string]string) bool {
		called++
		if template != "security_alert" {
			t.Errorf("template = %q, want security_alert", template)
		}
		if vars["event"] != "Abuse Detection" {
			t.Errorf("event title = %q, want Abuse Detection", vars["event"])
		}
		if vars["ip"] != "" || strings.Contains(vars["details"], "203.0.113.") || strings.Contains(vars["details"], "token") {
			t.Errorf("abuse email exposes request identity: %+v", vars)
		}
		return true
	}) {
		t.Fatal("abuse detection email was not dispatched")
	}
	if called != 1 {
		t.Fatalf("abuse email dispatch count = %d, want 1", called)
	}
}

func TestConfiguredIPBlockEmailRespectsIPBlockedSetting(t *testing.T) {
	cfg := config.DefaultConfig()
	called := 0
	if sendConfiguredIPBlockedEmail(cfg, "198.51.100.12", func(string, map[string]string) bool {
		called++
		return true
	}) {
		t.Fatal("disabled events.ip_blocked sent an email")
	}
	if called != 0 {
		t.Fatalf("sender called %d times while events.ip_blocked is disabled", called)
	}
	cfg.Notify.Email.Events = cfg.Notify.Email.Events.Set("ip_blocked", true)
	if !sendConfiguredIPBlockedEmail(cfg, "198.51.100.12", func(template string, vars map[string]string) bool {
		called++
		if template != "security_alert" || vars["event"] != "IP blocked" || vars["ip"] != "198.51.100.12" {
			t.Errorf("configured IP block email = template %q vars %+v", template, vars)
		}
		if vars["details"] != "A configured IP block prevented a request." {
			t.Errorf("configured IP block details = %q", vars["details"])
		}
		return true
	}) {
		t.Fatal("enabled events.ip_blocked did not send an email")
	}
	if called != 1 {
		t.Fatalf("sender called %d times, want one enabled dispatch", called)
	}
}

func TestFormatOperatorEmailTimestampsUsesLocaleAndServerZone(t *testing.T) {
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	got := formatOperatorEmailTimestamps(map[string]string{
		"timestamp":   "2024-12-31T23:00:00Z",
		"expiry_date": "2024-12-31",
		"retry":       "30s",
	}, "de", zone)
	if got["timestamp"] != "31.12.2024 18:00:00 EST" || got["expiry_date"] != "31.12.2024" || got["retry"] != "30s" {
		t.Fatalf("localized email timestamps = %v", got)
	}
}

func TestFormatApplicationURLRequiresResolvedHost(t *testing.T) {
	if got := formatApplicationURL("https", "  ", "/ipgaze"); got != "" {
		t.Fatalf("formatApplicationURL() = %q, want empty URL for unresolved host", got)
	}
	if got, want := formatApplicationURL("https", "app.example.test", "/ipgaze/"), "https://app.example.test/ipgaze"; got != want {
		t.Fatalf("formatApplicationURL() = %q, want %q", got, want)
	}
}

func TestCriticalTaskNotificationSuppressesSchedulerEmailOnlyAfterDelivery(t *testing.T) {
	for _, test := range []struct {
		name string
		sent bool
	}{
		{name: "delivery failed", sent: false},
		{name: "delivered", sent: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			taskID := "test_ssl_renewal_" + strings.ReplaceAll(test.name, " ", "_")
			if got := notifyCriticalTaskEmail(taskID, func() bool { return test.sent }); got != test.sent {
				t.Fatalf("notifyCriticalTaskEmail() = %v, want %v", got, test.sent)
			}
			if got := consumeCriticalTaskEmail(taskID); got != test.sent {
				t.Fatalf("consumeCriticalTaskEmail() = %v, want %v", got, test.sent)
			}
		})
	}
}

func TestScheduledTaskEmailCooldownResetsOnSuccess(t *testing.T) {
	taskID := "cooldown-test"
	resetScheduledTaskEmail(taskID)
	t.Cleanup(func() { resetScheduledTaskEmail(taskID) })
	calls := 0
	send := func() bool {
		calls++
		return true
	}
	if !notifyScheduledTaskEmail(taskID, send) {
		t.Fatal("first scheduled failure email was suppressed")
	}
	if notifyScheduledTaskEmail(taskID, send) {
		t.Fatal("repeated scheduled failure email bypassed the cooldown")
	}
	if calls != 1 {
		t.Fatalf("send called %d times before reset, want 1", calls)
	}
	resetScheduledTaskEmail(taskID)
	if !notifyScheduledTaskEmail(taskID, send) {
		t.Fatal("scheduled failure email was suppressed after successful-run reset")
	}
	if calls != 2 {
		t.Fatalf("send called %d times after reset, want 2", calls)
	}
}

func TestDatasetUpdateEmailStartsAfterThirdConsecutiveFailure(t *testing.T) {
	taskID := "geoip_update"
	resetDatasetUpdateFailureCount(taskID)
	t.Cleanup(func() { resetDatasetUpdateFailureCount(taskID) })
	for failure := 1; failure <= 2; failure++ {
		if recordDatasetUpdateFailure(taskID) {
			t.Fatalf("failure %d was eligible for an email; want first two failures suppressed", failure)
		}
	}
	if !recordDatasetUpdateFailure(taskID) {
		t.Fatal("third consecutive failure was not eligible for an email")
	}
	resetDatasetUpdateFailureCount(taskID)
	if recordDatasetUpdateFailure(taskID) {
		t.Fatal("failure after a successful run reset was eligible before the third failure")
	}
}

func TestScheduledTaskEmailCooldownSerializesConcurrentFailures(t *testing.T) {
	taskID := "concurrent-cooldown-test"
	resetScheduledTaskEmail(taskID)
	t.Cleanup(func() { resetScheduledTaskEmail(taskID) })
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			notifyScheduledTaskEmail(taskID, func() bool {
				mu.Lock()
				accepted++
				mu.Unlock()
				time.Sleep(10 * time.Millisecond)
				return true
			})
		}()
	}
	wg.Wait()
	if accepted != 1 {
		t.Fatalf("concurrent email sends = %d, want 1", accepted)
	}
}

func TestSSLRenewedNotificationRequiresRenewalAndConfiguration(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Notify.Email.Events = cfg.Notify.Email.Events.Set("ssl_renewed", true)
	vars := map[string]string{"certificate_domain": "example.test", "valid_until": "2030-01-01"}
	calls := 0
	send := func(template string, got map[string]string) bool {
		calls++
		if template != "ssl_renewed" {
			t.Errorf("template = %q, want ssl_renewed", template)
		}
		if got["certificate_domain"] != vars["certificate_domain"] || got["valid_until"] != vars["valid_until"] {
			t.Errorf("template variables = %v, want renewal details", got)
		}
		return true
	}
	if !sendSSLRenewedNotification(cfg, true, true, vars, send) {
		t.Fatal("configured successful renewal was not sent")
	}
	if sendSSLRenewedNotification(cfg, true, false, vars, send) {
		t.Fatal("notification attempted without working SMTP")
	}
	if sendSSLRenewedNotification(cfg, false, true, vars, send) {
		t.Fatal("notification sent without a successful renewal")
	}
	cfg.Notify.Email.Events = cfg.Notify.Email.Events.Set("ssl_renewed", false)
	if sendSSLRenewedNotification(cfg, true, true, vars, send) {
		t.Fatal("notification sent while disabled")
	}
	if calls != 1 {
		t.Fatalf("send callback calls = %d, want 1", calls)
	}
}

func TestSSLCertificateUrgentWarningDays(t *testing.T) {
	for _, day := range []int{7, 3, 1} {
		if !isSSLCertificateUrgentWarningDay(day) {
			t.Errorf("day %d must produce an urgent certificate warning", day)
		}
	}
	for _, day := range []int{30, 14, 10, 0, -1} {
		if isSSLCertificateUrgentWarningDay(day) {
			t.Errorf("day %d must not produce an urgent certificate warning", day)
		}
	}
}

func TestCommandHelpIsDetectedBeforeMainFlagParsing(t *testing.T) {
	tests := []struct {
		args []string
		want string
	}{
		{args: []string{"--shell", "--help"}, want: "shell"},
		{args: []string{"--service", "-h"}, want: "service"},
		{args: []string{"--maintenance", "help"}, want: "maintenance"},
		{args: []string{"--update", "--help"}, want: "update"},
	}
	for _, tt := range tests {
		if got, ok := CommandHelp(tt.args); !ok || got != tt.want {
			t.Errorf("CommandHelp(%v) = %q, %v; want %q, true", tt.args, got, ok, tt.want)
		}
	}
	if got, ok := CommandHelp([]string{"--shell", "completions"}); ok {
		t.Errorf("CommandHelp for regular command = %q, true; want no match", got)
	}
}

func TestHandleCommandHelpDoesNotLoadOrCreateConfig(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	lang := OutputLanguage()
	out := captureStdout(func() {
		if !HandleCommandHelp([]string{"--service", "--help"}, "ipgaze") {
			t.Fatal("HandleCommandHelp did not handle service help")
		}
	})
	heading := i18n.Translate(lang, "cli.service_status_heading")
	if !strings.Contains(out, serviceHelpCommands(lang)) {
		t.Fatalf("service help text is missing: %q", out)
	}
	if strings.Count(out, heading) != 1 || !strings.Contains(out, i18n.Translate(lang, "cli.service_status_service")) ||
		!strings.Contains(out, i18n.Translate(lang, "cli.exit_codes_heading")) {
		t.Fatalf("unexpected service help output: %q", out)
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.yml")); !os.IsNotExist(err) {
		t.Fatalf("command help created server.yml: %v", err)
	}
}

func TestHandleEarlyFlagsDoNotCreateConfigOrDataDirectories(t *testing.T) {
	previousLanguage := activeOutputLanguage
	t.Cleanup(func() { activeOutputLanguage = previousLanguage })
	tests := []struct {
		name string
		args []string
	}{
		{name: "help", args: []string{"--lang", "fr", "--help"}},
		{name: "version", args: []string{"--lang", "fr", "--version"}},
		{name: "completions", args: []string{"--lang", "fr", "--shell", "completions", "bash"}},
		{name: "shell init", args: []string{"--lang", "fr", "--shell", "init", "bash"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			configDir := filepath.Join(root, "config-not-created")
			dataDir := filepath.Join(root, "data-not-created")
			t.Setenv("CONFIG_DIR", configDir)
			t.Setenv("DATA_DIR", dataDir)

			flags := flag.NewFlagSet("ipgaze", flag.ContinueOnError)
			flags.SetOutput(io.Discard)
			RegisterFlags(flags)
			previousFlags := flag.CommandLine
			flag.CommandLine = flags
			t.Cleanup(func() { flag.CommandLine = previousFlags })
			if err := flags.Parse(tt.args); err != nil {
				t.Fatalf("parse flags: %v", err)
			}
			captureStdout(func() {
				if !HandleEarlyFlags("ipgaze") {
					t.Fatal("HandleEarlyFlags returned false")
				}
			})

			for _, path := range []string{configDir, dataDir} {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Errorf("early flag created directory %s: %v", path, err)
				}
			}
			if got := activeOutputLanguage; got != "fr" {
				t.Errorf("early flag output language = %q, want fr", got)
			}
		})
	}
}

func TestEarlyHelpReadsConfiguredLanguageWithoutCreatingDataDirectory(t *testing.T) {
	previousLanguage := activeOutputLanguage
	t.Cleanup(func() { activeOutputLanguage = previousLanguage })
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data-not-created")
	if err := os.Mkdir(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("lang: de\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("DATA_DIR", dataDir)

	flags := flag.NewFlagSet("ipgaze", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	RegisterFlags(flags)
	previousFlags := flag.CommandLine
	flag.CommandLine = flags
	t.Cleanup(func() { flag.CommandLine = previousFlags })
	if err := flags.Parse([]string{"--help"}); err != nil {
		t.Fatalf("parse flags: %v", err)
	}
	output := captureStdout(func() {
		if !HandleEarlyFlags("ipgaze") {
			t.Fatal("HandleEarlyFlags returned false")
		}
	})
	if activeOutputLanguage != "de" || !strings.Contains(output, i18n.Translate("de", "cli.exit_codes_heading")) {
		t.Fatalf("help language = %q, output = %q", activeOutputLanguage, output)
	}
	if _, err := os.Lstat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("early help created data directory: %v", err)
	}
}

func TestCommandExitCodeHelpListsOnlyApplicableCodes(t *testing.T) {
	allCodes := []int{65, 66, 69, 74, 75, 77, 78}
	tests := []struct {
		command string
		want    []int
	}{
		{command: "binary", want: allCodes},
		{command: "service", want: []int{69, 77}},
		{command: "maintenance", want: allCodes},
		{command: "shell", want: []int{74}},
		{command: "update", want: []int{74, 75}},
	}
	for _, tt := range tests {
		t.Run(tt.command, func(t *testing.T) {
			out := captureStdout(func() {
				printExitCodeHelp("en", commandExitCodeHelp(tt.command))
			})
			for _, code := range allCodes {
				got := strings.Contains(out, fmt.Sprintf("%-2d  ", code))
				want := slices.Contains(tt.want, code)
				if got != want {
					t.Errorf("code %d present = %v, want %v in %q", code, got, want, out)
				}
			}
		})
	}
}

func TestFormatUpdateCommandHelpIncludesCurrentAndLatestDetails(t *testing.T) {
	previousVersion := Version
	Version = "v1.2.3"
	t.Cleanup(func() { Version = previousVersion })

	output := formatUpdateCommandHelp("en", "beta", &updater.Release{TagName: "v1.3.0-beta"}, nil)
	for _, expected := range []string{
		i18n.Translate("en", "cli.update_help"),
		i18n.Translate("en", "cli.update_current"),
		i18n.Translate("en", "cli.update_version") + " v1.2.3",
		i18n.Translate("en", "cli.update_branch") + " beta",
		i18n.Translate("en", "cli.update_latest") + " 1.3.0-beta",
	} {
		if !strings.Contains(output, expected) {
			t.Errorf("update help missing %q in %q", expected, output)
		}
	}
	if !strings.HasSuffix(output, "\n") {
		t.Fatalf("update help does not end with a newline: %q", output)
	}
}

func TestServiceCommandErrorsKeepDetailsOutOfLocalizedOutput(t *testing.T) {
	message := serviceCommandErrorOutput("fr", "start")
	if !strings.Contains(message, i18n.Translate("fr", "cli.service_error_detail")) || strings.Contains(message, "systemctl") {
		t.Fatalf("localized service error output leaked diagnostic details: %q", message)
	}
}

func TestCommandHelpTranslationsAndLocalizedServiceStatus(t *testing.T) {
	out := captureStdout(func() {
		printExitCodeHelp("fr", commandExitCodeHelp("service"))
	})
	if !strings.Contains(out, i18n.Translate("fr", "cli.exit_codes_heading")) ||
		!strings.Contains(out, i18n.Translate("fr", "cli.exit_code_service_unavailable")) ||
		strings.Contains(out, "service unavailable") {
		t.Fatalf("French service exit-code help is not localized: %q", out)
	}

	staticHelp := serviceHelpCommands("fr")
	statusHeading := i18n.Translate("fr", "cli.service_status_heading")
	if strings.Contains(staticHelp, statusHeading) {
		t.Fatalf("static service help retained dynamic status heading: %q", staticHelp)
	}
	status := formatServiceHelpStatus("fr", svcmgr.SystemServiceStatusInfo{
		Available: true,
		Installed: true,
		State:     "running",
		AutoStart: "enabled",
		PID:       "42",
	})
	for _, expected := range []string{
		statusHeading,
		i18n.Translate("fr", "cli.service_status_service"),
		i18n.Translate("fr", "cli.service_status_installed"),
		i18n.Translate("fr", "cli.service_status_running"),
		i18n.Translate("fr", "cli.service_status_enabled"),
		"42",
	} {
		if !strings.Contains(status, expected) {
			t.Errorf("localized service status missing %q: %q", expected, status)
		}
	}
}

func TestPrintHelp_ContainsUsage(t *testing.T) {
	out := captureStdout(func() { printHelp("testbinary", "en") })
	if !strings.Contains(out, "testbinary") {
		t.Errorf("printHelp() output missing binary name, got:\n%s", out)
	}
	if !strings.Contains(out, "Usage") {
		t.Errorf("printHelp() output missing Usage section, got:\n%s", out)
	}
}

func TestPrintHelpUsesRequestedLanguage(t *testing.T) {
	out := captureStdout(func() { printHelp("ipgaze", "es") })
	if !strings.Contains(out, "Uso:") || strings.Contains(out, "\nUsage:") {
		t.Errorf("Spanish help was not localized: %s", out)
	}
}

func TestSchedulerCLIStatusUsesRequestedLanguage(t *testing.T) {
	state := scheduler.TaskState{Enabled: false}
	if got := schedulerCLIStatus("es", state); got != i18n.Translate("es", "cli.scheduler_status_disabled") {
		t.Errorf("localized disabled status = %q", got)
	}
}

func TestSchedulerCLITaskSkippable(t *testing.T) {
	if schedulerCLITaskSkippable("health_probe") {
		t.Fatal("health_probe must not be disableable")
	}
	if !schedulerCLITaskSkippable("geoip_update") {
		t.Fatal("geoip_update must remain disableable")
	}
}

func TestServerCLITranslationsExistForEveryLocale(t *testing.T) {
	keys := []string{
		"cli.main_help", "cli.server_help_extra", "cli.scheduler_usage", "cli.scheduler_auth_prompt",
		"cli.scheduler_status_enabled", "cli.scheduler_status_skipped",
		"cli.scheduler_status_interrupted", "cli.error_invalid_command",
		"cli.error_load_configuration", "cli.error_runtime", "cli.status_ok",
		"cli.status_failed", "cli.status_unhealthy", "cli.setup_denied", "cli.setup_recovery",
		"cli.color_invalid", "cli.security_help", "cli.security_updated", "cli.token_kind_primary", "cli.security_invalid_filter", "cli.security_invalid_update", "cli.compliance_report",
		"cli.compliance_usage", "cli.token_usage", "cli.data_usage", "cli.mode_current", "cli.token_status_active",
		"cli.backup_done", "cli.backup_check_archive_exists", "cli.backup_status_pass", "cli.backup_test_error",
		"cli.restore_warning", "cli.restore_done", "cli.shell_help", "cli.shell_unknown", "cli.maintenance_help", "cli.maintenance_unknown", "cli.setup_failed", "cli.data_owner_resolution_failed",
		"cli.token_empty", "cli.data_cancelled", "cli.operator_auth_prompt", "cli.confirm_typed",
		"cli.update_help", "cli.service_help", "cli.service_failed", "cli.email_template_validation_failed",
		"cli.tor_usage", "cli.i2p_usage", "cli.tor_status_details",
		"cli.i2p_status_details", "cli.tor_warning_replace", "cli.i2p_provider_missing",
		"cli.vanity_started", "cli.vanity_progress_hint", "cli.address_label",
		"cli.tor_import_success", "cli.action_restart", "cli.action_regenerate",
		"cli.pgp_usage", "cli.pgp_generated", "cli.pgp_export_reason_prompt",
		"cli.pgp_warn_delete", "cli.pgp_deleted",
		"cli.secret_usage", "cli.secret_warning", "cli.secret_installation_rotated",
		"cli.exit_codes_heading", "cli.exit_code_invalid_input", "cli.exit_code_input_not_found",
		"cli.exit_code_service_unavailable", "cli.exit_code_io_error", "cli.exit_code_temporary_failure",
		"cli.exit_code_permission_denied", "cli.exit_code_config_invalid", "cli.exit_code_stdout_failed",
		"cli.service_status_heading", "cli.service_status_service", "cli.service_status_state",
		"cli.service_status_auto_start", "cli.service_status_pid", "cli.service_status_installed",
		"cli.service_status_not_installed", "cli.service_status_running", "cli.service_status_stopped",
		"cli.service_status_disabled", "cli.service_status_enabled", "cli.service_status_unknown",
		"cli.service_uninstall_confirm", "cli.service_operation_aborted", "cli.windows_daemon_warning",
		"cli.windows_service_hint", "cli.service_user_installed", "cli.service_user_uninstalled",
		"cli.service_user_unavailable",
		"cli.service_user_launch_agent_installed", "cli.service_user_launch_agent_uninstalled",
		"cli.service_installed", "cli.service_binary_installed", "cli.service_uninstalled_delete_binary",
		"cli.service_windows_installed", "cli.service_delete_warning", "cli.service_error_detail",
	}
	for _, locale := range i18n.SupportedLocales {
		for _, key := range keys {
			if got := i18n.Translate(locale, key); got == key {
				t.Errorf("locale %q is missing translation %q", locale, key)
			}
		}
	}
}

func TestPrintHelp_ContainsFlags(t *testing.T) {
	out := captureStdout(func() { printHelp("ipgaze", "en") })
	flags := []string{"--port", "--address", "--config", "--debug", "--service", "--version", "--shell --help", "--service --help", "--maintenance --help", "--update --help", "65  invalid input data", "78  configuration cannot be used"}
	for _, f := range flags {
		if !strings.Contains(out, f) {
			t.Errorf("printHelp() missing flag %q", f)
		}
	}
	for _, modifier := range []string{"--include-ssl", "--include-data"} {
		if strings.Contains(out, modifier) {
			t.Errorf("printHelp() exposes backup-only modifier %q at the top level", modifier)
		}
	}
	locales := i18n.DefaultLocales()
	wantLanguages := "supported: " + strings.Join(locales, ", ")
	if !strings.Contains(out, wantLanguages) {
		t.Errorf("printHelp() missing registry locale list %q", wantLanguages)
	}
}

func TestRegisterFlagsRejectsUndocumentedI2PFlag(t *testing.T) {
	flags := flag.NewFlagSet("ipgaze", flag.ContinueOnError)
	RegisterFlags(flags)
	if flags.Lookup("i2p") != nil {
		t.Fatal("RegisterFlags() exposes undocumented --i2p")
	}
	for _, name := range []string{"include-ssl", "include-data"} {
		if flags.Lookup(name) != nil {
			t.Errorf("RegisterFlags() exposes backup modifier --%s as a top-level flag", name)
		}
	}
	if err := flags.Parse([]string{"--i2p"}); err == nil {
		t.Fatal("--i2p unexpectedly parsed as a top-level flag")
	}
}

func TestExtractMaintenanceBackupModifiers(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantArgs []string
		wantSSL  bool
		wantData bool
		wantErr  bool
	}{
		{name: "standalone ssl modifier rejected", args: []string{"--include-ssl"}, wantErr: true},
		{name: "standalone data modifier rejected", args: []string{"--include-data"}, wantErr: true},
		{name: "restore modifier rejected", args: []string{"--maintenance", "restore", "--include-data"}, wantErr: true},
		{name: "backup test modifier rejected", args: []string{"--maintenance", "backup", "test", "--include-data"}, wantErr: true},
		{name: "equals backup test modifier rejected", args: []string{"--maintenance=backup", "test", "--include-ssl"}, wantErr: true},
		{name: "backup test after modifier rejected", args: []string{"--maintenance", "backup", "--include-data", "test"}, wantErr: true},
		{name: "equals backup test after modifier rejected", args: []string{"--maintenance=backup", "--include-ssl", "test"}, wantErr: true},
		{name: "backup test after root boolean flag rejected", args: []string{"--maintenance", "backup", "--include-data", "--debug", "test"}, wantErr: true},
		{name: "backup test after root value flag rejected", args: []string{"--maintenance=backup", "--include-ssl", "--lang", "en", "test"}, wantErr: true},
		{name: "backup modifiers follow archive", args: []string{"--maintenance", "backup", "archive.tar.gz", "--include-ssl", "--include-data"}, wantArgs: []string{"--maintenance", "backup", "archive.tar.gz"}, wantSSL: true, wantData: true},
		{name: "equals command form", args: []string{"--maintenance=backup", "--include-data"}, wantArgs: []string{"--maintenance=backup"}, wantData: true},
		{name: "single dash equals command form", args: []string{"-maintenance=backup", "--include-ssl"}, wantArgs: []string{"-maintenance=backup"}, wantSSL: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			flags := flag.NewFlagSet("ipgaze", flag.ContinueOnError)
			RegisterFlags(flags)
			gotArgs, err := ExtractMaintenanceBackupModifiers(test.args)
			if (err != nil) != test.wantErr {
				t.Fatalf("ExtractMaintenanceBackupModifiers() error = %v, wantErr %t", err, test.wantErr)
			}
			if test.wantErr {
				return
			}
			if !reflect.DeepEqual(gotArgs, test.wantArgs) {
				t.Fatalf("ExtractMaintenanceBackupModifiers() args = %#v, want %#v", gotArgs, test.wantArgs)
			}
			if err := flags.Parse(gotArgs); err != nil {
				t.Fatalf("parse remaining top-level flags: %v", err)
			}
			if *includeSSLFlag != test.wantSSL || *includeDataFlag != test.wantData {
				t.Fatalf("backup modifiers = ssl:%t data:%t, want ssl:%t data:%t", *includeSSLFlag, *includeDataFlag, test.wantSSL, test.wantData)
			}
		})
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
	if strings.Contains(out, `local opts="-h -v --help --version --status --config --data --cache --log --backup --pid --port --address --baseurl --mode --service --maintenance --update --shell --debug --color --lang --daemon --include-ssl --include-data"`) {
		t.Error("bash completion exposes backup-only modifiers in the top-level option list")
	}
	if !strings.Contains(out, `[[ "${COMP_WORDS[index]}" == "--maintenance" || "${COMP_WORDS[index]}" == "-maintenance" ]]`) || !strings.Contains(out, `[[ "${COMP_WORDS[index]}" == "--maintenance=backup" || "${COMP_WORDS[index]}" == "-maintenance=backup" ]]`) {
		t.Error("bash completion does not scope backup modifiers to --maintenance backup")
	}
	if !strings.Contains(out, `[[ "$arg" == "test" ]] && allow_backup_modifiers=0`) {
		t.Error("bash completion does not suppress backup modifiers for backup test")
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
	if !strings.Contains(out, "--include-ssl[Include SSL/TLS private keys in backup]") || !strings.Contains(out, "--include-data[Include full data directory in backup]") {
		t.Error("zsh completion does not include backup modifiers")
	}
	if !strings.Contains(out, "[[ ${words[i]} == '--maintenance' || ${words[i]} == '-maintenance' ]]") || !strings.Contains(out, "[[ ${words[i]} == '--maintenance=backup' || ${words[i]} == '-maintenance=backup' ]]") || !strings.Contains(out, "${words[next_index]} == 'test'") {
		t.Error("zsh completion does not scope modifiers to backup creation")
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
	if !strings.Contains(out, "function __ipgaze_maintenance_backup_creation") || !strings.Contains(out, "contains -- \"$args[$next_index]\" --include-data --include-ssl") || !strings.Contains(out, "contains -- \"$args[$next_index]\" --address --baseurl") || !strings.Contains(out, "test \"$args[$i]\" = '--maintenance=backup' -o \"$args[$i]\" = '-maintenance=backup'") || !strings.Contains(out, "test \"$args[$next_index]\" != 'test'") || !strings.Contains(out, "-n '__ipgaze_maintenance_backup_creation' -l include-ssl") || !strings.Contains(out, "-n '__ipgaze_maintenance_backup_creation' -l include-data") {
		t.Error("fish completion does not scope backup modifiers to --maintenance backup")
	}
}

func TestPrintShellCompletions_PowerShell(t *testing.T) {
	out := captureStdout(func() { _ = printShellCompletions("testbin", "powershell", "en") })
	if !strings.Contains(out, "$options = @(") {
		t.Fatal("PowerShell completion missing root option list")
	}
	rootOptions := strings.SplitN(out, "$elements =", 2)[0]
	for _, modifier := range []string{"--include-ssl", "--include-data"} {
		if strings.Contains(rootOptions, modifier) {
			t.Errorf("PowerShell completion exposes backup-only modifier %q at the top level", modifier)
		}
	}
	if !strings.Contains(out, "$options += @('--include-ssl','--include-data')") {
		t.Error("PowerShell completion does not add modifiers conditionally")
	}
	if !strings.Contains(out, "$elements[$index] -in @('--maintenance=backup','-maintenance=backup')") || !strings.Contains(out, "if ($argument -eq 'test') { $allowBackupModifiers = $false }") {
		t.Error("PowerShell completion does not suppress backup modifiers for backup test")
	}
}

func TestPrintShellCompletionsRejectsPOSIXShells(t *testing.T) {
	for _, shell := range []string{"sh", "dash", "ksh"} {
		err := printShellCompletions("testbin", shell, "en")
		if err == nil || ResolveExitCode(err, 0) != 2 {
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
	out := captureStdout(func() { printErr = printShellInit("mybin", "bash", "en") })
	if printErr != nil {
		t.Fatalf("printShellInit(bash): %v", printErr)
	}
	if !strings.Contains(out, "mybin") {
		t.Errorf("bash init missing binary name, got:\n%s", out)
	}
}

func TestPrintShellInit_Zsh(t *testing.T) {
	var printErr error
	out := captureStdout(func() { printErr = printShellInit("mybin", "zsh", "en") })
	if printErr != nil {
		t.Fatalf("printShellInit(zsh): %v", printErr)
	}
	if !strings.Contains(out, "mybin") {
		t.Errorf("zsh init missing binary name, got:\n%s", out)
	}
}

func TestPrintShellInit_Fish(t *testing.T) {
	var printErr error
	out := captureStdout(func() { printErr = printShellInit("mybin", "fish", "en") })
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
			if err := printShellInit("testbin", shell, "en"); err != nil {
				t.Fatalf("printShellInit(%q): %v", shell, err)
			}
		})
		want := "# " + i18n.TranslateFormat("en", "cli.shell_init_no_completion", "shell", shell) + "\n"
		if out != want {
			t.Errorf("printShellInit(%q) = %q, want %q", shell, out, want)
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
	if !strings.Contains(out, i18n.Translate("en", "cli.i2p_no_provider")) {
		t.Errorf("handleI2PCommand([status]) with no provider, got:\n%s", out)
	}
}

func TestStartupBannerUsesConfiguredURLResolver(t *testing.T) {
	t.Setenv("DOMAIN", "example.test,other.test")
	cfg := config.DefaultConfig()
	cfg.Server.Mode = "development"
	cfg.Server.Port = "8080,8443"
	cfg.Server.BasePath = "/mounted/"
	netutil.ConfigureURLResolver(cfg)
	got, ok := netutil.BuildStartupURL("")
	if !ok || got != "https://example.test:8443/mounted" {
		t.Errorf("BuildStartupURL() = %q, %t; want https://example.test:8443/mounted, true", got, ok)
	}
	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := httpListener.Close(); err != nil {
			t.Errorf("close HTTP listener: %v", err)
		}
	})
	httpsListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := httpsListener.Close(); err != nil {
			t.Errorf("close HTTPS listener: %v", err)
		}
	})
	urls := serverStartupBannerURLsFrom(got, httpListener, httpsListener)
	if len(urls) != 2 || !strings.HasPrefix(urls[0], "http://example.test:") || !strings.HasSuffix(urls[0], "/mounted") || !strings.HasPrefix(urls[1], "https://example.test:") || !strings.HasSuffix(urls[1], "/mounted") {
		t.Errorf("serverStartupBannerURLsFrom() = %v, want one HTTP and one HTTPS FQDN URL", urls)
	}
}

func TestSchedulerConfigFromConfig(t *testing.T) {
	cfg := config.ScheduleConfig{Timezone: "Asia/Tokyo"}
	got := schedulerConfigFromConfig(cfg)
	if got.Timezone != cfg.Timezone || got.CatchUpWindow != scheduler.DefaultConfig().CatchUpWindow {
		t.Fatalf("scheduler config = (%q, %s), want (%q, fixed default %s)", got.Timezone, got.CatchUpWindow, cfg.Timezone, scheduler.DefaultConfig().CatchUpWindow)
	}
}

func TestPublicIPRefreshEnabledControlsStartupAndScheduledRuns(t *testing.T) {
	for _, tt := range []struct {
		name   string
		config config.PublicIPRefreshTaskConfig
		want   bool
	}{
		{name: "unset defaults enabled", want: true},
		{name: "enabled", config: config.PublicIPRefreshTaskConfig{Enabled: boolPointer(true)}, want: true},
		{name: "disabled", config: config.PublicIPRefreshTaskConfig{Enabled: boolPointer(false)}, want: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := publicIPRefreshEnabled(tt.config); got != tt.want {
				t.Fatalf("publicIPRefreshEnabled() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestNewApplicationSchedulerRunsWithoutDatabase(t *testing.T) {
	sched, err := newApplicationScheduler(nil, config.ScheduleConfig{})
	if err != nil {
		t.Fatalf("newApplicationScheduler: %v", err)
	}
	if err := sched.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(sched.Stop)
	if !sched.IsRunning() || sched.LastHeartbeat().IsZero() {
		t.Fatal("scheduler must run and publish a heartbeat without a database connection")
	}
}

func TestConfigureSchedulerTasksAppliesAndResetsOverrides(t *testing.T) {
	sched, err := scheduler.NewScheduler(nil, scheduler.DefaultConfig())
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	sslTask := &scheduler.Task{ID: "ssl_renewal", Name: "SSL Renewal", Schedule: "0 3 * * *", Enabled: true, Fn: func(ctx context.Context) error { return nil }}
	cookieKeyTask := &scheduler.Task{ID: "cookie_key_rotation", Name: "Cookie Key Rotation", Schedule: "20 3 * * *", Enabled: true, Fn: func(ctx context.Context) error { return nil }}
	hourlyTask := &scheduler.Task{ID: "backup_hourly", Name: "Hourly Backup", Schedule: "@hourly", Skippable: true, Fn: func(ctx context.Context) error { return nil }}
	geoIPTask := &scheduler.Task{ID: "geoip_update", Name: "GeoIP Update", Schedule: "0 3 * * 0", Enabled: true, Skippable: true, Fn: func(ctx context.Context) error { return nil }}
	publicIPTask := &scheduler.Task{ID: "public_ip_refresh", Name: "Public IP Refresh", Schedule: "@every 12h", Enabled: true, Skippable: true, Fn: func(ctx context.Context) error { return nil }}
	healthProbeTask := &scheduler.Task{ID: "health_probe", Name: "Health Probe", Schedule: "@every 30s", Enabled: true, Fn: func(ctx context.Context) error { return nil }}
	if err := sched.AddTask(sslTask); err != nil {
		t.Fatalf("AddTask ssl_renewal: %v", err)
	}
	if err := sched.AddTask(cookieKeyTask); err != nil {
		t.Fatalf("AddTask cookie_key_rotation: %v", err)
	}
	if err := sched.AddTask(hourlyTask); err != nil {
		t.Fatalf("AddTask backup_hourly: %v", err)
	}
	if err := sched.AddTask(geoIPTask); err != nil {
		t.Fatalf("AddTask geoip_update: %v", err)
	}
	if err := sched.AddTask(publicIPTask); err != nil {
		t.Fatalf("AddTask public_ip_refresh: %v", err)
	}
	if err := sched.AddTask(healthProbeTask); err != nil {
		t.Fatalf("AddTask health_probe: %v", err)
	}
	hourlyEnabled := true
	geoIPEnabled := false
	publicIPEnabled := false
	cfg := config.DefaultConfig()
	cfg.Scheduler.BackupHourly = config.TaskScheduleConfig{Schedule: "@every 2h", Enabled: &hourlyEnabled}
	cfg.Scheduler.GeoIPUpdate = config.TaskScheduleConfig{Enabled: &geoIPEnabled}
	cfg.Scheduler.PublicIPRefresh.Enabled = &publicIPEnabled
	if err := configureSchedulerTasks(sched, cfg.Scheduler.ScheduleTasksConfig); err != nil {
		t.Fatalf("configureSchedulerTasks with overrides: %v", err)
	}
	states := sched.Status()
	if state := states["ssl_renewal"]; state.Schedule != "0 3 * * *" || !state.Enabled || sslTask.Timeout != time.Hour {
		t.Fatalf("SSL renewal state = %+v with timeout %s, want fixed schedule and timeout", state, sslTask.Timeout)
	}
	if state := states["cookie_key_rotation"]; state.Schedule != "20 3 * * *" || !state.Enabled {
		t.Fatalf("cookie key rotation state = %+v, want fixed schedule and enabled state", state)
	}
	if state := states["backup_hourly"]; state.Schedule != "@every 2h" || !state.Enabled {
		t.Fatalf("hourly backup state = %+v, want custom enabled schedule", state)
	}
	if state := states["geoip_update"]; state.Enabled {
		t.Fatalf("GeoIP update state = %+v, want disabled skippable task", state)
	}
	if state := states["public_ip_refresh"]; state.Enabled {
		t.Fatalf("public IP refresh state = %+v, want disabled config override", state)
	}
	if err := sched.EnableTask("public_ip_refresh"); err != nil {
		t.Fatalf("EnableTask(public_ip_refresh): %v", err)
	}
	if err := sched.DisableTask("public_ip_refresh"); err != nil {
		t.Fatalf("DisableTask(public_ip_refresh): %v", err)
	}
	if state := sched.Status()["public_ip_refresh"]; state.Enabled {
		t.Fatalf("public IP refresh state after CLI disable = %+v, want disabled", state)
	}
	if state := states["health_probe"]; state.Schedule != "@every 30s" || !state.Enabled {
		t.Fatalf("health probe state = %+v, want fixed schedule and required enabled state", state)
	}

	if err := configureSchedulerTasks(sched, config.ScheduleTasksConfig{}); err != nil {
		t.Fatalf("configureSchedulerTasks with defaults: %v", err)
	}
	states = sched.Status()
	if state := states["ssl_renewal"]; state.Schedule != "0 3 * * *" || !state.Enabled {
		t.Fatalf("SSL renewal after reset = %+v, want built-in defaults", state)
	}
	if state := states["cookie_key_rotation"]; state.Schedule != "20 3 * * *" || !state.Enabled {
		t.Fatalf("cookie key rotation after reset = %+v, want built-in defaults", state)
	}
	if state := states["backup_hourly"]; state.Schedule != "@hourly" || state.Enabled {
		t.Fatalf("hourly backup after reset = %+v, want built-in disabled default", state)
	}
	if state := states["geoip_update"]; state.Schedule != "0 3 * * 0" || !state.Enabled {
		t.Fatalf("GeoIP update after reset = %+v, want built-in enabled default", state)
	}
	if state := states["health_probe"]; state.Schedule != "@every 30s" || !state.Enabled {
		t.Fatalf("health probe after reset = %+v, want built-in required schedule", state)
	}
	if state := states["public_ip_refresh"]; state.Schedule != "@every 12h" || !state.Enabled {
		t.Fatalf("public IP refresh after reset = %+v, want fixed schedule and enabled default", state)
	}
}

func TestSchedulerTaskInventoryExcludesUnspecifiedTasks(t *testing.T) {
	for _, definition := range schedulerTaskDefinitions() {
		if definition.id == "threat_update" || definition.id == "health_dataset_refresh" {
			t.Fatalf("scheduler task inventory includes unspecified task %q", definition.id)
		}
	}
	if got := defaultTaskSchedule("health_probe"); got != "@every 30s" {
		t.Fatalf("health_probe schedule = %q, want @every 30s", got)
	}
	if got := taskTimeout("health_probe", config.TaskScheduleConfig{}); got != 15*time.Second {
		t.Fatalf("health_probe timeout = %s, want 15s", got)
	}
}

func TestTaskTimeoutUsesScheduleDerivedDefaults(t *testing.T) {
	tests := []struct {
		name string
		cfg  config.TaskScheduleConfig
		want time.Duration
	}{
		{"tor_health", config.TaskScheduleConfig{}, 5 * time.Minute},
		{"health_probe", config.TaskScheduleConfig{}, 15 * time.Second},
		{"token_cleanup", config.TaskScheduleConfig{}, 7*time.Minute + 30*time.Second},
		{"ssl_renewal", config.TaskScheduleConfig{}, time.Hour},
		{"cookie_key_rotation", config.TaskScheduleConfig{}, time.Hour},
		{"custom", config.TaskScheduleConfig{Schedule: "@every 40s"}, 20 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := taskTimeout(tt.name, tt.cfg); got != tt.want {
				t.Fatalf("taskTimeout(%q) = %s, want %s", tt.name, got, tt.want)
			}
		})
	}
}

func TestFetchHealthReportReturnsCompleteJSONForDegradedHealth(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got, want := r.Header.Get("User-Agent"), fmt.Sprintf("%s/%s", projectName, Version); got != want {
			t.Errorf("User-Agent = %q, want %q", got, want)
		}
		if r.Header.Get("Accept-Language") != "es" {
			t.Errorf("Accept-Language = %q, want es", r.Header.Get("Accept-Language"))
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"status":"degraded","pending_restart":true,"restart_reason":["config changed"],"version":"1.0","mode":"production"}`)
	}))
	defer server.Close()
	port := server.Listener.Addr().(*net.TCPAddr).Port
	report, body, err := fetchHealthReport(fmt.Sprint(port), "es")
	if err != nil {
		t.Fatalf("fetchHealthReport() error: %v", err)
	}
	if report.Status != "degraded" || !report.PendingRestart {
		t.Fatalf("report = %+v, want degraded pending-restart status", report)
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("health report output is invalid JSON: %s: %v", body, err)
	}
	if payload["status"] != "degraded" || payload["version"] != "1.0" {
		t.Fatalf("health report output is incomplete JSON: %s", body)
	}
}

func TestFetchHealthReportSupportsTLSListener(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got, want := r.Header.Get("User-Agent"), fmt.Sprintf("%s/%s", projectName, Version); got != want {
			t.Errorf("User-Agent = %q, want %q", got, want)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"healthy","version":"1.0","mode":"production"}`)
	}))
	defer server.Close()
	port := server.Listener.Addr().(*net.TCPAddr).Port
	report, _, err := fetchHealthReportWithTLS(fmt.Sprint(port), "en", true)
	if err != nil {
		t.Fatalf("fetchHealthReportWithTLS() error: %v", err)
	}
	if report.Status != "healthy" {
		t.Fatalf("report status = %q, want healthy", report.Status)
	}
}

func TestPersistedCLIUpdateStatusFreshAndStaleResult(t *testing.T) {
	dirs := paths.Directories{DB: t.TempDir()}
	cfg := config.DefaultConfig()
	store, err := db.NewDB(&cfg.Database, dirs.DB)
	if err != nil {
		t.Fatalf("db.NewDB(): %v", err)
	}
	defer func() { _ = store.Close() }()
	state := db.UpdateCheckState{Channel: "stable", CurrentVersion: "1.0.0", LatestVersion: "1.1.0", Available: true, CheckedAt: time.Now().UTC().Add(-time.Hour)}
	if err := db.SaveUpdateCheckState(context.Background(), store, state); err != nil {
		t.Fatalf("SaveUpdateCheckState(): %v", err)
	}
	if _, err := store.ExecContext(context.Background(), `INSERT INTO scheduler_tasks (id, name, schedule, last_status, last_error) VALUES ('update_check', 'Update Check', '0 6 * * *', 'failed', 'network unavailable')`); err != nil {
		t.Fatalf("set scheduler failure: %v", err)
	}
	fresh := persistedCLIUpdateStatus(cfg, dirs, "1.0.0", time.Now().UTC())
	if fresh.Status != "available" || fresh.LastSuccessful != "available" || fresh.TaskStatus != "failed" || fresh.TaskFailure != "network unavailable" {
		t.Fatalf("fresh status = %+v", fresh)
	}
	stale := persistedCLIUpdateStatus(cfg, dirs, "1.0.0", time.Now().UTC().Add(49*time.Hour))
	if stale.Status != "unknown" || stale.LastSuccessful != "available" || stale.TaskStatus != "failed" {
		t.Fatalf("stale status = %+v", stale)
	}
}

func TestAddUpdateStatusToReportPreservesHealthFields(t *testing.T) {
	body, err := addUpdateStatusToReport([]byte(`{"status":"healthy","version":"1.0.0"}`), nil, paths.Directories{}, "1.0.0")
	if err != nil {
		t.Fatalf("addUpdateStatusToReport(): %v", err)
	}
	if !strings.Contains(string(body), `"status": "healthy"`) || !strings.Contains(string(body), `"update"`) || !strings.Contains(string(body), `"unknown"`) {
		t.Fatalf("status report = %s", body)
	}
}

func TestValidColorMode(t *testing.T) {
	for _, value := range []string{"auto", "yes", "no", "on", "off", "true", "false", "enabled", "disabled", "never", "always"} {
		if !ValidColorMode(value) {
			t.Errorf("ValidColorMode(%q) = false", value)
		}
	}
	for _, value := range []string{"", "invalid"} {
		if ValidColorMode(value) {
			t.Errorf("ValidColorMode(%q) = true", value)
		}
	}
}

func TestContactWebhookSecretsUsesCanonicalConfigKey(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Contact.Admin.Webhooks.Telegram = "https://example.test/hook"
	cfg.Server.Contact.Admin.Webhooks.TelegramSecret = "secret"
	for _, secret := range contactWebhookSecrets(cfg) {
		if secret.url != "https://example.test/hook" {
			continue
		}
		if secret.key != "contact.admin.webhooks_telegram_secret" {
			t.Fatalf("generated secret key = %q, want contact.admin.webhooks_telegram_secret", secret.key)
		}
		return
	}
	t.Fatal("configured Telegram webhook secret was not returned")
}

type maintenanceConfigFailWriter struct {
	err error
}

func (writer maintenanceConfigFailWriter) Write([]byte) (int, error) {
	return 0, writer.err
}

func TestWriteMaintenanceConfigShowsSanitizedConfigAndSources(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: \"8080\"\n  operator_token: secret-token-value\n  branding:\n    title: appxxxxxname\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfigFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := writeMaintenanceConfig([]string{"show"}, cfg, paths.Directories{}, &output); err != nil {
		t.Fatalf("writeMaintenanceConfig: %v", err)
	}
	got := output.String()
	if !strings.Contains(got, "source: file (") || !strings.Contains(got, "source: default") {
		t.Fatalf("configuration source labels missing: %s", got)
	}
	if !strings.Contains(got, "operator_token: '********'") || strings.Contains(got, "secret-token-value") {
		t.Fatalf("configuration secret was not sanitized: %s", got)
	}
	if !strings.Contains(got, "title: appxxxxxname") {
		t.Fatalf("non-secret value was changed during masking: %s", got)
	}
}

func TestWriteMaintenanceConfigListsPerStartEnvironment(t *testing.T) {
	t.Setenv("DATABASE_DIR", "/srv/ipgaze/database")
	var output bytes.Buffer
	dirs := paths.Directories{DB: "/srv/ipgaze/database"}
	if err := writeMaintenanceConfig([]string{"show"}, config.DefaultConfig(), dirs, &output); err != nil {
		t.Fatalf("writeMaintenanceConfig: %v", err)
	}
	got := output.String()
	if !strings.Contains(got, "environment:") || !strings.Contains(got, "source: environment") || !strings.Contains(got, "DATABASE_DIR: /srv/ipgaze/database") {
		t.Fatalf("per-start environment value missing: %s", got)
	}
}

func TestWriteMaintenanceConfigReturnsOutputError(t *testing.T) {
	wantErr := io.ErrClosedPipe
	err := writeMaintenanceConfig([]string{"show"}, config.DefaultConfig(), paths.Directories{}, maintenanceConfigFailWriter{err: wantErr})
	if err == nil || !strings.Contains(err.Error(), wantErr.Error()) {
		t.Fatalf("writeMaintenanceConfig error = %v, want %v", err, wantErr)
	}
}

func TestWriteMaintenanceConfigRequiresShowSubcommand(t *testing.T) {
	if err := writeMaintenanceConfig(nil, config.DefaultConfig(), paths.Directories{}, io.Discard); err == nil {
		t.Fatal("writeMaintenanceConfig accepted missing show subcommand")
	}
}

func TestHelpAndShellWritersReturnStdoutErrors(t *testing.T) {
	previous := standardOutput
	standardOutput = func() io.Writer { return maintenanceConfigFailWriter{err: io.ErrClosedPipe} }
	defer func() { standardOutput = previous }()

	cases := []struct {
		name string
		call func() error
	}{
		{"top-level help", func() error { return printHelp("ipgaze", "en") }},
		{"version", func() error { return printVersion("ipgaze", "en") }},
		{"command help", func() error { return writeCommandHelp("maintenance", "ipgaze", "en") }},
		{"maintenance help", func() error { return writeMaintenanceHelp("en", "ipgaze") }},
		{"exit code help", func() error { return printExitCodeHelp("en", commandExitCodeHelp("shell")) }},
		{"shell completions", func() error { return printShellCompletions("ipgaze", "bash", "en") }},
		{"shell init", func() error { return printShellInit("ipgaze", "bash", "en") }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if err := test.call(); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("writer error = %v, want %v", err, io.ErrClosedPipe)
			}
		})
	}
}

func TestShellOutputErrorsUseEXIOERR(t *testing.T) {
	t.Setenv("SHELL", "/bin/bash")
	previousOutput := standardOutput
	previousFlags := flag.CommandLine
	standardOutput = func() io.Writer { return maintenanceConfigFailWriter{err: io.ErrClosedPipe} }
	flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
	defer func() {
		standardOutput = previousOutput
		flag.CommandLine = previousFlags
	}()
	for _, command := range []string{"completions", "init"} {
		err := handleShellCommand(command, "ipgaze", "en")
		if ResolveExitCode(err, 0) != exIoErr || !errors.Is(err, io.ErrClosedPipe) {
			t.Errorf("handleShellCommand(%q) = %v, want EX_IOERR wrapping closed pipe", command, err)
		}
	}
}

func TestStdoutFailureMessage(t *testing.T) {
	var stderr bytes.Buffer
	if err := writeStdoutFailure(&stderr, io.ErrClosedPipe); err != nil {
		t.Fatalf("writeStdoutFailure: %v", err)
	}
	if got, want := stderr.String(), "Error: cannot write to standard output: io: read/write on closed pipe\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
}

func TestConfigSourceHonorsFlagAndEnvironmentPrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: \"8000\"\noutput:\n  color: false\n  emoji: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfigFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PORT", "8080")
	t.Setenv("IPGAZE_OUTPUT_COLOR", "true")
	t.Setenv("IPGAZE_OUTPUT_EMOJI", "true")

	previousFlags := flag.CommandLine
	flag.CommandLine = flag.NewFlagSet("precedence", flag.ContinueOnError)
	defer func() { flag.CommandLine = previousFlags }()
	for _, path := range []string{"server.port", "output.color", "output.emoji"} {
		layer, source := configLayerForKey(cfg, path)
		if layer != "environment" {
			t.Errorf("configLayerForKey(%q) = (%q, %q), want environment source", path, layer, source)
		}
	}

	flag.CommandLine.String("port", "", "")
	flag.CommandLine.String("color", "", "")
	if err := flag.CommandLine.Set("port", "9090"); err != nil {
		t.Fatal(err)
	}
	if err := flag.CommandLine.Set("color", "off"); err != nil {
		t.Fatal(err)
	}
	if layer, source := configLayerForKey(cfg, "server.port"); layer != "flag" || source != "port" {
		t.Errorf("port source = (%q, %q), want (flag, port)", layer, source)
	}
	if layer, source := configLayerForKey(cfg, "output.color"); layer != "flag" || source != "color" {
		t.Errorf("color source = (%q, %q), want (flag, color)", layer, source)
	}
	if layer, source := configLayerForKey(cfg, "output.emoji"); layer != "environment" || source != "IPGAZE_OUTPUT_EMOJI" {
		t.Errorf("emoji source = (%q, %q), want environment source", layer, source)
	}
}

func TestUpdateHelpReturnsStdoutWriteErrors(t *testing.T) {
	previous := standardOutput
	standardOutput = func() io.Writer { return maintenanceConfigFailWriter{err: io.ErrClosedPipe} }
	defer func() { standardOutput = previous }()
	if err := writeUpdateHelpText("en", "Update help"); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("writeUpdateHelpText error = %v, want %v", err, io.ErrClosedPipe)
	}
}
