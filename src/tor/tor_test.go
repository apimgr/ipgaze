package tor

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cretz/bine/control"
)

func TestHealthCheckContextHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	manager := &TorManager{}
	if err := manager.HealthCheckContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("HealthCheckContext error = %v, want context.Canceled", err)
	}
}

// makeTempDirs creates a temp config/data dir pair for testing.
func makeTempDirs(t *testing.T) (configDir, dataDir string) {
	t.Helper()
	base, err := os.MkdirTemp(filepath.Join(os.TempDir(), "apimgr"), "ipgaze-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(base); err != nil {
			t.Errorf("remove temp base: %v", err)
		}
	})
	configDir = filepath.Join(base, "config")
	dataDir = filepath.Join(base, "data")
	return configDir, dataDir
}

// defaultCfg returns a minimal TorServiceConfig pointing at temp dirs.
func defaultCfg(t *testing.T) TorServiceConfig {
	t.Helper()
	configDir, dataDir := makeTempDirs(t)
	return TorServiceConfig{
		ConfigDir:   configDir,
		DataDir:     dataDir,
		VirtualPort: 8080,
	}
}

func init() {
	if err := os.MkdirAll(filepath.Join(os.TempDir(), "apimgr"), 0o755); err != nil {
		panic(err)
	}
}

// ---------------------------------------------------------------------------
// NewTorManager
// ---------------------------------------------------------------------------

func TestNewManager_ReturnsNonNil(t *testing.T) {
	cfg := defaultCfg(t)
	m := NewTorManager(cfg)
	if m == nil {
		t.Fatal("NewTorManager returned nil")
	}
}

func TestNewManager_StoresConfig(t *testing.T) {
	cfg := defaultCfg(t)
	cfg.VirtualPort = 9001
	m := NewTorManager(cfg)
	if m.cfg.VirtualPort != 9001 {
		t.Errorf("VirtualPort = %d, want 9001", m.cfg.VirtualPort)
	}
}

func TestNewManager_InitialState(t *testing.T) {
	m := NewTorManager(defaultCfg(t))
	if m.running {
		t.Error("running should be false after NewTorManager")
	}
	if m.svc != nil {
		t.Error("svc should be nil after NewTorManager")
	}
}

func TestServiceGetInfoTimesOutWhenControlPortStopsResponding(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close(); _ = serverConn.Close() })

	serverRead := make(chan struct{})
	go func() {
		defer close(serverRead)
		_, _ = bufio.NewReader(serverConn).ReadString('\n')
		<-time.After(100 * time.Millisecond)
	}()

	svc := &service{ctrl: control.NewConn(textproto.NewConn(clientConn)), controlConn: clientConn}
	started := time.Now()
	_, err := svc.getInfo(20*time.Millisecond, "version")
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("getInfo error = %v, want a network timeout", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("getInfo took %s after the deadline", elapsed)
	}
	<-serverRead
}

// ---------------------------------------------------------------------------
// IsAvailable
// ---------------------------------------------------------------------------

func TestIsAvailable_ExplicitBinary_Exists(t *testing.T) {
	tmp, err := os.CreateTemp(os.TempDir(), "fake-tor-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatalf("Close temp file: %v", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()

	cfg := defaultCfg(t)
	cfg.Binary = tmp.Name()
	m := NewTorManager(cfg)
	if !m.IsAvailable() {
		t.Error("IsAvailable() = false, want true for existing binary")
	}
}

func TestIsAvailable_ExplicitBinary_Missing(t *testing.T) {
	cfg := defaultCfg(t)
	cfg.Binary = "/nonexistent/path/to/tor-binary-xyz"
	m := NewTorManager(cfg)
	if m.IsAvailable() {
		t.Error("IsAvailable() = true, want false for missing binary")
	}
}

func TestIsAvailable_AutoDetect_NoBinary(t *testing.T) {
	cfg := defaultCfg(t)
	cfg.Binary = ""
	m := NewTorManager(cfg)
	// We cannot assert a definite value here because the test host may or
	// may not have Tor installed; we just ensure it doesn't panic.
	_ = m.IsAvailable()
}

// ---------------------------------------------------------------------------
// IsRunning / GetHostname / Status before Start
// ---------------------------------------------------------------------------

func TestIsRunning_InitiallyFalse(t *testing.T) {
	m := NewTorManager(defaultCfg(t))
	if m.IsRunning() {
		t.Error("IsRunning() = true before Start, want false")
	}
}

func TestGetHostname_EmptyBeforeStart(t *testing.T) {
	m := NewTorManager(defaultCfg(t))
	if h := m.GetHostname(); h != "" {
		t.Errorf("GetHostname() = %q before Start, want empty string", h)
	}
}

func TestStatus_UnavailableWhenNoBinaryAndNotRunning(t *testing.T) {
	cfg := defaultCfg(t)
	cfg.Binary = "/nonexistent/tor-binary-xyz"
	m := NewTorManager(cfg)
	s := m.Status()
	if s != "unavailable" {
		t.Errorf("Status() = %q, want %q", s, "unavailable")
	}
}

func TestStatus_StoppedWhenBinaryExistsButNotRunning(t *testing.T) {
	tmp, err := os.CreateTemp(os.TempDir(), "fake-tor-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatalf("Close temp file: %v", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()

	cfg := defaultCfg(t)
	cfg.Binary = tmp.Name()
	m := NewTorManager(cfg)
	s := m.Status()
	if s != "stopped" {
		t.Errorf("Status() = %q, want %q", s, "stopped")
	}
}

// ---------------------------------------------------------------------------
// Stop (no-op when not running)
// ---------------------------------------------------------------------------

func TestStop_WhenNotRunning_ReturnsNil(t *testing.T) {
	m := NewTorManager(defaultCfg(t))
	if err := m.Stop(); err != nil {
		t.Errorf("Stop() when not running returned error: %v", err)
	}
}

func TestStop_WhenAlreadyStopped_IsIdempotent(t *testing.T) {
	m := NewTorManager(defaultCfg(t))
	if err := m.Stop(); err != nil {
		t.Errorf("first Stop() error: %v", err)
	}
	if err := m.Stop(); err != nil {
		t.Errorf("second Stop() error: %v", err)
	}
}

func TestStopCancelsTorMonitor(t *testing.T) {
	m := NewTorManager(defaultCfg(t))
	m.ensureMonitor()
	m.mu.RLock()
	monitorStarted := m.monitorCancel != nil
	m.mu.RUnlock()
	if !monitorStarted {
		t.Fatal("ensureMonitor() did not start a cancellable monitor")
	}
	if err := m.Stop(); err != nil {
		t.Fatalf("Stop(): %v", err)
	}
	m.mu.RLock()
	monitorStopped := m.monitorCancel == nil
	m.mu.RUnlock()
	if !monitorStopped {
		t.Fatal("Stop() retained the monitor cancellation handle")
	}
}

func TestRunTorRecoveryAttemptsUsesThreeScheduledRetries(t *testing.T) {
	wantDelays := []time.Duration{5 * time.Second, 15 * time.Second, 45 * time.Second}
	var gotDelays []time.Duration
	restarts := 0
	recovered := runTorRecoveryAttempts(
		context.Background(),
		func(_ context.Context, delay time.Duration) bool {
			gotDelays = append(gotDelays, delay)
			return true
		},
		func() error {
			restarts++
			return errors.New("still unavailable")
		},
		func() bool { return false },
	)
	if recovered {
		t.Fatal("runTorRecoveryAttempts() recovered after all retries failed")
	}
	if restarts != 3 {
		t.Fatalf("restart attempts = %d, want 3", restarts)
	}
	if len(gotDelays) != len(wantDelays) {
		t.Fatalf("retry delays = %v, want %v", gotDelays, wantDelays)
	}
	for i := range wantDelays {
		if gotDelays[i] != wantDelays[i] {
			t.Errorf("retry delay %d = %s, want %s", i+1, gotDelays[i], wantDelays[i])
		}
	}
}

func TestRunTorRecoveryAttemptsStopsAfterRecovery(t *testing.T) {
	waits, restarts := 0, 0
	recovered := runTorRecoveryAttempts(
		context.Background(),
		func(context.Context, time.Duration) bool { waits++; return true },
		func() error { restarts++; return nil },
		func() bool { return restarts == 2 },
	)
	if !recovered {
		t.Fatal("runTorRecoveryAttempts() did not report successful recovery")
	}
	if waits != 2 || restarts != 2 {
		t.Fatalf("waits/restarts = %d/%d, want 2/2", waits, restarts)
	}
}

func TestRunTorRecoveryAttemptsHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	restarts := 0
	recovered := runTorRecoveryAttempts(
		ctx,
		func(context.Context, time.Duration) bool { return false },
		func() error { restarts++; return nil },
		func() bool { return false },
	)
	if recovered || restarts != 0 {
		t.Fatalf("recovered/restarts = %t/%d, want false/0", recovered, restarts)
	}
}

// ---------------------------------------------------------------------------
// Start (binary missing → graceful no-op)
// ---------------------------------------------------------------------------

func TestStart_WhenBinaryMissing_ReturnsNil(t *testing.T) {
	cfg := defaultCfg(t)
	cfg.Binary = "/nonexistent/tor-binary-xyz"
	m := NewTorManager(cfg)
	if err := m.Start(); err != nil {
		t.Errorf("Start() with missing binary returned error: %v", err)
	}
	if m.IsRunning() {
		t.Error("IsRunning() = true after Start with missing binary, want false")
	}
}

func TestStart_WhenAlreadyRunning_IsIdempotent(t *testing.T) {
	m := NewTorManager(defaultCfg(t))
	m.mu.Lock()
	m.running = true
	m.mu.Unlock()

	if err := m.Start(); err != nil {
		t.Errorf("Start() when already running returned error: %v", err)
	}
	if !m.IsRunning() {
		t.Error("IsRunning() = false after idempotent Start, want true")
	}

	m.mu.Lock()
	m.running = false
	m.mu.Unlock()
}

func TestStart_WithNonExecutableBinary_ReturnsError(t *testing.T) {
	tmp, err := os.CreateTemp(os.TempDir(), "fake-tor-noexec-start-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatalf("Close temp file: %v", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()

	cfg := defaultCfg(t)
	cfg.Binary = tmp.Name()
	m := NewTorManager(cfg)

	// The binary exists so IsAvailable() returns true, startDedicated runs and fails.
	err = m.Start()
	if err == nil {
		t.Fatal("Start() with non-executable binary returned nil error, want error")
	}
}

func TestStatus_ErrorAfterFailedStart(t *testing.T) {
	tmp, err := os.CreateTemp(os.TempDir(), "fake-tor-noexec-status-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatalf("Close temp file: %v", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()

	cfg := defaultCfg(t)
	cfg.Binary = tmp.Name()
	m := NewTorManager(cfg)

	if err := m.Start(); err == nil {
		t.Fatal("Start() with non-executable binary returned nil error, want error")
	}

	s := m.Status()
	if !strings.HasPrefix(s, "error:") {
		t.Errorf("Status() after failed Start = %q, want prefix %q", s, "error:")
	}
}

func TestStop_ClearsLastErrAfterFailedStart(t *testing.T) {
	tmp, err := os.CreateTemp(os.TempDir(), "fake-tor-noexec-stopclear-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatalf("Close temp file: %v", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()

	cfg := defaultCfg(t)
	cfg.Binary = tmp.Name()
	m := NewTorManager(cfg)

	if err := m.Start(); err == nil {
		t.Fatal("Start() with non-executable binary returned nil error, want error")
	}
	if err := m.Stop(); err != nil {
		t.Errorf("Stop() after failed Start returned error: %v", err)
	}

	s := m.Status()
	if s != "stopped" {
		t.Errorf("Status() after Stop() = %q, want %q (lastErr should be cleared)", s, "stopped")
	}
}

func TestShortErrMsg_ShortMessagePassesThrough(t *testing.T) {
	err := &testError{msg: "permission denied"}
	if got := shortErrMsg(err); got != "permission denied" {
		t.Errorf("shortErrMsg() = %q, want %q", got, "permission denied")
	}
}

func TestShortErrMsg_TruncatesLongMessage(t *testing.T) {
	long := strings.Repeat("x", 200)
	got := shortErrMsg(&testError{msg: long})
	if len(got) > 130 {
		t.Errorf("shortErrMsg() length = %d, want <= 130 (truncated)", len(got))
	}
	if !strings.HasSuffix(got, "…") {
		t.Errorf("shortErrMsg() = %q, want truncated with ellipsis suffix", got)
	}
}

func TestShortErrMsg_StripsNewlines(t *testing.T) {
	got := shortErrMsg(&testError{msg: "line one\nline two"})
	if strings.Contains(got, "\n") {
		t.Errorf("shortErrMsg() = %q, want no newlines", got)
	}
}

// testError is a minimal error implementation for shortErrMsg tests.
type testError struct{ msg string }

func (e *testError) Error() string { return e.msg }

// ---------------------------------------------------------------------------
// GetInfo
// ---------------------------------------------------------------------------

func TestGetInfo_DefaultState(t *testing.T) {
	cfg := defaultCfg(t)
	cfg.Binary = "/nonexistent/tor-binary-xyz"
	m := NewTorManager(cfg)
	info := m.GetInfo()

	if info.Running {
		t.Error("Info.Running = true before Start, want false")
	}
	if info.Hostname != "" {
		t.Errorf("Info.Hostname = %q before Start, want empty", info.Hostname)
	}
	if info.Status != "unavailable" {
		t.Errorf("Info.Status = %q, want %q", info.Status, "unavailable")
	}
	if info.Enabled {
		t.Error("Info.Enabled = true with missing binary, want false")
	}
}

func TestGetInfo_EnabledWhenBinaryExists(t *testing.T) {
	tmp, err := os.CreateTemp(os.TempDir(), "fake-tor-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatalf("Close temp file: %v", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()

	cfg := defaultCfg(t)
	cfg.Binary = tmp.Name()
	m := NewTorManager(cfg)
	info := m.GetInfo()
	if !info.Enabled {
		t.Error("Info.Enabled = false with existing binary, want true")
	}
}

func TestGetInfo_WithRunningService(t *testing.T) {
	cfg := defaultCfg(t)
	cfg.Binary = "/nonexistent/tor-binary-xyz"
	m := NewTorManager(cfg)
	m.mu.Lock()
	m.running = true
	m.svc = &service{onionAddress: "myonionservice1234567890abcd.onion"}
	m.mu.Unlock()

	info := m.GetInfo()
	if !info.Running {
		t.Error("Info.Running = false, want true")
	}
	if info.Hostname != "myonionservice1234567890abcd.onion" {
		t.Errorf("Info.Hostname = %q, want %q", info.Hostname, "myonionservice1234567890abcd.onion")
	}

	m.mu.Lock()
	m.running = false
	m.svc = nil
	m.mu.Unlock()
}

func TestUnavailableHealthProjectionHidesActiveAddress(t *testing.T) {
	m := NewTorManager(TorServiceConfig{})
	m.running = true
	m.svc = &service{onionAddress: "example.onion"}
	m.healthErr = errors.New("control connection failed")

	if m.IsRunning() {
		t.Fatal("IsRunning() = true while health probe is failing")
	}
	if got := m.GetHostname(); got != "" {
		t.Fatalf("GetHostname() = %q while unavailable, want empty", got)
	}
	if got := m.Status(); !strings.HasPrefix(got, "error:") {
		t.Fatalf("Status() = %q, want an internal error state", got)
	}
}

func TestAddressHandlerReceivesStartupIdentity(t *testing.T) {
	m := NewTorManager(TorServiceConfig{})
	const address = "example.onion"
	m.publishAddress(address)
	if got := m.WaitForAddress(time.Second); got != address {
		t.Fatalf("WaitForAddress() = %q, want %q", got, address)
	}
	var received string
	m.AddAddressHandler(func(value string) { received = value })
	if received != address {
		t.Fatalf("address handler received %q, want %q", received, address)
	}
}

// ---------------------------------------------------------------------------
// GetHTTPClient
// ---------------------------------------------------------------------------

func TestGetHTTPClient_NoTor_ReturnsPlainClient(t *testing.T) {
	m := NewTorManager(defaultCfg(t))
	client := m.GetHTTPClient(false)
	if client == nil {
		t.Fatal("GetHTTPClient(false) returned nil")
	}
	if _, ok := client.Transport.(*http.Transport); ok {
		t.Error("expected plain client without custom transport")
	}
}

func TestGetHTTPClient_UseTorTrue_SvcNilFailsClosed(t *testing.T) {
	m := NewTorManager(defaultCfg(t))
	client := m.GetHTTPClient(true)
	if client == nil {
		t.Fatal("GetHTTPClient(true) with nil svc returned nil")
	}
	if _, ok := client.Transport.(*http.Transport); !ok {
		t.Fatalf("transport = %T, want managed HTTP transport", client.Transport)
	}
	request, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Do(request); err == nil || !strings.Contains(err.Error(), "tor outbound routing is enabled but unavailable") {
		t.Fatal("Tor-unavailable transport unexpectedly allowed a direct request")
	}
}

func TestGetHTTPClient_PlainClientTimeout(t *testing.T) {
	m := NewTorManager(defaultCfg(t))
	client := m.GetHTTPClient(false)
	if client.Timeout.Seconds() != 30 {
		t.Errorf("plain client Timeout = %v, want 30s", client.Timeout)
	}
}

func TestGetHTTPClient_WithNilDialerFailsClosed(t *testing.T) {
	m := NewTorManager(defaultCfg(t))
	m.mu.Lock()
	m.running = true
	m.svc = &service{onionAddress: "fakeonionid.onion", dialer: nil}
	m.mu.Unlock()

	// A Tor-routed request must never silently fall back to a direct connection.
	client := m.GetHTTPClient(true)
	if client == nil {
		t.Fatal("GetHTTPClient(true) returned nil")
	}
	if _, ok := client.Transport.(*http.Transport); !ok {
		t.Fatalf("transport = %T, want managed HTTP transport", client.Transport)
	}
	request, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Do(request); err == nil || !strings.Contains(err.Error(), "tor outbound routing is enabled but unavailable") {
		t.Fatalf("request error = %v, want unavailable Tor error", err)
	}

	m.mu.Lock()
	m.running = false
	m.svc = nil
	m.mu.Unlock()
}

func TestApplyOutboundTransportPreservesTLSAndFailsClosedWithoutTor(t *testing.T) {
	manager := NewTorManager(defaultCfg(t))
	SetOutboundHTTPClient(manager.GetHTTPClient(true))
	t.Cleanup(func() { SetOutboundHTTPClient(nil) })
	roots := x509.NewCertPool()
	directDialCalled := false
	base := &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			directDialCalled = true
			return nil, errors.New("direct transport used")
		},
		TLSClientConfig:       &tls.Config{RootCAs: roots, ServerName: "acme.example"},
		TLSHandshakeTimeout:   11 * time.Second,
		ResponseHeaderTimeout: 17 * time.Second,
	}
	client := &http.Client{Transport: base}
	if err := ApplyOutboundTransport(client); err != nil {
		t.Fatal(err)
	}
	routed, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", client.Transport)
	}
	if routed == base || routed.TLSClientConfig == nil || routed.TLSClientConfig.RootCAs != roots || routed.TLSClientConfig.ServerName != "acme.example" {
		t.Fatal("Tor configuration did not preserve the original TLS settings")
	}
	if routed.TLSHandshakeTimeout != 11*time.Second || routed.ResponseHeaderTimeout != 17*time.Second {
		t.Fatal("Tor configuration did not preserve the original transport timeouts")
	}
	if routed.Proxy != nil || !routed.DisableKeepAlives {
		t.Fatal("Tor transport must bypass environment proxies and avoid stale pooled connections")
	}
	if _, err := routed.DialContext(context.Background(), "tcp", "example.com:443"); err == nil || !strings.Contains(err.Error(), "tor outbound routing is enabled but unavailable") {
		t.Fatalf("routed dial error = %v, want unavailable Tor error", err)
	}
	if directDialCalled {
		t.Fatal("routed transport used its direct dialer")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestNewHTTPClientUsesConfiguredOutboundTransport(t *testing.T) {
	called := false
	SetOutboundHTTPClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		called = true
		return nil, errors.New("transport used")
	})})
	t.Cleanup(func() { SetOutboundHTTPClient(nil) })
	client := NewHTTPClient(5 * time.Second)
	if client.Timeout != 5*time.Second {
		t.Fatalf("client timeout = %s, want 5s", client.Timeout)
	}
	_, err := client.Get("https://example.com")
	if err == nil || !called {
		t.Fatalf("configured transport was not used: called=%t err=%v", called, err)
	}
}

// ---------------------------------------------------------------------------
// getTorConfig
// ---------------------------------------------------------------------------

func TestGetTorConfig_SafeLoggingTrue(t *testing.T) {
	cfg := TorServiceConfig{SafeLogging: true}
	out := getTorConfig(cfg, "/tmp/hs", 12345)
	if !strings.Contains(out, "SafeLogging 1") {
		t.Errorf("expected SafeLogging 1 in config, got:\n%s", out)
	}
}

func TestGetTorConfig_SafeLoggingFalse(t *testing.T) {
	cfg := TorServiceConfig{SafeLogging: false}
	out := getTorConfig(cfg, "/tmp/hs", 12345)
	if !strings.Contains(out, "SafeLogging 0") {
		t.Errorf("expected SafeLogging 0 in config, got:\n%s", out)
	}
}

func TestGetTorConfig_UseNetworkTrue_SocksAuto(t *testing.T) {
	cfg := TorServiceConfig{UseNetwork: true}
	out := getTorConfig(cfg, "/tmp/hs", 12345)
	if !strings.Contains(out, "SocksPort 127.0.0.1:auto") {
		t.Errorf("expected SocksPort 127.0.0.1:auto with UseNetwork=true, got:\n%s", out)
	}
	if !strings.Contains(out, "SocksPolicy accept 127.0.0.1") {
		t.Errorf("expected SocksPolicy accept 127.0.0.1 with UseNetwork=true, got:\n%s", out)
	}
}

func TestGetTorConfig_UseNetworkFalse_SocksDisabled(t *testing.T) {
	cfg := TorServiceConfig{UseNetwork: false}
	out := getTorConfig(cfg, "/tmp/hs", 12345)
	if !strings.Contains(out, "SocksPort 0") {
		t.Errorf("expected SocksPort 0 with UseNetwork=false, got:\n%s", out)
	}
}

func TestGetTorConfig_DefaultBandwidth(t *testing.T) {
	out := getTorConfig(TorServiceConfig{}, "/tmp/hs", 12345)
	if !strings.Contains(out, "BandwidthRate 1 MB") {
		t.Errorf("expected default BandwidthRate 1 MB, got:\n%s", out)
	}
	if !strings.Contains(out, "BandwidthBurst 2 MB") {
		t.Errorf("expected default BandwidthBurst 2 MB, got:\n%s", out)
	}
}

func TestGetTorConfig_CustomBandwidth(t *testing.T) {
	cfg := TorServiceConfig{BandwidthRate: "5 MB", BandwidthBurst: "10 MB"}
	out := getTorConfig(cfg, "/tmp/hs", 12345)
	if !strings.Contains(out, "BandwidthRate 5 MB") {
		t.Errorf("expected BandwidthRate 5 MB, got:\n%s", out)
	}
	if !strings.Contains(out, "BandwidthBurst 10 MB") {
		t.Errorf("expected BandwidthBurst 10 MB, got:\n%s", out)
	}
}

func TestGetTorConfig_UnlimitedBandwidth_NoAccounting(t *testing.T) {
	cfg := TorServiceConfig{MaxMonthlyBandwidth: "unlimited"}
	out := getTorConfig(cfg, "/tmp/hs", 12345)
	if strings.Contains(out, "AccountingMax") {
		t.Errorf("expected no AccountingMax for unlimited bandwidth, got:\n%s", out)
	}
}

func TestGetTorConfig_EmptyBandwidth_NoAccounting(t *testing.T) {
	cfg := TorServiceConfig{MaxMonthlyBandwidth: ""}
	out := getTorConfig(cfg, "/tmp/hs", 12345)
	if strings.Contains(out, "AccountingMax") {
		t.Errorf("expected no AccountingMax for empty bandwidth, got:\n%s", out)
	}
}

func TestGetTorConfig_MonthlyBandwidthLimit(t *testing.T) {
	cfg := TorServiceConfig{MaxMonthlyBandwidth: "50 GB"}
	out := getTorConfig(cfg, "/tmp/hs", 12345)
	if !strings.Contains(out, "AccountingMax 50 GB") {
		t.Errorf("expected AccountingMax 50 GB, got:\n%s", out)
	}
	if !strings.Contains(out, "AccountingStart month 1 00:00") {
		t.Errorf("expected AccountingStart month 1 00:00, got:\n%s", out)
	}
}

func TestGetTorConfig_AlwaysHasControlPort(t *testing.T) {
	out := getTorConfig(TorServiceConfig{}, "/tmp/hs", 12345)
	if !strings.Contains(out, "ControlPort 127.0.0.1:auto") {
		t.Errorf("expected ControlPort 127.0.0.1:auto in config, got:\n%s", out)
	}
	for _, directive := range []string{"ControlPortWriteToFile", "CookieAuthentication 1", "DisableNetwork 1", "__OwningControllerProcess"} {
		if !strings.Contains(out, directive) {
			t.Errorf("torrc missing required startup directive %q:\n%s", directive, out)
		}
	}
}

func TestParseControlPortFileRequiresCompleteValidLoopbackLine(t *testing.T) {
	for _, test := range []struct {
		name string
		data string
		want string
	}{
		{name: "valid", data: "PORT=127.0.0.1:12345\n", want: "127.0.0.1:12345"},
		{name: "partial", data: "PORT=127.0.0.1:12345"},
		{name: "empty", data: ""},
		{name: "wrong host", data: "PORT=0.0.0.0:12345\n"},
		{name: "zero port", data: "PORT=127.0.0.1:0\n"},
		{name: "port overflow", data: "PORT=127.0.0.1:65536\n"},
		{name: "crlf", data: "PORT=127.0.0.1:12345\r\n"},
		{name: "multiple lines", data: "PORT=127.0.0.1:12345\nextra\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, ok := parseControlPortFile([]byte(test.data))
			if test.want == "" {
				if ok {
					t.Fatalf("parseControlPortFile(%q) accepted as %q", test.data, got)
				}
				return
			}
			if !ok || got != test.want {
				t.Fatalf("parseControlPortFile(%q) = %q, %t; want %q, true", test.data, got, ok, test.want)
			}
		})
	}
}

func TestWaitControlPortWaitsForCompleteFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control-port")
	if err := os.WriteFile(path, []byte("PORT=127.0.0.1:"), 0o600); err != nil {
		t.Fatal(err)
	}
	child := &managedTorProcess{done: make(chan struct{}), stderr: &tailBuffer{}}
	writeErr := make(chan error, 1)
	go func() {
		time.Sleep(5 * time.Second)
		if err := os.WriteFile(path, []byte("PORT=127.0.0.1:12345\n"), 0o600); err != nil {
			writeErr <- err
			return
		}
		writeErr <- nil
	}()
	address, err := waitControlPort(context.Background(), child, path, 7*time.Second)
	if err != nil {
		t.Fatalf("waitControlPort: %v", err)
	}
	if address != "127.0.0.1:12345" {
		t.Fatalf("control address = %q, want 127.0.0.1:12345", address)
	}
	if err := <-writeErr; err != nil {
		t.Fatal(err)
	}
}

func TestStartDedicatedBootstrapTimeoutStopsChild(t *testing.T) {
	base := t.TempDir()
	cfg := TorServiceConfig{
		ConfigDir:        filepath.Join(base, "config"),
		DataDir:          filepath.Join(base, "data"),
		StartupTimeout:   2,
		BootstrapTimeout: 1,
	}
	m := NewTorManager(cfg)
	controlLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = controlLn.Close() }()
	var child *managedTorProcess
	m.spawn = func(context.Context, string, string) (*managedTorProcess, error) {
		cmd := exec.Command("sleep", "30")
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		child = &managedTorProcess{cmd: cmd, done: make(chan struct{}), stderr: &tailBuffer{}}
		t.Cleanup(func() {
			if child != nil && child.cmd != nil {
				_ = child.cmd.Process.Kill()
			}
		})
		go func() {
			child.mu.Lock()
			child.waitErr = cmd.Wait()
			child.mu.Unlock()
			close(child.done)
		}()
		port := controlLn.Addr().(*net.TCPAddr).Port
		if err := os.WriteFile(filepath.Join(cfg.DataDir, "tor", "control_port"), []byte(fmt.Sprintf("PORT=127.0.0.1:%d\n", port)), 0o600); err != nil {
			_ = cmd.Process.Kill()
			return nil, err
		}
		return child, nil
	}
	m.controlDial = func(context.Context, string) (*control.Conn, net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer func() { _ = server.Close() }()
			reader := bufio.NewReader(server)
			for {
				line, readErr := reader.ReadString('\n')
				if readErr != nil {
					return
				}
				if strings.HasPrefix(line, "SIGNAL SHUTDOWN") && child != nil && child.cmd != nil {
					_ = child.cmd.Process.Kill()
				}
				_, _ = server.Write([]byte("250 OK\r\n"))
			}
		}()
		return control.NewConn(textproto.NewConn(client)), client, nil
	}
	_, err = m.startDedicated(context.Background())
	if err == nil || !strings.Contains(err.Error(), "context deadline exceeded") {
		t.Fatalf("startDedicated() error = %v, want bootstrap timeout", err)
	}
	if child == nil {
		t.Fatal("fake Tor child was not started")
	}
	select {
	case <-child.done:
	case <-time.After(2 * time.Second):
		t.Fatal("Tor child remained alive after bootstrap timeout")
	}
}

func TestStartDedicatedRetriesCookieAuthenticationOnce(t *testing.T) {
	base := t.TempDir()
	cfg := TorServiceConfig{
		ConfigDir:      filepath.Join(base, "config"),
		DataDir:        filepath.Join(base, "data"),
		StartupTimeout: 2,
	}
	m := NewTorManager(cfg)
	dials := 0
	spawns := 0
	seenCookieState := make([]bool, 0, 2)
	dataDir := filepath.Join(cfg.DataDir, "tor")
	controlLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = controlLn.Close() }()
	m.spawn = func(context.Context, string, string) (*managedTorProcess, error) {
		spawns++
		_, err := os.Stat(filepath.Join(dataDir, "control_auth_cookie"))
		seenCookieState = append(seenCookieState, err == nil)
		if err := os.WriteFile(filepath.Join(dataDir, "control_auth_cookie"), []byte("cookie"), 0o600); err != nil {
			return nil, err
		}
		port := controlLn.Addr().(*net.TCPAddr).Port
		if err := os.WriteFile(filepath.Join(dataDir, "control_port"), []byte(fmt.Sprintf("PORT=127.0.0.1:%d\n", port)), 0o600); err != nil {
			return nil, err
		}
		if spawns == 2 {
			hostname := strings.Repeat("a", 56) + ".onion\n"
			if err := os.WriteFile(filepath.Join(dataDir, "site", "hostname"), []byte(hostname), 0o600); err != nil {
				return nil, err
			}
		}
		return &managedTorProcess{done: make(chan struct{}), stderr: &tailBuffer{}}, nil
	}
	m.controlDial = func(context.Context, string) (*control.Conn, net.Conn, error) {
		dials++
		if dials == 1 {
			return nil, nil, errors.New("515 Authentication failed")
		}
		client, server := net.Pipe()
		go func() {
			defer func() { _ = server.Close() }()
			reader := bufio.NewReader(server)
			for {
				line, readErr := reader.ReadString('\n')
				if readErr != nil {
					return
				}
				switch {
				case strings.HasPrefix(line, "SETEVENTS "), strings.HasPrefix(line, "SETCONF "), strings.HasPrefix(line, "SIGNAL "), strings.HasPrefix(line, "QUIT"):
					_, _ = server.Write([]byte("250 OK\r\n"))
				case strings.HasPrefix(line, "GETINFO status/bootstrap-phase"):
					_, _ = server.Write([]byte("250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"\r\n250 OK\r\n"))
				default:
					_, _ = server.Write([]byte("510 Unrecognized command\r\n"))
				}
			}
		}()
		return control.NewConn(textproto.NewConn(client)), client, nil
	}
	svc, err := m.startDedicated(context.Background())
	if err != nil {
		t.Fatalf("startDedicated() after cookie retry: %v", err)
	}
	if dials != 2 || spawns != 2 {
		t.Fatalf("control authentication attempts/process starts = %d/%d, want exactly 2/2", dials, spawns)
	}
	if len(seenCookieState) != 2 || seenCookieState[0] || seenCookieState[1] {
		t.Fatalf("cookie existed before process starts: %v, want stale cookie absent for both attempts", seenCookieState)
	}
	if svc.onionAddress != strings.Repeat("a", 56)+".onion" {
		t.Fatalf("retried onion address = %q, want valid address from replacement process", svc.onionAddress)
	}
	_ = svc.ctrl.Close()
	_ = svc.backendLn.Close()
}

func TestWaitControlPortTimesOutOnPartialFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control-port")
	if err := os.WriteFile(path, []byte("PORT=127.0.0.1:"), 0o600); err != nil {
		t.Fatal(err)
	}
	child := &managedTorProcess{done: make(chan struct{}), stderr: &tailBuffer{}}
	err := func() error {
		_, err := waitControlPort(context.Background(), child, path, 30*time.Millisecond)
		return err
	}()
	if err == nil || !strings.Contains(err.Error(), "control_port file not ready") {
		t.Fatalf("waitControlPort error = %v, want not-ready timeout", err)
	}
}

func TestWaitControlPortFailsWhenChildExits(t *testing.T) {
	child := &managedTorProcess{done: make(chan struct{}), stderr: &tailBuffer{}}
	child.mu.Lock()
	child.waitErr = errors.New("exit status 1")
	child.mu.Unlock()
	_, _ = child.stderr.Write([]byte("tor failed to bind\n"))
	close(child.done)
	_, err := waitControlPort(context.Background(), child, filepath.Join(t.TempDir(), "missing"), time.Second)
	if err == nil || !strings.Contains(err.Error(), "tor failed to bind") {
		t.Fatalf("waitControlPort error = %v, want child stderr", err)
	}
}

func TestWaitControlPortHonorsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	child := &managedTorProcess{done: make(chan struct{}), stderr: &tailBuffer{}}
	_, err := waitControlPort(ctx, child, filepath.Join(t.TempDir(), "missing"), time.Second)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("waitControlPort error = %v, want context canceled", err)
	}
}

func TestRemoveStaleControlPort(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control-port")
	if err := os.WriteFile(path, []byte("PORT=127.0.0.1:12\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeStaleControlPort(path); err != nil {
		t.Fatalf("removeStaleControlPort: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale file still exists: %v", err)
	}
}

func TestGetTorConfig_NoExitRelay(t *testing.T) {
	out := getTorConfig(TorServiceConfig{}, "/tmp/hs", 12345)
	if !strings.Contains(out, "ExitRelay 0") {
		t.Errorf("expected ExitRelay 0 in config, got:\n%s", out)
	}
	if !strings.Contains(out, "ExitPolicy reject *:*") {
		t.Errorf("expected ExitPolicy reject *:* in config, got:\n%s", out)
	}
}

func TestGetTorConfig_DisablesRelayPorts(t *testing.T) {
	out := getTorConfig(TorServiceConfig{}, "/tmp/hs", 12345)
	if !strings.Contains(out, "ORPort 0") {
		t.Errorf("expected ORPort 0 in config, got:\n%s", out)
	}
	if !strings.Contains(out, "DirPort 0") {
		t.Errorf("expected DirPort 0 in config, got:\n%s", out)
	}
	if !strings.Contains(out, "PublishServerDescriptor 0") {
		t.Errorf("expected PublishServerDescriptor 0 in config, got:\n%s", out)
	}
}

func TestGetTorConfig_MaxClientCircuitsPending(t *testing.T) {
	if out := getTorConfig(TorServiceConfig{}, "/tmp/hs", 12345); !strings.Contains(out, "MaxClientCircuitsPending 32") {
		t.Fatalf("default max circuits directive missing:\n%s", out)
	}
	if out := getTorConfig(TorServiceConfig{MaxCircuits: 64}, "/tmp/hs", 12345); !strings.Contains(out, "MaxClientCircuitsPending 64") {
		t.Fatalf("configured max circuits directive missing:\n%s", out)
	}
}

func TestGetTorConfig_DisableDebuggerAttachment(t *testing.T) {
	out := getTorConfig(TorServiceConfig{}, "/tmp/hs", 12345)
	if !strings.Contains(out, "DisableDebuggerAttachment 1") {
		t.Errorf("expected DisableDebuggerAttachment 1 in config, got:\n%s", out)
	}
}

func TestGetTorConfig_FetchDirEarly(t *testing.T) {
	out := getTorConfig(TorServiceConfig{}, "/tmp/hs", 12345)
	if !strings.Contains(out, "FetchDirInfoEarly 1") {
		t.Errorf("expected FetchDirInfoEarly 1 in config, got:\n%s", out)
	}
	if !strings.Contains(out, "FetchDirInfoExtraEarly 1") {
		t.Errorf("expected FetchDirInfoExtraEarly 1 in config, got:\n%s", out)
	}
}

func TestGetTorConfig_IsNonEmpty(t *testing.T) {
	out := getTorConfig(TorServiceConfig{}, "/tmp/hs", 12345)
	if strings.TrimSpace(out) == "" {
		t.Error("getTorConfig() returned empty string")
	}
}

func TestGetTorConfig_SingleHopModeDisabled(t *testing.T) {
	out := getTorConfig(TorServiceConfig{}, "/tmp/hs", 12345)
	if !strings.Contains(out, "HiddenServiceSingleHopMode 0") {
		t.Errorf("expected HiddenServiceSingleHopMode 0 in config, got:\n%s", out)
	}
}

func TestGetTorConfig_MaxCircuitDirtiness(t *testing.T) {
	out := getTorConfig(TorServiceConfig{}, "/tmp/hs", 12345)
	if !strings.Contains(out, "MaxCircuitDirtiness 600") {
		t.Errorf("expected MaxCircuitDirtiness 600 in config, got:\n%s", out)
	}
}

func TestGetTorConfig_DeclaresHiddenServiceDir(t *testing.T) {
	out := getTorConfig(TorServiceConfig{}, "/tmp/tor-hs-dir", 55555)
	if !strings.Contains(out, "HiddenServiceDir /tmp/tor-hs-dir") {
		t.Errorf("expected HiddenServiceDir /tmp/tor-hs-dir in config, got:\n%s", out)
	}
	if !strings.Contains(out, "HiddenServiceVersion 3") {
		t.Errorf("expected HiddenServiceVersion 3 in config, got:\n%s", out)
	}
	if !strings.Contains(out, "HiddenServicePort 80 127.0.0.1:55555") {
		t.Errorf("expected HiddenServicePort 80 127.0.0.1:55555 in config, got:\n%s", out)
	}
	if !strings.Contains(out, "HiddenServiceExportCircuitID haproxy") {
		t.Errorf("expected HiddenServiceExportCircuitID haproxy in config, got:\n%s", out)
	}
}

func TestGetTorConfig_CustomVirtualPort(t *testing.T) {
	cfg := TorServiceConfig{VirtualPort: 8443}
	out := getTorConfig(cfg, "/tmp/hs", 55555)
	if !strings.Contains(out, "HiddenServicePort 8443 127.0.0.1:55555") {
		t.Errorf("expected HiddenServicePort 8443 127.0.0.1:55555 in config, got:\n%s", out)
	}
}

func TestGetTorConfig_NoADDONION(t *testing.T) {
	out := getTorConfig(TorServiceConfig{}, "/tmp/hs", 12345)
	if strings.Contains(out, "ADD_ONION") {
		t.Errorf("torrc must never reference ADD_ONION (spec requires HiddenServiceDir), got:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// ensureTorDirs
// ---------------------------------------------------------------------------

func TestEnsureTorDirs_CreatesAllDirs(t *testing.T) {
	configDir, dataDir := makeTempDirs(t)
	if err := ensureTorDirs(configDir, dataDir); err != nil {
		t.Fatalf("ensureTorDirs() error: %v", err)
	}

	expected := []string{
		filepath.Join(configDir, "tor"),
		filepath.Join(dataDir, "tor"),
		filepath.Join(dataDir, "tor", "site"),
	}
	for _, d := range expected {
		info, err := os.Stat(d)
		if err != nil {
			t.Errorf("dir %s not created: %v", d, err)
			continue
		}
		if !info.IsDir() {
			t.Errorf("%s is not a directory", d)
		}
	}
}

func TestEnsureTorDirsWithConfigUsesResolvedTargets(t *testing.T) {
	root := t.TempDir()
	configRoot := filepath.Join(root, "config")
	dataRoot := filepath.Join(root, "data")
	if err := os.MkdirAll(configRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	configTarget := filepath.Join(root, "external", "tor-config")
	dataTarget := filepath.Join(root, "external", "tor-data")
	configLink := filepath.Join(configRoot, "tor")
	dataLink := filepath.Join(dataRoot, "tor")
	if err := os.Symlink(configTarget, configLink); err != nil {
		t.Skipf("create config directory symlink: %v", err)
	}
	if err := os.Symlink(dataTarget, dataLink); err != nil {
		t.Skipf("create data directory symlink: %v", err)
	}
	cfg := TorServiceConfig{
		ConfigDir:       configRoot,
		DataDir:         dataRoot,
		ConfigTorDir:    configTarget,
		DataTorDir:      dataTarget,
		SiteDirectory:   filepath.Join(dataTarget, "site"),
		VanityDirectory: filepath.Join(dataTarget, "vanity"),
	}
	if err := ensureTorDirsWithConfig(cfg); err != nil {
		t.Fatalf("ensureTorDirsWithConfig(): %v", err)
	}
	for _, path := range []string{configTarget, dataTarget, filepath.Join(dataTarget, "site")} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Errorf("resolved path %s is not a 0700 directory", path)
		}
	}
	if got := NewTorManager(cfg).TorrcPath(); got != filepath.Join(configTarget, "torrc") {
		t.Errorf("TorrcPath() = %q", got)
	}
	if got := NewTorManager(cfg).SiteDir(); got != filepath.Join(dataTarget, "site") {
		t.Errorf("SiteDir() = %q", got)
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

func TestEnsureTorDirs_DirsHaveSecurePermissions(t *testing.T) {
	configDir, dataDir := makeTempDirs(t)
	if err := ensureTorDirs(configDir, dataDir); err != nil {
		t.Fatalf("ensureTorDirs() error: %v", err)
	}

	torConfigDir := filepath.Join(configDir, "tor")
	info, err := os.Stat(torConfigDir)
	if err != nil {
		t.Fatalf("Stat %s: %v", torConfigDir, err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Errorf("dir %s has perms %04o, want 0700", torConfigDir, perm)
	}
}

func TestEnsureTorDirs_Idempotent(t *testing.T) {
	configDir, dataDir := makeTempDirs(t)
	if err := ensureTorDirs(configDir, dataDir); err != nil {
		t.Fatalf("first call error: %v", err)
	}
	if err := ensureTorDirs(configDir, dataDir); err != nil {
		t.Fatalf("second call error: %v", err)
	}
}

func TestEnsureTorDirs_UnwritableParent_ReturnsError(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("running as root, can't test permission denial")
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0o500); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	//nolint:errcheck
	defer os.Chmod(base, 0o700)

	err := ensureTorDirs(filepath.Join(base, "config"), filepath.Join(base, "data"))
	if err == nil {
		t.Error("ensureTorDirs() with unwritable parent returned nil error, want error")
	}
}

// ---------------------------------------------------------------------------
// updateTorrc — always regenerates torrc (never preserved) per PART 31.1
// ---------------------------------------------------------------------------

func TestUpdateTorrc_CreatesFile(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "subdir", "torrc")
	content := []byte("ControlPort 127.0.0.1:auto\n")

	if err := updateTorrc(path, content); err != nil {
		t.Fatalf("updateTorrc() error: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != string(content) {
		t.Errorf("torrc content = %q, want %q", got, content)
	}
}

func TestUpdateTorrc_FilePermissions(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "torrc")
	content := []byte("ControlPort 127.0.0.1:auto\n")

	if err := updateTorrc(path, content); err != nil {
		t.Fatalf("updateTorrc() error: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("torrc perms = %04o, want 0600", perm)
	}
}

func TestUpdateTorrc_OverwritesExistingFile(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "torrc")
	if err := os.WriteFile(path, []byte("# original content\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if err := updateTorrc(path, []byte("# new content\n")); err != nil {
		t.Fatalf("updateTorrc() error: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != "# new content\n" {
		t.Errorf("torrc = %q, want regenerated content (torrc is never preserved)", got)
	}
}

func TestUpdateTorrc_FixesPermissionsOnExistingFile(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "torrc")
	if err := os.WriteFile(path, []byte("data\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if err := updateTorrc(path, []byte("new\n")); err != nil {
		t.Fatalf("updateTorrc() error: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("existing file perms after updateTorrc = %04o, want 0600", perm)
	}
}

func TestUpdateTorrc_CreatesParentDir(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "nested", "deep", "torrc")
	content := []byte("ControlPort 127.0.0.1:auto\n")

	if err := updateTorrc(path, content); err != nil {
		t.Fatalf("updateTorrc() with nested path error: %v", err)
	}

	if _, err := os.Stat(path); err != nil {
		t.Errorf("torrc not created at nested path: %v", err)
	}
}

func TestUpdateTorrc_EmptyContent(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "torrc")
	if err := updateTorrc(path, []byte{}); err != nil {
		t.Fatalf("updateTorrc() with empty content error: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("torrc not created for empty content: %v", err)
	}
}

func TestUpdateTorrc_UnwritableParent_ReturnsError(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("running as root, can't test permission denial")
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0o500); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	//nolint:errcheck
	defer os.Chmod(base, 0o700)

	path := filepath.Join(base, "nested", "torrc")
	err := updateTorrc(path, []byte("test"))
	if err == nil {
		t.Error("updateTorrc() with unwritable parent returned nil error, want error")
	}
}

// ---------------------------------------------------------------------------
// getRandomAvailablePort
// ---------------------------------------------------------------------------

func TestGetRandomAvailablePort_ReturnsUsableListener(t *testing.T) {
	ln, port, err := getRandomAvailablePort()
	if err != nil {
		t.Fatalf("getRandomAvailablePort() error: %v", err)
	}
	defer func() { _ = ln.Close() }()
	if port <= 0 || port > 65535 {
		t.Errorf("port = %d, want a valid TCP port", port)
	}
	if ln.Addr() == nil {
		t.Error("listener Addr() is nil")
	}
}

func TestGetRandomAvailablePort_UniqueAcrossCalls(t *testing.T) {
	ln1, port1, err := getRandomAvailablePort()
	if err != nil {
		t.Fatalf("first getRandomAvailablePort() error: %v", err)
	}
	defer func() { _ = ln1.Close() }()

	ln2, port2, err := getRandomAvailablePort()
	if err != nil {
		t.Fatalf("second getRandomAvailablePort() error: %v", err)
	}
	defer func() { _ = ln2.Close() }()

	if port1 == port2 {
		t.Errorf("expected distinct ports while both listeners are open, got %d twice", port1)
	}
}

// ---------------------------------------------------------------------------
// Status state transitions (without real Tor)
// ---------------------------------------------------------------------------

func TestStatus_Starting_WhenRunningButNoOnionAddress(t *testing.T) {
	m := NewTorManager(defaultCfg(t))
	m.mu.Lock()
	m.running = true
	m.svc = &service{onionAddress: ""}
	m.mu.Unlock()

	s := m.Status()
	if s != "starting" {
		t.Errorf("Status() = %q, want %q", s, "starting")
	}

	m.mu.Lock()
	m.running = false
	m.svc = nil
	m.mu.Unlock()
}

func TestStatus_Healthy_WhenRunningWithOnionAddress(t *testing.T) {
	m := NewTorManager(defaultCfg(t))
	m.mu.Lock()
	m.running = true
	m.svc = &service{onionAddress: "abcdefghijklmnop.onion"}
	m.mu.Unlock()

	s := m.Status()
	if s != "healthy" {
		t.Errorf("Status() = %q, want %q", s, "healthy")
	}

	m.mu.Lock()
	m.running = false
	m.svc = nil
	m.mu.Unlock()
}

// ---------------------------------------------------------------------------
// GetHostname with internal service state
// ---------------------------------------------------------------------------

func TestGetHostname_WithOnionAddress(t *testing.T) {
	m := NewTorManager(defaultCfg(t))
	m.mu.Lock()
	m.svc = &service{onionAddress: "testserviceid12345678901234.onion"}
	m.mu.Unlock()

	hostname := m.GetHostname()
	want := "testserviceid12345678901234.onion"
	if hostname != want {
		t.Errorf("GetHostname() = %q, want %q", hostname, want)
	}

	m.mu.Lock()
	m.svc = nil
	m.mu.Unlock()
}

// ---------------------------------------------------------------------------
// startDedicated error paths (no real Tor binary)
// ---------------------------------------------------------------------------

func TestStartDedicated_FailsWhenDirsUnwritable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("running as root, can't test permission denial")
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0o500); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	//nolint:errcheck
	defer os.Chmod(base, 0o700)

	cfg := TorServiceConfig{
		ConfigDir:   filepath.Join(base, "config"),
		DataDir:     filepath.Join(base, "data"),
		VirtualPort: 8080,
		Binary:      "/nonexistent/tor",
	}
	m := NewTorManager(cfg)
	_, err := m.startDedicated(context.Background())
	if err == nil {
		t.Fatal("startDedicated() with unwritable dirs returned nil error, want error")
	}
}

func TestStartDedicated_FailsWhenBinaryNotExecutable(t *testing.T) {
	tmp, err := os.CreateTemp(os.TempDir(), "fake-tor-noexec-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatalf("Close temp file: %v", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	// A file that exists but is not an executable Tor binary will cause bine to fail.
	cfg := defaultCfg(t)
	cfg.Binary = tmp.Name()
	m := NewTorManager(cfg)

	_, err = m.startDedicated(context.Background())
	if err == nil {
		t.Fatal("startDedicated() with non-executable file returned nil error, want error")
	}
}

// ---------------------------------------------------------------------------
// RegenerateAddress / Restart with no binary (graceful, non-fatal)
// ---------------------------------------------------------------------------

func TestRegenerateAddress_WhenBinaryMissing_ReturnsEmptyNoError(t *testing.T) {
	cfg := defaultCfg(t)
	cfg.Binary = "/nonexistent/tor-binary-xyz"
	m := NewTorManager(cfg)

	hostname, err := m.RegenerateAddress()
	if err != nil {
		t.Errorf("RegenerateAddress() with missing binary returned error: %v", err)
	}
	if hostname != "" {
		t.Errorf("RegenerateAddress() hostname = %q, want empty when Tor unavailable", hostname)
	}
}

func TestRestart_WhenBinaryMissing_ReturnsNil(t *testing.T) {
	cfg := defaultCfg(t)
	cfg.Binary = "/nonexistent/tor-binary-xyz"
	m := NewTorManager(cfg)

	if err := m.Restart(); err != nil {
		t.Errorf("Restart() with missing binary returned error: %v", err)
	}
}

// ---------------------------------------------------------------------------
// ServeBackend: no-op safety when Tor is not running
// ---------------------------------------------------------------------------

func TestServeBackend_BeforeStart_DoesNotPanic(t *testing.T) {
	m := NewTorManager(defaultCfg(t))
	m.ServeBackend(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	if m.pendingHandler == nil {
		t.Error("ServeBackend() did not retain pendingHandler")
	}
}
