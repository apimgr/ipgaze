package run

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/apimgr/ipgaze/src/paths"
)

type startupTestListener struct {
	addr   net.Addr
	closed bool
}

func (listener *startupTestListener) Accept() (net.Conn, error) {
	return nil, errors.New("accept is not implemented")
}

func (listener *startupTestListener) Close() error {
	listener.closed = true
	return nil
}

func (listener *startupTestListener) Addr() net.Addr { return listener.addr }

func TestStartupStateClosesPreboundListenerBeforeRuntimeHandoff(t *testing.T) {
	listener := &startupTestListener{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80}}
	state := &startupState{prebound: map[string]net.Listener{"80": listener}}
	if got := state.listenerForAddress("127.0.0.1:80"); got != listener {
		t.Fatal("startup state did not return the prebound listener")
	}
	state.close()
	if !listener.closed {
		t.Fatal("prebound listener remained open after pre-runtime failure")
	}
}

func TestStartupStateLeavesTransferredListenerToRuntime(t *testing.T) {
	listener := &startupTestListener{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80}}
	state := &startupState{
		prebound: map[string]net.Listener{"80": listener},
	}
	if got := state.listenerForAddress("127.0.0.1:80"); got != listener {
		t.Fatal("startup state did not return the prebound listener")
	}
	state.listenersTransferred = true
	state.close()
	if listener.closed {
		t.Fatal("startup cleanup closed a listener already transferred to runtime")
	}
}

func TestStartupStateCloseStopsUpdateWatchdogAndRemovesPIDOnce(t *testing.T) {
	root := t.TempDir()
	pidPath := filepath.Join(root, "server.pid")
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stopCalls := 0
	state := &startupState{
		pidFile:    pidPath,
		pidWritten: true,
		stopUpdateWatchdog: func() {
			stopCalls++
		},
	}
	state.close()
	state.close()
	if stopCalls != 1 {
		t.Fatalf("watchdog stop calls = %d, want one", stopCalls)
	}
	if paths.IsRunningInContainer() {
		if _, err := os.Stat(pidPath); err != nil {
			t.Fatalf("container cleanup changed PID file despite container mode: %v", err)
		}
		return
	}
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("PID file remains after close: %v", err)
	}
}

func TestDeferredStartupRestoreRecoveryBlocksOrResumesBeforePathCreation(t *testing.T) {
	root := t.TempDir()
	dirs := paths.Directories{
		Config: filepath.Join(root, "config"),
		Data:   filepath.Join(root, "data"),
		Cache:  filepath.Join(root, "cache"),
	}
	if err := os.MkdirAll(dirs.Cache, 0o700); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "backup.tar.gz")
	if err := os.WriteFile(archive, []byte("backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := beginRestorePending(filepath.Join(dirs.Cache, "restore.pending"), archive); err != nil {
		t.Fatal(err)
	}
	oldConfig := dirs.Config + ".restore-old"
	if err := os.MkdirAll(oldConfig, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldConfig, "server.yml"), []byte("live"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dirs.Config+".restore-in-progress", []byte("restore-in-progress\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := prepareRestoreRecovery(dirs, false); err == nil {
		t.Fatal("ordinary startup accepted an interrupted restore")
	}
	if _, err := os.Stat(oldConfig); err != nil {
		t.Fatalf("blocked startup changed recoverable config: %v", err)
	}
	if err := prepareRestoreRecovery(dirs, true); err != nil {
		t.Fatalf("deferred restore startup recovery: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dirs.Config, "server.yml")); err != nil || string(got) != "live" {
		t.Fatalf("recovered config = %q, err=%v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dirs.Cache, "restore.pending")); err != nil {
		t.Fatalf("pending marker should remain until restore replay completes: %v", err)
	}
}

func TestSystemAuditPermissionsCreateConfiguredFilePrivately(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	logDir := filepath.Join(root, "logs")
	if err := os.Mkdir(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(configDir, "server.yml")
	contents := []byte("server:\n  logs:\n    audit:\n      file: security-events.log\n")
	if err := os.WriteFile(configPath, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := configureAuditLogPermissions(configPath, logDir, true, -1, ""); err != nil {
		t.Fatalf("configure audit log permissions: %v", err)
	}
	info, err := os.Stat(filepath.Join(logDir, "security-events.log"))
	if err != nil {
		t.Fatalf("stat configured audit file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("audit file mode = %04o, want 0600", info.Mode().Perm())
	}
	directoryInfo, err := os.Stat(logDir)
	if err != nil {
		t.Fatalf("stat log directory: %v", err)
	}
	if directoryInfo.Mode().Perm() != 0o755 {
		t.Fatalf("log directory mode = %04o, want 0755", directoryInfo.Mode().Perm())
	}
}
