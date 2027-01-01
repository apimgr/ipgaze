package run

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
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
	contents := []byte("logging:\n  audit_log:\n    file: security-events.log\n")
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
	auditDirectoryInfo, err := os.Stat(filepath.Join(logDir, "audit"))
	if err != nil {
		t.Fatalf("stat audit archive directory: %v", err)
	}
	if auditDirectoryInfo.Mode().Perm() != 0o700 {
		t.Fatalf("audit archive directory mode = %04o, want 0700", auditDirectoryInfo.Mode().Perm())
	}
}

func TestStartupExecutionUsesNamedProductionStepsForInstallShapes(t *testing.T) {
	for _, fixture := range []string{"empty", "previous_release"} {
		t.Run(fixture, func(t *testing.T) {
			root := t.TempDir()
			configDir := filepath.Join(root, "config")
			dataDir := filepath.Join(root, "data")
			if fixture == "previous_release" {
				if err := os.MkdirAll(configDir, 0o777); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(dataDir, 0o777); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(configDir, 0o777); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(dataDir, 0o777); err != nil {
					t.Fatal(err)
				}
			}

			stepsSeen := make([]string, 0, 12)
			execution := &startupExecution{
				ctx:        context.Background(),
				runtimeCfg: &ServerRuntimeConfig{deferStartupConfig: true},
				observe: func(name string) {
					stepsSeen = append(stepsSeen, name)
				},
				prepareDeferred: func(ctx context.Context, _ *ServerRuntimeConfig, observe func(string)) (*startupState, error) {
					if _, err := runStartupResetStep(ctx, observe, func(context.Context) (startupResetResult, error) {
						return startupResetResult{}, nil
					}); err != nil {
						return nil, err
					}
					if _, err := runDeferredStartupConfigStep(ctx, observe, filepath.Join(configDir, "server.yml"), dataDir, filepath.Join(dataDir, "backup"), func(string, string, string) (*config.AppConfig, error) {
						return config.DefaultConfig(), nil
					}); err != nil {
						return nil, err
					}
					if err := os.MkdirAll(configDir, 0o700); err != nil {
						return nil, err
					}
					if err := os.MkdirAll(dataDir, 0o700); err != nil {
						return nil, err
					}
					if err := os.Chmod(configDir, 0o700); err != nil {
						return nil, err
					}
					if err := os.Chmod(dataDir, 0o700); err != nil {
						return nil, err
					}
					return &startupState{dirs: paths.Directories{Config: configDir, Data: dataDir}}, nil
				},
				runRuntime: func(ctx context.Context, _ *ServerRuntimeConfig, state *startupState, observe func(string)) error {
					operations := make(map[string]func(context.Context) error)
					for _, name := range startupRuntimeStepNames() {
						operations[name] = func(context.Context) error { return nil }
					}
					if err := runStartupStepTable(ctx, startupRuntimeStepNames(), observe, operations); err != nil {
						return err
					}
					if state == nil {
						return errors.New("runtime step did not receive prepared startup state")
					}
					for _, directory := range []string{state.dirs.Config, state.dirs.Data} {
						info, err := os.Stat(directory)
						if err != nil {
							return err
						}
						if info.Mode().Perm() != 0o700 {
							return errors.New("startup path permissions were not repaired")
						}
					}
					return os.WriteFile(filepath.Join(state.dirs.Data, "started"), []byte(fixture), 0o600)
				},
			}

			if err := execution.run(); err != nil {
				t.Fatalf("startup execution: %v", err)
			}
			wantSteps := startupStepNames()
			if !reflect.DeepEqual(stepsSeen, wantSteps) {
				t.Fatalf("startup steps = %v, want %v", stepsSeen, wantSteps)
			}
			if got, err := os.ReadFile(filepath.Join(dataDir, "started")); err != nil || string(got) != fixture {
				t.Fatalf("startup marker = %q, err=%v", got, err)
			}
		})
	}
}

func TestStartupExecutionPreservesDeferredFailureAndCompletionBoundaries(t *testing.T) {
	prepareErr := errors.New("deferred startup failed")
	for _, test := range []struct {
		name          string
		prepared      *startupState
		prepareErr    error
		wantCloseCall int
		wantErr       error
	}{
		{name: "prepare failure", prepareErr: prepareErr, wantErr: prepareErr},
		{name: "completed update recovery", prepared: &startupState{completed: true}, wantCloseCall: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			stepsSeen := make([]string, 0, 2)
			runtimeCalls := 0
			closeCalls := 0
			prepared := test.prepared
			if prepared != nil {
				prepared.stopUpdateWatchdog = func() { closeCalls++ }
			}
			execution := &startupExecution{
				ctx:        context.Background(),
				runtimeCfg: &ServerRuntimeConfig{deferStartupConfig: true},
				observe: func(name string) {
					stepsSeen = append(stepsSeen, name)
				},
				prepareDeferred: func(context.Context, *ServerRuntimeConfig, func(string)) (*startupState, error) {
					return prepared, test.prepareErr
				},
				runRuntime: func(context.Context, *ServerRuntimeConfig, *startupState, func(string)) error {
					runtimeCalls++
					return nil
				},
			}
			err := execution.run()
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("startup error = %v, want %v", err, test.wantErr)
			}
			if runtimeCalls != 0 {
				t.Fatalf("runtime calls = %d, want zero", runtimeCalls)
			}
			if closeCalls != test.wantCloseCall {
				t.Fatalf("startup close calls = %d, want %d", closeCalls, test.wantCloseCall)
			}
			if !reflect.DeepEqual(stepsSeen, []string{startupStepDeferred}) {
				t.Fatalf("startup steps = %v, want deferred step only", stepsSeen)
			}
		})
	}
}

func TestStartupResetAndConfigStepsPropagateErrors(t *testing.T) {
	resetErr := errors.New("reset failed")
	var resetSteps []string
	_, err := runStartupResetStep(context.Background(), func(name string) {
		resetSteps = append(resetSteps, name)
	}, func(context.Context) (startupResetResult, error) {
		return startupResetResult{}, resetErr
	})
	if !errors.Is(err, resetErr) {
		t.Fatalf("reset step error = %v, want %v", err, resetErr)
	}
	if !reflect.DeepEqual(resetSteps, []string{startupStepReset}) {
		t.Fatalf("reset step trace = %v, want one reset step", resetSteps)
	}

	configErr := errors.New("config load failed")
	var configSteps []string
	root := t.TempDir()
	configPath := filepath.Join(root, "config", "server.yml")
	dataDir := filepath.Join(root, "data")
	backupDir := filepath.Join(root, "backup")
	_, err = runDeferredStartupConfigStep(context.Background(), func(name string) {
		configSteps = append(configSteps, name)
	}, configPath, dataDir, backupDir, func(gotConfigPath, gotDataDir, gotBackupDir string) (*config.AppConfig, error) {
		if gotConfigPath != configPath || gotDataDir != dataDir || gotBackupDir != backupDir {
			t.Fatalf("config loader paths = %q, %q, %q", configPath, dataDir, backupDir)
		}
		return nil, configErr
	})
	if !errors.Is(err, configErr) {
		t.Fatalf("config step error = %v, want %v", err, configErr)
	}
	if !reflect.DeepEqual(configSteps, []string{startupStepConfig}) {
		t.Fatalf("config step trace = %v, want one config step", configSteps)
	}
}
