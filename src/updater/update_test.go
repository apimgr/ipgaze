package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestVerifyStagedUpdate(t *testing.T) {
	dataDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	binary := []byte("verified executable")
	digest := sha256.Sum256(binary)
	for name, contents := range map[string][]byte{
		"ipgaze.new":         binary,
		"ipgaze.new.version": []byte("2.0.0\n"),
		"ipgaze.sha256":      []byte(hex.EncodeToString(digest[:]) + "\n"),
	} {
		if err := os.WriteFile(filepath.Join(updateDir, name), contents, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := verifyStagedUpdate(dataDir, "1.0.0", 0)
	if err != nil {
		t.Fatalf("verifyStagedUpdate() error = %v", err)
	}
	if got != filepath.Join(updateDir, "ipgaze.new") {
		t.Fatalf("verifyStagedUpdate() = %q", got)
	}
	if _, err := verifyStagedUpdate(dataDir, "2.0.0", 0); err == nil {
		t.Fatal("verifyStagedUpdate() accepted the current version")
	}
	if err := os.WriteFile(filepath.Join(updateDir, "ipgaze.sha256"), []byte("invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyStagedUpdate(dataDir, "1.0.0", 0); err != nil {
		t.Fatalf("verifyStagedUpdate() rejected an untrusted local checksum file: %v", err)
	}
}

func TestStagedVersionRejectsOversizedSelector(t *testing.T) {
	dataDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	selector := strings.Repeat("1", 1<<20) + "\n"
	if err := os.WriteFile(filepath.Join(updateDir, "ipgaze.new.version"), []byte(selector), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := StagedVersion(dataDir); got != "" {
		t.Fatalf("StagedVersion() = %q for oversized selector, want empty", got)
	}
}

func TestServerRestartArgsRemoveUpdateCommand(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{
			name: "separate update value",
			args: []string{"ipgaze", "--config", "/etc/ipgaze", "--update", "yes"},
			want: []string{"ipgaze", "--config", "/etc/ipgaze"},
		},
		{
			name: "equals update value",
			args: []string{"ipgaze", "--update=yes", "--data", "/var/lib/ipgaze"},
			want: []string{"ipgaze", "--data", "/var/lib/ipgaze"},
		},
		{
			name: "bare update before another flag",
			args: []string{"ipgaze", "--update", "--debug"},
			want: []string{"ipgaze", "--debug"},
		},
		{
			name: "maintenance update alias",
			args: []string{"ipgaze", "--maintenance", "update", "yes", "--config", "/etc/ipgaze"},
			want: []string{"ipgaze", "--config", "/etc/ipgaze"},
		},
		{
			name: "branch command arguments",
			args: []string{"ipgaze", "--update", "branch", "beta", "--debug"},
			want: []string{"ipgaze", "--debug"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := serverRestartArgs(test.args)
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("serverRestartArgs() = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestInstalledUpdateRecordIsOneTimeAndPrivate(t *testing.T) {
	dataDir := t.TempDir()
	want := InstalledUpdate{PreviousVersion: "1.2.3", NewVersion: "1.2.4"}
	if err := writeInstalledUpdate(dataDir, want); err != nil {
		t.Fatalf("writeInstalledUpdate() error = %v", err)
	}
	info, err := os.Stat(filepath.Join(dataDir, installedUpdateFilename))
	if err != nil {
		t.Fatalf("stat installed update record: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("installed update record mode = %04o, want 0600", got)
	}
	got, err := TakeInstalledUpdate(dataDir)
	if err != nil {
		t.Fatalf("TakeInstalledUpdate() error = %v", err)
	}
	if got == nil || *got != want {
		t.Fatalf("TakeInstalledUpdate() = %#v, want %#v", got, want)
	}
	got, err = TakeInstalledUpdate(dataDir)
	if err != nil || got != nil {
		t.Fatalf("second TakeInstalledUpdate() = %#v, %v; want nil, nil", got, err)
	}
}

func TestPrepareAndFinalizePendingUpdate(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "ipgaze")
	previousBinary := []byte("previous executable")
	if err := os.WriteFile(binaryPath, previousBinary, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := preparePendingUpdate(binaryPath, "1.2.3", "1.2.4", true); err != nil {
		t.Fatalf("preparePendingUpdate() error = %v", err)
	}
	backup, err := os.ReadFile(binaryPath + ".previous")
	if err != nil || string(backup) != string(previousBinary) {
		t.Fatalf("previous binary = %q, %v; want %q", backup, err, previousBinary)
	}
	pending, err := readPendingUpdate(binaryPath)
	if err != nil {
		t.Fatalf("readPendingUpdate() error = %v", err)
	}
	if pending.PreviousVersion != "1.2.3" || pending.AttemptedVersion != "1.2.4" || !pending.AutoInstall {
		t.Fatalf("pending update = %#v", pending)
	}

	dataDir := filepath.Join(dir, "data")
	updateDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateMarker(filepath.Join(updateDir, "1.2.4.ready"), "1.2.4"); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{".attempt", ".attempt.consumed"} {
		if err := os.WriteFile(filepath.Join(updateDir, "1.2.4"+suffix), []byte("1.2.4\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := finalizePendingUpdate(dataDir, binaryPath, "1.2.4"); err != nil {
		t.Fatalf("finalizePendingUpdate() error = %v", err)
	}
	for _, path := range []string{
		binaryPath + ".previous",
		binaryPath + ".update-pending.json",
		filepath.Join(updateDir, "1.2.4.ready"),
		filepath.Join(updateDir, "1.2.4.attempt"),
		filepath.Join(updateDir, "1.2.4.attempt.consumed"),
	} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("finalized update left %s: %v", path, err)
		}
	}
}

func TestRecoverPendingUpdateFinalizesReadyCandidate(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "ipgaze")
	if err := os.WriteFile(binaryPath, []byte("candidate"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binaryPath+".previous", []byte("previous"), 0o755); err != nil {
		t.Fatal(err)
	}
	pending := pendingUpdate{PreviousVersion: "1.2.3", AttemptedVersion: "1.2.4", InstallPath: binaryPath}
	contents, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFile(binaryPath+".update-pending.json", contents); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(dir, "data")
	updateDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateMarker(filepath.Join(updateDir, "1.2.4.ready"), "1.2.4"); err != nil {
		t.Fatal(err)
	}
	recovered, err := recoverPendingUpdateAt(dataDir, binaryPath, "1.2.4")
	if err != nil || recovered {
		t.Fatalf("recoverPendingUpdateAt() = %t, %v; want false, nil", recovered, err)
	}
	if _, err := os.Lstat(binaryPath + ".update-pending.json"); !os.IsNotExist(err) {
		t.Errorf("pending record remains after finalization: %v", err)
	}
}

func TestSuperviseManualUpdateFinalizesReadyCandidate(t *testing.T) {
	dataDir, binaryPath := prepareManualUpdateFixture(t)
	updateDir := filepath.Join(dataDir, "update")
	if err := writePrivateMarker(filepath.Join(updateDir, "1.2.4.ready"), "1.2.4"); err != nil {
		t.Fatal(err)
	}
	called := false
	err := superviseManualUpdateAt(dataDir, binaryPath, "1.2.4", time.Second, time.Millisecond,
		func() error { called = true; return nil }, func() error { called = true; return nil })
	if err != nil {
		t.Fatalf("superviseManualUpdateAt() error = %v", err)
	}
	if called {
		t.Fatal("service operations ran after readiness was already reported")
	}
	if _, err := os.Lstat(binaryPath + ".update-pending.json"); !os.IsNotExist(err) {
		t.Fatalf("pending record remains after finalization: %v", err)
	}
	if _, err := os.Lstat(binaryPath + ".previous"); !os.IsNotExist(err) {
		t.Fatalf("previous binary remains after finalization: %v", err)
	}
	installed, err := TakeInstalledUpdate(dataDir)
	if err != nil || installed != nil {
		t.Fatalf("TakeInstalledUpdate() = %#v, %v; manual supervisor should not queue a duplicate notification", installed, err)
	}
}

func TestInstallManualUpdateWithServiceStopsReplacesStartsAndFinalizes(t *testing.T) {
	dataDir, binaryPath := prepareManualServiceUpdateFixture(t)
	var actions []string
	err := installManualUpdateWithServiceAt(dataDir, binaryPath, "1.2.3", "1.2.4", time.Second, time.Millisecond,
		func() error {
			actions = append(actions, "replace")
			return os.WriteFile(binaryPath, []byte("candidate executable"), 0o755)
		},
		func() error { actions = append(actions, "stop"); return nil },
		func() error {
			actions = append(actions, "start")
			return writePrivateMarker(filepath.Join(dataDir, "update", "1.2.4.ready"), "1.2.4")
		})
	if err != nil {
		t.Fatalf("installManualUpdateWithServiceAt() error = %v", err)
	}
	if strings.Join(actions, ",") != "stop,replace,start" {
		t.Fatalf("service actions = %v, want stop, replace, start", actions)
	}
	if _, err := os.Lstat(binaryPath + ".update-pending.json"); !os.IsNotExist(err) {
		t.Fatalf("pending record remains after readiness: %v", err)
	}
	if _, err := os.Lstat(binaryPath + ".previous"); !os.IsNotExist(err) {
		t.Fatalf("previous binary remains after readiness: %v", err)
	}
}

func TestInstallManualUpdateWithServiceRestoresAfterReadinessTimeout(t *testing.T) {
	dataDir, binaryPath := prepareManualServiceUpdateFixture(t)
	stopCount, startCount := 0, 0
	err := installManualUpdateWithServiceAt(dataDir, binaryPath, "1.2.3", "1.2.4", 5*time.Millisecond, time.Millisecond,
		func() error { return os.WriteFile(binaryPath, []byte("candidate executable"), 0o755) },
		func() error { stopCount++; return nil },
		func() error { startCount++; return nil })
	if err == nil || !strings.Contains(err.Error(), "previous version 1.2.3 was restored") {
		t.Fatalf("installManualUpdateWithServiceAt() error = %v, want restored candidate timeout", err)
	}
	if stopCount != 2 || startCount != 2 {
		t.Fatalf("service stop/start calls = %d/%d, want 2/2", stopCount, startCount)
	}
	binary, readErr := os.ReadFile(binaryPath)
	if readErr != nil || string(binary) != "previous executable" {
		t.Fatalf("restored binary = %q, %v", binary, readErr)
	}
}

func TestFinalizeReadyUpdateRemovesPerUserPendingState(t *testing.T) {
	dataDir, binaryPath := prepareManualServiceUpdateFixture(t)
	if err := preparePendingUpdateAttempt(dataDir, binaryPath, "1.2.3", "1.2.4"); err != nil {
		t.Fatalf("preparePendingUpdateAttempt() error = %v", err)
	}
	if err := writePrivateMarker(filepath.Join(dataDir, "update", "1.2.4.ready"), "1.2.4"); err != nil {
		t.Fatal(err)
	}
	installed, err := finalizeReadyUpdateAt(dataDir, binaryPath, "1.2.4")
	if err != nil {
		t.Fatalf("finalizeReadyUpdateAt() error = %v", err)
	}
	if installed == nil || installed.PreviousVersion != "1.2.3" || installed.NewVersion != "1.2.4" {
		t.Fatalf("finalized update = %#v", installed)
	}
	for _, path := range []string{binaryPath + ".update-pending.json", binaryPath + ".previous", filepath.Join(dataDir, "update", "1.2.4.ready"), filepath.Join(dataDir, "update", "1.2.4.attempt.consumed")} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("finalized update left %s: %v", path, err)
		}
	}
}

func TestSuperviseManualUpdateRollsBackWhenCandidateTimesOut(t *testing.T) {
	dataDir, binaryPath := prepareManualUpdateFixture(t)
	stopped, started := false, false
	err := superviseManualUpdateAt(dataDir, binaryPath, "1.2.4", 5*time.Millisecond, time.Millisecond,
		func() error { stopped = true; return nil }, func() error { started = true; return nil })
	if err == nil || !strings.Contains(err.Error(), "previous version 1.2.3 was restored") {
		t.Fatalf("superviseManualUpdateAt() error = %v, want successful rollback notice", err)
	}
	if !stopped || !started {
		t.Fatalf("service stop/start = %t/%t, want true/true", stopped, started)
	}
	binary, err := os.ReadFile(binaryPath)
	if err != nil || string(binary) != "previous executable" {
		t.Fatalf("restored binary = %q, %v", binary, err)
	}
	rollback, err := TakeUpdateRollback(dataDir)
	want := UpdateRollback{PreviousVersion: "1.2.3", AttemptedVersion: "1.2.4", FailureStage: "readiness", Reason: "candidate_not_ready"}
	if err != nil || rollback == nil || *rollback != want {
		t.Fatalf("TakeUpdateRollback() = %#v, %v; want %#v", rollback, err, want)
	}
	if _, err := os.Lstat(binaryPath + ".update-pending.json"); !os.IsNotExist(err) {
		t.Fatalf("pending record remains after rollback: %v", err)
	}
}

func TestSuperviseManualUpdateKeepsPendingStateWhenRestoreFails(t *testing.T) {
	dataDir, binaryPath := prepareManualUpdateFixture(t)
	if err := os.Remove(binaryPath + ".previous"); err != nil {
		t.Fatal(err)
	}
	started := false
	err := superviseManualUpdateAt(dataDir, binaryPath, "1.2.4", 5*time.Millisecond, time.Millisecond,
		func() error { return nil }, func() error { started = true; return nil })
	if err == nil {
		t.Fatal("superviseManualUpdateAt() succeeded without a rollback binary")
	}
	if started {
		t.Fatal("service restarted after rollback failed")
	}
	if _, err := os.Lstat(binaryPath + ".update-pending.json"); err != nil {
		t.Fatalf("pending record was not preserved: %v", err)
	}
	rollback, err := TakeUpdateRollback(dataDir)
	if err != nil || rollback == nil || !rollback.RollbackFailed || rollback.Reason != "restore_failed" {
		t.Fatalf("TakeUpdateRollback() = %#v, %v; want recorded restore failure", rollback, err)
	}
}

func TestSuperviseManualUpdateRecordsServiceRestartFailure(t *testing.T) {
	dataDir, binaryPath := prepareManualUpdateFixture(t)
	err := superviseManualUpdateAt(dataDir, binaryPath, "1.2.4", 5*time.Millisecond, time.Millisecond,
		func() error { return nil }, func() error { return errors.New("service start failed") })
	if err == nil || !strings.Contains(err.Error(), "service start failed") {
		t.Fatalf("superviseManualUpdateAt() error = %v, want service start failure", err)
	}
	binary, readErr := os.ReadFile(binaryPath)
	if readErr != nil || string(binary) != "previous executable" {
		t.Fatalf("restored binary = %q, %v", binary, readErr)
	}
	rollback, readErr := TakeUpdateRollback(dataDir)
	if readErr != nil || rollback == nil || !rollback.RollbackFailed || rollback.Reason != "service_restart_failed" {
		t.Fatalf("TakeUpdateRollback() = %#v, %v; want recorded service restart failure", rollback, readErr)
	}
}

func TestWindowsServiceRollbackAuditFollowsSuccessfulRestart(t *testing.T) {
	dataDir, binaryPath := prepareManualUpdateFixture(t)
	started := false
	var reported *UpdateRollback
	err := superviseManualUpdateAtWithServiceReporting(dataDir, binaryPath, "1.2.4", 5*time.Millisecond, time.Millisecond,
		func() error { return nil },
		func() error { started = true; return nil },
		true,
		func(rollback UpdateRollback) error {
			if !started {
				t.Fatal("rollback completion was audited before restored service startup")
			}
			reported = &rollback
			return nil
		})
	if err == nil || !strings.Contains(err.Error(), "was restored") {
		t.Fatalf("superviseManualUpdateAtWithServiceReporting() error = %v, want restored candidate notice", err)
	}
	if reported == nil || reported.RollbackFailed {
		t.Fatalf("reported rollback = %#v, want successful rollback after service start", reported)
	}
	marker, err := ReadWindowsServiceRollbackMarker(dataDir)
	if err != nil || marker == nil || *marker != *reported {
		t.Fatalf("ReadWindowsServiceRollbackMarker() = %#v, %v; want %#v", marker, err, reported)
	}
}

func TestWindowsServiceRollbackAuditRecordsRestartFailureOnly(t *testing.T) {
	dataDir, binaryPath := prepareManualUpdateFixture(t)
	var reported *UpdateRollback
	err := superviseManualUpdateAtWithServiceReporting(dataDir, binaryPath, "1.2.4", 5*time.Millisecond, time.Millisecond,
		func() error { return nil },
		func() error { return errors.New("service start failed") },
		true,
		func(rollback UpdateRollback) error {
			reported = &rollback
			return nil
		})
	if err == nil || !strings.Contains(err.Error(), "service start failed") {
		t.Fatalf("superviseManualUpdateAtWithServiceReporting() error = %v, want service start failure", err)
	}
	if reported == nil || !reported.RollbackFailed || reported.Reason != "service_restart_failed" {
		t.Fatalf("reported rollback = %#v, want restart failure", reported)
	}
	marker, err := ReadWindowsServiceRollbackMarker(dataDir)
	if err != nil || marker != nil {
		t.Fatalf("ReadWindowsServiceRollbackMarker() = %#v, %v; expected no success marker", marker, err)
	}
	rollback, err := TakeUpdateRollback(dataDir)
	if err != nil || rollback == nil || !rollback.RollbackFailed || rollback.Reason != "service_restart_failed" {
		t.Fatalf("TakeUpdateRollback() = %#v, %v; want restart failure record", rollback, err)
	}
}

func prepareManualUpdateFixture(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(filepath.Join(dataDir, "update"), 0o700); err != nil {
		t.Fatal(err)
	}
	binaryPath := filepath.Join(dir, "ipgaze")
	if err := os.WriteFile(binaryPath, []byte("previous executable"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := preparePendingUpdate(binaryPath, "1.2.3", "1.2.4", false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binaryPath, []byte("candidate executable"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dataDir, binaryPath
}

func prepareManualServiceUpdateFixture(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(filepath.Join(dataDir, "update"), 0o700); err != nil {
		t.Fatal(err)
	}
	binaryPath := filepath.Join(dir, "ipgaze")
	if err := os.WriteFile(binaryPath, []byte("previous executable"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dataDir, binaryPath
}

func TestTakeUpdateRollbackIsOneTime(t *testing.T) {
	dataDir := t.TempDir()
	want := UpdateRollback{PreviousVersion: "1.2.3", AttemptedVersion: "1.2.4", FailureStage: "readiness", Reason: "candidate_not_ready"}
	contents, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dataDir, "update_rollback.json")
	if err := os.WriteFile(path, contents, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := TakeUpdateRollback(dataDir)
	if err != nil || got == nil || *got != want {
		t.Fatalf("TakeUpdateRollback() = %#v, %v; want %#v", got, err, want)
	}
	got, err = TakeUpdateRollback(dataDir)
	if err != nil || got != nil {
		t.Fatalf("second TakeUpdateRollback() = %#v, %v; want nil, nil", got, err)
	}
}

func TestWindowsServiceRollbackMarkerIsOneTime(t *testing.T) {
	dataDir := t.TempDir()
	rollback := UpdateRollback{PreviousVersion: "1.2.3", AttemptedVersion: "1.2.4", FailureStage: "readiness", Reason: "candidate_not_ready"}
	if err := writeWindowsServiceRollbackMarker(dataDir, rollback); err != nil {
		t.Fatalf("writeWindowsServiceRollbackMarker() error = %v", err)
	}
	got, err := ReadWindowsServiceRollbackMarker(dataDir)
	if err != nil || got == nil || *got != rollback {
		t.Fatalf("ReadWindowsServiceRollbackMarker() = %#v, %v; want %#v", got, err, rollback)
	}
	markerPath := filepath.Join(dataDir, "update", "1.2.4.rolled_back")
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("rollback marker should remain until acknowledgment: %v", err)
	}
	if err := RemoveWindowsServiceRollbackMarker(dataDir, rollback.AttemptedVersion); err != nil {
		t.Fatalf("RemoveWindowsServiceRollbackMarker() error = %v", err)
	}
	got, err = ReadWindowsServiceRollbackMarker(dataDir)
	if err != nil || got != nil {
		t.Fatalf("ReadWindowsServiceRollbackMarker() after acknowledgment = %#v, %v; want nil, nil", got, err)
	}
}

func TestWindowsServiceRollbackMarkerRejectsVersionMismatch(t *testing.T) {
	dataDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rollback := UpdateRollback{PreviousVersion: "1.2.3", AttemptedVersion: "1.2.4", FailureStage: "readiness", Reason: "candidate_not_ready"}
	contents, err := json.Marshal(rollback)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(updateDir, "1.2.5.rolled_back"), contents, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadWindowsServiceRollbackMarker(dataDir); err == nil {
		t.Fatal("ReadWindowsServiceRollbackMarker() accepted a mismatched filename")
	}
}

func TestWindowsServiceRollbackMarkerRejectsPathVersion(t *testing.T) {
	err := writeWindowsServiceRollbackMarker(t.TempDir(), UpdateRollback{
		PreviousVersion: "1.2.3", AttemptedVersion: "../outside", FailureStage: "readiness", Reason: "candidate_not_ready",
	})
	if err == nil {
		t.Fatal("writeWindowsServiceRollbackMarker() accepted a path version")
	}
}

func TestVerifyTrustedStagedChecksum(t *testing.T) {
	binary := []byte("published executable")
	digest := sha256.Sum256(binary)
	checksum := hex.EncodeToString(digest[:]) + "  " + getBinaryName() + "\n"
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/tags/v2.0.0" {
			_ = json.NewEncoder(w).Encode(Release{
				TagName:     "v2.0.0",
				PublishedAt: "2026-01-01T00:00:00Z",
				Assets:      []Asset{{Name: "sha256.txt", BrowserDownloadURL: server.URL + "/sha256.txt"}},
			})
			return
		}
		_, _ = io.WriteString(w, checksum)
	}))
	defer server.Close()
	origByTag := githubReleaseByTag
	githubReleaseByTag = server.URL + "/tags/"
	defer func() { githubReleaseByTag = origByTag }()

	dataDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(updateDir, "ipgaze.new"), binary, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(updateDir, "ipgaze.new.version"), []byte("v2.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	replacementDir := t.TempDir()
	verifiedPath, err := copyTrustedStagedBinary(dataDir, "2.0.0", "1.0.0", 0, replacementDir)
	if err != nil {
		t.Fatalf("copyTrustedStagedBinary() error = %v", err)
	}
	verifiedContents, err := os.ReadFile(verifiedPath)
	if err != nil {
		t.Fatalf("read verified copy: %v", err)
	}
	if string(verifiedContents) != string(binary) {
		t.Fatalf("verified copy = %q, want %q", verifiedContents, binary)
	}
	if _, err := copyTrustedStagedBinary(dataDir, "2.0.0", "2.0.0", 0, replacementDir); err == nil {
		t.Fatal("copyTrustedStagedBinary() accepted a release that is not newer than the running version")
	}
	if err := os.WriteFile(filepath.Join(updateDir, "ipgaze.new"), []byte("attacker controlled executable"), 0o700); err != nil {
		t.Fatal(err)
	}
	verifiedContents, err = os.ReadFile(verifiedPath)
	if err != nil {
		t.Fatalf("read protected copy after staged file replacement: %v", err)
	}
	if string(verifiedContents) != string(binary) {
		t.Fatal("protected verified copy changed when the staging file was replaced")
	}
}

func TestIsNewerVersion(t *testing.T) {
	tests := []struct {
		name      string
		candidate string
		current   string
		metadata  []string
		epoch     int64
		want      bool
	}{
		{name: "higher patch", candidate: "1.2.4", current: "1.2.3", want: true},
		{name: "downgrade", candidate: "1.2.2", current: "1.2.3", want: false},
		{name: "equal", candidate: "1.2.3", current: "1.2.3", want: false},
		{name: "prerelease numeric ordering", candidate: "1.2.3-beta.10", current: "1.2.3-beta.2", want: true},
		{name: "higher prerelease number", candidate: "1.2.3-beta.3", current: "1.2.3-beta.2", want: true},
		{name: "devel newer build", candidate: "devel", current: "devel", metadata: []string{"devel", "2026-01-01T00:00:02Z"}, epoch: 1767225601, want: true},
		{name: "devel older build", candidate: "devel", current: "devel", metadata: []string{"devel", "2026-01-01T00:00:00Z"}, epoch: 1767225601, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := isNewerVersion(test.candidate, test.current, test.metadata, test.epoch); got != test.want {
				t.Fatalf("isNewerVersion() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestGetBinaryName(t *testing.T) {
	name := getBinaryName()
	if !strings.HasPrefix(name, "ipgaze-") {
		t.Errorf("getBinaryName() = %q; want prefix \"ipgaze-\"", name)
	}
	if !strings.Contains(name, runtime.GOOS) {
		t.Errorf("getBinaryName() = %q; want GOOS %q", name, runtime.GOOS)
	}
	if !strings.Contains(name, runtime.GOARCH) {
		t.Errorf("getBinaryName() = %q; want GOARCH %q", name, runtime.GOARCH)
	}
	if runtime.GOOS == "windows" && !strings.HasSuffix(name, ".exe") {
		t.Errorf("getBinaryName() = %q; want .exe suffix on Windows", name)
	}
}

func TestMatchesBranch(t *testing.T) {
	tests := []struct {
		name    string
		release Release
		branch  string
		want    bool
	}{
		{"stable release matches stable", Release{TagName: "v1.2.3", Prerelease: false}, "stable", true},
		{"prerelease excluded from stable", Release{TagName: "v1.2.3-beta", Prerelease: true}, "stable", false},
		{"beta release matches beta", Release{TagName: "v1.2.3-beta", Prerelease: true}, "beta", true},
		{"stable release matches beta (cumulative)", Release{TagName: "v1.2.3", Prerelease: false}, "beta", true},
		{"rolling devel tag matches devel", Release{TagName: "devel", Prerelease: true}, "devel", true},
		{"daily alias matches devel tag", Release{TagName: "devel", Prerelease: true}, "daily", true},
		{"rolling devel tag does not match beta", Release{TagName: "devel", Prerelease: true}, "beta", false},
		{"rolling devel tag does not match stable", Release{TagName: "devel", Prerelease: true}, "stable", false},
		{"beta matches devel (cumulative)", Release{TagName: "v1.2.3-beta", Prerelease: true}, "devel", true},
		{"stable matches devel (cumulative)", Release{TagName: "v1.2.3", Prerelease: false}, "devel", true},
		{"unknown branch acts like stable", Release{TagName: "v1.2.3", Prerelease: false}, "unknown", true},
		{"prerelease excluded from unknown", Release{TagName: "v1.2.3-beta", Prerelease: true}, "unknown", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := matchesBranch(tc.release, tc.branch)
			if got != tc.want {
				t.Errorf("matchesBranch(%+v, %q) = %v; want %v", tc.release, tc.branch, got, tc.want)
			}
		})
	}
}

func TestSelectUpdateReleaseUsesSpecOrdering(t *testing.T) {
	t.Run("missing current timestamp-beta metadata uses build epoch", func(t *testing.T) {
		buildEpoch := time.Date(2026, time.January, 20, 0, 0, 0, 0, time.UTC).Unix()
		currentVersion := "20260101120000-beta"
		olderCandidate := Release{TagName: "v2.0.0-beta", Prerelease: true, PublishedAt: "2026-01-10T00:00:00Z"}
		if releaseIsNewer(olderCandidate, currentVersion, []Release{olderCandidate}, buildEpoch) {
			t.Fatal("candidate published before build epoch was considered newer without current release metadata")
		}
		newerCandidate := Release{TagName: "v2.0.0-beta", Prerelease: true, PublishedAt: "2026-01-22T00:00:00Z"}
		if !releaseIsNewer(newerCandidate, currentVersion, []Release{newerCandidate}, buildEpoch) {
			t.Fatal("candidate published after build epoch was not considered newer without current release metadata")
		}
	})

	t.Run("stable uses SemVer instead of response order", func(t *testing.T) {
		releases := []Release{
			{TagName: "v1.10.0", PublishedAt: "2025-01-01T00:00:00Z"},
			{TagName: "v1.9.9", PublishedAt: "2025-02-01T00:00:00Z"},
		}
		got, err := selectUpdateRelease(releases, "1.0.0", "stable", 0, 0)
		if err != nil || got == nil || got.TagName != "v1.10.0" {
			t.Fatalf("selectUpdateRelease() = (%+v, %v), want v1.10.0", got, err)
		}
	})

	t.Run("beta channel compares selected stable and beta by publication", func(t *testing.T) {
		releases := []Release{
			{TagName: "v2.0.0-beta", Prerelease: true, PublishedAt: "2025-03-01T00:00:00Z"},
			{TagName: "v1.9.0", PublishedAt: "2025-02-01T00:00:00Z"},
			{TagName: "v1.10.0", PublishedAt: "2025-04-01T00:00:00Z"},
		}
		got, err := selectUpdateRelease(releases, "1.0.0", "beta", 0, 0)
		if err != nil || got == nil || got.TagName != "v1.10.0" {
			t.Fatalf("selectUpdateRelease() = (%+v, %v), want stable v1.10.0 published later", got, err)
		}
	})

	t.Run("beta timestamp tags order by timestamp", func(t *testing.T) {
		releases := []Release{
			{TagName: "20260101120000-beta", Prerelease: true, PublishedAt: "2026-01-01T12:00:00Z"},
			{TagName: "20260102120000-beta", Prerelease: true, PublishedAt: "2026-01-02T12:00:00Z"},
		}
		got, err := selectUpdateRelease(releases, "20251231120000-beta", "beta", 0, 0)
		if err != nil || got == nil || got.TagName != "20260102120000-beta" {
			t.Fatalf("selectUpdateRelease() = (%+v, %v), want newest timestamp beta", got, err)
		}
	})

	t.Run("beta prefers later publication across beta formats", func(t *testing.T) {
		releases := []Release{
			{TagName: "20251231120000-beta", Prerelease: true, PublishedAt: "2025-12-31T12:00:00Z"},
			{TagName: "20260101120000-beta", Prerelease: true, PublishedAt: "2026-01-01T12:00:00Z"},
			{TagName: "v9.0.0-beta", Prerelease: true, PublishedAt: "2026-01-02T12:00:00Z"},
		}
		got, err := selectUpdateRelease(releases, "20251231120000-beta", "beta", 0, 0)
		if err != nil || got == nil || got.TagName != "v9.0.0-beta" {
			t.Fatalf("selectUpdateRelease() = (%+v, %v), want later-published semver beta", got, err)
		}
	})

	t.Run("exact publication tie prefers stable", func(t *testing.T) {
		published := "2026-01-02T12:00:00Z"
		releases := []Release{
			{TagName: "v9.0.0-beta", Prerelease: true, PublishedAt: published},
			{TagName: "v1.1.0", PublishedAt: published},
		}
		got, err := selectUpdateRelease(releases, "1.0.0", "beta", 0, 0)
		if err != nil || got == nil || got.TagName != "v1.1.0" {
			t.Fatalf("selectUpdateRelease() = (%+v, %v), want stable on publication tie", got, err)
		}
	})

	t.Run("scheduled stable picks newest eligible version", func(t *testing.T) {
		releases := []Release{
			{TagName: "v1.2.4", PublishedAt: time.Now().UTC().Add(-5 * 24 * time.Hour).Format(time.RFC3339)},
			{TagName: "v1.2.3", PublishedAt: time.Now().UTC().Add(-40 * 24 * time.Hour).Format(time.RFC3339)},
		}
		got, err := selectUpdateRelease(releases, "1.2.2", "stable", 0, 30)
		if err != nil || got == nil || got.TagName != "v1.2.3" {
			t.Fatalf("selectUpdateRelease() = (%+v, %v), want eligible v1.2.3", got, err)
		}
	})

	t.Run("devel uses latest publication and one hour threshold", func(t *testing.T) {
		epoch := time.Now().UTC().Add(-45 * time.Minute).Unix()
		releases := []Release{
			{TagName: "devel", Prerelease: true, PublishedAt: time.Now().UTC().Add(-30 * time.Minute).Format(time.RFC3339)},
			{TagName: "v9.0.0", PublishedAt: time.Now().UTC().Add(-90 * time.Minute).Format(time.RFC3339)},
		}
		got, err := selectUpdateRelease(releases, "1.0.0", "devel", epoch, 30)
		if err != nil || got != nil {
			t.Fatalf("selectUpdateRelease() = (%+v, %v), want nil because newest candidate is within one hour of build", got, err)
		}
	})

	t.Run("running devel can receive a later rolling release", func(t *testing.T) {
		release := Release{TagName: "devel", Prerelease: true, PublishedAt: time.Now().UTC().Add(-30 * time.Minute).Format(time.RFC3339)}
		got, err := selectUpdateRelease([]Release{release}, "devel", "devel", time.Now().UTC().Add(-2*time.Hour).Unix(), 0)
		if err != nil || got == nil || got.TagName != "devel" {
			t.Fatalf("selectUpdateRelease() = (%+v, %v), want rolling devel release", got, err)
		}
	})

	t.Run("running devel ignores a rolling release inside the hour", func(t *testing.T) {
		release := Release{TagName: "devel", Prerelease: true, PublishedAt: time.Now().UTC().Add(-20 * time.Minute).Format(time.RFC3339)}
		got, err := selectUpdateRelease([]Release{release}, "devel", "devel", time.Now().UTC().Add(-40*time.Minute).Unix(), 0)
		if err != nil || got != nil {
			t.Fatalf("selectUpdateRelease() = (%+v, %v), want nil inside one-hour threshold", got, err)
		}
	})
}

func TestCheckForUpdateStable_UpToDate(t *testing.T) {
	release := Release{TagName: "v1.0.0", Prerelease: false}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode([]Release{release}); err != nil {
			t.Errorf("encode release response: %v", err)
		}
	}))
	defer srv.Close()

	origAll := githubReleasesAll
	githubReleasesAll = srv.URL
	defer func() { githubReleasesAll = origAll }()

	got, err := CheckForUpdate(context.Background(), "1.0.0", "stable", 0)
	if err != nil {
		t.Fatalf("CheckForUpdate error: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil (up to date), got %+v", got)
	}
}

func TestCheckForUpdateStable_NewVersion(t *testing.T) {
	release := Release{TagName: "v1.1.0", Prerelease: false}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode([]Release{release}); err != nil {
			t.Errorf("encode release response: %v", err)
		}
	}))
	defer srv.Close()

	origAll := githubReleasesAll
	githubReleasesAll = srv.URL
	defer func() { githubReleasesAll = origAll }()

	got, err := CheckForUpdate(context.Background(), "1.0.0", "stable", 0)
	if err != nil {
		t.Fatalf("CheckForUpdate error: %v", err)
	}
	if got == nil {
		t.Fatal("expected a release, got nil")
	}
	if got.TagName != "v1.1.0" {
		t.Errorf("got tag %q; want %q", got.TagName, "v1.1.0")
	}
}

func TestCheckForUpdateDevelChannelDetectsNewNightly(t *testing.T) {
	release := Release{TagName: "devel", Prerelease: true, PublishedAt: time.Now().UTC().Format(time.RFC3339)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode([]Release{release}); err != nil {
			t.Errorf("encode devel release response: %v", err)
		}
	}))
	defer srv.Close()

	origAll := githubReleasesAll
	githubReleasesAll = srv.URL
	defer func() { githubReleasesAll = origAll }()

	got, err := CheckForUpdate(context.Background(), "1.0.0", "daily", time.Now().Add(-24*time.Hour).Unix())
	if err != nil {
		t.Fatalf("CheckForUpdate error: %v", err)
	}
	if got == nil || got.TagName != "devel" {
		t.Fatalf("CheckForUpdate() = %#v, want the newer devel release", got)
	}
}

func TestCheckForUpdateBeta_UpToDate(t *testing.T) {
	releases := []Release{
		{TagName: "v1.0.0-beta", Prerelease: true},
		{TagName: "v0.9.0", Prerelease: false},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(releases); err != nil {
			t.Errorf("encode releases response: %v", err)
		}
	}))
	defer srv.Close()

	origAll := githubReleasesAll
	githubReleasesAll = srv.URL
	defer func() { githubReleasesAll = origAll }()

	got, err := CheckForUpdate(context.Background(), "1.0.0-beta", "beta", 0)
	if err != nil {
		t.Fatalf("CheckForUpdate error: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil (up to date), got %+v", got)
	}
}

func TestCheckForUpdateNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	origAll := githubReleasesAll
	githubReleasesAll = srv.URL
	defer func() { githubReleasesAll = origAll }()

	got, err := CheckForUpdate(context.Background(), "1.0.0", "stable", 0)
	if err != nil {
		t.Fatalf("CheckForUpdate error: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil for HTTP 404, got %+v", got)
	}
}

func TestCheckForUpdateGoneIsFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusGone)
	}))
	defer srv.Close()

	origAll := githubReleasesAll
	githubReleasesAll = srv.URL
	defer func() { githubReleasesAll = origAll }()

	if _, err := CheckForUpdate(context.Background(), "1.0.0", "stable", 0); err == nil {
		t.Fatal("CheckForUpdate accepted HTTP 410 as current")
	}
}

func TestCheckForUpdateAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	origAll := githubReleasesAll
	githubReleasesAll = srv.URL
	defer func() { githubReleasesAll = origAll }()

	_, err := CheckForUpdate(context.Background(), "1.0.0", "stable", 0)
	if err == nil {
		t.Error("expected error on 500, got nil")
	}
}

func TestIsEligible(t *testing.T) {
	oldTime := time.Now().Add(-40 * 24 * time.Hour).Format(time.RFC3339)
	newTime := time.Now().Add(-1 * 24 * time.Hour).Format(time.RFC3339)

	tests := []struct {
		name      string
		release   Release
		deferDays int
		want      bool
	}{
		{"defer 0 always eligible", Release{PublishedAt: newTime}, 0, true},
		{"negative defer always eligible", Release{PublishedAt: newTime}, -1, true},
		{"old release passes defer window", Release{PublishedAt: oldTime}, 30, true},
		{"new release fails defer window", Release{PublishedAt: newTime}, 30, false},
		{"empty published_at is not eligible", Release{PublishedAt: ""}, 30, false},
		{"invalid published_at is not eligible", Release{PublishedAt: "not-a-date"}, 30, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := IsEligible(tc.release, tc.deferDays)
			if got != tc.want {
				t.Errorf("IsEligible() = %v, want %v", got, tc.want)
			}
		})
	}
}
