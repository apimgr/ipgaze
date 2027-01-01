package run

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFailedDailyBackupDoesNotAdvanceFallbackLocationState(t *testing.T) {
	for _, test := range []struct {
		name          string
		previousState backupLocationState
	}{
		{name: "first backup"},
		{
			name: "preserve existing state",
			previousState: backupLocationState{
				Primary:         filepath.Join("/", "configured-backups"),
				UsedDirectories: []string{filepath.Join("/", "previous-backups")},
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			dataDir := filepath.Join(root, "data")
			primary := filepath.Join(root, "primary")
			fallback := filepath.Join(dataDir, "backup")
			statePath := filepath.Join(dataDir, "backup.state")
			if err := os.MkdirAll(dataDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if len(test.previousState.UsedDirectories) > 0 {
				if err := writeBackupLocationState(statePath, test.previousState); err != nil {
					t.Fatalf("write previous backup state: %v", err)
				}
			}
			locations, err := loadBackupLocations(primary, dataDir, statePath, false)
			if err != nil {
				t.Fatalf("load backup locations: %v", err)
			}
			var stateBefore []byte
			if len(test.previousState.UsedDirectories) > 0 {
				stateBefore, err = os.ReadFile(statePath)
				if err != nil {
					t.Fatalf("read previous backup state: %v", err)
				}
			}

			archiveErr := errors.New("simulated full archive creation failure")
			createArchive := func() error { return archiveErr }
			err = runDailyBackupPair(
				func() error { return nil },
				func() error {
					if err := createArchive(); err != nil {
						return err
					}
					return locations.recordSuccess(fallback)
				},
				func() error { return nil },
				func() {},
			)
			if !errors.Is(err, archiveErr) {
				t.Fatalf("daily backup error = %v, want %v", err, archiveErr)
			}

			if len(stateBefore) == 0 {
				if _, err := os.Lstat(statePath); !os.IsNotExist(err) {
					t.Fatalf("backup.state after failed first backup: err=%v, want absent", err)
				}
			} else {
				stateAfter, err := os.ReadFile(statePath)
				if err != nil {
					t.Fatalf("read backup.state after failure: %v", err)
				}
				if string(stateAfter) != string(stateBefore) {
					t.Fatalf("backup.state changed after failed archive: got %s, want %s", stateAfter, stateBefore)
				}
			}
			if _, err := os.Lstat(filepath.Join(fallback, ".ipgaze-backup")); !os.IsNotExist(err) {
				t.Fatalf("fallback marker after failed archive: err=%v, want absent", err)
			}
			if locations.directoryUsed(fallback) {
				t.Fatalf("fallback was recorded as used after failed archive: %v", locations.state.UsedDirectories)
			}
		})
	}
}

func TestFailedManualBackupDoesNotMarkBackupDirectoryUsed(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	fallback := filepath.Join(dataDir, "backup")
	statePath := filepath.Join(dataDir, "backup.state")
	locations, err := loadBackupLocations(filepath.Join(root, "primary"), dataDir, statePath, true)
	if err != nil {
		t.Fatal(err)
	}
	archiveErr := errors.New("simulated archive creation failure")
	err = runManualBackupAndRecordLocation(
		func() error { return archiveErr },
		func() error { return locations.recordSuccess(fallback) },
	)
	if !errors.Is(err, archiveErr) {
		t.Fatalf("manual backup error = %v, want %v", err, archiveErr)
	}
	if _, err := os.Lstat(filepath.Join(fallback, ".ipgaze-backup")); !os.IsNotExist(err) {
		t.Fatalf("fallback marker after failed manual backup: err=%v, want absent", err)
	}
	if _, err := os.Lstat(statePath); !os.IsNotExist(err) {
		t.Fatalf("backup.state after failed manual backup: err=%v, want absent", err)
	}
}

func TestBackupLocationStatePersistsPrimaryAndUsedMarkers(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	primary := filepath.Join(root, "primary")
	fallback := filepath.Join(dataDir, "backup")
	statePath := filepath.Join(dataDir, "backup.state")
	if err := os.MkdirAll(fallback, 0o700); err != nil {
		t.Fatal(err)
	}
	locations, err := loadBackupLocations(primary, dataDir, statePath, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(primary, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := locations.recordSuccess(fallback); err != nil {
		t.Fatalf("record fallback success: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fallback, ".ipgaze-backup")); err != nil {
		t.Fatalf("fallback marker missing: %v", err)
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("backup.state missing: %v", err)
	}
	reloaded, err := loadBackupLocations(filepath.Join(root, "different-default"), dataDir, statePath, true)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Primary != primary || !reloaded.directoryUsed(fallback) {
		t.Fatalf("reloaded location = primary %q used %v; want %q and fallback recorded", reloaded.Primary, reloaded.state.UsedDirectories, primary)
	}
}

func TestBackupLocationMarkerPreventsStalePrimarySelection(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	primary := filepath.Join(root, "primary")
	fallback := filepath.Join(dataDir, "backup")
	statePath := filepath.Join(dataDir, "backup.state")
	for _, dir := range []string{primary, fallback} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeBackupLocationState(statePath, backupLocationState{Primary: primary, UsedDirectories: []string{primary}}); err != nil {
		t.Fatal(err)
	}
	locations, err := loadBackupLocations(primary, dataDir, statePath, true)
	if err != nil {
		t.Fatal(err)
	}
	target, primaryErr, targetErr := locations.target("test-user")
	if targetErr != nil || primaryErr == nil || target != fallback {
		t.Fatalf("target = %q primaryErr=%v targetErr=%v; want fallback with missing-marker primary failure", target, primaryErr, targetErr)
	}
}

func TestSyncFallbackCopiesFullBeforeIncrementalAndRecoversDuplicate(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	primary := filepath.Join(root, "primary")
	fallback := filepath.Join(dataDir, "backup")
	statePath := filepath.Join(dataDir, "backup.state")
	for _, dir := range []string{primary, fallback} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	locations, err := loadBackupLocations(primary, dataDir, statePath, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := locations.recordSuccess(fallback); err != nil {
		t.Fatalf("record fallback backup location: %v", err)
	}
	full := filepath.Join(fallback, "ipgaze_backup_2026-01-01.tar.gz")
	daily := filepath.Join(fallback, "ipgaze-daily.tar.gz")
	for path, data := range map[string]string{full: "full", daily: "incremental"} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, time.Now(), time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if err := locations.syncFallback("test-user"); err != nil {
		t.Fatalf("sync fallback: %v", err)
	}
	for _, name := range []string{filepath.Base(full), filepath.Base(daily)} {
		if _, err := os.Stat(filepath.Join(primary, name)); err != nil {
			t.Fatalf("primary copy %s missing: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(fallback, name)); !os.IsNotExist(err) {
			t.Fatalf("fallback copy %s remains after verified sync: %v", name, err)
		}
	}
	if !locations.directoryUsed(primary) || !locations.directoryUsed(fallback) {
		t.Fatalf("used directories = %v; want both roots", locations.state.UsedDirectories)
	}

	duplicate := filepath.Join(fallback, filepath.Base(full))
	if err := os.WriteFile(duplicate, []byte("full"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := locations.syncFallback("test-user"); err != nil {
		t.Fatalf("recover interrupted sync duplicate: %v", err)
	}
	if _, err := os.Stat(duplicate); !os.IsNotExist(err) {
		t.Fatalf("identical fallback duplicate remains after recovery: %v", err)
	}
}

func TestBackupSelectionChecksBothRoots(t *testing.T) {
	root := t.TempDir()
	primary := filepath.Join(root, "primary")
	fallback := filepath.Join(root, "fallback")
	for _, dir := range []string{primary, fallback} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	older := filepath.Join(primary, "ipgaze_backup_2026-01-01.tar.gz")
	newer := filepath.Join(fallback, "ipgaze_backup_2026-01-02.tar.gz")
	for _, path := range []string{older, newer} {
		if err := os.WriteFile(path, []byte("archive"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	selected, err := newestFullBackupInDirs(primary, fallback)
	if err != nil || selected != newer {
		t.Fatalf("newest full = %q err=%v; want fallback archive %q", selected, err, newer)
	}
	selected, err = resolveBackupArchiveInDirs(filepath.Base(newer), primary, fallback)
	if err != nil || selected != newer {
		t.Fatalf("named fallback archive = %q err=%v; want %q", selected, err, newer)
	}
}

func TestBackupTestSelectionReadsFullAndIncrementalsAcrossRoots(t *testing.T) {
	root := t.TempDir()
	primary := filepath.Join(root, "primary")
	fallback := filepath.Join(root, "fallback")
	for _, dir := range []string{primary, fallback} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{
		filepath.Join(primary, "ipgaze_backup_2026-01-01.tar.gz"),
		filepath.Join(fallback, "ipgaze_backup_2026-01-02.tar.gz"),
		filepath.Join(primary, "ipgaze-daily.tar.gz"),
		filepath.Join(fallback, "ipgaze-hourly.tar.gz.enc"),
	} {
		if err := os.WriteFile(path, []byte("archive"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	archives, err := backupTestArchivePathsInDirs(primary, fallback, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		filepath.Join(fallback, "ipgaze_backup_2026-01-02.tar.gz"),
		filepath.Join(primary, "ipgaze-daily.tar.gz"),
		filepath.Join(fallback, "ipgaze-hourly.tar.gz.enc"),
	}
	if len(archives) != len(want) {
		t.Fatalf("backup test archives = %v; want %v", archives, want)
	}
	for i := range want {
		if archives[i] != want[i] {
			t.Errorf("backup test archive %d = %q; want %q", i, archives[i], want[i])
		}
	}
}
