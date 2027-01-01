package run

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRequiredResetVersionUsesReachedCutoff(t *testing.T) {
	oldVersion, oldCutoff, oldBase, oldEnabled := ProjectSpecVersion, AppResetCutoff, AppResetBaseCutoff, AppResetEnabled
	ProjectSpecVersion, AppResetCutoff, AppResetBaseCutoff, AppResetEnabled = "202701010000", "202701020000", "202612311211", true
	t.Cleanup(func() {
		ProjectSpecVersion, AppResetCutoff, AppResetBaseCutoff, AppResetEnabled = oldVersion, oldCutoff, oldBase, oldEnabled
	})

	cutoff, required, err := requiredResetVersion(time.Date(2027, time.January, 3, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if cutoff != "202701020000" || required != cutoff {
		t.Fatalf("requiredResetVersion() = %q, %q; want reached cutoff", cutoff, required)
	}
}

func TestRequiredResetVersionIgnoresFutureCutoff(t *testing.T) {
	oldVersion, oldCutoff, oldBase, oldEnabled := ProjectSpecVersion, AppResetCutoff, AppResetBaseCutoff, AppResetEnabled
	ProjectSpecVersion, AppResetCutoff, AppResetBaseCutoff, AppResetEnabled = "202612311254", "202801010000", "202612311211", true
	t.Cleanup(func() {
		ProjectSpecVersion, AppResetCutoff, AppResetBaseCutoff, AppResetEnabled = oldVersion, oldCutoff, oldBase, oldEnabled
	})

	cutoff, required, err := requiredResetVersion(time.Date(2027, time.January, 3, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if cutoff != "202612311211" || required != ProjectSpecVersion {
		t.Fatalf("requiredResetVersion() = %q, %q; want base cutoff and spec version", cutoff, required)
	}
}

func TestRequiredResetVersionHonorsResetFloorWithResetOff(t *testing.T) {
	oldVersion, oldCutoff, oldBase, oldEnabled, oldFloor := ProjectSpecVersion, AppResetCutoff, AppResetBaseCutoff, AppResetEnabled, AppResetFloor
	ProjectSpecVersion, AppResetCutoff, AppResetBaseCutoff, AppResetEnabled, AppResetFloor = "202612311254", "202612311211", "202612311211", false, "202701010000"
	t.Cleanup(func() {
		ProjectSpecVersion, AppResetCutoff, AppResetBaseCutoff, AppResetEnabled, AppResetFloor = oldVersion, oldCutoff, oldBase, oldEnabled, oldFloor
	})

	cutoff, required, err := requiredResetVersion(time.Date(2027, time.January, 2, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if cutoff != AppResetFloor || required != AppResetFloor {
		t.Fatalf("requiredResetVersion() = %q, %q; want reset floor", cutoff, required)
	}
}

func TestRequiredResetVersionIgnoresCutoffWhenResetIsOff(t *testing.T) {
	oldVersion, oldCutoff, oldBase, oldEnabled, oldFloor := ProjectSpecVersion, AppResetCutoff, AppResetBaseCutoff, AppResetEnabled, AppResetFloor
	ProjectSpecVersion, AppResetCutoff, AppResetBaseCutoff, AppResetEnabled, AppResetFloor = "202612311254", "202801010000", "202612311211", false, ""
	t.Cleanup(func() {
		ProjectSpecVersion, AppResetCutoff, AppResetBaseCutoff, AppResetEnabled, AppResetFloor = oldVersion, oldCutoff, oldBase, oldEnabled, oldFloor
	})

	cutoff, required, err := requiredResetVersion(time.Date(2027, time.January, 3, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if cutoff != "202612311211" || required != ProjectSpecVersion {
		t.Fatalf("requiredResetVersion() = %q, %q; want the spec version without the disabled cutoff", cutoff, required)
	}
}

func TestRemoveResetDirectoryContentsKeepsOnlyNamedEntriesAndNeverFollowsLinks(t *testing.T) {
	root := t.TempDir()
	kept := filepath.Join(root, "kept")
	removed := filepath.Join(root, "removed")
	external := t.TempDir()
	externalFile := filepath.Join(external, "sentinel")
	for _, path := range []string{kept, removed} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(kept, "entry"), []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(removed, "entry"), []byte("removed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(externalFile, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}

	if err := removeResetDirectoryContents(root, map[string]bool{"kept": true}); err != nil {
		t.Fatalf("removeResetDirectoryContents() error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(kept, "entry")); err != nil {
		t.Fatalf("kept entry missing: %v", err)
	}
	if _, err := os.Stat(removed); !os.IsNotExist(err) {
		t.Fatalf("unkept directory remains: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "linked")); !os.IsNotExist(err) {
		t.Fatalf("symlink remains after reset: %v", err)
	}
	if _, err := os.Stat(externalFile); err != nil {
		t.Fatalf("reset followed a symlink outside its tree: %v", err)
	}
}

func TestRemoveResetDirectoryContentsPreservesSQLiteFilesWhenDatabaseWasNotReset(t *testing.T) {
	root := t.TempDir()
	databaseDir := filepath.Join(root, "data", "custom", "db")
	if err := os.MkdirAll(databaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(databaseDir, "server.db")
	for _, path := range []string{database, database + "-wal", database + "-shm", filepath.Join(databaseDir, "unrelated")} {
		if err := os.WriteFile(path, []byte(path), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	preserved := []string{database, database + "-wal", database + "-shm", database + "-journal"}
	if err := removeResetDirectoryContentsPreserving(filepath.Join(root, "data"), nil, preserved); err != nil {
		t.Fatalf("preserve SQLite files during directory wipe: %v", err)
	}
	for _, path := range preserved[:3] {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("SQLite file %s was removed: %v", filepath.Base(path), err)
		}
	}
	if _, err := os.Stat(filepath.Join(databaseDir, "unrelated")); !os.IsNotExist(err) {
		t.Errorf("unrelated database-directory entry remains: %v", err)
	}
}

func TestPathWithinOwnedRoots(t *testing.T) {
	root := t.TempDir()
	if !pathWithinOwnedRoots(filepath.Join(root, "child"), []string{root}) {
		t.Fatal("path inside app-owned root was rejected")
	}
	if pathWithinOwnedRoots(filepath.Join(root, "..", "outside"), []string{root}) {
		t.Fatal("path outside app-owned root was accepted")
	}
}
