package run

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestCollectBackupFilesMapsPrefixedSnapshotToLogicalDatabasePath(t *testing.T) {
	temporaryDirectory := t.TempDir()
	snapshotPath := filepath.Join(temporaryDirectory, "ipgaze-server.db")
	wantContents := []byte("snapshot database")
	if err := os.WriteFile(snapshotPath, wantContents, 0o600); err != nil {
		t.Fatalf("write prefixed snapshot: %v", err)
	}

	files, err := collectBackupFiles(backupArchiveLayout{
		dbDir:          temporaryDirectory,
		dbSnapshotPath: snapshotPath,
		sourceDriver:   "sqlite",
	})
	if err != nil {
		t.Fatalf("collect snapshot files: %v", err)
	}
	if len(files) != 1 {
		t.Fatalf("collected %d files, want one database file", len(files))
	}
	if files[0].Path != "db/server.db" {
		t.Errorf("archive path = %q, want db/server.db", files[0].Path)
	}
	if !bytes.Equal(files[0].data, wantContents) {
		t.Errorf("archive content = %q, want %q", files[0].data, wantContents)
	}
}

func TestExtractBackupArchivePrefixesTemporaryFilesAndMaterializesLogicalNames(t *testing.T) {
	files := []backupFileRecord{
		{Path: "config/server.yml", data: []byte("server: {}\n")},
		{Path: "db/server.db", data: []byte("database")},
	}
	archive, err := encodeBackupFiles(map[string]interface{}{"files": backupFileManifest(files)}, files)
	if err != nil {
		t.Fatalf("encode backup: %v", err)
	}
	temporaryDirectory := t.TempDir()
	if err := extractBackupArchive(archive, temporaryDirectory); err != nil {
		t.Fatalf("extract backup: %v", err)
	}
	for _, logicalPath := range []string{"config/server.yml", "db/server.db", "manifest.json"} {
		stagedPath := stagedBackupPath(t, temporaryDirectory, logicalPath)
		if _, err := os.Stat(stagedPath); err != nil {
			t.Errorf("prefixed staged file %q: %v", logicalPath, err)
		}
		if _, err := os.Stat(filepath.Join(temporaryDirectory, filepath.FromSlash(logicalPath))); !os.IsNotExist(err) {
			t.Errorf("logical file %q unexpectedly exists in temporary tree: %v", logicalPath, err)
		}
	}
	finalDirectory := t.TempDir()
	if err := materializeBackupTree(temporaryDirectory, finalDirectory); err != nil {
		t.Fatalf("materialize backup tree: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(finalDirectory, "config", "server.yml"))
	if err != nil {
		t.Fatalf("read materialized config: %v", err)
	}
	if string(got) != "server: {}\n" {
		t.Errorf("materialized config = %q", got)
	}
}

func TestBackupTempPathRejectsTraversal(t *testing.T) {
	for _, name := range []string{"../outside", "/absolute", "db/../../outside", ""} {
		if _, err := backupTempPath(t.TempDir(), name); err == nil {
			t.Errorf("backupTempPath accepted %q", name)
		}
	}
}
