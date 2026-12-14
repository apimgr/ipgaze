package run

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/db"
)

func TestBackupManifestSourceDriverLegacyFallback(t *testing.T) {
	if got := backupManifestSourceDriver(map[string]interface{}{"contents": []interface{}{"app_secrets.json", "server.db"}}); got != "sqlite" {
		t.Fatalf("legacy source driver = %q, want sqlite", got)
	}
	if got := backupManifestSourceDriver(map[string]interface{}{"contents": []interface{}{"app_secrets.json"}}); got != "" {
		t.Fatalf("remote legacy source driver = %q, want unknown", got)
	}
	if got := backupManifestSourceDriver(map[string]interface{}{"source_driver": "libsql", "contents": []interface{}{"server.db"}}); got != "libsql" {
		t.Fatalf("explicit source driver = %q, want libsql", got)
	}
	if got := backupManifestSourceDriver(map[string]interface{}{"source_driver": "unknown", "contents": []interface{}{"server.db"}}); got != "" {
		t.Fatalf("invalid explicit source driver = %q, want unknown", got)
	}
}

func TestConfiguredCacheDBPathForRemoteDrivers(t *testing.T) {
	dbDir := t.TempDir()
	for _, driver := range []string{"libsql", "postgres", "mysql", "mssql"} {
		cfg := &config.AppConfig{}
		cfg.Database.Driver = driver
		if got, want := configuredCacheDBPath(cfg, dbDir), filepath.Join(dbDir, "cache.db"); got != want {
			t.Errorf("configuredCacheDBPath(%q) = %q, want %q", driver, got, want)
		}
	}
	cfg := &config.AppConfig{}
	cfg.Database.Driver = "sqlite"
	if got := configuredCacheDBPath(cfg, dbDir); got != "" {
		t.Errorf("configuredCacheDBPath(sqlite) = %q, want empty", got)
	}
}

func TestImportBackupAppSecretsIfAbsentKeepsExistingRows(t *testing.T) {
	store, err := db.OpenSQLite(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := db.EnsureSchema(store); err != nil {
		t.Fatal(err)
	}
	current := []backupSecretRecord{{Name: "installation_secret", Value: "live", UpdatedAt: "2026-01-01T00:00:00Z"}}
	if err := importBackupAppSecrets(store, current); err != nil {
		t.Fatal(err)
	}
	archive := []backupSecretRecord{{Name: "installation_secret", Value: "archive", UpdatedAt: "2025-01-01T00:00:00Z"}}
	imported, err := importBackupAppSecretsIfAbsent(store, archive)
	if err != nil {
		t.Fatal(err)
	}
	if imported {
		t.Fatal("existing app_secrets rows were replaced")
	}
	var got string
	if err := store.QueryRowContext(t.Context(), `SELECT value FROM app_secrets WHERE name = ?`, "installation_secret").Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "live" {
		t.Fatalf("installation_secret = %q, want live", got)
	}
}

func TestImportBackupAppSecretsIfAbsentImportsEmptyTable(t *testing.T) {
	store, err := db.OpenSQLite(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := db.EnsureSchema(store); err != nil {
		t.Fatal(err)
	}
	archive := []backupSecretRecord{{Name: "installation_secret", Value: "archive", UpdatedAt: "2025-01-01T00:00:00Z"}}
	imported, err := importBackupAppSecretsIfAbsent(store, archive)
	if err != nil {
		t.Fatal(err)
	}
	if !imported {
		t.Fatal("empty app_secrets table was not initialized from the archive")
	}
	var got string
	if err := store.QueryRowContext(t.Context(), `SELECT value FROM app_secrets WHERE name = ?`, "installation_secret").Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "archive" {
		t.Fatalf("installation_secret = %q, want archive", got)
	}
}

func TestRestoredDatabaseSourcePrefersTopLevelAndFindsLegacyDataDatabase(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	legacyDB := filepath.Join(root, "extract", "data", "db")
	if err := os.MkdirAll(legacyDB, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyFile := filepath.Join(legacyDB, "server.db")
	if err := os.WriteFile(legacyFile, []byte("legacy"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, legacy := restoredDatabaseSource(filepath.Join(root, "extract"), dataDir)
	if got != legacyDB || !legacy {
		t.Fatalf("legacy source = (%q, %t), want (%q, true)", got, legacy, legacyDB)
	}
	topLevelDB := filepath.Join(root, "extract", "db")
	if err := os.MkdirAll(topLevelDB, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(topLevelDB, "server.db"), []byte("current"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, legacy = restoredDatabaseSource(filepath.Join(root, "extract"), dataDir)
	if got != topLevelDB || legacy {
		t.Fatalf("top-level source = (%q, %t), want (%q, false)", got, legacy, topLevelDB)
	}
}

func TestRestoreDatabaseDirWritesThroughDatabaseFileLink(t *testing.T) {
	root := t.TempDir()
	sourceDir := filepath.Join(root, "archive", "db")
	targetDir := filepath.Join(root, "live", "db")
	if err := os.MkdirAll(sourceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(sourceDir, "server.db")
	if err := os.WriteFile(source, []byte("restored database"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "external", "server.db")
	if err := os.Mkdir(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("old database"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(targetDir, "server.db")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("create database symlink: %v", err)
	}
	if err := restoreDatabaseDir(sourceDir, targetDir); err != nil {
		t.Fatalf("restoreDatabaseDir(): %v", err)
	}
	if info, err := os.Lstat(link); err != nil {
		t.Fatal(err)
	} else if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("database symlink was replaced")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "restored database" {
		t.Errorf("restored target contents = %q", got)
	}
}

func TestRestoreDatabaseDirCreatesDanglingLinkTarget(t *testing.T) {
	root := t.TempDir()
	sourceDir := filepath.Join(root, "archive", "db")
	targetDir := filepath.Join(root, "live", "db")
	if err := os.MkdirAll(sourceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourceDir, "server.db"), []byte("restored database"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "external", "nested", "server.db")
	link := filepath.Join(targetDir, "server.db")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("create dangling database symlink: %v", err)
	}
	if err := restoreDatabaseDir(sourceDir, targetDir); err != nil {
		t.Fatalf("restoreDatabaseDir(): %v", err)
	}
	if info, err := os.Lstat(link); err != nil {
		t.Fatal(err)
	} else if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("dangling database symlink was replaced")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "restored database" {
		t.Errorf("restored target contents = %q", got)
	}
}

func TestRestoreLegacyNestedDatabasePreservesFileLink(t *testing.T) {
	root := t.TempDir()
	archiveData := filepath.Join(root, "archive", "data")
	archiveDB := filepath.Join(archiveData, "db")
	if err := os.MkdirAll(filepath.Join(archiveDB, "valkey"), 0o700); err != nil {
		t.Fatal(err)
	}
	databaseSource := filepath.Join(archiveDB, "server.db")
	if err := os.WriteFile(databaseSource, []byte("restored database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archiveDB, "valkey", "store"), []byte("restored valkey"), 0o600); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "live", "data")
	dbDir := filepath.Join(dataDir, "db")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	databaseTarget := filepath.Join(root, "external", "server.db")
	if err := os.MkdirAll(filepath.Dir(databaseTarget), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(databaseTarget, []byte("old database"), 0o600); err != nil {
		t.Fatal(err)
	}
	databaseLink := filepath.Join(dbDir, "server.db")
	if err := os.Symlink(databaseTarget, databaseLink); err != nil {
		t.Skipf("create database symlink: %v", err)
	}
	if err := restoreLegacyDatabaseFile(databaseSource, dbDir); err != nil {
		t.Fatalf("restoreLegacyDatabaseFile(): %v", err)
	}
	if err := restoreDataDirPreservingDatabase(archiveData, dataDir); err != nil {
		t.Fatalf("restoreDataDirPreservingDatabase(): %v", err)
	}
	info, err := os.Lstat(databaseLink)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("legacy database symlink was replaced")
	}
	got, err := os.ReadFile(databaseTarget)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "restored database" {
		t.Fatalf("restored target contents = %q", got)
	}
	got, err = os.ReadFile(filepath.Join(dbDir, "valkey", "store"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "restored valkey" {
		t.Fatalf("restored data contents = %q", got)
	}
}

func TestRestoreDataDirPreservesDatabaseDirectoryLink(t *testing.T) {
	root := t.TempDir()
	archiveData := filepath.Join(root, "archive", "data")
	archiveDB := filepath.Join(archiveData, "db")
	if err := os.MkdirAll(archiveDB, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archiveDB, "server.db"), []byte("archived"), 0o600); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "live", "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	databaseTarget := filepath.Join(root, "external", "db")
	if err := os.MkdirAll(databaseTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(databaseTarget, "server.db"), []byte("live"), 0o600); err != nil {
		t.Fatal(err)
	}
	databaseLink := filepath.Join(dataDir, "db")
	if err := os.Symlink(databaseTarget, databaseLink); err != nil {
		t.Skipf("create database directory symlink: %v", err)
	}
	if err := restoreDataDirPreservingDatabase(archiveData, dataDir); err != nil {
		t.Fatalf("restoreDataDirPreservingDatabase(): %v", err)
	}
	info, err := os.Lstat(databaseLink)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("database directory symlink was replaced")
	}
	got, err := os.ReadFile(filepath.Join(databaseTarget, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "live" {
		t.Fatalf("database directory target contents = %q, want live", got)
	}
}
