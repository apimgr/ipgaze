package run

import (
	"encoding/json"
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

func TestRestoreRemoteBackupStatePreparesProviderBeforeFileSwap(t *testing.T) {
	root := t.TempDir()
	backupPath := filepath.Join(root, "backup.db")
	backup, err := db.OpenSQLite(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureSchema(backup); err != nil {
		t.Fatal(err)
	}
	if _, err := backup.Exec(`INSERT INTO owners(id) VALUES('archive-owner')`); err != nil {
		t.Fatal(err)
	}
	if err := backup.Close(); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(root, "app_secrets.json")
	secrets, err := json.Marshal([]backupSecretRecord{{Name: "installation_secret", Value: "archive-secret", UpdatedAt: "2026-01-01T00:00:00Z"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretsPath, secrets, 0o600); err != nil {
		t.Fatal(err)
	}
	target, err := db.OpenSQLite(filepath.Join(root, "target.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = target.Close() }()
	if err := db.EnsureSchema(target); err != nil {
		t.Fatal(err)
	}
	if err := restoreRemoteBackupState(target, "sqlite", backupPath, secretsPath, false); err != nil {
		t.Fatalf("restoreRemoteBackupState: %v", err)
	}
	var ownerCount, secretCount int
	if err := target.QueryRow(`SELECT COUNT(*) FROM owners WHERE id = 'archive-owner'`).Scan(&ownerCount); err != nil {
		t.Fatal(err)
	}
	if err := target.QueryRow(`SELECT COUNT(*) FROM app_secrets WHERE name = 'installation_secret'`).Scan(&secretCount); err != nil {
		t.Fatal(err)
	}
	if ownerCount != 1 || secretCount != 1 {
		t.Fatalf("restored owner/secrets counts = %d/%d, want 1/1", ownerCount, secretCount)
	}
}

func TestRestoreRemoteBackupStatePreservesLiveRowsAndKeyMaterial(t *testing.T) {
	root := t.TempDir()
	backupPath := filepath.Join(root, "backup.db")
	backup, err := db.OpenSQLite(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureSchema(backup); err != nil {
		t.Fatal(err)
	}
	if _, err := backup.Exec(`INSERT INTO owners(id) VALUES('archive-owner')`); err != nil {
		t.Fatal(err)
	}
	if err := backup.Close(); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(root, "app_secrets.json")
	if err := os.WriteFile(secretsPath, []byte(`[{"name":"installation_secret","value":"archive-secret","updated_at":"2026-01-01T00:00:00Z"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	target, err := db.OpenSQLite(filepath.Join(root, "target.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = target.Close() }()
	if err := db.EnsureSchema(target); err != nil {
		t.Fatal(err)
	}
	if _, err := target.Exec(`INSERT INTO owners(id) VALUES('live-owner')`); err != nil {
		t.Fatal(err)
	}
	if err := importBackupAppSecrets(target, []backupSecretRecord{{Name: "installation_secret", Value: "live-secret", UpdatedAt: "2026-01-02T00:00:00Z"}}); err != nil {
		t.Fatal(err)
	}
	if err := restoreRemoteBackupState(target, "sqlite", backupPath, secretsPath, true); err != nil {
		t.Fatalf("restoreRemoteBackupState: %v", err)
	}
	var ownerCount int
	if err := target.QueryRow(`SELECT COUNT(*) FROM owners WHERE id <> 'system'`).Scan(&ownerCount); err != nil {
		t.Fatal(err)
	}
	var liveSecret string
	if err := target.QueryRow(`SELECT value FROM app_secrets WHERE name = 'installation_secret'`).Scan(&liveSecret); err != nil {
		t.Fatal(err)
	}
	if ownerCount != 1 || liveSecret != "live-secret" {
		t.Fatalf("live owner count/secret = %d/%q, want 1/live-secret", ownerCount, liveSecret)
	}
}

func TestRestoreRemoteBackupStateSeedsDataWhileKeepingExistingSecrets(t *testing.T) {
	root := t.TempDir()
	backupPath := filepath.Join(root, "backup.db")
	backup, err := db.OpenSQLite(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureSchema(backup); err != nil {
		t.Fatal(err)
	}
	if _, err := backup.Exec(`INSERT INTO owners(id) VALUES('archive-owner')`); err != nil {
		t.Fatal(err)
	}
	if err := backup.Close(); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(root, "app_secrets.json")
	if err := os.WriteFile(secretsPath, []byte(`[{"name":"installation_secret","value":"archive-secret","updated_at":"2026-01-01T00:00:00Z"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	target, err := db.OpenSQLite(filepath.Join(root, "target.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = target.Close() }()
	if err := db.EnsureSchema(target); err != nil {
		t.Fatal(err)
	}
	if err := importBackupAppSecrets(target, []backupSecretRecord{{Name: "installation_secret", Value: "live-secret", UpdatedAt: "2026-01-02T00:00:00Z"}}); err != nil {
		t.Fatal(err)
	}
	if err := restoreRemoteBackupState(target, "sqlite", backupPath, secretsPath, true); err != nil {
		t.Fatalf("restoreRemoteBackupState: %v", err)
	}
	var ownerCount int
	if err := target.QueryRow(`SELECT COUNT(*) FROM owners WHERE id = 'archive-owner'`).Scan(&ownerCount); err != nil {
		t.Fatal(err)
	}
	var liveSecret string
	if err := target.QueryRow(`SELECT value FROM app_secrets WHERE name = 'installation_secret'`).Scan(&liveSecret); err != nil {
		t.Fatal(err)
	}
	if ownerCount != 1 || liveSecret != "live-secret" {
		t.Fatalf("archive owner count/live secret = %d/%q, want 1/live-secret", ownerCount, liveSecret)
	}
}

func TestRestorePendingMarkerRequiresMatchingArchiveAndIsPrivate(t *testing.T) {
	root := t.TempDir()
	archive := filepath.Join(root, "backup.tar.gz.enc")
	marker := filepath.Join(root, "cache", "restore.pending")
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archive, []byte("encrypted archive bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := beginRestorePending(marker, archive); err != nil {
		t.Fatalf("beginRestorePending: %v", err)
	}
	if err := checkRestorePending(marker, false); err == nil {
		t.Fatal("normal startup allowed an interrupted restore")
	}
	if err := checkRestorePending(marker, true); err != nil {
		t.Fatalf("restore command could not resume pending restore: %v", err)
	}
	info, err := os.Stat(marker)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("restore marker mode = %04o, want 0600", info.Mode().Perm())
	}
	if err := beginRestorePending(marker, archive); err != nil {
		t.Fatalf("resume same archive: %v", err)
	}
	if err := os.WriteFile(archive, []byte("different archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := beginRestorePending(marker, archive); err == nil {
		t.Fatal("different archive replaced an interrupted restore")
	}
	if err := completeRestorePending(marker); err != nil {
		t.Fatalf("completeRestorePending: %v", err)
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatalf("restore marker remains after completion: %v", err)
	}
}

func TestRestoredDatabaseSourcePrefersTopLevelAndFindsLegacyDataDatabase(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	legacyDB := filepath.Join(root, "extract", "data", "db")
	if err := os.MkdirAll(legacyDB, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyFile := stagedBackupPath(t, filepath.Join(root, "extract"), "data/db/server.db")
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
	if err := os.WriteFile(stagedBackupPath(t, filepath.Join(root, "extract"), "db/server.db"), []byte("current"), 0o600); err != nil {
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

func TestRestoreDataDirStagesArchiveAndPreservesLiveDatabaseMode(t *testing.T) {
	root := t.TempDir()
	archiveData := filepath.Join(root, "archive", "data")
	if err := os.MkdirAll(archiveData, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archiveData, "restored.txt"), []byte("restored"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(archiveData, "db"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archiveData, "db", "server.db"), []byte("archive-db"), 0o600); err != nil {
		t.Fatal(err)
	}
	liveData := filepath.Join(root, "live", "data")
	liveDB := filepath.Join(liveData, "db", "server.db")
	if err := os.MkdirAll(filepath.Dir(liveDB), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(liveDB, []byte("live-db"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := restoreDataDirPreservingDatabase(archiveData, liveData); err != nil {
		t.Fatalf("restoreDataDirPreservingDatabase: %v", err)
	}
	if got, err := os.ReadFile(liveDB); err != nil || string(got) != "live-db" {
		t.Fatalf("live database = %q, err=%v", got, err)
	}
	info, err := os.Stat(liveDB)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("live database mode = %04o, want 0640", info.Mode().Perm())
	}
	if info, err := os.Stat(liveData); err != nil {
		t.Fatal(err)
	} else if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("restored data directory mode = %04o, want private permissions", info.Mode().Perm())
	}
	if got, err := os.ReadFile(filepath.Join(liveData, "restored.txt")); err != nil || string(got) != "restored" {
		t.Fatalf("restored file = %q, err=%v", got, err)
	}
}
