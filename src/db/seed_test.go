package db

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
)

func TestSeedFromSQLiteCopiesTablesIntoInitializedTarget(t *testing.T) {
	backupPath := filepath.Join(t.TempDir(), "server.db")
	source, err := OpenSQLite(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(source); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(`INSERT INTO owners(id) VALUES('restored-owner')`); err != nil {
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}

	target, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = target.Close() })
	if err := EnsureSchema(target); err != nil {
		t.Fatal(err)
	}
	if err := target.SeedFromSQLite(context.Background(), backupPath); err != nil {
		t.Fatalf("SeedFromSQLite: %v", err)
	}
	var count int
	if err := target.QueryRow(`SELECT COUNT(*) FROM owners WHERE id = 'restored-owner'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("restored owner count = %d, want 1", count)
	}
}

func TestSeedFromSQLiteLeavesAppSecretsToSeparateImport(t *testing.T) {
	backupPath := filepath.Join(t.TempDir(), "server.db")
	source, err := OpenSQLite(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(source); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(`INSERT INTO app_secrets(name,value,updated_at) VALUES('archive-only','archive','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}

	target, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = target.Close() })
	if err := EnsureSchema(target); err != nil {
		t.Fatal(err)
	}
	if _, err := target.Exec(`INSERT INTO app_secrets(name,value,updated_at) VALUES('live-only','live','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := target.SeedFromSQLite(context.Background(), backupPath); err != nil {
		t.Fatalf("SeedFromSQLite: %v", err)
	}
	var count int
	if err := target.QueryRow(`SELECT COUNT(*) FROM app_secrets WHERE name = 'archive-only'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("remote seed copied app_secrets before the separate import-if-absent path")
	}
	if err := target.QueryRow(`SELECT COUNT(*) FROM app_secrets WHERE name = 'live-only'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("remote seed changed live app_secrets rows")
	}
}

func TestSQLiteIdentityColumnRecognizesIntegerPrimaryKey(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := EnsureSchema(store); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		table string
		want  string
	}{
		{table: "audit_log", want: "id"},
		{table: "owners", want: ""},
	} {
		got, err := sqliteIdentityColumn(context.Background(), store.readDB, test.table)
		if err != nil {
			t.Fatalf("sqliteIdentityColumn(%q): %v", test.table, err)
		}
		if got != test.want {
			t.Errorf("sqliteIdentityColumn(%q) = %q, want %q", test.table, got, test.want)
		}
	}
}

func TestSeedFromSQLiteWritesImportsInBatches(t *testing.T) {
	backupPath := filepath.Join(t.TempDir(), "server.db")
	source, err := OpenSQLite(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(source); err != nil {
		t.Fatal(err)
	}
	if err := source.Write(context.Background(), func(tx *sql.Tx) error {
		for i := range 501 {
			if _, err := tx.Exec(`INSERT INTO owners(id) VALUES(?)`, fmt.Sprintf("owner-%03d", i)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}

	target, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = target.Close() })
	if err := EnsureSchema(target); err != nil {
		t.Fatal(err)
	}
	if err := target.SeedFromSQLite(context.Background(), backupPath); err != nil {
		t.Fatalf("SeedFromSQLite: %v", err)
	}
	var count int
	if err := target.QueryRow(`SELECT COUNT(*) FROM owners WHERE id LIKE 'owner-%'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 501 {
		t.Fatalf("restored owner count = %d, want 501", count)
	}
}

func TestSeedFromSQLiteRollsBackAllTablesOnLaterTableFailure(t *testing.T) {
	backupPath := filepath.Join(t.TempDir(), "server.db")
	source, err := OpenSQLite(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(source); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(`INSERT INTO owners(id) VALUES('must-rollback')`); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(`DROP TABLE server_state`); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(`CREATE TABLE server_state (unsupported_column TEXT)`); err != nil {
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	target, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = target.Close() })
	if err := EnsureSchema(target); err != nil {
		t.Fatal(err)
	}
	if err := target.SeedFromSQLite(context.Background(), backupPath); err == nil {
		t.Fatal("SeedFromSQLite succeeded despite incompatible later table")
	}
	var count int
	if err := target.QueryRow(`SELECT COUNT(*) FROM owners WHERE id = 'must-rollback'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("owner inserted before failed table remained: count=%d", count)
	}
}
