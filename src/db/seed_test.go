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
