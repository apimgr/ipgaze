package db

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

func TestRunMigrationsEmptyListDoesNotWrite(t *testing.T) {
	store, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := EnsureSchema(store); err != nil {
		t.Fatal(err)
	}

	const installed = "202601010000"
	got, err := RunMigrations(context.Background(), store, installed)
	if err != nil {
		t.Fatal(err)
	}
	if got != installed {
		t.Fatalf("RunMigrations() version = %q, want unchanged %q", got, installed)
	}
	var records int
	if err := store.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM server_state WHERE key = ?`, "server.spec_version").Scan(&records); err != nil {
		t.Fatal(err)
	}
	if records != 0 {
		t.Fatalf("empty migration list wrote %d specification records", records)
	}
}

func TestMigrationRunnerFixtureStepAppliesOnceAndRecordsVersion(t *testing.T) {
	store, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := EnsureSchema(store); err != nil {
		t.Fatal(err)
	}
	steps := []migrationStep{{
		version: "202701010000",
		apply: func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `CREATE TABLE migration_fixture (id INTEGER PRIMARY KEY)`); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO migration_fixture (id) VALUES (1)`)
			return err
		},
	}}
	version, err := runMigrationSteps(context.Background(), store, "202601010000", steps)
	if err != nil {
		t.Fatal(err)
	}
	if version != "202701010000" {
		t.Fatalf("runMigrationSteps() version = %q", version)
	}
	var recorded string
	if err := store.QueryRowContext(context.Background(), `SELECT value FROM server_state WHERE key = ?`, "server.spec_version").Scan(&recorded); err != nil {
		t.Fatal(err)
	}
	if recorded != version {
		t.Fatalf("recorded version = %q, want %q", recorded, version)
	}
	if _, err := runMigrationSteps(context.Background(), store, version, steps); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := store.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM migration_fixture`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("fixture step ran more than once, rows = %d", rows)
	}
}

func TestMigrationRunnerFailureLeavesVersionUnchanged(t *testing.T) {
	store, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := EnsureSchema(store); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ExecContext(context.Background(), `INSERT INTO server_state (key, value) VALUES (?, ?)`, "server.spec_version", "202601010000"); err != nil {
		t.Fatal(err)
	}
	wantErr := errors.New("fixture failure")
	steps := []migrationStep{{
		version: "202701010000",
		apply: func(context.Context, *sql.Tx) error {
			return wantErr
		},
	}}
	version, err := runMigrationSteps(context.Background(), store, "202601010000", steps)
	if !errors.Is(err, wantErr) {
		t.Fatalf("runMigrationSteps() error = %v, want fixture failure", err)
	}
	if version != "202601010000" {
		t.Fatalf("runMigrationSteps() version = %q, want unchanged installed version", version)
	}
	var recorded string
	if err := store.QueryRowContext(context.Background(), `SELECT value FROM server_state WHERE key = ?`, "server.spec_version").Scan(&recorded); err != nil {
		t.Fatal(err)
	}
	if recorded != version {
		t.Fatalf("failed migration changed recorded version to %q", recorded)
	}
}
