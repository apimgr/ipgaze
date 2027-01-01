package db

import (
	"context"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
)

func TestResetOpenersAndDropApplicationTables(t *testing.T) {
	dbDir := t.TempDir()
	appConfig := config.DefaultConfig()
	store, err := NewDB(&appConfig.Database, dbDir)
	if err != nil {
		t.Fatalf("NewDB() error = %v", err)
	}
	if _, err := store.Exec(`CREATE TABLE outside_owned (value TEXT NOT NULL)`); err != nil {
		t.Fatalf("create unrelated table: %v", err)
	}
	if _, err := store.Exec(`INSERT INTO outside_owned (value) VALUES ('kept')`); err != nil {
		t.Fatalf("insert unrelated row: %v", err)
	}
	resetOnlyTables := []string{"security_reports_adoption", "security_reports_adopted", "app_secrets_legacy"}
	for _, table := range resetOnlyTables {
		if _, err := store.Exec("CREATE TABLE " + table + " (id INTEGER PRIMARY KEY)"); err != nil {
			t.Fatalf("create reset-only table %s: %v", table, err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close initialized database: %v", err)
	}

	readOnly, err := OpenForReset(&appConfig.Database, dbDir)
	if err != nil {
		t.Fatalf("OpenForReset() error = %v", err)
	}
	hasState, err := HasApplicationStateTable(context.Background(), readOnly)
	if err != nil || !hasState {
		t.Fatalf("HasApplicationStateTable() = %t, %v; want true, nil", hasState, err)
	}
	hasApplication, err := HasApplicationTables(context.Background(), readOnly)
	if err != nil || !hasApplication {
		t.Fatalf("HasApplicationTables() = %t, %v; want true, nil", hasApplication, err)
	}
	if _, err := readOnly.Exec(`INSERT INTO server_state (key, value) VALUES ('reset-test', 'no')`); err == nil {
		t.Fatal("read-only reset store accepted a write")
	}
	if err := readOnly.Close(); err != nil {
		t.Fatalf("close read-only reset store: %v", err)
	}

	writable, err := OpenWritableForReset(&appConfig.Database, dbDir)
	if err != nil {
		t.Fatalf("OpenWritableForReset() error = %v", err)
	}
	if err := DropApplicationTables(context.Background(), writable); err != nil {
		t.Fatalf("DropApplicationTables() error = %v", err)
	}
	var retained string
	if err := writable.QueryRow(`SELECT value FROM outside_owned`).Scan(&retained); err != nil || retained != "kept" {
		t.Fatalf("unrelated table row = %q, %v; want kept", retained, err)
	}
	if err := writable.QueryRow(`SELECT value FROM server_state`).Scan(new(string)); err == nil {
		t.Fatal("application server_state table remains after reset")
	}
	for _, table := range resetOnlyTables {
		var count int
		if err := writable.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&count); err != nil {
			t.Fatalf("check reset-only table %s: %v", table, err)
		}
		if count != 0 {
			t.Errorf("reset-only table %s remains after reset", table)
		}
	}
	if err := writable.Close(); err != nil {
		t.Fatalf("close writable reset store: %v", err)
	}
}
