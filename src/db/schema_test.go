package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// openMemDB opens an in-memory SQLite database via the pure-Go driver.
func openMemDB(t *testing.T) *Store {
	t.Helper()
	db, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	return db
}

type schemaExecResult struct {
	err error
}

func (result schemaExecResult) ExecContext(context.Context, string, ...any) (sql.Result, error) {
	return nil, result.err
}

func TestAddSchemaColumnDegradesOnRecoverableFailure(t *testing.T) {
	schemaUpdateDegraded.Store(false)
	err := addSchemaColumn(context.Background(), schemaExecResult{err: context.DeadlineExceeded}, "ALTER TABLE sample ADD COLUMN value TEXT")
	if err == nil || !strings.Contains(err.Error(), `ALTER TABLE sample ADD COLUMN value TEXT`) {
		t.Fatalf("failed column addition error = %v, want statement-specific schema update error", err)
	}
	if !SchemaUpdateDegraded() {
		t.Fatal("failed column addition did not mark schema health degraded")
	}
}

func TestAddSchemaColumnIgnoresDuplicateColumn(t *testing.T) {
	schemaUpdateDegraded.Store(false)
	if err := addSchemaColumn(context.Background(), schemaExecResult{err: errors.New("duplicate column name: value")}, "ALTER TABLE sample ADD COLUMN value TEXT"); err != nil {
		t.Fatalf("duplicate column addition error = %v, want nil", err)
	}
	if SchemaUpdateDegraded() {
		t.Fatal("duplicate column addition marked schema health degraded")
	}
}

// ---------------------------------------------------------------------------
// EnsureSchema — happy path
// ---------------------------------------------------------------------------

func TestEnsureSchema_CreatesAllTables(t *testing.T) {
	db := openMemDB(t)

	if err := EnsureSchema(db); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	expected := []string{
		"server_state",
		"rate_limits",
		"audit_log",
		"scheduler_tasks",
		"scheduler_history",
		"backups",
		"owners",
		"api_tokens",
		"security_reports",
		"security_thanks",
		"captcha_challenges",
	}
	for _, tbl := range expected {
		var name string
		row := db.QueryRow("SELECT name FROM sqlite_master WHERE type='table' AND name=?", tbl)
		if err := row.Scan(&name); err != nil {
			t.Errorf("table %q not found after EnsureSchema: %v", tbl, err)
		}
	}
}

func TestEnsureSchemaDoesNotCreateConfigurationTables(t *testing.T) {
	db := openMemDB(t)
	if err := EnsureSchema(db); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	for _, table := range []string{"config", "config_meta"} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count); err != nil {
			t.Fatalf("check %s table: %v", table, err)
		}
		if count != 0 {
			t.Errorf("configuration table %q was created; configuration belongs in files", table)
		}
	}
}

func TestEnsureSchemaUsesUUIDv7TextTokenIDs(t *testing.T) {
	store := openMemDB(t)
	if err := EnsureSchema(store); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	rows, err := store.Query(`PRAGMA table_info(api_tokens)`)
	if err != nil {
		t.Fatal(err)
	}
	var idType string
	for rows.Next() {
		var cid, notNull, primary int
		var name, kind string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
			t.Fatal(err)
		}
		if name == "id" {
			idType = strings.ToUpper(kind)
		}
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(idType, "TEXT") {
		t.Fatalf("api_tokens.id type = %q, want TEXT", idType)
	}
}

func TestEnsureSchema_Idempotent(t *testing.T) {
	db := openMemDB(t)

	if err := EnsureSchema(db); err != nil {
		t.Fatalf("first EnsureSchema: %v", err)
	}
	if err := EnsureSchema(db); err != nil {
		t.Fatalf("second EnsureSchema (idempotency): %v", err)
	}
}

func TestEnsureSchemaIncludesFinalRateLimitWindowColumn(t *testing.T) {
	db := openMemDB(t)
	if err := EnsureSchema(db); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO rate_limits (key) VALUES ('test')`); err != nil {
		t.Fatalf("insert rate limit row: %v", err)
	}
	var previousCount int
	if err := db.QueryRow(`SELECT prev_count FROM rate_limits WHERE key='test'`).Scan(&previousCount); err != nil {
		t.Fatalf("read previous count: %v", err)
	}
	if previousCount != 0 {
		t.Fatalf("prev_count = %d, want 0", previousCount)
	}
}

func TestEnsureSchema_CreatesIndexes(t *testing.T) {
	db := openMemDB(t)

	if err := EnsureSchema(db); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	expected := []string{
		"idx_rate_limits_window",
		"idx_audit_timestamp",
		"idx_audit_category",
		"idx_audit_actor_ip",
		"idx_audit_target",
		"idx_scheduler_next_run",
		"idx_scheduler_enabled",
		"idx_scheduler_history_task",
		"idx_scheduler_history_started",
		"idx_backups_created",
		"idx_api_tokens_primary",
		"idx_api_tokens_linked_name",
		"idx_api_tokens_hash",
		"idx_api_tokens_prefix",
		"idx_api_tokens_owner",
		"idx_api_tokens_active",
	}
	for _, idx := range expected {
		var name string
		row := db.QueryRow("SELECT name FROM sqlite_master WHERE type='index' AND name=?", idx)
		if err := row.Scan(&name); err != nil {
			t.Errorf("index %q not found after EnsureSchema", idx)
		}
	}
}

// EnsureSchema must return an error when the DB is closed.
func TestEnsureSchema_ClosedDB_ReturnsError(t *testing.T) {
	db := openMemDB(t)
	if err := db.Close(); err != nil {
		t.Fatalf("close database: %v", err)
	}

	err := EnsureSchema(db)
	if err == nil {
		t.Error("EnsureSchema with closed DB: expected error, got nil")
	}
}

// ---------------------------------------------------------------------------
// isAlreadyExistsError
// ---------------------------------------------------------------------------

func TestIsAlreadyExistsError_MatchesKnownMessages(t *testing.T) {
	cases := []struct {
		msg  string
		want bool
	}{
		{"table foo already exists", true},
		{"index idx_foo already exists", true},
		{"duplicate column name: bar", true},
		{"ALREADY EXISTS in schema", true},
		{"near \"CREATE\": syntax error", false},
		{"", false},
	}
	for _, tc := range cases {
		err := fakeError(tc.msg)
		got := isAlreadyExistsError(err)
		if got != tc.want {
			t.Errorf("isAlreadyExistsError(%q) = %v, want %v", tc.msg, got, tc.want)
		}
	}
}

// fakeError wraps a string as an error for testing isAlreadyExistsError.
type fakeError string

func (e fakeError) Error() string { return string(e) }

// ---------------------------------------------------------------------------
// Schema DML — basic insert/query round-trips prove table definitions are correct
// ---------------------------------------------------------------------------

func TestSchema_AuditLog_InsertQuery(t *testing.T) {
	db := openMemDB(t)
	if err := EnsureSchema(db); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	_, err := db.Exec(`INSERT INTO audit_log(category, action, actor_ip) VALUES(?, ?, ?)`,
		"auth", "login", "1.2.3.4")
	if err != nil {
		t.Fatalf("insert audit_log: %v", err)
	}

	var cat, action, ip string
	if err := db.QueryRow("SELECT category, action, actor_ip FROM audit_log LIMIT 1").
		Scan(&cat, &action, &ip); err != nil {
		t.Fatalf("query audit_log: %v", err)
	}
	if cat != "auth" || action != "login" || ip != "1.2.3.4" {
		t.Errorf("audit_log round-trip: got (%s,%s,%s), want (auth,login,1.2.3.4)", cat, action, ip)
	}
}

func TestSchema_SchedulerTasks_InsertQuery(t *testing.T) {
	db := openMemDB(t)
	if err := EnsureSchema(db); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	_, err := db.Exec(`INSERT INTO scheduler_tasks(id, name, schedule) VALUES(?,?,?)`,
		"task-1", "geoip_update", "@daily")
	if err != nil {
		t.Fatalf("insert scheduler_tasks: %v", err)
	}

	var id, name, sched string
	if err := db.QueryRow("SELECT id, name, schedule FROM scheduler_tasks WHERE id=?", "task-1").
		Scan(&id, &name, &sched); err != nil {
		t.Fatalf("query scheduler_tasks: %v", err)
	}
	if id != "task-1" || name != "geoip_update" || sched != "@daily" {
		t.Errorf("scheduler_tasks round-trip: got (%s,%s,%s)", id, name, sched)
	}
}

func TestSchema_ApiTokens_UniqueHash(t *testing.T) {
	db := openMemDB(t)
	if err := EnsureSchema(db); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	insert := func(hash, prefix string) error {
		id, err := uuid.NewV7()
		if err != nil {
			return err
		}
		_, err = db.Exec(
			`INSERT INTO api_tokens(id,owner_id, kind, token_hash, token_prefix, token_last4, token_enc) VALUES(?,?,?,?,?,?,?)`,
			id.String(), "owner-1", "primary", hash, prefix, "last", "encrypted")
		return err
	}
	if _, err := db.Exec(`INSERT INTO owners(id) VALUES(?)`, "owner-1"); err != nil {
		t.Fatalf("insert owner: %v", err)
	}

	if err := insert("hash-abc", "own_abc"); err != nil {
		t.Fatalf("first insert: %v", err)
	}
	if err := insert("hash-abc", "own_abc"); err == nil {
		t.Error("duplicate token_hash should have been rejected by UNIQUE constraint")
	}
}

func TestIsAlreadyExistsError_CaseInsensitive(t *testing.T) {
	cases := []string{
		"ALREADY EXISTS",
		"Already Exists",
		"already exists",
		"DUPLICATE COLUMN",
	}
	for _, msg := range cases {
		if !isAlreadyExistsError(fakeError(msg)) {
			t.Errorf("isAlreadyExistsError(%q) = false, want true", msg)
		}
	}
}
