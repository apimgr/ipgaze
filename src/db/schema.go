// Package db provides the database schema and schema management for ipgaze.
// Per AI.md PART 10: no migration files, no version tracking — all schema changes
// are idempotent and run on every startup via EnsureSchema.
package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	mysqlDriver "github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	mssqlDriver "github.com/microsoft/go-mssqldb"
)

// createStatements are the idempotent CREATE TABLE / CREATE INDEX statements
// that establish the full server.db schema per AI.md PART 5 / PART 10.
// Each statement is safe to run on an existing database.
var createStatements = []string{
	// ----------------------------------------------------------------------------
	// Persistent non-secret server state (not configuration or schema metadata)
	// ----------------------------------------------------------------------------
	`CREATE TABLE IF NOT EXISTS server_state (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
)`,

	// ----------------------------------------------------------------------------
	// Rate limiting (sliding window counters)
	// ----------------------------------------------------------------------------
	`CREATE TABLE IF NOT EXISTS rate_limits (
    key          TEXT PRIMARY KEY,
    count        INTEGER NOT NULL DEFAULT 1,
    prev_count   INTEGER NOT NULL DEFAULT 0,
    window_start INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    updated_at   INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
)`,

	`CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start)`,

	// ----------------------------------------------------------------------------
	// Audit log (config changes, request log, security events)
	// ----------------------------------------------------------------------------
	`CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    level       TEXT NOT NULL DEFAULT 'info',
    category    TEXT NOT NULL,
    action      TEXT NOT NULL,
    actor_ip    TEXT,
    target_type TEXT,
    target_id   TEXT,
    details     TEXT,
    success     INTEGER NOT NULL DEFAULT 1
)`,

	`CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_category  ON audit_log(category)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_actor_ip  ON audit_log(actor_ip)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_target    ON audit_log(target_type, target_id)`,

	// ----------------------------------------------------------------------------
	// Scheduler — background task definitions
	// Column names match AI.md PART 10 exactly: id / name (not task_id / task_name).
	// ----------------------------------------------------------------------------
	`CREATE TABLE IF NOT EXISTS scheduler_tasks (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    schedule    TEXT NOT NULL,
    last_run    INTEGER,
    next_run    INTEGER,
    last_status TEXT,
    last_error  TEXT,
    run_count   INTEGER NOT NULL DEFAULT 0,
    fail_count  INTEGER NOT NULL DEFAULT 0,
    locked_by   TEXT,
    locked_at   INTEGER
)`,

	`CREATE INDEX IF NOT EXISTS idx_scheduler_next_run ON scheduler_tasks(next_run)`,
	`CREATE INDEX IF NOT EXISTS idx_scheduler_enabled  ON scheduler_tasks(enabled)`,

	// Scheduler run history
	`CREATE TABLE IF NOT EXISTS scheduler_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id     TEXT NOT NULL,
    started_at  INTEGER NOT NULL,
    finished_at INTEGER,
    status      TEXT NOT NULL,
    error       TEXT,
    duration_ms INTEGER
)`,

	`CREATE INDEX IF NOT EXISTS idx_scheduler_history_task    ON scheduler_history(task_id)`,
	`CREATE INDEX IF NOT EXISTS idx_scheduler_history_started ON scheduler_history(started_at)`,

	// Last successful release-channel check, consumed by --status without an updater request.
	`CREATE TABLE IF NOT EXISTS update_check_state (
    id              TEXT PRIMARY KEY,
    channel         TEXT NOT NULL,
    current_version TEXT NOT NULL,
    latest_version  TEXT NOT NULL,
    available       INTEGER NOT NULL,
    checked_at      INTEGER NOT NULL
)`,

	// ----------------------------------------------------------------------------
	// Backups — backup history and metadata
	// ----------------------------------------------------------------------------
	`CREATE TABLE IF NOT EXISTS backups (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    filename   TEXT NOT NULL UNIQUE,
    filepath   TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    type       TEXT NOT NULL DEFAULT 'auto',
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    checksum   TEXT,
    notes      TEXT
)`,

	`CREATE INDEX IF NOT EXISTS idx_backups_created ON backups(created_at)`,

	// ----------------------------------------------------------------------------
	// Owners — anonymous, credential-only identities.
	// ----------------------------------------------------------------------------
	`CREATE TABLE IF NOT EXISTS owners (
    id            TEXT PRIMARY KEY,
    created_at    INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    last_seen_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
)`,

	// ----------------------------------------------------------------------------
	// API tokens — server-generated owner and linked tokens.
	// The server.token (server.yml) is NOT stored here; it is validated directly
	// from config via constant-time SHA-256 comparison (AI.md PART 11).
	// ----------------------------------------------------------------------------
	`CREATE TABLE IF NOT EXISTS api_tokens (
    id            TEXT PRIMARY KEY,
    owner_id      TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
    kind          TEXT NOT NULL CHECK (kind IN ('primary', 'linked')),
    name          TEXT,
    scope         TEXT NOT NULL DEFAULT 'read-write' CHECK (scope IN ('read', 'read-write', 'global')),
    token_hash    TEXT NOT NULL UNIQUE,
    token_prefix  TEXT NOT NULL,
    token_last4   TEXT NOT NULL,
    token_enc     TEXT NOT NULL,
    created_at    INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    rotated_at    INTEGER,
    expires_at    INTEGER,
    last_used_at  INTEGER,
    revoked_at    INTEGER,
    revoked_reason TEXT
)`,

	`CREATE UNIQUE INDEX IF NOT EXISTS idx_api_tokens_primary ON api_tokens(owner_id) WHERE kind = 'primary' AND revoked_at IS NULL`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_api_tokens_linked_name ON api_tokens(owner_id, name) WHERE kind = 'linked'`,
	`CREATE INDEX IF NOT EXISTS idx_api_tokens_hash     ON api_tokens(token_hash)`,
	`CREATE INDEX IF NOT EXISTS idx_api_tokens_prefix   ON api_tokens(token_prefix)`,
	`CREATE INDEX IF NOT EXISTS idx_api_tokens_owner    ON api_tokens(owner_id)`,
	`CREATE INDEX IF NOT EXISTS idx_api_tokens_active   ON api_tokens(revoked_at) WHERE revoked_at IS NULL`,
	`CREATE TABLE IF NOT EXISTS token_view_nonces (nonce TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)`,

	// ----------------------------------------------------------------------------
	// app_secrets — key/value secrets and rotation bookkeeping (AI.md PART 10/11).
	// ----------------------------------------------------------------------------
	`CREATE TABLE IF NOT EXISTS app_secrets (
    name       TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
)`,

	// ----------------------------------------------------------------------------
	// pgp_keypairs — metadata about the project-level GPG keypair (AI.md PART 11
	// "GPG Keypair Management"). The keys themselves live on disk under
	// {config_dir}/security/; this table only tracks properties. One row per
	// generation/rotation so fingerprint history survives deletion.
	// keyservers_published is a JSON object: {"host": unix_timestamp, ...}.
	// ----------------------------------------------------------------------------
	`CREATE TABLE IF NOT EXISTS pgp_keypairs (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint           TEXT NOT NULL UNIQUE,
    created_at            INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    expires_at            INTEGER NOT NULL,
    last_rotated_at       INTEGER,
    keyservers_published  TEXT NOT NULL DEFAULT '{}',
    revoked               INTEGER NOT NULL DEFAULT 0
)`,

	`CREATE INDEX IF NOT EXISTS idx_pgp_keypairs_revoked ON pgp_keypairs(revoked)`,

	// The active PGP metadata row is the commit marker for report re-encryption
	// and staged-key recovery (AI.md PART 11 "Rotate").
	`CREATE TABLE IF NOT EXISTS security_pgp_key_metadata (
    id                   INTEGER PRIMARY KEY CHECK (id = 1),
    fingerprint          VARCHAR(40) NOT NULL,
    created_at           TIMESTAMP NOT NULL,
    expires_at           TIMESTAMP,
    last_rotated_at      TIMESTAMP,
    keyservers_published TEXT NOT NULL DEFAULT '[]',
    revoked              BOOLEAN NOT NULL DEFAULT FALSE
)`,

	// ----------------------------------------------------------------------------
	// ip_blocks — temporary abuse blocks survive server restarts. Permanent
	// blocks remain operator-managed config entries (AI.md PART 11).
	// ----------------------------------------------------------------------------
	`CREATE TABLE IF NOT EXISTS ip_blocks (
    ip            TEXT PRIMARY KEY,
    reason        TEXT NOT NULL DEFAULT '',
    blocked_at    INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    expires_at    INTEGER NOT NULL,
    offense_count INTEGER NOT NULL DEFAULT 1,
    auto_blocked  INTEGER NOT NULL DEFAULT 1
)`,

	`CREATE INDEX IF NOT EXISTS idx_ip_blocks_expiry ON ip_blocks(expires_at)`,

	// ----------------------------------------------------------------------------
	// security_reports — encrypted coordinated-disclosure submissions. PII and
	// vulnerability details are encrypted before storage (AI.md PART 11).
	// ----------------------------------------------------------------------------
	`CREATE TABLE IF NOT EXISTS security_reports (
    tracking_id        TEXT PRIMARY KEY,
    id_window          BIGINT NOT NULL,
    severity           VARCHAR(16) NOT NULL,
    component          VARCHAR(255) NOT NULL,
    status             VARCHAR(16) NOT NULL DEFAULT 'received',
    body_enc           BLOB NOT NULL,
    body_alg           VARCHAR(16) NOT NULL,
    contact_enc        BLOB,
    researcher_language TEXT NOT NULL DEFAULT 'en',
    credit_pref        VARCHAR(8) NOT NULL DEFAULT 'no',
    credit_name        VARCHAR(100),
    researcher_comment TEXT NOT NULL DEFAULT '',
    disclosure_date    DATE,
    cve_requested      BOOLEAN NOT NULL DEFAULT FALSE,
    cve_id             VARCHAR(32),
    token_hash         VARCHAR(64) NOT NULL,
    token_last_used    DATE,
    created_at         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    closed_at          TIMESTAMP
)`,
	`CREATE TABLE IF NOT EXISTS security_thanks (
    tracking_id  VARCHAR(32) PRIMARY KEY,
    credit       VARCHAR(120) NOT NULL,
    visible      BOOLEAN NOT NULL DEFAULT TRUE,
    severity     VARCHAR(16) NOT NULL,
    disclosed_on DATE NOT NULL
)`,
	`CREATE TABLE IF NOT EXISTS captcha_challenges (
    id          VARCHAR(32) PRIMARY KEY,
    answer_hash VARCHAR(64) NOT NULL,
    expires_at  TIMESTAMP NOT NULL
)`,
	`CREATE INDEX IF NOT EXISTS idx_captcha_challenges_expires ON captcha_challenges(expires_at)`,
	`CREATE INDEX IF NOT EXISTS idx_security_reports_status ON security_reports(status, created_at)`,
}

// schemaUpdates are idempotent ALTER TABLE / CREATE INDEX statements applied
// after the base schema is in place.  Each entry is safe to run on a database
// that already has the column / index.  Errors that indicate the object already
// exists are silently ignored (see isAlreadyExistsError).
var schemaUpdates = []string{
	// v1.1.0 — rate-limit window index (also in createStatements; harmless duplicate)
	`CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start)`,
	// v1.2.0 — audit category index
	`CREATE INDEX IF NOT EXISTS idx_audit_category ON audit_log(category)`,
	`CREATE INDEX IF NOT EXISTS idx_security_reports_status ON security_reports(status, created_at)`,
	`ALTER TABLE rate_limits ADD COLUMN prev_count INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE api_tokens ADD COLUMN token_last4 TEXT NOT NULL DEFAULT ''`,
}

type schemaExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func addSchemaColumn(ctx context.Context, execer schemaExecer, statement string) error {
	if _, err := execer.ExecContext(ctx, statement); err != nil {
		if isAlreadyExistsError(err) {
			return nil
		}
		markSchemaMigrationDegraded(statement, err)
		return fmt.Errorf("db: schema migration statement %q failed: %w", statement, err)
	}
	return nil
}

// migrationTimeout is the AI.md PART 10 "Query Timeouts" ceiling for schema
// changes: migrations get 5 minutes.
const migrationTimeout = 5 * time.Minute

// EnsureSchema creates all required tables and applies idempotent schema updates
// under the PART 10 migration timeout.
// Existing application data is preserved. Legacy tables remain intact and
// canonical tables and columns are added without destructive replacement.
// Call once at startup, before the server accepts requests.
func EnsureSchema(store *Store) error {
	ctx, cancel := context.WithTimeout(context.Background(), migrationTimeout)
	defer cancel()
	return EnsureSchemaContext(ctx, store)
}

// EnsureSchemaContext is EnsureSchema bound to a caller-supplied context, so a
// shutdown signal or an outer deadline can abort a migration in progress.
func EnsureSchemaContext(ctx context.Context, store *Store) (retErr error) {
	schemaMigrationDegraded.Store(false)
	if err := store.writeMigration(ctx, func(tx *sql.Tx) error {
		var indexes []string
		if store.remoteDB {
			if err := adoptLegacyRemoteNames(ctx, tx); err != nil {
				return fmt.Errorf("db: remote naming migration: %w", err)
			}
		}

		// Phase 1 creates every missing table before any column or data migration.
		for _, stmt := range createStatements {
			if isCreateIndexStatement(stmt) {
				indexes = append(indexes, stmt)
				continue
			}
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("db: migration statement %q failed: %w", stmt, err)
			}
		}

		// Phase 2 adds every canonical column before migrations can read it.
		for _, stmt := range schemaUpdates {
			if isCreateIndexStatement(stmt) {
				indexes = append(indexes, stmt)
				continue
			}
			if isAddColumnStatement(stmt) {
				if err := addSchemaColumn(ctx, tx, stmt); err != nil {
					return err
				}
				continue
			}
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				if isAlreadyExistsError(err) {
					continue
				}
				return fmt.Errorf("db: migration statement %q failed: %w", stmt, err)
			}
		}
		if err := ensureAppSecretsColumns(ctx, tx); err != nil {
			return fmt.Errorf("db: app_secrets columns: %w", err)
		}
		if err := renameCanonicalSchedulerColumns(ctx, tx); err != nil {
			return fmt.Errorf("db: scheduler_tasks/scheduler_history columns: %w", err)
		}
		createTokenPublicIDIndex, err := upgradeAPITokensSchema(ctx, tx, false)
		if err != nil {
			return fmt.Errorf("db: api_tokens columns: %w", err)
		}
		if createTokenPublicIDIndex {
			indexes = append(indexes, `CREATE UNIQUE INDEX IF NOT EXISTS idx_api_tokens_public_id ON api_tokens(public_id)`)
		}
		if err := upgradeSecurityReportsSchema(ctx, tx, false); err != nil {
			return fmt.Errorf("db: security_reports columns: %w", err)
		}
		if store.driver == "mysql" {
			if err := ensureMySQLGeneratedIndexColumns(ctx, tx); err != nil {
				return err
			}
		}

		// Phase 3 rewrites data after all required columns exist.
		if err := migrateAppSecretsData(ctx, tx); err != nil {
			return fmt.Errorf("db: app_secrets data migration: %w", err)
		}
		if _, err := upgradeAPITokensSchema(ctx, tx, true); err != nil {
			return fmt.Errorf("db: api_tokens data migration: %w", err)
		}
		if err := upgradeSecurityReportsSchema(ctx, tx, true); err != nil {
			return fmt.Errorf("db: security_reports data migration: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO owners(id) VALUES('system') ON CONFLICT(id) DO NOTHING`); err != nil {
			return fmt.Errorf("db: ensure system owner: %w", err)
		}

		// Phase 4 creates indexes only after all of their referenced columns exist.
		for _, stmt := range indexes {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				if isAlreadyExistsError(err) {
					continue
				}
				if schemaMigrationDegraded.Load() && isMissingSchemaColumnError(err) {
					continue
				}
				return fmt.Errorf("db: migration statement %q failed: %w", stmt, err)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	rows, err := store.QueryContext(ctx, `PRAGMA table_info(api_tokens)`)
	if err != nil {
		return err
	}
	defer func() {
		if err := rows.Close(); retErr == nil {
			retErr = err
		}
	}()
	for rows.Next() {
		var cid, notNull, primary int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primary); err != nil {
			return err
		}
		if name == "id" && strings.Contains(strings.ToUpper(columnType), "INT") {
			store.tokenIDColumn = "public_id"
			return rows.Err()
		}
	}
	return rows.Err()
}

func ensureMySQLGeneratedIndexColumns(ctx context.Context, execer schemaExecer) error {
	statements := []string{
		`ALTER TABLE api_tokens ADD COLUMN active_primary_owner_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin GENERATED ALWAYS AS (CASE WHEN kind = 'primary' AND revoked_at IS NULL THEN owner_id ELSE NULL END) STORED`,
		`ALTER TABLE api_tokens ADD COLUMN active_linked_owner_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin GENERATED ALWAYS AS (CASE WHEN kind = 'linked' THEN owner_id ELSE NULL END) STORED`,
		`ALTER TABLE api_tokens ADD COLUMN active_linked_name VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin GENERATED ALWAYS AS (CASE WHEN kind = 'linked' THEN name ELSE NULL END) STORED`,
	}
	for _, statement := range statements {
		if err := addSchemaColumn(ctx, execer, statement); err != nil {
			return fmt.Errorf("db: add MySQL partial-index support column: %w", err)
		}
	}
	return nil
}

func isAddColumnStatement(statement string) bool {
	upper := strings.ToUpper(strings.TrimSpace(statement))
	return strings.HasPrefix(upper, "ALTER TABLE ") && strings.Contains(upper, " ADD COLUMN ")
}

func isMissingSchemaColumnError(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "no such column") || strings.Contains(message, "has no column named")
}

func isCreateIndexStatement(statement string) bool {
	return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(statement)), "CREATE INDEX ") ||
		strings.HasPrefix(strings.ToUpper(strings.TrimSpace(statement)), "CREATE UNIQUE INDEX ")
}

// adoptLegacyRemoteNames preserves data created before the required srv_ prefix
// was introduced. Existing tables are renamed in place, and legacy indexes are
// recreated by the normal idempotent schema statements under their new names.
func adoptLegacyRemoteNames(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type IN ('table','index') AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return err
	}
	existing := make(map[string]struct{})
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return err
		}
		existing[strings.ToLower(name)] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for name := range databaseObjectNames {
		if strings.HasPrefix(name, "idx_") {
			continue
		}
		if _, legacyExists := existing[name]; !legacyExists {
			continue
		}
		remoteName := strings.ToLower(DatabaseObjectName("libsql", name))
		if _, remoteExists := existing[remoteName]; remoteExists {
			return fmt.Errorf("both legacy %q and prefixed %q exist; refusing to choose or discard data", name, remoteName)
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE `+name+` RENAME TO `+remoteName); err != nil {
			return fmt.Errorf("rename legacy table %q: %w", name, err)
		}
	}
	for name := range databaseObjectNames {
		if !strings.HasPrefix(name, "idx_") {
			continue
		}
		if _, legacyExists := existing[name]; !legacyExists {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DROP INDEX `+name); err != nil {
			return fmt.Errorf("drop legacy index %q: %w", name, err)
		}
	}
	return nil
}

// ensureAppSecretsColumns adds the canonical timestamp before data migration.
func ensureAppSecretsColumns(ctx context.Context, tx *sql.Tx) error {
	columns, exists, err := schemaTableColumns(ctx, tx, "app_secrets")
	if err != nil || !exists || columns["updated_at"] {
		return err
	}
	return addSchemaColumn(ctx, tx, `ALTER TABLE app_secrets ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''`)
}

// migrateAppSecretsData moves legacy inline rotation fields into key/value rows.
func migrateAppSecretsData(ctx context.Context, tx *sql.Tx) error {
	columns, exists, err := schemaTableColumns(ctx, tx, "app_secrets")
	if err != nil || !exists {
		return err
	}
	if _, hasPrevious := columns["previous_value"]; !hasPrevious {
		_, err = tx.ExecContext(ctx, `UPDATE app_secrets SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE updated_at = ''`)
		return err
	}
	previousUntilColumn := `NULL`
	if columns["previous_until"] {
		previousUntilColumn = `previous_until`
	}
	rotatedAtColumn := `NULL`
	if columns["rotated_at"] {
		rotatedAtColumn = `rotated_at`
	}
	rows, err := tx.QueryContext(ctx, `SELECT name, value, previous_value, `+previousUntilColumn+`, `+rotatedAtColumn+` FROM app_secrets`)
	if err != nil {
		return err
	}
	type secretRow struct {
		name, value              string
		previous                 sql.NullString
		previousUntil, rotatedAt sql.NullInt64
	}
	var secrets []secretRow
	for rows.Next() {
		var row secretRow
		if err := rows.Scan(&row.name, &row.value, &row.previous, &row.previousUntil, &row.rotatedAt); err != nil {
			_ = rows.Close()
			return err
		}
		secrets = append(secrets, row)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, row := range secrets {
		updated := time.Now().UTC().Format(time.RFC3339Nano)
		if row.rotatedAt.Valid {
			updated = time.Unix(row.rotatedAt.Int64, 0).UTC().Format(time.RFC3339Nano)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE app_secrets SET updated_at = ? WHERE name = ? AND updated_at = ''`, updated, row.name); err != nil {
			return err
		}
		if row.previous.Valid {
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) SELECT ?,?,? WHERE NOT EXISTS (SELECT 1 FROM app_secrets WHERE name=?)`, row.name+"_previous", row.previous.String, updated, row.name+"_previous"); err != nil {
				return err
			}
		}
		if row.previousUntil.Valid {
			until := time.Unix(row.previousUntil.Int64, 0).UTC().Format(time.RFC3339Nano)
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) SELECT ?,?,? WHERE NOT EXISTS (SELECT 1 FROM app_secrets WHERE name=?)`, row.name+"_previous_until", until, updated, row.name+"_previous_until"); err != nil {
				return err
			}
		}
	}
	return nil
}

func renameCanonicalSchedulerColumns(ctx context.Context, tx *sql.Tx) error {
	for _, table := range []struct {
		name    string
		renames [][2]string
		columns map[string]string
	}{
		{
			name:    "scheduler_tasks",
			renames: [][2]string{{"task_id", "id"}, {"task_name", "name"}},
			columns: map[string]string{
				"id": `TEXT`, "name": `TEXT NOT NULL DEFAULT ''`, "enabled": `INTEGER NOT NULL DEFAULT 1`,
				"schedule": `TEXT NOT NULL DEFAULT ''`, "last_run": `INTEGER`, "next_run": `INTEGER`,
				"last_status": `TEXT`, "last_error": `TEXT`, "run_count": `INTEGER NOT NULL DEFAULT 0`, "fail_count": `INTEGER NOT NULL DEFAULT 0`,
				"locked_by": `TEXT`, "locked_at": `INTEGER`,
			},
		},
		{
			name:    "scheduler_history",
			renames: [][2]string{{"ran_at", "started_at"}},
			columns: map[string]string{
				"id": `INTEGER`, "task_id": `TEXT NOT NULL DEFAULT ''`, "started_at": `INTEGER NOT NULL DEFAULT 0`,
				"finished_at": `INTEGER`, "status": `TEXT NOT NULL DEFAULT 'failed'`, "error": `TEXT`, "duration_ms": `INTEGER`,
			},
		},
	} {
		columns, exists, err := schemaTableColumns(ctx, tx, table.name)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		for _, rename := range table.renames {
			if columns[rename[0]] && !columns[rename[1]] {
				statement := `ALTER TABLE ` + table.name + ` RENAME COLUMN ` + rename[0] + ` TO ` + rename[1]
				if _, err := tx.ExecContext(ctx, statement); err != nil {
					return fmt.Errorf("db: migration statement %q failed: %w", statement, err)
				}
				delete(columns, rename[0])
				columns[rename[1]] = true
			}
		}
		for name, declaration := range table.columns {
			if columns[name] {
				continue
			}
			statement := `ALTER TABLE ` + table.name + ` ADD COLUMN ` + name + ` ` + declaration
			if err := addSchemaColumn(ctx, tx, statement); err != nil {
				return err
			}
		}
	}
	return nil
}

func schemaTableColumns(ctx context.Context, tx *sql.Tx, table string) (map[string]bool, bool, error) {
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&exists); err != nil {
		return nil, false, err
	}
	if exists == 0 {
		return nil, false, nil
	}
	rows, err := tx.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return nil, false, err
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return nil, false, err
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, false, err
	}
	if err := rows.Close(); err != nil {
		return nil, false, err
	}
	return columns, true, nil
}

// upgradeAPITokensSchema adds the canonical token columns in place while
// retaining legacy columns and rows, as required by PART 10's additive schema
// contract.
func upgradeAPITokensSchema(ctx context.Context, db *sql.Tx, migrateData bool) (bool, error) {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(api_tokens)`)
	if err != nil {
		return false, err
	}
	columns := map[string]bool{}
	idType := ""
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return false, errors.Join(err, rows.Close())
		}
		columns[name] = true
		if name == "id" {
			idType = strings.ToUpper(columnType)
		}
	}
	if err := rows.Err(); err != nil {
		return false, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return false, err
	}
	if len(columns) == 0 {
		return false, nil
	}
	legacyID := strings.Contains(idType, "INT")
	additions := []struct{ name, definition string }{
		{"owner_id", `TEXT`},
		{"kind", `TEXT NOT NULL DEFAULT 'linked'`},
		{"name", `TEXT`},
		{"scope", `TEXT NOT NULL DEFAULT 'read-write' CHECK (scope IN ('read', 'read-write', 'global'))`},
		{"token_enc", `TEXT NOT NULL DEFAULT ''`},
		{"token_last4", `TEXT NOT NULL DEFAULT ''`},
		{"rotated_at", `INTEGER`},
		{"expires_at", `INTEGER`},
		{"last_used_at", `INTEGER`},
		{"revoked_at", `INTEGER`},
		{"revoked_reason", `TEXT`},
	}
	if !migrateData {
		for _, addition := range additions {
			if columns[addition.name] {
				continue
			}
			statement := `ALTER TABLE api_tokens ADD COLUMN ` + addition.name + ` ` + addition.definition
			if err := addSchemaColumn(ctx, db, statement); err != nil {
				return false, err
			}
		}
	}
	if !migrateData {
		if legacyID && !columns["public_id"] {
			if err := addSchemaColumn(ctx, db, `ALTER TABLE api_tokens ADD COLUMN public_id TEXT`); err != nil {
				return false, err
			}
		}
		return legacyID, nil
	}
	if legacyID {
		rows, err := db.QueryContext(ctx, `SELECT id FROM api_tokens WHERE public_id IS NULL OR public_id = ''`)
		if err != nil {
			return false, err
		}
		var ids []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return false, err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return false, err
		}
		if err := rows.Close(); err != nil {
			return false, err
		}
		for _, id := range ids {
			publicID, err := uuid.NewV7()
			if err != nil {
				return false, fmt.Errorf("generate public token UUID: %w", err)
			}
			if _, err := db.ExecContext(ctx, `UPDATE api_tokens SET public_id = ? WHERE id = ? AND (public_id IS NULL OR public_id = '')`, publicID.String(), id); err != nil {
				return false, err
			}
		}
	}
	statement := `UPDATE api_tokens SET scope = 'global' WHERE kind = 'primary' AND scope <> 'global'`
	if _, err := db.ExecContext(ctx, statement); err != nil {
		return false, fmt.Errorf("db: migration statement %q failed: %w", statement, err)
	}
	return legacyID, nil
}

// upgradeSecurityReportsSchema adds canonical columns in place and copies
// values from legacy aliases while retaining all legacy columns and rows.
func upgradeSecurityReportsSchema(ctx context.Context, db *sql.Tx, migrateData bool) error {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(security_reports)`)
	if err != nil {
		return err
	}
	columns := map[string]bool{}
	creditNameNotNull := false
	for rows.Next() {
		var cid, notNull, primary int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
			_ = rows.Close()
			return err
		}
		columns[name] = true
		if name == "credit_name" {
			creditNameNotNull = notNull != 0
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(columns) == 0 {
		return nil
	}
	if creditNameNotNull {
		return errors.New("pre-template security_reports requires one-time adoption before startup; run --maintenance security adopt-legacy with the old binary stopped")
	}
	additions := []struct{ name, definition string }{
		{"id_window", `BIGINT`}, {"security_id", `TEXT NOT NULL DEFAULT ''`}, {"severity", `VARCHAR(16) NOT NULL DEFAULT 'low'`},
		{"component", `VARCHAR(255) NOT NULL DEFAULT ''`}, {"status", `VARCHAR(16) NOT NULL DEFAULT 'received'`},
		{"body_enc", `BLOB NOT NULL DEFAULT X''`}, {"body_alg", `VARCHAR(16) NOT NULL DEFAULT 'aes-256-gcm'`},
		{"contact_enc", `BLOB`}, {"researcher_language", `TEXT NOT NULL DEFAULT 'en'`}, {"researcher_comment", `TEXT NOT NULL DEFAULT ''`},
		{"disclosure_date", `DATE`}, {"cve_requested", `BOOLEAN NOT NULL DEFAULT FALSE`},
		{"cve_id", `VARCHAR(32)`},
		{"token_hash", `VARCHAR(64) NOT NULL DEFAULT ''`}, {"token_last_used", `DATE`},
		{"created_at", `TIMESTAMP`}, {"updated_at", `TIMESTAMP NOT NULL DEFAULT '1970-01-01 00:00:00'`},
		{"closed_at", `TIMESTAMP`}, {"credit_pref", `VARCHAR(8) NOT NULL DEFAULT 'no'`},
		{"credit_name", `VARCHAR(100)`},
	}
	if !migrateData {
		for _, addition := range additions {
			if columns[addition.name] {
				continue
			}
			statement := `ALTER TABLE security_reports ADD COLUMN ` + addition.name + ` ` + addition.definition
			if err := addSchemaColumn(ctx, db, statement); err != nil {
				return err
			}
		}
	}
	if !migrateData {
		return nil
	}
	if columns["created_at"] {
		if _, err := db.ExecContext(ctx, `UPDATE security_reports SET updated_at = created_at WHERE updated_at = '1970-01-01 00:00:00'`); err != nil {
			return fmt.Errorf("db: backfill legacy security report updated_at: %w", err)
		}
	}
	if columns["credit_preference"] {
		if _, err := db.ExecContext(ctx, `UPDATE security_reports SET credit_pref = CASE credit_preference
			WHEN 'real_name' THEN 'name' WHEN 'anonymous' THEN 'anon' ELSE credit_preference END
			WHERE credit_pref = 'no' AND credit_preference <> 'no'`); err != nil {
			return fmt.Errorf("db: migrate legacy security credit preferences: %w", err)
		}
	}
	if _, err := db.ExecContext(ctx, `UPDATE security_reports SET credit_name = NULL WHERE credit_pref IN ('anon', 'no')`); err != nil {
		return fmt.Errorf("db: clear non-name security report credits: %w", err)
	}
	{
		type legacyReportWindow struct {
			trackingID string
			createdAt  any
		}
		rows, err := db.QueryContext(ctx, `SELECT tracking_id, created_at FROM security_reports WHERE id_window IS NULL`)
		if err != nil {
			return fmt.Errorf("db: security_reports id_window migration query: %w", err)
		}
		var legacyRows []legacyReportWindow
		for rows.Next() {
			var row legacyReportWindow
			if err := rows.Scan(&row.trackingID, &row.createdAt); err != nil {
				_ = rows.Close()
				return fmt.Errorf("db: security_reports id_window migration scan: %w", err)
			}
			legacyRows = append(legacyRows, row)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("db: security_reports id_window migration rows: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("db: security_reports id_window migration close: %w", err)
		}
		for _, row := range legacyRows {
			unixSeconds, ok := legacyReportCreatedAtUnix(row.createdAt)
			if !ok {
				return fmt.Errorf("db: security_reports id_window migration: tracking_id %q has unparseable created_at", row.trackingID)
			}
			window := unixSeconds / 172800
			if unixSeconds < 0 && unixSeconds%172800 != 0 {
				window--
			}
			if _, err := db.ExecContext(ctx, `UPDATE security_reports SET id_window = ? WHERE tracking_id = ? AND id_window IS NULL`, window, row.trackingID); err != nil {
				return fmt.Errorf("db: security_reports id_window migration update: %w", err)
			}
		}
	}
	for target, source := range map[string]string{"body_enc": "encrypted_body", "component": "affected_component", "researcher_comment": "maintainer_comment", "token_hash": "access_token_hash", "token_last_used": "last_access_day"} {
		if columns[source] {
			condition := source + ` IS NOT NULL`
			switch target {
			case "body_enc":
				condition += ` AND (` + target + ` IS NULL OR length(` + target + `) = 0)`
			case "component", "researcher_comment", "token_hash":
				condition += ` AND (` + target + ` IS NULL OR ` + target + ` = '' OR length(` + target + `) = 0)`
			}
			statement := `UPDATE security_reports SET ` + target + ` = ` + source + ` WHERE ` + condition
			if _, err := db.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("db: migration statement %q failed: %w", statement, err)
			}
		}
	}
	if columns["encryption"] {
		statement := `UPDATE security_reports SET body_alg = encryption WHERE encryption IS NOT NULL AND body_alg = 'aes-256-gcm'`
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("db: migration statement %q failed: %w", statement, err)
		}
	}
	return nil
}

func legacyReportCreatedAtUnix(value any) (int64, bool) {
	switch v := value.(type) {
	case time.Time:
		return v.UTC().Unix(), true
	case int64:
		return v, true
	case int:
		return int64(v), true
	case float64:
		return int64(v), true
	case []byte:
		return legacyReportCreatedAtUnix(string(v))
	case string:
		if v == "" {
			return 0, false
		}
		if unix, err := strconv.ParseInt(v, 10, 64); err == nil {
			return unix, true
		}
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05", "2006-01-02"} {
			if parsed, err := time.ParseInLocation(layout, v, time.UTC); err == nil {
				return parsed.Unix(), true
			}
		}
	}
	return 0, false
}

// isAlreadyExistsError returns true when err indicates that a column, index,
// table, or trigger already exists — all of which are harmless in this context.
func isAlreadyExistsError(err error) bool {
	if err == nil {
		return false
	}
	var pgError *pgconn.PgError
	if errors.As(err, &pgError) && (pgError.Code == "42701" || pgError.Code == "42P07") {
		return true
	}
	var mysqlError *mysqlDriver.MySQLError
	if errors.As(err, &mysqlError) && (mysqlError.Number == 1050 || mysqlError.Number == 1060 || mysqlError.Number == 1061) {
		return true
	}
	var sqlServerError mssqlDriver.Error
	if errors.As(err, &sqlServerError) && sqlServerError.Number == 2705 {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "already exists") ||
		strings.Contains(msg, "duplicate column")
}
