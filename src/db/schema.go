// Package db provides the database schema and schema management for ipgaze.
// Per AI.md PART 10: no schema migration steps or schema-version table — all
// schema changes are idempotent and run on every startup via EnsureSchema.
package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	mysqlDriver "github.com/go-sql-driver/mysql"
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
	// The server.operator_token (server.yml) is NOT stored here; it is validated directly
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

// schemaUpdates contains only columns introduced after the active reset cutoff.
// The current schema has no such columns; older additions remain in CREATE TABLE.
var schemaUpdates = []string{}

type schemaExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func addSchemaColumn(ctx context.Context, execer schemaExecer, statement string) error {
	if _, err := execer.ExecContext(ctx, statement); err != nil {
		if isAlreadyExistsError(err) {
			return nil
		}
		markSchemaUpdateDegraded()
		return fmt.Errorf("db: schema update statement %q failed: %w", statement, err)
	}
	return nil
}

// databaseOperationTimeout is the PART 10 ceiling for schema and integrity operations.
const databaseOperationTimeout = 5 * time.Minute

// EnsureSchema creates all required tables and applies idempotent schema updates
// under the PART 10 database-operation timeout.
// Existing application data is preserved by idempotent schema creation.
// Call once at startup, before the server accepts requests.
func EnsureSchema(store *Store) error {
	ctx, cancel := context.WithTimeout(context.Background(), databaseOperationTimeout)
	defer cancel()
	return EnsureSchemaContext(ctx, store)
}

// EnsureSchemaContext is EnsureSchema bound to a caller-supplied context, so a
// shutdown signal or an outer deadline can abort schema setup in progress.
func EnsureSchemaContext(ctx context.Context, store *Store) error {
	schemaUpdateDegraded.Store(false)
	return store.writeWithDatabaseTimeout(ctx, func(tx *sql.Tx) error {
		indexes := make([]string, 0)
		for _, statement := range createStatements {
			if isCreateIndexStatement(statement) {
				indexes = append(indexes, statement)
				continue
			}
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("db: create schema statement %q failed: %w", statement, err)
			}
		}
		for _, statement := range schemaUpdates {
			if isCreateIndexStatement(statement) {
				indexes = append(indexes, statement)
				continue
			}
			if err := addSchemaColumn(ctx, tx, statement); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO owners(id) VALUES('system') ON CONFLICT(id) DO NOTHING`); err != nil {
			return fmt.Errorf("db: ensure system owner: %w", err)
		}
		for _, statement := range indexes {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				if isAlreadyExistsError(err) {
					continue
				}
				return fmt.Errorf("db: create schema index %q failed: %w", statement, err)
			}
		}
		return nil
	})
}

var applicationTableDropOrder = []string{
	"token_view_nonces",
	"api_tokens",
	"security_reports",
	// These historical names exist only so an app reset can detect and drop
	// old application state; they are never created, read, adopted, or converted.
	"security_reports_adoption",
	"security_reports_adopted",
	"security_thanks",
	"captcha_challenges",
	"scheduler_history",
	"scheduler_tasks",
	"backups",
	"update_check_state",
	"rate_limits",
	"audit_log",
	"ip_blocks",
	"security_pgp_key_metadata",
	"pgp_keypairs",
	"app_secrets",
	"app_secrets_legacy",
	"owners",
	"server_state",
}

// DropApplicationTables removes only known IPGaze tables in dependency order.
// It leaves the remote database and every unrecognized table intact.
func DropApplicationTables(ctx context.Context, store *Store) error {
	if store == nil {
		return errors.New("db: application table reset requires an open database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return store.writeWithDatabaseTimeout(ctx, func(tx *sql.Tx) error {
		for _, table := range applicationTableDropOrder {
			if _, err := tx.ExecContext(ctx, "DROP TABLE IF EXISTS "+table); err != nil {
				return fmt.Errorf("db: drop application table %s: %w", table, err)
			}
			if store.remoteDB {
				query := "/*ipgaze:preserve-identifiers*/ DROP TABLE IF EXISTS " + table
				if store.driver == "mssql" {
					query = "/*ipgaze:preserve-identifiers*/ DROP TABLE IF EXISTS dbo." + table
				}
				if _, err := tx.ExecContext(ctx, query); err != nil {
					return fmt.Errorf("db: drop unprefixed application table %s: %w", table, err)
				}
				query = "/*ipgaze:preserve-identifiers*/ DROP TABLE IF EXISTS srv_" + table
				if store.driver == "mssql" {
					query = "/*ipgaze:preserve-identifiers*/ DROP TABLE IF EXISTS dbo.srv_" + table
				}
				if _, err := tx.ExecContext(ctx, query); err != nil {
					return fmt.Errorf("db: drop prefixed application table %s: %w", table, err)
				}
			}
		}
		return nil
	})
}

func isCreateIndexStatement(statement string) bool {
	upper := strings.ToUpper(strings.TrimSpace(statement))
	return strings.HasPrefix(upper, "CREATE INDEX ") || strings.HasPrefix(upper, "CREATE UNIQUE INDEX ")
}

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
