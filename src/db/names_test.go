package db

import (
	"database/sql/driver"
	"strings"
	"testing"
)

func TestDatabaseObjectName(t *testing.T) {
	tests := []struct {
		name   string
		driver string
		input  string
		want   string
	}{
		{name: "sqlite unchanged", driver: "sqlite", input: "api_tokens", want: "api_tokens"},
		{name: "remote table", driver: "libsql", input: "api_tokens", want: "srv_api_tokens"},
		{name: "PostgreSQL table", driver: "postgres", input: "api_tokens", want: "srv_api_tokens"},
		{name: "MySQL table", driver: "mysql", input: "api_tokens", want: "srv_api_tokens"},
		{name: "MSSQL table", driver: "mssql", input: "api_tokens", want: "srv_api_tokens"},
		{name: "remote state table", driver: "libsql", input: "server_state", want: "srv_server_state"},
		{name: "remote PGP metadata table", driver: "postgres", input: "security_pgp_key_metadata", want: "srv_security_pgp_key_metadata"},
		{name: "remote token nonce table", driver: "libsql", input: "token_view_nonces", want: "srv_token_view_nonces"},
		{name: "remote index", driver: "libsql", input: "idx_api_tokens_hash", want: "srv_idx_api_tokens_hash"},
		{name: "already mapped", driver: "libsql", input: "srv_api_tokens", want: "srv_api_tokens"},
		{name: "unknown unchanged", driver: "libsql", input: "custom_table", want: "custom_table"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := DatabaseObjectName(test.driver, test.input); got != test.want {
				t.Fatalf("DatabaseObjectName(%q, %q) = %q, want %q", test.driver, test.input, got, test.want)
			}
		})
	}
}

func TestRewriteSQLPlaceholders(t *testing.T) {
	query := "SELECT ?, '?' AS literal, \"?\" AS quoted -- ?\nFROM [owners] WHERE id=? /* ? */"
	for _, test := range []struct{ dialect, want string }{
		{"postgres", "SELECT $1, '?' AS literal, \"?\" AS quoted -- ?\nFROM [owners] WHERE id=$2 /* ? */"},
		{"mssql", "SELECT @p1, '?' AS literal, \"?\" AS quoted -- ?\nFROM [owners] WHERE id=@p2 /* ? */"},
	} {
		t.Run(test.dialect, func(t *testing.T) {
			if got := rewriteSQLPlaceholders(query, test.dialect); got != test.want {
				t.Errorf("rewriteSQLPlaceholders() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestMapDriverDatabaseSQLDDL(t *testing.T) {
	tests := []struct{ dialect, query, contains string }{
		{"postgres", "CREATE TABLE IF NOT EXISTS owners (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))) ", "CREATE TABLE IF NOT EXISTS srv_owners (id TEXT PRIMARY KEY, created_at BIGINT NOT NULL DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint))"},
		{"postgres", "ALTER TABLE rate_limits ADD COLUMN prev_count INTEGER NOT NULL DEFAULT 0", "ALTER TABLE srv_rate_limits ADD COLUMN IF NOT EXISTS prev_count BIGINT"},
		{"mssql", "CREATE TABLE IF NOT EXISTS owners (id TEXT PRIMARY KEY)", "IF OBJECT_ID(N'dbo.srv_owners', N'U') IS NULL CREATE TABLE dbo.srv_owners (id NVARCHAR(450) PRIMARY KEY)"},
		{"mssql", "CREATE TABLE IF NOT EXISTS api_tokens (owner_id TEXT NOT NULL REFERENCES owners(id))", "owner_id NVARCHAR(450) NOT NULL REFERENCES dbo.srv_owners(id)"},
		{"mssql", "CREATE TABLE IF NOT EXISTS reports (body BLOB NOT NULL, visible BOOLEAN NOT NULL DEFAULT TRUE, token TEXT NOT NULL UNIQUE)", "body VARBINARY(MAX) NOT NULL, visible BIT NOT NULL DEFAULT 1, token NVARCHAR(450) NOT NULL UNIQUE"},
		{"mssql", "CREATE TABLE IF NOT EXISTS server_state (key TEXT PRIMARY KEY, value TEXT NOT NULL)", "CREATE TABLE dbo.srv_server_state ([key] NVARCHAR(450) PRIMARY KEY, value NVARCHAR(MAX) NOT NULL)"},
		{"mssql", "CREATE TABLE IF NOT EXISTS server_state (updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)", "updated_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()"},
		{"mssql", "CREATE TABLE IF NOT EXISTS scheduler_history (task_id TEXT, status TEXT, name TEXT)", "task_id NVARCHAR(450), status NVARCHAR(450), name NVARCHAR(450)"},
		{"mysql", "CREATE UNIQUE INDEX IF NOT EXISTS idx_api_tokens_primary ON api_tokens(owner_id) WHERE kind = 'primary' AND revoked_at IS NULL", "CREATE UNIQUE INDEX srv_idx_api_tokens_primary ON srv_api_tokens (active_primary_owner_id)"},
		{"mysql", "CREATE UNIQUE INDEX IF NOT EXISTS idx_api_tokens_linked_name ON api_tokens(owner_id, name) WHERE kind = 'linked'", "CREATE UNIQUE INDEX srv_idx_api_tokens_linked_name ON srv_api_tokens (active_linked_owner_id, active_linked_name)"},
		{"mysql", "CREATE INDEX IF NOT EXISTS idx_api_tokens_active ON api_tokens(revoked_at) WHERE revoked_at IS NULL", "CREATE INDEX srv_idx_api_tokens_active ON srv_api_tokens (revoked_at)"},
		{"mysql", "CREATE INDEX IF NOT EXISTS idx_audit_category ON audit_log(category)", "CREATE INDEX srv_idx_audit_category ON srv_audit_log(category(191))"},
		{"mysql", "CREATE INDEX IF NOT EXISTS idx_scheduler_history_task ON scheduler_history(task_id)", "CREATE INDEX srv_idx_scheduler_history_task ON srv_scheduler_history(task_id(191))"},
		{"mysql", "CREATE TABLE IF NOT EXISTS server_state (key TEXT PRIMARY KEY, value TEXT NOT NULL)", "CREATE TABLE IF NOT EXISTS srv_server_state (`key` VARCHAR(255) PRIMARY KEY, value TEXT NOT NULL)"},
		{"mysql", "CREATE TABLE IF NOT EXISTS audit_log (level TEXT NOT NULL DEFAULT 'info')", "level VARCHAR(255) NOT NULL DEFAULT 'info'"},
		{"mssql", "ALTER TABLE rate_limits ADD COLUMN prev_count INTEGER NOT NULL DEFAULT 0", "IF COL_LENGTH(N'dbo.srv_rate_limits', N'prev_count') IS NULL ALTER TABLE dbo.srv_rate_limits ADD prev_count BIGINT"},
		{"mssql", "CREATE UNIQUE INDEX IF NOT EXISTS idx_api_tokens_hash ON api_tokens(token_hash)", "CREATE UNIQUE INDEX srv_idx_api_tokens_hash ON dbo.srv_api_tokens"},
	}
	for _, test := range tests {
		t.Run(test.dialect+"/"+test.query, func(t *testing.T) {
			if got := mapDriverDatabaseSQL(test.query, test.dialect); !strings.Contains(got, test.contains) {
				t.Errorf("mapped SQL = %q, want it to contain %q", got, test.contains)
			}
		})
	}
}

func TestMapDriverDatabaseSQLMySQLApiTokensCreateIncludesGeneratedIndexColumns(t *testing.T) {
	query := "CREATE TABLE IF NOT EXISTS api_tokens (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, kind TEXT NOT NULL, name TEXT, revoked_at INTEGER)"
	mapped := mapDriverDatabaseSQL(query, "mysql")
	for _, column := range []string{
		"active_primary_owner_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin GENERATED ALWAYS AS (CASE WHEN kind = 'primary' AND revoked_at IS NULL THEN owner_id ELSE NULL END) STORED",
		"active_linked_owner_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin GENERATED ALWAYS AS (CASE WHEN kind = 'linked' THEN owner_id ELSE NULL END) STORED",
		"active_linked_name VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin GENERATED ALWAYS AS (CASE WHEN kind = 'linked' THEN name ELSE NULL END) STORED",
	} {
		if !strings.Contains(mapped, column) {
			t.Errorf("mapped MySQL api_tokens schema is missing generated column %q: %s", column, mapped)
		}
	}
	if strings.Contains(mapDriverDatabaseSQL(query, "sqlite"), "active_primary_owner_id") {
		t.Fatal("SQLite api_tokens schema unexpectedly contains MySQL index support columns")
	}
}

func TestMapDriverDatabaseSQLMySQLUsesDateTimeNotTimestamp(t *testing.T) {
	query := "CREATE TABLE IF NOT EXISTS server_state (key TEXT PRIMARY KEY, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)"
	mapped := mapDriverDatabaseSQL(query, "mysql")
	if !strings.Contains(mapped, "updated_at DATETIME NOT NULL") {
		t.Fatalf("MySQL timestamp mapping = %q, want DATETIME", mapped)
	}
	if !strings.Contains(mapped, "created_at DATETIME DEFAULT CURRENT_TIMESTAMP") {
		t.Fatalf("MySQL nullable/default timestamp mapping = %q, want DATETIME", mapped)
	}
	if strings.Contains(mapped, "updated_at TIMESTAMP") || strings.Contains(mapped, "created_at TIMESTAMP") {
		t.Fatalf("MySQL schema still uses the 2038-limited TIMESTAMP type: %q", mapped)
	}
}

func TestMapDriverDatabaseSQLDMLAndDateFunctions(t *testing.T) {
	tests := []struct {
		dialect string
		query   string
		want    string
	}{
		{"postgres", "INSERT OR IGNORE INTO app_secrets(name) VALUES(?)", "INSERT INTO srv_app_secrets(name) VALUES($1) ON CONFLICT DO NOTHING"},
		{"mysql", "INSERT INTO app_secrets(name) VALUES(?) ON CONFLICT(name) DO NOTHING", "INSERT IGNORE INTO srv_app_secrets(name) VALUES(?)"},
		{"mysql", "INSERT OR IGNORE INTO app_secrets(name) VALUES(?)", "INSERT IGNORE INTO srv_app_secrets(name) VALUES(?)"},
		{"mysql", `SELECT "id" FROM "owners" WHERE "id"=? AND note='a "quoted" value'`, "SELECT `id` FROM `srv_owners` WHERE `id`=? AND note='a \"quoted\" value'"},
		{"mysql", "SELECT key FROM server_state WHERE key=?", "SELECT `key` FROM srv_server_state WHERE `key`=?"},
		{"mysql", "INSERT INTO app_secrets(name) VALUES(?) ON DUPLICATE KEY UPDATE name=VALUES(name)", "INSERT INTO srv_app_secrets(name) VALUES(?) ON DUPLICATE KEY UPDATE name=VALUES(name)"},
		{"postgres", "SELECT strftime('%Y-%m-%d', disclosure_date)", "SELECT TO_CHAR(disclosure_date, 'YYYY-MM-DD')"},
		{"mysql", "SELECT strftime('%Y-%m-%d', disclosure_date)", "SELECT DATE_FORMAT(disclosure_date, '%Y-%m-%d')"},
		{"mssql", "SELECT strftime('%Y-%m-%d', disclosure_date)", "SELECT CONVERT(VARCHAR(10), disclosure_date, 23)"},
		{"postgres", "SELECT strftime('%Y-%m-%dT%H:%M:%fZ', closed_at)", `SELECT TO_CHAR(closed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`},
		{"mysql", "SELECT strftime('%Y-%m-%dT%H:%M:%fZ', closed_at)", `SELECT DATE_FORMAT(closed_at, '%Y-%m-%dT%H:%i:%s.%fZ')`},
		{"mssql", "SELECT strftime('%Y-%m-%dT%H:%M:%fZ', closed_at)", `SELECT CONVERT(VARCHAR(23), closed_at, 126) + 'Z'`},
		{"postgres", "SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now')", `SELECT TO_CHAR(NOW() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`},
		{"mssql", "DELETE FROM captcha_challenges WHERE id IN (SELECT id FROM captcha_challenges WHERE expires_at <= ? LIMIT 500)", "DELETE TOP (500) FROM dbo.srv_captcha_challenges WHERE expires_at <= @p1"},
		{"mysql", "DELETE FROM captcha_challenges WHERE id IN (SELECT id FROM captcha_challenges WHERE expires_at <= ? LIMIT 500)", "DELETE FROM srv_captcha_challenges WHERE id IN (SELECT id FROM (SELECT id FROM srv_captcha_challenges WHERE expires_at <= ? LIMIT 500) AS ipgaze_batch)"},
		{"mssql", "SELECT id FROM owners WHERE id=? LIMIT 1", "SELECT TOP (1) id FROM dbo.srv_owners WHERE id=@p1"},
		{"mssql", `SELECT "id" FROM "owners" WHERE "id"=? LIMIT 1`, "SELECT TOP (1) \"id\" FROM dbo.srv_owners WHERE \"id\"=@p1"},
		{"mssql", "SELECT id FROM security_thanks WHERE visible = TRUE", "SELECT id FROM dbo.srv_security_thanks WHERE visible = 1"},
		{"mssql", "INSERT INTO app_secrets(name, value) VALUES(?, ?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", "MERGE INTO dbo.srv_app_secrets WITH (HOLDLOCK) AS target USING (VALUES (@p1, @p2)) AS source (name, value) ON target.name = source.name WHEN MATCHED THEN UPDATE SET target.value = source.value WHEN NOT MATCHED THEN INSERT (name, value) VALUES (source.name, source.value);"},
		{"mssql", "INSERT INTO app_secrets(name, value) VALUES(?, ?) ON CONFLICT(name) DO NOTHING", "MERGE INTO dbo.srv_app_secrets WITH (HOLDLOCK) AS target USING (VALUES (@p1, @p2)) AS source (name, value) ON target.name = source.name WHEN NOT MATCHED THEN INSERT (name, value) VALUES (source.name, source.value);"},
		{"mssql", `INSERT INTO "api_tokens" ("owner_id") VALUES (?) ON CONFLICT ("owner_id") DO NOTHING`, `MERGE INTO dbo.srv_api_tokens WITH (HOLDLOCK) AS target USING (VALUES (@p1)) AS source (owner_id) ON target.owner_id = source.owner_id WHEN NOT MATCHED THEN INSERT (owner_id) VALUES (source.owner_id);`},
		{"mssql", `INSERT INTO "app_secrets" ("name", "value") VALUES (?, ?) ON CONFLICT ("name") DO UPDATE SET "value"=excluded."value"`, `MERGE INTO dbo.srv_app_secrets WITH (HOLDLOCK) AS target USING (VALUES (@p1, @p2)) AS source (name, value) ON target.name = source.name WHEN MATCHED THEN UPDATE SET target.value = source.value WHEN NOT MATCHED THEN INSERT (name, value) VALUES (source.name, source.value);`},
	}
	for _, test := range tests {
		t.Run(test.dialect+"/"+test.query, func(t *testing.T) {
			if got := mapDriverDatabaseSQL(test.query, test.dialect); got != test.want {
				t.Errorf("mapped SQL = %q, want %q", got, test.want)
			}
		})
	}
}

func TestMapDriverDatabaseSQLMSSQLStringFunctions(t *testing.T) {
	query := `SELECT SUBSTR(key, 1, LENGTH(?)) FROM server_state WHERE SUBSTR(key, 1, LENGTH(?)) = ? AND note = 'SUBSTR(x, LENGTH(y))' -- LENGTH(comment)`
	want := `SELECT SUBSTRING([key], 1, LEN(@p1)) FROM dbo.srv_server_state WHERE SUBSTRING([key], 1, LEN(@p2)) = @p3 AND note = 'SUBSTR(x, LENGTH(y))' -- LENGTH(comment)`
	if got := mapDriverDatabaseSQL(query, "mssql"); got != want {
		t.Fatalf("mapDriverDatabaseSQL(mssql) = %q, want %q", got, want)
	}
}

func TestMapDriverDatabaseSQLMSSQLTableInfoNullability(t *testing.T) {
	got := mapDriverDatabaseSQL(`PRAGMA table_info(security_reports)`, "mssql")
	if !strings.Contains(got, `CAST(1 - c.is_nullable AS INT)`) {
		t.Fatalf("MSSQL table metadata does not map nullable columns to the SQLite table_info contract: %s", got)
	}
	if !strings.Contains(got, `OBJECT_ID(N'dbo.srv_security_reports')`) {
		t.Fatalf("MSSQL table metadata does not use the canonical table name: %s", got)
	}
}

func TestMapDatabaseSQL(t *testing.T) {
	query := "CREATE TABLE IF NOT EXISTS api_tokens (id TEXT); CREATE INDEX idx_api_tokens_hash ON api_tokens(id); SELECT 'api_tokens' -- api_tokens\nFROM api_tokens"
	want := "CREATE TABLE IF NOT EXISTS srv_api_tokens (id TEXT); CREATE INDEX srv_idx_api_tokens_hash ON srv_api_tokens(id); SELECT 'api_tokens' -- api_tokens\nFROM srv_api_tokens"
	if got := mapDatabaseSQL(query, true); got != want {
		t.Fatalf("mapDatabaseSQL() = %q, want %q", got, want)
	}
	if got := mapDatabaseSQL(query, false); got != query {
		t.Fatalf("mapDatabaseSQL(SQLite) changed query: %q", got)
	}
}

func TestMapDatabaseArgsForSchemaLookup(t *testing.T) {
	args := []driver.NamedValue{{Ordinal: 1, Value: "api_tokens"}, {Ordinal: 2, Value: "ordinary-value"}}
	mapped := mapDatabaseArgs(`SELECT name FROM sqlite_master WHERE name=?`, args, true)
	if got := mapped[0].Value; got != "srv_api_tokens" {
		t.Fatalf("mapped table name = %#v, want srv_api_tokens", got)
	}
	if got := mapped[1].Value; got != "ordinary-value" {
		t.Fatalf("ordinary query argument changed: %#v", got)
	}
	if got := args[0].Value; got != "api_tokens" {
		t.Fatalf("original argument slice mutated: %#v", got)
	}
}
