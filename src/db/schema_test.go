package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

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
	schemaMigrationDegraded.Store(false)
	err := addSchemaColumn(context.Background(), schemaExecResult{err: context.DeadlineExceeded}, "ALTER TABLE sample ADD COLUMN value TEXT")
	if err == nil || !strings.Contains(err.Error(), `ALTER TABLE sample ADD COLUMN value TEXT`) {
		t.Fatalf("failed column addition error = %v, want statement-specific migration error", err)
	}
	if !SchemaMigrationDegraded() {
		t.Fatal("failed column addition did not mark schema health degraded")
	}
}

func TestAddSchemaColumnIgnoresDuplicateColumn(t *testing.T) {
	schemaMigrationDegraded.Store(false)
	if err := addSchemaColumn(context.Background(), schemaExecResult{err: errors.New("duplicate column name: value")}, "ALTER TABLE sample ADD COLUMN value TEXT"); err != nil {
		t.Fatalf("duplicate column addition error = %v, want nil", err)
	}
	if SchemaMigrationDegraded() {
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

func TestEnsureSchemaMigratesLegacySecurityCreditPreference(t *testing.T) {
	db := openMemDB(t)
	if _, err := db.Exec(`CREATE TABLE security_reports (
		tracking_id TEXT PRIMARY KEY,
		id_window BIGINT NOT NULL DEFAULT 1,
		credit_preference TEXT NOT NULL DEFAULT 'no',
		created_at INTEGER NOT NULL DEFAULT 0
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO security_reports (tracking_id, credit_preference) VALUES ('legacy-name', 'real_name'), ('legacy-anon', 'anonymous')`); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(db); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	for _, test := range []struct{ id, want string }{{"legacy-name", "name"}, {"legacy-anon", "anon"}} {
		var got string
		if err := db.QueryRow(`SELECT credit_pref FROM security_reports WHERE tracking_id = ?`, test.id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != test.want {
			t.Errorf("legacy credit preference for %s = %q, want %q", test.id, got, test.want)
		}
	}
}

func TestEnsureSchemaRequiresPrestartSecurityReportAdoption(t *testing.T) {
	db := openMemDB(t)
	if _, err := db.Exec(`CREATE TABLE security_reports (
		tracking_id TEXT PRIMARY KEY,
		id_window INTEGER NOT NULL DEFAULT 0,
		credit_preference TEXT NOT NULL DEFAULT 'no',
		credit_name TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL DEFAULT 0
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO security_reports (tracking_id, credit_preference, credit_name)
		VALUES ('legacy-anon', 'anonymous', '')`); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(db); err == nil || !strings.Contains(err.Error(), "requires one-time adoption before startup") {
		t.Fatalf("EnsureSchema error = %v, want pre-start adoption requirement", err)
	}
	rows, err := db.Query(`PRAGMA table_info(security_reports)`)
	if err != nil {
		t.Fatal(err)
	}
	columns := 0
	var required bool
	for rows.Next() {
		var cid, notNull, primary int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
			_ = rows.Close()
			t.Fatal(err)
		}
		columns++
		if name == "credit_name" {
			required = notNull != 0
		}
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if !required || columns != 5 {
		t.Fatalf("startup changed legacy schema: columns=%d credit_name_required=%t", columns, required)
	}
	var stored sql.NullString
	if err := db.QueryRow(`SELECT credit_name FROM security_reports WHERE tracking_id = 'legacy-anon'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !stored.Valid || stored.String != "" {
		t.Fatalf("legacy anonymous report credit_name = %q (valid %v), want unchanged empty string", stored.String, stored.Valid)
	}
}

func TestEnsureSchemaBackfillsSecurityReportIDWindowFromUTC(t *testing.T) {
	db := openMemDB(t)
	if _, err := db.Exec(`CREATE TABLE security_reports (tracking_id TEXT PRIMARY KEY, security_id_used TEXT, created_at TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO security_reports(tracking_id, security_id_used, created_at) VALUES(?, ?, ?)`, "sec_legacy", "opaque-legacy-hmac", "1970-01-05 00:00:00"); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(db); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	var window int64
	if err := db.QueryRow(`SELECT id_window FROM security_reports WHERE tracking_id = ?`, "sec_legacy").Scan(&window); err != nil {
		t.Fatal(err)
	}
	if window != 2 {
		t.Fatalf("id_window = %d, want floor(345600/172800)=2", window)
	}
	var cve sql.NullString
	if err := db.QueryRow(`SELECT cve_id FROM security_reports WHERE tracking_id = ?`, "sec_legacy").Scan(&cve); err != nil {
		t.Fatalf("cve_id additive migration failed: %v", err)
	}
	var researcherLanguage string
	if err := db.QueryRow(`SELECT researcher_language FROM security_reports WHERE tracking_id = ?`, "sec_legacy").Scan(&researcherLanguage); err != nil || researcherLanguage != "en" {
		t.Fatalf("researcher_language migration default = %q, %v; want en", researcherLanguage, err)
	}
	var legacyValue string
	if err := db.QueryRow(`SELECT security_id_used FROM security_reports WHERE tracking_id = ?`, "sec_legacy").Scan(&legacyValue); err != nil || legacyValue != "opaque-legacy-hmac" {
		t.Fatalf("legacy security ID changed: %q, %v", legacyValue, err)
	}
}

func TestEnsureSchemaRefusesToGuessSecurityReportWindow(t *testing.T) {
	db := openMemDB(t)
	if _, err := db.Exec(`CREATE TABLE security_reports (tracking_id TEXT PRIMARY KEY, created_at TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO security_reports(tracking_id, created_at) VALUES(?, ?)`, "sec_bad_timestamp", "not-a-time"); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(db); err == nil || !strings.Contains(err.Error(), "unparseable created_at") {
		t.Fatalf("EnsureSchema error = %v, want an explicit unparseable created_at migration error", err)
	}
}

const historicalSecurityReportsSchema = `CREATE TABLE security_reports (
		tracking_id TEXT PRIMARY KEY,
		encrypted_body BLOB NOT NULL,
		encryption TEXT NOT NULL,
		severity TEXT NOT NULL,
		affected_component TEXT NOT NULL,
		credit_preference TEXT NOT NULL DEFAULT 'No',
		credit_name TEXT NOT NULL DEFAULT '',
		disclosed_year INTEGER,
		short_credit TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'Received',
		maintainer_comment TEXT,
		disclosure_date INTEGER,
		closed_at INTEGER,
		access_token_hash TEXT NOT NULL,
		last_access_day INTEGER,
		created_at INTEGER NOT NULL DEFAULT 345600
	)`

func TestAdoptLegacySecurityReportsRebuildsHistoricalTable(t *testing.T) {
	store := openMemDB(t)
	if _, err := store.Exec(historicalSecurityReportsSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`CREATE INDEX idx_security_reports_public ON security_reports(status, created_at)`); err != nil {
		t.Fatal(err)
	}
	body := []byte("ciphertext-preserved")
	if _, err := store.Exec(`INSERT INTO security_reports
		(tracking_id, encrypted_body, encryption, severity, affected_component, credit_preference, credit_name, status, maintainer_comment, disclosure_date, access_token_hash, last_access_day, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?), (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"sec_name", body, "pgp", "high", "api", "real_name", "Researcher", "Triaged", "triage note", int64(345600), "hash-name", int64(20000), int64(345600),
		"sec_anon", []byte("anonymous-cipher"), "aes-256-gcm", "low", "web", "anonymous", "", "Received", "", nil, "hash-anon", nil, int64(518400)); err != nil {
		t.Fatal(err)
	}
	if err := AdoptLegacySecurityReports(context.Background(), store, nil); err != nil {
		t.Fatalf("AdoptLegacySecurityReports: %v", err)
	}
	var count int
	if err := store.QueryRow(`SELECT COUNT(*) FROM security_reports`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("adopted row count = %d, %v; want 2", count, err)
	}
	var gotBody []byte
	var idWindow int64
	var status, preference, name, comment string
	var createdAt, updatedAt time.Time
	var disclosureDate string
	if err := store.QueryRow(`SELECT body_enc, id_window, status, credit_pref, credit_name, researcher_comment, strftime('%Y-%m-%d', disclosure_date), created_at, updated_at FROM security_reports WHERE tracking_id = 'sec_name'`).Scan(&gotBody, &idWindow, &status, &preference, &name, &comment, &disclosureDate, &createdAt, &updatedAt); err != nil {
		t.Fatal(err)
	}
	wantCreated := time.Unix(345600, 0).UTC()
	if string(gotBody) != string(body) || idWindow != 2 || status != "triaged" || preference != "name" || name != "Researcher" || comment != "triage note" || disclosureDate != "1970-01-05" || !createdAt.Equal(wantCreated) || !updatedAt.Equal(wantCreated) {
		t.Fatalf("adopted values = body %q, window %d, status %q, pref %q, name %q, comment %q, disclosure %q, created %v, updated %v", gotBody, idWindow, status, preference, name, comment, disclosureDate, createdAt, updatedAt)
	}
	var anonymousName sql.NullString
	if err := store.QueryRow(`SELECT credit_name FROM security_reports WHERE tracking_id = 'sec_anon'`).Scan(&anonymousName); err != nil {
		t.Fatal(err)
	}
	if anonymousName.Valid {
		t.Fatalf("anonymous credit_name = %q, want NULL", anonymousName.String)
	}
	var nullable bool
	rows, err := store.Query(`PRAGMA table_info(security_reports)`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var cid, notNull, primary int
		var column, kind string
		var defaultValue any
		if err := rows.Scan(&cid, &column, &kind, &notNull, &defaultValue, &primary); err != nil {
			_ = rows.Close()
			t.Fatal(err)
		}
		if column == "credit_name" {
			nullable = notNull == 0
		}
		if column == "credit_name_legacy" || column == "encrypted_body" || column == "credit_preference" || column == "disclosed_year" || column == "short_credit" {
			t.Fatalf("legacy column %q remains after adoption", column)
		}
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if !nullable {
		t.Fatal("adopted credit_name is not nullable")
	}
}

func TestAdoptLegacySecurityReportsPreservesSQLiteForeignKeys(t *testing.T) {
	store := openMemDB(t)
	if _, err := store.Exec(historicalSecurityReportsSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`INSERT INTO security_reports
		(tracking_id, encrypted_body, encryption, severity, affected_component, access_token_hash)
		VALUES ('sec_fk', ?, 'pgp', 'low', 'api', 'hash')`, []byte("ciphertext")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`CREATE TABLE report_notes (report_id TEXT NOT NULL REFERENCES security_reports(tracking_id))`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`INSERT INTO report_notes(report_id) VALUES ('sec_fk')`); err != nil {
		t.Fatal(err)
	}
	if err := AdoptLegacySecurityReports(context.Background(), store, nil); err != nil {
		t.Fatalf("AdoptLegacySecurityReports with a valid incoming FK: %v", err)
	}
	var reportID string
	if err := store.QueryRow(`SELECT report_id FROM report_notes`).Scan(&reportID); err != nil || reportID != "sec_fk" {
		t.Fatalf("incoming reference = %q, %v; want sec_fk", reportID, err)
	}
	if _, err := store.Exec(`INSERT INTO report_notes(report_id) VALUES ('missing-report')`); err == nil {
		t.Fatal("incoming foreign key was not enforced after adoption")
	}
}

func TestAdoptLegacySecurityReportsRejectsAmbiguousSchema(t *testing.T) {
	store := openMemDB(t)
	if _, err := store.Exec(`CREATE TABLE security_reports (tracking_id TEXT PRIMARY KEY, credit_name TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := AdoptLegacySecurityReports(context.Background(), store, nil); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("AdoptLegacySecurityReports error = %v, want ambiguous schema refusal", err)
	}
	var exists int
	if err := store.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'security_reports'`).Scan(&exists); err != nil || exists != 1 {
		t.Fatalf("legacy table existence = %d, %v; want preserved", exists, err)
	}
}

func TestAdoptionForeignKeyStatementPreservesRemoteConstraint(t *testing.T) {
	for _, test := range []struct{ driver, table, parent, want string }{
		{"postgres", "public.report_notes", "public.srv_security_reports", `ALTER TABLE "public"."report_notes" ADD CONSTRAINT "FK_report_notes_security_reports" FOREIGN KEY ("report_id") REFERENCES "public"."srv_security_reports"("tracking_id") ON UPDATE CASCADE ON DELETE SET NULL`},
		{"mysql", "report_notes", "srv_security_reports", "ALTER TABLE `report_notes` ADD CONSTRAINT `FK_report_notes_security_reports` FOREIGN KEY (`report_id`) REFERENCES `srv_security_reports`(`tracking_id`) ON UPDATE CASCADE ON DELETE SET NULL"},
		{"mssql", "dbo.report_notes", "dbo.srv_security_reports", `ALTER TABLE [dbo].[report_notes] ADD CONSTRAINT [FK_report_notes_security_reports] FOREIGN KEY ([report_id]) REFERENCES [dbo].[srv_security_reports]([tracking_id]) ON UPDATE CASCADE ON DELETE SET NULL`},
	} {
		t.Run(test.driver, func(t *testing.T) {
			key := adoptionForeignKey{
				table: test.table, column: "report_id", constraint: "FK_report_notes_security_reports",
				onUpdate: "CASCADE", onDelete: "SET NULL",
			}
			got, err := adoptionForeignKeyStatement(test.driver, key, test.parent, key.constraint)
			if err != nil {
				t.Fatalf("adoptionForeignKeyStatement(%s): %v", test.driver, err)
			}
			if got != test.want {
				t.Fatalf("adoptionForeignKeyStatement(%s) = %q, want %q", test.driver, got, test.want)
			}
		})
	}
}

func TestTemporaryAdoptionForeignKeyNamesAreStableAndBounded(t *testing.T) {
	key := adoptionForeignKey{table: "dbo.report_notes", constraint: "FK_report_notes_security_reports"}
	first := temporaryAdoptionConstraintName(key)
	if first != temporaryAdoptionConstraintName(key) || len(first) > 64 {
		t.Fatalf("temporary adoption constraint name = %q; want stable name <= 64 characters", first)
	}
}

func TestCanonicalSecurityReportTableUsesBackendName(t *testing.T) {
	for _, test := range []struct{ driver, want string }{
		{"sqlite", "security_reports"},
		{"libsql", "srv_security_reports"},
		{"postgres", "srv_security_reports"},
		{"mysql", "srv_security_reports"},
		{"mssql", "dbo.srv_security_reports"},
	} {
		t.Run(test.driver, func(t *testing.T) {
			if got := canonicalSecurityReportTable(test.driver); got != test.want {
				t.Fatalf("canonicalSecurityReportTable(%s) = %q, want %q", test.driver, got, test.want)
			}
		})
	}
}

func TestAdoptLegacySecurityReportsLeavesSourceIntactOnCopyFailure(t *testing.T) {
	store := openMemDB(t)
	if _, err := store.Exec(historicalSecurityReportsSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`INSERT INTO security_reports
		(tracking_id, encrypted_body, encryption, severity, affected_component, credit_preference, credit_name, status, access_token_hash, created_at)
		VALUES ('sec_invalid', ?, 'pgp', 'low', 'api', 'No', '', 'Received', 'hash', 'not-a-time')`, []byte("ciphertext")); err != nil {
		t.Fatal(err)
	}
	if err := AdoptLegacySecurityReports(context.Background(), store, nil); err == nil || !strings.Contains(err.Error(), "unparseable created_at") {
		t.Fatalf("AdoptLegacySecurityReports error = %v, want unparseable timestamp refusal", err)
	}
	var oldCount, tempCount int
	if err := store.QueryRow(`SELECT COUNT(*) FROM security_reports WHERE tracking_id = 'sec_invalid'`).Scan(&oldCount); err != nil {
		t.Fatal(err)
	}
	if err := store.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'security_reports_adoption'`).Scan(&tempCount); err != nil {
		t.Fatal(err)
	}
	if oldCount != 1 || tempCount != 0 {
		t.Fatalf("after failed adoption: source rows=%d temporary tables=%d; want source preserved and temp removed", oldCount, tempCount)
	}
}

func TestAdoptLegacySecurityReportsPreservesPreexistingTemporaryTable(t *testing.T) {
	store := openMemDB(t)
	if _, err := store.Exec(historicalSecurityReportsSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`CREATE TABLE security_reports_adoption (sentinel TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`INSERT INTO security_reports_adoption(sentinel) VALUES ('keep')`); err != nil {
		t.Fatal(err)
	}
	if err := AdoptLegacySecurityReports(context.Background(), store, nil); err == nil || !strings.Contains(err.Error(), "previous adoption table exists") {
		t.Fatalf("AdoptLegacySecurityReports error = %v, want preexisting temporary table refusal", err)
	}
	var sentinel string
	if err := store.QueryRow(`SELECT sentinel FROM security_reports_adoption`).Scan(&sentinel); err != nil || sentinel != "keep" {
		t.Fatalf("preexisting adoption table value = %q, %v; want preserved value", sentinel, err)
	}
}

func TestAdoptLegacySecurityReportsRejectsEncryptedCreditWithoutDecoder(t *testing.T) {
	store := openMemDB(t)
	if _, err := store.Exec(historicalSecurityReportsSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`INSERT INTO security_reports
		(tracking_id, encrypted_body, encryption, severity, affected_component, credit_preference, credit_name, status, access_token_hash, created_at)
		VALUES ('sec_encrypted_credit', ?, 'pgp', 'low', 'api', 'real_name', ?, 'Received', 'hash', 345600)`, []byte("ciphertext"), "enc:v1:opaque"); err != nil {
		t.Fatal(err)
	}
	if err := AdoptLegacySecurityReports(context.Background(), store, nil); err == nil || !strings.Contains(err.Error(), "no decoder was supplied") {
		t.Fatalf("AdoptLegacySecurityReports error = %v, want missing decoder refusal", err)
	}
	var sourceCount, tempCount int
	if err := store.QueryRow(`SELECT COUNT(*) FROM security_reports WHERE tracking_id = 'sec_encrypted_credit'`).Scan(&sourceCount); err != nil {
		t.Fatal(err)
	}
	if err := store.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'security_reports_adoption'`).Scan(&tempCount); err != nil {
		t.Fatal(err)
	}
	if sourceCount != 1 || tempCount != 0 {
		t.Fatalf("after missing decoder refusal: source rows=%d temporary tables=%d; want source preserved and temp removed", sourceCount, tempCount)
	}
}

func TestAdoptLegacySecurityReportsDecodesEncryptedCredit(t *testing.T) {
	store := openMemDB(t)
	if _, err := store.Exec(historicalSecurityReportsSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`INSERT INTO security_reports
		(tracking_id, encrypted_body, encryption, severity, affected_component, credit_preference, credit_name, status, access_token_hash, created_at)
		VALUES ('sec_encrypted_credit', ?, 'pgp', 'low', 'api', 'handle', ?, 'Received', 'hash', 345600)`, []byte("ciphertext"), "enc:v1:opaque"); err != nil {
		t.Fatal(err)
	}
	called := false
	decode := func(value string) (string, error) {
		called = true
		if value != "enc:v1:opaque" {
			t.Fatalf("decoder input = %q; want original encrypted value", value)
		}
		return "  Researcher Handle  ", nil
	}
	if err := AdoptLegacySecurityReports(context.Background(), store, decode); err != nil {
		t.Fatalf("AdoptLegacySecurityReports: %v", err)
	}
	var got string
	if err := store.QueryRow(`SELECT credit_name FROM security_reports WHERE tracking_id = 'sec_encrypted_credit'`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if !called || got != "Researcher Handle" {
		t.Fatalf("decoder called=%t adopted credit=%q; want trimmed decoded plaintext", called, got)
	}
}

func TestAdoptLegacySecurityReportsLeavesSourceOnCreditDecodeFailure(t *testing.T) {
	store := openMemDB(t)
	if _, err := store.Exec(historicalSecurityReportsSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`INSERT INTO security_reports
		(tracking_id, encrypted_body, encryption, severity, affected_component, credit_preference, credit_name, status, access_token_hash, created_at)
		VALUES ('sec_bad_credit', ?, 'pgp', 'low', 'api', 'handle', ?, 'Received', 'hash', 345600)`, []byte("ciphertext"), "enc:v1:opaque"); err != nil {
		t.Fatal(err)
	}
	decode := func(string) (string, error) { return "", errors.New("invalid encryption key") }
	if err := AdoptLegacySecurityReports(context.Background(), store, decode); err == nil || !strings.Contains(err.Error(), "cannot be decrypted") {
		t.Fatalf("AdoptLegacySecurityReports error = %v, want decryption refusal", err)
	}
	var sourceCount, tempCount int
	if err := store.QueryRow(`SELECT COUNT(*) FROM security_reports WHERE tracking_id = 'sec_bad_credit'`).Scan(&sourceCount); err != nil {
		t.Fatal(err)
	}
	if err := store.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'security_reports_adoption'`).Scan(&tempCount); err != nil {
		t.Fatal(err)
	}
	if sourceCount != 1 || tempCount != 0 {
		t.Fatalf("after decode failure: source rows=%d temporary tables=%d; want source preserved and temp removed", sourceCount, tempCount)
	}
}

func TestAdoptLegacySecurityReportsAccepts100UnicodeCreditCharacters(t *testing.T) {
	store := openMemDB(t)
	if _, err := store.Exec(historicalSecurityReportsSchema); err != nil {
		t.Fatal(err)
	}
	credit := strings.Repeat("界", 100)
	if _, err := store.Exec(`INSERT INTO security_reports
		(tracking_id, encrypted_body, encryption, severity, affected_component, credit_preference, credit_name, status, access_token_hash, created_at)
		VALUES ('sec_credit_unicode', ?, 'pgp', 'low', 'api', 'real_name', ?, 'Received', 'hash', 345600)`, []byte("ciphertext"), "  "+credit+"  "); err != nil {
		t.Fatal(err)
	}
	if err := AdoptLegacySecurityReports(context.Background(), store, nil); err != nil {
		t.Fatalf("AdoptLegacySecurityReports rejected a 100-character credit: %v", err)
	}
	var got string
	if err := store.QueryRow(`SELECT credit_name FROM security_reports WHERE tracking_id = 'sec_credit_unicode'`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != credit {
		t.Fatalf("adopted credit = %q; want trimmed plaintext %q", got, credit)
	}
}

func TestAdoptLegacySecurityReportsRejectsCreditOver100UnicodeCharacters(t *testing.T) {
	store := openMemDB(t)
	if _, err := store.Exec(historicalSecurityReportsSchema); err != nil {
		t.Fatal(err)
	}
	credit := strings.Repeat("界", 101)
	if _, err := store.Exec(`INSERT INTO security_reports
		(tracking_id, encrypted_body, encryption, severity, affected_component, credit_preference, credit_name, status, access_token_hash, created_at)
		VALUES ('sec_credit_size', ?, 'pgp', 'low', 'api', 'real_name', ?, 'Received', 'hash', 345600)`, []byte("ciphertext"), credit); err != nil {
		t.Fatal(err)
	}
	if err := AdoptLegacySecurityReports(context.Background(), store, nil); err == nil || !strings.Contains(err.Error(), "100-character Unicode limit") {
		t.Fatalf("AdoptLegacySecurityReports error = %v, want Unicode character limit refusal", err)
	}
	var sourceCount, tempCount int
	if err := store.QueryRow(`SELECT COUNT(*) FROM security_reports WHERE tracking_id = 'sec_credit_size'`).Scan(&sourceCount); err != nil {
		t.Fatal(err)
	}
	if err := store.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'security_reports_adoption'`).Scan(&tempCount); err != nil {
		t.Fatal(err)
	}
	if sourceCount != 1 || tempCount != 0 {
		t.Fatalf("after oversize credit refusal: source rows=%d temporary tables=%d; want source preserved and temp removed", sourceCount, tempCount)
	}
}

func TestEnsureSchemaMigratesLegacyAppSecretRotationRows(t *testing.T) {
	db := openMemDB(t)
	if _, err := db.Exec(`CREATE TABLE app_secrets(name TEXT PRIMARY KEY, value TEXT NOT NULL, previous_value TEXT, previous_until INTEGER, created_at INTEGER, rotated_at INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO app_secrets(name, value, previous_value, previous_until, rotated_at) VALUES('installation_secret', 'current', 'previous', 1790000000, 1780000000)`); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(db); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"installation_secret":                "current",
		"installation_secret_previous":       "previous",
		"installation_secret_previous_until": "2026-09-21T14:13:20Z",
	} {
		var got string
		if err := db.QueryRow(`SELECT value FROM app_secrets WHERE name = ?`, name).Scan(&got); err != nil {
			t.Fatalf("read migrated %s: %v", name, err)
		}
		if got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	rows, err := db.Query(`PRAGMA table_info(app_secrets)`)
	if err != nil {
		t.Fatal(err)
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var cid, notNull, primary int
		var name, kind string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
			_ = rows.Close()
			t.Fatal(err)
		}
		columns[name] = true
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"name", "value", "updated_at", "previous_value", "previous_until", "rotated_at"} {
		if !columns[name] {
			t.Errorf("legacy app_secrets column %q was not preserved: %#v", name, columns)
		}
	}
}

func TestEnsureSchemaMigratesPreviousReleaseShapeInFourPhases(t *testing.T) {
	store := openMemDB(t)
	legacy := []string{
		`CREATE TABLE rate_limits (key TEXT PRIMARY KEY, count INTEGER NOT NULL DEFAULT 1, window_start INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE scheduler_tasks (task_id TEXT PRIMARY KEY, task_name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, schedule TEXT NOT NULL)`,
		`CREATE TABLE scheduler_history (id INTEGER PRIMARY KEY, task_id TEXT NOT NULL, ran_at INTEGER NOT NULL, status TEXT NOT NULL)`,
		`CREATE TABLE api_tokens (id INTEGER PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, token_prefix TEXT NOT NULL, created_at INTEGER NOT NULL)`,
		`CREATE TABLE security_reports (tracking_id TEXT PRIMARY KEY, credit_preference TEXT NOT NULL DEFAULT 'no', created_at TEXT)`,
		`CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, previous_value TEXT, previous_until INTEGER, created_at INTEGER, rotated_at INTEGER)`,
	}
	for _, statement := range legacy {
		if _, err := store.Exec(statement); err != nil {
			t.Fatalf("create previous-release shape: %v", err)
		}
	}
	if _, err := store.Exec(`INSERT INTO scheduler_tasks(task_id,task_name,schedule) VALUES('legacy-task','Legacy task','@every 1h'); INSERT INTO scheduler_history(task_id,ran_at,status) VALUES('legacy-task',123,'success'); INSERT INTO app_secrets(name,value,previous_value,previous_until,rotated_at) VALUES('installation_secret','current','previous',1790000000,1780000000)`); err != nil {
		t.Fatalf("seed previous-release rows: %v", err)
	}
	for run := 1; run <= 2; run++ {
		if err := EnsureSchema(store); err != nil {
			t.Fatalf("EnsureSchema run %d: %v", run, err)
		}
	}
	canonical := map[string][]string{
		"rate_limits":               {"key", "count", "prev_count", "window_start", "updated_at"},
		"scheduler_tasks":           {"id", "name", "enabled", "schedule", "last_run", "next_run", "last_status", "last_error", "run_count", "fail_count", "locked_by", "locked_at"},
		"scheduler_history":         {"id", "task_id", "started_at", "finished_at", "status", "error", "duration_ms"},
		"api_tokens":                {"id", "owner_id", "kind", "name", "scope", "token_hash", "token_prefix", "token_last4", "token_enc", "created_at", "rotated_at", "expires_at", "last_used_at", "revoked_at", "revoked_reason", "public_id"},
		"security_reports":          {"tracking_id", "id_window", "security_id", "severity", "component", "status", "body_enc", "body_alg", "contact_enc", "researcher_language", "credit_pref", "credit_name", "researcher_comment", "disclosure_date", "cve_requested", "cve_id", "token_hash", "token_last_used", "created_at", "updated_at", "closed_at"},
		"security_pgp_key_metadata": {"id", "fingerprint", "created_at", "expires_at", "last_rotated_at", "keyservers_published", "revoked"},
		"app_secrets":               {"name", "value", "updated_at"},
	}
	for table, want := range canonical {
		rows, err := store.QueryContext(context.Background(), `PRAGMA table_info(`+table+`)`)
		if err != nil {
			t.Fatalf("inspect %s: %v", table, err)
		}
		columns := make(map[string]bool)
		for rows.Next() {
			var cid, notNull, primary int
			var name, kind string
			var defaultValue any
			if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
				_ = rows.Close()
				t.Fatalf("scan %s columns: %v", table, err)
			}
			columns[name] = true
		}
		if err := rows.Close(); err != nil {
			t.Fatalf("close %s columns: %v", table, err)
		}
		for _, name := range want {
			if !columns[name] {
				t.Errorf("canonical column %s.%s missing after two runs", table, name)
			}
		}
	}
	for _, statement := range append(append([]string{}, createStatements...), schemaUpdates...) {
		if !isCreateIndexStatement(statement) {
			continue
		}
		fields := strings.Fields(statement)
		indexName := ""
		for _, field := range fields {
			if strings.HasPrefix(field, "idx_") {
				indexName = field
				break
			}
		}
		if indexName == "" {
			t.Fatalf("could not find canonical index name in %q", statement)
		}
		var count int
		if err := store.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, indexName).Scan(&count); err != nil {
			t.Fatalf("check index %s: %v", indexName, err)
		}
		if count != 1 {
			t.Errorf("canonical index %q missing after two runs", indexName)
		}
	}
	var publicIDIndex int
	if err := store.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_api_tokens_public_id'`).Scan(&publicIDIndex); err != nil {
		t.Fatalf("check legacy token public ID index: %v", err)
	}
	if publicIDIndex != 1 {
		t.Fatal("legacy token public ID index missing after two runs")
	}
	var taskName string
	if err := store.QueryRow(`SELECT name FROM scheduler_tasks WHERE id='legacy-task'`).Scan(&taskName); err != nil || taskName != "Legacy task" {
		t.Fatalf("scheduler row after migration = %q, %v", taskName, err)
	}
	var previous string
	if err := store.QueryRow(`SELECT value FROM app_secrets WHERE name='installation_secret_previous'`).Scan(&previous); err != nil || previous != "previous" {
		t.Fatalf("rotated secret after migration = %q, %v", previous, err)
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

func TestEnsureSchemaPreservesLegacyConfigurationTableData(t *testing.T) {
	db := openMemDB(t)
	for _, statement := range []string{
		`CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
		`CREATE TABLE config_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
		`INSERT INTO config(key,value) VALUES('server.port','64580')`,
		`INSERT INTO config_meta(key,value) VALUES('schema_version','1')`,
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("prepare legacy configuration state: %v", err)
		}
	}
	if err := EnsureSchema(db); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	for _, test := range []struct {
		table string
		key   string
		want  string
	}{
		{table: "config", key: "server.port", want: "64580"},
		{table: "config_meta", key: "schema_version", want: "1"},
	} {
		var got string
		query := `SELECT value FROM ` + test.table + ` WHERE key=?`
		if err := db.QueryRow(query, test.key).Scan(&got); err != nil {
			t.Fatalf("read preserved legacy %s value: %v", test.table, err)
		}
		if got != test.want {
			t.Errorf("legacy %s value = %q, want %q", test.table, got, test.want)
		}
	}
}

func TestEnsureSchemaPreservesLegacyCaptchaChallenges(t *testing.T) {
	db := openMemDB(t)
	if _, err := db.Exec(`CREATE TABLE contact_captcha_challenges (
		token_hash TEXT PRIMARY KEY, answer_hash TEXT NOT NULL,
		created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER
	)`); err != nil {
		t.Fatalf("create legacy captcha table: %v", err)
	}
	if _, err := db.Exec(`CREATE INDEX idx_contact_captcha_challenges_expires ON contact_captcha_challenges(expires_at)`); err != nil {
		t.Fatalf("create legacy captcha index: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO contact_captcha_challenges VALUES ('legacy', 'answer', 1, 2, NULL)`); err != nil {
		t.Fatalf("insert legacy captcha row: %v", err)
	}
	if err := EnsureSchema(db); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='contact_captcha_challenges'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("legacy captcha table was not preserved")
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM contact_captcha_challenges WHERE token_hash='legacy'`).Scan(&count); err != nil {
		t.Fatalf("query preserved legacy captcha row: %v", err)
	}
	if count != 1 {
		t.Fatalf("legacy captcha table contains %d preserved rows, want 1", count)
	}
	if err := EnsureSchema(db); err != nil {
		t.Fatalf("second EnsureSchema: %v", err)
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

func TestEnsureSchemaAddsTokenScopeAndPromotesPrimaryTokens(t *testing.T) {
	store := openMemDB(t)
	if _, err := store.Exec(`CREATE TABLE owners (id TEXT PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`CREATE TABLE api_tokens (
		id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES owners(id), kind TEXT NOT NULL,
		name TEXT, token_hash TEXT NOT NULL UNIQUE, token_prefix TEXT NOT NULL,
		token_last4 TEXT NOT NULL, token_enc TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT 1,
		rotated_at INTEGER, expires_at INTEGER, last_used_at INTEGER, revoked_at INTEGER, revoked_reason TEXT
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`INSERT INTO owners(id) VALUES('scope-owner')`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`INSERT INTO api_tokens(id,owner_id,kind,token_hash,token_prefix,token_last4,token_enc) VALUES('scope-primary','scope-owner','primary','scope-hash','own_scope','last','enc')`); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(store); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	var scope string
	if err := store.QueryRow(`SELECT scope FROM api_tokens WHERE id='scope-primary'`).Scan(&scope); err != nil {
		t.Fatal(err)
	}
	if scope != "global" {
		t.Fatalf("migrated primary scope = %q, want global", scope)
	}
	if _, err := store.Exec(`INSERT INTO api_tokens(id,owner_id,kind,token_hash,token_prefix,token_last4,token_enc) VALUES('scope-linked','scope-owner','linked','scope-hash-2','own_scope2','last','enc')`); err != nil {
		t.Fatalf("linked token default scope: %v", err)
	}
	if err := store.QueryRow(`SELECT scope FROM api_tokens WHERE id='scope-linked'`).Scan(&scope); err != nil {
		t.Fatal(err)
	}
	if scope != "read-write" {
		t.Fatalf("default linked scope = %q, want read-write", scope)
	}
}

func TestEnsureSchemaPreservesLegacyIntegerTokenIDs(t *testing.T) {
	store := openMemDB(t)
	if _, err := store.Exec(`CREATE TABLE owners (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL DEFAULT 0, last_seen_at INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`CREATE TABLE api_tokens (id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id TEXT NOT NULL REFERENCES owners(id), kind TEXT NOT NULL, scope TEXT NOT NULL DEFAULT 'read-write', name TEXT, token_hash TEXT NOT NULL UNIQUE, token_prefix TEXT NOT NULL, token_last4 TEXT NOT NULL, token_enc TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT 1, rotated_at INTEGER, expires_at INTEGER, last_used_at INTEGER, revoked_at INTEGER, revoked_reason TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`INSERT INTO owners(id) VALUES('legacy-owner')`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`INSERT INTO api_tokens(owner_id,kind,scope,token_hash,token_prefix,token_last4,token_enc) VALUES('legacy-owner','primary','global','legacy-hash','own_prefix','last','enc')`); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(store); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	var id int64
	var publicID, owner, hash string
	if err := store.QueryRow(`SELECT id,public_id,owner_id,token_hash FROM api_tokens`).Scan(&id, &publicID, &owner, &hash); err != nil {
		t.Fatal(err)
	}
	parsed, err := uuid.Parse(publicID)
	if err != nil || parsed.Version() != 7 {
		t.Fatalf("public_id = %q, want UUIDv7: %v", publicID, err)
	}
	if id != 1 || owner != "legacy-owner" || hash != "legacy-hash" {
		t.Fatalf("legacy row changed: id=%d owner=%q hash=%q", id, owner, hash)
	}
	if store.APITokenIDColumn() != "public_id" {
		t.Fatalf("token id column = %q, want public_id", store.APITokenIDColumn())
	}
	if err := EnsureSchema(store); err != nil {
		t.Fatalf("second EnsureSchema: %v", err)
	}
	var after int64
	if err := store.QueryRow(`SELECT id FROM api_tokens WHERE public_id = ?`, publicID).Scan(&after); err != nil || after != id {
		t.Fatalf("legacy id after repeat migration = %d, err=%v", after, err)
	}
}

// EnsureSchema must be safe to call twice on the same database (idempotent).
func TestEnsureSchema_Idempotent(t *testing.T) {
	db := openMemDB(t)

	if err := EnsureSchema(db); err != nil {
		t.Fatalf("first EnsureSchema: %v", err)
	}
	if err := EnsureSchema(db); err != nil {
		t.Fatalf("second EnsureSchema (idempotency): %v", err)
	}
}

func TestEnsureSchema_AddsPreviousRateLimitWindow(t *testing.T) {
	db := openMemDB(t)
	if _, err := db.Exec(`CREATE TABLE rate_limits (
		key TEXT PRIMARY KEY,
		count INTEGER NOT NULL DEFAULT 1,
		window_start INTEGER NOT NULL DEFAULT 0,
		updated_at INTEGER NOT NULL DEFAULT 0
	)`); err != nil {
		t.Fatalf("create legacy rate_limits table: %v", err)
	}
	if err := EnsureSchema(db); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	var previousCount int
	if err := db.QueryRow(`SELECT prev_count FROM rate_limits WHERE key='missing'`).Scan(&previousCount); err == nil {
		t.Fatal("unexpected row in empty rate_limits table")
	}
	if _, err := db.Exec(`INSERT INTO rate_limits (key) VALUES ('test')`); err != nil {
		t.Fatalf("insert rate limit row: %v", err)
	}
	if err := db.QueryRow(`SELECT prev_count FROM rate_limits WHERE key='test'`).Scan(&previousCount); err != nil {
		t.Fatalf("read previous count: %v", err)
	}
	if previousCount != 0 {
		t.Fatalf("prev_count = %d, want 0", previousCount)
	}
}

func TestEnsureSchemaRenamesCanonicalSchedulerColumnsInPlace(t *testing.T) {
	store := openMemDB(t)
	if _, err := store.Exec(`CREATE TABLE scheduler_tasks(task_id TEXT PRIMARY KEY, task_name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, schedule TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`CREATE TABLE scheduler_history(id INTEGER PRIMARY KEY, task_id TEXT NOT NULL, ran_at INTEGER NOT NULL, status TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`INSERT INTO scheduler_tasks(task_id,task_name,schedule) VALUES('task-1','Legacy task','@every 1h'); INSERT INTO scheduler_history(task_id,ran_at,status) VALUES('task-1',123,'success')`); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(store); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	var name, schedule string
	if err := store.QueryRow(`SELECT name,schedule FROM scheduler_tasks WHERE id='task-1'`).Scan(&name, &schedule); err != nil {
		t.Fatal(err)
	}
	if name != "Legacy task" || schedule != "@every 1h" {
		t.Fatalf("renamed scheduler task = %q / %q", name, schedule)
	}
	var startedAt int64
	if err := store.QueryRow(`SELECT started_at FROM scheduler_history WHERE task_id='task-1'`).Scan(&startedAt); err != nil {
		t.Fatal(err)
	}
	if startedAt != 123 {
		t.Fatalf("renamed scheduler history timestamp = %d, want 123", startedAt)
	}
	for _, table := range []string{"scheduler_tasks", "scheduler_history"} {
		rows, err := store.QueryContext(context.Background(), `PRAGMA table_info(`+table+`)`)
		if err != nil {
			t.Fatal(err)
		}
		columns := make(map[string]bool)
		for rows.Next() {
			var cid, notNull, primaryKey int
			var columnName, kind string
			var defaultValue any
			if err := rows.Scan(&cid, &columnName, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
				_ = rows.Close()
				t.Fatal(err)
			}
			columns[columnName] = true
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		if columns["task_id"] && table == "scheduler_tasks" || columns["task_name"] || columns["ran_at"] {
			t.Fatalf("legacy column remains in %s: %v", table, columns)
		}
		if table == "scheduler_tasks" && (!columns["locked_by"] || !columns["locked_at"]) {
			t.Fatalf("scheduler lock columns missing after migration: %v", columns)
		}
	}
}

// All required indexes must be present.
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

func TestEnsureSchema_MigratesLegacyResourceTokensWithoutDiscardingRows(t *testing.T) {
	db := openMemDB(t)
	if _, err := db.Exec(`CREATE TABLE api_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    token_prefix TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    expires_at INTEGER,
    last_used_at INTEGER,
    revoked_at INTEGER,
    revoked_reason TEXT
)`); err != nil {
		t.Fatalf("create legacy token table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO api_tokens(token_hash, token_prefix, resource_type, resource_id) VALUES(?,?,?,?)`, "legacy-hash", "own_legacy", "lookup", "8.8.8.8"); err != nil {
		t.Fatalf("insert legacy token: %v", err)
	}
	if err := EnsureSchema(db); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	var got string
	var resourceType, resourceID string
	if err := db.QueryRow(`SELECT token_hash,resource_type,resource_id FROM api_tokens WHERE token_hash=?`, "legacy-hash").Scan(&got, &resourceType, &resourceID); err != nil {
		t.Fatalf("read preserved legacy token: %v", err)
	}
	if got != "legacy-hash" {
		t.Fatalf("preserved token hash = %q, want legacy-hash", got)
	}
	if resourceType != "lookup" || resourceID != "8.8.8.8" {
		t.Fatalf("preserved legacy resource = %q / %q, want lookup / 8.8.8.8", resourceType, resourceID)
	}
	if err := EnsureSchema(db); err != nil {
		t.Fatalf("second EnsureSchema: %v", err)
	}
}

// ---------------------------------------------------------------------------
// isAlreadyExistsError — case-insensitive matching
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// schemaUpdates — running them against an already-up-to-date schema must not error
// ---------------------------------------------------------------------------

func TestSchemaUpdates_IdempotentOnFreshDB(t *testing.T) {
	db := openMemDB(t)
	if err := EnsureSchema(db); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	for _, stmt := range schemaUpdates {
		if _, err := db.Exec(stmt); err != nil {
			if !isAlreadyExistsError(err) {
				preview := stmt
				if len(preview) > 60 {
					preview = preview[:60]
				}
				t.Errorf("schemaUpdate %q: unexpected error: %v",
					strings.TrimSpace(preview), err)
			}
		}
	}
}
