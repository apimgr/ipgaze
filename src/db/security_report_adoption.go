package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

var legacySecurityReportColumns = []string{
	"tracking_id", "encrypted_body", "encryption", "severity", "affected_component",
	"credit_preference", "credit_name", "disclosed_year", "short_credit", "status",
	"maintainer_comment", "disclosure_date", "closed_at", "access_token_hash",
	"last_access_day", "created_at",
}

var allowedLegacySecurityReportColumns = func() map[string]bool {
	allowed := map[string]bool{
		"security_id_used": true, "credit_name_legacy": true, "security_id": true,
		"id_window": true, "component": true, "body_enc": true, "body_alg": true,
		"contact_enc": true, "researcher_language": true, "researcher_comment": true,
		"disclosure_date": true, "cve_requested": true, "cve_id": true, "token_hash": true,
		"token_last_used": true, "updated_at": true, "credit_pref": true,
	}
	for _, column := range legacySecurityReportColumns {
		allowed[column] = true
	}
	return allowed
}()

// AdoptLegacySecurityReports performs the project-owned, manual pre-start
// rebuild for the pre-template security_reports table. It never runs at startup.
func AdoptLegacySecurityReports(ctx context.Context, store *Store, decodeCredit func(string) (string, error)) error {
	if store == nil || store.readDB == nil || store.writeDB == nil {
		return errors.New("db: adoption requires an open database")
	}
	driver := strings.ToLower(store.driver)
	switch driver {
	case "sqlite", "libsql", "postgres", "mysql", "mssql":
	default:
		return fmt.Errorf("db: security report adoption is unsupported for driver %q", driver)
	}
	oldName, err := resolveLegacySecurityReportsTable(ctx, store)
	if err != nil {
		return err
	}
	columns, err := adoptionColumnsForTable(ctx, store, oldName)
	if err != nil {
		return err
	}
	if len(columns) == 0 {
		return errors.New("db: security_reports does not exist")
	}
	for column := range columns {
		if !allowedLegacySecurityReportColumns[column] {
			return fmt.Errorf("db: security_reports schema is ambiguous: unexpected column %q", column)
		}
	}
	for _, column := range legacySecurityReportColumns {
		if !columns[column] {
			return fmt.Errorf("db: security_reports schema is ambiguous: required legacy column %q is missing", column)
		}
	}
	if !columns["credit_name_legacy"] && !columns["credit_name"] {
		return errors.New("db: security_reports schema is ambiguous: legacy credit_name is missing")
	}
	if columns["id_window"] && !columns["credit_name_legacy"] {
		return errors.New("db: security_reports already appears adopted; refusing to repeat one-time adoption")
	}
	foreignKeys, err := adoptionIncomingForeignKeys(ctx, store)
	if err != nil {
		return err
	}
	tempName := DatabaseObjectName(driver, "security_reports_adoption")
	canonicalName := canonicalSecurityReportTable(driver)
	adoptedName := oldName + "_adopted"
	tempExists, err := adoptionTableExists(ctx, store, tempName)
	if err != nil {
		return fmt.Errorf("db: inspect prior adoption table: %w", err)
	}
	if tempExists {
		return errors.New("db: a previous adoption table exists; inspect it manually before retrying")
	}
	cleanup := false
	var stagedMySQLForeignKeys []adoptionForeignKey
	defer func() {
		if cleanup {
			for _, key := range stagedMySQLForeignKeys {
				_ = dropMySQLAdoptionForeignKey(context.Background(), store, key, temporaryAdoptionConstraintName(key))
			}
			_, _ = store.writeDB.ExecContext(context.Background(), `DROP TABLE IF EXISTS `+tempName)
		}
	}()
	create := adoptionCreateTable(driver, tempName)
	var oldCount int64
	if err := store.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+adoptionTableSQL(driver, oldName)).Scan(&oldCount); err != nil {
		return fmt.Errorf("db: count legacy reports: %w", err)
	}
	indexName := DatabaseObjectName(driver, "idx_security_reports_status")
	if driver == "mysql" {
		if _, err := store.writeDB.ExecContext(ctx, create); err != nil {
			return fmt.Errorf("db: create adoption table: %w", err)
		}
		cleanup = true
		if _, err := store.writeDB.ExecContext(ctx, `CREATE INDEX `+indexName+` ON `+tempName+`(status, created_at)`); err != nil {
			return fmt.Errorf("db: create adoption index: %w", err)
		}
		if err := store.Write(ctx, func(tx *sql.Tx) error {
			return adoptionCopyRows(ctx, store, tx, oldName, tempName, columns, decodeCredit)
		}); err != nil {
			return fmt.Errorf("db: copy legacy security reports: %w", err)
		}
		var newCount int64
		if err := store.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_reports_adoption`).Scan(&newCount); err != nil {
			return fmt.Errorf("db: count adopted reports: %w", err)
		}
		if oldCount != newCount {
			return fmt.Errorf("db: security report adoption row count mismatch: old=%d new=%d", oldCount, newCount)
		}
		if err := verifyAdoptionForeignKeys(ctx, store, foreignKeys, tempName); err != nil {
			return err
		}
		for _, key := range foreignKeys {
			if err := addMySQLAdoptionForeignKey(ctx, store, key, tempName, temporaryAdoptionConstraintName(key)); err != nil {
				return err
			}
			stagedMySQLForeignKeys = append(stagedMySQLForeignKeys, key)
		}
		if err := adoptionSwap(ctx, store, driver, oldName, tempName, canonicalName, adoptedName); err != nil {
			return fmt.Errorf("db: swap adopted security reports: %w", err)
		}
		cleanup = false
		if err := rewireMySQLAdoptionForeignKeys(ctx, store, foreignKeys, canonicalName); err != nil {
			return fmt.Errorf("db: restore adopted security report foreign keys: %w", err)
		}
	} else if err := adoptionTransaction(ctx, store, driver, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, create); err != nil {
			return fmt.Errorf("create adoption table: %w", err)
		}
		cleanup = true
		if err := adoptionCopyRows(ctx, store, tx, oldName, tempName, columns, decodeCredit); err != nil {
			return err
		}
		var newCount int64
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+tempName).Scan(&newCount); err != nil {
			return err
		}
		if oldCount != newCount {
			return fmt.Errorf("security report adoption row count mismatch: old=%d new=%d", oldCount, newCount)
		}
		if err := verifyAdoptionForeignKeysTx(ctx, tx, driver, foreignKeys, tempName); err != nil {
			return err
		}
		if err := dropAdoptionForeignKeys(ctx, tx, driver, foreignKeys); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DROP TABLE `+adoptionTableSQL(driver, oldName)); err != nil {
			return err
		}
		if driver == "mssql" {
			target := canonicalName[strings.LastIndex(canonicalName, ".")+1:]
			if _, err := tx.ExecContext(ctx, `EXEC sp_rename 'dbo.`+tempName+`', '`+strings.ReplaceAll(target, "'", "''")+`'`); err != nil {
				return err
			}
		} else if _, err := tx.ExecContext(ctx, `ALTER TABLE `+tempName+` RENAME TO `+adoptionTableSQL(driver, canonicalName)); err != nil {
			return err
		}
		if driver != "sqlite" && driver != "libsql" {
			if err := createAdoptionForeignKeys(ctx, tx, driver, foreignKeys, canonicalName); err != nil {
				return err
			}
		}
		indexStatement := `CREATE INDEX IF NOT EXISTS ` + indexName + ` ON ` + adoptionTableSQL(driver, canonicalName) + `(status, created_at)`
		if driver == "mssql" {
			target := quoteAdoptionTableIdentifier(driver, canonicalName)
			indexStatement = `IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'` + indexName + `' AND object_id = OBJECT_ID(N'` + strings.ReplaceAll(target, "'", "''") + `')) CREATE INDEX ` + indexName + ` ON ` + target + `(status, created_at)`
		}
		if _, err := tx.ExecContext(ctx, indexStatement); err != nil {
			return err
		}
		if driver == "sqlite" || driver == "libsql" {
			rows, err := tx.QueryContext(ctx, `PRAGMA foreign_key_check`)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			if rows.Next() {
				return errors.New("foreign key check found a violation after adoption")
			}
			if err := rows.Err(); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("db: transactional security report adoption: %w", err)
	}
	cleanup = false
	return nil
}

func adoptionTransaction(ctx context.Context, store *Store, driver string, run func(*sql.Tx) error) error {
	if driver != "sqlite" && driver != "libsql" {
		return store.Write(ctx, run)
	}
	conn, err := store.writeDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		return fmt.Errorf("disable foreign keys before adoption transaction: %w", err)
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		_, restoreErr := conn.ExecContext(context.Background(), `PRAGMA foreign_keys = ON`)
		return errors.Join(err, restoreErr)
	}
	if err := run(tx); err != nil {
		rollbackErr := tx.Rollback()
		_, restoreErr := conn.ExecContext(context.Background(), `PRAGMA foreign_keys = ON`)
		return errors.Join(err, rollbackErr, restoreErr)
	}
	if err := tx.Commit(); err != nil {
		_, restoreErr := conn.ExecContext(context.Background(), `PRAGMA foreign_keys = ON`)
		return errors.Join(err, restoreErr)
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err != nil {
		return fmt.Errorf("restore foreign keys after adoption transaction: %w", err)
	}
	return nil
}

func adoptionColumnsForTable(ctx context.Context, store *Store, table string) (map[string]bool, error) {
	var query string
	switch store.driver {
	case "sqlite", "libsql":
		query = `PRAGMA table_info(` + quoteAdoptionIdentifier(store.driver, table) + `)`
	case "postgres":
		query = `SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? ORDER BY ordinal_position`
	case "mysql":
		query = `SELECT column_name FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? ORDER BY ordinal_position`
	case "mssql":
		query = `SELECT c.name FROM sys.columns c JOIN sys.tables t ON t.object_id = c.object_id JOIN sys.schemas s ON s.schema_id = t.schema_id WHERE s.name = 'dbo' AND t.name = ? ORDER BY c.column_id`
	default:
		return nil, fmt.Errorf("db: unsupported adoption driver %q", store.driver)
	}
	var rows *sql.Rows
	var err error
	if store.driver == "sqlite" || store.driver == "libsql" {
		rows, err = store.QueryContext(ctx, query)
	} else {
		if separator := strings.LastIndex(table, "."); separator >= 0 {
			table = table[separator+1:]
		}
		rows, err = store.QueryContext(ctx, query, table)
	}
	if err != nil {
		return nil, fmt.Errorf("db: inspect %s: %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	columns := make(map[string]bool)
	for rows.Next() {
		var name string
		if store.driver == "sqlite" || store.driver == "libsql" {
			var ordinal, notNull, primaryKey int
			var dataType string
			var defaultValue any
			if err := rows.Scan(&ordinal, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				return nil, err
			}
		} else if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		columns[strings.ToLower(name)] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return columns, nil
}

func adoptionTableExists(ctx context.Context, store *Store, table string) (bool, error) {
	var query string
	switch store.driver {
	case "sqlite", "libsql":
		query = `SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?`
	case "postgres":
		query = `SELECT 1 FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = ?`
	case "mysql":
		query = `SELECT 1 FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?`
	case "mssql":
		query = `SELECT 1 FROM sys.tables WHERE schema_id = SCHEMA_ID('dbo') AND name = ?`
	default:
		return false, fmt.Errorf("unsupported adoption driver %q", store.driver)
	}
	var found int
	err := store.QueryRowContext(ctx, query, table).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

type adoptionForeignKey struct {
	table      string
	column     string
	constraint string
	onUpdate   string
	onDelete   string
}

func adoptionTableSQL(driver, table string) string {
	return preserveDatabaseObjectNamesMarker + quoteAdoptionTableIdentifier(driver, table)
}

func canonicalSecurityReportTable(driver string) string {
	name := DatabaseObjectName(driver, "security_reports")
	if driver == "mssql" {
		return "dbo." + name
	}
	return name
}

func quoteAdoptionTableIdentifier(driver, identifier string) string {
	parts := strings.Split(identifier, ".")
	for i, part := range parts {
		switch driver {
		case "mysql":
			parts[i] = "`" + strings.ReplaceAll(part, "`", "``") + "`"
		case "mssql":
			parts[i] = "[" + strings.ReplaceAll(part, "]", "]]") + "]"
		default:
			parts[i] = `"` + strings.ReplaceAll(part, `"`, `""`) + `"`
		}
	}
	return strings.Join(parts, ".")
}

func resolveLegacySecurityReportsTable(ctx context.Context, store *Store) (string, error) {
	var query string
	switch store.driver {
	case "sqlite", "libsql":
		query = `SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('security_reports', 'srv_security_reports')`
	case "postgres":
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_name IN ('security_reports', 'srv_security_reports')`
	case "mysql":
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name IN ('security_reports', 'srv_security_reports')`
	case "mssql":
		query = `SELECT s.name + '.' + t.name FROM sys.tables t JOIN sys.schemas s ON s.schema_id = t.schema_id WHERE s.name = 'dbo' AND t.name IN ('security_reports', 'srv_security_reports')`
	default:
		return "", fmt.Errorf("db: unsupported adoption driver %q", store.driver)
	}
	rows, err := store.QueryContext(ctx, query)
	if err != nil {
		return "", fmt.Errorf("db: locate security_reports: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return "", err
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if len(names) == 0 {
		return "", errors.New("db: security_reports does not exist")
	}
	if len(names) != 1 {
		return "", fmt.Errorf("db: both legacy and canonical security_reports tables exist; resolve manually")
	}
	return names[0], nil
}

func adoptionIncomingForeignKeys(ctx context.Context, store *Store) ([]adoptionForeignKey, error) {
	var query string
	switch store.driver {
	case "sqlite", "libsql":
		rows, err := store.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table'`)
		if err != nil {
			return nil, err
		}
		var tables []string
		for rows.Next() {
			var table string
			if err := rows.Scan(&table); err != nil {
				return nil, err
			}
			tables = append(tables, table)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
		var found []adoptionForeignKey
		for _, table := range tables {
			if strings.EqualFold(table, "security_reports") || strings.EqualFold(table, "srv_security_reports") {
				continue
			}
			foreignRows, err := store.QueryContext(ctx, `PRAGMA foreign_key_list(`+quoteAdoptionIdentifier(store.driver, table)+`)`)
			if err != nil {
				return nil, err
			}
			groups := make(map[int]int)
			for foreignRows.Next() {
				var id, seq int
				var parent, from, to, onUpdate, onDelete, match string
				if err := foreignRows.Scan(&id, &seq, &parent, &from, &to, &onUpdate, &onDelete, &match); err != nil {
					_ = foreignRows.Close()
					return nil, err
				}
				if strings.EqualFold(parent, "security_reports") || strings.EqualFold(parent, "srv_security_reports") {
					if to != "" && !strings.EqualFold(to, "tracking_id") {
						_ = foreignRows.Close()
						return nil, fmt.Errorf("db: incoming foreign key %s references unsupported security_reports column %q", table, to)
					}
					groups[id]++
					found = append(found, adoptionForeignKey{table: table, column: from})
				}
			}
			if err := foreignRows.Err(); err != nil {
				_ = foreignRows.Close()
				return nil, err
			}
			if err := foreignRows.Close(); err != nil {
				return nil, err
			}
			for _, columns := range groups {
				if columns > 1 {
					return nil, fmt.Errorf("db: incoming composite foreign key in table %q requires manual schema review", table)
				}
			}
		}
		return found, nil
	case "postgres":
		query = `SELECT tc.table_schema || '.' || tc.table_name, kcu.column_name, tc.constraint_name, rc.update_rule, rc.delete_rule FROM information_schema.table_constraints tc JOIN information_schema.key_column_usage kcu ON tc.constraint_catalog = kcu.constraint_catalog AND tc.constraint_schema = kcu.constraint_schema AND tc.constraint_name = kcu.constraint_name JOIN information_schema.constraint_column_usage ccu ON ccu.constraint_catalog = tc.constraint_catalog AND ccu.constraint_schema = tc.constraint_schema AND ccu.constraint_name = tc.constraint_name JOIN information_schema.referential_constraints rc ON rc.constraint_catalog = tc.constraint_catalog AND rc.constraint_schema = tc.constraint_schema AND rc.constraint_name = tc.constraint_name WHERE tc.constraint_type = 'FOREIGN KEY' AND tc.table_schema = current_schema() AND ccu.table_schema = current_schema() AND ccu.table_name IN ('security_reports', 'srv_security_reports') ORDER BY tc.constraint_name, kcu.ordinal_position`
	case "mysql":
		query = `SELECT kcu.TABLE_NAME, kcu.COLUMN_NAME, kcu.CONSTRAINT_NAME, rc.UPDATE_RULE, rc.DELETE_RULE FROM information_schema.KEY_COLUMN_USAGE kcu JOIN information_schema.REFERENTIAL_CONSTRAINTS rc ON rc.CONSTRAINT_SCHEMA = kcu.CONSTRAINT_SCHEMA AND rc.TABLE_NAME = kcu.TABLE_NAME AND rc.CONSTRAINT_NAME = kcu.CONSTRAINT_NAME WHERE kcu.TABLE_SCHEMA = DATABASE() AND kcu.REFERENCED_TABLE_SCHEMA = DATABASE() AND kcu.REFERENCED_TABLE_NAME IN ('security_reports', 'srv_security_reports') ORDER BY kcu.CONSTRAINT_NAME, kcu.ORDINAL_POSITION`
	case "mssql":
		query = `SELECT OBJECT_SCHEMA_NAME(fkc.parent_object_id) + '.' + OBJECT_NAME(fkc.parent_object_id), COL_NAME(fkc.parent_object_id, fkc.parent_column_id), fk.name, fk.update_referential_action_desc, fk.delete_referential_action_desc FROM sys.foreign_key_columns fkc JOIN sys.foreign_keys fk ON fk.object_id = fkc.constraint_object_id WHERE fkc.referenced_object_id IN (SELECT t.object_id FROM sys.tables t JOIN sys.schemas s ON s.schema_id = t.schema_id WHERE s.name = 'dbo' AND t.name IN ('security_reports', 'srv_security_reports')) ORDER BY fk.name, fkc.constraint_column_id`
	}
	rows, err := store.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("db: inspect incoming security report foreign keys: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var found []adoptionForeignKey
	for rows.Next() {
		var key adoptionForeignKey
		if err := rows.Scan(&key.table, &key.column, &key.constraint, &key.onUpdate, &key.onDelete); err != nil {
			return nil, err
		}
		found = append(found, key)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if store.driver != "sqlite" && store.driver != "libsql" {
		for i := 1; i < len(found); i++ {
			if found[i].constraint == found[i-1].constraint && strings.EqualFold(found[i].table, found[i-1].table) {
				return nil, fmt.Errorf("db: composite incoming foreign key %q requires manual schema review", found[i].constraint)
			}
		}
	}
	return found, nil
}

func adoptionCreateTable(driver, name string) string {
	if driver == "mssql" {
		return `CREATE TABLE ` + name + ` (tracking_id VARCHAR(32) NOT NULL PRIMARY KEY, id_window BIGINT NOT NULL, severity VARCHAR(16) NOT NULL, component VARCHAR(255) NOT NULL, status VARCHAR(16) NOT NULL DEFAULT 'received', body_enc VARBINARY(MAX) NOT NULL, body_alg VARCHAR(16) NOT NULL, contact_enc VARBINARY(MAX) NULL, researcher_language VARCHAR(255) NOT NULL DEFAULT 'en', credit_pref VARCHAR(8) NOT NULL DEFAULT 'no', credit_name VARCHAR(100) NULL, researcher_comment VARCHAR(MAX) NOT NULL DEFAULT '', disclosure_date DATE NULL, cve_requested BIT NOT NULL DEFAULT 0, cve_id VARCHAR(32) NULL, token_hash VARCHAR(64) NOT NULL, token_last_used DATE NULL, created_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(), updated_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(), closed_at DATETIME2 NULL)`
	}
	return `CREATE TABLE ` + name + ` (tracking_id VARCHAR(32) PRIMARY KEY, id_window BIGINT NOT NULL, severity VARCHAR(16) NOT NULL, component VARCHAR(255) NOT NULL, status VARCHAR(16) NOT NULL DEFAULT 'received', body_enc BLOB NOT NULL, body_alg VARCHAR(16) NOT NULL, contact_enc BLOB, researcher_language VARCHAR(255) NOT NULL DEFAULT 'en', credit_pref VARCHAR(8) NOT NULL DEFAULT 'no', credit_name VARCHAR(100), researcher_comment TEXT NOT NULL DEFAULT '', disclosure_date DATE, cve_requested BOOLEAN NOT NULL DEFAULT FALSE, cve_id VARCHAR(32), token_hash VARCHAR(64) NOT NULL, token_last_used DATE, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, closed_at TIMESTAMP)`
}

func dropAdoptionForeignKeys(ctx context.Context, tx *sql.Tx, driver string, keys []adoptionForeignKey) error {
	if driver == "sqlite" || driver == "libsql" || driver == "mysql" {
		return nil
	}
	for _, key := range keys {
		statement := `ALTER TABLE ` + quoteAdoptionTableIdentifier(driver, key.table) + ` DROP CONSTRAINT ` + quoteAdoptionIdentifier(driver, key.constraint)
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("drop incoming foreign key %s on %s: %w", key.constraint, key.table, err)
		}
	}
	return nil
}

func createAdoptionForeignKeys(ctx context.Context, tx *sql.Tx, driver string, keys []adoptionForeignKey, parent string) error {
	for _, key := range keys {
		statement, err := adoptionForeignKeyStatement(driver, key, parent, key.constraint)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("create incoming foreign key %s on %s: %w", key.constraint, key.table, err)
		}
	}
	return nil
}

func adoptionForeignKeyStatement(driver string, key adoptionForeignKey, parent, constraint string) (string, error) {
	update, err := adoptionForeignKeyAction(key.onUpdate)
	if err != nil {
		return "", err
	}
	remove, err := adoptionForeignKeyAction(key.onDelete)
	if err != nil {
		return "", err
	}
	statement := `ALTER TABLE ` + quoteAdoptionTableIdentifier(driver, key.table) + ` ADD CONSTRAINT ` + quoteAdoptionIdentifier(driver, constraint) + ` FOREIGN KEY (` + quoteAdoptionIdentifier(driver, key.column) + `) REFERENCES ` + quoteAdoptionTableIdentifier(driver, parent) + `(` + quoteAdoptionIdentifier(driver, "tracking_id") + `)`
	if update != "" {
		statement += ` ON UPDATE ` + update
	}
	if remove != "" {
		statement += ` ON DELETE ` + remove
	}
	return statement, nil
}

func adoptionForeignKeyAction(action string) (string, error) {
	if action == "" {
		return "", nil
	}
	action = strings.ToUpper(strings.ReplaceAll(action, "_", " "))
	switch action {
	case "NO ACTION", "RESTRICT", "CASCADE", "SET NULL", "SET DEFAULT":
		return action, nil
	default:
		return "", fmt.Errorf("db: unsupported incoming foreign key action %q", action)
	}
}

func temporaryAdoptionConstraintName(key adoptionForeignKey) string {
	digest := sha256.Sum256([]byte(key.table + "\x00" + key.constraint))
	return "ipgaze_adopt_" + hex.EncodeToString(digest[:16])
}

func dropMySQLAdoptionForeignKey(ctx context.Context, store *Store, key adoptionForeignKey, constraint string) error {
	statement := `ALTER TABLE ` + quoteAdoptionTableIdentifier("mysql", key.table) + ` DROP FOREIGN KEY ` + quoteAdoptionIdentifier("mysql", constraint)
	if _, err := store.writeDB.ExecContext(ctx, statement); err != nil {
		return fmt.Errorf("drop incoming foreign key %s on %s: %w", constraint, key.table, err)
	}
	return nil
}

func addMySQLAdoptionForeignKey(ctx context.Context, store *Store, key adoptionForeignKey, parent, constraint string) error {
	statement, err := adoptionForeignKeyStatement("mysql", key, parent, constraint)
	if err != nil {
		return err
	}
	if _, err := store.writeDB.ExecContext(ctx, statement); err != nil {
		return fmt.Errorf("create incoming foreign key %s on %s: %w", constraint, key.table, err)
	}
	return nil
}

func adoptionCopyRows(ctx context.Context, store *Store, tx *sql.Tx, oldName, tempName string, columns map[string]bool, decodeCredit func(string) (string, error)) error {
	projection := make([]string, 0, len(columns))
	for _, column := range legacySecurityReportColumns {
		if columns[column] {
			projection = append(projection, quoteAdoptionIdentifier(store.driver, column))
		}
	}
	for _, column := range []string{"security_id_used", "credit_name_legacy", "security_id", "id_window", "component", "body_enc", "body_alg", "contact_enc", "researcher_language", "researcher_comment", "cve_requested", "cve_id", "token_hash", "token_last_used", "updated_at", "credit_pref"} {
		if columns[column] {
			projection = append(projection, quoteAdoptionIdentifier(store.driver, column))
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+strings.Join(projection, ",")+` FROM `+adoptionTableSQL(store.driver, oldName))
	if err != nil {
		return err
	}
	names, err := rows.Columns()
	if err != nil {
		_ = rows.Close()
		return err
	}
	values := make([]any, len(names))
	ptrs := make([]any, len(names))
	for i := range values {
		ptrs[i] = &values[i]
	}
	insert := `INSERT INTO ` + tempName + ` (tracking_id,id_window,severity,component,status,body_enc,body_alg,contact_enc,researcher_language,credit_pref,credit_name,researcher_comment,disclosure_date,cve_requested,cve_id,token_hash,token_last_used,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			_ = rows.Close()
			return err
		}
		row := make(map[string]any, len(names))
		for i, name := range names {
			row[strings.ToLower(name)] = values[i]
		}
		createdAt, ok := legacyReportCreatedAtUnix(row["created_at"])
		if !ok {
			_ = rows.Close()
			return fmt.Errorf("tracking_id %v has an unparseable created_at", row["tracking_id"])
		}
		window := createdAt / 172800
		if createdAt < 0 && createdAt%172800 != 0 {
			window--
		}
		creditPref, validPreference := adoptionCreditPreference(row["credit_preference"])
		if !validPreference {
			_ = rows.Close()
			return fmt.Errorf("tracking_id %v has an unknown credit_preference", row["tracking_id"])
		}
		trackingID := stringValue(row["tracking_id"])
		if trackingID == "" {
			_ = rows.Close()
			return errors.New("legacy report has an empty tracking_id")
		}
		creditName := row["credit_name"]
		if columns["credit_name_legacy"] && (creditName == nil || stringValue(creditName) == "") {
			creditName = row["credit_name_legacy"]
		}
		if creditPref == "anon" || creditPref == "no" || stringValue(creditName) == "" {
			creditName = nil
		}
		if creditName != nil {
			creditValue := stringValue(creditName)
			if strings.HasPrefix(creditValue, "enc:v1:") {
				if decodeCredit == nil {
					_ = rows.Close()
					return fmt.Errorf("tracking_id %v has encrypted researcher credit but no decoder was supplied", row["tracking_id"])
				}
				decoded, err := decodeCredit(creditValue)
				if err != nil {
					_ = rows.Close()
					return fmt.Errorf("tracking_id %v researcher credit cannot be decrypted: %w", row["tracking_id"], err)
				}
				creditValue = decoded
			}
			if !utf8.ValidString(creditValue) {
				_ = rows.Close()
				return fmt.Errorf("tracking_id %v has a researcher credit that is not valid UTF-8", row["tracking_id"])
			}
			creditValue = strings.TrimSpace(creditValue)
			if creditValue == "" {
				creditName = nil
			} else if utf8.RuneCountInString(creditValue) > 100 {
				_ = rows.Close()
				return fmt.Errorf("tracking_id %v has a researcher credit exceeding the 100-character Unicode limit", row["tracking_id"])
			} else {
				creditName = creditValue
			}
		}
		disclosureDate, err := adoptionDate(row["disclosure_date"])
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("tracking_id %v disclosure_date: %w", row["tracking_id"], err)
		}
		lastUseValue := row["last_access_day"]
		if columns["token_last_used"] && row["token_last_used"] != nil {
			lastUseValue = row["token_last_used"]
		}
		lastUsed, err := adoptionDay(lastUseValue)
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("tracking_id %v last_access_day: %w", row["tracking_id"], err)
		}
		body := row["encrypted_body"]
		if (body == nil || len(byteValue(body)) == 0) && columns["body_enc"] && row["body_enc"] != nil {
			body = row["body_enc"]
		}
		alg := row["encryption"]
		if (alg == nil || stringValue(alg) == "") && columns["body_alg"] && row["body_alg"] != nil {
			alg = row["body_alg"]
		}
		if value := strings.ToLower(stringValue(alg)); value != "pgp" && value != "aes-256-gcm" {
			_ = rows.Close()
			return fmt.Errorf("tracking_id %v has an unsupported encryption algorithm", row["tracking_id"])
		} else {
			alg = value
		}
		if len(byteValue(body)) == 0 {
			_ = rows.Close()
			return fmt.Errorf("tracking_id %v has no encrypted report body", row["tracking_id"])
		}
		component := row["affected_component"]
		if (component == nil || stringValue(component) == "") && columns["component"] && row["component"] != nil {
			component = row["component"]
		}
		comment := row["maintainer_comment"]
		if (comment == nil || stringValue(comment) == "") && columns["researcher_comment"] && row["researcher_comment"] != nil {
			comment = row["researcher_comment"]
		}
		token := row["access_token_hash"]
		if (token == nil || stringValue(token) == "") && columns["token_hash"] && row["token_hash"] != nil {
			token = row["token_hash"]
		}
		if stringValue(token) == "" {
			_ = rows.Close()
			return fmt.Errorf("tracking_id %v has an empty access token hash", row["tracking_id"])
		}
		status, validStatus := adoptionStatus(row["status"])
		if !validStatus {
			_ = rows.Close()
			return fmt.Errorf("tracking_id %v has an unknown status", row["tracking_id"])
		}
		severity := strings.ToLower(stringValue(row["severity"]))
		switch severity {
		case "critical", "high", "medium", "low", "informational":
		default:
			_ = rows.Close()
			return fmt.Errorf("tracking_id %v has an unknown severity", row["tracking_id"])
		}
		updatedAt := createdAt
		if columns["updated_at"] && row["updated_at"] != nil {
			if value, ok := legacyReportCreatedAtUnix(row["updated_at"]); ok && value > 0 {
				updatedAt = value
			} else if value, ok := row["updated_at"].(time.Time); ok {
				updatedAt = value.UTC().Unix()
			} else if stringValue(row["updated_at"]) != "" && stringValue(row["updated_at"]) != "0" {
				_ = rows.Close()
				return fmt.Errorf("tracking_id %v has an unparseable updated_at", row["tracking_id"])
			}
		}
		createdTime := time.Unix(createdAt, 0).UTC()
		updatedTime := time.Unix(updatedAt, 0).UTC()
		var closedAt any
		if row["closed_at"] != nil {
			if timestamp, ok := legacyReportCreatedAtUnix(row["closed_at"]); ok {
				closedAt = time.Unix(timestamp, 0).UTC()
			} else if value, ok := row["closed_at"].(time.Time); ok {
				closedAt = value.UTC()
			} else {
				_ = rows.Close()
				return fmt.Errorf("tracking_id %v has an unparseable closed_at", row["tracking_id"])
			}
		}
		if (status == "disclosed" || status == "wont_fix") && closedAt == nil {
			_ = rows.Close()
			return fmt.Errorf("tracking_id %v has a closed status without closed_at", row["tracking_id"])
		}
		if _, err := tx.ExecContext(ctx, insert, row["tracking_id"], window, severity, component,
			status, body, alg, row["contact_enc"], defaultString(row["researcher_language"], "en"), creditPref, creditName,
			defaultString(comment, ""), disclosureDate, defaultBool(row["cve_requested"]), row["cve_id"], token, lastUsed, createdTime, updatedTime, closedAt); err != nil {
			_ = rows.Close()
			return err
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	return rows.Close()
}

func defaultBool(value any) bool {
	switch v := value.(type) {
	case bool:
		return v
	case int64:
		return v != 0
	case int:
		return v != 0
	case []byte:
		return string(v) == "1" || strings.EqualFold(string(v), "true")
	case string:
		return v == "1" || strings.EqualFold(v, "true")
	default:
		return false
	}
}

func stringValue(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case []byte:
		return string(v)
	default:
		return ""
	}
}

func byteValue(value any) []byte {
	switch v := value.(type) {
	case []byte:
		return v
	case string:
		return []byte(v)
	default:
		return nil
	}
}

func defaultString(value any, fallback string) string {
	if value == nil || stringValue(value) == "" {
		return fallback
	}
	return stringValue(value)
}

func adoptionCreditPreference(value any) (string, bool) {
	switch strings.ToLower(stringValue(value)) {
	case "real_name", "name":
		return "name", true
	case "handle":
		return "handle", true
	case "anonymous", "anon":
		return "anon", true
	case "no":
		return "no", true
	default:
		return "", false
	}
}

func adoptionStatus(value any) (string, bool) {
	switch strings.ToLower(stringValue(value)) {
	case "received":
		return "received", true
	case "triaged":
		return "triaged", true
	case "confirmed":
		return "confirmed", true
	case "patching":
		return "patching", true
	case "disclosed":
		return "disclosed", true
	case "won't fix", "wont_fix", "wont fix":
		return "wont_fix", true
	default:
		return "", false
	}
}

func adoptionDate(value any) (any, error) {
	if value == nil {
		return nil, nil
	}
	if date, ok := value.(time.Time); ok {
		return date.UTC().Format("2006-01-02"), nil
	}
	if seconds, ok := legacyReportCreatedAtUnix(value); ok {
		return time.Unix(seconds, 0).UTC().Format("2006-01-02"), nil
	}
	parsed, ok := parseLegacySecurityDate(stringValue(value))
	if !ok {
		return nil, errors.New("unparseable date")
	}
	return parsed.UTC().Format("2006-01-02"), nil
}

func adoptionDay(value any) (any, error) {
	if value == nil {
		return nil, nil
	}
	if date, ok := value.(time.Time); ok {
		return date.UTC().Format("2006-01-02"), nil
	}
	if seconds, ok := legacyReportCreatedAtUnix(value); ok {
		return time.Unix(seconds*86400, 0).UTC().Format("2006-01-02"), nil
	}
	return adoptionDate(value)
}

func parseLegacySecurityDate(value string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed, true
		}
	}
	return time.Time{}, false
}

func verifyAdoptionForeignKeys(ctx context.Context, store *Store, keys []adoptionForeignKey, newTable string) error {
	for _, key := range keys {
		table := quoteAdoptionIdentifier(store.driver, key.table)
		column := quoteAdoptionIdentifier(store.driver, key.column)
		query := `SELECT COUNT(*) FROM ` + table + ` c LEFT JOIN ` + newTable + ` p ON c.` + column + ` = p.tracking_id WHERE c.` + column + ` IS NOT NULL AND p.tracking_id IS NULL`
		var orphanCount int64
		if err := store.QueryRowContext(ctx, query).Scan(&orphanCount); err != nil {
			return fmt.Errorf("db: verify foreign key %s.%s: %w", key.table, key.column, err)
		}
		if orphanCount != 0 {
			return fmt.Errorf("db: foreign key %s.%s has %d orphaned reference(s)", key.table, key.column, orphanCount)
		}
	}
	return nil
}

func verifyAdoptionForeignKeysTx(ctx context.Context, tx *sql.Tx, driver string, keys []adoptionForeignKey, newTable string) error {
	for _, key := range keys {
		table := quoteAdoptionIdentifier(driver, key.table)
		column := quoteAdoptionIdentifier(driver, key.column)
		query := `SELECT COUNT(*) FROM ` + table + ` c LEFT JOIN ` + newTable + ` p ON c.` + column + ` = p.tracking_id WHERE c.` + column + ` IS NOT NULL AND p.tracking_id IS NULL`
		var orphanCount int64
		if err := tx.QueryRowContext(ctx, query).Scan(&orphanCount); err != nil {
			return fmt.Errorf("verify foreign key %s.%s: %w", key.table, key.column, err)
		}
		if orphanCount != 0 {
			return fmt.Errorf("foreign key %s.%s has %d orphaned reference(s)", key.table, key.column, orphanCount)
		}
	}
	return nil
}

func quoteAdoptionIdentifier(driver, identifier string) string {
	if driver == "mysql" {
		return "`" + strings.ReplaceAll(identifier, "`", "``") + "`"
	}
	identifier = strings.ReplaceAll(identifier, `"`, `""`)
	if driver == "mssql" {
		return "[" + strings.ReplaceAll(identifier, "]", "]]") + "]"
	}
	return `"` + identifier + `"`
}

func adoptionSwap(ctx context.Context, store *Store, driver, oldName, tempName, canonicalName, adoptedName string) error {
	if driver != "mysql" {
		return fmt.Errorf("db: atomic adoption swap is unavailable for driver %q", driver)
	}
	_, err := store.writeDB.ExecContext(ctx, `RENAME TABLE `+adoptionTableSQL(driver, oldName)+` TO `+adoptionTableSQL(driver, adoptedName)+`, `+tempName+` TO `+adoptionTableSQL(driver, canonicalName))
	return err
}

func rewireMySQLAdoptionForeignKeys(ctx context.Context, store *Store, foreignKeys []adoptionForeignKey, canonicalName string) error {
	for _, key := range foreignKeys {
		if err := dropMySQLAdoptionForeignKey(ctx, store, key, key.constraint); err != nil {
			return err
		}
		if err := addMySQLAdoptionForeignKey(ctx, store, key, canonicalName, key.constraint); err != nil {
			return err
		}
		if err := dropMySQLAdoptionForeignKey(ctx, store, key, temporaryAdoptionConstraintName(key)); err != nil {
			return err
		}
	}
	return nil
}
