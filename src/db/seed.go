package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// SeedFromSQLite copies application tables from a verified SQLite backup into
// an already initialized database. It is used only when a remote restore target
// is empty; conflicts are left untouched so the system owner and imported
// app_secrets rows remain authoritative.
func (s *Store) SeedFromSQLite(ctx context.Context, backupPath string) error {
	if s == nil || backupPath == "" {
		return fmt.Errorf("db: seed requires a target and SQLite backup path")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	source, err := OpenSQLite(backupPath)
	if err != nil {
		return fmt.Errorf("open SQLite backup: %w", err)
	}
	defer func() { _ = source.Close() }()

	rows, err := source.readDB.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return fmt.Errorf("list SQLite backup tables: %w", err)
	}
	tables := make([]string, 0)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return err
		}
		if strings.EqualFold(name, "app_secrets") {
			continue
		}
		if _, ok := databaseObjectNames[strings.ToLower(name)]; ok {
			tables = append(tables, name)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	sort.Slice(tables, func(i, j int) bool {
		if tables[i] == "owners" {
			return true
		}
		if tables[j] == "owners" {
			return false
		}
		return tables[i] < tables[j]
	})

	if s.replica != nil {
		if err := s.replica.invalidate(); err != nil {
			return fmt.Errorf("invalidate local cache before seed: %w", err)
		}
	}
	if err := s.writeBulk(ctx, func(tx *sql.Tx) error {
		for _, table := range tables {
			columns, err := sqliteTableColumns(ctx, source.readDB, table)
			if err != nil {
				return fmt.Errorf("read SQLite backup columns for %s: %w", table, err)
			}
			if len(columns) == 0 {
				continue
			}
			quotedColumns := make([]string, len(columns))
			placeholders := make([]string, len(columns))
			for i, column := range columns {
				quotedColumns[i] = quoteIdentifier(column)
				placeholders[i] = "?"
			}
			if s.driver == "sqlite" {
				targetColumns, err := sqliteTxTableColumns(ctx, tx, table)
				if err != nil {
					return fmt.Errorf("read destination columns for %s: %w", table, err)
				}
				available := make(map[string]struct{}, len(targetColumns))
				for _, column := range targetColumns {
					available[strings.ToLower(column)] = struct{}{}
				}
				for _, column := range columns {
					if _, exists := available[strings.ToLower(column)]; !exists {
						return fmt.Errorf("validate destination columns for %s: column %s does not exist", table, column)
					}
				}
			} else {
				validation, err := tx.QueryContext(ctx, "SELECT "+strings.Join(quotedColumns, ",")+" FROM "+quoteIdentifier(table)+" WHERE 1=0")
				if err != nil {
					return fmt.Errorf("validate destination columns for %s: %w", table, err)
				}
				if validation.Next() {
					_ = validation.Close()
					return fmt.Errorf("validate destination columns for %s: empty query returned a row", table)
				}
				if err := validation.Err(); err != nil {
					_ = validation.Close()
					return fmt.Errorf("validate destination columns for %s: %w", table, err)
				}
				if err := validation.Close(); err != nil {
					return fmt.Errorf("close destination column validation for %s: %w", table, err)
				}
			}
			query := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s) ON CONFLICT DO NOTHING", quoteIdentifier(table), strings.Join(quotedColumns, ","), strings.Join(placeholders, ","))
			identityColumn := ""
			if s.driver == "mssql" {
				identityColumn, err = sqliteIdentityColumn(ctx, source.readDB, table)
				if err != nil {
					return fmt.Errorf("inspect SQLite backup identity for %s: %w", table, err)
				}
				if identityColumn != "" {
					var identityCount int
					targetName := DatabaseObjectName(s.driver, table)
					if err := s.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sys.identity_columns WHERE object_id=OBJECT_ID(?) AND name=?`, "dbo."+targetName, identityColumn).Scan(&identityCount); err != nil {
						return fmt.Errorf("inspect SQL Server identity for %s: %w", targetName, err)
					}
					if identityCount == 0 {
						identityColumn = ""
					}
				}
			}
			if err := seedSQLiteTable(ctx, tx, source.readDB, s.driver, table, quotedColumns, query, identityColumn); err != nil {
				return fmt.Errorf("seed database table %s: %w", table, err)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if s.replica != nil {
		s.replica.afterWrite()
	}
	return nil
}

func sqliteTxTableColumns(ctx context.Context, tx *sql.Tx, table string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `PRAGMA table_info(`+quoteIdentifier(table)+`)`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var columns []string
	for rows.Next() {
		var cid, notNull, primary int
		var name, kind string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
			return nil, err
		}
		columns = append(columns, name)
	}
	return columns, rows.Err()
}

func seedSQLiteTable(ctx context.Context, tx *sql.Tx, source *sql.DB, driver, table string, quotedColumns []string, query, identityColumn string) (retErr error) {
	identityInsert := driver == "mssql" && identityColumn != ""
	if identityInsert {
		targetName := DatabaseObjectName(driver, table)
		if _, err := tx.ExecContext(ctx, `SET IDENTITY_INSERT dbo.`+targetName+` ON`); err != nil {
			return err
		}
		defer func() {
			if _, err := tx.ExecContext(ctx, `SET IDENTITY_INSERT dbo.`+targetName+` OFF`); err != nil && retErr == nil {
				retErr = err
			}
		}()
	}
	for offset := 0; ; offset += 500 {
		backupRows, err := source.QueryContext(ctx, `SELECT `+strings.Join(quotedColumns, ",")+` FROM `+quoteIdentifier(table)+` LIMIT 500 OFFSET ?`, offset)
		if err != nil {
			return fmt.Errorf("read SQLite backup table: %w", err)
		}
		batch := make([][]any, 0, 500)
		for backupRows.Next() {
			values := make([]any, len(quotedColumns))
			pointers := make([]any, len(values))
			for i := range values {
				pointers[i] = &values[i]
			}
			if err := backupRows.Scan(pointers...); err != nil {
				return errors.Join(fmt.Errorf("scan SQLite backup table: %w", err), backupRows.Close())
			}
			for i, value := range values {
				if raw, ok := value.([]byte); ok {
					values[i] = append([]byte(nil), raw...)
				}
			}
			batch = append(batch, values)
		}
		if err := backupRows.Err(); err != nil {
			return errors.Join(fmt.Errorf("read SQLite backup table: %w", err), backupRows.Close())
		}
		if err := backupRows.Close(); err != nil {
			return fmt.Errorf("close SQLite backup table: %w", err)
		}
		if len(batch) == 0 {
			return nil
		}
		for _, values := range batch {
			if _, err := tx.ExecContext(ctx, query, values...); err != nil {
				return err
			}
		}
		if len(batch) < 500 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
	}
}

func sqliteIdentityColumn(ctx context.Context, conn *sql.DB, table string) (string, error) {
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info(`+quoteIdentifier(table)+`)`)
	if err != nil {
		return "", err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var ordinal, notNull, primary int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&ordinal, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
			return "", err
		}
		if primary == 1 && strings.EqualFold(strings.TrimSpace(kind), "INTEGER") {
			return name, nil
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	return "", nil
}

func sqliteTableColumns(ctx context.Context, conn *sql.DB, table string) ([]string, error) {
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info(`+quoteIdentifier(table)+`)`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var columns []string
	for rows.Next() {
		var cid, notNull, primary int
		var name, kind string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
			return nil, err
		}
		columns = append(columns, name)
	}
	return columns, rows.Err()
}

func quoteIdentifier(value string) string {
	return `"` + strings.ReplaceAll(value, `"`, `""`) + `"`
}
