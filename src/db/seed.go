package db

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"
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
		for offset := 0; ; offset += 500 {
			backupRows, err := source.readDB.QueryContext(ctx, `SELECT `+strings.Join(quotedColumns, ",")+` FROM `+quoteIdentifier(table)+` LIMIT 500 OFFSET ?`, offset)
			if err != nil {
				return fmt.Errorf("read SQLite backup table %s: %w", table, err)
			}
			batch := make([][]any, 0, 500)
			for backupRows.Next() {
				values := make([]any, len(columns))
				pointers := make([]any, len(columns))
				for i := range values {
					pointers[i] = &values[i]
				}
				if err := backupRows.Scan(pointers...); err != nil {
					_ = backupRows.Close()
					return fmt.Errorf("scan SQLite backup table %s: %w", table, err)
				}
				for i, value := range values {
					if raw, ok := value.([]byte); ok {
						values[i] = append([]byte(nil), raw...)
					}
				}
				batch = append(batch, values)
			}
			if err := backupRows.Err(); err != nil {
				_ = backupRows.Close()
				return fmt.Errorf("read SQLite backup table %s: %w", table, err)
			}
			if err := backupRows.Close(); err != nil {
				return fmt.Errorf("close SQLite backup table %s: %w", table, err)
			}
			if len(batch) == 0 {
				break
			}
			if err := s.writeBulk(ctx, func(tx *sql.Tx) (retErr error) {
				identityInsert := identityColumn != ""
				if identityInsert {
					if _, err := tx.ExecContext(ctx, `SET IDENTITY_INSERT dbo.`+DatabaseObjectName(s.driver, table)+` ON`); err != nil {
						return err
					}
					defer func() {
						if _, err := tx.ExecContext(ctx, `SET IDENTITY_INSERT dbo.`+DatabaseObjectName(s.driver, table)+` OFF`); retErr == nil {
							retErr = err
						}
					}()
				}
				for _, values := range batch {
					if _, err := tx.ExecContext(ctx, query, values...); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return fmt.Errorf("seed database table %s: %w", table, err)
			}
			if len(batch) == 500 {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(10 * time.Millisecond):
				}
			}
		}
	}
	if s.replica != nil {
		s.replica.afterWrite()
	}
	return nil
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
