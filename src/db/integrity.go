package db

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	mysqlDriver "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	mssqlDriver "github.com/microsoft/go-mssqldb"
	sqliteDriver "modernc.org/sqlite"
)

var createTableNamePattern = regexp.MustCompile(`(?is)^\s*CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)\s*\(`)
var addColumnNamePattern = regexp.MustCompile(`(?is)^\s*ALTER\s+TABLE\s+([a-z_][a-z0-9_]*)\s+ADD\s+COLUMN\s+([a-z_][a-z0-9_]*)\b`)

// DatabaseAnomalyError identifies a structured engine or integrity signal.
// Its public text excludes driver messages, which can contain connection data.
type DatabaseAnomalyError struct {
	driver string
	cause  error
}

func (e *DatabaseAnomalyError) Error() string {
	return "db: database integrity anomaly detected for " + e.driver
}

func (e *DatabaseAnomalyError) Unwrap() error { return e.cause }

// IsDatabaseAnomaly reports whether err wraps a classified database anomaly.
func IsDatabaseAnomaly(err error) bool {
	var anomaly *DatabaseAnomalyError
	return errors.As(err, &anomaly)
}

// SetAnomalyHandler attaches the server's immediate maintenance transition.
func (s *Store) SetAnomalyHandler(handler func(error)) {
	if s == nil {
		return
	}
	s.anomalyMu.Lock()
	s.anomalyHandler = handler
	s.anomalyMu.Unlock()
}

func (s *Store) reportDatabaseAnomaly(err error) error {
	anomaly := &DatabaseAnomalyError{driver: s.databaseDriver(), cause: err}
	s.anomaly.Store(true)
	s.anomalyMu.RLock()
	handler := s.anomalyHandler
	s.anomalyMu.RUnlock()
	if handler != nil {
		handler(anomaly)
	}
	return anomaly
}

// DatabaseAnomaly returns a safe error while a classified anomaly is latched.
func (s *Store) DatabaseAnomaly() error {
	if s == nil || !s.anomaly.Load() {
		return nil
	}
	return &DatabaseAnomalyError{driver: s.databaseDriver()}
}

func databaseEngineAnomaly(driver string, err error) bool {
	if err == nil {
		return false
	}
	switch driver {
	case "sqlite":
		var sqliteError *sqliteDriver.Error
		if errors.As(err, &sqliteError) {
			switch sqliteError.Code() & 0xff {
			case 10, 11, 26:
				return true
			}
		}
	case "postgres":
		var postgresError *pgconn.PgError
		if errors.As(err, &postgresError) && len(postgresError.Code) >= 2 {
			return postgresError.Code[:2] == "XX" || postgresError.Code[:2] == "58"
		}
	case "mysql":
		var mysqlError *mysqlDriver.MySQLError
		if errors.As(err, &mysqlError) {
			switch mysqlError.Number {
			case 1030, 1194, 1195:
				return true
			}
		}
	case "mssql":
		var sqlServerError mssqlDriver.Error
		if errors.As(err, &sqlServerError) {
			for _, item := range append(sqlServerError.All, sqlServerError) {
				switch item.Number {
				case 823, 824, 825:
					return true
				}
			}
		}
		var sqlServerErrorPointer *mssqlDriver.Error
		if errors.As(err, &sqlServerErrorPointer) && sqlServerErrorPointer != nil {
			for _, item := range append(sqlServerErrorPointer.All, *sqlServerErrorPointer) {
				switch item.Number {
				case 823, 824, 825:
					return true
				}
			}
		}
	}
	return false
}

// CheckIntegrityContext runs the active driver's integrity check and verifies
// that every table and column declared by the current schema exists.
func (s *Store) CheckIntegrityContext(ctx context.Context) error {
	if s == nil || s.readDB == nil {
		return errors.New("db: database is unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.checkSchema(ctx); err != nil {
		if ctx.Err() != nil || isConnectionError(err) {
			return err
		}
		return s.reportDatabaseAnomaly(err)
	}
	var err error
	switch s.databaseDriver() {
	case "sqlite", "libsql":
		err = s.checkSQLiteIntegrity(ctx)
	case "mysql":
		err = s.checkMySQLIntegrity(ctx)
	case "mssql":
		err = s.checkMSSQLIntegrity(ctx)
	case "postgres":
		s.anomaly.Store(false)
		return nil
	default:
		return fmt.Errorf("db: integrity check is unsupported for driver %q", s.databaseDriver())
	}
	if err != nil {
		if ctx.Err() != nil || isConnectionError(err) {
			return err
		}
		return s.reportDatabaseAnomaly(err)
	}
	s.anomaly.Store(false)
	return nil
}

func (s *Store) databaseDriver() string {
	if s == nil || s.driver == "" {
		return "sqlite"
	}
	return s.driver
}

func (s *Store) checkSQLiteIntegrity(ctx context.Context) (retErr error) {
	rows, err := s.readDB.QueryContext(ctx, `PRAGMA integrity_check`)
	if err != nil {
		return fmt.Errorf("integrity_check query failed: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, rows.Close()) }()
	found := false
	for rows.Next() {
		found = true
		var result string
		if err := rows.Scan(&result); err != nil {
			return fmt.Errorf("integrity_check result scan failed: %w", err)
		}
		if result != "ok" {
			return fmt.Errorf("integrity_check returned %q", result)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("integrity_check failed: %w", err)
	}
	if !found {
		return errors.New("integrity_check returned no result")
	}
	foreignRows, err := s.readDB.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return fmt.Errorf("foreign_key_check query failed: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, foreignRows.Close()) }()
	if foreignRows.Next() {
		return errors.New("foreign_key_check found a violation")
	}
	return foreignRows.Err()
}

func (s *Store) checkMySQLIntegrity(ctx context.Context) error {
	for _, table := range schemaTableNames() {
		name := DatabaseObjectName(s.databaseDriver(), table)
		rows, err := s.readDB.QueryContext(ctx, "CHECK TABLE `"+strings.ReplaceAll(name, "`", "``")+"`")
		if err != nil {
			return fmt.Errorf("CHECK TABLE %s failed: %w", name, err)
		}
		status := false
		for rows.Next() {
			var checkedTable, operation, kind, message string
			if err := rows.Scan(&checkedTable, &operation, &kind, &message); err != nil {
				_ = rows.Close()
				return fmt.Errorf("CHECK TABLE %s result scan failed: %w", name, err)
			}
			if strings.EqualFold(kind, "status") {
				status = true
				if !strings.EqualFold(message, "OK") {
					_ = rows.Close()
					return fmt.Errorf("CHECK TABLE %s returned %q", name, message)
				}
			}
		}
		rowsErr := rows.Err()
		closeErr := rows.Close()
		if err := errors.Join(rowsErr, closeErr); err != nil {
			return fmt.Errorf("CHECK TABLE %s failed: %w", name, err)
		}
		if !status {
			return fmt.Errorf("CHECK TABLE %s returned no status", name)
		}
	}
	return nil
}

func (s *Store) checkMSSQLIntegrity(ctx context.Context) (retErr error) {
	rows, err := s.readDB.QueryContext(ctx, "DBCC CHECKDB WITH TABLERESULTS, NO_INFOMSGS")
	if err != nil {
		return fmt.Errorf("DBCC CHECKDB failed: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, rows.Close()) }()
	for {
		columns, columnsErr := rows.Columns()
		if columnsErr != nil {
			return fmt.Errorf("DBCC CHECKDB columns failed: %w", columnsErr)
		}
		errorColumn := -1
		for index, column := range columns {
			if strings.EqualFold(column, "Error") {
				errorColumn = index
				break
			}
		}
		for rows.Next() {
			values := make([]any, len(columns))
			destinations := make([]any, len(columns))
			for index := range values {
				destinations[index] = &values[index]
			}
			if err := rows.Scan(destinations...); err != nil {
				return fmt.Errorf("DBCC CHECKDB result scan failed: %w", err)
			}
			if errorColumn >= 0 && values[errorColumn] != nil {
				return fmt.Errorf("DBCC CHECKDB reported a consistency error")
			}
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("DBCC CHECKDB failed: %w", err)
		}
		if !rows.NextResultSet() {
			break
		}
	}
	return nil
}

func (s *Store) checkSchema(ctx context.Context) error {
	for table, expectedColumns := range expectedSchemaColumns() {
		rows, err := s.Read(ctx).QueryContext(ctx, `PRAGMA table_info(`+quoteIdentifier(table)+`)`)
		if err != nil {
			return fmt.Errorf("inspect schema table %s: %w", table, err)
		}
		actual := make(map[string]bool)
		for rows.Next() {
			var ordinal, notNull, primary int
			var name, kind string
			var defaultValue any
			if err := rows.Scan(&ordinal, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
				_ = rows.Close()
				return fmt.Errorf("inspect schema table %s: %w", table, err)
			}
			actual[strings.ToLower(name)] = true
		}
		rowsErr := rows.Err()
		closeErr := rows.Close()
		if err := errors.Join(rowsErr, closeErr); err != nil {
			return fmt.Errorf("inspect schema table %s: %w", table, err)
		}
		if len(actual) == 0 {
			return fmt.Errorf("required schema table %s is missing", table)
		}
		for _, column := range expectedColumns {
			if !actual[strings.ToLower(column)] {
				return fmt.Errorf("required schema column %s.%s is missing", table, column)
			}
		}
	}
	return nil
}

func schemaTableNames() []string {
	names := make([]string, 0, len(expectedSchemaColumns()))
	for name := range expectedSchemaColumns() {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func expectedSchemaColumns() map[string][]string {
	columns := make(map[string]map[string]bool)
	for _, statement := range createStatements {
		match := createTableNamePattern.FindStringSubmatch(statement)
		if len(match) != 2 {
			continue
		}
		ddl := createTablePattern.FindStringSubmatch(statement)
		if len(ddl) != 3 {
			continue
		}
		name := strings.ToLower(match[1])
		if columns[name] == nil {
			columns[name] = make(map[string]bool)
		}
		body := strings.TrimSpace(ddl[2])
		for _, definition := range splitSQLTopLevel(body[1 : len(body)-1]) {
			fields := strings.Fields(definition)
			if len(fields) == 0 {
				continue
			}
			column := strings.ToLower(strings.Trim(fields[0], "`\"[]"))
			switch column {
			case "primary", "unique", "foreign", "check", "constraint":
				continue
			}
			columns[name][column] = true
		}
	}
	for _, statement := range schemaUpdates {
		match := addColumnNamePattern.FindStringSubmatch(statement)
		if len(match) != 3 || columns[strings.ToLower(match[1])] == nil {
			continue
		}
		columns[strings.ToLower(match[1])][strings.ToLower(match[2])] = true
	}
	result := make(map[string][]string, len(columns))
	for table, tableColumns := range columns {
		for column := range tableColumns {
			result[table] = append(result[table], column)
		}
		sort.Strings(result[table])
	}
	return result
}
