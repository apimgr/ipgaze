package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/apimgr/ipgaze/src/config"
)

// OpenForReset opens an existing SQLite database read-only, or opens and pings
// a remote database without applying schema changes or starting a mirror.
func OpenForReset(cfg *config.DatabaseConfig, dbDir string) (*Store, error) {
	return openForReset(cfg, dbDir, true)
}

// OpenWritableForReset opens an existing SQLite database for reset writes, or
// opens a remote database connection. It never creates files or applies schema.
func OpenWritableForReset(cfg *config.DatabaseConfig, dbDir string) (*Store, error) {
	return openForReset(cfg, dbDir, false)
}

func openForReset(cfg *config.DatabaseConfig, dbDir string, readOnly bool) (*Store, error) {
	if cfg == nil {
		return nil, errors.New("db: missing reset database configuration")
	}
	driver := cfg.NormalizedDriver()
	var store *Store
	if driver == "sqlite" {
		rawDSN, err := sqliteDataSourceName(cfg.URL, dbDir)
		if err != nil {
			return nil, err
		}
		path := sqliteFilePath(rawDSN)
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("db: inspect existing SQLite database: %w", err)
		}
		if !info.Mode().IsRegular() {
			return nil, errors.New("db: existing SQLite database is not a regular file")
		}
		query := url.Values{}
		mode := "rw"
		if readOnly {
			mode = "ro"
		}
		query.Set("mode", mode)
		dsn := (&url.URL{Scheme: "file", Path: filepath.ToSlash(path), RawQuery: query.Encode()}).String()
		handle, err := openSQLiteDB(dsn)
		if err != nil {
			return nil, fmt.Errorf("db: open existing SQLite database: %w", err)
		}
		store = &Store{
			readDB: handle, writeDB: handle, driver: "sqlite", path: path, readOnly: readOnly,
			usageLastToken: make(map[string]time.Time), usageLastOwner: make(map[string]time.Time),
			usageTokens: make(map[string]int64), usageOwners: make(map[string]int64),
		}
	} else {
		handle, err := openResetRemote(cfg, driver)
		if err != nil {
			return nil, err
		}
		store = newRemoteStore(handle, cfg.Pool, driver)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := store.PingContext(ctx); err != nil {
		return nil, errors.Join(fmt.Errorf("db: verify reset database connection: %w", err), store.Close())
	}
	return store, nil
}

func openResetRemote(cfg *config.DatabaseConfig, driver string) (*sql.DB, error) {
	if driver == "libsql" {
		if err := cfg.ValidateLibSQL(); err != nil {
			return nil, fmt.Errorf("db: invalid libsql config: %w", err)
		}
		if cfg.SSLCA != "" || cfg.SSLCert != "" || cfg.SSLKey != "" {
			return nil, errors.New("db.tls.ca/db.tls.cert/db.tls.key are unsupported by the active libsql driver")
		}
		if err := validateLibSQLURL(cfg.URL); err != nil {
			return nil, err
		}
		return OpenLibSQL(cfg.URL, cfg.Token)
	}
	if driver != "postgres" && driver != "mysql" && driver != "mssql" {
		return nil, fmt.Errorf("db: unsupported reset database driver %q", driver)
	}
	return openRemoteDatabase(cfg)
}

// HasApplicationStateTable reports whether the connected database already has
// the application's server_state table.
func HasApplicationStateTable(ctx context.Context, store *Store) (bool, error) {
	if store == nil {
		return false, errors.New("db: missing reset store")
	}
	driver := store.databaseDriver()
	table := DatabaseObjectName(driver, "server_state")
	var query string
	switch driver {
	case "sqlite", "libsql":
		query = `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`
	case "postgres":
		query = `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = ?`
	case "mysql":
		query = `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?`
	case "mssql":
		query = `SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = 'dbo' AND TABLE_NAME = ?`
	default:
		return false, fmt.Errorf("db: unsupported reset database driver %q", driver)
	}
	var count int
	if err := store.QueryRowContext(ctx, query, table).Scan(&count); err != nil {
		return false, fmt.Errorf("db: inspect application state table: %w", err)
	}
	return count > 0, nil
}

// HasApplicationTables reports whether the database contains any table owned
// by the application, including tables from an interrupted schema setup.
func HasApplicationTables(ctx context.Context, store *Store) (bool, error) {
	if store == nil {
		return false, errors.New("db: missing reset store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	driver := store.databaseDriver()
	for _, name := range applicationTableDropOrder {
		candidates := []string{name}
		if driver != "sqlite" {
			candidates = append(candidates, DatabaseObjectName(driver, name), "srv_"+name)
		}
		for _, table := range candidates {
			exists, err := resetTableExists(ctx, store, driver, table)
			if err != nil {
				return false, err
			}
			if exists {
				return true, nil
			}
		}
	}
	return false, nil
}

func resetTableExists(ctx context.Context, store *Store, driver, table string) (bool, error) {
	var query string
	switch driver {
	case "sqlite", "libsql":
		query = `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`
	case "postgres":
		query = `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = ?`
	case "mysql":
		query = `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?`
	case "mssql":
		query = `SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = 'dbo' AND TABLE_NAME = ?`
	default:
		return false, fmt.Errorf("db: unsupported reset database driver %q", driver)
	}
	var count int
	if err := store.QueryRowContext(ctx, query, table).Scan(&count); err != nil {
		return false, fmt.Errorf("db: inspect application table %s: %w", table, err)
	}
	return count > 0, nil
}
