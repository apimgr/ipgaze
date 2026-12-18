package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/config"
)

// OpenExistingForAdoption opens the configured database without applying the
// startup schema, creating a local mirror, or creating a missing SQLite file.
func OpenExistingForAdoption(cfg *config.DatabaseConfig, dbDir string) (*Store, error) {
	if cfg == nil {
		return nil, fmt.Errorf("db: missing database configuration")
	}
	driver := cfg.NormalizedDriver()
	var store *Store
	var err error
	switch driver {
	case "sqlite":
		dsn, dsnErr := sqliteDataSourceName(cfg.URL, dbDir)
		if dsnErr != nil {
			return nil, dsnErr
		}
		if dsn == ":memory:" || containsMemorySQLiteDSN(dsn) {
			return nil, fmt.Errorf("db: legacy adoption requires an existing on-disk SQLite database")
		}
		info, statErr := os.Stat(sqliteFilePath(dsn))
		if statErr != nil {
			return nil, fmt.Errorf("db: adoption database must already exist: %w", statErr)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("db: adoption database path is not a regular file")
		}
		store, err = openSQLiteStore(dsn, cfg.Pool)
	case "libsql":
		if err = cfg.ValidateLibSQL(); err == nil {
			if cfg.SSLCA != "" || cfg.SSLCert != "" || cfg.SSLKey != "" {
				err = fmt.Errorf("db.ssl_ca/ssl_cert/ssl_key are unsupported by the active libsql driver")
			} else if err = validateLibSQLURL(cfg.URL); err == nil {
				var remote *sql.DB
				remote, err = OpenLibSQL(cfg.URL, cfg.Token)
				if err == nil {
					store = newRemoteStore(remote, cfg.Pool, driver)
				}
			}
		}
	case "postgres", "mysql", "mssql":
		var remote *sql.DB
		remote, err = openRemoteDatabase(cfg)
		if err == nil {
			store = newRemoteStore(remote, cfg.Pool, driver)
		}
	default:
		return nil, fmt.Errorf("db: unsupported adoption driver %q", driver)
	}
	if err != nil {
		return nil, fmt.Errorf("db: open existing %s database for adoption: %w", driver, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := store.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("db: ping existing database for adoption: %w", errors.Join(err, store.Close()))
	}
	return store, nil
}

func containsMemorySQLiteDSN(dsn string) bool {
	return strings.Contains(strings.ToLower(dsn), "mode=memory")
}
