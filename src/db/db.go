// Package db provides database initialization and connection management for ipgaze.
// Per AI.md PART 10: default driver is sqlite via modernc.org/sqlite (CGO_ENABLED=0 safe).
// Remote drivers are libSQL, PostgreSQL, MySQL/MariaDB, and MSSQL.
package db

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/config"
)

// applyPool configures a remote database/sql pool. SQLite pools are configured
// separately because every SQLite file has a one-connection writer and a
// query-only reader pool.
func applyPool(db *sql.DB, pool config.DatabasePoolConfig, sqliteConn bool) {
	defaults := config.DefaultDatabasePoolConfig()
	maxOpen := pool.MaxOpen
	if maxOpen <= 0 {
		maxOpen = defaults.MaxOpen
	}
	maxIdle := pool.MaxIdle
	if maxIdle <= 0 {
		maxIdle = defaults.MaxIdle
	}
	if maxIdle > maxOpen {
		maxIdle = maxOpen
	}
	if sqliteConn {
		maxOpen = 1
		maxIdle = 1
	}
	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxIdle)
	db.SetConnMaxLifetime(pool.ResolvedMaxLifetime())
	db.SetConnMaxIdleTime(pool.ResolvedMaxIdleTime())
}

// NewDB opens (or creates) the database described by cfg and returns a ready
// Store. SQLite receives separate reader and writer handles; remote engines use one
// remote handle behind the same store API. The schema is applied immediately.
//
// dbDir is the sqlite database directory as resolved by paths.Directories.DB
// (AI.md PART 4/PART 12: defaults to {data_dir}/db natively or
// /data/db/sqlite in Docker, but is independently relocatable via the
// DATABASE_DIR env var) — callers must pass dirs.DB, not the data directory.
func NewDB(cfg *config.DatabaseConfig, dbDir string) (*Store, error) {
	return newDB(cfg, dbDir, "")
}

// NewDBWithEncryptionKey opens the database and protects mirrored app_secrets
// rows with the server's configured at-rest encryption key.
func NewDBWithEncryptionKey(cfg *config.DatabaseConfig, dbDir, encryptionKey string) (*Store, error) {
	return newDB(cfg, dbDir, encryptionKey)
}

func newDB(cfg *config.DatabaseConfig, dbDir, encryptionKey string) (*Store, error) {
	driver := cfg.NormalizedDriver()

	var dsn string
	var store *Store
	var err error
	switch driver {
	case "sqlite":
		dsn, err = sqliteDataSourceName(cfg.URL, dbDir)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(sqliteFilePath(dsn)), 0o700); err != nil {
			return nil, fmt.Errorf("db: create SQLite directory: %w", err)
		}
		store, err = openSQLiteStore(dsn, cfg.Pool)
	case "libsql":
		if verr := cfg.ValidateLibSQL(); verr != nil {
			return nil, fmt.Errorf("db: invalid libsql config: %w", verr)
		}
		if cfg.SSLCA != "" || cfg.SSLCert != "" || cfg.SSLKey != "" {
			return nil, fmt.Errorf("db.ssl_ca/ssl_cert/ssl_key are unsupported by the active libsql driver")
		}
		dsn = cfg.URL
		if err := validateLibSQLURL(dsn); err != nil {
			return nil, err
		}
		var handle *sql.DB
		handle, err = OpenLibSQL(dsn, cfg.Token)
		if err == nil {
			store = newRemoteStore(handle, cfg.Pool, driver)
		}
	case "postgres", "mysql", "mssql":
		var handle *sql.DB
		handle, err = openRemoteDatabase(cfg)
		if err == nil {
			store = newRemoteStore(handle, cfg.Pool, driver)
		}
	default:
		if cfg.URL != "" {
			return nil, fmt.Errorf("db.url has an unsupported scheme; use the URL form")
		}
		return nil, fmt.Errorf("db: unsupported driver %q", driver)
	}
	if err != nil {
		if driver != "sqlite" {
			return nil, fmt.Errorf("db: open %s connection failed (connection credentials are omitted)", driver)
		}
		return nil, fmt.Errorf("db: open %s: %w", driver, err)
	}
	if driver != "sqlite" {
		key, decodeErr := base64.StdEncoding.DecodeString(encryptionKey)
		if decodeErr != nil || len(key) != 32 {
			return nil, errors.Join(fmt.Errorf("db: remote database mirror requires a valid encryption key"), store.Close())
		}
		setMirrorSecretKey(key)
		replica, replicaErr := newDatabaseReplica(store, cfg.Cache, dbDir, cfg.Pool, key)
		if replicaErr != nil {
			return nil, errors.Join(fmt.Errorf("db: initialize local database cache: %w", replicaErr), store.Close())
		}
		store.replica = replica
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := store.PingContext(ctx); err != nil {
		if usingMirror, mirrorErr := startFreshMirrorFallback(store, err); mirrorErr != nil {
			return nil, errors.Join(fmt.Errorf("db: verify offline database mirror integrity: %w", mirrorErr), store.Close())
		} else if usingMirror {
			return store, nil
		}
		if driver != "sqlite" {
			return nil, errors.Join(fmt.Errorf("db: ping %s connection failed (connection credentials are omitted)", driver), store.Close())
		}
		return nil, errors.Join(fmt.Errorf("db: ping %s: %w", driver, err), store.Close())
	}

	schemaCtx, schemaCancel := context.WithTimeout(context.Background(), migrationTimeout)
	defer schemaCancel()
	if err := EnsureSchemaContext(schemaCtx, store); err != nil {
		return nil, errors.Join(fmt.Errorf("db: apply schema: %w", err), store.Close())
	}
	if err := store.CheckIntegrityContext(schemaCtx); err != nil {
		if usingMirror, mirrorErr := startFreshMirrorFallback(store, err); mirrorErr != nil {
			err = errors.Join(err, fmt.Errorf("verify offline database mirror integrity: %w", mirrorErr))
		} else if usingMirror {
			return store, nil
		}
		return nil, errors.Join(fmt.Errorf("db: verify database integrity: %w", err), store.Close())
	}
	if store.replica != nil {
		if syncErr := store.replica.sync(schemaCtx); syncErr != nil {
			slog.Warn("database cache initial sync failed; remote database remains authoritative", "error", syncErr)
		}
		store.replica.start()
	}

	return store, nil
}

func startFreshMirrorFallback(store *Store, cause error) (bool, error) {
	if store == nil || store.replica == nil || !store.replica.hasFreshSnapshot() {
		return false, nil
	}
	integrityCtx, cancel := context.WithTimeout(context.Background(), migrationTimeout)
	err := verifyDatabaseIntegrity(integrityCtx, store.replica.cache.readDB)
	cancel()
	if err != nil {
		return false, err
	}
	store.replica.setOffline(true, cause)
	store.replica.start()
	return true, nil
}

func verifyDatabaseIntegrity(ctx context.Context, handle *sql.DB) error {
	if handle == nil {
		return errors.New("database read handle is unavailable")
	}
	var result string
	if err := handle.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&result); err != nil {
		return fmt.Errorf("integrity_check query failed: %w", err)
	}
	if result != "ok" {
		return fmt.Errorf("integrity_check returned %q", result)
	}
	return nil
}

func sqliteDataSourceName(raw, dbDir string) (string, error) {
	if raw == "" {
		return filepath.Join(dbDir, "server.db"), nil
	}
	if strings.Contains(raw, ";") || (strings.Contains(raw, "=") && !strings.HasPrefix(strings.ToLower(raw), "file:")) {
		return "", fmt.Errorf("db.url is invalid; use the URL form")
	}
	path := raw
	if strings.HasPrefix(strings.ToLower(raw), "file:") {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Scheme != "file" || (parsed.Host != "" && parsed.Host != "localhost") {
			return "", fmt.Errorf("db.url is invalid; use the URL form")
		}
		path = parsed.Path
		if path == "" {
			path = parsed.Opaque
		}
		if path == "" {
			return "", fmt.Errorf("db.url is invalid; use the URL form")
		}
		if !filepath.IsAbs(path) {
			path = filepath.Join(dbDir, path)
		}
	} else if strings.Contains(raw, "://") {
		return "", fmt.Errorf("db.url is invalid; use the URL form")
	} else if !filepath.IsAbs(path) {
		path = filepath.Join(dbDir, path)
	}
	if strings.HasPrefix(strings.ToLower(raw), "file:") {
		if parsed, err := url.Parse(raw); err == nil && parsed.RawQuery != "" {
			path = "file:" + filepath.ToSlash(path) + "?" + parsed.RawQuery
		}
	}
	return resolveSQLiteFileDSN(path)
}

// ResolveSQLiteDatabaseFile returns the real on-disk path for a configured
// SQLite database. Non-SQLite drivers have no local database file.
func ResolveSQLiteDatabaseFile(cfg *config.DatabaseConfig, dbDir string) (string, error) {
	if cfg == nil || cfg.NormalizedDriver() != "sqlite" {
		return "", nil
	}
	dsn, err := sqliteDataSourceName(cfg.URL, dbDir)
	if err != nil {
		return "", err
	}
	return sqliteFilePath(dsn), nil
}

// ResolveSQLiteCacheFile returns the real on-disk path for a configured
// SQLite mirror. Relative paths are rooted at dbDir and empty paths use
// cache.db there.
func ResolveSQLiteCacheFile(cfg *config.DatabaseCacheConfig, dbDir string) (string, error) {
	if cfg == nil {
		return "", nil
	}
	path := strings.TrimSpace(cfg.Path)
	if path == "" || path == "{data_dir}/db/cache.db" {
		path = filepath.Join(dbDir, "cache.db")
	} else if !filepath.IsAbs(path) {
		path = filepath.Join(dbDir, path)
	}
	resolved, err := resolveSQLiteFileDSN(path)
	if err != nil {
		return "", err
	}
	return sqliteFilePath(resolved), nil
}

func sqliteFilePath(dsn string) string {
	if strings.HasPrefix(dsn, "file:") {
		parsed, err := url.Parse(dsn)
		if err == nil {
			if parsed.Path != "" {
				return parsed.Path
			}
			return parsed.Opaque
		}
	}
	return dsn
}

func validateLibSQLURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" {
		return fmt.Errorf("db.url is invalid; use the URL form")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "libsql", "https":
		return nil
	case "http":
		if privateLibSQLHost(parsed.Hostname()) {
			return nil
		}
		return fmt.Errorf("db.url must use TLS; use https:// or libsql://")
	default:
		return fmt.Errorf("db.url has an unsupported scheme; use the URL form")
	}
}

func privateLibSQLHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return isPrivateOrLoopback(ip)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addresses) == 0 {
		return false
	}
	for _, address := range addresses {
		if !isPrivateOrLoopback(address.IP) {
			return false
		}
	}
	return true
}

func isPrivateOrLoopback(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate()
}
