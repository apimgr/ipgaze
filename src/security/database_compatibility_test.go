//go:build database_compatibility

package security

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	dbstore "github.com/apimgr/ipgaze/src/db"
)

func TestDatabaseCompatibilityManual(t *testing.T) {
	drivers := []struct {
		name       string
		urlEnv     string
		requireEnv string
	}{
		{name: "sqlite"},
		{name: "libsql", urlEnv: "IPGAZE_DB_COMPAT_LIBSQL_URL", requireEnv: "IPGAZE_DB_COMPAT_REQUIRE_LIBSQL"},
		{name: "postgres", urlEnv: "IPGAZE_DB_COMPAT_POSTGRES_URL", requireEnv: "IPGAZE_DB_COMPAT_REQUIRE_POSTGRES"},
		{name: "mysql", urlEnv: "IPGAZE_DB_COMPAT_MYSQL_URL", requireEnv: "IPGAZE_DB_COMPAT_REQUIRE_MYSQL"},
		{name: "mssql", urlEnv: "IPGAZE_DB_COMPAT_MSSQL_URL", requireEnv: "IPGAZE_DB_COMPAT_REQUIRE_MSSQL"},
	}
	for _, driver := range drivers {
		t.Run(driver.name, func(t *testing.T) {
			connectionURL := ""
			if driver.urlEnv != "" {
				connectionURL = strings.TrimSpace(os.Getenv(driver.urlEnv))
				if connectionURL == "" {
					if os.Getenv(driver.requireEnv) != "" {
						t.Fatalf("required %s endpoint is unavailable", driver.name)
					}
					t.Skipf("SKIP: %s endpoint is unavailable", driver.name)
				}
				if err := requireLocalDatabaseURL(driver.name, connectionURL); err != nil {
					t.Fatalf("%s endpoint is not a disposable local database: %v", driver.name, err)
				}
			}
			checkDatabaseCompatibility(t, driver.name, connectionURL)
		})
	}
}

func checkDatabaseCompatibility(t *testing.T, driver, connectionURL string) {
	t.Helper()
	root := t.TempDir()
	cfg := &config.DatabaseConfig{
		Driver: driver, URL: connectionURL,
		Pool: config.DefaultDatabasePoolConfig(), Cache: config.DefaultDatabaseCacheConfig(),
	}
	cfg.Cache.Path = filepath.Join(root, "cache.db")
	key := "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="
	store, err := dbstore.NewDBWithEncryptionKey(cfg, root, key)
	if err != nil {
		t.Fatalf("open disposable %s database (connection details redacted)", driver)
	}
	t.Cleanup(func() {
		if store.Close() != nil {
			t.Errorf("close disposable %s database failed", driver)
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	assertColumnType := func(table, column, expected string) {
		t.Helper()
		actual, typeErr := databaseCompatibilityColumnType(ctx, store, driver, table, column)
		if typeErr != nil {
			t.Fatalf("inspect %s.%s type for %s (connection details redacted)", table, column, driver)
		}
		if !strings.EqualFold(actual, expected) {
			t.Fatalf("%s.%s type = %q, want %q", table, column, actual, expected)
		}
	}

	epochType, dateType, textType := databaseCompatibilityTypes(driver)
	assertColumnType("rate_limits", "window_start", epochType)
	assertColumnType("server_state", "updated_at", dateType)
	assertColumnType("app_secrets", "updated_at", textType)

	values := []struct {
		epoch int64
		text  string
	}{
		{2147483647, "2038-01-19T03:14:07Z"},
		{2147483648, "2038-01-19T03:14:08Z"},
		{2208988800, "2040-01-01T00:00:00Z"},
		{253402300799, "9999-12-31T23:59:59Z"},
	}
	for _, value := range values {
		instant, parseErr := time.Parse(time.RFC3339, value.text)
		if parseErr != nil || instant.Unix() != value.epoch {
			t.Fatalf("invalid compatibility test fixture %q", value.text)
		}
		rateKey := fmt.Sprintf("date-compat-%s-%d", driver, value.epoch)
		secretName := fmt.Sprintf("date_compat_%s_%d", driver, value.epoch)
		stateKey := fmt.Sprintf("date-compat-%s-%d", driver, value.epoch)
		if err := store.Write(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `INSERT INTO rate_limits(key, count, prev_count, window_start, updated_at) VALUES(?, 1, 0, ?, ?)`, rateKey, value.epoch, value.epoch); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO server_state(key, value, updated_at) VALUES(?, ?, ?)`, stateKey, "compat", instant); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name, value, updated_at) VALUES(?, ?, ?)`, secretName, "compat", value.text)
			return err
		}); err != nil {
			t.Fatalf("bind compatibility value for %s at %d (connection details redacted)", driver, value.epoch)
		}
		t.Cleanup(func() {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cleanupCancel()
			_ = store.Write(cleanupCtx, func(tx *sql.Tx) error {
				for _, deletion := range []struct{ query, key string }{
					{`DELETE FROM rate_limits WHERE key = ?`, rateKey},
					{`DELETE FROM server_state WHERE key = ?`, stateKey},
					{`DELETE FROM app_secrets WHERE name = ?`, secretName},
				} {
					if _, err := tx.ExecContext(cleanupCtx, deletion.query, deletion.key); err != nil {
						return err
					}
				}
				return nil
			})
		})

		var gotEpoch, gotUpdated int64
		if err := store.QueryRowContext(ctx, `SELECT window_start, updated_at FROM rate_limits WHERE key = ?`, rateKey).Scan(&gotEpoch, &gotUpdated); err != nil {
			t.Fatalf("read epoch value from %s (connection details redacted)", driver)
		}
		if gotEpoch != value.epoch || gotUpdated != value.epoch {
			t.Fatalf("%s epoch round-trip = %d/%d, want %d", driver, gotEpoch, gotUpdated, value.epoch)
		}
		var gotDate, gotText any
		if err := store.QueryRowContext(ctx, `SELECT updated_at FROM server_state WHERE key = ?`, stateKey).Scan(&gotDate); err != nil {
			t.Fatalf("read date/time value from %s (connection details redacted)", driver)
		}
		if err := store.QueryRowContext(ctx, `SELECT updated_at FROM app_secrets WHERE name = ?`, secretName).Scan(&gotText); err != nil {
			t.Fatalf("read text timestamp from %s (connection details redacted)", driver)
		}
		for label, raw := range map[string]any{"driver date/time": gotDate, "app_secrets.updated_at": gotText} {
			parsed, parseErr := SecurityReportTimestamp(raw)
			if parseErr != nil || !parsed.Equal(instant.UTC()) || parsed.Unix() != value.epoch {
				t.Fatalf("%s parser round-trip for %s at %d failed", label, driver, value.epoch)
			}
		}
	}
}

func databaseCompatibilityTypes(driver string) (epoch, date, text string) {
	switch driver {
	case "sqlite", "libsql":
		return "INTEGER", "TIMESTAMP", "TEXT"
	case "postgres":
		return "bigint", "timestamp without time zone", "text"
	case "mysql":
		return "bigint", "datetime", "text"
	case "mssql":
		return "bigint", "datetime2", "nvarchar"
	default:
		return "", "", ""
	}
}

func databaseCompatibilityColumnType(ctx context.Context, store *dbstore.Store, driver, table, column string) (string, error) {
	objectName := dbstore.DatabaseObjectName(driver, table)
	switch driver {
	case "sqlite", "libsql":
		rows, err := store.QueryContext(ctx, "PRAGMA table_info("+objectName+")")
		if err != nil {
			return "", err
		}
		defer rows.Close()
		for rows.Next() {
			var index, notNull, primaryKey int
			var name, dataType string
			var defaultValue any
			if err := rows.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				return "", err
			}
			if strings.EqualFold(name, column) {
				return dataType, nil
			}
		}
		return "", rows.Err()
	case "postgres":
		var dataType string
		err := store.QueryRowContext(ctx, `SELECT data_type FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?`, objectName, column).Scan(&dataType)
		return dataType, err
	case "mysql":
		var dataType string
		err := store.QueryRowContext(ctx, `SELECT data_type FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?`, objectName, column).Scan(&dataType)
		return dataType, err
	case "mssql":
		var dataType string
		err := store.QueryRowContext(ctx, `SELECT data_type FROM information_schema.columns WHERE table_schema = 'dbo' AND table_name = ? AND column_name = ?`, objectName, column).Scan(&dataType)
		return dataType, err
	default:
		return "", fmt.Errorf("unsupported compatibility driver")
	}
}

func requireLocalDatabaseURL(driver, raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" {
		return fmt.Errorf("%s endpoint URL must name a local host", driver)
	}
	host := parsed.Hostname()
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%s endpoint must use localhost or a loopback IP", driver)
	}
	return nil
}
