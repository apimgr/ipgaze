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
	mysqlDriver "github.com/go-sql-driver/mysql"
)

func TestDatabaseCompatibilityManual(t *testing.T) {
	selectedDriver := strings.TrimSpace(os.Getenv("IPGAZE_DB_COMPAT_ONLY_DRIVER"))
	drivers := []struct {
		name       string
		urlEnv     string
		requireEnv string
	}{
		{name: "sqlite"},
		{name: "libsql", urlEnv: "IPGAZE_DB_COMPAT_LIBSQL_URL", requireEnv: "IPGAZE_DB_COMPAT_REQUIRE_LIBSQL"},
		{name: "postgres", urlEnv: "IPGAZE_DB_COMPAT_POSTGRES_URL", requireEnv: "IPGAZE_DB_COMPAT_REQUIRE_POSTGRES"},
		{name: "mysql", urlEnv: "IPGAZE_DB_COMPAT_MYSQL_URL", requireEnv: "IPGAZE_DB_COMPAT_REQUIRE_MYSQL"},
		{name: "mariadb", urlEnv: "IPGAZE_DB_COMPAT_MARIADB_URL", requireEnv: "IPGAZE_DB_COMPAT_REQUIRE_MARIADB"},
		{name: "mssql", urlEnv: "IPGAZE_DB_COMPAT_MSSQL_URL", requireEnv: "IPGAZE_DB_COMPAT_REQUIRE_MSSQL"},
	}
	selectedFound := selectedDriver == ""
	for _, driver := range drivers {
		if selectedDriver != "" && driver.name != "sqlite" && driver.name != selectedDriver {
			continue
		}
		if driver.name == selectedDriver {
			selectedFound = true
		}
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
	if !selectedFound {
		t.Fatalf("unsupported database compatibility driver %q", selectedDriver)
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
	var store *dbstore.Store
	var err error
	openDeadline := time.Now().Add(180 * time.Second)
	for {
		store, err = dbstore.NewDBWithEncryptionKey(cfg, root, key)
		if err == nil {
			break
		}
		if time.Now().After(openDeadline) {
			t.Fatalf("open disposable %s database: %s", driver, databaseCompatibilityError(err, connectionURL))
		}
		time.Sleep(time.Second)
	}
	t.Cleanup(func() {
		if store.Close() != nil {
			t.Errorf("close disposable %s database failed", driver)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var remoteDB *sql.DB
	if driver != "sqlite" {
		remoteDriver, connectionDSN, dsnErr := databaseCompatibilitySQLConfig(driver, connectionURL)
		if dsnErr != nil {
			t.Fatalf("build direct %s compatibility connection: %s", driver, databaseCompatibilityError(dsnErr, connectionURL))
		}
		remoteDB, err = sql.Open(remoteDriver, connectionDSN)
		if err != nil {
			t.Fatalf("open direct %s compatibility connection: %s", driver, databaseCompatibilityError(err, connectionURL))
		}
		t.Cleanup(func() {
			if err := remoteDB.Close(); err != nil {
				t.Errorf("close direct %s compatibility connection: %s", driver, databaseCompatibilityError(err, connectionURL))
			}
		})
		if err := remoteDB.PingContext(ctx); err != nil {
			t.Fatalf("ping direct %s compatibility connection: %s", driver, databaseCompatibilityError(err, connectionURL))
		}
	}

	assertColumnType := func(table, column, expected string) {
		t.Helper()
		actual, typeErr := databaseCompatibilityColumnType(ctx, store, driver, table, column)
		if typeErr != nil {
			t.Fatalf("inspect %s.%s type for %s: %s", table, column, driver, databaseCompatibilityError(typeErr, connectionURL))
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
		{253402207200, "9999-12-30T22:00:00Z"},
	}
	for _, value := range values {
		instant, parseErr := time.Parse(time.RFC3339, value.text)
		if parseErr != nil || instant.Unix() != value.epoch {
			t.Fatalf("invalid compatibility test fixture %q", value.text)
		}
		rateKey := fmt.Sprintf("date-compat-%s-%d", driver, value.epoch)
		secretName := fmt.Sprintf("date_compat_%s_%d", driver, value.epoch)
		stateKey := fmt.Sprintf("date-compat-%s-%d", driver, value.epoch)
		var insertedRateRows int64
		if err := databaseCompatibilityWrite(ctx, store, remoteDB, func(tx *sql.Tx) error {
			result, err := tx.ExecContext(ctx, `INSERT INTO rate_limits(key, count, prev_count, window_start, updated_at) VALUES(?, 1, 0, ?, ?)`, rateKey, value.epoch, value.epoch)
			if err != nil {
				return err
			}
			insertedRateRows, err = result.RowsAffected()
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO server_state(key, value, updated_at) VALUES(?, ?, ?)`, stateKey, "compat", databaseCompatibilityDateValue(driver, instant)); err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO app_secrets(name, value, updated_at) VALUES(?, ?, ?)`, secretName, "compat", value.text)
			return err
		}); err != nil {
			t.Fatalf("bind compatibility value for %s at %d: %s", driver, value.epoch, databaseCompatibilityError(err, connectionURL))
		}
		t.Cleanup(func() {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cleanupCancel()
			_ = databaseCompatibilityWrite(cleanupCtx, store, remoteDB, func(tx *sql.Tx) error {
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
		databaseTable := dbstore.DatabaseObjectName(driver, "rate_limits")
		var persistedRows int
		if err := databaseCompatibilityQueryRow(ctx, store, remoteDB, "SELECT COUNT(*) FROM rate_limits").Scan(&persistedRows); err != nil {
			t.Fatalf("count rows in %s rate limit table: %s", driver, databaseCompatibilityError(err, connectionURL))
		}
		if persistedRows == 0 {
			t.Fatalf("write to %s rate limit table was not persisted (insert affected %d rows, offline=%t)", driver, insertedRateRows, store.OfflineReadOnly())
		}
		if err := databaseCompatibilityQueryRow(ctx, store, remoteDB, `SELECT window_start, updated_at FROM rate_limits WHERE key = ?`, rateKey).Scan(&gotEpoch, &gotUpdated); err != nil {
			t.Fatalf("read epoch value %s from %s (%s rows in %s): %s", rateKey, driver, fmt.Sprint(persistedRows), databaseTable, databaseCompatibilityError(err, connectionURL))
		}
		if gotEpoch != value.epoch || gotUpdated != value.epoch {
			t.Fatalf("%s epoch round-trip = %d/%d, want %d", driver, gotEpoch, gotUpdated, value.epoch)
		}
		var gotDate, gotText any
		if err := databaseCompatibilityQueryRow(ctx, store, remoteDB, `SELECT updated_at FROM server_state WHERE key = ?`, stateKey).Scan(&gotDate); err != nil {
			t.Fatalf("read date/time value from %s: %s", driver, databaseCompatibilityError(err, connectionURL))
		}
		if err := databaseCompatibilityQueryRow(ctx, store, remoteDB, `SELECT updated_at FROM app_secrets WHERE name = ?`, secretName).Scan(&gotText); err != nil {
			t.Fatalf("read text timestamp from %s: %s", driver, databaseCompatibilityError(err, connectionURL))
		}
		for label, raw := range map[string]any{"driver date/time": gotDate, "app_secrets.updated_at": gotText} {
			parsed, parseErr := SecurityReportTimestamp(raw)
			if parseErr != nil || !parsed.Equal(instant.UTC()) || parsed.Unix() != value.epoch {
				t.Fatalf("%s parser round-trip for %s at %d failed", label, driver, value.epoch)
			}
		}
	}
}

func databaseCompatibilityError(err error, connectionURL string) string {
	message := err.Error()
	if connectionURL != "" {
		message = strings.ReplaceAll(message, connectionURL, "[redacted database URL]")
		if parsed, parseErr := url.Parse(connectionURL); parseErr == nil && parsed.User != nil {
			message = strings.ReplaceAll(message, parsed.User.String(), "[redacted credentials]")
			if password, ok := parsed.User.Password(); ok && password != "" {
				message = strings.ReplaceAll(message, password, "xxxxx")
			}
		}
	}
	return message
}

func databaseCompatibilityDateValue(driver string, instant time.Time) any {
	instant = instant.UTC()
	switch driver {
	case "postgres", "mysql", "mariadb":
		return instant.Format("2006-01-02 15:04:05.999999999")
	case "mssql":
		return instant.Format("2006-01-02T15:04:05.999999999")
	default:
		return instant.Format(time.RFC3339Nano)
	}
}

type databaseCompatibilityScanner interface {
	Scan(dest ...any) error
}

func databaseCompatibilitySQLConfig(driver, connectionURL string) (string, string, error) {
	switch driver {
	case "postgres":
		return "pgx+logged", connectionURL, nil
	case "mssql":
		return "sqlserver+logged", connectionURL, nil
	}
	parsed, err := url.Parse(connectionURL)
	if err != nil {
		return "", "", err
	}
	if driver != "mysql" && driver != "mariadb" {
		return driver + "+logged", connectionURL, nil
	}
	mysqlConfig := mysqlDriver.NewConfig()
	if parsed.User != nil {
		mysqlConfig.User = parsed.User.Username()
		mysqlConfig.Passwd, _ = parsed.User.Password()
	}
	port := parsed.Port()
	if port == "" {
		port = "3306"
	}
	mysqlConfig.Net = "tcp"
	mysqlConfig.Addr = net.JoinHostPort(parsed.Hostname(), port)
	mysqlConfig.DBName = strings.TrimPrefix(parsed.Path, "/")
	mysqlConfig.ParseTime = true
	for key, values := range parsed.Query() {
		if len(values) != 0 && !strings.EqualFold(key, "parseTime") {
			if mysqlConfig.Params == nil {
				mysqlConfig.Params = make(map[string]string)
			}
			mysqlConfig.Params[key] = values[len(values)-1]
		}
	}
	return "mysql+logged", mysqlConfig.FormatDSN(), nil
}

func databaseCompatibilityQueryRow(ctx context.Context, store *dbstore.Store, remoteDB *sql.DB, query string, args ...any) databaseCompatibilityScanner {
	if remoteDB != nil {
		return remoteDB.QueryRowContext(ctx, query, args...)
	}
	return store.QueryRowContext(ctx, query, args...)
}

func databaseCompatibilityWrite(ctx context.Context, store *dbstore.Store, remoteDB *sql.DB, write func(*sql.Tx) error) error {
	if remoteDB == nil {
		return store.Write(ctx, write)
	}
	tx, err := remoteDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := write(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func databaseCompatibilityTypes(driver string) (epoch, date, text string) {
	switch driver {
	case "sqlite", "libsql":
		return "INTEGER", "TIMESTAMP", "TEXT"
	case "postgres":
		return "bigint", "timestamp without time zone", "text"
	case "mysql", "mariadb":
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
	case "mysql", "mariadb":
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
	allowedContainerHost := strings.TrimSpace(os.Getenv("IPGAZE_DB_COMPAT_ALLOWED_HOST"))
	if strings.EqualFold(host, allowedContainerHost) {
		if ip := net.ParseIP(host); ip != nil && ip.IsPrivate() {
			return nil
		}
	}
	parts := strings.Split(strings.ToLower(host), "-")
	if len(parts) == 3 && parts[0] == "ipgaze" && parts[2] == strings.ToLower(driver) && len(parts[1]) == 8 {
		validRunID := true
		for _, digit := range parts[1] {
			if digit < '0' || digit > '9' {
				if digit < 'a' || digit > 'f' {
					validRunID = false
					break
				}
			}
		}
		if validRunID {
			return nil
		}
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%s endpoint must use localhost, a loopback IP, or its run-scoped compatibility container", driver)
	}
	return nil
}
