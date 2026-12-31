// Package db query logging — implements debug.log_queries per
// AI.md PART 6. Wraps SQLite and every remote database driver so each query/exec
// logs its SQL text, duration, and error via slog.Debug, gated by
// queryLogEnabled (set once at startup from --debug/DEBUG=true AND
// debug.log_queries — never by mode alone).
package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	smetrics "github.com/apimgr/ipgaze/src/server/metrics"
	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/microsoft/go-mssqldb"
	"github.com/tursodatabase/libsql-client-go/libsql"
	"modernc.org/sqlite"
)

var (
	queryLogEnabled      atomic.Bool
	slowQueryThresholdNs atomic.Int64
	registerOnce         sync.Once
	secretMirrorKey      atomic.Value
)

const mirrorSecretInfo = "app-secrets"

var appSecretsReadTablePattern = regexp.MustCompile("(?i)\\b(FROM|JOIN)\\s+[\"`]?app_secrets[\"`]?\\b")

func mirrorReadQuery(query string) string {
	return appSecretsReadTablePattern.ReplaceAllString(query, `$1 (SELECT name, mirror_decrypt_secret(value) AS value, updated_at FROM app_secrets) AS app_secrets`)
}

func setMirrorSecretKey(key []byte) {
	secretMirrorKey.Store(append([]byte(nil), key...))
}

func registerMirrorSecretFunctions() {
	if err := sqlite.RegisterScalarFunction("mirror_encrypt_secret", 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		value, ok := args[0].(string)
		if !ok {
			return nil, fmt.Errorf("mirror secret value must be text")
		}
		key, ok := secretMirrorKey.Load().([]byte)
		if !ok || len(key) != 32 {
			return nil, fmt.Errorf("mirror encryption key is unavailable")
		}
		encoded, err := encryptMirrorSecret(key, value)
		if err != nil {
			return nil, err
		}
		return encoded, nil
	}); err != nil {
		panic(err)
	}
	if err := sqlite.RegisterScalarFunction("mirror_is_encrypted_secret", 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		value, ok := args[0].(string)
		if !ok {
			return nil, fmt.Errorf("mirror secret value must be text")
		}
		key, ok := secretMirrorKey.Load().([]byte)
		if !ok || len(key) != 32 {
			return nil, fmt.Errorf("mirror encryption key is unavailable")
		}
		if _, err := decryptMirrorSecret(key, value); err == nil && strings.HasPrefix(value, "enc:v1:") {
			return int64(1), nil
		}
		return int64(0), nil
	}); err != nil {
		panic(err)
	}
	if err := sqlite.RegisterScalarFunction("mirror_decrypt_secret", 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		value, ok := args[0].(string)
		if !ok {
			return nil, fmt.Errorf("mirror secret value must be text")
		}
		key, ok := secretMirrorKey.Load().([]byte)
		if !ok || len(key) != 32 {
			return nil, fmt.Errorf("mirror encryption key is unavailable")
		}
		plaintext, err := decryptMirrorSecret(key, value)
		if err != nil {
			return nil, fmt.Errorf("decrypt mirror secret")
		}
		return plaintext, nil
	}); err != nil {
		panic(err)
	}
}

// SetQueryLogging enables or disables SQL query logging for all connections
// opened via OpenSQLite/OpenLibSQL or remote SQL helpers, including ones already open. Callers
// should set this once at startup based on mode.IsDebugEnabled() &&
// cfg.Server.Debug.LogQueries per AI.md PART 6.
func SetQueryLogging(enabled bool) {
	queryLogEnabled.Store(enabled)
}

// SetSlowQueryThreshold sets the minimum query duration that triggers a
// slow-query warning log, independent of SetQueryLogging/debug mode. Callers
// should set this once at startup from cfg.Database.ResolvedSlowQueryThreshold()
// per AI.md PART 10's FINAL CHECKPOINT "slow query logging" item. A
// non-positive threshold disables slow-query logging.
func SetSlowQueryThreshold(d time.Duration) {
	slowQueryThresholdNs.Store(int64(d))
}

// registerLoggingDrivers registers the "sqlite+logged" and "libsql+logged"
// driver names, each wrapping the real driver so every query can be logged.
// Registration always happens (idempotently) regardless of whether logging
// is currently enabled — SetQueryLogging toggles the behavior at call time.
func registerLoggingDrivers() {
	registerOnce.Do(func() {
		registerMirrorSecretFunctions()
		defaultSQLite, err := sql.Open("sqlite", ":memory:")
		if err != nil {
			panic(err)
		}
		sqliteDriver := defaultSQLite.Driver()
		_ = defaultSQLite.Close()
		sql.Register("sqlite+logged", &loggingDriver{inner: sqliteDriver})
		sql.Register("libsql+logged", &loggingDriver{inner: libsql.Driver{}, remote: true, dialect: "libsql"})
		for _, entry := range []struct{ name, dialect string }{
			{"pgx", "postgres"}, {"mysql", "mysql"}, {"sqlserver", "mssql"},
		} {
			innerDB, openErr := sql.Open(entry.name, "")
			if openErr != nil {
				panic(openErr)
			}
			inner := innerDB.Driver()
			if closeErr := innerDB.Close(); closeErr != nil {
				panic(closeErr)
			}
			sql.Register(entry.name+"+logged", &loggingDriver{inner: inner, remote: true, dialect: entry.dialect})
		}
	})
}

// openSQLiteDB opens dsn via the sqlite driver for use only inside the Store.
func openSQLiteDB(dsn string) (*sql.DB, error) {
	registerLoggingDrivers()
	return sql.Open("sqlite+logged", dsn)
}

// OpenLibSQLDriver opens url via the libsql driver, transparently logging
// every query when SetQueryLogging(true) is active.
func OpenLibSQLDriver(url string) (*sql.DB, error) {
	registerLoggingDrivers()
	return sql.Open("libsql+logged", url)
}

func openLibSQLConnector(url string, options ...libsql.Option) (*sql.DB, error) {
	registerLoggingDrivers()
	connector, err := libsql.NewConnector(url, options...)
	if err != nil {
		return nil, err
	}
	driver := &loggingDriver{inner: libsql.Driver{}, remote: true, dialect: "libsql"}
	return sql.OpenDB(&loggingConnector{inner: connector, driver: driver, dialect: driver.dialect}), nil
}

type loggingConnector struct {
	inner   driver.Connector
	driver  driver.Driver
	dialect string
}

func (c *loggingConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &loggingConn{inner: conn, remote: true, dialect: c.dialect}, nil
}

func (c *loggingConnector) Driver() driver.Driver { return c.driver }

// logQuery emits a slog.Debug entry for query, duration, and
// error, when queryLogEnabled is true. It also independently emits a
// slog.Warn slow-query entry when duration meets or exceeds the configured
// SetSlowQueryThreshold, regardless of the debug gate. Args are deliberately
// omitted from the slow-query log (unlike the debug log) since it runs
// unconditionally in production and args may carry secrets/PII.
func logQuery(query string, _ []driver.NamedValue, start time.Time, err error, result driver.Result) {
	duration := time.Since(start)
	smetrics.RecordDBQuery(query, duration, err)
	logSlowQuery(query, duration, err)

	if !queryLogEnabled.Load() {
		return
	}
	attrs := []any{
		"query", query,
		"duration_ms", duration.Milliseconds(),
	}
	if result != nil {
		if rowsAffected, rowsErr := result.RowsAffected(); rowsErr == nil {
			attrs = append(attrs, "rows_affected", rowsAffected)
		} else {
			attrs = append(attrs, "rows_affected_error", rowsErr.Error())
		}
	}
	if err != nil {
		attrs = append(attrs, "error", err.Error())
		slog.Debug("db query failed", attrs...)
		return
	}
	slog.Debug("db query", attrs...)
}

// logSlowQuery emits a slog.Warn entry when duration meets or exceeds the
// threshold set via SetSlowQueryThreshold. No-op when the threshold is
// non-positive (disabled) or duration is below it.
func logSlowQuery(query string, duration time.Duration, err error) {
	threshold := time.Duration(slowQueryThresholdNs.Load())
	if threshold <= 0 || duration < threshold {
		return
	}
	attrs := []any{
		"query", query,
		"duration_ms", duration.Milliseconds(),
		"threshold_ms", threshold.Milliseconds(),
	}
	if err != nil {
		attrs = append(attrs, "error", err.Error())
	}
	slog.Warn("slow db query", attrs...)
}

// loggingDriver wraps a database/sql driver.Driver so every connection it
// opens logs queries via logQuery.
type loggingDriver struct {
	inner   driver.Driver
	remote  bool
	dialect string
}

// legacyConnBegin names the base driver.Conn fallback without inheriting its
// deprecation annotation. Drivers still have to provide Begin when they do
// not implement ConnBeginTx.
type legacyConnBegin interface {
	Begin() (driver.Tx, error)
}

// legacyStmtExec and legacyStmtQuery name the base driver.Stmt fallbacks
// without inheriting their deprecation annotations. Drivers that do not
// implement the context-aware statement interfaces still require these
// methods.
type legacyStmtExec interface {
	Exec([]driver.Value) (driver.Result, error)
}

type legacyStmtQuery interface {
	Query([]driver.Value) (driver.Rows, error)
}

func (d *loggingDriver) Open(name string) (driver.Conn, error) {
	conn, err := d.inner.Open(name)
	if err != nil {
		return nil, err
	}
	return &loggingConn{inner: conn, remote: d.remote, dialect: d.dialect}, nil
}

// loggingConn wraps a driver.Conn, forwarding every method to inner and
// logging around the query-executing ones. Optional driver interfaces
// (Pinger, ConnBeginTx, ConnPrepareContext, ExecerContext, QueryerContext,
// SessionResetter, NamedValueChecker, Validator) are always declared on the
// wrapper but delegate to inner only when inner itself implements them,
// falling back to the same defaults database/sql applies for drivers that
// don't implement the optional interface.
type loggingConn struct {
	inner   driver.Conn
	remote  bool
	dialect string
}

func (c *loggingConn) Prepare(query string) (driver.Stmt, error) {
	query = mapDriverDatabaseSQL(query, c.dialect)
	stmt, err := c.inner.Prepare(query)
	if err != nil {
		return nil, err
	}
	return &loggingStmt{inner: stmt, query: query}, nil
}

func (c *loggingConn) Close() error { return c.inner.Close() }

// Begin implements the legacy driver.Conn interface. BeginTx below is
// implemented and preferred by database/sql; this remains only as the
// required fallback for callers that bypass context.
func (c *loggingConn) Begin() (driver.Tx, error) {
	return c.inner.(legacyConnBegin).Begin()
}

func (c *loggingConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	query = mapDriverDatabaseSQL(query, c.dialect)
	if p, ok := c.inner.(driver.ConnPrepareContext); ok {
		stmt, err := p.PrepareContext(ctx, query)
		if err != nil {
			return nil, err
		}
		return &loggingStmt{inner: stmt, query: query}, nil
	}
	return c.Prepare(query)
}

func (c *loggingConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if b, ok := c.inner.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return c.inner.(legacyConnBegin).Begin()
}

func (c *loggingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	query = mapDriverDatabaseSQL(query, c.dialect)
	args = mapDatabaseArgs(query, args, c.remote)
	execer, ok := c.inner.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	start := time.Now()
	res, err := execer.ExecContext(ctx, query, args)
	logQuery(query, args, start, err, res)
	return res, err
}

func (c *loggingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	query = mapDriverDatabaseSQL(query, c.dialect)
	args = mapDatabaseArgs(query, args, c.remote)
	queryer, ok := c.inner.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	start := time.Now()
	rows, err := queryer.QueryContext(ctx, query, args)
	logQuery(query, args, start, err, nil)
	return rows, err
}

func (c *loggingConn) Ping(ctx context.Context) error {
	if p, ok := c.inner.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *loggingConn) ResetSession(ctx context.Context) error {
	if r, ok := c.inner.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (c *loggingConn) CheckNamedValue(nv *driver.NamedValue) error {
	if chk, ok := c.inner.(driver.NamedValueChecker); ok {
		return chk.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}

func (c *loggingConn) IsValid() bool {
	if v, ok := c.inner.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

// loggingStmt wraps a driver.Stmt, logging around the query-executing
// methods. Defensive completeness for any future direct db.Prepare use —
// current call sites all go through *sql.DB's context-based query/exec,
// which loggingConn already handles directly.
type loggingStmt struct {
	inner driver.Stmt
	query string
}

func (s *loggingStmt) Close() error  { return s.inner.Close() }
func (s *loggingStmt) NumInput() int { return s.inner.NumInput() }

// Exec implements the legacy driver.Stmt interface. StmtExecContext below is
// implemented and preferred by database/sql; this remains only as the
// required fallback for callers that bypass context.
func (s *loggingStmt) Exec(args []driver.Value) (driver.Result, error) {
	start := time.Now()
	res, err := s.inner.(legacyStmtExec).Exec(args)
	logQuery(s.query, valuesToNamed(args), start, err, res)
	return res, err
}

// Query implements the legacy driver.Stmt interface. StmtQueryContext below is
// implemented and preferred by database/sql; this remains only as the
// required fallback for callers that bypass context.
func (s *loggingStmt) Query(args []driver.Value) (driver.Rows, error) {
	start := time.Now()
	rows, err := s.inner.(legacyStmtQuery).Query(args)
	logQuery(s.query, valuesToNamed(args), start, err, nil)
	return rows, err
}

func (s *loggingStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	execer, ok := s.inner.(driver.StmtExecContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	start := time.Now()
	res, err := execer.ExecContext(ctx, args)
	logQuery(s.query, args, start, err, res)
	return res, err
}

func (s *loggingStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	queryer, ok := s.inner.(driver.StmtQueryContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	start := time.Now()
	rows, err := queryer.QueryContext(ctx, args)
	logQuery(s.query, args, start, err, nil)
	return rows, err
}

func (s *loggingStmt) CheckNamedValue(nv *driver.NamedValue) error {
	if chk, ok := s.inner.(driver.NamedValueChecker); ok {
		return chk.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}

// valuesToNamed converts legacy driver.Value args (from the non-context
// Exec/Query path) into driver.NamedValue for a uniform logQuery signature.
func valuesToNamed(args []driver.Value) []driver.NamedValue {
	out := make([]driver.NamedValue, len(args))
	for i, v := range args {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return out
}
