package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
)

type queryErrorConnector struct {
	queryErr error
	pingErr  error
	pings    atomic.Int32
}

func (c *queryErrorConnector) Connect(context.Context) (driver.Conn, error) {
	return &queryErrorConn{connector: c}, nil
}

func (c *queryErrorConnector) Driver() driver.Driver {
	return queryErrorDriver{}
}

type queryErrorDriver struct{}

func (queryErrorDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("unexpected driver open")
}

type queryErrorConn struct {
	connector *queryErrorConnector
}

func (c *queryErrorConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unexpected prepare")
}

func (*queryErrorConn) Close() error {
	return nil
}

func (*queryErrorConn) Begin() (driver.Tx, error) {
	return nil, errors.New("unexpected transaction")
}

func (c *queryErrorConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return nil, c.connector.queryErr
}

func (c *queryErrorConn) Ping(context.Context) error {
	c.connector.pings.Add(1)
	return c.connector.pingErr
}

func newQueryFallbackStore(t *testing.T, queryErr error) (*Store, *queryErrorConnector) {
	t.Helper()

	local, err := OpenSQLite(filepath.Join(t.TempDir(), "primary.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(local); err != nil {
		t.Fatal(err)
	}
	if _, err := local.Exec(`INSERT INTO owners(id) VALUES(?)`, "mirror-owner"); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	replica, err := newDatabaseReplica(local, config.DefaultDatabaseCacheConfig(), root, config.DefaultDatabasePoolConfig(), replicaTestEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(replica.close)
	local.replica = replica
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := replica.sync(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	cancel()
	if err := local.readDB.Close(); err != nil {
		t.Fatal(err)
	}
	if err := local.writeDB.Close(); err != nil {
		t.Fatal(err)
	}

	connector := &queryErrorConnector{queryErr: queryErr}
	remote := sql.OpenDB(connector)
	store := newRemoteStore(remote, config.DefaultDatabasePoolConfig(), "postgres")
	store.replica = replica
	replica.primary = store
	replica.maxAge = -time.Second
	t.Cleanup(func() {
		if err := remote.Close(); err != nil {
			t.Errorf("close fake remote database: %v", err)
		}
	})
	return store, connector
}

func TestQueryContextFallsBackOnFirstRemoteConnectionError(t *testing.T) {
	store, connector := newQueryFallbackStore(t, errors.New("connection refused"))
	rows, err := store.QueryContext(t.Context(), `SELECT id FROM owners WHERE id=?`, "mirror-owner")
	if err != nil {
		t.Fatalf("query with mirror fallback: %v", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			t.Errorf("close fallback rows: %v", err)
		}
	}()
	if !rows.Next() {
		t.Fatalf("first failed remote query returned no mirror row: %v", rows.Err())
	}
	var owner string
	if err := rows.Scan(&owner); err != nil {
		t.Fatal(err)
	}
	if owner != "mirror-owner" || !store.DatabaseFallback() {
		t.Fatalf("fallback result = %q, degraded = %t", owner, store.DatabaseFallback())
	}
	if connector.pings.Load() != 0 {
		t.Fatalf("connection failure performed %d extra availability probes", connector.pings.Load())
	}
}

func TestQueryRowContextFallsBackOnFirstRemoteConnectionError(t *testing.T) {
	store, connector := newQueryFallbackStore(t, errors.New("connection refused"))
	var owner string
	err := store.QueryRowContext(t.Context(), `SELECT id FROM owners WHERE id=?`, "mirror-owner").Scan(&owner)
	if err != nil {
		t.Fatalf("query row with mirror fallback: %v", err)
	}
	if owner != "mirror-owner" || !store.DatabaseFallback() {
		t.Fatalf("fallback result = %q, degraded = %t", owner, store.DatabaseFallback())
	}
	if connector.pings.Load() != 0 {
		t.Fatalf("connection failure performed %d extra availability probes", connector.pings.Load())
	}
}

func TestRemoteQueryErrorsDoNotFallBackOrProbe(t *testing.T) {
	for _, test := range []struct {
		name string
		row  bool
	}{
		{name: "query"},
		{name: "query row", row: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, connector := newQueryFallbackStore(t, errors.New("permission denied"))
			query := `SELECT id FROM owners WHERE id=?`
			var err error
			if test.row {
				var owner string
				err = store.QueryRowContext(t.Context(), query, "mirror-owner").Scan(&owner)
			} else {
				var rows *sql.Rows
				rows, err = store.QueryContext(t.Context(), query, "mirror-owner")
				if rows != nil {
					_ = rows.Close()
				}
			}
			if err == nil || !strings.Contains(err.Error(), "permission denied") {
				t.Fatalf("non-connection error = %v, want permission denied", err)
			}
			if store.DatabaseFallback() || connector.pings.Load() != 0 {
				t.Fatalf("non-connection error changed state or probed remote: degraded=%t pings=%d", store.DatabaseFallback(), connector.pings.Load())
			}
		})
	}
}
