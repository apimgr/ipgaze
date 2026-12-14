package db

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	mysqlDriver "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	mssqlDriver "github.com/microsoft/go-mssqldb"
)

func TestDatabaseEngineAnomalyUsesTypedCodes(t *testing.T) {
	tests := []struct {
		name   string
		driver string
		err    error
		want   bool
	}{
		{name: "postgres corruption", driver: "postgres", err: &pgconn.PgError{Code: "XX001"}, want: true},
		{name: "postgres system", driver: "postgres", err: &pgconn.PgError{Code: "58000"}, want: true},
		{name: "postgres constraint", driver: "postgres", err: &pgconn.PgError{Code: "23505"}},
		{name: "mysql storage error", driver: "mysql", err: &mysqlDriver.MySQLError{Number: 1030}, want: true},
		{name: "mysql crashed table", driver: "mysql", err: &mysqlDriver.MySQLError{Number: 1194}, want: true},
		{name: "mysql duplicate", driver: "mysql", err: &mysqlDriver.MySQLError{Number: 1062}},
		{name: "mssql consistency error", driver: "mssql", err: mssqlDriver.Error{Number: 824}, want: true},
		{name: "mssql duplicate", driver: "mssql", err: mssqlDriver.Error{Number: 2627}},
		{name: "message text is ignored", driver: "postgres", err: errors.New("XX001 database corruption")},
		{name: "libsql has no engine code signal", driver: "libsql", err: errors.New("database is corrupt")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := databaseEngineAnomaly(test.driver, test.err); got != test.want {
				t.Fatalf("databaseEngineAnomaly() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestDatabaseAnomalyErrorOmitsDriverMessage(t *testing.T) {
	store := &Store{driver: "postgres"}
	err := store.reportDatabaseAnomaly(errors.New("password=secret"))
	if !IsDatabaseAnomaly(err) {
		t.Fatal("reported error is not classified as a database anomaly")
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("database anomaly error exposed driver detail: %q", err)
	}
}

func TestExpectedSchemaColumnsIncludesCanonicalTablesAndFields(t *testing.T) {
	schema := expectedSchemaColumns()
	for table, column := range map[string]string{
		"owners":             "id",
		"api_tokens":         "token_hash",
		"security_thanks":    "credit",
		"captcha_challenges": "expires_at",
	} {
		columns, ok := schema[table]
		if !ok {
			t.Fatalf("expected schema omitted table %q", table)
		}
		found := false
		for _, candidate := range columns {
			if candidate == column {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected schema omitted column %s.%s", table, column)
		}
	}
}

func TestCheckSQLiteIntegrityContextChecksForeignKeys(t *testing.T) {
	store, err := openSQLiteStore(":memory:", config.DefaultDatabasePoolConfig())
	if err != nil {
		t.Fatalf("open SQLite store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.writeDB.Exec(`PRAGMA foreign_keys=OFF`); err != nil {
		t.Fatalf("disable foreign keys for fixture: %v", err)
	}
	for _, statement := range []string{
		`CREATE TABLE integrity_parent (id INTEGER PRIMARY KEY)`,
		`CREATE TABLE integrity_child (parent_id INTEGER REFERENCES integrity_parent(id))`,
		`INSERT INTO integrity_child(parent_id) VALUES(99)`,
	} {
		if _, err := store.writeDB.Exec(statement); err != nil {
			t.Fatalf("prepare foreign-key fixture: %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := store.checkSQLiteIntegrity(ctx); err == nil || !strings.Contains(err.Error(), "foreign_key_check") {
		t.Fatalf("checkSQLiteIntegrity() = %v, want a foreign-key anomaly", err)
	}
}
