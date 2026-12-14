package db

import (
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
)

func TestRemoteDatabaseIntegration(t *testing.T) {
	cases := []struct {
		driver string
		env    string
	}{
		{driver: "postgres", env: "IPGAZE_TEST_POSTGRES_URL"},
		{driver: "mysql", env: "IPGAZE_TEST_MYSQL_URL"},
		{driver: "mssql", env: "IPGAZE_TEST_MSSQL_URL"},
	}
	for _, test := range cases {
		t.Run(test.driver, func(t *testing.T) {
			connectionURL := strings.TrimSpace(os.Getenv(test.env))
			if connectionURL == "" {
				t.Skipf("set %s to a dedicated disposable %s database to run this integration case", test.env, test.driver)
			}
			root := t.TempDir()
			cfg := &config.DatabaseConfig{
				Driver: test.driver, URL: connectionURL,
				Pool:  config.DefaultDatabasePoolConfig(),
				Cache: config.DefaultDatabaseCacheConfig(),
			}
			cfg.Cache.Path = filepath.Join(root, "cache.db")
			key := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
			store, err := NewDBWithEncryptionKey(cfg, root, key)
			if err != nil {
				t.Fatalf("open and initialize %s integration database: %v", test.driver, err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Errorf("close %s integration database: %v", test.driver, err)
				}
			})

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			id := fmt.Sprintf("integration-%s-%d", test.driver, time.Now().UnixNano())
			t.Cleanup(func() {
				cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cleanupCancel()
				if err := store.Write(cleanupCtx, func(tx *sql.Tx) error {
					_, err := tx.ExecContext(cleanupCtx, `DELETE FROM owners WHERE id=?`, id)
					return err
				}); err != nil {
					t.Errorf("cleanup %s integration row: %v", test.driver, err)
				}
			})
			if err := store.Write(ctx, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, `INSERT INTO owners(id) VALUES(?)`, id)
				return err
			}); err != nil {
				t.Fatalf("insert through %s: %v", test.driver, err)
			}
			var remote string
			if err := store.readDB.QueryRowContext(ctx, `SELECT id FROM owners WHERE id=?`, id).Scan(&remote); err != nil {
				t.Fatalf("read directly from %s after insert: %v", test.driver, err)
			}
			if remote != id {
				t.Fatalf("direct %s owner id = %q, want %q", test.driver, remote, id)
			}
			var cached string
			if err := store.replica.cache.readDB.QueryRowContext(ctx, `SELECT id FROM owners WHERE id=?`, id).Scan(&cached); err != nil {
				t.Fatalf("read directly from %s mirror after insert: %v", test.driver, err)
			}
			if cached != id {
				t.Fatalf("%s mirror owner id = %q, want %q", test.driver, cached, id)
			}
			var got string
			if err := store.QueryRowContext(ctx, `SELECT id FROM owners WHERE id=?`, id).Scan(&got); err != nil {
				t.Fatalf("select through %s: %v", test.driver, err)
			}
			if got != id {
				t.Fatalf("remote owner id = %q, want %q", got, id)
			}
			if err := store.Write(ctx, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, `DELETE FROM owners WHERE id=?`, id)
				return err
			}); err != nil {
				t.Fatalf("delete through %s: %v", test.driver, err)
			}
		})
	}
}
