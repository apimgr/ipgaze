package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/security/cryptoutil"
)

var replicaTablePattern = regexp.MustCompile("(?i)\\b(?:from|join|update|into)\\s+[\"`\\[]?([a-z_][a-z0-9_]*)")
var replicaExcludedTablePattern = regexp.MustCompile(`(?i)\brate_limits\b`)

var replicaTables = []string{
	"server_state", "audit_log", "scheduler_tasks", "scheduler_history", "backups", "owners", "api_tokens",
	"token_view_nonces", "pgp_keypairs", "security_pgp_key_metadata", "ip_blocks", "security_reports", "captcha_challenges", "app_secrets",
}

type databaseReplica struct {
	primary           *Store
	cache             *Store
	secretKey         []byte
	interval          time.Duration
	maxAge            time.Duration
	dirty             atomic.Bool
	offline           atomic.Bool
	started           atomic.Bool
	syncing           atomic.Bool
	stop              chan struct{}
	done              chan struct{}
	syncMu            sync.Mutex
	syncRun           sync.Mutex
	shutdownMu        sync.Mutex
	syncCancel        context.CancelFunc
	stopping          bool
	replaying         atomic.Bool
	closeOnce         sync.Once
	stateMu           sync.RWMutex
	stateHook         func(DatabaseStateEvent)
	degradedAt        time.Time
	recoveryWrites    int
	recoveryConflicts int
}

// DatabaseStateEvent reports a completed remote-mirror state transition.
type DatabaseStateEvent struct {
	Degraded       bool
	Error          string
	Since          time.Time
	ReplayedWrites int
	Conflicts      int
}

func (s *Store) SetDatabaseStateHandler(handler func(DatabaseStateEvent)) {
	if s == nil || s.replica == nil {
		return
	}
	r := s.replica
	r.stateMu.Lock()
	r.stateHook = handler
	degraded := r.offline.Load()
	if degraded && r.degradedAt.IsZero() {
		r.degradedAt = time.Now()
	}
	since := r.degradedAt
	if degraded && handler != nil {
		handler(DatabaseStateEvent{Degraded: true, Error: "remote database was unreachable at startup", Since: since})
	}
	r.stateMu.Unlock()
}

func newDatabaseReplica(primary *Store, cfg config.DatabaseCacheConfig, dbDir string, pool config.DatabasePoolConfig, secretKey []byte) (*databaseReplica, error) {
	if len(secretKey) != 32 {
		return nil, fmt.Errorf("database mirror requires a 32-byte encryption key")
	}
	setMirrorSecretKey(secretKey)
	interval, err := time.ParseDuration(strings.TrimSpace(cfg.SyncInterval))
	if err != nil || interval <= 0 {
		interval = 30 * time.Second
	}
	maxAge, err := time.ParseDuration(strings.TrimSpace(cfg.MaxAge))
	if err != nil || maxAge <= 0 {
		maxAge = time.Hour
	}
	path, err := ResolveSQLiteCacheFile(&cfg, dbDir)
	if err != nil {
		return nil, fmt.Errorf("resolve SQLite cache file: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create cache directory: %w", err)
	}
	cacheDir := filepath.Dir(path)
	if err := os.Chmod(cacheDir, 0o700); err != nil {
		slog.Warn("could not repair SQLite cache directory mode; using target as-is", "path", cacheDir, "error", err)
	}
	cache, err := openSQLiteStore(path, pool)
	if err != nil {
		return nil, fmt.Errorf("open SQLite cache: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		slog.Warn("could not repair SQLite cache file mode; using target as-is", "path", path, "error", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), migrationTimeout)
	defer cancel()
	if err := EnsureSchemaContext(ctx, cache); err != nil {
		return nil, errorsJoinClose(fmt.Errorf("apply cache schema: %w", err), cache)
	}
	if err := cache.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS cache_meta (table_name TEXT PRIMARY KEY, synced_at TEXT NOT NULL, watermark TEXT NOT NULL DEFAULT '')`); err != nil {
			return fmt.Errorf("create cache metadata: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS cache_state (id INTEGER PRIMARY KEY CHECK(id=1), dirty INTEGER NOT NULL)`); err != nil {
			return fmt.Errorf("create cache state: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE cache_state ADD COLUMN offline INTEGER NOT NULL DEFAULT 0`); err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
			return fmt.Errorf("add cache offline state: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE cache_state ADD COLUMN suppress_journal INTEGER NOT NULL DEFAULT 0`); err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
			return fmt.Errorf("add cache journal suppression state: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO cache_state(id,dirty) VALUES(1,1) ON CONFLICT(id) DO NOTHING`); err != nil {
			return fmt.Errorf("initialize cache state: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS mirror_journal (
			seq INTEGER PRIMARY KEY AUTOINCREMENT,
			table_name TEXT NOT NULL,
			row_key TEXT NOT NULL,
			op TEXT NOT NULL CHECK(op IN ('insert','update','delete')),
			row_data TEXT,
			base_updated_at TEXT,
			base_row TEXT,
			written_at TEXT NOT NULL
		)`); err != nil {
			return fmt.Errorf("create mirror journal: %w", err)
		}
		return nil
	}); err != nil {
		return nil, errorsJoinClose(fmt.Errorf("initialize cache metadata: %w", err), cache)
	}
	if err := protectMirrorSecrets(ctx, cache); err != nil {
		return nil, errorsJoinClose(fmt.Errorf("encrypt cached app secrets: %w", err), cache)
	}
	if err := createMirrorJournalTriggers(ctx, cache); err != nil {
		return nil, errorsJoinClose(fmt.Errorf("create mirror journal triggers: %w", err), cache)
	}
	replica := &databaseReplica{primary: primary, cache: cache, secretKey: append([]byte(nil), secretKey...), interval: interval, maxAge: maxAge, stop: make(chan struct{}), done: make(chan struct{})}
	replica.dirty.Store(!replica.hasFreshSnapshot())
	var offline int
	if err := cache.readDB.QueryRowContext(ctx, `SELECT offline FROM cache_state WHERE id=1`).Scan(&offline); err == nil {
		replica.offline.Store(offline != 0)
	}
	var journalCount int
	if err := cache.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&journalCount); err == nil && journalCount > 0 {
		replica.offline.Store(true)
	}
	return replica, nil
}

func createMirrorJournalTriggers(ctx context.Context, cache *Store) error {
	return cache.Write(ctx, func(tx *sql.Tx) error {
		for _, table := range replicaTables {
			rows, err := tx.QueryContext(ctx, `PRAGMA table_info(`+quoteSQLiteIdentifier(table)+`)`)
			if err != nil {
				return fmt.Errorf("inspect cache table %s: %w", table, err)
			}
			var columns, primaryKeys []string
			for rows.Next() {
				var cid, notNull, primaryKey int
				var name, dataType string
				var defaultValue any
				if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
					_ = rows.Close()
					return fmt.Errorf("read cache table %s column: %w", table, err)
				}
				columns = append(columns, name)
				if primaryKey > 0 {
					primaryKeys = append(primaryKeys, name)
				}
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read cache table %s columns: %w", table, err)
			}
			if err := rows.Close(); err != nil {
				return err
			}
			if len(columns) == 0 || len(primaryKeys) == 0 {
				return fmt.Errorf("cache table %s has no columns or primary key", table)
			}
			if err := createMirrorJournalTableTriggers(ctx, tx, table, columns, primaryKeys); err != nil {
				return err
			}
		}
		return nil
	})
}

func protectMirrorSecrets(ctx context.Context, cache *Store) error {
	return cache.Write(ctx, func(tx *sql.Tx) error {
		var offline int
		if err := tx.QueryRowContext(ctx, `SELECT offline FROM cache_state WHERE id=1`).Scan(&offline); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE cache_state SET offline=0 WHERE id=1`); err != nil {
			return err
		}
		for _, trigger := range []struct{ name, operation string }{{"insert", "INSERT"}, {"update", "UPDATE OF value"}} {
			name := "mirror_encrypt_app_secrets_" + trigger.name
			if _, err := tx.ExecContext(ctx, `DROP TRIGGER IF EXISTS `+quoteSQLiteIdentifier(name)); err != nil {
				return err
			}
			statement := `CREATE TRIGGER ` + quoteSQLiteIdentifier(name) + ` AFTER ` + trigger.operation + ` ON app_secrets
				WHEN mirror_is_encrypted_secret(NEW.value)=0 AND (SELECT suppress_journal FROM cache_state WHERE id=1)=0
				BEGIN
				UPDATE cache_state SET suppress_journal=1 WHERE id=1;
				UPDATE app_secrets SET value=mirror_encrypt_secret(NEW.value) WHERE name=NEW.name;
				UPDATE cache_state SET suppress_journal=0 WHERE id=1;
				END`
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value=mirror_encrypt_secret(value)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE mirror_journal SET row_data=json_set(row_data,'$.value',mirror_encrypt_secret(json_extract(row_data,'$.value'))) WHERE table_name='app_secrets' AND row_data IS NOT NULL`); err != nil {
			return fmt.Errorf("encrypt existing app_secrets journal values: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE mirror_journal SET base_row=json_set(base_row,'$.value',mirror_encrypt_secret(json_extract(base_row,'$.value'))) WHERE table_name='app_secrets' AND base_row IS NOT NULL`); err != nil {
			return fmt.Errorf("encrypt existing app_secrets journal baselines: %w", err)
		}
		_, err := tx.ExecContext(ctx, `UPDATE cache_state SET offline=? WHERE id=1`, offline)
		return err
	})
}

func createMirrorJournalTableTriggers(ctx context.Context, tx *sql.Tx, table string, columns, primaryKeys []string) error {
	quotedTable := quoteSQLiteIdentifier(table)
	jsonObject := func(prefix string, names []string) string {
		parts := make([]string, 0, len(names)*2)
		for _, name := range names {
			parts = append(parts, "'"+strings.ReplaceAll(name, "'", "''")+"'", prefix+"."+quoteSQLiteIdentifier(name))
		}
		return "json_object(" + strings.Join(parts, ",") + ")"
	}
	updatedAtColumn := ""
	for _, column := range columns {
		if strings.EqualFold(column, "updated_at") {
			updatedAtColumn = quoteSQLiteIdentifier(column)
			break
		}
	}
	definitions := []struct {
		op, event, keyPrefix, dataPrefix, baseUpdatedAt, baseRow string
	}{
		{op: "insert", event: "INSERT", keyPrefix: "NEW", dataPrefix: "NEW", baseUpdatedAt: "NULL", baseRow: "NULL"},
		{op: "update", event: "UPDATE", keyPrefix: "OLD", dataPrefix: "NEW", baseUpdatedAt: oldUpdatedAtExpression(updatedAtColumn), baseRow: jsonObject("OLD", columns)},
		{op: "delete", event: "DELETE", keyPrefix: "OLD", dataPrefix: "", baseUpdatedAt: oldUpdatedAtExpression(updatedAtColumn), baseRow: jsonObject("OLD", columns)},
	}
	for _, definition := range definitions {
		triggerName := quoteSQLiteIdentifier("mirror_journal_" + table + "_" + definition.op)
		var rowData string
		if definition.dataPrefix == "" {
			rowData = "NULL"
		} else {
			rowData = jsonObject(definition.dataPrefix, columns)
		}
		baseRow := definition.baseRow
		if table == "app_secrets" {
			if definition.dataPrefix != "" {
				rowData = mirrorSecretJSON(definition.dataPrefix, columns)
			}
			if definition.baseRow != "NULL" {
				baseRow = mirrorSecretJSON("OLD", columns)
			}
		}
		if _, err := tx.ExecContext(ctx, `DROP TRIGGER IF EXISTS `+triggerName); err != nil {
			return fmt.Errorf("replace %s trigger for %s: %w", definition.op, table, err)
		}
		statement := fmt.Sprintf(`CREATE TRIGGER %s AFTER %s ON %s
			WHEN (SELECT offline FROM cache_state WHERE id=1)=1 AND (SELECT suppress_journal FROM cache_state WHERE id=1)=0
			BEGIN
			INSERT INTO mirror_journal(table_name,row_key,op,row_data,base_updated_at,base_row,written_at)
			VALUES('%s',%s,'%s',%s,%s,%s,strftime('%%Y-%%m-%%dT%%H:%%M:%%fZ','now'));
			END`, triggerName, definition.event, quotedTable, table, jsonObject(definition.keyPrefix, primaryKeys), definition.op, rowData, definition.baseUpdatedAt, baseRow)
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("create %s trigger for %s: %w", definition.op, table, err)
		}
	}
	return nil
}

func mirrorSecretJSON(prefix string, columns []string) string {
	parts := make([]string, 0, len(columns)*2)
	for _, column := range columns {
		value := prefix + "." + quoteSQLiteIdentifier(column)
		if column == "value" {
			value = "mirror_encrypt_secret(" + value + ")"
		}
		parts = append(parts, "'"+strings.ReplaceAll(column, "'", "''")+"'", value)
	}
	return "json_object(" + strings.Join(parts, ",") + ")"
}

func oldUpdatedAtExpression(column string) string {
	if column == "" {
		return "NULL"
	}
	return "CAST(OLD." + column + " AS TEXT)"
}

func quoteSQLiteIdentifier(value string) string {
	return `"` + strings.ReplaceAll(value, `"`, `""`) + `"`
}

func errorsJoinClose(err error, store *Store) error {
	return errors.Join(err, store.Close())
}

func (r *databaseReplica) start() {
	if !r.started.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer close(r.done)
		ticker := time.NewTicker(r.interval)
		defer ticker.Stop()
		for {
			select {
			case <-r.stop:
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				err := r.primary.PingContext(ctx)
				cancel()
				if err != nil {
					r.setOffline(true, err)
				}
				if err == nil {
					syncCtx, syncCancel := context.WithTimeout(context.Background(), 2*time.Minute)
					r.shutdownMu.Lock()
					if r.stopping {
						r.shutdownMu.Unlock()
						syncCancel()
						return
					}
					r.syncCancel = syncCancel
					r.shutdownMu.Unlock()
					if syncErr := r.sync(syncCtx); syncErr != nil {
						slog.Warn("database cache sync failed", "error", syncErr)
					}
					syncCancel()
					r.shutdownMu.Lock()
					r.syncCancel = nil
					r.shutdownMu.Unlock()
				}
			}
		}
	}()
}

func (r *databaseReplica) close() {
	r.closeWithContext(context.Background())
}

func (r *databaseReplica) closeWithContext(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	r.closeOnce.Do(func() {
		r.shutdownMu.Lock()
		r.stopping = true
		cancelSync := r.syncCancel
		r.shutdownMu.Unlock()
		if cancelSync != nil {
			cancelSync()
		}
		if r.started.Load() {
			close(r.stop)
			<-r.done
		}
		if err := r.cache.CloseWithContext(ctx); err != nil {
			slog.Warn("close local database cache", "error", err)
		}
	})
}

func (r *databaseReplica) setOffline(offline bool, cause error) {
	readCtx, readCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer readCancel()
	if !offline {
		var pending int
		if err := r.cache.readDB.QueryRowContext(readCtx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&pending); err != nil || pending > 0 {
			return
		}
	}
	r.stateMu.Lock()
	if r.offline.Load() == offline {
		r.stateMu.Unlock()
		return
	}
	r.offline.Store(offline)
	since := r.degradedAt
	if offline {
		r.degradedAt = time.Now()
		since = r.degradedAt
	} else {
		r.degradedAt = time.Time{}
	}
	writeCtx, writeCancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := r.cache.Write(writeCtx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(writeCtx, `UPDATE cache_state SET offline=? WHERE id=1`, boolToInt(offline))
		return err
	}); err != nil {
		slog.Warn("persist database mirror availability", "error", err)
	}
	writeCancel()
	message := ""
	if cause != nil {
		message = cause.Error()
	}
	event := DatabaseStateEvent{Degraded: offline, Error: message, Since: since}
	if !offline {
		event.ReplayedWrites = r.recoveryWrites
		event.Conflicts = r.recoveryConflicts
		r.recoveryWrites = 0
		r.recoveryConflicts = 0
	}
	if r.stateHook != nil {
		r.stateHook(event)
	}
	r.stateMu.Unlock()
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func (r *databaseReplica) writeOffline(ctx context.Context, fn func(*sql.Tx) error) error {
	r.syncMu.Lock()
	if r.syncing.Load() {
		r.syncMu.Unlock()
		return ErrDatabaseSync
	}
	if !r.offline.Load() {
		r.syncMu.Unlock()
		return r.primary.Write(ctx, fn)
	}
	defer r.syncMu.Unlock()
	if r.dirty.Load() || !r.hasSnapshot() {
		return ErrOfflineReadOnly
	}
	r.setOffline(true, errors.New("remote database is unreachable"))
	if ctx == nil {
		ctx = context.Background()
	}
	writeCtx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	return r.cache.Write(writeCtx, fn)
}

func (r *databaseReplica) hasSnapshot() bool {
	return r.hasSnapshotContext(context.Background())
}

func (r *databaseReplica) hasSnapshotContext(parent context.Context) bool {
	ctx, cancel := context.WithTimeout(nonNilContext(parent, nil), 5*time.Second)
	defer cancel()
	var dirty int
	if err := r.cache.readDB.QueryRowContext(ctx, `SELECT dirty FROM cache_state WHERE id=1`).Scan(&dirty); err != nil || dirty != 0 {
		return false
	}
	for _, table := range replicaTables {
		var syncedAt string
		if err := r.cache.readDB.QueryRowContext(ctx, `SELECT synced_at FROM cache_meta WHERE table_name=?`, table).Scan(&syncedAt); err != nil {
			return false
		}
		if _, err := time.Parse(time.RFC3339Nano, syncedAt); err != nil {
			return false
		}
	}
	return true
}

func (r *databaseReplica) confirmAvailability() {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	err := r.primary.PingContext(ctx)
	cancel()
	if err != nil {
		r.setOffline(true, err)
	}
}

func (r *databaseReplica) hasFreshSnapshot() bool {
	return r.hasFreshSnapshotContext(context.Background())
}

func (r *databaseReplica) hasFreshSnapshotContext(parent context.Context) bool {
	ctx, cancel := context.WithTimeout(nonNilContext(parent, nil), 5*time.Second)
	defer cancel()
	var dirty int
	if err := r.cache.readDB.QueryRowContext(ctx, `SELECT dirty FROM cache_state WHERE id=1`).Scan(&dirty); err != nil || dirty != 0 {
		return false
	}
	for _, table := range replicaTables {
		var syncedAt string
		if err := r.cache.readDB.QueryRowContext(ctx, `SELECT synced_at FROM cache_meta WHERE table_name=?`, table).Scan(&syncedAt); err != nil {
			return false
		}
		synced, err := time.Parse(time.RFC3339Nano, syncedAt)
		if err != nil || time.Since(synced) > r.maxAge || synced.After(time.Now().Add(time.Minute)) {
			return false
		}
	}
	return true
}

func (r *databaseReplica) afterWrite() {
	r.syncMu.Lock()
	if err := r.invalidate(); err != nil {
		slog.Warn("database cache invalidation failed after successful remote write", "error", err)
	}
	r.syncMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := r.sync(ctx); err != nil {
		slog.Warn("database cache refresh failed after successful remote write; cache bypassed", "error", err)
	}
}

func (r *databaseReplica) invalidate() error {
	r.dirty.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return r.cache.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE cache_state SET dirty=1 WHERE id=1`)
		return err
	})
}

// beginWrite blocks background sync and bypasses the cache until the remote
// transaction commits or rolls back. It does not persist dirty state, so a
// rejected write leaves the local replica unchanged.
func (r *databaseReplica) beginWrite() bool {
	r.syncMu.Lock()
	return r.dirty.Swap(true)
}

func (r *databaseReplica) finishWrite(previousDirty, committed bool) {
	if !committed {
		r.dirty.Store(previousDirty)
	}
	r.syncMu.Unlock()
}

func (r *databaseReplica) useCache(query string) bool {
	return r.useCacheContext(context.Background(), query)
}

func (r *databaseReplica) useCacheContext(parent context.Context, query string) bool {
	ctx, cancel := context.WithTimeout(nonNilContext(parent, nil), 5*time.Second)
	defer cancel()
	if r.dirty.Load() || replicaExcludedTablePattern.MatchString(query) {
		return false
	}
	matches := replicaTablePattern.FindAllStringSubmatch(query, -1)
	if len(matches) == 0 {
		return false
	}
	allowed := make(map[string]struct{}, len(replicaTables))
	for _, table := range replicaTables {
		allowed[table] = struct{}{}
	}
	for _, match := range matches {
		table := strings.TrimPrefix(strings.ToLower(match[1]), "srv_")
		if _, ok := allowed[table]; !ok {
			return false
		}
		var syncedAt string
		if err := r.cache.readDB.QueryRowContext(ctx, `SELECT synced_at FROM cache_meta WHERE table_name=?`, table).Scan(&syncedAt); err != nil {
			return false
		}
		synced, err := time.Parse(time.RFC3339Nano, syncedAt)
		if err != nil || (!r.offline.Load() && time.Since(synced) > r.maxAge) || synced.After(time.Now().Add(time.Minute)) {
			return false
		}
	}
	return true
}

func (r *databaseReplica) sync(ctx context.Context) error {
	r.syncRun.Lock()
	defer r.syncRun.Unlock()
	r.syncMu.Lock()
	locked := true
	syncingSet := false
	defer func() {
		if syncingSet {
			r.syncing.Store(false)
		}
	}()
	defer func() {
		if locked {
			r.syncMu.Unlock()
		}
	}()
	if ctx == nil {
		ctx = context.Background()
	}
	if err := r.primary.PingContext(ctx); err != nil {
		r.setOffline(true, err)
		return err
	}
	wasOffline := r.offline.Load()
	var pending int
	if err := r.cache.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&pending); err != nil {
		return fmt.Errorf("count mirror journal: %w", err)
	}
	recovery := wasOffline || pending > 0
	conflicts := 0
	replayedWrites := 0
	recoveryCompleted := false
	if pending > 0 {
		r.syncMu.Unlock()
		locked = false
		for {
			r.replaying.Store(true)
			newConflicts, newWrites, replayErr := r.replayJournal(ctx)
			r.syncMu.Lock()
			locked = true
			r.replaying.Store(false)
			if replayErr != nil {
				r.setOffline(true, replayErr)
				return fmt.Errorf("replay mirror journal: %w", replayErr)
			}
			conflicts += newConflicts
			replayedWrites += newWrites
			if err := r.cache.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&pending); err != nil {
				return fmt.Errorf("recount mirror journal after replay: %w", err)
			}
			if pending == 0 {
				break
			}
			r.syncMu.Unlock()
			locked = false
		}
	}
	if recovery {
		r.syncing.Store(true)
		syncingSet = true
		defer func() {
			if !recoveryCompleted {
				if err := r.setJournalCapture(context.Background(), true); err != nil {
					slog.Error("could not restore mirror journal capture after failed recovery", "error", err)
				}
				r.setOffline(true, errors.New("database mirror recovery did not complete"))
			}
		}()
		if err := r.setJournalCapture(ctx, false); err != nil {
			return fmt.Errorf("disable journal capture for full sync: %w", err)
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	infos := make(map[string]replicaTableInfo, len(replicaTables))
	watermarks := make(map[string]string, len(replicaTables))
	remoteRows := make(map[string][][]any, len(replicaTables))
	staleRows := make(map[string][][]any, len(replicaTables))
	fullDeleteRows := make(map[string][][]any, len(replicaTables))
	for _, table := range replicaTables {
		info, err := r.remoteTableInfo(ctx, table)
		if err != nil {
			return fmt.Errorf("inspect remote %s: %w", table, err)
		}
		infos[table] = info
		watermark := ""
		if !recovery && info.updatedAt >= 0 {
			watermark, err = r.readWatermark(ctx, table)
			if err != nil {
				return err
			}
		}
		_, rows, err := r.readRemoteTable(ctx, table, info, watermark)
		if err != nil {
			return fmt.Errorf("read remote %s: %w", table, err)
		}
		remoteRows[table] = rows
		for _, row := range rows {
			if info.updatedAt >= 0 {
				value := replicaWatermarkValue(row[info.updatedAt])
				if compareWatermark(value, watermark) > 0 {
					watermark = value
				}
			}
		}
		watermarks[table] = watermark
		if recovery && len(info.primaryKeys) > 0 {
			fullDeleteRows[table], err = r.cacheKeys(ctx, table, info.primaryKeys)
			if err != nil {
				return fmt.Errorf("read cached %s keys before full replacement: %w", table, err)
			}
		} else if info.updatedAt >= 0 && len(info.primaryKeys) > 0 {
			staleRows[table], err = r.staleCacheRows(ctx, table, info.primaryKeys)
			if err != nil {
				return fmt.Errorf("reconcile cached %s deletions: %w", table, err)
			}
		} else if info.updatedAt < 0 && len(info.primaryKeys) > 0 {
			fullDeleteRows[table], err = r.cacheKeys(ctx, table, info.primaryKeys)
			if err != nil {
				return fmt.Errorf("read cached %s keys before replacement: %w", table, err)
			}
		}
	}

	previousDirty := r.dirty.Swap(true)
	if err := r.cache.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE cache_state SET dirty=1 WHERE id=1`)
		return err
	}); err != nil {
		r.dirty.Store(previousDirty)
		return fmt.Errorf("mark cache dirty before sync: %w", err)
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, table := range replicaTables {
		info := infos[table]
		if err := r.cache.Write(ctx, func(tx *sql.Tx) error {
			if recovery || info.updatedAt < 0 {
				if err := deleteReplicaRowsTx(ctx, tx, table, info.primaryKeys, fullDeleteRows[table]); err != nil {
					return fmt.Errorf("clear cached rows: %w", err)
				}
			}
			if err := writeReplicaRowsTx(ctx, tx, table, info, remoteRows[table]); err != nil {
				return fmt.Errorf("write cached rows: %w", err)
			}
			if len(info.primaryKeys) > 0 {
				if err := deleteReplicaRowsTx(ctx, tx, table, info.primaryKeys, staleRows[table]); err != nil {
					return fmt.Errorf("reconcile cached deletions: %w", err)
				}
			}
			watermark := watermarks[table]
			_, err := tx.ExecContext(ctx, `INSERT INTO cache_meta(table_name,synced_at,watermark) VALUES(?,?,?) ON CONFLICT(table_name) DO UPDATE SET synced_at=excluded.synced_at,watermark=excluded.watermark`, table, now, watermark)
			return err
		}); err != nil {
			return fmt.Errorf("apply cached %s batch: %w", table, err)
		}
	}
	if err := r.cache.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE cache_state SET dirty=0 WHERE id=1`)
		return err
	}); err != nil {
		return fmt.Errorf("mark cache clean: %w", err)
	}
	r.dirty.Store(false)
	r.stateMu.Lock()
	r.recoveryWrites = replayedWrites
	r.recoveryConflicts = conflicts
	r.stateMu.Unlock()
	r.setOffline(false, nil)
	if recovery {
		recoveryCompleted = true
		slog.Info("database mirror recovery completed", "conflicts", conflicts)
	}
	return nil
}

type mirrorJournalEntry struct {
	seq           int64
	table         string
	rowKey        string
	op            string
	rowData       sql.NullString
	baseUpdatedAt sql.NullString
	baseRow       sql.NullString
}

func (r *databaseReplica) replayJournal(ctx context.Context) (int, int, error) {
	conflicts := 0
	replayed := 0
	for {
		var entry mirrorJournalEntry
		err := r.cache.readDB.QueryRowContext(ctx, `SELECT seq,table_name,row_key,op,row_data,base_updated_at,base_row FROM mirror_journal ORDER BY seq LIMIT 1`).Scan(
			&entry.seq, &entry.table, &entry.rowKey, &entry.op, &entry.rowData, &entry.baseUpdatedAt, &entry.baseRow,
		)
		if errors.Is(err, sql.ErrNoRows) {
			return conflicts, replayed, nil
		}
		if err != nil {
			return conflicts, replayed, err
		}
		if entry.table == "app_secrets" {
			entry.rowData, err = r.decryptJournalSecretJSON(entry.rowData)
			if err == nil {
				entry.baseRow, err = r.decryptJournalSecretJSON(entry.baseRow)
			}
			if err != nil {
				return conflicts, replayed, fmt.Errorf("decrypt app_secrets journal entry %d: %w", entry.seq, err)
			}
		}
		if !containsReplicaTable(entry.table) {
			return conflicts, replayed, fmt.Errorf("journal references unsupported table %q", entry.table)
		}
		info, err := r.remoteTableInfo(ctx, entry.table)
		if err != nil {
			return conflicts, replayed, err
		}
		conflict := false
		if err := func() error {
			_, err := r.primary.writeOnce(ctx, func(tx *sql.Tx) error {
				remoteRow, exists, err := readJournalRemoteRow(ctx, tx, entry, info)
				if err != nil {
					return err
				}
				conflict = !journalBaselineMatches(entry, info, remoteRow, exists)
				if conflict {
					return insertSyncConflictAudit(ctx, tx, entry, info, remoteRow, exists)
				}
				return applyJournalEntry(ctx, tx, entry, info)
			})
			return err
		}(); err != nil {
			return conflicts, replayed, err
		}
		if conflict {
			conflicts++
		}
		if err := r.cache.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM mirror_journal WHERE seq=?`, entry.seq)
			return err
		}); err != nil {
			return conflicts, replayed, fmt.Errorf("remove committed mirror journal entry %d: %w", entry.seq, err)
		}
		if !conflict {
			replayed++
		}
	}
}

func (r *databaseReplica) decryptJournalSecretJSON(value sql.NullString) (sql.NullString, error) {
	if !value.Valid || value.String == "" {
		return value, nil
	}
	var row map[string]any
	if err := json.Unmarshal([]byte(value.String), &row); err != nil {
		return sql.NullString{}, err
	}
	encoded, ok := row["value"].(string)
	if !ok {
		return value, nil
	}
	plaintext, err := decryptMirrorSecret(r.secretKey, encoded)
	if err != nil {
		return sql.NullString{}, err
	}
	row["value"] = plaintext
	decoded, err := json.Marshal(row)
	if err != nil {
		return sql.NullString{}, err
	}
	return sql.NullString{String: string(decoded), Valid: true}, nil
}

func decryptMirrorSecret(key []byte, value string) (string, error) {
	if !strings.HasPrefix(value, "enc:v1:") {
		return value, nil
	}
	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
	if err != nil {
		return "", fmt.Errorf("decode encrypted mirror secret")
	}
	plaintext, err := cryptoutil.DecryptWithSecret(key, ciphertext, mirrorSecretInfo)
	if err != nil {
		return "", fmt.Errorf("decrypt mirror secret")
	}
	return string(plaintext), nil
}

func encryptMirrorSecret(key []byte, value string) (string, error) {
	if strings.HasPrefix(value, "enc:v1:") {
		if _, err := decryptMirrorSecret(key, value); err == nil {
			return value, nil
		}
	}
	ciphertext, err := cryptoutil.EncryptWithSecret(key, []byte(value), mirrorSecretInfo)
	if err != nil {
		return "", err
	}
	return "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext), nil
}

// RotateMirrorEncryptionKey updates the mirror's app_secrets ciphertext after
// the remote rotation commits, while preserving the in-memory read interface.
func (s *Store) RotateMirrorEncryptionKey(newKey []byte) error {
	return s.RotateMirrorEncryptionKeyContext(context.Background(), newKey)
}

// RotateMirrorEncryptionKeyContext updates mirror key material within a
// bounded transaction and honors caller cancellation.
func (s *Store) RotateMirrorEncryptionKeyContext(parent context.Context, newKey []byte) error {
	if s == nil || s.replica == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(nonNilContext(parent, nil), 30*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	r := s.replica
	if len(newKey) != 32 || s.OfflineReadOnly() {
		return errors.New("database mirror encryption key cannot be rotated while degraded")
	}
	for !r.syncMu.TryLock() {
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	defer r.syncMu.Unlock()
	var pending int
	if err := r.cache.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&pending); err != nil {
		return err
	} else if pending != 0 {
		return errors.New("database mirror encryption key cannot be rotated with pending journal entries")
	}
	oldKey := append([]byte(nil), r.secretKey...)
	if err := r.cache.Write(ctx, func(tx *sql.Tx) error {
		var offline int
		if err := tx.QueryRowContext(ctx, `SELECT offline FROM cache_state WHERE id=1`).Scan(&offline); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE cache_state SET offline=0 WHERE id=1`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE cache_state SET suppress_journal=1 WHERE id=1`); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT name,value FROM app_secrets`)
		if err != nil {
			return err
		}
		type secretRow struct{ name, value string }
		var secrets []secretRow
		for rows.Next() {
			var secret secretRow
			if err := rows.Scan(&secret.name, &secret.value); err != nil {
				_ = rows.Close()
				return err
			}
			secrets = append(secrets, secret)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, secret := range secrets {
			plain, err := decryptMirrorSecret(oldKey, secret.value)
			if err != nil {
				return err
			}
			encoded, err := encryptMirrorSecret(newKey, plain)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value=? WHERE name=?`, encoded, secret.name); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE cache_state SET suppress_journal=0 WHERE id=1`); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE cache_state SET offline=? WHERE id=1`, offline)
		return err
	}); err != nil {
		return err
	}
	r.secretKey = append([]byte(nil), newKey...)
	setMirrorSecretKey(newKey)
	return nil
}

func containsReplicaTable(table string) bool {
	for _, candidate := range replicaTables {
		if candidate == table {
			return true
		}
	}
	return false
}

func readJournalRemoteRow(ctx context.Context, tx *sql.Tx, entry mirrorJournalEntry, info replicaTableInfo) (map[string]any, bool, error) {
	var key map[string]any
	if err := json.Unmarshal([]byte(entry.rowKey), &key); err != nil {
		return nil, false, fmt.Errorf("decode journal key: %w", err)
	}
	where, args, err := journalKeyWhere(key, info.primaryKeys)
	if err != nil {
		return nil, false, err
	}
	values := make([]any, len(info.columns))
	dest := make([]any, len(info.columns))
	for i := range values {
		dest[i] = &values[i]
	}
	err = tx.QueryRowContext(ctx, `SELECT `+strings.Join(quoteSQLIdentifiers(info.columns), ",")+` FROM `+entry.table+` WHERE `+where, args...).Scan(dest...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	row := make(map[string]any, len(values))
	for i, value := range values {
		if bytes, ok := value.([]byte); ok {
			value = append([]byte(nil), bytes...)
		}
		row[info.columns[i]] = value
	}
	return row, true, nil
}

func journalKeyWhere(key map[string]any, primaryKeys []string) (string, []any, error) {
	conditions := make([]string, 0, len(primaryKeys))
	args := make([]any, 0, len(primaryKeys))
	for _, column := range primaryKeys {
		value, exists := key[column]
		if !exists {
			return "", nil, fmt.Errorf("journal key is missing primary key %q", column)
		}
		conditions = append(conditions, quoteSQLiteIdentifier(column)+`=?`)
		args = append(args, value)
	}
	return strings.Join(conditions, ` AND `), args, nil
}

func journalBaselineMatches(entry mirrorJournalEntry, info replicaTableInfo, remote map[string]any, exists bool) bool {
	if entry.op == "insert" {
		return !exists
	}
	if !exists {
		return false
	}
	if info.updatedAt >= 0 {
		updatedAt := fmt.Sprint(remote[info.columns[info.updatedAt]])
		return entry.baseUpdatedAt.Valid && updatedAt == entry.baseUpdatedAt.String
	}
	if !entry.baseRow.Valid {
		return false
	}
	var base map[string]any
	if json.Unmarshal([]byte(entry.baseRow.String), &base) != nil {
		return false
	}
	for _, column := range info.columns {
		if !equivalentJournalValue(base[column], remote[column]) {
			return false
		}
	}
	return true
}

func equivalentJournalValue(left, right any) bool {
	if raw, ok := right.([]byte); ok {
		if encoded, ok := left.(string); ok {
			if decoded, err := base64.StdEncoding.DecodeString(encoded); err == nil && bytes.Equal(decoded, raw) {
				return true
			}
			return encoded == string(raw)
		}
		right = string(raw)
	}
	if number, ok := left.(json.Number); ok {
		return number.String() == fmt.Sprint(right)
	}
	if leftTime, ok := journalTime(left); ok {
		if rightTime, ok := journalTime(right); ok {
			return leftTime.Equal(rightTime)
		}
	}
	return fmt.Sprint(left) == fmt.Sprint(right)
}

func journalTime(value any) (time.Time, bool) {
	if timestamp, ok := value.(time.Time); ok {
		return timestamp.UTC(), true
	}
	text, ok := value.(string)
	if !ok {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999Z07:00", "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
		if timestamp, err := time.Parse(layout, text); err == nil {
			return timestamp.UTC(), true
		}
	}
	return time.Time{}, false
}

func applyJournalEntry(ctx context.Context, tx *sql.Tx, entry mirrorJournalEntry, info replicaTableInfo) error {
	var key map[string]any
	if err := json.Unmarshal([]byte(entry.rowKey), &key); err != nil {
		return err
	}
	where, args, err := journalKeyWhere(key, info.primaryKeys)
	if err != nil {
		return err
	}
	if entry.op == "delete" {
		_, err := tx.ExecContext(ctx, `DELETE FROM `+entry.table+` WHERE `+where, args...)
		return err
	}
	var row map[string]any
	if !entry.rowData.Valid || json.Unmarshal([]byte(entry.rowData.String), &row) != nil {
		return fmt.Errorf("decode journal row for %s", entry.table)
	}
	values := make([]any, len(info.columns))
	for i, column := range info.columns {
		values[i] = row[column]
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(info.columns)), ",")
	statement := `INSERT INTO ` + entry.table + ` (` + strings.Join(quoteSQLIdentifiers(info.columns), ",") + `) VALUES (` + placeholders + `)`
	if len(info.primaryKeys) > 0 {
		keys := quoteSQLIdentifiers(info.primaryKeys)
		keySet := make(map[string]struct{}, len(info.primaryKeys))
		for _, column := range info.primaryKeys {
			keySet[strings.ToLower(column)] = struct{}{}
		}
		updates := make([]string, 0, len(info.columns)-len(info.primaryKeys))
		for _, column := range info.columns {
			if _, isKey := keySet[strings.ToLower(column)]; !isKey {
				quoted := quoteSQLiteIdentifier(column)
				updates = append(updates, quoted+`=excluded.`+quoted)
			}
		}
		statement += ` ON CONFLICT (` + strings.Join(keys, ",") + `) DO UPDATE SET ` + strings.Join(updates, ",")
	}
	_, err = tx.ExecContext(ctx, statement, values...)
	return err
}

func insertSyncConflictAudit(ctx context.Context, tx *sql.Tx, entry mirrorJournalEntry, info replicaTableInfo, remote map[string]any, exists bool) error {
	var remoteUpdatedAt any
	if exists && info.updatedAt >= 0 {
		remoteUpdatedAt = remote[info.columns[info.updatedAt]]
	}
	details, err := json.Marshal(map[string]any{
		"table": entry.table, "row_key": entry.rowKey,
		"local_updated_at": nullStringValue(entry.baseUpdatedAt), "remote_updated_at": remoteUpdatedAt,
	})
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_log(level,category,action,target_type,target_id,details,success) VALUES('warn','database','database.sync_conflict',?,?,?,0)`, entry.table, entry.rowKey, string(details))
	return err
}

func nullStringValue(value sql.NullString) any {
	if !value.Valid {
		return nil
	}
	return value.String
}

func (r *databaseReplica) setJournalCapture(ctx context.Context, enabled bool) error {
	return r.cache.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE cache_state SET offline=? WHERE id=1`, boolToInt(enabled))
		return err
	})
}

func (r *databaseReplica) readWatermark(ctx context.Context, table string) (string, error) {
	var watermark string
	err := r.cache.readDB.QueryRowContext(ctx, `SELECT watermark FROM cache_meta WHERE table_name=?`, table).Scan(&watermark)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read cache watermark for %s: %w", table, err)
	}
	return watermark, nil
}

func replicaWatermarkValue(value any) string {
	switch typed := value.(type) {
	case time.Time:
		return typed.UTC().Format("2006-01-02 15:04:05.999999999")
	case []byte:
		return string(typed)
	case string:
		return typed
	default:
		return fmt.Sprint(value)
	}
}

func writeReplicaRowsTx(ctx context.Context, tx *sql.Tx, table string, info replicaTableInfo, rows [][]any) error {
	if len(info.columns) == 0 || len(rows) == 0 {
		return nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(info.columns)), ",")
	quotedColumns := quoteSQLIdentifiers(info.columns)
	statement := `INSERT INTO ` + table + ` (` + strings.Join(quotedColumns, ",") + `) VALUES (` + placeholders + `)`
	if len(info.primaryKeys) > 0 && info.updatedAt >= 0 {
		quotedKeys := quoteSQLIdentifiers(info.primaryKeys)
		updateColumns := make([]string, 0, len(info.columns)-len(info.primaryKeys))
		keySet := make(map[string]struct{}, len(info.primaryKeys))
		for _, key := range info.primaryKeys {
			keySet[strings.ToLower(key)] = struct{}{}
		}
		for _, column := range info.columns {
			if _, isKey := keySet[strings.ToLower(column)]; !isKey {
				quoted := quoteSQLIdentifiers([]string{column})[0]
				updateColumns = append(updateColumns, quoted+`=excluded.`+quoted)
			}
		}
		statement += ` ON CONFLICT (` + strings.Join(quotedKeys, ",") + `) `
		if len(updateColumns) == 0 {
			statement += `DO NOTHING`
		} else {
			statement += `DO UPDATE SET ` + strings.Join(updateColumns, ",")
		}
	}
	for _, row := range rows {
		if _, err := tx.ExecContext(ctx, statement, row...); err != nil {
			return err
		}
	}
	return nil
}

func deleteReplicaRowsTx(ctx context.Context, tx *sql.Tx, table string, primaryKeys []string, rows [][]any) error {
	if len(primaryKeys) == 0 {
		if len(rows) == 0 {
			_, err := tx.ExecContext(ctx, `DELETE FROM `+table)
			return err
		}
		return fmt.Errorf("cannot delete rows from %s without primary keys", table)
	}
	if len(rows) == 0 {
		return nil
	}
	quotedKeys := quoteSQLIdentifiers(primaryKeys)
	conditions := make([]string, len(quotedKeys))
	for i, key := range quotedKeys {
		conditions[i] = key + `=?`
	}
	statement := `DELETE FROM ` + table + ` WHERE ` + strings.Join(conditions, ` AND `)
	for _, row := range rows {
		if _, err := tx.ExecContext(ctx, statement, row...); err != nil {
			return err
		}
	}
	return nil
}

type replicaTableInfo struct {
	columns     []string
	types       []string
	primaryKeys []string
	updatedAt   int
}

func (r *databaseReplica) remoteTableInfo(ctx context.Context, table string) (info replicaTableInfo, retErr error) {
	rows, err := r.primary.readDB.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return replicaTableInfo{}, err
	}
	defer func() {
		if err := rows.Close(); retErr == nil {
			retErr = err
		}
	}()
	info = replicaTableInfo{updatedAt: -1}
	var keys []struct {
		order int
		name  string
	}
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
			return replicaTableInfo{}, err
		}
		lowerName := strings.ToLower(name)
		if strings.HasPrefix(lowerName, "active_primary_") || strings.HasPrefix(lowerName, "active_linked_") {
			continue
		}
		info.columns = append(info.columns, name)
		info.types = append(info.types, kind)
		if strings.EqualFold(name, "updated_at") {
			info.updatedAt = len(info.columns) - 1
		}
		if primaryKey > 0 {
			keys = append(keys, struct {
				order int
				name  string
			}{order: primaryKey, name: name})
		}
	}
	if err := rows.Err(); err != nil {
		return replicaTableInfo{}, err
	}
	for order := 1; order <= len(keys); order++ {
		for _, key := range keys {
			if key.order == order {
				info.primaryKeys = append(info.primaryKeys, key.name)
			}
		}
	}
	return info, nil
}

func (r *databaseReplica) readRemoteTable(ctx context.Context, table string, info replicaTableInfo, watermark string) (columns []string, result [][]any, retErr error) {
	query := `SELECT ` + strings.Join(quoteSQLIdentifiers(info.columns), ",") + ` FROM ` + table
	var args []any
	if watermark != "" && info.updatedAt >= 0 {
		query += ` WHERE updated_at >= ?`
		args = append(args, watermark)
	}
	rows, err := r.primary.readDB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err := rows.Close(); retErr == nil {
			retErr = err
		}
	}()
	columns, err = rows.Columns()
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		values := make([]any, len(columns))
		dest := make([]any, len(columns))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, nil, err
		}
		for i, value := range values {
			if raw, ok := value.([]byte); ok {
				values[i] = mirrorValueForSQLite(raw, info.types[i])
			}
		}
		result = append(result, values)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return columns, result, nil
}

func mirrorValueForSQLite(value []byte, databaseType string) any {
	typeName := strings.ToLower(strings.TrimSpace(databaseType))
	if strings.Contains(typeName, "blob") || strings.Contains(typeName, "binary") || typeName == "bytea" || typeName == "image" {
		return append([]byte(nil), value...)
	}
	return string(value)
}

func (r *databaseReplica) staleCacheRows(ctx context.Context, table string, primaryKeys []string) ([][]any, error) {
	quotedKeys := quoteSQLIdentifiers(primaryKeys)
	remoteRows, err := r.primary.readDB.QueryContext(ctx, `SELECT `+strings.Join(quotedKeys, ",")+` FROM `+table)
	if err != nil {
		return nil, err
	}
	remoteSet := make(map[string]struct{})
	for remoteRows.Next() {
		values := make([]any, len(primaryKeys))
		dest := make([]any, len(primaryKeys))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := remoteRows.Scan(dest...); err != nil {
			_ = remoteRows.Close()
			return nil, err
		}
		remoteSet[replicaKey(values)] = struct{}{}
	}
	if err := remoteRows.Err(); err != nil {
		_ = remoteRows.Close()
		return nil, err
	}
	if err := remoteRows.Close(); err != nil {
		return nil, err
	}
	localRows, err := r.cache.readDB.QueryContext(ctx, `SELECT `+strings.Join(quotedKeys, ",")+` FROM `+table)
	if err != nil {
		return nil, err
	}
	var stale [][]any
	for localRows.Next() {
		values := make([]any, len(primaryKeys))
		dest := make([]any, len(primaryKeys))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := localRows.Scan(dest...); err != nil {
			_ = localRows.Close()
			return nil, err
		}
		if _, exists := remoteSet[replicaKey(values)]; !exists {
			stale = append(stale, values)
		}
	}
	if err := localRows.Err(); err != nil {
		_ = localRows.Close()
		return nil, err
	}
	if err := localRows.Close(); err != nil {
		return nil, err
	}
	return stale, nil
}

func (r *databaseReplica) cacheKeys(ctx context.Context, table string, primaryKeys []string) (keys [][]any, retErr error) {
	quotedKeys := quoteSQLIdentifiers(primaryKeys)
	rows, err := r.cache.readDB.QueryContext(ctx, `SELECT `+strings.Join(quotedKeys, ",")+` FROM `+table)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := rows.Close(); retErr == nil && err != nil {
			retErr = fmt.Errorf("close cached key rows: %w", err)
		}
	}()
	keys = make([][]any, 0)
	for rows.Next() {
		values := make([]any, len(primaryKeys))
		dest := make([]any, len(primaryKeys))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		keys = append(keys, values)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return keys, nil
}

func quoteSQLIdentifiers(names []string) []string {
	quoted := make([]string, len(names))
	for i, name := range names {
		quoted[i] = `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
	}
	return quoted
}

func replicaKey(values []any) string {
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = fmt.Sprintf("%T:%v", value, value)
	}
	return strings.Join(parts, "\x00")
}

func compareWatermark(left, right string) int {
	leftTime, leftErr := time.Parse(time.RFC3339Nano, left)
	rightTime, rightErr := time.Parse(time.RFC3339Nano, right)
	if leftErr == nil && rightErr == nil {
		if leftTime.Before(rightTime) {
			return -1
		}
		if leftTime.After(rightTime) {
			return 1
		}
		return 0
	}
	if leftNumber, leftErr := strconv.ParseFloat(left, 64); leftErr == nil {
		if rightNumber, rightErr := strconv.ParseFloat(right, 64); rightErr == nil {
			if leftNumber < rightNumber {
				return -1
			}
			if leftNumber > rightNumber {
				return 1
			}
			return 0
		}
	}
	return strings.Compare(left, right)
}
