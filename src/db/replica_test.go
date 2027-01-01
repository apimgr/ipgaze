package db

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
)

var replicaTestEncryptionKey = []byte("01234567890123456789012345678901")

func TestMirrorValueForSQLitePreservesTextAndBinaryTypes(t *testing.T) {
	text := mirrorValueForSQLite([]byte("owner-id"), "varchar")
	if value, ok := text.(string); !ok || value != "owner-id" {
		t.Fatalf("text mirror value = %#v, want string owner-id", text)
	}
	binary := mirrorValueForSQLite([]byte{0, 1, 255}, "varbinary")
	if value, ok := binary.([]byte); !ok || len(value) != 3 || value[2] != 255 {
		t.Fatalf("binary mirror value = %#v, want original bytes", binary)
	}
}

func TestEquivalentJournalValueNormalizesRemoteTypes(t *testing.T) {
	timestamp := time.Date(2026, time.December, 13, 12, 30, 45, 123456000, time.UTC)
	encodedTimestamp, err := json.Marshal(timestamp)
	if err != nil {
		t.Fatal("marshal journal timestamp:", err)
	}
	var journalTimestamp any
	if err := json.Unmarshal(encodedTimestamp, &journalTimestamp); err != nil {
		t.Fatal("unmarshal journal timestamp:", err)
	}
	if !equivalentJournalValue(journalTimestamp, timestamp.In(time.FixedZone("UTC-5", -5*60*60))) {
		t.Fatal("equivalent timestamp encodings were treated as a mirror conflict")
	}

	secret := []byte{0, 1, 2, 255}
	if !equivalentJournalValue(base64.StdEncoding.EncodeToString(secret), secret) {
		t.Fatal("JSON base64 and driver binary encodings were treated as a mirror conflict")
	}
	if equivalentJournalValue(base64.StdEncoding.EncodeToString(secret), []byte{0, 1, 2, 254}) {
		t.Fatal("different binary values were treated as equal")
	}
}

func TestReplicaWatermarkValueNormalizesSQLTimestamps(t *testing.T) {
	timestamp := time.Date(2038, time.January, 19, 3, 14, 8, 123456789, time.FixedZone("UTC-5", -5*60*60))
	if got, want := replicaWatermarkValue(timestamp), "2038-01-19 08:14:08.123456789"; got != want {
		t.Fatalf("timestamp watermark = %q, want %q", got, want)
	}
	if got := replicaWatermarkValue([]byte("2038-01-19T08:14:08Z")); got != "2038-01-19T08:14:08Z" {
		t.Fatalf("text watermark = %q", got)
	}
	if got := replicaWatermarkValue(int64(253402300799)); got != "253402300799" {
		t.Fatalf("numeric watermark = %q", got)
	}
}

func TestDatabaseMirrorReportsDegradedUntilFullSyncCompletes(t *testing.T) {
	primary, err := OpenSQLite(filepath.Join(t.TempDir(), "primary.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = primary.Close() })
	if err := EnsureSchema(primary); err != nil {
		t.Fatal(err)
	}
	replica, err := newDatabaseReplica(primary, config.DefaultDatabaseCacheConfig(), t.TempDir(), config.DefaultDatabasePoolConfig(), replicaTestEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	primary.replica = replica
	t.Cleanup(replica.close)
	schemaRows, err := replica.cache.QueryContext(context.Background(), `PRAGMA table_info(cache_state)`)
	if err != nil {
		t.Fatalf("read cache state schema: %v", err)
	}
	defer schemaRows.Close()
	cacheStateColumns := make(map[string]bool)
	for schemaRows.Next() {
		var index, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := schemaRows.Scan(&index, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatalf("scan cache state schema: %v", err)
		}
		cacheStateColumns[name] = true
	}
	if err := schemaRows.Err(); err != nil {
		t.Fatalf("iterate cache state schema: %v", err)
	}
	for _, column := range []string{"dirty", "offline", "suppress_journal"} {
		if !cacheStateColumns[column] {
			t.Errorf("cache state schema is missing %q", column)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := replica.sync(ctx); err != nil {
		t.Fatalf("sync initial snapshot: %v", err)
	}
	var events []DatabaseStateEvent
	primary.SetDatabaseStateHandler(func(event DatabaseStateEvent) { events = append(events, event) })
	replica.setOffline(true, errors.New("test outage"))
	if err := primary.ProbeContext(ctx); err != nil {
		t.Fatalf("probe during outage simulation: %v", err)
	}
	if !primary.DatabaseFallback() || len(events) != 1 || !events[0].Degraded {
		t.Fatalf("successful probe cleared degraded state or missed transition: fallback=%t events=%+v", primary.DatabaseFallback(), events)
	}
	if err := primary.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO owners(id) VALUES(?)`, "owner-replayed")
		return err
	}); err != nil {
		t.Fatalf("write to offline mirror: %v", err)
	}
	if err := replica.sync(ctx); err != nil {
		t.Fatalf("complete recovery sync: %v", err)
	}
	if primary.DatabaseFallback() || len(events) != 2 || events[1].Degraded {
		t.Fatalf("full sync did not report recovery: fallback=%t events=%+v", primary.DatabaseFallback(), events)
	}
	if events[1].ReplayedWrites != 1 || events[1].Conflicts != 0 {
		t.Fatalf("recovery counters = %+v, want one replay and no conflicts", events[1])
	}
}

func TestDatabaseReplicaSyncReadAndWriteThrough(t *testing.T) {
	primary, err := OpenSQLite(filepath.Join(t.TempDir(), "primary.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = primary.Close() })
	if err := EnsureSchema(primary); err != nil {
		t.Fatal(err)
	}
	if _, err := primary.Exec(`INSERT INTO owners(id) VALUES(?)`, "owner-a"); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	replica, err := newDatabaseReplica(primary, config.DefaultDatabaseCacheConfig(), root, config.DefaultDatabasePoolConfig(), replicaTestEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	primary.replica = replica
	t.Cleanup(replica.close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := replica.sync(ctx); err != nil {
		t.Fatalf("sync initial snapshot: %v", err)
	}
	if replica.dirty.Load() {
		t.Fatal("successful sync left cache dirty")
	}
	var owner string
	if err := replica.cache.QueryRow(`SELECT id FROM owners WHERE id=?`, "owner-a").Scan(&owner); err != nil {
		t.Fatalf("read synced owner: %v", err)
	}
	if !replica.useCache(`SELECT id FROM owners WHERE id=?`) {
		t.Fatal("fresh owners table was not cache eligible")
	}
	if err := primary.Write(ctx, func(*sql.Tx) error { return errors.New("rejected remote write") }); err == nil {
		t.Fatal("rejected write unexpectedly succeeded")
	}
	if replica.dirty.Load() || !replica.useCache(`SELECT id FROM owners`) {
		t.Fatal("rejected write changed or invalidated the local cache")
	}
	if replica.useCache(`SELECT key FROM rate_limits`) || !replica.useCache(`SELECT value FROM app_secrets`) || replica.useCache(`SELECT value FROM unknown_table`) {
		t.Fatal("excluded or unknown table was cache eligible")
	}

	if _, err := primary.Exec(`UPDATE owners SET last_seen_at=? WHERE id=?`, 123, "owner-a"); err != nil {
		t.Fatalf("write through primary: %v", err)
	}
	var lastSeen int
	if err := replica.cache.QueryRow(`SELECT last_seen_at FROM owners WHERE id=?`, "owner-a").Scan(&lastSeen); err != nil {
		t.Fatalf("read refreshed cache: %v", err)
	}
	if lastSeen != 123 {
		t.Fatalf("cached last_seen_at = %d, want 123", lastSeen)
	}

	replica.maxAge = -time.Second
	if replica.useCache(`SELECT id FROM owners`) {
		t.Fatal("stale table was cache eligible")
	}
	replica.maxAge = time.Hour
	replica.setOffline(true, errors.New("test outage"))
	if !replica.useCache(`SELECT id FROM owners`) {
		t.Fatal("fresh cache was not available while remote was offline")
	}
	rows, err := primary.QueryContext(ctx, `SELECT id FROM owners WHERE id=?`, "owner-a")
	if err != nil {
		t.Fatalf("offline read fallback: %v", err)
	}
	if !rows.Next() {
		t.Fatal("offline cache fallback returned no owner")
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(filepath.Join(root, "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("cache file permissions = %04o, want 0600", info.Mode().Perm())
	}
	if err := replica.invalidate(); err != nil {
		t.Fatalf("persist dirty state: %v", err)
	}
	replica.close()
	reopened, err := newDatabaseReplica(primary, config.DefaultDatabaseCacheConfig(), root, config.DefaultDatabasePoolConfig(), replicaTestEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reopened.close)
	if reopened.hasFreshSnapshot() || reopened.useCache(`SELECT id FROM owners`) {
		t.Fatal("cache with a persisted dirty marker was served after restart")
	}
}

func TestDatabaseReplicaMetadataQueriesHonorCanceledContexts(t *testing.T) {
	primary, err := OpenSQLite(filepath.Join(t.TempDir(), "primary.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = primary.Close() })
	if err := EnsureSchema(primary); err != nil {
		t.Fatal(err)
	}
	replica, err := newDatabaseReplica(primary, config.DefaultDatabaseCacheConfig(), t.TempDir(), config.DefaultDatabasePoolConfig(), replicaTestEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	primary.replica = replica
	t.Cleanup(replica.close)
	syncCtx, syncCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := replica.sync(syncCtx); err != nil {
		syncCancel()
		t.Fatalf("sync initial snapshot: %v", err)
	}
	syncCancel()
	if !replica.hasSnapshot() || !replica.hasFreshSnapshot() || !replica.useCache(`SELECT id FROM owners`) {
		t.Fatal("synced replica was not available for the metadata query checks")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if replica.hasSnapshotContext(ctx) || replica.hasFreshSnapshotContext(ctx) || replica.useCacheContext(ctx, `SELECT id FROM owners`) {
		t.Fatal("canceled context was ignored by replica metadata queries")
	}
	if err := primary.RotateMirrorEncryptionKeyContext(ctx, []byte("abcdefghijklmnopqrstuvwxyz123456")); !errors.Is(err, context.Canceled) {
		t.Fatalf("RotateMirrorEncryptionKeyContext() error = %v, want context.Canceled", err)
	}
}

func TestDatabaseReplicaEncryptsAppSecretsAndReplaysOfflineChanges(t *testing.T) {
	primary, err := OpenSQLite(filepath.Join(t.TempDir(), "primary.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = primary.Close() })
	if err := EnsureSchema(primary); err != nil {
		t.Fatal(err)
	}
	original := "enc:v1:application-layer-ciphertext"
	updatedAt := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := primary.Exec(`INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, "mirror_test", original, updatedAt); err != nil {
		t.Fatal(err)
	}
	replica, err := newDatabaseReplica(primary, config.DefaultDatabaseCacheConfig(), t.TempDir(), config.DefaultDatabasePoolConfig(), replicaTestEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	primary.replica = replica
	t.Cleanup(replica.close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := replica.sync(ctx); err != nil {
		t.Fatalf("sync initial snapshot: %v", err)
	}
	var stored string
	if err := replica.cache.QueryRow(`SELECT value FROM app_secrets WHERE name=?`, "mirror_test").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored, "enc:v1:") || strings.Contains(stored, original) {
		t.Fatalf("mirror app_secrets value is not encrypted")
	}
	if err := primary.QueryRow(`SELECT value FROM app_secrets WHERE name=?`, "mirror_test").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != original {
		t.Fatalf("cache read changed an application-encrypted value")
	}
	replica.setOffline(true, errors.New("test outage"))
	updated := "mirror-secret-updated"
	updatedAt = time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano)
	if err := primary.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value=?,updated_at=? WHERE name=?`, updated, updatedAt, "mirror_test")
		return err
	}); err != nil {
		t.Fatalf("write offline secret: %v", err)
	}
	if err := primary.QueryRow(`SELECT value FROM app_secrets WHERE name=?`, "mirror_test").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != updated {
		t.Fatalf("degraded app_secrets read = %q, want plaintext %q", stored, updated)
	}
	var journalCount int
	if err := replica.cache.QueryRow(`SELECT COUNT(*) FROM mirror_journal`).Scan(&journalCount); err != nil {
		t.Fatal(err)
	}
	if journalCount != 1 {
		t.Fatalf("offline secret update generated %d journal entries, want 1", journalCount)
	}
	var journalData string
	if err := replica.cache.QueryRow(`SELECT row_data FROM mirror_journal`).Scan(&journalData); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(journalData, updated) || !strings.Contains(journalData, "enc:v1:") {
		t.Fatal("mirror journal contains plaintext app_secrets data")
	}
	var journalBase string
	if err := replica.cache.QueryRow(`SELECT base_row FROM mirror_journal`).Scan(&journalBase); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(journalBase, original) || !strings.Contains(journalBase, "enc:v1:") {
		t.Fatal("mirror journal baseline contains plaintext app_secrets data")
	}
	for i := 0; i < 100; i++ {
		name := "replay_seed_" + strconv.Itoa(i)
		if err := primary.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, name, name, updatedAt)
			return err
		}); err != nil {
			t.Fatalf("seed replay journal: %v", err)
		}
	}
	syncDone := make(chan error, 1)
	go func() { syncDone <- replica.sync(ctx) }()
	replayDeadline := time.After(5 * time.Second)
	for !replica.replaying.Load() {
		select {
		case err := <-syncDone:
			t.Fatalf("recovery finished before replay write: %v", err)
		case <-replayDeadline:
			t.Fatal("recovery did not enter journal replay")
		case <-time.After(time.Millisecond):
		}
	}
	if err := primary.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, "during_replay", "replay-write", updatedAt)
		return err
	}); err != nil {
		t.Fatalf("write during replay: %v", err)
	}
	if err := <-syncDone; err != nil {
		t.Fatalf("recover encrypted secret journal: %v", err)
	}
	var replayed string
	if err := primary.readDB.QueryRow(`SELECT value FROM app_secrets WHERE name=?`, "during_replay").Scan(&replayed); err != nil {
		t.Fatal(err)
	}
	if replayed != "replay-write" {
		t.Fatalf("write made during replay = %q, want replay-write", replayed)
	}
	if err := primary.QueryRow(`SELECT value FROM app_secrets WHERE name=?`, "mirror_test").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != updated {
		t.Fatalf("remote app_secrets value = %q, want %q", stored, updated)
	}
	newKey := []byte("abcdefghijklmnopqrstuvwxyz123456")
	if err := primary.RotateMirrorEncryptionKey(newKey); err != nil {
		t.Fatalf("rotate mirror encryption key: %v", err)
	}
	if err := primary.QueryRow(`SELECT value FROM app_secrets WHERE name=?`, "mirror_test").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != updated {
		t.Fatalf("app_secrets read after key rotation = %q, want %q", stored, updated)
	}
}

func TestDatabaseReplicaOfflineWriteIsJournaledAtomically(t *testing.T) {
	primary, err := OpenSQLite(filepath.Join(t.TempDir(), "primary.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = primary.Close() })
	if err := EnsureSchema(primary); err != nil {
		t.Fatal(err)
	}
	replica, err := newDatabaseReplica(primary, config.DefaultDatabaseCacheConfig(), t.TempDir(), config.DefaultDatabasePoolConfig(), replicaTestEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	primary.replica = replica
	t.Cleanup(replica.close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := replica.sync(ctx); err != nil {
		t.Fatalf("sync initial snapshot: %v", err)
	}
	replica.setOffline(true, errors.New("test outage"))
	if err := primary.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO owners(id) VALUES(?)`, "owner-offline")
		return err
	}); err != nil {
		t.Fatalf("write through offline mirror: %v", err)
	}
	var owner string
	if err := replica.cache.QueryRow(`SELECT id FROM owners WHERE id=?`, "owner-offline").Scan(&owner); err != nil || owner != "owner-offline" {
		t.Fatalf("offline mirror row = %q, err = %v", owner, err)
	}
	var count int
	var op, baseUpdatedAt, baseRow string
	if err := replica.cache.QueryRow(`SELECT COUNT(*), MIN(op), MIN(COALESCE(base_updated_at,'')), MIN(COALESCE(base_row,'')) FROM mirror_journal`).Scan(&count, &op, &baseUpdatedAt, &baseRow); err != nil {
		t.Fatal(err)
	}
	if count != 1 || op != "insert" || baseUpdatedAt != "" || baseRow != "" {
		t.Fatalf("journal state = (%d, %q, %q, %q), want one insert with null baseline", count, op, baseUpdatedAt, baseRow)
	}
	if err := primary.readDB.QueryRow(`SELECT COUNT(*) FROM owners WHERE id=?`, "owner-offline").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("offline mirror write unexpectedly changed the remote primary")
	}
	if err := replica.sync(ctx); err != nil {
		t.Fatalf("replay offline journal and complete full sync: %v", err)
	}
	if err := primary.readDB.QueryRow(`SELECT COUNT(*) FROM owners WHERE id=?`, "owner-offline").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("journal replay did not apply the offline insert to the remote primary")
	}
	if err := replica.cache.QueryRow(`SELECT COUNT(*) FROM mirror_journal`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 || replica.offline.Load() {
		t.Fatalf("post-recovery state has %d journal entries and offline=%v", count, replica.offline.Load())
	}
}

func TestDatabaseReplicaJournalConflictKeepsRemoteRow(t *testing.T) {
	primary, err := OpenSQLite(filepath.Join(t.TempDir(), "primary.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = primary.Close() })
	if err := EnsureSchema(primary); err != nil {
		t.Fatal(err)
	}
	if _, err := primary.Exec(`INSERT INTO owners(id,last_seen_at) VALUES(?,?)`, "owner-conflict", 10); err != nil {
		t.Fatal(err)
	}
	replica, err := newDatabaseReplica(primary, config.DefaultDatabaseCacheConfig(), t.TempDir(), config.DefaultDatabasePoolConfig(), replicaTestEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	primary.replica = replica
	t.Cleanup(replica.close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := replica.sync(ctx); err != nil {
		t.Fatalf("sync initial snapshot: %v", err)
	}
	replica.setOffline(true, errors.New("test outage"))
	if err := primary.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE owners SET last_seen_at=? WHERE id=?`, 20, "owner-conflict")
		return err
	}); err != nil {
		t.Fatalf("write offline owner update: %v", err)
	}
	if _, err := primary.writeDB.ExecContext(ctx, `UPDATE owners SET last_seen_at=? WHERE id=?`, 30, "owner-conflict"); err != nil {
		t.Fatalf("simulate concurrent remote update: %v", err)
	}
	if err := replica.sync(ctx); err != nil {
		t.Fatalf("replay conflicted journal and complete full sync: %v", err)
	}
	var lastSeen int
	if err := primary.readDB.QueryRowContext(ctx, `SELECT last_seen_at FROM owners WHERE id=?`, "owner-conflict").Scan(&lastSeen); err != nil {
		t.Fatal(err)
	}
	if lastSeen != 30 {
		t.Fatalf("remote last_seen_at = %d, want remote value 30", lastSeen)
	}
	var conflicts int
	if err := primary.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action='database.sync_conflict' AND target_id=?`, `{"id":"owner-conflict"}`).Scan(&conflicts); err != nil {
		t.Fatal(err)
	}
	if conflicts != 1 {
		t.Fatalf("database.sync_conflict audit events = %d, want 1", conflicts)
	}
}

func TestDatabaseReplicaKeepsFreshCacheWhenRemoteSyncFails(t *testing.T) {
	primary, err := OpenSQLite(filepath.Join(t.TempDir(), "primary.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = primary.Close() })
	if err := EnsureSchema(primary); err != nil {
		t.Fatal(err)
	}
	if _, err := primary.Exec(`INSERT INTO owners(id) VALUES(?)`, "owner-a"); err != nil {
		t.Fatal(err)
	}
	replica, err := newDatabaseReplica(primary, config.DefaultDatabaseCacheConfig(), t.TempDir(), config.DefaultDatabasePoolConfig(), replicaTestEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	primary.replica = replica
	t.Cleanup(replica.close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := replica.sync(ctx); err != nil {
		t.Fatalf("sync initial snapshot: %v", err)
	}
	if err := primary.writeDB.Close(); err != nil {
		t.Fatal(err)
	}
	if err := replica.sync(ctx); err == nil {
		t.Fatal("sync unexpectedly succeeded after the remote writer closed")
	}
	if !replica.offline.Load() || replica.dirty.Load() || !primary.OfflineReadOnly() {
		t.Fatal("remote outage did not preserve a clean offline read-only cache")
	}
	if !replica.useCache(`SELECT id FROM owners`) {
		t.Fatal("fresh cache was bypassed after failed offline sync")
	}
}

func TestStartupIntegrityFailureFallsBackToFreshMirror(t *testing.T) {
	primary, err := OpenSQLite(filepath.Join(t.TempDir(), "primary.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = primary.Close() })
	if err := EnsureSchema(primary); err != nil {
		t.Fatal(err)
	}
	replica, err := newDatabaseReplica(primary, config.DefaultDatabaseCacheConfig(), t.TempDir(), config.DefaultDatabasePoolConfig(), replicaTestEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	primary.replica = replica
	t.Cleanup(replica.close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := replica.sync(ctx); err != nil {
		t.Fatalf("sync initial snapshot: %v", err)
	}

	usingMirror, err := startFreshMirrorFallback(primary, errors.New("remote integrity check failed"))
	if err != nil {
		t.Fatalf("startFreshMirrorFallback: %v", err)
	}
	if !usingMirror || !primary.OfflineReadOnly() {
		t.Fatalf("mirror fallback = (%t, offline=%t), want true and offline read-only", usingMirror, primary.OfflineReadOnly())
	}
}

func TestDatabaseReplicaSyncReturnsWatermarkReadErrors(t *testing.T) {
	primary, err := OpenSQLite(filepath.Join(t.TempDir(), "primary.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = primary.Close() })
	if err := EnsureSchema(primary); err != nil {
		t.Fatal(err)
	}
	replica, err := newDatabaseReplica(primary, config.DefaultDatabaseCacheConfig(), t.TempDir(), config.DefaultDatabasePoolConfig(), replicaTestEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(replica.close)
	if err := replica.cache.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`DROP TABLE cache_meta`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := replica.sync(ctx); err == nil {
		t.Fatal("sync succeeded after the cache watermark table was removed")
	}
}

func TestDatabaseReplicaSyncRollsBackRowsWithMetadata(t *testing.T) {
	primary, err := OpenSQLite(filepath.Join(t.TempDir(), "primary.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = primary.Close() })
	if err := EnsureSchema(primary); err != nil {
		t.Fatal(err)
	}
	if _, err := primary.Exec(`INSERT INTO owners(id) VALUES(?)`, "owner-a"); err != nil {
		t.Fatal(err)
	}
	replica, err := newDatabaseReplica(primary, config.DefaultDatabaseCacheConfig(), t.TempDir(), config.DefaultDatabasePoolConfig(), replicaTestEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(replica.close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := replica.sync(ctx); err != nil {
		t.Fatalf("sync initial snapshot: %v", err)
	}
	var previousValue int
	if err := replica.cache.QueryRow(`SELECT last_seen_at FROM owners WHERE id=?`, "owner-a").Scan(&previousValue); err != nil {
		t.Fatal(err)
	}
	var previousSyncedAt string
	if err := replica.cache.QueryRow(`SELECT synced_at FROM cache_meta WHERE table_name=?`, "owners").Scan(&previousSyncedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := primary.writeDB.ExecContext(ctx, `UPDATE owners SET last_seen_at=last_seen_at+1 WHERE id=?`, "owner-a"); err != nil {
		t.Fatal(err)
	}
	if err := replica.cache.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TRIGGER reject_owner_metadata BEFORE UPDATE ON cache_meta WHEN OLD.table_name='owners' BEGIN SELECT RAISE(ABORT,'forced metadata failure'); END`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := replica.sync(ctx); err == nil {
		t.Fatal("sync succeeded despite the forced cache metadata failure")
	}
	var currentValue int
	if err := replica.cache.QueryRow(`SELECT last_seen_at FROM owners WHERE id=?`, "owner-a").Scan(&currentValue); err != nil {
		t.Fatal(err)
	}
	if currentValue != previousValue {
		t.Fatalf("cached owner row changed to %d after a failed batch, want prior value %d", currentValue, previousValue)
	}
	var currentSyncedAt string
	if err := replica.cache.QueryRow(`SELECT synced_at FROM cache_meta WHERE table_name=?`, "owners").Scan(&currentSyncedAt); err != nil {
		t.Fatal(err)
	}
	if currentSyncedAt != previousSyncedAt {
		t.Fatalf("owners metadata changed to %q after failed batch, want %q", currentSyncedAt, previousSyncedAt)
	}
	var previousTableSyncedAt string
	if err := replica.cache.QueryRow(`SELECT synced_at FROM cache_meta WHERE table_name=?`, "scheduler_tasks").Scan(&previousTableSyncedAt); err != nil {
		t.Fatalf("earlier table batch was not committed: %v", err)
	}
	var dirty int
	if err := replica.cache.QueryRow(`SELECT dirty FROM cache_state WHERE id=1`).Scan(&dirty); err != nil {
		t.Fatal(err)
	}
	if dirty != 1 || !replica.dirty.Load() {
		t.Fatal("failed sync did not leave the mirror dirty")
	}
}

func TestDatabaseReplicaRejectsInvalidCachePath(t *testing.T) {
	primary, err := OpenSQLite(filepath.Join(t.TempDir(), "primary.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = primary.Close() })
	if err := EnsureSchema(primary); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	path := filepath.Join(root, "not-a-directory")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultDatabaseCacheConfig()
	cfg.Path = filepath.Join(path, "cache.db")
	if _, err := newDatabaseReplica(primary, cfg, root, config.DefaultDatabasePoolConfig(), replicaTestEncryptionKey); err == nil {
		t.Fatal("expected invalid cache directory error")
	}
}

func TestDatabaseReplicaRepairsConfiguredAbsoluteParentPermissions(t *testing.T) {
	primary, err := OpenSQLite(filepath.Join(t.TempDir(), "primary.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = primary.Close() })
	if err := EnsureSchema(primary); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultDatabaseCacheConfig()
	cfg.Path = filepath.Join(root, "cache.db")
	replica, err := newDatabaseReplica(primary, cfg, t.TempDir(), config.DefaultDatabasePoolConfig(), replicaTestEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(replica.close)
	info, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("configured cache parent permissions = %04o, want 0700", info.Mode().Perm())
	}
}

func TestDatabaseReplicaUsesResolvedCacheSymlinkTarget(t *testing.T) {
	primary, err := OpenSQLite(filepath.Join(t.TempDir(), "primary.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = primary.Close() })
	if err := EnsureSchema(primary); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	targetDir := filepath.Join(root, "external")
	if err := os.Mkdir(targetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "cache.db")
	linkTarget := filepath.Join(targetDir, "mirror.db")
	if err := os.Symlink(linkTarget, link); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultDatabaseCacheConfig()
	cfg.Path = link
	replica, err := newDatabaseReplica(primary, cfg, root, config.DefaultDatabasePoolConfig(), replicaTestEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(replica.close)
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("cache symlink was replaced")
	}
	info, err = os.Stat(targetDir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("cache target directory mode = %04o, want 0700", info.Mode().Perm())
	}
	info, err = os.Stat(linkTarget)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("cache target file mode = %04o, want 0600", info.Mode().Perm())
	}
}
