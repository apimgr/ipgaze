package db

import (
	"context"
	"testing"
)

func TestRequestStatsPersistTotalsAndRollingHourlyBuckets(t *testing.T) {
	store, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := EnsureSchema(store); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`INSERT INTO server_state(key, value) VALUES (?, ?)`, "healthXrequestYhourZ75", "99"); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if err := store.FlushRequestStats(ctx, 5, map[int64]int64{76: 2, 78: 2, 100: 1}, 77); err != nil {
		t.Fatalf("first FlushRequestStats: %v", err)
	}
	if err := store.FlushRequestStats(ctx, 3, map[int64]int64{78: 1, 101: 2}, 78); err != nil {
		t.Fatalf("second FlushRequestStats: %v", err)
	}
	total, buckets, err := store.LoadRequestStats(ctx, 78, 101)
	if err != nil {
		t.Fatalf("LoadRequestStats: %v", err)
	}
	if total != 8 {
		t.Errorf("persisted total = %d, want 8", total)
	}
	if len(buckets) != 3 || buckets[78] != 3 || buckets[100] != 1 || buckets[101] != 2 {
		t.Errorf("persisted rolling buckets = %#v, want hours 78=3, 100=1, 101=2", buckets)
	}
	var stale int
	if err := store.QueryRow(`SELECT COUNT(*) FROM server_state WHERE key = ?`, requestStatsHourPrefix+"76").Scan(&stale); err != nil {
		t.Fatal(err)
	}
	if stale != 0 {
		t.Errorf("stale hourly bucket remains in persistent state")
	}
	var unrelated int
	if err := store.QueryRow(`SELECT COUNT(*) FROM server_state WHERE key = ?`, "healthXrequestYhourZ75").Scan(&unrelated); err != nil {
		t.Fatal(err)
	}
	if unrelated != 1 {
		t.Errorf("unrelated server state was changed")
	}
}
