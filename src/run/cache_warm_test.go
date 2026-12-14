package run

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/apimgr/ipgaze/src/blocklist"
	"github.com/apimgr/ipgaze/src/cache"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/geoip"
)

type testGeoIPInfo []geoip.DatabaseInfo

func (info testGeoIPInfo) GetDatabaseInfo() []geoip.DatabaseInfo { return info }

func TestWarmDerivedCacheStoresMetadataOnly(t *testing.T) {
	ctx := context.Background()
	backend, err := cache.NewCache(config.CacheConfig{Type: "memory"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })

	listDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(listDir, "test.txt"), []byte("192.0.2.1\n192.0.2.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lookup := &blocklist.Lookup{}
	if err := lookup.LoadDir(listDir); err != nil {
		t.Fatal(err)
	}
	geoInfo := testGeoIPInfo{{File: "origin-asn.mmdb", DatabaseType: "test-asn", BuildEpoch: 123, Size: 456}}
	warmDerivedCache(ctx, backend, lookup, geoInfo)

	blocklistJSON, err := backend.Get(ctx, "security:blocklist")
	if err != nil {
		t.Fatal(err)
	}
	var blocklistValue map[string]json.RawMessage
	if err := json.Unmarshal(blocklistJSON, &blocklistValue); err != nil {
		t.Fatal(err)
	}
	var rules int
	if err := json.Unmarshal(blocklistValue["total_rules"], &rules); err != nil || rules != 2 {
		t.Fatalf("cached total_rules = %d, error = %v; want 2", rules, err)
	}
	if _, containsRules := blocklistValue["rules"]; containsRules {
		t.Fatal("blocklist cache must not contain raw rules")
	}

	geoJSON, err := backend.Get(ctx, "geoip:info")
	if err != nil {
		t.Fatal(err)
	}
	var geoValue struct {
		Databases []geoip.DatabaseInfo `json:"databases"`
	}
	if err := json.Unmarshal(geoJSON, &geoValue); err != nil {
		t.Fatal(err)
	}
	if len(geoValue.Databases) != 1 || geoValue.Databases[0] != geoInfo[0] {
		t.Fatalf("cached GeoIP metadata = %+v, want %+v", geoValue.Databases, geoInfo)
	}
}
