package model

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestChecksInfoMarshalJSONPreservesCoreAndDatasetOrder(t *testing.T) {
	checks := ChecksInfo{
		Database: "ok", Cache: "ok", Disk: "error", Scheduler: "ok", Tor: "ok", I2P: "error",
		Datasets: []DatasetCheck{
			{Key: "geoip_country", Status: "ok"},
			{Key: "blocklist_ads", Status: "degraded"},
			{Key: "", Status: "ok"},
			{Key: "ignored", Status: "unknown"},
		},
	}
	encoded, err := json.Marshal(checks)
	if err != nil {
		t.Fatal(err)
	}
	body := string(encoded)
	keys := []string{`"database"`, `"cache"`, `"disk"`, `"scheduler"`, `"tor"`, `"i2p"`, `"geoip_country"`, `"blocklist_ads"`}
	last := -1
	for _, key := range keys {
		at := strings.Index(body, key)
		if at <= last {
			t.Fatalf("key %s is missing or out of order in %s", key, body)
		}
		last = at
	}
	if strings.Contains(body, "ignored") {
		t.Fatalf("invalid dataset status was emitted: %s", body)
	}
}

func TestChecksInfoMarshalJSONOmitsDisabledFeatureChecks(t *testing.T) {
	encoded, err := json.Marshal(ChecksInfo{Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok"})
	if err != nil {
		t.Fatal(err)
	}
	body := string(encoded)
	if strings.Contains(body, `"tor"`) || strings.Contains(body, `"i2p"`) {
		t.Fatalf("disabled feature checks should be omitted: %s", body)
	}
}

func TestHealthResponseMarshalJSONUsesCanonicalFieldOrder(t *testing.T) {
	encoded, err := json.Marshal(HealthResponse{
		Project: ProjectInfo{}, Status: "degraded", DegradedReasons: []string{"server_token_invalid"}, Version: "1.2.3", GoVersion: "go1.24",
		Build: BuildInfo{}, Uptime: "1h", Mode: "production",
		DBType: "sqlite", DBLocality: "local", Timestamp: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	body := string(encoded)
	keys := []string{`"project"`, `"status"`, `"degraded_reasons"`, `"version"`, `"go_version"`, `"build"`, `"uptime"`, `"mode"`, `"db_type"`, `"db_locality"`, `"timestamp"`, `"features"`, `"checks"`, `"stats"`}
	last := -1
	for _, key := range keys {
		at := strings.Index(body, key)
		if at <= last {
			t.Fatalf("key %s is missing or out of order in %s", key, body)
		}
		last = at
	}
}

func TestFeaturesInfoMarshalJSONUsesCanonicalFieldOrder(t *testing.T) {
	encoded, err := json.Marshal(FeaturesInfo{
		Tor:   TorInfo{Enabled: true, State: "running", Status: "healthy"},
		I2P:   I2PInfo{Enabled: true, State: "running", Status: "healthy"},
		GeoIP: "active",
		Cache: CacheInfo{Fallback: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := string(encoded)
	keys := []string{`"tor"`, `"i2p"`, `"geoip"`, `"cache"`}
	last := -1
	for _, key := range keys {
		at := strings.Index(body, key)
		if at <= last {
			t.Fatalf("key %s is missing or out of order in %s", key, body)
		}
		last = at
	}
	i2pAt := strings.Index(body, `"i2p"`)
	stateAt := strings.Index(body[i2pAt:], `"state"`)
	statusAt := strings.Index(body[i2pAt:], `"status"`)
	if stateAt < 0 || statusAt < 0 || stateAt >= statusAt {
		t.Fatalf("I2P state and status are missing or out of order in %s", body)
	}
}
