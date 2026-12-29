package trivy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUpdateContextStopsBeforePullAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	manager := NewManager(t.TempDir(), "example.test/trivy/db:2", true)
	if err := manager.UpdateContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("UpdateContext error = %v, want context.Canceled", err)
	}
}

func makeLayer(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	for name, data := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}

func TestExtractLayerWritesDatabaseAndMetadata(t *testing.T) {
	nextUpdate := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	layer := makeLayer(t, map[string][]byte{
		"db/trivy.db":      []byte("sqlite database payload"),
		"db/metadata.json": []byte(`{"Version":2,"NextUpdate":"` + nextUpdate + `"}`),
	})
	destination := t.TempDir()
	if err := extractLayer(bytes.NewReader(layer), destination); err != nil {
		t.Fatalf("extractLayer(): %v", err)
	}
	got, err := os.ReadFile(filepath.Join(destination, "trivy.db"))
	if err != nil || string(got) != "sqlite database payload" {
		t.Fatalf("database = %q, err=%v", got, err)
	}
	metadata, err := readMetadata(filepath.Join(destination, "metadata.json"))
	if err != nil || !metadata.NextUpdate.After(time.Now()) {
		t.Fatalf("metadata = %+v, err=%v", metadata, err)
	}
}

func TestExtractLayerRejectsIncompleteOrUnsafeArchive(t *testing.T) {
	tests := []struct {
		name    string
		entries map[string][]byte
	}{
		{name: "missing metadata", entries: map[string][]byte{"db/trivy.db": []byte("db")}},
		{name: "unsafe path", entries: map[string][]byte{"../trivy.db": []byte("db"), "metadata.json": []byte(`{"nextUpdate":"2030-01-01T00:00:00Z"}`)}},
		{name: "missing next update", entries: map[string][]byte{"trivy.db": []byte("db"), "metadata.json": []byte(`{"Version":2}`)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := extractLayer(bytes.NewReader(makeLayer(t, tt.entries)), t.TempDir())
			if err == nil {
				t.Fatal("extractLayer() succeeded, want error")
			}
		})
	}
}

func TestUpdateSkipsWhenNextUpdateIsFuture(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "trivy.db"), []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	metadata := `{"NextUpdate":"` + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + `"}`
	if err := os.WriteFile(filepath.Join(dir, "metadata.json"), []byte(metadata), 0o600); err != nil {
		t.Fatal(err)
	}
	manager := NewManager(dir, "invalid ref", true)
	if err := manager.Update(); err != nil {
		t.Fatalf("Update() should skip pull: %v", err)
	}
	if got := manager.HealthStatus(); got != "degraded" {
		t.Fatalf("HealthStatus() = %q without freshness marker, want degraded", got)
	}
}

func TestUpdateFailurePreservesLastGoodDataAndHealthDegrades(t *testing.T) {
	dir := t.TempDir()
	oldDB := []byte("last known good database")
	oldMetadata := []byte(`{"NextUpdate":"2020-01-01T00:00:00Z"}`)
	oldMarker := []byte(time.Now().Add(-time.Hour).UTC().Format(time.RFC3339) + "\n")
	for name, data := range map[string][]byte{
		"trivy.db": oldDB, "metadata.json": oldMetadata, ".last_updated": oldMarker,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	manager := NewManager(dir, "not an OCI reference", true)
	if err := manager.Update(); err == nil {
		t.Fatal("Update() succeeded for an invalid reference")
	}
	for name, want := range map[string][]byte{
		"trivy.db": oldDB, "metadata.json": oldMetadata, ".last_updated": oldMarker,
	} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s changed after failure: got=%q err=%v", name, got, err)
		}
	}
	if got := manager.HealthStatus(); got != "degraded" {
		t.Errorf("HealthStatus() = %q, want degraded after failure", got)
	}
}

func TestHealthStatusRequiresFreshValidDatabase(t *testing.T) {
	dir := t.TempDir()
	manager := NewManager(dir, "unused", true)
	if got := manager.HealthStatus(); got != "error" {
		t.Fatalf("missing database status = %q, want error", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "trivy.db"), []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	metadata := `{"NextUpdate":"` + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + `"}`
	if err := os.WriteFile(filepath.Join(dir, "metadata.json"), []byte(metadata), 0o600); err != nil {
		t.Fatal(err)
	}
	marker := time.Now().UTC().Format(time.RFC3339)
	if err := os.WriteFile(filepath.Join(dir, ".last_updated"), []byte(marker), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := manager.HealthStatus(); got != "ok" {
		t.Fatalf("fresh database status = %q", got)
	}
	if err := os.WriteFile(filepath.Join(dir, ".last_updated"), []byte(time.Now().Add(-73*time.Hour).UTC().Format(time.RFC3339)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := manager.HealthStatus(); got != "degraded" {
		t.Fatalf("stale database status = %q", got)
	}
}

func TestExtractLayerRejectsCorruptGzip(t *testing.T) {
	err := extractLayer(strings.NewReader("not gzip"), t.TempDir())
	if err == nil {
		t.Fatal("extractLayer() succeeded for corrupt gzip")
	}
}
