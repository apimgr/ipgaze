package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestConfigureCacheStoresSuccessfulResponses(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte("Elbonia\n"))
	}))
	defer server.Close()

	client := NewAPIClient(server.URL, "", "test/1", "en")
	client.ConfigureCache(true, t.TempDir(), time.Minute, 1<<20)
	for range 2 {
		got, err := client.GetField(context.Background(), "country")
		if err != nil {
			t.Fatalf("GetField: %v", err)
		}
		if got != "Elbonia" {
			t.Fatalf("GetField = %q, want Elbonia", got)
		}
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("request count = %d, want 1", got)
	}
	entries, err := os.ReadDir(filepath.Clean(client.cacheForRequest().dir))
	if err != nil {
		t.Fatalf("read cache: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("cache entries = %d, want 1", len(entries))
	}
}

func TestConfigureCacheSeparatesTokens(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte("Elbonia\n"))
	}))
	defer server.Close()

	dir := t.TempDir()
	for _, token := range []string{"first", "second"} {
		client := NewAPIClient(server.URL, token, "test/1", "en")
		client.ConfigureCache(true, dir, time.Minute, 1<<20)
		if _, err := client.GetField(context.Background(), "country"); err != nil {
			t.Fatalf("GetField: %v", err)
		}
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("request count = %d, want 2", got)
	}
}

func TestConfigureCacheHonorsSizeCap(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte("Elbonia\n"))
	}))
	defer server.Close()

	client := NewAPIClient(server.URL, "", "test/1", "en")
	client.ConfigureCache(true, t.TempDir(), time.Minute, 8)
	for range 2 {
		if _, err := client.GetField(context.Background(), "country"); err != nil {
			t.Fatalf("GetField: %v", err)
		}
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("request count = %d, want 2 when the cache entry exceeds the cap", got)
	}
}
