package cache

import (
	"context"
	"errors"
	"testing"
	"time"

	backend "github.com/apimgr/ipgaze/src/cache"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/server/metrics"
	dto "github.com/prometheus/client_model/go"
)

func TestMetricsCacheRecordsHitsMissesAndOccupancy(t *testing.T) {
	memory, err := backend.NewCache(config.CacheConfig{Type: "memory", Prefix: ""})
	if err != nil {
		t.Fatal(err)
	}
	inner := backend.NewReloadable(memory)
	wrapped := NewMetricsCache(inner, "metrics_cache_test")
	t.Cleanup(func() { _ = wrapped.Close() })
	ctx := context.Background()
	if _, err := wrapped.Get(ctx, "missing"); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("Get(missing) error = %v, want ErrNotFound", err)
	}
	if err := wrapped.Set(ctx, "present", []byte("value"), time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := wrapped.Get(ctx, "present"); err != nil {
		t.Fatalf("Get(present): %v", err)
	}
	if got := readCounter(t, metrics.CacheHitsTotal.WithLabelValues("metrics_cache_test")); got != 1 {
		t.Errorf("cache hits = %v, want 1", got)
	}
	if got := readCounter(t, metrics.CacheMissesTotal.WithLabelValues("metrics_cache_test")); got != 1 {
		t.Errorf("cache misses = %v, want 1", got)
	}
	time.Sleep(2100 * time.Millisecond)
	var size dto.Metric
	if err := metrics.CacheSize.WithLabelValues("metrics_cache_test").Write(&size); err != nil {
		t.Fatal(err)
	}
	if size.GetGauge().GetValue() != 1 {
		t.Errorf("cache size = %v, want 1", size.GetGauge().GetValue())
	}
	var bytes dto.Metric
	if err := metrics.CacheBytes.WithLabelValues("metrics_cache_test").Write(&bytes); err != nil {
		t.Fatal(err)
	}
	if bytes.GetGauge().GetValue() != float64(len("present")+len("value")) {
		t.Errorf("cache bytes = %v, want key and value bytes", bytes.GetGauge().GetValue())
	}
}

func TestMetricsCacheBaselinesHistoricalBackendEvictions(t *testing.T) {
	wrapped := NewMetricsCache(backend.NewReloadable(&statsOnlyCache{}), "metrics_cache_evictions_test")
	t.Cleanup(func() { _ = wrapped.Close() })
	wrapped.recordStats(backend.Stats{Evictions: 29, EvictionScope: "redis_server"})
	if got := readCounter(t, metrics.CacheEvictionsTotal.WithLabelValues("redis_server")); got != 0 {
		t.Fatalf("first eviction sample = %v, want baseline only", got)
	}
	wrapped.recordStats(backend.Stats{Evictions: 31, EvictionScope: "redis_server"})
	if got := readCounter(t, metrics.CacheEvictionsTotal.WithLabelValues("redis_server")); got != 2 {
		t.Errorf("post-baseline eviction delta = %v, want 2", got)
	}
}

type statsOnlyCache struct{}

func (*statsOnlyCache) Get(context.Context, string) ([]byte, error)              { return nil, backend.ErrNotFound }
func (*statsOnlyCache) Set(context.Context, string, []byte, time.Duration) error { return nil }
func (*statsOnlyCache) Delete(context.Context, string) error                     { return nil }
func (*statsOnlyCache) Flush(context.Context) error                              { return nil }
func (*statsOnlyCache) Ping(context.Context) error                               { return nil }
func (*statsOnlyCache) Close() error                                             { return nil }
func (*statsOnlyCache) Stats(context.Context) (backend.Stats, error)             { return backend.Stats{}, nil }

func readCounter(t *testing.T, counter interface{ Write(*dto.Metric) error }) float64 {
	t.Helper()
	var metric dto.Metric
	if err := counter.Write(&metric); err != nil {
		t.Fatal(err)
	}
	return metric.GetCounter().GetValue()
}
