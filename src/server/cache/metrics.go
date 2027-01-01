// Package cache provides the application cache metrics boundary.
package cache

import (
	"context"
	"errors"
	"sync"
	"time"

	backend "github.com/apimgr/ipgaze/src/cache"
	"github.com/apimgr/ipgaze/src/server/metrics"
)

// MetricsCache records operations and periodically samples backend occupancy.
type MetricsCache struct {
	inner                backend.Cache
	name                 string
	stop                 chan struct{}
	dirty                chan struct{}
	close                sync.Once
	err                  error
	statsMu              sync.Mutex
	evictions            map[string]uint64
	evictionsInitialized map[string]bool
}

// NewMetricsCache wraps inner with bounded-label Prometheus cache metrics.
func NewMetricsCache(inner backend.Cache, name string) *MetricsCache {
	m := &MetricsCache{
		inner:                inner,
		name:                 name,
		stop:                 make(chan struct{}),
		dirty:                make(chan struct{}, 1),
		evictions:            make(map[string]uint64),
		evictionsInitialized: make(map[string]bool),
	}
	go m.runStats()
	return m
}

func (m *MetricsCache) Get(ctx context.Context, key string) ([]byte, error) {
	value, err := m.inner.Get(ctx, key)
	switch {
	case err == nil:
		metrics.CacheHitsTotal.WithLabelValues(m.name).Inc()
	case errors.Is(err, backend.ErrNotFound):
		metrics.CacheMissesTotal.WithLabelValues(m.name).Inc()
	}
	return value, err
}

func (m *MetricsCache) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	err := m.inner.Set(ctx, key, value, ttl)
	if err == nil {
		m.refreshSoon()
	}
	return err
}

func (m *MetricsCache) Delete(ctx context.Context, key string) error {
	err := m.inner.Delete(ctx, key)
	if err == nil {
		m.refreshSoon()
	}
	return err
}

func (m *MetricsCache) Flush(ctx context.Context) error {
	err := m.inner.Flush(ctx)
	if err == nil {
		m.refreshSoon()
	}
	return err
}

func (m *MetricsCache) Ping(ctx context.Context) error { return m.inner.Ping(ctx) }

func (m *MetricsCache) Close() error {
	m.close.Do(func() {
		close(m.stop)
		m.err = m.inner.Close()
	})
	return m.err
}

func (m *MetricsCache) SupportsRateLimitWindow() bool {
	counter, ok := m.inner.(backend.SlidingWindowCounter)
	return ok && counter.SupportsRateLimitWindow()
}

func (m *MetricsCache) RateLimitWindow(ctx context.Context, key string, now time.Time, window time.Duration, threshold int, add bool) (int64, time.Time, error) {
	counter, ok := m.inner.(backend.SlidingWindowCounter)
	if !ok || !counter.SupportsRateLimitWindow() {
		return 0, time.Time{}, backend.ErrNotFound
	}
	count, oldest, err := counter.RateLimitWindow(ctx, key, now, window, threshold, add)
	if err == nil && add {
		m.refreshSoon()
	}
	return count, oldest, err
}

func (m *MetricsCache) refreshSoon() {
	select {
	case m.dirty <- struct{}{}:
	default:
	}
}

func (m *MetricsCache) runStats() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	refresh := func() {
		provider, ok := m.inner.(backend.StatsProvider)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		stats, err := provider.Stats(ctx)
		cancel()
		if err != nil {
			return
		}
		m.recordStats(stats)
	}
	refresh()
	for {
		select {
		case <-m.stop:
			return
		case <-m.dirty:
			select {
			case <-m.stop:
				return
			case <-time.After(2 * time.Second):
			}
			refresh()
		case <-ticker.C:
			refresh()
		}
	}
}

func (m *MetricsCache) recordStats(stats backend.Stats) {
	metrics.CacheSize.WithLabelValues(m.name).Set(float64(stats.Items))
	metrics.CacheBytes.WithLabelValues(m.name).Set(float64(stats.Bytes))
	evictionName := stats.EvictionScope
	if evictionName == "" {
		evictionName = m.name
	}
	m.statsMu.Lock()
	defer m.statsMu.Unlock()
	if !m.evictionsInitialized[evictionName] {
		m.evictions[evictionName] = stats.Evictions
		m.evictionsInitialized[evictionName] = true
		return
	}
	if stats.Evictions > m.evictions[evictionName] {
		metrics.CacheEvictionsTotal.WithLabelValues(evictionName).Add(float64(stats.Evictions - m.evictions[evictionName]))
	}
	m.evictions[evictionName] = stats.Evictions
}
