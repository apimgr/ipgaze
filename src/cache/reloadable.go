package cache

import (
	"context"
	"sync"
	"time"
)

// Reloadable keeps cache users on a stable interface while configuration
// reloads replace the active backend.
type Reloadable struct {
	mu      sync.RWMutex
	backend Cache
}

// NewReloadable wraps backend for safe runtime replacement.
func NewReloadable(backend Cache) *Reloadable {
	return &Reloadable{backend: backend}
}

// Replace waits for current operations to finish, installs backend, then
// closes the previous backend.
func (r *Reloadable) Replace(backend Cache) error {
	r.mu.Lock()
	previous := r.backend
	r.backend = backend
	r.mu.Unlock()
	if previous == nil {
		return nil
	}
	return previous.Close()
}

func (r *Reloadable) Get(ctx context.Context, key string) ([]byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.backend.Get(ctx, key)
}

func (r *Reloadable) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.backend.Set(ctx, key, value, ttl)
}

func (r *Reloadable) Delete(ctx context.Context, key string) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.backend.Delete(ctx, key)
}

func (r *Reloadable) Flush(ctx context.Context) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.backend.Flush(ctx)
}

func (r *Reloadable) Ping(ctx context.Context) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.backend.Ping(ctx)
}

func (r *Reloadable) Stats(ctx context.Context) (Stats, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	provider, ok := r.backend.(StatsProvider)
	if !ok {
		return Stats{}, ErrStatsUnavailable
	}
	return provider.Stats(ctx)
}

func (r *Reloadable) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.backend == nil {
		return nil
	}
	backend := r.backend
	r.backend = nil
	return backend.Close()
}

func (r *Reloadable) SupportsRateLimitWindow() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	counter, ok := r.backend.(SlidingWindowCounter)
	return ok && counter.SupportsRateLimitWindow()
}

func (r *Reloadable) RateLimitWindow(ctx context.Context, key string, now time.Time, window time.Duration, threshold int, add bool) (int64, time.Time, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	counter, ok := r.backend.(SlidingWindowCounter)
	if !ok || !counter.SupportsRateLimitWindow() {
		return 0, time.Time{}, ErrNotFound
	}
	return counter.RateLimitWindow(ctx, key, now, window, threshold, add)
}
