package server

import (
	"container/list"
	"fmt"
	"hash/fnv"
	"net"
	"sync"
	"time"

	"github.com/apimgr/ipgaze/src/server/model"
)

// Cache is a bounded, concurrency-safe LRU-style cache of IP lookup
// responses keyed by a hash of the address. A zero capacity disables it.
const ipLookupCacheTTL = 7 * 24 * time.Hour

type cachedIPLookupResponse struct {
	response model.IPLookupResponse
	storedAt time.Time
}

type Cache struct {
	capacity  int
	mu        sync.RWMutex
	entries   map[uint64]*list.Element
	values    *list.List
	evictions uint64
}

// CacheStats is a point-in-time snapshot of a Cache's capacity, entry count,
// and cumulative eviction total.
type CacheStats struct {
	Capacity  int
	Size      int
	Evictions uint64
}

// NewCache returns a Cache holding at most capacity entries. A negative
// capacity is clamped to zero, which disables caching.
func NewCache(capacity int) *Cache {
	if capacity < 0 {
		capacity = 0
	}
	return &Cache{
		capacity: capacity,
		entries:  make(map[uint64]*list.Element),
		values:   list.New(),
	}
}

func key(ip net.IP) uint64 {
	h := fnv.New64a()
	h.Write(ip)
	return h.Sum64()
}

// Set stores resp under ip, evicting the oldest entries first when the cache
// is at capacity. It is a no-op when the cache is disabled.
func (c *Cache) Set(ip net.IP, resp model.IPLookupResponse) {
	if c.capacity == 0 {
		return
	}
	k := key(ip)
	c.mu.Lock()
	defer c.mu.Unlock()
	minEvictions := len(c.entries) - c.capacity + 1
	// At or above capacity. Shrink the cache
	if minEvictions > 0 {
		evicted := 0
		for el := c.values.Front(); el != nil && evicted < minEvictions; {
			value := el.Value.(cachedIPLookupResponse)
			delete(c.entries, key(value.response.IP))
			next := el.Next()
			c.values.Remove(el)
			el = next
			evicted++
		}
		c.evictions += uint64(evicted)
	}
	current, ok := c.entries[k]
	if ok {
		c.values.Remove(current)
	}
	c.entries[k] = c.values.PushBack(cachedIPLookupResponse{response: resp, storedAt: time.Now()})
}

// Get returns the cached response for ip and whether one was present.
func (c *Cache) Get(ip net.IP) (model.IPLookupResponse, bool) {
	k := key(ip)
	c.mu.Lock()
	defer c.mu.Unlock()
	element, ok := c.entries[k]
	if !ok {
		return model.IPLookupResponse{}, false
	}
	entry := element.Value.(cachedIPLookupResponse)
	if time.Since(entry.storedAt) >= ipLookupCacheTTL {
		delete(c.entries, k)
		c.values.Remove(element)
		return model.IPLookupResponse{}, false
	}
	return entry.response, true
}

// Clear removes all cached IP lookup responses after a source dataset changes.
func (c *Cache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = make(map[uint64]*list.Element)
	c.values.Init()
}

// Resize changes the cache's capacity and resets its eviction counter.
// A negative capacity is rejected.
func (c *Cache) Resize(capacity int) error {
	if capacity < 0 {
		return fmt.Errorf("invalid capacity: %d", capacity)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.capacity = capacity
	c.evictions = 0
	return nil
}

// Stats returns a snapshot of the cache's current size, capacity, and
// cumulative evictions.
func (c *Cache) Stats() CacheStats {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return CacheStats{
		Size:      len(c.entries),
		Capacity:  c.capacity,
		Evictions: c.evictions,
	}
}

// GetStats returns cache statistics as individual values (for handler.CacheManager interface)
func (c *Cache) GetStats() (size, capacity int, evictions uint64) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries), c.capacity, c.evictions
}
