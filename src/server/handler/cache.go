// Package handler contains HTTP handlers organized by domain
// Per AI.md: handler/ for HTTP request handlers, route handlers, request/response logic
package handler

import (
	"net/http"

	"github.com/apimgr/ipgaze/src/common/publicjson"
)

// CacheManager provides cache operations for handlers
type CacheManager interface {
	GetStats() (size, capacity int, evictions uint64)
}

// CacheHandler handles cache-related routes
type CacheHandler struct {
	cache CacheManager
}

// NewCacheHandler creates a new CacheHandler
func NewCacheHandler(cache CacheManager) *CacheHandler {
	return &CacheHandler{cache: cache}
}

// CacheStatsHandler returns cache statistics
func (h *CacheHandler) CacheStatsHandler(w http.ResponseWriter, r *http.Request) {
	size, capacity, evictions := h.cache.GetStats()
	data := struct {
		Size      int    `json:"size"`
		Capacity  int    `json:"capacity"`
		Evictions uint64 `json:"evictions"`
	}{size, capacity, evictions}
	b, _ := publicjson.Marshal(data, false)
	w.Header().Set("Content-Type", "application/json")
	// Write errors are unrecoverable once headers are sent; log is not actionable here.
	//nolint:errcheck
	w.Write(b)
}
