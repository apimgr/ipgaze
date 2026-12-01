package server

import (
	"net/http"
	"runtime"
	"sync/atomic"

	"github.com/apimgr/ipgaze/src/common/i18n"
)

const (
	minActiveRequests = 1
	maxActiveRequests = 65536
)

// ActiveRequestLimiter rejects work immediately after the configured number
// of handlers are executing. Idle keep-alive connections do not consume slots.
type ActiveRequestLimiter struct {
	next   http.Handler
	limit  atomic.Int64
	active atomic.Int64
}

// ResolveActiveRequestLimit applies the CPU-scaled default and valid override.
func ResolveActiveRequestLimit(configured int) int {
	if configured >= minActiveRequests && configured <= maxActiveRequests {
		return configured
	}
	limit := runtime.NumCPU() * 64
	if limit < 32 {
		limit = 32
	}
	if limit > 4096 {
		limit = 4096
	}
	return limit
}

// NewActiveRequestLimiter creates a handler that sheds requests at capacity.
func NewActiveRequestLimiter(next http.Handler, limit int) *ActiveRequestLimiter {
	if next == nil {
		next = http.NotFoundHandler()
	}
	limiter := &ActiveRequestLimiter{next: next}
	limiter.SetLimit(limit)
	return limiter
}

// SetLimit updates the active handler limit without interrupting current work.
func (l *ActiveRequestLimiter) SetLimit(limit int) {
	if l == nil {
		return
	}
	l.limit.Store(int64(ResolveActiveRequestLimit(limit)))
}

// ServeHTTP reserves a slot for the duration of the next handler call.
func (l *ActiveRequestLimiter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	for {
		active := l.active.Load()
		if active >= l.limit.Load() {
			w.Header().Set("Retry-After", "1")
			writeNegotiatedError(w, r, http.StatusServiceUnavailable, "SERVER_BUSY", i18n.T(r.Context(), "errors.server_error"))
			return
		}
		if l.active.CompareAndSwap(active, active+1) {
			break
		}
	}
	defer l.active.Add(-1)
	l.next.ServeHTTP(w, r)
}
