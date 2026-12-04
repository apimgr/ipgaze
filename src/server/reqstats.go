package server

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	dbstore "github.com/apimgr/ipgaze/src/db"
	"github.com/apimgr/ipgaze/src/netutil"
)

const requestStatsFlushInterval = time.Minute

// requestStats tracks the public health counters and persists them in batches.
type requestStats struct {
	total  int64
	active int64

	mu             sync.Mutex
	hourBuckets    map[int64]int64
	pendingTotal   int64
	pendingBuckets map[int64]int64
	db             *dbstore.Store
	initialized    bool
	flushCancel    context.CancelFunc
	flushDone      chan struct{}
}

// newRequestStats constructs a zeroed requestStats tracker.
func newRequestStats() *requestStats {
	return &requestStats{hourBuckets: make(map[int64]int64), pendingBuckets: make(map[int64]int64)}
}

// recordStart increments the in-flight request gauge. Call recordEnd via defer.
func (rs *requestStats) recordStart() {
	atomic.AddInt64(&rs.active, 1)
}

// recordEnd decrements the in-flight request gauge.
func (rs *requestStats) recordEnd() {
	atomic.AddInt64(&rs.active, -1)
}

// recordRequest increments the lifetime total and current UTC hour bucket.
func (rs *requestStats) recordRequest() {
	rs.recordRequestAt(time.Now().UTC())
}

func (rs *requestStats) recordRequestAt(now time.Time) {
	hour := now.UTC().Unix() / 3600
	rs.mu.Lock()
	rs.total++
	rs.hourBuckets[hour]++
	rs.pendingTotal++
	rs.pendingBuckets[hour]++
	rs.mu.Unlock()
}

// snapshot returns the lifetime total, rolling 24-hour count, and in-flight requests.
func (rs *requestStats) snapshot(now time.Time) (total int64, last24h int64, active int) {
	nowHour := now.UTC().Unix() / 3600
	firstHour := nowHour - 23
	rs.mu.Lock()
	total = rs.total
	for hour, count := range rs.hourBuckets {
		if hour < firstHour {
			delete(rs.hourBuckets, hour)
			continue
		}
		if hour <= nowHour {
			last24h += count
		}
	}
	rs.mu.Unlock()
	active = int(atomic.LoadInt64(&rs.active))
	return total, last24h, active
}

func (rs *requestStats) attachStore(store *dbstore.Store) {
	rs.mu.Lock()
	if rs.db == store && rs.flushCancel != nil {
		rs.mu.Unlock()
		return
	}
	oldStore := rs.db
	cancel := rs.flushCancel
	done := rs.flushDone
	rs.flushCancel = nil
	rs.flushDone = nil
	rs.mu.Unlock()

	if cancel != nil {
		cancel()
		<-done
	}
	if oldStore != nil {
		if err := rs.flush(context.Background()); err != nil {
			slog.Warn("failed to flush request statistics before database change", "error", err)
		}
	}

	if store != nil {
		rs.mu.Lock()
		needsLoad := !rs.initialized
		rs.mu.Unlock()
		if needsLoad {
			nowHour := time.Now().UTC().Unix() / 3600
			total, buckets, err := store.LoadRequestStats(context.Background(), nowHour-23, nowHour)
			if err != nil {
				slog.Warn("failed to load persisted request statistics", "error", err)
			} else {
				rs.mu.Lock()
				rs.total += total
				for hour, count := range buckets {
					rs.hourBuckets[hour] += count
				}
				rs.initialized = true
				rs.mu.Unlock()
			}
		}
	}

	rs.mu.Lock()
	rs.db = store
	if store == nil {
		rs.mu.Unlock()
		return
	}
	ctx, cancelWorker := context.WithCancel(context.Background())
	doneWorker := make(chan struct{})
	rs.flushCancel = cancelWorker
	rs.flushDone = doneWorker
	rs.mu.Unlock()

	go func() {
		defer close(doneWorker)
		ticker := time.NewTicker(requestStatsFlushInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := rs.flush(ctx); err != nil {
					slog.Warn("failed to persist request statistics", "error", err)
				}
			}
		}
	}()
}

func (rs *requestStats) flush(ctx context.Context) error {
	rs.mu.Lock()
	store := rs.db
	if store == nil || rs.pendingTotal == 0 {
		rs.mu.Unlock()
		return nil
	}
	total := rs.pendingTotal
	buckets := make(map[int64]int64, len(rs.pendingBuckets))
	for hour, count := range rs.pendingBuckets {
		buckets[hour] = count
	}
	rs.pendingTotal = 0
	rs.pendingBuckets = make(map[int64]int64)
	rs.mu.Unlock()

	nowHour := time.Now().UTC().Unix() / 3600
	err := store.FlushRequestStats(ctx, total, buckets, nowHour-23)
	if err == nil {
		return nil
	}
	rs.mu.Lock()
	rs.pendingTotal += total
	for hour, count := range buckets {
		rs.pendingBuckets[hour] += count
	}
	rs.mu.Unlock()
	return err
}

func (rs *requestStats) stop(ctx context.Context) error {
	rs.mu.Lock()
	cancel := rs.flushCancel
	done := rs.flushDone
	rs.flushCancel = nil
	rs.flushDone = nil
	rs.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
	return rs.flush(ctx)
}

func isExcludedHealthStatPath(path string) bool {
	path = strings.TrimSuffix(path, ".txt")
	switch path {
	case "/server/healthz", "/healthz", "/api/healthz", "/server/metrics":
		return true
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 4 && parts[0] == "api" && parts[2] == "server" && parts[3] == "healthz" {
		return true
	}
	return false
}

// statsMiddleware counts all requests except health probes and the health UI's metrics scrape.
func (s *Server) statsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.reqStats == nil {
			s.reqStats = newRequestStats()
		}
		s.reqStats.recordStart()
		defer s.reqStats.recordEnd()
		if !isExcludedHealthStatPath(s.normalizedStatsPath(r)) {
			s.reqStats.recordRequest()
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) normalizedStatsPath(r *http.Request) string {
	path := r.URL.Path
	if prefix := netutil.BaseURLPath(r, s.getTrust()); prefix != "/" && (path == prefix || strings.HasPrefix(path, prefix+"/")) {
		path = strings.TrimPrefix(path, prefix)
		if path == "" {
			return "/"
		}
	}
	return path
}

// StatsMiddleware counts responses outside request admission and routing.
func (s *Server) StatsMiddleware(next http.Handler) http.Handler {
	return s.statsMiddleware(next)
}

// HealthStats returns the persisted lifetime total, rolling 24-hour count, and active request count.
func (s *Server) HealthStats() (total int64, last24h int64, active int) {
	if s.reqStats == nil {
		s.reqStats = newRequestStats()
	}
	return s.reqStats.snapshot(time.Now().UTC())
}

// StopRequestStats flushes pending counts after the HTTP servers have drained.
func (s *Server) StopRequestStats(ctx context.Context) error {
	if s == nil || s.reqStats == nil {
		return nil
	}
	return s.reqStats.stop(ctx)
}
