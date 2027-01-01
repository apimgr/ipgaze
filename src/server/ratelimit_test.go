package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	dbstore "github.com/apimgr/ipgaze/src/db"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/netutil"
)

func rateLimitDBWindow(db *dbstore.Store, key string, now time.Time, window time.Duration, threshold int, add bool) (count int64, start time.Time, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = db.Write(ctx, func(tx *sql.Tx) error {
		count, start, err = rateLimitDBWindowTx(tx, key, now, window, threshold, add)
		return err
	})
	return count, start, err
}

func rateLimitDBWindowTx(tx *sql.Tx, key string, now time.Time, window time.Duration, threshold int, add bool) (int64, time.Time, error) {
	_ = threshold
	windowSeconds := int64(window.Seconds())
	if windowSeconds < 1 {
		windowSeconds = 1
	}
	nowSeconds := now.Unix()
	currentStart := nowSeconds - nowSeconds%windowSeconds
	if _, err := tx.Exec(`INSERT INTO rate_limits(key, count, prev_count, window_start, updated_at) VALUES(?, 0, 0, ?, ?) ON CONFLICT(key) DO NOTHING`, key, currentStart, nowSeconds); err != nil {
		return 0, time.Time{}, err
	}
	var count, previousCount, start int64
	if err := tx.QueryRow(`SELECT count, prev_count, window_start FROM rate_limits WHERE key = ?`, key).Scan(&count, &previousCount, &start); err != nil {
		return 0, time.Time{}, err
	}
	if currentStart > start {
		if currentStart-start >= 2*windowSeconds {
			previousCount = 0
		} else {
			previousCount = count
		}
		count = 0
		start = currentStart
	}
	if add {
		count++
	}
	if _, err := tx.Exec(`UPDATE rate_limits SET count = ?, prev_count = ?, window_start = ?, updated_at = ? WHERE key = ?`, count, previousCount, start, nowSeconds, key); err != nil {
		return 0, time.Time{}, err
	}
	elapsed := float64(nowSeconds-start) / float64(windowSeconds)
	effective := float64(previousCount)*(1-elapsed) + float64(count)
	return int64(math.Ceil(effective)), time.Unix(start, 0), nil
}

type testRateLimitWindowCounter struct {
	mu      sync.Mutex
	windows map[string]testRateWindow
}

type testRateWindow struct {
	count    int64
	previous int64
	start    int64
}

type unavailableRateLimitWindowCounter struct{}

func (unavailableRateLimitWindowCounter) SupportsRateLimitWindow() bool { return true }

func (unavailableRateLimitWindowCounter) RateLimitWindow(context.Context, string, time.Time, time.Duration, int, bool) (int64, time.Time, error) {
	return 0, time.Time{}, errors.New("cache unavailable")
}

func (c *testRateLimitWindowCounter) SupportsRateLimitWindow() bool { return true }

func (c *testRateLimitWindowCounter) RateLimitWindow(_ context.Context, key string, now time.Time, window time.Duration, threshold int, add bool) (int64, time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.windows == nil {
		c.windows = make(map[string]testRateWindow)
	}
	windowSeconds := int64(window.Seconds())
	if windowSeconds < 1 {
		windowSeconds = 1
	}
	nowSeconds := now.Unix()
	currentStart := nowSeconds - nowSeconds%windowSeconds
	state := c.windows[key]
	if currentStart > state.start {
		if currentStart-state.start >= 2*windowSeconds {
			state.previous = 0
		} else {
			state.previous = state.count
		}
		state.count = 0
		state.start = currentStart
	}
	if add {
		state.count++
	}
	c.windows[key] = state
	weight := float64(state.previous) * (1 - float64(nowSeconds-state.start)/float64(windowSeconds))
	return int64(math.Ceil(weight + float64(state.count))), time.Unix(state.start, 0), nil
}

func TestRateLimiterUsesExternalSlidingWindowCounter(t *testing.T) {
	cfg := DefaultRateLimitConfig()
	cfg.Read = RateLimitBucket{Limit: 1, Window: time.Minute}
	cfg.Global = RateLimitBucket{Limit: 5, Window: time.Minute}
	cfg.AuthFailures = RateLimitBucket{Limit: 2, Window: time.Minute}
	limiter := NewRateLimiter(cfg, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	defer limiter.Stop()
	limiter.SetIdentitySecret(bytes.Repeat([]byte{0x41}, 32))
	limiter.SetWindowCounter(&testRateLimitWindowCounter{})

	if !limiter.allowPersisted(rateClassRead, "token:client") {
		t.Fatal("first external-cache request should be allowed")
	}
	if limiter.allowPersisted(rateClassRead, "token:client") {
		t.Fatal("second external-cache request should be blocked")
	}
	limiter.RecordAuthFailure("192.0.2.20")
	if blocked, _ := limiter.AuthFailureBlocked("192.0.2.20"); blocked {
		t.Fatal("one failed authentication should not trigger lockout")
	}
	limiter.RecordAuthFailure("192.0.2.20")
	if blocked, retry := limiter.AuthFailureBlocked("192.0.2.20"); !blocked || retry <= 0 {
		t.Fatalf("external-cache auth lockout = %v, retry=%v; want blocked with positive retry", blocked, retry)
	}
}

func TestRateLimiterSharedAuthenticationBudgets(t *testing.T) {
	cfg := DefaultRateLimitConfig()
	cfg.AuthFailures = RateLimitBucket{Limit: 10, Window: time.Minute}
	cfg.AuthFailurePrefixRequests = 2
	cfg.AuthFailureGlobalRequests = 3
	limiter := NewRateLimiter(cfg, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	defer limiter.Stop()
	limiter.SetIdentitySecret(bytes.Repeat([]byte{0x51}, 32))
	limiter.RecordAuthFailure("192.0.2.1", "own_abcd1234")
	limiter.RecordAuthFailure("192.0.2.2", "own_abcd1234")
	if blocked, _ := limiter.AuthFailureBudgetBlocked("own_abcd1234"); !blocked {
		t.Fatal("shared prefix budget should block after two failures across IPs")
	}
	if blocked, _ := limiter.AuthFailureBudgetBlocked(""); blocked {
		t.Fatal("global budget should remain available before its third failure")
	}
	limiter.RecordAuthFailure("192.0.2.3")
	if blocked, _ := limiter.AuthFailureBudgetBlocked(""); !blocked {
		t.Fatal("global budget should block after three failures across IPs")
	}
	limiter.mu.RLock()
	defer limiter.mu.RUnlock()
	for key := range limiter.authFailures {
		if strings.Contains(key, "192.0.2.") || strings.Contains(key, "own_abcd1234") {
			t.Fatalf("auth-failure counter key contains a raw identity: %q", key)
		}
	}
}

func TestRateLimiterFallsBackToMemoryAndRestoresFromDatabase(t *testing.T) {
	database := newAbuseTestDB(t)
	cfg := DefaultRateLimitConfig()
	cfg.Read = RateLimitBucket{Limit: 1, Window: time.Minute}
	cfg.Global = RateLimitBucket{Limit: 5, Window: time.Minute}
	secret := bytes.Repeat([]byte{0x42}, 32)
	limiter := NewRateLimiter(cfg, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	limiter.SetDB(database)
	limiter.SetIdentitySecret(secret)
	limiter.SetWindowCounter(unavailableRateLimitWindowCounter{})

	if !limiter.allowPersisted(rateClassRead, "ip:192.0.2.44") {
		t.Fatal("first request should be allowed after switching to the local counter")
	}
	if !limiter.CacheFallbackActive() {
		t.Fatal("external counter failure should report active cache fallback")
	}
	if limiter.allowPersisted(rateClassRead, "ip:192.0.2.44") {
		t.Fatal("second request should be blocked by the local counter")
	}
	limiter.Stop()

	restarted := NewRateLimiter(cfg, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	restarted.SetDB(database)
	restarted.SetIdentitySecret(secret)
	defer restarted.Stop()
	if restarted.CacheFallbackActive() {
		t.Fatal("database-backed counter should not report external-cache fallback after restart")
	}
	if restarted.allowPersisted(rateClassRead, "ip:192.0.2.44") {
		t.Fatal("restarted limiter should seed its local window from the last database flush")
	}
}

func TestRateLimitDBWindowWeightsPreviousWindow(t *testing.T) {
	database := newAbuseTestDB(t)
	window := time.Minute
	start := time.Unix(120, 0)
	for i := 1; i <= 3; i++ {
		count, _, err := rateLimitDBWindow(database, "ip:192.0.2.1:read", start, window, 100, true)
		if err != nil || count != int64(i) {
			t.Fatalf("current-window request %d: count=%d err=%v", i, count, err)
		}
	}
	count, _, err := rateLimitDBWindow(database, "ip:192.0.2.1:read", start.Add(window), window, 100, false)
	if err != nil || count != 3 {
		t.Fatalf("new window start: count=%d err=%v, want 3", count, err)
	}
	count, _, err = rateLimitDBWindow(database, "ip:192.0.2.1:read", start.Add(90*time.Second), window, 100, false)
	if err != nil || count != 2 {
		t.Fatalf("half-window weighted count=%d err=%v, want ceil(1.5)=2", count, err)
	}
	count, _, err = rateLimitDBWindow(database, "ip:192.0.2.1:read", start.Add(2*window), window, 100, false)
	if err != nil || count != 0 {
		t.Fatalf("two-window count=%d err=%v, want 0", count, err)
	}
}

func TestDefaultRateLimitConfig(t *testing.T) {
	cfg := DefaultRateLimitConfig()
	cases := []struct {
		name  string
		got   RateLimitBucket
		limit int
	}{
		{"read", cfg.Read, 120},
		{"write", cfg.Write, 10},
		{"health", cfg.Health, 120},
		{"global", cfg.Global, 240},
	}
	if cfg.Strict.Limit != 10 || cfg.Strict.Window != 15*time.Minute {
		t.Errorf("strict bucket = %#v, want 10 requests per 15 minutes", cfg.Strict)
	}
	if cfg.AuthFailures.Limit != 5 || cfg.AuthFailures.Window != 15*time.Minute {
		t.Errorf("auth-failure bucket = %#v, want 5 failures per 15 minutes", cfg.AuthFailures)
	}
	for _, c := range cases {
		if c.got.Limit != c.limit {
			t.Errorf("%s limit = %d, want %d", c.name, c.got.Limit, c.limit)
		}
		if c.got.Window != time.Minute {
			t.Errorf("%s window = %v, want 1m", c.name, c.got.Window)
		}
	}
}

func TestAuthFailureLockoutUsesConfiguredSlidingWindow(t *testing.T) {
	rateConfig := DefaultRateLimitConfig()
	rateConfig.AuthFailures = RateLimitBucket{Limit: 2, Window: time.Hour}
	limiter := NewRateLimiter(rateConfig, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	defer limiter.Stop()
	limiter.SetIdentitySecret(bytes.Repeat([]byte{0x52}, 32))
	if blocked, _ := limiter.AuthFailureBlocked("192.0.2.5"); blocked {
		t.Fatal("new client is unexpectedly locked out")
	}
	limiter.RecordAuthFailure("192.0.2.5")
	if blocked, _ := limiter.AuthFailureBlocked("192.0.2.5"); blocked {
		t.Fatal("one failure should not lock out a client")
	}
	limiter.RecordAuthFailure("192.0.2.5")
	blocked, retry := limiter.AuthFailureBlocked("192.0.2.5")
	if !blocked || retry <= 0 || retry > time.Hour {
		t.Fatalf("lockout = %v, retry=%v; want locked with a positive window", blocked, retry)
	}
}

func TestPersistedRateLimitUsesSlidingWindowPerToken(t *testing.T) {
	cfg := DefaultRateLimitConfig()
	cfg.Read = RateLimitBucket{Limit: 1, Window: time.Minute}
	cfg.Global = RateLimitBucket{Limit: 10, Window: time.Minute}
	limiter := NewRateLimiter(cfg, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	defer limiter.Stop()
	limiter.SetDB(newAbuseTestDB(t))
	limiter.SetIdentitySecret(bytes.Repeat([]byte{0x41}, 32))
	limiter.SetTokenIdentityResolver(func(token string, _ bool) (string, bool) { return "token:" + token, true })
	handler := RateLimitMiddleware(limiter)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	request := func(token string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/ip", nil)
		req.RemoteAddr = "192.0.2.10:1234"
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if got := request("client-a"); got != http.StatusNoContent {
		t.Fatalf("first token-a request = %d", got)
	}
	if got := request("client-b"); got != http.StatusNoContent {
		t.Fatalf("first token-b request = %d; token limits should be isolated", got)
	}
	if got := request("client-a"); got != http.StatusTooManyRequests {
		t.Fatalf("second token-a request = %d, want 429", got)
	}
}

func TestRateLimitWindowsBufferPeriodicAndFinalFlush(t *testing.T) {
	store := newAbuseTestDB(t)
	limiter := NewRateLimiter(DefaultRateLimitConfig(), netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	limiter.SetDB(store)
	limiter.SetIdentitySecret(bytes.Repeat([]byte{0x41}, 32))
	if _, _, err := limiter.rateWindow("buffered", time.Unix(120, 0), time.Minute, true); err != nil {
		t.Fatalf("buffer rate window: %v", err)
	}
	bufferedKey, _ := limiter.storageKey("buffered")
	var count int64
	if err := store.QueryRow(`SELECT COUNT(*) FROM rate_limits WHERE key = ?`, bufferedKey).Scan(&count); err != nil || count != 0 {
		t.Fatalf("buffered window reached database before flush: count=%d err=%v", count, err)
	}
	ack := make(chan error, 1)
	limiter.flushNow <- ack
	if err := <-ack; err != nil {
		t.Fatalf("periodic flush: %v", err)
	}
	if err := store.QueryRow(`SELECT count FROM rate_limits WHERE key = ?`, bufferedKey).Scan(&count); err != nil || count != 1 {
		t.Fatalf("periodic flush count=%d err=%v, want 1", count, err)
	}
	if _, _, err := limiter.rateWindow("final", time.Unix(120, 0), time.Minute, true); err != nil {
		t.Fatalf("buffer final rate window: %v", err)
	}
	finalKey, _ := limiter.storageKey("final")
	limiter.Stop()
	if err := store.QueryRow(`SELECT count FROM rate_limits WHERE key = ?`, finalKey).Scan(&count); err != nil || count != 1 {
		t.Fatalf("Stop final flush count=%d err=%v, want 1", count, err)
	}
}

func TestRateLimiterStopWithContextUsesShutdownDeadline(t *testing.T) {
	store := newAbuseTestDB(t)
	limiter := NewRateLimiter(DefaultRateLimitConfig(), netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	limiter.SetDB(store)
	limiter.SetIdentitySecret(bytes.Repeat([]byte{0x41}, 32))
	if _, _, err := limiter.rateWindow("shutdown", time.Unix(120, 0), time.Minute, true); err != nil {
		t.Fatalf("buffer shutdown rate window: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := limiter.StopWithContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("StopWithContext() error = %v, want context.Canceled", err)
	}
}

func TestRateLimitWindowMapExpiresAndCapsActiveKeys(t *testing.T) {
	limiter := NewRateLimiter(DefaultRateLimitConfig(), netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	limiter.SetIdentitySecret(bytes.Repeat([]byte{0x41}, 32))
	defer limiter.Stop()
	limiter.maxWindows = 2
	start := time.Unix(120, 0)
	for _, key := range []string{"a", "b"} {
		if _, _, err := limiter.rateWindow(key, start, time.Minute, true); err != nil {
			t.Fatalf("record %s: %v", key, err)
		}
	}
	if _, _, err := limiter.rateWindow("c", start, time.Minute, true); err == nil {
		t.Fatal("expected active-window capacity to reject another key")
	}
	limiter.windowMu.Lock()
	limiter.pruneRateWindowsLocked(start.Add(limiter.retentionDuration()))
	limiter.windowMu.Unlock()
	if _, _, err := limiter.rateWindow("c", start.Add(limiter.retentionDuration()), time.Minute, true); err != nil {
		t.Fatalf("record after expiry pruning: %v", err)
	}
	limiter.windowMu.Lock()
	defer limiter.windowMu.Unlock()
	if len(limiter.windows) > limiter.maxWindows {
		t.Fatalf("window count = %d, cap %d", len(limiter.windows), limiter.maxWindows)
	}
}

func TestRateLimitRetentionUsesTwiceLongestConfiguredWindow(t *testing.T) {
	cfg := DefaultRateLimitConfig()
	limiter := NewRateLimiter(cfg, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	defer limiter.Stop()
	if got, want := limiter.retentionDuration(), 48*time.Hour; got != want {
		t.Fatalf("default retention = %s, want %s", got, want)
	}
	cfg.Read.Window = 24 * time.Hour
	limiter = NewRateLimiter(cfg, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	defer limiter.Stop()
	if got, want := limiter.retentionDuration(), 48*time.Hour; got != want {
		t.Fatalf("maximum retention = %s, want %s", got, want)
	}
}

func TestNewRateLimiter(t *testing.T) {
	cfg := RateLimitConfig{Read: RateLimitBucket{Limit: 10, Window: time.Second, Burst: 5}}
	rl := NewRateLimiter(cfg, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	defer rl.Stop()

	if rl.config.Read.Limit != 10 {
		t.Errorf("config.Read.Limit = %d, want 10", rl.config.Read.Limit)
	}
	// Unset classes fall back to the spec defaults so a partial config never
	// silently disables enforcement.
	if rl.config.Write.Limit != 10 {
		t.Errorf("config.Write.Limit = %d, want 10 (default)", rl.config.Write.Limit)
	}
	if rl.config.Global.Limit != 240 {
		t.Errorf("config.Global.Limit = %d, want 240 (default)", rl.config.Global.Limit)
	}
}

func TestRateLimitStorageKeyUsesInstallationSecretAndHidesIdentity(t *testing.T) {
	limiter := &RateLimiter{}
	secret := bytes.Repeat([]byte{0x5a}, 32)
	limiter.SetIdentitySecret(secret)
	first, ok := limiter.storageKey("read|ip:192.0.2.1")
	if !ok || first == "" || strings.Contains(first, "192.0.2.1") {
		t.Fatalf("storageKey() = %q, %v", first, ok)
	}
	second, _ := limiter.storageKey("write|ip:192.0.2.1")
	if first == second {
		t.Fatal("storage key did not include endpoint class")
	}
	other := &RateLimiter{}
	other.SetIdentitySecret(bytes.Repeat([]byte{0x6b}, 32))
	third, _ := other.storageKey("read|ip:192.0.2.1")
	if first == third {
		t.Fatal("storage key did not depend on installation secret")
	}
	limiter.SetIdentitySecret(nil)
	if _, ok := limiter.storageKey("read|ip:192.0.2.1"); ok {
		t.Fatal("storage key was produced without the installation secret")
	}
}

func TestReportRateLimiterCountsBothWeightedWindows(t *testing.T) {
	shared := &RateLimiter{windows: make(map[string]rateLimitWindow), maxWindows: maxRateLimitWindows}
	shared.SetIdentitySecret(bytes.Repeat([]byte{0x31}, 32))
	limiter := NewReportRateLimiter(2, 10)
	defer limiter.Stop()
	limiter.SetRateLimiter(shared)
	for attempt := 1; attempt <= 2; attempt++ {
		if allowed, _ := limiter.AllowAndRetry("192.0.2.42"); !allowed {
			t.Fatalf("report attempt %d unexpectedly blocked", attempt)
		}
	}
	if allowed, retry := limiter.AllowAndRetry("192.0.2.42"); allowed || retry <= 0 {
		t.Fatalf("third report attempt = allowed %v, retry %v; want minute-window rejection", allowed, retry)
	}
	shared.windowMu.Lock()
	defer shared.windowMu.Unlock()
	if len(shared.windows) != 2 {
		t.Fatalf("stored report windows = %d, want distinct minute and burst counters", len(shared.windows))
	}
	for key, state := range shared.windows {
		if strings.Contains(key, "192.0.2.42") || state.count != 3 {
			t.Fatalf("report counter key/count = %q/%d; want HMAC key and all three attempts", key, state.count)
		}
	}
}

func TestRateLimiterAllow(t *testing.T) {
	cfg := RateLimitConfig{Read: RateLimitBucket{Limit: 100, Window: time.Second, Burst: 100}}
	rl := NewRateLimiter(cfg, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	defer rl.Stop()

	if !rl.Allow("192.0.2.1") {
		t.Error("expected Allow to return true for first request")
	}
}

func TestRateLimiterStop(t *testing.T) {
	cfg := DefaultRateLimitConfig()
	rl := NewRateLimiter(cfg, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	rl.Stop()
}

func TestRateLimiterCleanup(t *testing.T) {
	cfg := RateLimitConfig{Read: RateLimitBucket{Limit: 10, Window: time.Second, Burst: 5}}
	rl := &RateLimiter{
		limiters:        make(map[string]*clientLimiter),
		config:          cfg,
		cleanupInterval: 10 * time.Minute,
		stopCleanup:     make(chan struct{}),
	}

	key := "192.0.2.1|read"
	rl.getLimiter("192.0.2.1", rateClassRead)

	rl.mu.Lock()
	rl.limiters[key].lastSeen = time.Now().Add(-72 * time.Hour)
	rl.mu.Unlock()

	rl.cleanup()

	rl.mu.RLock()
	_, exists := rl.limiters[key]
	rl.mu.RUnlock()

	if exists {
		t.Error("expected stale limiter to be cleaned up")
	}
}

func TestRateLimitMiddlewareAllows(t *testing.T) {
	cfg := RateLimitConfig{Read: RateLimitBucket{Limit: 100, Window: time.Second, Burst: 100}}
	rl := NewRateLimiter(cfg, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	rl.SetIdentitySecret(bytes.Repeat([]byte{0x41}, 32))
	defer rl.Stop()

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	handler := RateLimitMiddleware(rl)(next)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.0.2.5:1234"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !called {
		t.Error("expected next handler to be called")
	}
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
}

func TestRateLimitMiddlewareAllowsAllowlistedRequests(t *testing.T) {
	cfg := RateLimitConfig{Read: RateLimitBucket{Limit: 1, Window: time.Hour, Burst: 1}}
	rl := NewRateLimiter(cfg, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	rl.SetIdentitySecret(bytes.Repeat([]byte{0x41}, 32))
	defer rl.Stop()
	allowlist := NewAllowlistLookup([]AllowlistEntry{{CIDR: "192.0.2.5/32"}})
	handler := AllowlistMiddleware(allowlist)(RateLimitMiddleware(rl)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "192.0.2.5:1234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: status = %d, want 200", i+1, rec.Code)
		}
	}
}

func TestRateLimitMiddlewareBlocks(t *testing.T) {
	cfg := RateLimitConfig{Read: RateLimitBucket{Limit: 1, Window: time.Hour, Burst: 1}}
	rl := NewRateLimiter(cfg, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	rl.SetIdentitySecret(bytes.Repeat([]byte{0x41}, 32))
	defer rl.Stop()

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler := RateLimitMiddleware(rl)(next)
	clientIP := "192.0.2.99:9999"

	req1 := httptest.NewRequest(http.MethodGet, "/", nil)
	req1.RemoteAddr = clientIP
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)

	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.RemoteAddr = clientIP
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusTooManyRequests {
		t.Errorf("second request: status = %d, want 429", rec2.Code)
	}
	if rec2.Header().Get("Retry-After") == "" {
		t.Error("expected Retry-After header on rate-limited response")
	}
}

func TestRateLimitMiddlewareWritesAuditEvent(t *testing.T) {
	logDir := t.TempDir()
	logger, err := applog.NewManager(logDir, applog.DefaultConfig())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	cfg := RateLimitConfig{Read: RateLimitBucket{Limit: 1, Window: time.Hour, Burst: 1}}
	rl := NewRateLimiter(cfg, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	rl.SetIdentitySecret(bytes.Repeat([]byte{0x41}, 32))
	rl.logManager = logger
	defer rl.Stop()
	handler := RateLimitMiddleware(rl)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for index := 0; index < 2; index++ {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/ip?token=never-log", nil)
		req.RemoteAddr = "192.0.2.99:9999"
		req.Header.Set("User-Agent", "rate-limit-test-agent")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	}
	logger.Close()
	content, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit.log: %v", err)
	}
	for _, expected := range []string{
		`"event_code":"security.rate_limit_exceeded"`,
		`"source":"api"`,
		`"user_agent":"rate-limit-test-agent"`,
		`"endpoint":"/api/v1/ip"`,
		`"limit":1`,
	} {
		if !strings.Contains(string(content), expected) {
			t.Errorf("audit log missing %q: %s", expected, content)
		}
	}
	if strings.Contains(string(content), `"src_endpoint"`) || strings.Contains(string(content), `"ip":"192.0.2.99"`) {
		t.Errorf("rate-limit audit event persisted a client address outside PCI DSS: %s", content)
	}
	securityData, err := os.ReadFile(filepath.Join(logDir, "security.log"))
	if err != nil {
		t.Fatalf("read security.log: %v", err)
	}
	if !strings.Contains(string(securityData), "192.0.2.99") {
		t.Errorf("security log omitted the rate-limited client's address: %s", securityData)
	}
	if strings.Contains(string(content), "never-log") {
		t.Errorf("audit log retained sensitive query data: %s", content)
	}
}

func TestRateLimitMiddlewareBlocks_InvokesOnBlocked(t *testing.T) {
	cfg := RateLimitConfig{Read: RateLimitBucket{Limit: 1, Window: time.Hour, Burst: 1}}
	rl := NewRateLimiter(cfg, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	rl.SetIdentitySecret(bytes.Repeat([]byte{0x41}, 32))
	defer rl.Stop()

	var gotIP string
	calls := 0
	rl.OnBlocked = func(clientIP string) {
		gotIP = clientIP
		calls++
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := RateLimitMiddleware(rl)(next)
	clientIP := "192.0.2.100:8888"

	req1 := httptest.NewRequest(http.MethodGet, "/", nil)
	req1.RemoteAddr = clientIP
	handler.ServeHTTP(httptest.NewRecorder(), req1)

	if calls != 0 {
		t.Errorf("OnBlocked called %d times on first (allowed) request, want 0", calls)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.RemoteAddr = clientIP
	handler.ServeHTTP(httptest.NewRecorder(), req2)

	if calls != 1 {
		t.Fatalf("OnBlocked called %d times, want 1", calls)
	}
	if gotIP != "192.0.2.100" {
		t.Errorf("OnBlocked clientIP = %q, want %q", gotIP, "192.0.2.100")
	}
}

func TestRateLimitMiddlewareUsesOneGlobalI2PBucket(t *testing.T) {
	limits := DefaultRateLimitConfig()
	limits.Global = RateLimitBucket{Limit: 1, Window: time.Minute, Burst: 1}
	rl := NewRateLimiter(limits, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	rl.SetIdentitySecret(bytes.Repeat([]byte{0x41}, 32))
	defer rl.Stop()
	trust := netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	trust.I2PAddress = "test.b32.i2p"
	rl.trust = trust
	handler := RateLimitMiddleware(rl)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for index, method := range []string{http.MethodGet, http.MethodPost} {
		req := httptest.NewRequest(method, "http://test.b32.i2p/", nil)
		req.RemoteAddr = "127.0.0.1:7654"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		want := http.StatusNoContent
		if index == 1 {
			want = http.StatusTooManyRequests
		}
		if rec.Code != want {
			t.Errorf("request %d status = %d, want %d", index+1, rec.Code, want)
		}
	}
}

// TestRateLimitBodyOmitsRetryAfter locks in AI.md PART 12: the 429 body carries
// only ok/error/message and the wait time travels in the header alone.
func TestRateLimitBodyOmitsRetryAfter(t *testing.T) {
	cfg := RateLimitConfig{Read: RateLimitBucket{Limit: 1, Window: time.Hour, Burst: 1}}
	rl := NewRateLimiter(cfg, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	rl.SetIdentitySecret(bytes.Repeat([]byte{0x41}, 32))
	defer rl.Stop()

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	handler := RateLimitMiddleware(rl)(next)

	var rec *httptest.ResponseRecorder
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "192.0.2.77:1111"
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	}

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("Retry-After header missing")
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body is not JSON: %v", err)
	}
	if _, present := body["retry_after"]; present {
		t.Error("429 body must not contain a retry_after field")
	}
	if body["error"] != "RATE_LIMITED" {
		t.Errorf("error = %v, want RATE_LIMITED", body["error"])
	}
}

// TestRateLimitWriteClassExhaustsFirst verifies POSTs are metered against the
// write bucket (10/min) while GETs still pass on the far larger read bucket.
func TestRateLimitWriteClassExhaustsFirst(t *testing.T) {
	rl := NewRateLimiter(DefaultRateLimitConfig(), netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	rl.SetIdentitySecret(bytes.Repeat([]byte{0x41}, 32))
	defer rl.Stop()

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	handler := RateLimitMiddleware(rl)(next)
	const addr = "192.0.2.88:2222"

	var lastWrite int
	for i := 0; i < 11; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/anything", nil)
		req.RemoteAddr = addr
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		lastWrite = rec.Code
	}
	if lastWrite != http.StatusTooManyRequests {
		t.Errorf("11th POST status = %d, want 429", lastWrite)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/anything", nil)
	req.RemoteAddr = addr
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code == http.StatusTooManyRequests {
		t.Error("GET was rejected even though the read bucket is untouched")
	}
}

// TestClassifyRequest covers the AI.md PART 12 endpoint classes.
func TestClassifyRequest(t *testing.T) {
	tests := []struct {
		method string
		path   string
		want   rateClass
	}{
		{http.MethodGet, "/api/v1/ip", rateClassRead},
		{http.MethodHead, "/api/v1/ip", rateClassRead},
		{http.MethodPost, "/api/v1/ip", rateClassWrite},
		{http.MethodDelete, "/api/v1/ip", rateClassWrite},
		{http.MethodGet, "/healthz", rateClassHealth},
		{http.MethodGet, "/api/v1/server/healthz", rateClassHealth},
		{http.MethodPost, "/server/preferences/token/restore", rateClassStrict},
		{http.MethodPost, "/server/preferences/tokens", rateClassStrict},
		{http.MethodPost, "/api/v1/server/preferences/tokens", rateClassStrict},
		{http.MethodGet, "/server/preferences/tokens", rateClassRead},
		{http.MethodGet, "/api/v1/server/preferences/tokens", rateClassRead},
		{http.MethodPost, "/api/v1/server/preferences/tokens/primary/rotate", rateClassStrict},
	}
	for _, tt := range tests {
		req := httptest.NewRequest(tt.method, tt.path, nil)
		if got := classifyRequest(req); got != tt.want {
			t.Errorf("classifyRequest(%s %s) = %q, want %q", tt.method, tt.path, got, tt.want)
		}
	}
}

func TestGetClientIP(t *testing.T) {
	tests := []struct {
		name       string
		remoteAddr string
		xff        string
		xri        string
		want       string
	}{
		// 192.0.2.x is TEST-NET-1 — not in any trusted CIDR, so proxy headers are ignored.
		{"remote addr only", "192.0.2.1:1234", "", "", "192.0.2.1"},
		// 10.x.x.x is RFC 1918 private — always trusted; proxy headers are honored.
		{"x-forwarded-for single", "10.0.0.1:1234", "1.2.3.4", "", "1.2.3.4"},
		{"x-forwarded-for multiple", "10.0.0.1:1234", "1.2.3.4,5.6.7.8", "", "5.6.7.8"},
		{"x-real-ip", "10.0.0.1:1234", "", "9.9.9.9", "9.9.9.9"},
		// AI.md PART 12 selects X-Forwarded-For first in auto mode.
		{"xff wins over x-real-ip", "10.0.0.1:1234", "1.1.1.1", "9.9.9.9", "1.1.1.1"},
	}
	rl := NewRateLimiter(DefaultRateLimitConfig(), netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	defer rl.Stop()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tt.remoteAddr
			if tt.xff != "" {
				req.Header.Set("X-Forwarded-For", tt.xff)
			}
			if tt.xri != "" {
				req.Header.Set("X-Real-IP", tt.xri)
			}
			got := rl.getClientIP(req)
			if got != tt.want {
				t.Errorf("getClientIP() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRateLimitMiddlewareUsesDistinctFullIPv6Addresses(t *testing.T) {
	cfg := DefaultRateLimitConfig()
	cfg.Read = RateLimitBucket{Limit: 1, Window: time.Minute, Burst: 1}
	cfg.Global = RateLimitBucket{Limit: 10, Window: time.Minute, Burst: 10}
	limiter := NewRateLimiter(cfg, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	limiter.SetIdentitySecret(bytes.Repeat([]byte{0x41}, 32))
	defer limiter.Stop()
	handler := RateLimitMiddleware(limiter)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := func(remoteAddr string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/ip", nil)
		req.RemoteAddr = remoteAddr
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	if got := request("[2001:db8::1]:1234"); got != http.StatusNoContent {
		t.Fatalf("first request from 2001:db8::1 = %d, want 204", got)
	}
	if got := request("[2001:db8::1]:5678"); got != http.StatusTooManyRequests {
		t.Fatalf("second request from 2001:db8::1 = %d, want 429", got)
	}
	if got := request("[2001:db8::2]:1234"); got != http.StatusNoContent {
		t.Fatalf("first request from 2001:db8::2 = %d, want 204; IPv6 addresses must have separate buckets", got)
	}
}
