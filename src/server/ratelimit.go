package server

import (
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	i18n "github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/publicjson"
	dbstore "github.com/apimgr/ipgaze/src/db"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/apimgr/ipgaze/src/server/handler"
	servermetrics "github.com/apimgr/ipgaze/src/server/metrics"
	"golang.org/x/time/rate"
)

// rateClass identifies which per-endpoint-class bucket a request belongs to
// per AI.md PART 12: Read (GET/HEAD), Write (everything else), Health.
type rateClass string

const (
	rateClassRead   rateClass = "read"
	rateClassWrite  rateClass = "write"
	rateClassHealth rateClass = "health"
	rateClassStrict rateClass = "strict"
	// rateClassGlobal is the absolute per-client ceiling across all classes.
	rateClassGlobal rateClass = "global"
)

// RateLimitBucket is one endpoint class's limit.
type RateLimitBucket struct {
	// Limit is the number of requests allowed per Window.
	Limit int
	// Window is the length of the sliding window.
	Window time.Duration
	// Burst is the maximum instantaneous burst. When zero it defaults to Limit.
	Burst int
}

// effectiveWindow guards against a misconfigured zero/negative window, which
// would make the computed rate infinite and silently disable rate limiting.
func (b RateLimitBucket) effectiveWindow() time.Duration {
	if b.Window <= 0 {
		return time.Minute
	}
	return b.Window
}

// effectiveBurst returns the burst size, defaulting to the full limit so a
// client may spend its whole allowance at once and then refill gradually.
func (b RateLimitBucket) effectiveBurst() int {
	if b.Burst > 0 {
		return b.Burst
	}
	if b.Limit > 0 {
		return b.Limit
	}
	return 1
}

// configured reports whether this bucket enforces anything.
func (b RateLimitBucket) configured() bool {
	return b.Limit > 0
}

// RateLimitConfig holds per-class rate limiter configuration per AI.md PART 12.
// Anonymous callers use IP identity; valid Bearer callers use token identity.
type RateLimitConfig struct {
	// Read applies to GET and HEAD requests.
	Read RateLimitBucket
	// Write applies to POST, PUT, PATCH, DELETE and every other method.
	Write RateLimitBucket
	// Health applies to the health-check endpoints.
	Health RateLimitBucket
	// Strict applies to token reveal, rotate, and restore attempts.
	Strict RateLimitBucket
	// AuthFailures controls the per-IP failed-authentication lockout.
	AuthFailures              RateLimitBucket
	AuthFailurePrefixRequests int
	AuthFailureGlobalRequests int
	// Global is the absolute per-client ceiling across all classes.
	Global RateLimitBucket
}

// DefaultRateLimitConfig returns the AI.md PART 12 per-class defaults:
// read 120/min, write 10/min, health 120/min, global ceiling 240/min.
func DefaultRateLimitConfig() RateLimitConfig {
	return RateLimitConfig{
		Read:                      RateLimitBucket{Limit: 120, Window: time.Minute},
		Write:                     RateLimitBucket{Limit: 10, Window: time.Minute},
		Health:                    RateLimitBucket{Limit: 120, Window: time.Minute},
		Strict:                    RateLimitBucket{Limit: 10, Window: 15 * time.Minute},
		AuthFailures:              RateLimitBucket{Limit: 5, Window: 15 * time.Minute},
		AuthFailurePrefixRequests: 20,
		AuthFailureGlobalRequests: 1000,
		Global:                    RateLimitBucket{Limit: 240, Window: time.Minute},
	}
}

// bucketFor returns the configured bucket for a class.
func (c RateLimitConfig) bucketFor(class rateClass) RateLimitBucket {
	switch class {
	case rateClassWrite:
		return c.Write
	case rateClassHealth:
		return c.Health
	case rateClassStrict:
		return c.Strict
	case rateClassGlobal:
		return c.Global
	default:
		return c.Read
	}
}

// RateLimiter manages per-client, per-class limits with trusted proxy support.
type RateLimiter struct {
	limiters                  map[string]*clientLimiter
	lru                       *list.List
	config                    RateLimitConfig
	db                        *dbstore.Store
	counterMu                 sync.RWMutex
	windowCounter             rateLimitWindowCounter
	counterVersion            uint64
	cacheFallback             atomic.Bool
	fallbackWarned            atomic.Bool
	identityForToken          func(string, bool) (string, bool)
	identitySecret            []byte
	authFailures              map[string][]time.Time
	authFailureSaturatedUntil time.Time
	trust                     *netutil.TrustResolver
	mu                        sync.RWMutex
	cleanupInterval           time.Duration
	stopCleanup               chan struct{}
	stopOnce                  sync.Once
	stopErr                   error
	flushContext              context.Context
	flushCancel               context.CancelFunc
	flushDone                 sync.WaitGroup
	windowMu                  sync.Mutex
	windows                   map[string]rateLimitWindow
	flushNow                  chan chan error
	maxWindows                int
	// logManager receives a security.log entry for every rejection so
	// Fail2ban can ban a sustained offender (AI.md PART 11).
	logManager *applog.Manager
	// OnBlocked, if set, is invoked whenever a request is rejected for
	// exceeding the rate limit. Kept as a caller-supplied hook rather than a
	// direct dependency so this package stays decoupled from the notification
	// subsystem (AI.md PART 17/18's security_alert event).
	OnBlocked func(clientIP string)
}

type rateLimitWindow struct {
	count, previous int64
	start           int64
	windowSeconds   int64
	lastSeen        time.Time
}

const maxRateLimitWindows = 65536

type rateLimitWindowCounter interface {
	SupportsRateLimitWindow() bool
	RateLimitWindow(context.Context, string, time.Time, time.Duration, int, bool) (int64, time.Time, error)
}

type clientLimiter struct {
	limiter  *rate.Limiter
	lastSeen time.Time
	entry    *list.Element
	key      string
}

const maxPerIPRateLimiters = 65536

// NewRateLimiter creates a new rate limiter.
// trust is used to gate proxy header trust when extracting client IPs per AI.md PART 11/15.
// Any class left at its zero value falls back to the AI.md PART 12 default for
// that class, so a partially-populated config never disables enforcement.
func NewRateLimiter(cfg RateLimitConfig, trust *netutil.TrustResolver) *RateLimiter {
	defaults := DefaultRateLimitConfig()
	if !cfg.Read.configured() {
		cfg.Read = defaults.Read
	}
	if !cfg.Write.configured() {
		cfg.Write = defaults.Write
	}
	if !cfg.Health.configured() {
		cfg.Health = defaults.Health
	}
	if !cfg.Strict.configured() {
		cfg.Strict = defaults.Strict
	}
	if !cfg.AuthFailures.configured() {
		cfg.AuthFailures = defaults.AuthFailures
	}
	if !cfg.Global.configured() {
		cfg.Global = defaults.Global
	}
	if cfg.AuthFailurePrefixRequests < 1 {
		cfg.AuthFailurePrefixRequests = defaults.AuthFailurePrefixRequests
	}
	if cfg.AuthFailureGlobalRequests < 1 {
		cfg.AuthFailureGlobalRequests = defaults.AuthFailureGlobalRequests
	}

	flushContext, flushCancel := context.WithCancel(context.Background())
	rl := &RateLimiter{
		limiters:        make(map[string]*clientLimiter),
		lru:             list.New(),
		config:          cfg,
		authFailures:    make(map[string][]time.Time),
		trust:           trust,
		cleanupInterval: 10 * time.Minute,
		stopCleanup:     make(chan struct{}),
		flushContext:    flushContext,
		flushCancel:     flushCancel,
		windows:         make(map[string]rateLimitWindow),
		flushNow:        make(chan chan error),
		maxWindows:      maxRateLimitWindows,
	}

	rl.flushDone.Add(1)
	go rl.cleanupLoop()

	return rl
}

// AuthFailureBlocked reports whether an IP has reached its failed-auth limit.
func (rl *RateLimiter) AuthFailureBlocked(clientIP string) (bool, time.Duration) {
	if rl.hasWindowBackend() {
		now := time.Now()
		count, oldest, err := rl.countWindow("auth_failures|ip:"+clientIP, now, rl.config.AuthFailures.effectiveWindow(), rl.config.AuthFailures.Limit, false)
		if err != nil {
			return true, rl.config.AuthFailures.effectiveWindow()
		}
		if count >= int64(rl.config.AuthFailures.Limit) {
			return true, rateLimitRetryAfter(oldest, rl.config.AuthFailures.effectiveWindow(), now)
		}
		return false, 0
	}
	key, ok := rl.storageKey("auth_failures|ip:" + clientIP)
	if !ok {
		return true, rl.config.AuthFailures.effectiveWindow()
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	window := rl.config.AuthFailures.effectiveWindow()
	cutoff := now.Add(-window)
	failures := rl.authFailures[key]
	first := 0
	for first < len(failures) && failures[first].Before(cutoff) {
		first++
	}
	failures = failures[first:]
	if len(failures) == 0 {
		delete(rl.authFailures, key)
		return false, 0
	}
	rl.authFailures[key] = failures
	if len(failures) < rl.config.AuthFailures.Limit {
		return false, 0
	}
	return true, time.Until(failures[0].Add(window))
}

// RecordAuthFailure adds one failed authentication to the per-IP window.
func (rl *RateLimiter) RecordAuthFailure(clientIP string, existingPrefix ...string) {
	identities := []string{"ip:" + clientIP, "global"}
	if len(existingPrefix) > 0 && existingPrefix[0] != "" {
		identities = append(identities, "prefix:"+existingPrefix[0])
	}
	keys := make([]string, 0, len(identities))
	for _, identity := range identities {
		key, ok := rl.storageKey("auth_failures|" + identity)
		if !ok {
			rl.mu.Lock()
			rl.authFailureSaturatedUntil = time.Now().Add(rl.config.AuthFailures.effectiveWindow())
			rl.mu.Unlock()
			return
		}
		keys = append(keys, key)
	}
	if rl.hasWindowBackend() {
		for _, key := range identities {
			if _, _, err := rl.countWindow("auth_failures|"+key, time.Now(), rl.config.AuthFailures.effectiveWindow(), rl.config.AuthFailures.Limit+1, true); err != nil {
				log.Printf("rate-limit failed-auth counter update failed: %v", err)
			}
		}
		return
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	for _, key := range keys {
		if _, exists := rl.authFailures[key]; !exists && len(rl.authFailures) >= maxPerIPRateLimiters*2 {
			rl.authFailureSaturatedUntil = now.Add(rl.config.AuthFailures.effectiveWindow())
			continue
		}
		rl.authFailures[key] = append(rl.authFailures[key], now)
	}
}

// AuthFailureBudgetBlocked checks the shared prefix/global budgets. Call it
// only after authentication fails so valid credentials cannot be locked out.
func (rl *RateLimiter) AuthFailureBudgetBlocked(existingPrefix string) (bool, time.Duration) {
	type budget struct {
		key   string
		limit int
	}
	budgets := []budget{{key: "global", limit: rl.config.AuthFailureGlobalRequests}}
	if existingPrefix != "" {
		budgets = append(budgets, budget{key: "prefix:" + existingPrefix, limit: rl.config.AuthFailurePrefixRequests})
	}
	now := time.Now()
	window := rl.config.AuthFailures.effectiveWindow()
	rl.mu.Lock()
	saturatedUntil := rl.authFailureSaturatedUntil
	rl.mu.Unlock()
	if saturatedUntil.After(now) {
		return true, time.Until(saturatedUntil)
	}
	for _, item := range budgets {
		var count int64
		var start time.Time
		var err error
		key := "auth_failures|" + item.key
		if rl.hasWindowBackend() {
			count, start, err = rl.countWindow(key, now, window, item.limit, false)
		} else {
			storageKey, ok := rl.storageKey(key)
			if !ok {
				return true, window
			}
			rl.mu.Lock()
			failures := rl.authFailures[storageKey]
			cutoff := now.Add(-window)
			first := 0
			for first < len(failures) && failures[first].Before(cutoff) {
				first++
			}
			failures = failures[first:]
			rl.authFailures[storageKey] = failures
			count = int64(len(failures))
			if len(failures) > 0 {
				start = failures[0]
			}
			rl.mu.Unlock()
		}
		if err != nil {
			return true, window
		}
		if count >= int64(item.limit) {
			return true, rateLimitRetryAfter(start, window, now)
		}
	}
	return false, 0
}

// SetLogManager attaches the log manager used to record rejections in
// security.log. Safe to leave unset; writes to a nil manager are no-ops.
func (rl *RateLimiter) SetLogManager(lm *applog.Manager) {
	rl.logManager = lm
}

// SetDB enables persisted sliding-window counters in the application database.
func (rl *RateLimiter) SetDB(db *dbstore.Store) {
	rl.db = db
}

func (rl *RateLimiter) SetWindowCounter(counter rateLimitWindowCounter) {
	rl.counterMu.Lock()
	defer rl.counterMu.Unlock()
	rl.counterVersion++
	if counter != nil && counter.SupportsRateLimitWindow() {
		rl.windowCounter = counter
		rl.cacheFallback.Store(false)
		rl.fallbackWarned.Store(false)
		return
	}
	rl.windowCounter = nil
	rl.cacheFallback.Store(false)
	rl.fallbackWarned.Store(false)
}

// CacheFallbackActive reports whether an external counter outage moved rate limits
// to the local window map. It is safe to read while requests are in flight.
func (rl *RateLimiter) CacheFallbackActive() bool {
	return rl != nil && rl.cacheFallback.Load()
}

func (rl *RateLimiter) currentWindowCounter() (rateLimitWindowCounter, uint64) {
	rl.counterMu.RLock()
	counter := rl.windowCounter
	version := rl.counterVersion
	rl.counterMu.RUnlock()
	return counter, version
}

func (rl *RateLimiter) hasWindowBackend() bool {
	counter, _ := rl.currentWindowCounter()
	return rl.db != nil || counter != nil || rl.CacheFallbackActive()
}

func (rl *RateLimiter) useMemoryFallback(version uint64) {
	rl.counterMu.Lock()
	if rl.windowCounter != nil && rl.counterVersion == version {
		rl.windowCounter = nil
		rl.counterVersion++
		rl.cacheFallback.Store(true)
		if rl.fallbackWarned.CompareAndSwap(false, true) {
			log.Printf("Warning: external rate-limit cache unavailable; using in-process counters backed by the database")
		}
	}
	rl.counterMu.Unlock()
}

// SetTokenIdentityResolver maps a validated Bearer token to its rate-limit subject.
// The boolean indicates whether the token was valid; invalid credentials remain per-IP.
func (rl *RateLimiter) SetTokenIdentityResolver(resolve func(string, bool) (string, bool)) {
	rl.identityForToken = resolve
}

// SetIdentitySecret installs the persistent installation secret used to derive
// opaque storage keys for rate-limit counters.
func (rl *RateLimiter) SetIdentitySecret(secret []byte) {
	rl.mu.Lock()
	for i := range rl.identitySecret {
		rl.identitySecret[i] = 0
	}
	rl.identitySecret = append([]byte(nil), secret...)
	rl.mu.Unlock()
}

func (rl *RateLimiter) storageKey(canonicalIdentityAndClass string) (string, bool) {
	rl.mu.RLock()
	secret := append([]byte(nil), rl.identitySecret...)
	rl.mu.RUnlock()
	if len(secret) != 32 {
		return "", false
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(canonicalIdentityAndClass))
	return hex.EncodeToString(mac.Sum(nil)), true
}

func (rl *RateLimiter) countWindow(key string, now time.Time, window time.Duration, threshold int, add bool) (int64, time.Time, error) {
	counter, version := rl.currentWindowCounter()
	if counter != nil {
		storageKey, ok := rl.storageKey(key)
		if !ok {
			return 0, time.Time{}, errors.New("rate-limit identity secret unavailable")
		}
		count, start, err := counter.RateLimitWindow(context.Background(), storageKey, now, window, threshold, add)
		if err == nil {
			return count, start, nil
		}
		rl.useMemoryFallback(version)
	}
	return rl.rateWindow(key, now, window, add)
}

func (rl *RateLimiter) requestSubject(r *http.Request, class rateClass) string {
	clientIP := rl.getClientIP(r)
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") && rl.identityForToken != nil {
		if subject, ok := rl.identityForToken(parts[1], class == rateClassStrict); ok {
			return subject
		}
	} else if class == rateClassStrict && rl.identityForToken != nil {
		if cookie, err := r.Cookie(handler.OwnerTokenCookieName); err == nil {
			if subject, ok := rl.identityForToken(cookie.Value, true); ok {
				return subject
			}
		}
	}
	return "ip:" + clientIP
}

func (rl *RateLimiter) tokenAbuseSubject(r *http.Request) (string, bool) {
	if rl == nil || rl.identityForToken == nil {
		return "", false
	}
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	return rl.identityForToken(parts[1], false)
}

func (rl *RateLimiter) allowPersisted(class rateClass, subject string) bool {
	if !rl.hasWindowBackend() {
		return false
	}
	now := time.Now()
	keys := []struct {
		name   string
		bucket RateLimitBucket
	}{{string(class), rl.config.bucketFor(class)}}
	if class != rateClassGlobal {
		keys = append(keys, struct {
			name   string
			bucket RateLimitBucket
		}{string(rateClassGlobal), rl.config.Global})
	}
	allowed := true
	for _, key := range keys {
		count, _, err := rl.countWindow(key.name+"|"+subject, now, key.bucket.effectiveWindow(), key.bucket.Limit+1, true)
		keyAllowed := err == nil && count <= int64(key.bucket.Limit)
		if key.name == string(rateClassGlobal) {
			servermetrics.RecordRateLimitDecision("global", keyAllowed)
		} else {
			servermetrics.RecordRateLimitDecision("per_endpoint", keyAllowed)
		}
		if !keyAllowed {
			allowed = false
		}
	}
	return allowed
}

func (rl *RateLimiter) rateWindow(key string, now time.Time, window time.Duration, add bool) (int64, time.Time, error) {
	var ok bool
	key, ok = rl.storageKey(key)
	if !ok {
		return 0, time.Time{}, errors.New("rate-limit identity secret unavailable")
	}
	seconds := int64(window.Seconds())
	if seconds < 1 {
		seconds = 1
	}
	nowSeconds := now.Unix()
	start := nowSeconds - nowSeconds%seconds
	rl.windowMu.Lock()
	defer rl.windowMu.Unlock()
	state, ok := rl.windows[key]
	if !ok {
		rl.pruneRateWindowsLocked(now)
		maxWindows := rl.maxWindows
		if maxWindows <= 0 {
			maxWindows = maxRateLimitWindows
		}
		if len(rl.windows) >= maxWindows {
			return 0, time.Time{}, errors.New("rate-limit window capacity reached")
		}
		state = rateLimitWindow{start: start, windowSeconds: seconds}
		if rl.db != nil {
			var storedStart int64
			if err := rl.db.QueryRowContext(context.Background(), `SELECT count,prev_count,window_start FROM rate_limits WHERE key = ?`, key).Scan(&state.count, &state.previous, &storedStart); err == nil {
				state.start = storedStart
			} else if !errors.Is(err, sql.ErrNoRows) {
				return 0, time.Time{}, err
			}
		}
	}
	if start > state.start {
		if start-state.start >= 2*seconds {
			state.previous = 0
		} else {
			state.previous = state.count
		}
		state.count = 0
		state.start = start
	}
	if add {
		state.count++
	}
	state.windowSeconds = seconds
	state.lastSeen = now
	rl.windows[key] = state
	elapsed := float64(nowSeconds-state.start) / float64(seconds)
	return int64(math.Ceil(float64(state.previous)*(1-elapsed) + float64(state.count))), time.Unix(state.start, 0), nil
}

func (rl *RateLimiter) pruneRateWindowsLocked(now time.Time) {
	cutoff := now.Add(-rl.retentionDuration()).Unix()
	for key, state := range rl.windows {
		if state.windowSeconds <= 0 || state.start <= cutoff {
			delete(rl.windows, key)
		}
	}
}

func (rl *RateLimiter) flushWindows() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return rl.flushWindowsContext(ctx)
}

func (rl *RateLimiter) flushWindowsContext(ctx context.Context) error {
	if rl.db == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rl.windowMu.Lock()
	snapshot := make(map[string]rateLimitWindow, len(rl.windows))
	for key, value := range rl.windows {
		snapshot[key] = value
	}
	rl.windowMu.Unlock()
	if len(snapshot) == 0 {
		return rl.db.FlushHotCounters(ctx)
	}
	if err := rl.db.Write(ctx, func(tx *sql.Tx) error {
		for key, state := range snapshot {
			if _, err := tx.ExecContext(ctx, `INSERT INTO rate_limits(key,count,prev_count,window_start,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET count=excluded.count,prev_count=excluded.prev_count,window_start=excluded.window_start,updated_at=excluded.updated_at`, key, state.count, state.previous, state.start, time.Now().Unix()); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return rl.db.FlushHotCounters(ctx)
}

func (rl *RateLimiter) retryAfter(class rateClass, subject string) time.Duration {
	if !rl.hasWindowBackend() {
		return rl.config.bucketFor(class).effectiveWindow()
	}
	now := time.Now()
	windows := []struct {
		class  rateClass
		bucket RateLimitBucket
	}{{class, rl.config.bucketFor(class)}}
	if class != rateClassGlobal {
		windows = append(windows, struct {
			class  rateClass
			bucket RateLimitBucket
		}{rateClassGlobal, rl.config.Global})
	}
	var retry time.Duration
	for _, item := range windows {
		count, windowStart, err := rl.countWindow(fmt.Sprintf("%s|%s", item.class, subject), now, item.bucket.effectiveWindow(), item.bucket.Limit+1, false)
		if err != nil || count <= int64(item.bucket.Limit) {
			continue
		}
		remaining := windowStart.Add(item.bucket.effectiveWindow()).Sub(now)
		if remaining > retry {
			retry = remaining
		}
	}
	if retry < time.Second {
		return time.Second
	}
	return retry
}

func rateLimitRetryAfter(oldest time.Time, window time.Duration, now time.Time) time.Duration {
	if oldest.IsZero() {
		return window
	}
	retry := oldest.Add(window).Sub(now)
	if retry < time.Second {
		return time.Second
	}
	return retry
}

// cleanupLoop periodically removes stale rate limiters
func (rl *RateLimiter) cleanupLoop() {
	defer rl.flushDone.Done()
	flushTicker := time.NewTicker(30 * time.Second)
	cleanupTicker := time.NewTicker(rl.cleanupInterval)
	defer flushTicker.Stop()
	defer cleanupTicker.Stop()

	for {
		select {
		case <-flushTicker.C:
			ctx, cancel := context.WithTimeout(rl.flushContext, 10*time.Second)
			err := rl.flushWindowsContext(ctx)
			cancel()
			if err != nil {
				log.Printf("rate-limit window flush failed: %v", err)
			}
		case <-cleanupTicker.C:
			rl.cleanup()
		case result := <-rl.flushNow:
			result <- rl.flushWindows()
		case <-rl.stopCleanup:
			return
		}
	}
}

// cleanup removes limiters that haven't been seen in a while
func (rl *RateLimiter) cleanup() {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	cutoff := time.Now().Add(-rl.retentionDuration())
	for key, cl := range rl.limiters {
		if cl.lastSeen.Before(cutoff) {
			delete(rl.limiters, key)
			rl.lru.Remove(cl.entry)
		}
	}
	rl.windowMu.Lock()
	rl.pruneRateWindowsLocked(time.Now())
	rl.windowMu.Unlock()
	if rl.db != nil {
		cutoffUnix := time.Now().Add(-rl.retentionDuration()).Unix()
		if _, err := rl.db.Exec(`DELETE FROM rate_limits WHERE key IN (SELECT key FROM rate_limits WHERE window_start <= ? LIMIT 500)`, cutoffUnix); err != nil {
			log.Printf("rate-limit window cleanup failed: %v", err)
		}
	}
}

func (rl *RateLimiter) retentionDuration() time.Duration {
	maxWindow := time.Minute
	for _, bucket := range []RateLimitBucket{rl.config.Read, rl.config.Write, rl.config.Health, rl.config.Strict, rl.config.AuthFailures, rl.config.Global} {
		window := bucket.effectiveWindow()
		if window > maxWindow {
			maxWindow = window
		}
	}
	retention := 2 * maxWindow
	if retention < 48*time.Hour {
		return 48 * time.Hour
	}
	return retention
}

// Stop stops the cleanup goroutine and bounds its final database flush.
func (rl *RateLimiter) Stop() {
	if err := rl.StopWithContext(context.Background()); err != nil {
		log.Printf("final rate-limit window flush failed: %v", err)
	}
}

// StopWithContext cancels an in-progress background flush and applies the
// caller's shutdown deadline to the final rate-limit and hot-counter flush.
func (rl *RateLimiter) StopWithContext(ctx context.Context) error {
	if rl == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rl.stopOnce.Do(func() {
		rl.flushCancel()
		close(rl.stopCleanup)
		done := make(chan struct{})
		go func() {
			rl.flushDone.Wait()
			close(done)
		}()
		select {
		case <-done:
			rl.stopErr = rl.flushWindowsContext(ctx)
		case <-ctx.Done():
			rl.stopErr = ctx.Err()
		}
	})
	return rl.stopErr
}

// ReportRateLimiter caps the public browser-report endpoints per source IP
// (AI.md PART 11 "Reports Endpoint": rate-limit per-IP to prevent flooding).
// It is deliberately separate from the request RateLimiter: report POSTs are
// emitted by the browser, not by the user, so they must not consume the
// client's normal write budget — and the ceiling is configured on its own
// under web.reports.
type ReportRateLimiter struct {
	mu sync.RWMutex
	// perMinute is the sustained ceiling across all report types.
	perMinute int
	// burst is the short-burst allowance.
	burst  int
	shared *RateLimiter
}

// NewReportRateLimiter builds a limiter allowing perMinute reports per minute
// per IP with the given short burst. Non-positive values fall back to the
// AI.md PART 11 defaults so a partly-filled config never disables the ceiling.
func NewReportRateLimiter(perMinute, burst int) *ReportRateLimiter {
	if perMinute < 1 {
		perMinute = 60
	}
	if burst < 1 {
		burst = 10
	}
	return &ReportRateLimiter{perMinute: perMinute, burst: burst}
}

// Allow reports whether one more report from clientIP is within the ceiling.
// A nil limiter allows everything so callers need no nil guard.
func (rrl *ReportRateLimiter) Allow(clientIP string) bool {
	allowed, _ := rrl.AllowAndRetry(clientIP)
	return allowed
}

// SetRateLimiter shares the application counter backend and installation key.
func (rrl *ReportRateLimiter) SetRateLimiter(shared *RateLimiter) {
	if rrl == nil {
		return
	}
	rrl.mu.Lock()
	rrl.shared = shared
	rrl.mu.Unlock()
}

// AllowAndRetry counts one attempt in both weighted report windows.
func (rrl *ReportRateLimiter) AllowAndRetry(clientIP string) (bool, time.Duration) {
	if rrl == nil {
		return true, 0
	}
	rrl.mu.RLock()
	shared := rrl.shared
	perMinute, burst := rrl.perMinute, rrl.burst
	rrl.mu.RUnlock()
	if shared != nil {
		now := time.Now()
		minuteCount, minuteStart, minuteErr := shared.countWindow("reports_minute|ip:"+clientIP, now, time.Minute, perMinute+1, true)
		burstCount, burstStart, burstErr := shared.countWindow("reports_burst|ip:"+clientIP, now, 10*time.Second, burst+1, true)
		if minuteErr != nil || burstErr != nil {
			return false, time.Minute
		}
		var retry time.Duration
		if minuteCount > int64(perMinute) {
			retry = rateLimitRetryAfter(minuteStart, time.Minute, now)
		}
		if burstCount > int64(burst) {
			burstRetry := rateLimitRetryAfter(burstStart, 10*time.Second, now)
			if burstRetry > retry {
				retry = burstRetry
			}
		}
		return retry == 0, retry
	}
	return false, time.Minute
}

// Stop detaches the shared limiter so subsequent report attempts fail closed.
func (rrl *ReportRateLimiter) Stop() {
	if rrl == nil {
		return
	}
	rrl.mu.Lock()
	rrl.shared = nil
	rrl.mu.Unlock()
}

// getLimiter returns the rate limiter for a given client IP and endpoint class.
func (rl *RateLimiter) getLimiter(clientIP string, class rateClass) *rate.Limiter {
	key := clientIP + "|" + string(class)

	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.lru == nil {
		rl.lru = list.New()
		for existingKey, existing := range rl.limiters {
			existing.key = existingKey
			existing.entry = rl.lru.PushFront(existing)
		}
	}

	cl, exists := rl.limiters[key]
	if !exists {
		if rl.lru.Len() >= maxPerIPRateLimiters {
			entry := rl.lru.Back()
			if entry != nil {
				oldest := entry.Value.(*clientLimiter)
				delete(rl.limiters, oldest.key)
				rl.lru.Remove(entry)
			}
		}
		bucket := rl.config.bucketFor(class)
		rps := rate.Limit(float64(bucket.Limit) / bucket.effectiveWindow().Seconds())
		cl = &clientLimiter{
			limiter: rate.NewLimiter(rps, bucket.effectiveBurst()),
			key:     key,
		}
		rl.limiters[key] = cl
		cl.entry = rl.lru.PushFront(cl)
	}

	cl.lastSeen = time.Now()
	rl.lru.MoveToFront(cl.entry)
	return cl.limiter
}

// Allow reports whether a read-class request from the given IP is allowed.
// It is the convenience form of AllowClass for callers outside the middleware.
func (rl *RateLimiter) Allow(clientIP string) bool {
	return rl.AllowClass(clientIP, rateClassRead)
}

// AllowClass consumes one token from the class bucket and one from the global
// ceiling. Both must have capacity for the request to proceed; the global
// bucket is only charged when the class bucket admitted the request, so a
// rejected request never eats the caller's overall allowance twice.
func (rl *RateLimiter) AllowClass(clientIP string, class rateClass) bool {
	endpointAllowed := rl.getLimiter(clientIP, class).Allow()
	servermetrics.RecordRateLimitDecision("per_endpoint", endpointAllowed)
	if !endpointAllowed {
		return false
	}
	globalAllowed := rl.getLimiter(clientIP, rateClassGlobal).Allow()
	servermetrics.RecordRateLimitDecision("global", globalAllowed)
	return globalAllowed
}

// classifyRequest maps a request to its endpoint class per AI.md PART 12.
func classifyRequest(r *http.Request) rateClass {
	if healthCheckPaths[r.URL.Path] || isVersionedAPISuffix(r.URL.Path, "server/healthz") {
		return rateClassHealth
	}
	if r.Method == http.MethodPost && (r.URL.Path == "/server/preferences/tokens" ||
		isVersionedAPIPath(r.URL.Path) && strings.HasSuffix(r.URL.Path, "/server/preferences/tokens")) {
		return rateClassStrict
	}
	switch r.URL.Path {
	case "/server/preferences/token/reveal", "/server/preferences/token/rotate", "/server/preferences/token/restore", "/server/preferences/token/create",
		"/server/preferences/token/revoke":
		return rateClassStrict
	}
	if isVersionedAPIPath(r.URL.Path) && strings.Contains(r.URL.Path, "/server/preferences/tokens/") &&
		(strings.HasSuffix(r.URL.Path, "/reveal") || strings.HasSuffix(r.URL.Path, "/rotate")) {
		return rateClassStrict
	}
	if isVersionedAPIPath(r.URL.Path) && strings.HasSuffix(r.URL.Path, "/server/preferences/tokens/primary") {
		return rateClassStrict
	}
	if strings.HasPrefix(r.URL.Path, "/server/preferences/tokens/") &&
		(strings.HasSuffix(r.URL.Path, "/reveal") || strings.HasSuffix(r.URL.Path, "/rotate")) {
		return rateClassStrict
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return rateClassRead
	}
	return rateClassWrite
}

// RateLimitMiddleware creates HTTP middleware for per-IP, per-class rate limiting.
func RateLimitMiddleware(rl *RateLimiter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			clientIP := rl.getClientIP(r)
			if blocked, retryAfter := rl.AuthFailureBlocked(clientIP); blocked {
				servermetrics.RecordRateLimitDecision("per_ip", false)
				rl.logRateLimitExceeded(r, clientIP, rl.config.AuthFailures.Limit)
				writeRateLimitResponse(w, r, retryAfter)
				return
			}
			if IsAllowlisted(r.Context()) {
				next.ServeHTTP(w, r)
				return
			}
			class := classifyRequest(r)
			isI2P := netutil.IsI2PRequest(r, rl.trust)
			if isI2P {
				// I2P streams share one loopback listener, so apply one dedicated
				// global bucket instead of charging 127.0.0.1 to per-IP classes.
				class = rateClassGlobal
			}

			var allowed bool
			if isI2P {
				allowed = rl.getLimiter(clientIP, rateClassGlobal).Allow()
				servermetrics.RecordRateLimitDecision("global", allowed)
			} else if rl.hasWindowBackend() {
				subject := rl.requestSubject(r, class)
				allowed = rl.allowPersisted(class, subject)
				identityLimit := "per_ip"
				if !strings.HasPrefix(subject, "ip:") {
					identityLimit = "per_user"
				}
				servermetrics.RecordRateLimitDecision(identityLimit, allowed)
			} else {
				allowed = rl.AllowClass(clientIP, class)
				servermetrics.RecordRateLimitDecision("per_ip", allowed)
			}
			if !allowed {
				if rl.OnBlocked != nil {
					rl.OnBlocked(clientIP)
				}
				// Fail2ban-consumable record of the rejection (AI.md PART 11).
				rl.logManager.WriteSecurity("Rate limit exceeded", sanitizeLogValue(clientIP))
				limit := rl.config.bucketFor(class).Limit
				if isI2P {
					limit = rl.config.Global.Limit
				}
				rl.logRateLimitExceeded(r, clientIP, limit)

				subject := "ip:" + clientIP
				if !isI2P {
					subject = rl.requestSubject(r, class)
				}
				writeRateLimitResponse(w, r, rl.retryAfter(class, subject))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func (rl *RateLimiter) logRateLimitExceeded(r *http.Request, clientIP string, limit int) {
	if rl == nil || rl.logManager == nil {
		return
	}
	source := "web"
	if r != nil {
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api" {
			source = "api"
		} else if r.URL.Path == "/mcp" || strings.HasPrefix(r.URL.Path, "/mcp/") {
			source = "mcp"
		}
	}
	endpoint := ""
	userAgent := ""
	if r != nil {
		endpoint = sanitizeLogValue(r.URL.Path)
		userAgent = r.UserAgent()
	}
	rl.logManager.WriteRequestAudit(applog.AuditEvent{
		Event: "security.rate_limit_exceeded", Source: source, Category: "security", Severity: "warn", Result: "failure",
		Actor:   applog.AuditActor{Type: "anonymous", IP: sanitizeLogValue(clientIP)},
		Details: map[string]any{"endpoint": endpoint, "limit": limit},
	}, userAgent)
}

func writeRateLimitResponse(w http.ResponseWriter, r *http.Request, retryAfter time.Duration) {
	seconds := int((retryAfter + time.Second - 1) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	writeRateLimitedBody(w, i18n.T(i18n.WithLang(r.Context(), i18n.DetectLocale(r)), "errors.rate_limited"))
}

// writeRateLimitedBody writes the canonical 429 JSON body. The message is
// emitted through the JSON string encoder so a translated string containing a
// quote or backslash cannot break the document.
func writeRateLimitedBody(w http.ResponseWriter, msg string) {
	body := struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}{false, "RATE_LIMITED", msg}
	b, err := publicjson.Marshal(body, false)
	if err != nil {
		return
	}
	//nolint:errcheck
	w.Write(b)
}

// getClientIP extracts the real client IP, honoring proxy headers only when the peer is trusted.
func (rl *RateLimiter) getClientIP(r *http.Request) string {
	return clientIPIdentifier(r, rl.trust)
}
