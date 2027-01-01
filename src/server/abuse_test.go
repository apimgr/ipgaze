package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/db"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/netutil"
)

func newAbuseTestDB(t *testing.T) *db.Store {
	t.Helper()
	conn, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	if err := db.EnsureSchema(conn); err != nil {
		_ = conn.Close()
		t.Fatalf("ensure test schema: %v", err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	return conn
}

func TestAbuseMiddlewarePermanentBlockAndAllowlistPrecedence(t *testing.T) {
	conn := newAbuseTestDB(t)
	policy := AbusePolicy{Permanent: []config.BlockedIPEntry{{CIDR: "198.51.100.0/24"}}}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	handler := AbuseMiddleware(conn, policy, nil, nil, nil, nil, nil)(next)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.12:1234"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("blocked request status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	allowlist := NewAllowlistLookup([]AllowlistEntry{{CIDR: "198.51.100.12"}})
	handler = AbuseMiddleware(conn, policy, nil, allowlist, nil, nil, nil)(next)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("allowlisted request status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	if err := persistTemporaryIPBlock(context.Background(), conn, "198.51.100.12", time.Now().Add(time.Hour), 1); err != nil {
		t.Fatalf("insert temporary block: %v", err)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var remaining int
	if err := conn.QueryRow(`SELECT COUNT(*) FROM ip_blocks WHERE ip = ?`, "198.51.100.12").Scan(&remaining); err != nil {
		t.Fatalf("check temporary block cleanup: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("allowlisted temporary block rows = %d, want 0", remaining)
	}
}

func TestAbuseMiddlewarePermanentBlockSupportsIPv4AndIPv6(t *testing.T) {
	policy := AbusePolicy{Permanent: []config.BlockedIPEntry{
		{CIDR: "198.51.100.0/24"},
		{CIDR: "2001:db8:1234::/48"},
	}}
	handler := AbuseMiddleware(nil, policy, nil, nil, nil, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, address := range []string{"198.51.100.12:1234", "[2001:db8:1234::12]:1234"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = address
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("blocked request from %s status = %d, want %d", address, rec.Code, http.StatusForbidden)
		}
	}
}

func TestIPBlockReleaseAuditEvents(t *testing.T) {
	conn := newAbuseTestDB(t)
	logDir := t.TempDir()
	manager, err := applog.NewManager(logDir, applog.DefaultConfig())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	now := time.Now().UTC()
	if _, err := conn.Exec(`INSERT INTO ip_blocks (ip, reason, blocked_at, expires_at, offense_count, auto_blocked) VALUES (?, ?, ?, ?, ?, ?)`, "192.0.2.10", "request flood", now.Add(-2*time.Hour).Unix(), now.Add(-time.Hour).Unix(), 1, true); err != nil {
		t.Fatalf("insert expired block: %v", err)
	}
	if err := CleanupExpiredIPBlocks(context.Background(), conn, manager, now); err != nil {
		t.Fatalf("CleanupExpiredIPBlocks: %v", err)
	}

	if err := persistTemporaryIPBlock(context.Background(), conn, "192.0.2.11", now.Add(time.Hour), 1); err != nil {
		t.Fatalf("insert active block: %v", err)
	}
	allowlist := NewAllowlistLookup([]AllowlistEntry{{CIDR: "192.0.2.11/32", Description: "trusted operator"}})
	handler := AbuseMiddleware(conn, AbusePolicy{}, nil, allowlist, manager, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "192.0.2.11:1234"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	manager.Close()

	if response.Code != http.StatusNoContent {
		t.Fatalf("allowlisted request status = %d, want %d", response.Code, http.StatusNoContent)
	}
	data, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit.log: %v", err)
	}
	for _, expected := range []string{
		`"event_code":"security.ip_unblocked"`,
		`"source":"scheduler"`,
		`"source":"config_file"`,
		`"ip":"192.0.2.10"`,
		`"ip":"192.0.2.11"`,
		`"reason":"expired"`,
		`"reason":"allowlisted"`,
		`"actor":{"user":{"type":"system"}}`,
	} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("audit log missing %q: %s", expected, data)
		}
	}
}

func TestConfiguredPolicyBlockNotifiesOncePerIP(t *testing.T) {
	srv := &Server{}
	alerts := 0
	srv.SetIPBlockedAlertHandler(func(string) { alerts++ })
	policy := AbusePolicy{
		Permanent: []config.BlockedIPEntry{{CIDR: "198.51.100.0/24"}},
		onIPBlock: srv.notifyConfiguredIPBlocked,
	}
	handler := AbuseMiddleware(nil, policy, nil, nil, nil, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for range 3 {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "198.51.100.12:1234"
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}
	if alerts != 1 {
		t.Fatalf("configured policy block alerts = %d, want one per IP", alerts)
	}
}

func TestConfiguredIPBlockDedupIsConcurrencySafe(t *testing.T) {
	srv := &Server{}
	var mu sync.Mutex
	alerts := 0
	srv.SetIPBlockedAlertHandler(func(string) {
		mu.Lock()
		alerts++
		mu.Unlock()
	})
	const requests = 64
	var wg sync.WaitGroup
	for range requests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			srv.notifyConfiguredIPBlocked(nil, "198.51.100.12", "configured_policy", "permanent")
		}()
	}
	wg.Wait()
	if alerts != 1 {
		t.Fatalf("concurrent configured IP block alerts = %d, want one", alerts)
	}
}

func TestConfiguredIPBlockDedupExpiresAndIsBounded(t *testing.T) {
	srv := &Server{}
	alerts := 0
	srv.SetIPBlockedAlertHandler(func(string) { alerts++ })
	srv.notifyConfiguredIPBlocked(nil, "198.51.100.12", "configured_policy", "permanent")
	srv.ipBlockedAlertMu.Lock()
	srv.ipBlockedAlerts["198.51.100.12"] = time.Now().Add(-ipBlockedAlertTTL)
	srv.ipBlockedAlertMu.Unlock()
	srv.notifyConfiguredIPBlocked(nil, "198.51.100.12", "configured_policy", "permanent")
	if alerts != 2 {
		t.Fatalf("expired configured IP block alerts = %d, want one new alert after TTL", alerts)
	}

	full := &Server{
		ipBlockedAlertHandler: func(string) { alerts++ },
		ipBlockedAlerts:       make(map[string]time.Time, ipBlockedAlertCapacity),
	}
	now := time.Now()
	for i := range ipBlockedAlertCapacity {
		full.ipBlockedAlerts[strconv.Itoa(i)] = now
	}
	full.notifyConfiguredIPBlocked(nil, "203.0.113.12", "configured_policy", "permanent")
	if alerts != 2 || len(full.ipBlockedAlerts) != ipBlockedAlertCapacity {
		t.Fatalf("full dedup cache dispatched or grew: alerts=%d size=%d", alerts, len(full.ipBlockedAlerts))
	}
}

func TestAbuseMiddlewareFloodPersistsTemporaryBlock(t *testing.T) {
	conn := newAbuseTestDB(t)
	limits := DefaultRateLimitConfig()
	limits.Write.Limit = 1
	limits.Global.Limit = 100
	policy := AbusePolicy{
		Enabled:       true,
		AutoBlockIP:   true,
		Multiplier:    1,
		Window:        time.Minute,
		BlockDuration: time.Hour,
		Limits:        limits,
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	alerts := 0
	handler := AbuseMiddleware(conn, policy, nil, nil, nil, func(string) { alerts++ }, nil)(next)
	makeRequest := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
		req.RemoteAddr = "203.0.113.10:1234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if got := makeRequest().Code; got != http.StatusNoContent {
		t.Fatalf("first request status = %d, want %d", got, http.StatusNoContent)
	}
	if got := makeRequest().Code; got != http.StatusForbidden {
		t.Fatalf("flood request status = %d, want %d", got, http.StatusForbidden)
	}
	var autoBlocked int
	if err := conn.QueryRowContext(context.Background(), `SELECT auto_blocked FROM ip_blocks WHERE ip = ?`, "203.0.113.10").Scan(&autoBlocked); err != nil {
		t.Fatalf("read persisted block: %v", err)
	}
	if autoBlocked != 1 {
		t.Fatalf("auto_blocked = %d, want 1", autoBlocked)
	}
	if alerts != 1 {
		t.Fatalf("automatic request flood alerts = %d, want 1", alerts)
	}
}

func TestAbusePolicyUsesFixedAutomaticActions(t *testing.T) {
	policy := AbusePolicyFromConfig(config.DefaultConfig(), DefaultRateLimitConfig())
	if !policy.Enabled || !policy.AutoBlockIP {
		t.Fatalf("abuse policy = %+v, want detection and automatic blocking enabled", policy)
	}
}

func TestAbuseMiddlewareDetectsTokenFloodWithoutBlockingSharedIP(t *testing.T) {
	conn := newAbuseTestDB(t)
	limits := DefaultRateLimitConfig()
	limits.Write = RateLimitBucket{Limit: 1, Window: time.Minute}
	limits.Global = RateLimitBucket{Limit: 100, Window: time.Minute}
	policy := AbusePolicy{
		Enabled:       true,
		AutoBlockIP:   true,
		Multiplier:    1,
		Window:        time.Minute,
		BlockDuration: time.Hour,
		Limits:        limits,
		TokenIdentity: func(r *http.Request) (string, bool) {
			if r.Header.Get("Authorization") == "Bearer valid-token" {
				return "token:digest-only", true
			}
			return "", false
		},
	}
	tokenAlerts := 0
	ipAlerts := 0
	handler := AbuseMiddleware(conn, policy, nil, nil, nil, func(string) { ipAlerts++ }, func() { tokenAlerts++ })(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }),
	)
	for requestNumber := 1; requestNumber <= 3; requestNumber++ {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/lookup", nil)
		request.RemoteAddr = "203.0.113." + strconv.Itoa(20+requestNumber) + ":1234"
		request.Header.Set("Authorization", "Bearer valid-token")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if requestNumber == 1 && response.Code != http.StatusNoContent {
			t.Fatalf("first token request status = %d, want 204", response.Code)
		}
		if requestNumber > 1 && response.Code != http.StatusTooManyRequests {
			t.Fatalf("flooded token request %d status = %d, want 429", requestNumber, response.Code)
		}
		if requestNumber > 1 && response.Header().Get("Retry-After") != "60" {
			t.Fatalf("flooded token Retry-After = %q, want 60", response.Header().Get("Retry-After"))
		}
	}
	if tokenAlerts != 1 {
		t.Fatalf("token abuse alerts = %d, want one", tokenAlerts)
	}
	if ipAlerts != 0 {
		t.Fatalf("IP block alerts = %d, want none for token-scoped abuse", ipAlerts)
	}
	var blocks int
	if err := conn.QueryRow(`SELECT COUNT(*) FROM ip_blocks`).Scan(&blocks); err != nil {
		t.Fatalf("count IP blocks: %v", err)
	}
	if blocks != 0 {
		t.Fatalf("token-scoped abuse created %d IP blocks, want none", blocks)
	}
}

func TestTokenAbuseAlertCooldownSurvivesWindowAndStateReset(t *testing.T) {
	policy := AbusePolicy{
		Multiplier: 1,
		Window:     time.Minute,
		Limits: RateLimitConfig{
			Write: RateLimitBucket{Limit: 1, Window: time.Minute},
		},
	}
	counter := &requestCounter{tokens: make(map[string]*requestCounts)}
	subject := "token:digest-only"
	start := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	_, firstAlert, _ := counter.addToken(subject, rateClassWrite, policy, start)
	if firstAlert {
		t.Fatal("first request unexpectedly alerted")
	}
	_, firstAlert, _ = counter.addToken(subject, rateClassWrite, policy, start.Add(time.Second))
	if !firstAlert {
		t.Fatal("first token flood did not alert")
	}

	delete(counter.tokens, subject)
	cooldownTime := start.Add(30 * time.Minute)
	_, alertDuringCooldown, _ := counter.addToken(subject, rateClassWrite, policy, cooldownTime)
	if alertDuringCooldown {
		t.Fatal("first request after state reset unexpectedly alerted")
	}
	_, alertDuringCooldown, _ = counter.addToken(subject, rateClassWrite, policy, cooldownTime.Add(time.Second))
	if alertDuringCooldown {
		t.Fatal("token flood alerted again during one-hour cooldown after state reset")
	}

	delete(counter.tokens, subject)
	afterCooldownTime := start.Add(time.Hour + time.Second)
	_, alertAfterCooldown, _ := counter.addToken(subject, rateClassWrite, policy, afterCooldownTime)
	if alertAfterCooldown {
		t.Fatal("first request after cooldown unexpectedly alerted")
	}
	_, alertAfterCooldown, _ = counter.addToken(subject, rateClassWrite, policy, afterCooldownTime.Add(time.Second))
	if !alertAfterCooldown {
		t.Fatal("token flood did not alert after one-hour cooldown")
	}
}

func TestTokenAbuseAlertCooldownIsConcurrencySafe(t *testing.T) {
	policy := AbusePolicy{
		Multiplier: 1,
		Window:     time.Minute,
		Limits: RateLimitConfig{
			Write: RateLimitBucket{Limit: 1, Window: time.Minute},
		},
	}
	counter := &requestCounter{tokens: make(map[string]*requestCounts)}
	subject := "token:digest-only"
	start := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	if _, alert, _ := counter.addToken(subject, rateClassWrite, policy, start); alert {
		t.Fatal("first request unexpectedly alerted")
	}

	const requests = 64
	var wg sync.WaitGroup
	var mu sync.Mutex
	alerts := 0
	for range requests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, alert, _ := counter.addToken(subject, rateClassWrite, policy, start.Add(time.Second))
			if alert {
				mu.Lock()
				alerts++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if alerts != 1 {
		t.Fatalf("concurrent token flood alerts = %d, want 1", alerts)
	}
}

func TestAbuseMiddlewareSkipsOverlayRequests(t *testing.T) {
	policy := AbusePolicy{
		Enabled:     true,
		AutoBlockIP: true,
		Multiplier:  1,
		Limits:      RateLimitConfig{Write: RateLimitBucket{Limit: 1, Window: time.Minute}},
		Permanent:   []config.BlockedIPEntry{{CIDR: "127.0.0.1/32"}},
	}
	handler := AbuseMiddleware(nil, policy, &netutil.TrustResolver{I2PAddress: "test.b32.i2p", OnionAddress: "example.onion"}, nil, nil, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, host := range []string{"test.b32.i2p", "example.onion"} {
		req := httptest.NewRequest(http.MethodPost, "http://"+host+"/", nil)
		req.RemoteAddr = "127.0.0.1:5678"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Errorf("overlay host %q status = %d, want %d", host, rec.Code, http.StatusNoContent)
		}
	}
}
