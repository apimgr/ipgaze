package server

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	i18n "github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/config"
	dbstore "github.com/apimgr/ipgaze/src/db"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/netutil"
)

// AbusePolicy contains the runtime limits used by the flood detector.
type AbusePolicy struct {
	Enabled       bool
	AutoBlockIP   bool
	Multiplier    int
	Window        time.Duration
	BlockDuration time.Duration
	Limits        RateLimitConfig
	Permanent     []config.BlockedIPEntry
	TokenIdentity func(*http.Request) (string, bool)
	onIPBlock     func(*http.Request, string, string, string)
}

// AbusePolicyFromConfig translates configured thresholds to the fixed runtime
// abuse actions required by AI.md PART 12.
func AbusePolicyFromConfig(cfg *config.AppConfig, limits RateLimitConfig) AbusePolicy {
	if cfg == nil {
		return AbusePolicy{}
	}
	settings := cfg.Security.AbuseDetection
	window, err := time.ParseDuration(strings.TrimSpace(settings.RequestFlood.Window))
	if err != nil || window <= 0 {
		window = time.Minute
	}
	blockDuration, err := time.ParseDuration(strings.TrimSpace(settings.RequestFlood.BlockDuration))
	if err != nil || blockDuration <= 0 {
		blockDuration = time.Hour
	}
	return AbusePolicy{
		Enabled:       true,
		AutoBlockIP:   true,
		Multiplier:    settings.RequestFlood.Multiplier,
		Window:        window,
		BlockDuration: blockDuration,
		Limits:        limits,
		Permanent:     cfg.Security.BlockedIPs,
	}
}

type requestCounts struct {
	classes        map[rateClass][]time.Time
	total          []time.Time
	last           time.Time
	flooded        bool
	floodedClasses map[rateClass]bool
}

// AbuseMiddleware enforces configured permanent and persisted temporary IP
// blocks, then counts requests for flood detection. It must run before the
// normal rate limiter so requests rejected with 429 still count toward a flood.
func AbuseMiddleware(db *dbstore.Store, policy AbusePolicy, trust *netutil.TrustResolver, allowlist *AllowlistLookup, logs *applog.Manager, onAlert func(string), onTokenAlert func()) func(http.Handler) http.Handler {
	if policy.Multiplier < 1 {
		policy.Multiplier = 10
	}
	if policy.Window <= 0 {
		policy.Window = time.Minute
	}
	if policy.BlockDuration <= 0 {
		policy.BlockDuration = time.Hour
	}
	if db != nil {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := cleanupExpiredIPBlocks(cleanupCtx, db, logs, time.Now(), "")
		if err == nil {
			err = releaseAllowlistedIPBlocks(cleanupCtx, db, allowlist, logs)
		}
		cancel()
		if err != nil {
			log.Printf("abuse block cleanup: failed to remove expired IP blocks: %v", err)
		}
	}
	permanent := compileIPBlocks(policy.Permanent)
	counts := &requestCounter{
		clients: make(map[string]*requestCounts), tokens: make(map[string]*requestCounts),
		tokenAlertAt: make(map[string]time.Time),
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := extractIP(r)
			if ip == nil || IsTorRequestContext(r.Context()) || netutil.IsTorRequest(r, trust) || netutil.IsI2PRequest(r, trust) {
				next.ServeHTTP(w, r)
				return
			}
			if IsAllowlisted(r.Context()) || allowlist != nil && allowlist.Contains(ip) {
				if db != nil {
					writeCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
					_, err := deleteTemporaryIPBlock(writeCtx, db, ip.String(), logs, "allowlisted", "config_file", 0)
					cancel()
					if err != nil {
						writeAbuseStorageError(w, r, logs, err)
						return
					}
				}
				next.ServeHTTP(w, r)
				return
			}
			blocked, err := isIPBlocked(r.Context(), db, ip, permanent, time.Now(), logs)
			if err != nil {
				writeAbuseStorageError(w, r, logs, err)
				return
			}
			if blocked {
				if network := matchingIPBlock(ip, permanent); network && policy.onIPBlock != nil {
					policy.onIPBlock(r, ip.String(), "configured_policy", "permanent")
				}
				writeSecurityBlocked(w, r)
				return
			}
			if policy.Enabled {
				class := classifyRequest(r)
				flood, newFlood, count := counts.add(ip.String(), class, policy, time.Now())
				if newFlood {
					if logs != nil {
						action := "detected"
						if policy.AutoBlockIP {
							action = "blocked"
						}
						logs.WriteAnonymousRequestAuditEvent("abuse.request_flood", "security", "warn", "failure", ip.String(), r.UserAgent(), map[string]any{
							"class": string(class), "count": count, "action": action, "block_duration": policy.BlockDuration.String(),
						})
					}
				}
				if flood && policy.AutoBlockIP {
					expires := time.Now().Add(policy.BlockDuration)
					if err := persistTemporaryIPBlock(r.Context(), db, ip.String(), expires, count); err != nil {
						writeAbuseStorageError(w, r, logs, err)
						return
					}
					if onAlert != nil {
						onAlert(ip.String())
					}
					writeSecurityBlocked(w, r)
					return
				}
				if policy.TokenIdentity != nil {
					if subject, ok := policy.TokenIdentity(r); ok && subject != "" {
						if tokenFlood, newTokenFlood, tokenCount := counts.addToken(subject, class, policy, time.Now()); tokenFlood {
							if newTokenFlood {
								if onTokenAlert != nil {
									onTokenAlert()
								}
								if logs != nil {
									logs.WriteRequestAudit(applog.AuditEvent{
										Event: "abuse.api_abuse", Category: "security", Severity: "warn", Result: "failure",
										Details: map[string]any{
											"class": string(class), "count": tokenCount,
										},
										Actor: applog.AuditActor{Type: "anonymous", IP: ip.String()},
									}, r.UserAgent())
								}
							}
							writeRateLimitResponse(w, r, policy.Window)
							return
						}
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func matchingIPBlock(ip net.IP, blocks []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, block := range blocks {
		if block != nil && block.Contains(ip) {
			return true
		}
	}
	return false
}

func writeAbuseStorageError(w http.ResponseWriter, r *http.Request, logs *applog.Manager, err error) {
	detail := fmt.Sprintf("abuse storage unavailable: request_id=%s http_status=%d method=%s path=%s ip=%s internal=%v",
		RequestIDFromContext(r.Context()), http.StatusServiceUnavailable, r.Method, r.URL.Path, clientIPIdentifier(r), err)
	log.Print(detail)
	if logs != nil {
		logs.WriteError("error", detail)
	}
	writeNegotiatedError(w, r, http.StatusServiceUnavailable, "", i18n.T(r.Context(), "errors.server_error"))
}

func writeSecurityBlocked(w http.ResponseWriter, r *http.Request) {
	lang := i18n.DetectLocale(r)
	writeForbidden(w, r, i18n.T(i18n.WithLang(r.Context(), lang), "errors.blocked_by_blocklist"))
}

type requestCounter struct {
	mu           sync.Mutex
	clients      map[string]*requestCounts
	tokens       map[string]*requestCounts
	tokenAlertAt map[string]time.Time
}

func (c *requestCounter) add(ip string, class rateClass, policy AbusePolicy, now time.Time) (bool, bool, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	state := c.clients[ip]
	if state == nil {
		state = &requestCounts{classes: make(map[rateClass][]time.Time), floodedClasses: make(map[rateClass]bool)}
		c.clients[ip] = state
	}
	cutoff := now.Add(-policy.Window)
	state.total = retainRecent(state.total, cutoff)
	for kind, times := range state.classes {
		state.classes[kind] = retainRecent(times, cutoff)
	}
	state.total = append(state.total, now)
	state.classes[class] = append(state.classes[class], now)
	state.last = now
	if len(c.clients) > 10000 {
		for key, entry := range c.clients {
			if now.Sub(entry.last) > 10*time.Minute {
				delete(c.clients, key)
			}
		}
	}
	classCount := len(state.classes[class])
	limit := normalizedAbuseLimit(policy.Limits.bucketFor(class))
	if limit < 1 {
		limit = normalizedAbuseLimit(DefaultRateLimitConfig().bucketFor(class))
	}
	global := policy.Limits.Global.Limit
	if global < 1 {
		global = DefaultRateLimitConfig().Global.Limit
	}
	flood := classCount > policy.Multiplier*limit || len(state.total) > policy.Multiplier*global
	newFlood := flood && !state.flooded
	state.flooded = flood
	return flood, newFlood, max(classCount, len(state.total))
}

func (c *requestCounter) addToken(subject string, class rateClass, policy AbusePolicy, now time.Time) (bool, bool, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tokenAlertAt == nil {
		c.tokenAlertAt = make(map[string]time.Time)
	}
	state := c.tokens[subject]
	if state == nil {
		state = &requestCounts{classes: make(map[rateClass][]time.Time), floodedClasses: make(map[rateClass]bool)}
		c.tokens[subject] = state
	}
	cutoff := now.Add(-policy.Window)
	for kind, times := range state.classes {
		state.classes[kind] = retainRecent(times, cutoff)
	}
	state.classes[class] = append(state.classes[class], now)
	state.last = now
	if len(c.tokens) > 10000 {
		for key, entry := range c.tokens {
			lastAlert := c.tokenAlertAt[key]
			if now.Sub(entry.last) > 10*time.Minute && (lastAlert.IsZero() || now.Sub(lastAlert) >= time.Hour) {
				delete(c.tokens, key)
			}
		}
	}
	if len(c.tokenAlertAt) > 10000 {
		for key, lastAlert := range c.tokenAlertAt {
			if now.Sub(lastAlert) >= time.Hour {
				delete(c.tokenAlertAt, key)
			}
		}
	}
	count := len(state.classes[class])
	limit := normalizedAbuseLimit(policy.Limits.bucketFor(class))
	if limit < 1 {
		limit = normalizedAbuseLimit(DefaultRateLimitConfig().bucketFor(class))
	}
	flood := count > policy.Multiplier*limit
	newFlood := flood && !state.floodedClasses[class] && (c.tokenAlertAt[subject].IsZero() || now.Sub(c.tokenAlertAt[subject]) >= time.Hour)
	if newFlood {
		c.tokenAlertAt[subject] = now
	}
	state.floodedClasses[class] = flood
	return flood, newFlood, count
}

func normalizedAbuseLimit(bucket RateLimitBucket) int {
	limit := bucket.Limit
	if limit < 1 {
		return 0
	}
	windowSeconds := bucket.effectiveWindow().Seconds()
	return int(math.Ceil(float64(limit*60) / windowSeconds))
}

func retainRecent(values []time.Time, cutoff time.Time) []time.Time {
	first := 0
	for first < len(values) && values[first].Before(cutoff) {
		first++
	}
	return values[first:]
}

func compileIPBlocks(entries []config.BlockedIPEntry) []*net.IPNet {
	var result []*net.IPNet
	for _, entry := range entries {
		value := strings.TrimSpace(entry.CIDR)
		if value == "" {
			continue
		}
		if !strings.Contains(value, "/") {
			if strings.Contains(value, ":") {
				value += "/128"
			} else {
				value += "/32"
			}
		}
		_, network, err := net.ParseCIDR(value)
		if err == nil {
			result = append(result, network)
		}
	}
	return result
}

func isIPBlocked(ctx context.Context, db *dbstore.Store, ip net.IP, permanent []*net.IPNet, now time.Time, logs *applog.Manager) (bool, error) {
	for _, network := range permanent {
		if network.Contains(ip) {
			return true, nil
		}
	}
	if db == nil {
		return false, nil
	}
	var expires int64
	readCtx, cancelRead := context.WithTimeout(ctx, 5*time.Second)
	err := db.QueryRowContext(readCtx, `SELECT expires_at FROM ip_blocks WHERE ip = ?`, ip.String()).Scan(&expires)
	cancelRead()
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("lookup temporary IP block: %w", err)
	}
	if expires <= now.Unix() {
		writeCtx, cancelWrite := context.WithTimeout(ctx, 10*time.Second)
		_, err := deleteTemporaryIPBlock(writeCtx, db, ip.String(), logs, "expired", "", now.Unix())
		cancelWrite()
		if err != nil {
			return false, fmt.Errorf("expire temporary IP block: %w", err)
		}
		return false, nil
	}
	return true, nil
}

// CleanupExpiredIPBlocks removes expired temporary blocks and audits each
// successful release as a scheduler action.
func CleanupExpiredIPBlocks(ctx context.Context, db *dbstore.Store, logs *applog.Manager, now time.Time) error {
	return cleanupExpiredIPBlocks(ctx, db, logs, now, "scheduler")
}

func releaseAllowlistedIPBlocks(ctx context.Context, db *dbstore.Store, allowlist *AllowlistLookup, logs *applog.Manager) error {
	if db == nil || allowlist == nil {
		return nil
	}
	lastIP := ""
	for {
		queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		rows, err := db.QueryContext(queryCtx, `SELECT ip FROM ip_blocks WHERE ip > ? ORDER BY ip LIMIT 500`, lastIP)
		if err != nil {
			cancel()
			return fmt.Errorf("list temporary IP blocks for allowlist release: %w", err)
		}
		var ips []string
		for rows.Next() {
			var ip string
			if err := rows.Scan(&ip); err != nil {
				_ = rows.Close()
				cancel()
				return fmt.Errorf("read temporary IP block for allowlist release: %w", err)
			}
			ips = append(ips, ip)
		}
		rowsErr := rows.Err()
		closeErr := rows.Close()
		cancel()
		if rowsErr != nil {
			return fmt.Errorf("read temporary IP blocks for allowlist release: %w", rowsErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close temporary IP blocks for allowlist release: %w", closeErr)
		}
		if len(ips) == 0 {
			return nil
		}
		for _, ip := range ips {
			lastIP = ip
			if parsed := net.ParseIP(ip); parsed != nil && allowlist.Contains(parsed) {
				if _, err := deleteTemporaryIPBlock(ctx, db, ip, logs, "allowlisted", "config_file", 0); err != nil {
					return err
				}
			}
		}
		if len(ips) < 500 {
			return nil
		}
	}
}

func cleanupExpiredIPBlocks(ctx context.Context, db *dbstore.Store, logs *applog.Manager, now time.Time, source string) error {
	if db == nil {
		return nil
	}
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	rows, err := db.QueryContext(queryCtx, `SELECT ip FROM ip_blocks WHERE expires_at <= ? ORDER BY expires_at LIMIT 500`, now.Unix())
	if err != nil {
		cancel()
		return fmt.Errorf("list expired IP blocks: %w", err)
	}
	defer cancel()
	var ips []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read expired IP block: %w", err)
		}
		ips = append(ips, ip)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("read expired IP blocks: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close expired IP blocks: %w", err)
	}
	for _, ip := range ips {
		if _, err := deleteTemporaryIPBlock(ctx, db, ip, logs, "expired", source, now.Unix()); err != nil {
			return err
		}
	}
	return nil
}

func deleteTemporaryIPBlock(ctx context.Context, db *dbstore.Store, ip string, logs *applog.Manager, reason, source string, expiredAt int64) (bool, error) {
	var result sql.Result
	var err error
	if expiredAt > 0 {
		result, err = db.ExecContext(ctx, `DELETE FROM ip_blocks WHERE ip = ? AND expires_at <= ?`, ip, expiredAt)
	} else {
		result, err = db.ExecContext(ctx, `DELETE FROM ip_blocks WHERE ip = ?`, ip)
	}
	if err != nil {
		return false, fmt.Errorf("remove temporary IP block: %w", err)
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("confirm temporary IP block removal: %w", err)
	}
	if removed > 0 && logs != nil {
		logs.WriteAudit(applog.AuditEvent{
			Event: "security.ip_unblocked", Source: source, Category: "security", Severity: "info", Result: "success",
			Actor: applog.AuditActor{Type: "system"}, Details: map[string]any{"ip": ip, "reason": reason},
		})
	}
	return removed > 0, nil
}

func persistTemporaryIPBlock(ctx context.Context, db *dbstore.Store, ip string, expires time.Time, offenseCount int) error {
	if db == nil {
		return fmt.Errorf("temporary IP block database unavailable")
	}
	writeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := db.ExecContext(writeCtx, `INSERT INTO ip_blocks (ip, reason, blocked_at, expires_at, offense_count, auto_blocked)
VALUES (?, 'request flood', ?, ?, ?, 1)
ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason, blocked_at=excluded.blocked_at,
expires_at=MAX(ip_blocks.expires_at, excluded.expires_at), offense_count=ip_blocks.offense_count+1, auto_blocked=1`,
		ip, time.Now().Unix(), expires.Unix(), offenseCount)
	if err != nil {
		return fmt.Errorf("persist temporary IP block: %w", err)
	}
	return nil
}
