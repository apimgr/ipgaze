// Package cache provides a unified caching interface over in-process memory and Valkey/Redis backends.
package cache

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/redis/go-redis/v9"
)

// Cache is the common interface implemented by every backend.
type Cache interface {
	// Get retrieves the value stored under key. Returns ErrNotFound if absent.
	Get(ctx context.Context, key string) ([]byte, error)
	// Set stores value under key with the given TTL. Zero TTL uses the backend default.
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
	// Delete removes key. It is a no-op if the key does not exist.
	Delete(ctx context.Context, key string) error
	// Flush removes all entries from the cache.
	Flush(ctx context.Context) error
	// Ping verifies connectivity to the backend. Backends with no network
	// dependency (noop, memory) always report healthy. The health endpoint uses
	// the public cache operations below for its SET/GET/DELETE probe (AI.md PART 13).
	Ping(ctx context.Context) error
	// Close releases any connections held by the backend.
	Close() error
}

// Stats describes a point-in-time cache snapshot. Evictions is cumulative
// for the lifetime of the backend and counts backend-driven evictions only.
type Stats struct {
	Items     int64
	Bytes     int64
	Evictions uint64
	// EvictionScope names the backend whose eviction counter is reported.
	// Empty means the eviction count belongs to this cache instance.
	EvictionScope string
}

// StatsProvider is implemented by backends that can report cache occupancy.
// It remains optional so third-party Cache implementations stay compatible.
type StatsProvider interface {
	Stats(ctx context.Context) (Stats, error)
}

// SlidingWindowCounter is implemented by external caches that can atomically
// track rate-limit events across server instances.
type SlidingWindowCounter interface {
	SupportsRateLimitWindow() bool
	RateLimitWindow(ctx context.Context, key string, now time.Time, window time.Duration, threshold int, add bool) (int64, time.Time, error)
}

// ErrNotFound is returned by Get when the requested key does not exist.
var ErrNotFound = fmt.Errorf("cache: key not found")

// ErrStatsUnavailable indicates a backend does not expose occupancy stats.
var ErrStatsUnavailable = fmt.Errorf("cache: stats unavailable")

// NewCache constructs the appropriate Cache backend from cfg.
// Supported types: "none", "memory", "valkey", "redis".
// An empty or unrecognised type falls back to the memory backend.
func NewCache(cfg config.CacheConfig) (Cache, error) {
	defaultTTL := parseDuration(cfg.TTL, time.Hour)
	prefix := cfg.Prefix

	switch cfg.Type {
	case "none":
		return newNoopCache(), nil
	case "valkey", "redis":
		return newRedisCache(cfg, prefix, defaultTTL)
	default:
		if cfg.URL != "" {
			return nil, fmt.Errorf("cache connection URL has an unsupported scheme; use valkey://, valkeys://, redis://, or rediss://")
		}
		return newMemoryCache(prefix, defaultTTL), nil
	}
}

// ClearApplicationKeys removes only keys owned by the configured application
// prefix from a persistent Redis or Valkey database.
func ClearApplicationKeys(ctx context.Context, cfg config.CacheConfig) error {
	if cfg.Type != "redis" && cfg.Type != "valkey" {
		return nil
	}
	if cfg.Prefix == "" {
		return fmt.Errorf("cache: application key prefix is empty")
	}
	backend, err := NewCache(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = backend.Close() }()
	redisBackend, ok := backend.(*redisCache)
	if !ok {
		return fmt.Errorf("cache: persistent backend is unavailable")
	}
	pattern := redisBackend.prefix + "*"
	var cursor uint64
	for {
		keys, next, scanErr := redisBackend.client.Scan(ctx, cursor, pattern, 500).Result()
		if scanErr != nil {
			return fmt.Errorf("cache: scan application keys: %w", scanErr)
		}
		if len(keys) > 0 {
			if err := redisBackend.client.Del(ctx, keys...).Err(); err != nil {
				return fmt.Errorf("cache: delete application keys: %w", err)
			}
		}
		cursor = next
		if cursor == 0 {
			return nil
		}
	}
}

// Key builds a cache key using the standard ipgaze pattern: prefix + resource + ":" + id.
// If the Cache instance has its own prefix baked in, callers can pass prefix="" and rely
// on the backend to prepend it automatically. This helper is for explicit key construction.
func Key(prefix, resource, id string) string {
	if prefix != "" {
		return prefix + resource + ":" + id
	}
	return resource + ":" + id
}

// parseDuration parses s as a time.Duration and returns fallback on failure or empty.
func parseDuration(s string, fallback time.Duration) time.Duration {
	if s == "" {
		return fallback
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}

// ---------- noop backend ----------

type noopCache struct{}

func newNoopCache() Cache { return &noopCache{} }

func (n *noopCache) Get(_ context.Context, _ string) ([]byte, error) { return nil, ErrNotFound }
func (n *noopCache) Set(_ context.Context, _ string, _ []byte, _ time.Duration) error {
	return nil
}
func (n *noopCache) Delete(_ context.Context, _ string) error { return nil }
func (n *noopCache) Flush(_ context.Context) error            { return nil }
func (n *noopCache) Ping(_ context.Context) error             { return nil }
func (n *noopCache) Close() error                             { return nil }
func (n *noopCache) Stats(_ context.Context) (Stats, error)   { return Stats{}, nil }

// ---------- memory backend ----------

type memoryEntry struct {
	value   []byte
	expires time.Time
}

// memoryJanitorInterval is how often the background sweep removes expired
// entries from a memoryCache. Without this sweep, keys that are Set but
// never Get again (e.g. a rolled-over rate-limit counter) are only ever
// deleted lazily on read, so an idle process accumulates stale entries
// forever.
const memoryJanitorInterval = 5 * time.Minute

type memoryCache struct {
	mu          sync.RWMutex
	entries     map[string]memoryEntry
	prefix      string
	defaultTTL  time.Duration
	stopJanitor chan struct{}
	closeOnce   sync.Once
	evictions   uint64
}

func newMemoryCache(prefix string, defaultTTL time.Duration) Cache {
	m := &memoryCache{
		entries:     make(map[string]memoryEntry),
		prefix:      prefix,
		defaultTTL:  defaultTTL,
		stopJanitor: make(chan struct{}),
	}
	go m.runJanitor()
	return m
}

// runJanitor periodically sweeps expired entries out of the map so an idle
// memory cache does not grow unbounded. It exits when stopJanitor is closed
// by Close().
func (m *memoryCache) runJanitor() {
	ticker := time.NewTicker(memoryJanitorInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			now := time.Now()
			m.mu.Lock()
			for k, e := range m.entries {
				if now.After(e.expires) {
					delete(m.entries, k)
					m.evictions++
				}
			}
			m.mu.Unlock()
		case <-m.stopJanitor:
			return
		}
	}
}

func (m *memoryCache) key(k string) string { return m.prefix + k }

func (m *memoryCache) Get(_ context.Context, key string) ([]byte, error) {
	m.mu.RLock()
	e, ok := m.entries[m.key(key)]
	m.mu.RUnlock()
	if !ok {
		return nil, ErrNotFound
	}
	if time.Now().After(e.expires) {
		m.mu.Lock()
		if current, exists := m.entries[m.key(key)]; exists && current.expires.Equal(e.expires) {
			delete(m.entries, m.key(key))
			m.evictions++
		}
		m.mu.Unlock()
		return nil, ErrNotFound
	}
	out := make([]byte, len(e.value))
	copy(out, e.value)
	return out, nil
}

func (m *memoryCache) Set(_ context.Context, key string, value []byte, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = m.defaultTTL
	}
	buf := make([]byte, len(value))
	copy(buf, value)
	m.mu.Lock()
	m.entries[m.key(key)] = memoryEntry{value: buf, expires: time.Now().Add(ttl)}
	m.mu.Unlock()
	return nil
}

func (m *memoryCache) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	delete(m.entries, m.key(key))
	m.mu.Unlock()
	return nil
}

func (m *memoryCache) Flush(_ context.Context) error {
	m.mu.Lock()
	m.entries = make(map[string]memoryEntry)
	m.mu.Unlock()
	return nil
}

func (m *memoryCache) Ping(_ context.Context) error { return nil }

func (m *memoryCache) Stats(_ context.Context) (Stats, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	var snapshot Stats
	for key, entry := range m.entries {
		if now.After(entry.expires) {
			delete(m.entries, key)
			m.evictions++
			continue
		}
		snapshot.Items++
		snapshot.Bytes += int64(len(key) + len(entry.value))
	}
	snapshot.Evictions = m.evictions
	return snapshot, nil
}

func (m *memoryCache) Close() error {
	m.closeOnce.Do(func() { close(m.stopJanitor) })
	return nil
}

// ---------- Redis / Valkey backend ----------

type redisCache struct {
	client     *redis.Client
	prefix     string
	defaultTTL time.Duration
}

type cacheURLTLSMode uint8

const (
	cacheURLTLSUnset cacheURLTLSMode = iota
	cacheURLTLSEnabled
	cacheURLTLSDisabled
)

func newRedisCache(cfg config.CacheConfig, prefix string, defaultTTL time.Duration) (Cache, error) {
	timeout := parseDuration(cfg.Timeout, 5*time.Second)

	opts := &redis.Options{
		Username:     cfg.Username,
		Password:     cfg.Password,
		DB:           cfg.DB,
		PoolSize:     cfg.PoolSize,
		MinIdleConns: cfg.MinIdle,
		DialTimeout:  timeout,
		ReadTimeout:  timeout,
		WriteTimeout: timeout,
	}

	urlTLSMode := cacheURLTLSUnset
	urlSkipVerify := false
	verifySpecified := false
	isUnixSocket := false
	if cfg.URL != "" {
		connectionURL := encodeRawUserinfo(cfg.URL)
		if parsedURL, err := url.Parse(connectionURL); err == nil {
			query := parsedURL.Query()
			switch strings.ToLower(parsedURL.Scheme) {
			case "rediss", "valkeys":
				urlTLSMode = cacheURLTLSEnabled
			case "redis", "valkey":
				urlTLSMode = cacheURLTLSDisabled
			case "unix":
				urlTLSMode = cacheURLTLSDisabled
				isUnixSocket = true
				if parsedURL.Host != "" || parsedURL.Path == "" {
					return nil, fmt.Errorf("cache: invalid Unix socket URL")
				}
				opts.Network = "unix"
				opts.Addr = filepath.Clean(parsedURL.Path)
				if parsedURL.User != nil {
					opts.Username = parsedURL.User.Username()
					if password, ok := parsedURL.User.Password(); ok {
						opts.Password = password
					}
				}
				if rawDB := query.Get("db"); rawDB != "" {
					database, parseErr := strconv.Atoi(rawDB)
					if parseErr != nil || database < 0 {
						return nil, fmt.Errorf("cache: invalid database index in Unix socket URL")
					}
					opts.DB = database
				}
			}
			queryTLSMode := cacheURLTLSUnset
			for key, values := range query {
				switch strings.ToLower(key) {
				case "tls":
					if len(values) > 0 {
						if len(values) != 1 {
							return nil, fmt.Errorf("cache: invalid TLS URL option")
						}
						switch strings.ToLower(values[0]) {
						case "true":
							queryTLSMode = cacheURLTLSEnabled
						case "false":
							queryTLSMode = cacheURLTLSDisabled
						default:
							return nil, fmt.Errorf("cache: invalid TLS URL option")
						}
					}
					delete(query, key)
				case "tls_skip_verify":
					if len(values) > 0 {
						if len(values) != 1 {
							return nil, fmt.Errorf("cache: invalid TLS URL option")
						}
						verifySpecified = true
						switch strings.ToLower(values[0]) {
						case "true", "1":
							urlSkipVerify = true
						case "false", "0":
							urlSkipVerify = false
						default:
							return nil, fmt.Errorf("cache: invalid TLS URL option")
						}
					}
					delete(query, key)
				}
			}
			if queryTLSMode != cacheURLTLSUnset {
				urlTLSMode = queryTLSMode
			}
			parsedURL.RawQuery = query.Encode()
			connectionURL = parsedURL.String()
		}
		if !isUnixSocket {
			switch {
			case strings.HasPrefix(strings.ToLower(connectionURL), "valkey://"):
				connectionURL = "redis://" + connectionURL[len("valkey://"):]
			case strings.HasPrefix(strings.ToLower(connectionURL), "valkeys://"):
				connectionURL = "rediss://" + connectionURL[len("valkeys://"):]
			}
			parsed, err := redis.ParseURL(connectionURL)
			if err != nil {
				return nil, fmt.Errorf("cache: invalid connection URL (credentials are omitted)")
			}
			opts = parsed
		}
		if urlTLSMode == cacheURLTLSDisabled {
			opts.TLSConfig = nil
		}
		// Respect pool settings from config even when URL is used.
		if cfg.PoolSize > 0 {
			opts.PoolSize = cfg.PoolSize
		}
		if cfg.MinIdle > 0 {
			opts.MinIdleConns = cfg.MinIdle
		}
	} else {
		host := cfg.Host
		if host == "" {
			host = "localhost"
		}
		port := cfg.Port
		if port == 0 {
			port = 6379
		}
		opts.Addr = net.JoinHostPort(host, fmt.Sprintf("%d", port))
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.TLSMode))
	if mode != "" {
		switch mode {
		case "off":
			urlTLSMode = cacheURLTLSDisabled
		case "require", "verify-ca", "verify-full":
			urlTLSMode = cacheURLTLSEnabled
		default:
			return nil, fmt.Errorf("cache: invalid TLS mode")
		}
	}
	if mode == "off" && (cfg.TLSCA != "" || cfg.TLSCert != "" || cfg.TLSKey != "") {
		return nil, fmt.Errorf("cache: TLS files cannot be used with TLS mode off")
	}
	if mode == "off" {
		opts.TLSConfig = nil
	}

	requestedTLS := cfg.TLS || opts.TLSConfig != nil || cfg.TLSCA != "" || cfg.TLSCert != "" || cfg.TLSKey != ""
	if urlTLSMode != cacheURLTLSUnset {
		requestedTLS = urlTLSMode == cacheURLTLSEnabled
	}
	if requestedTLS {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if opts.TLSConfig != nil {
			tlsCfg = opts.TLSConfig.Clone()
			tlsCfg.MinVersion = tls.VersionTLS12
		}
		if mode == "require" {
			//nolint:gosec
			tlsCfg.InsecureSkipVerify = true
		} else if mode == "verify-ca" {
			//nolint:gosec
			tlsCfg.InsecureSkipVerify = true
			tlsCfg.VerifyConnection = func(state tls.ConnectionState) error {
				if len(state.PeerCertificates) == 0 {
					return fmt.Errorf("cache: TLS peer sent no certificates")
				}
				intermediates := x509.NewCertPool()
				for _, cert := range state.PeerCertificates[1:] {
					intermediates.AddCert(cert)
				}
				_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: tlsCfg.RootCAs, Intermediates: intermediates})
				return err
			}
		} else if mode == "verify-full" {
			tlsCfg.InsecureSkipVerify = false
		} else if cfg.TLS || urlTLSMode == cacheURLTLSEnabled {
			//nolint:gosec
			tlsCfg.InsecureSkipVerify = cfg.TLSSkipVerify
			if urlTLSMode == cacheURLTLSEnabled && !verifySpecified {
				//nolint:gosec
				tlsCfg.InsecureSkipVerify = true
			}
			if verifySpecified {
				//nolint:gosec
				tlsCfg.InsecureSkipVerify = urlSkipVerify
			}
		}
		if caPath := cfg.TLSCA; caPath != "" {
			resolved, err := resolveTLSFile(caPath)
			if err != nil {
				return nil, fmt.Errorf("cache: invalid tls_ca path")
			}
			caPEM, err := os.ReadFile(resolved)
			if err != nil {
				return nil, fmt.Errorf("cache: cannot read tls_ca file")
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				return nil, fmt.Errorf("cache: tls_ca contains no certificates")
			}
			tlsCfg.RootCAs = pool
			if mode != "require" {
				//nolint:gosec
				tlsCfg.InsecureSkipVerify = mode == "verify-ca"
			}
		}
		if cfg.TLSCert != "" || cfg.TLSKey != "" {
			certPath, certErr := resolveTLSFile(cfg.TLSCert)
			keyPath, keyErr := resolveTLSFile(cfg.TLSKey)
			if certErr != nil || keyErr != nil {
				return nil, fmt.Errorf("cache: invalid tls_cert or tls_key path")
			}
			certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
			if err != nil {
				return nil, fmt.Errorf("cache: cannot load client TLS certificate")
			}
			tlsCfg.Certificates = []tls.Certificate{certificate}
		}
		opts.TLSConfig = tlsCfg
	}

	client := redis.NewClient(opts)
	return &redisCache{client: client, prefix: prefix, defaultTTL: defaultTTL}, nil
}

func encodeRawUserinfo(raw string) string {
	schemeEnd := strings.Index(raw, "://")
	if schemeEnd < 0 {
		return raw
	}
	if parsed, err := url.Parse(raw); err == nil && parsed.User != nil {
		return raw
	}
	authorityStart := schemeEnd + 3
	searchFrom := authorityStart
	for {
		relativeAt := strings.IndexByte(raw[searchFrom:], '@')
		if relativeAt < 0 {
			break
		}
		at := searchFrom + relativeAt
		parsed, err := url.Parse("redis://" + raw[at+1:])
		if err != nil || parsed.Hostname() == "" || parsed.User != nil {
			searchFrom = at + 1
			continue
		}
		userinfo := raw[authorityStart:at]
		if !strings.Contains(userinfo, ":") && strings.Contains(userinfo, "=") {
			return raw
		}
		username, password, hasPassword := strings.Cut(userinfo, ":")
		if !hasPassword {
			password = username
			username = ""
		}
		encoded := encodeURLUserinfoPart(username)
		if hasPassword {
			encoded += ":"
		}
		encoded += encodeURLUserinfoPart(password)
		return raw[:authorityStart] + encoded + raw[at:]
	}
	return raw
}

func encodeURLUserinfoPart(raw string) string {
	const hexDigits = "0123456789abcdefABCDEF"
	var encoded strings.Builder
	for index := 0; index < len(raw); index++ {
		char := raw[index]
		if isUnreservedURLByte(char) {
			encoded.WriteByte(char)
			continue
		}
		if char == '%' && index+2 < len(raw) && strings.ContainsRune(hexDigits, rune(raw[index+1])) && strings.ContainsRune(hexDigits, rune(raw[index+2])) {
			encoded.WriteString(raw[index : index+3])
			index += 2
			continue
		}
		const hex = "0123456789ABCDEF"
		encoded.WriteByte('%')
		encoded.WriteByte(hex[char>>4])
		encoded.WriteByte(hex[char&0x0f])
	}
	return encoded.String()
}

func isUnreservedURLByte(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value >= '0' && value <= '9' || strings.ContainsRune("-._~", rune(value))
}

func resolveTLSFile(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("empty TLS path")
	}
	sslDir := filepath.Join(config.ConfigDirectory(), "ssl")
	resolved := path
	if !filepath.IsAbs(resolved) {
		resolved = filepath.Join(sslDir, resolved)
	}
	resolved, err := filepath.Abs(resolved)
	if err != nil {
		return "", err
	}
	root, err := filepath.Abs(sslDir)
	if err != nil {
		return "", err
	}
	resolved, err = filepath.EvalSymlinks(resolved)
	if err != nil {
		return "", err
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("TLS file must be inside config ssl directory")
	}
	return resolved, nil
}

func (r *redisCache) key(k string) string { return r.prefix + k }

func (r *redisCache) Get(ctx context.Context, key string) ([]byte, error) {
	val, err := r.client.Get(ctx, r.key(key)).Bytes()
	if err == redis.Nil {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("cache: redis get %q: %w", key, err)
	}
	return val, nil
}

func (r *redisCache) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = r.defaultTTL
	}
	if err := r.client.Set(ctx, r.key(key), value, ttl).Err(); err != nil {
		return fmt.Errorf("cache: redis set %q: %w", key, err)
	}
	return nil
}

func (r *redisCache) Delete(ctx context.Context, key string) error {
	if err := r.client.Del(ctx, r.key(key)).Err(); err != nil {
		return fmt.Errorf("cache: redis del %q: %w", key, err)
	}
	return nil
}

func (r *redisCache) Flush(ctx context.Context) error {
	if r.prefix == "" {
		return fmt.Errorf("cache: cannot flush persistent cache without an application prefix")
	}
	pattern := r.prefix + "*"
	var cursor uint64
	for {
		keys, next, err := r.client.Scan(ctx, cursor, pattern, 500).Result()
		if err != nil {
			return fmt.Errorf("cache: redis scan for flush: %w", err)
		}
		if len(keys) > 0 {
			if err := r.client.Del(ctx, keys...).Err(); err != nil {
				return fmt.Errorf("cache: redis delete for flush: %w", err)
			}
		}
		cursor = next
		if cursor == 0 {
			return nil
		}
	}
}

func (r *redisCache) Stats(ctx context.Context) (Stats, error) {
	if r.prefix == "" {
		return Stats{}, fmt.Errorf("cache: cannot measure persistent cache without an application prefix")
	}
	var snapshot Stats
	var cursor uint64
	pattern := r.prefix + "*"
	for {
		keys, next, err := r.client.Scan(ctx, cursor, pattern, 500).Result()
		if err != nil {
			return Stats{}, fmt.Errorf("cache: redis scan for stats: %w", err)
		}
		for _, key := range keys {
			size, err := r.client.MemoryUsage(ctx, key).Result()
			if err != nil && err != redis.Nil {
				return Stats{}, fmt.Errorf("cache: redis memory usage: %w", err)
			}
			if err == nil {
				snapshot.Items++
				snapshot.Bytes += size
			}
		}
		cursor = next
		if cursor == 0 {
			break
		}
	}
	info, err := r.client.Info(ctx, "stats").Result()
	if err != nil {
		return Stats{}, fmt.Errorf("cache: redis stats info: %w", err)
	}
	for _, line := range strings.Split(info, "\n") {
		if strings.HasPrefix(line, "evicted_keys:") {
			value := strings.TrimSpace(strings.TrimPrefix(line, "evicted_keys:"))
			snapshot.Evictions, err = strconv.ParseUint(value, 10, 64)
			if err != nil {
				return Stats{}, fmt.Errorf("cache: parse redis eviction count: %w", err)
			}
			break
		}
	}
	snapshot.EvictionScope = "redis_server"
	return snapshot, nil
}

func (r *redisCache) Ping(ctx context.Context) error {
	if err := r.client.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("cache: redis ping: %w", err)
	}
	return nil
}

func (r *redisCache) Close() error { return r.client.Close() }

func (r *redisCache) SupportsRateLimitWindow() bool { return true }

func (r *redisCache) RateLimitWindow(ctx context.Context, key string, now time.Time, window time.Duration, threshold int, add bool) (int64, time.Time, error) {
	const script = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local add = tonumber(ARGV[4])
local current_start = math.floor(now / window) * window
local count = tonumber(redis.call('HGET', key, 'count') or '0')
local prev_count = tonumber(redis.call('HGET', key, 'prev_count') or '0')
local window_start = tonumber(redis.call('HGET', key, 'window_start') or tostring(current_start))
if current_start > window_start then
  if current_start - window_start >= 2 * window then prev_count = 0 else prev_count = count end
  count = 0
  window_start = current_start
end
if add == 1 then
  count = count + 1
end
redis.call('HSET', key, 'count', count, 'prev_count', prev_count, 'window_start', window_start)
redis.call('PEXPIRE', key, 2 * window + 1000)
local elapsed = (now - window_start) / window
local effective = math.ceil(prev_count * (1 - elapsed) + count)
return {effective, window_start}
`
	windowMillis := window.Milliseconds()
	if windowMillis < 1 {
		windowMillis = 1
	}
	_ = threshold
	result, err := r.client.Eval(ctx, script, []string{r.key("rate_limit:" + key)}, now.UnixMilli(), windowMillis, threshold, boolToInt(add)).Result()
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("cache: redis rate-limit window: %w", err)
	}
	values, ok := result.([]interface{})
	if !ok || len(values) != 2 {
		return 0, time.Time{}, fmt.Errorf("cache: invalid redis rate-limit response")
	}
	count, err := redisInt64(values[0])
	if err != nil {
		return 0, time.Time{}, err
	}
	oldestMillis, err := redisInt64(values[1])
	if err != nil {
		return 0, time.Time{}, err
	}
	if oldestMillis == 0 {
		return count, time.Time{}, nil
	}
	return count, time.UnixMilli(oldestMillis), nil
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func redisInt64(value interface{}) (int64, error) {
	switch number := value.(type) {
	case int64:
		return number, nil
	case string:
		parsed, err := strconv.ParseInt(number, 10, 64)
		return parsed, err
	case []byte:
		parsed, err := strconv.ParseInt(string(number), 10, 64)
		return parsed, err
	default:
		return 0, fmt.Errorf("cache: invalid redis integer response")
	}
}
