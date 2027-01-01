package cache

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
)

// --- parseDuration ---

func TestParseDuration_ValidString(t *testing.T) {
	d := parseDuration("5m", time.Hour)
	if d != 5*time.Minute {
		t.Errorf("parseDuration(\"5m\") = %v; want 5m", d)
	}
}

func TestClearApplicationKeysSkipsNonPersistentCaches(t *testing.T) {
	for _, cacheType := range []string{"none", "memory"} {
		if err := ClearApplicationKeys(context.Background(), config.CacheConfig{Type: cacheType}); err != nil {
			t.Errorf("ClearApplicationKeys(%q) error = %v", cacheType, err)
		}
	}
}

func TestClearApplicationKeysRequiresPersistentPrefix(t *testing.T) {
	err := ClearApplicationKeys(context.Background(), config.CacheConfig{Type: "redis"})
	if err == nil {
		t.Fatal("ClearApplicationKeys(redis without prefix) succeeded")
	}
}

func TestMemoryCacheStatsTrackLiveItemsAndExpiryEvictions(t *testing.T) {
	backend := newMemoryCache("test:", time.Hour).(*memoryCache)
	t.Cleanup(func() { _ = backend.Close() })
	if err := backend.Set(context.Background(), "one", []byte("value"), time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := backend.Set(context.Background(), "two", []byte("data"), time.Hour); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	stats, err := backend.Stats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if stats.Items != 1 || stats.Bytes != int64(len("test:two")+len("data")) || stats.Evictions != 1 {
		t.Fatalf("Stats() = %+v; want one live item, its key/value bytes, and one expiry eviction", stats)
	}
}

func TestParseDuration_EmptyFallback(t *testing.T) {
	d := parseDuration("", time.Hour)
	if d != time.Hour {
		t.Errorf("parseDuration(\"\") = %v; want 1h", d)
	}
}

func TestParseDuration_InvalidFallback(t *testing.T) {
	d := parseDuration("notaduration", 30*time.Second)
	if d != 30*time.Second {
		t.Errorf("parseDuration(invalid) = %v; want 30s", d)
	}
}

func TestParseDuration_NegativeFallback(t *testing.T) {
	d := parseDuration("-1s", time.Minute)
	if d != time.Minute {
		t.Errorf("parseDuration(-1s) = %v; want 1m", d)
	}
}

func TestNewRedisCacheTLSURLDefaultsToUnverifiedTLS(t *testing.T) {
	backend, err := newRedisCache(config.CacheConfig{URL: "rediss://cache.example:6379"}, "", time.Minute)
	if err != nil {
		t.Fatalf("newRedisCache: %v", err)
	}
	client := backend.(*redisCache).client
	t.Cleanup(func() { _ = client.Close() })
	if client.Options().TLSConfig == nil || !client.Options().TLSConfig.InsecureSkipVerify {
		t.Fatal("rediss URL should request TLS without certificate verification by default")
	}
}

func TestNewRedisCacheTLSURLCanOptIntoVerification(t *testing.T) {
	backend, err := newRedisCache(config.CacheConfig{URL: "rediss://cache.example:6379?tls_skip_verify=false"}, "", time.Minute)
	if err != nil {
		t.Fatalf("newRedisCache: %v", err)
	}
	client := backend.(*redisCache).client
	t.Cleanup(func() { _ = client.Close() })
	if client.Options().TLSConfig == nil || client.Options().TLSConfig.InsecureSkipVerify {
		t.Fatal("tls_skip_verify=false should verify the server certificate")
	}
}

func TestNewRedisCacheExplicitTLSModes(t *testing.T) {
	for _, test := range []struct {
		mode       string
		wantTLS    bool
		wantSkip   bool
		wantVerify bool
	}{
		{mode: "off"},
		{mode: "require", wantTLS: true, wantSkip: true},
		{mode: "verify-ca", wantTLS: true, wantSkip: true, wantVerify: true},
		{mode: "verify-full", wantTLS: true},
	} {
		t.Run(test.mode, func(t *testing.T) {
			backend, err := newRedisCache(config.CacheConfig{URL: "rediss://cache.example:6379", TLSMode: test.mode}, "", time.Minute)
			if err != nil {
				t.Fatalf("newRedisCache: %v", err)
			}
			client := backend.(*redisCache).client
			t.Cleanup(func() { _ = client.Close() })
			tlsConfig := client.Options().TLSConfig
			if (tlsConfig != nil) != test.wantTLS {
				t.Fatalf("TLS config presence = %t, want %t", tlsConfig != nil, test.wantTLS)
			}
			if tlsConfig != nil && (tlsConfig.InsecureSkipVerify != test.wantSkip || (tlsConfig.VerifyConnection != nil) != test.wantVerify) {
				t.Fatalf("TLS verification config = skip:%t callback:%t, want skip:%t callback:%t", tlsConfig.InsecureSkipVerify, tlsConfig.VerifyConnection != nil, test.wantSkip, test.wantVerify)
			}
		})
	}
}

func TestNewRedisCacheRejectsInvalidTLSModeAndTLSFilesWithOff(t *testing.T) {
	for _, cfg := range []config.CacheConfig{
		{URL: "redis://cache.example:6379", TLSMode: "automatic"},
		{URL: "redis://cache.example:6379", TLSMode: "off", TLSCA: "ca.pem"},
	} {
		if _, err := newRedisCache(cfg, "", time.Minute); err == nil {
			t.Errorf("newRedisCache(%+v) succeeded, want configuration error", cfg)
		}
	}
}

func TestNewRedisCacheURLTLSDisableOverridesSeparateTLSFields(t *testing.T) {
	backend, err := newRedisCache(config.CacheConfig{
		URL:     "redis://cache.example:6379/0?tls=false",
		TLS:     true,
		TLSCA:   "missing-ca.pem",
		TLSCert: "missing-cert.pem",
		TLSKey:  "missing-key.pem",
	}, "", time.Minute)
	if err != nil {
		t.Fatalf("newRedisCache with explicit URL TLS disable: %v", err)
	}
	client := backend.(*redisCache).client
	t.Cleanup(func() { _ = client.Close() })
	if client.Options().TLSConfig != nil {
		t.Fatalf("URL tls=false retained TLS settings: %#v", client.Options().TLSConfig)
	}
}

func TestNewRedisCachePlainURLSchemeDisablesSeparateTLSFields(t *testing.T) {
	backend, err := newRedisCache(config.CacheConfig{
		URL:     "redis://cache.example:6379/0",
		TLS:     true,
		TLSCA:   "missing-ca.pem",
		TLSCert: "missing-cert.pem",
		TLSKey:  "missing-key.pem",
	}, "", time.Minute)
	if err != nil {
		t.Fatalf("newRedisCache with plain URL scheme: %v", err)
	}
	client := backend.(*redisCache).client
	t.Cleanup(func() { _ = client.Close() })
	if client.Options().TLSConfig != nil {
		t.Fatalf("plain URL scheme retained TLS settings: %#v", client.Options().TLSConfig)
	}
}

func TestNewRedisCacheURLTLSOptionEnablesTLS(t *testing.T) {
	backend, err := newRedisCache(config.CacheConfig{URL: "redis://cache.example:6379/0?tls=true"}, "", time.Minute)
	if err != nil {
		t.Fatalf("newRedisCache with URL TLS enabled: %v", err)
	}
	client := backend.(*redisCache).client
	t.Cleanup(func() { _ = client.Close() })
	if client.Options().TLSConfig == nil || !client.Options().TLSConfig.InsecureSkipVerify {
		t.Fatal("URL tls=true should enable TLS without certificate verification by default")
	}
}

func TestEncodeRawUserinfoSupportsReservedPasswordCharacters(t *testing.T) {
	wantPassword := "p@ss:word/path?part#fragment []"
	raw := "rediss://user:" + wantPassword + "@cache.example:6380/0"
	encoded := encodeRawUserinfo(raw)
	parsed, err := url.Parse(encoded)
	if err != nil {
		t.Fatalf("url.Parse(encoded URL): %v", err)
	}
	password, ok := parsed.User.Password()
	if !ok || password != wantPassword {
		t.Errorf("decoded URL password = %q, want %q", password, wantPassword)
	}
}

func TestEncodeRawUserinfoPreservesValidEscapesAndEncodesInvalidPercent(t *testing.T) {
	encoded := encodeRawUserinfo("valkey://:pa%41ss%zz@cache.example:6379/0")
	parsed, err := url.Parse(encoded)
	if err != nil {
		t.Fatalf("url.Parse(encoded URL): %v", err)
	}
	password, ok := parsed.User.Password()
	if !ok || password != "paAss%zz" {
		t.Errorf("decoded URL password = %q, want %q", password, "paAss%zz")
	}
}

// --- Key helper ---

func TestKey_WithPrefix(t *testing.T) {
	got := Key("ipgaze:", "session", "abc123")
	want := "ipgaze:session:abc123"
	if got != want {
		t.Errorf("Key() = %q; want %q", got, want)
	}
}

func TestKey_NoPrefix(t *testing.T) {
	got := Key("", "session", "abc123")
	want := "session:abc123"
	if got != want {
		t.Errorf("Key(no prefix) = %q; want %q", got, want)
	}
}

// --- New factory ---

func TestNew_EmptyType_UsesMemory(t *testing.T) {
	c, err := NewCache(config.CacheConfig{})
	if err != nil {
		t.Fatalf("NewCache(empty) error: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("close cache: %v", err)
		}
	})
	if _, ok := c.(*memoryCache); !ok {
		t.Errorf("NewCache(empty) type = %T; want *memoryCache", c)
	}
}

func TestNew_TypeMemory(t *testing.T) {
	c, err := NewCache(config.CacheConfig{Type: "memory"})
	if err != nil {
		t.Fatalf("NewCache(memory) error: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("close cache: %v", err)
		}
	})
	if _, ok := c.(*memoryCache); !ok {
		t.Errorf("NewCache(memory) type = %T; want *memoryCache", c)
	}
}

func TestNew_TypeNone(t *testing.T) {
	c, err := NewCache(config.CacheConfig{Type: "none"})
	if err != nil {
		t.Fatalf("NewCache(none) error: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("close cache: %v", err)
		}
	})
	if _, ok := c.(*noopCache); !ok {
		t.Errorf("NewCache(none) type = %T; want *noopCache", c)
	}
}

func TestNew_TypeRedis_ReturnsClient(t *testing.T) {
	c, err := NewCache(config.CacheConfig{Type: "redis", Host: "localhost", Port: 6379})
	if err != nil {
		t.Fatalf("NewCache(redis) error: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("close cache: %v", err)
		}
	})
	if _, ok := c.(*redisCache); !ok {
		t.Errorf("NewCache(redis) type = %T; want *redisCache", c)
	}
}

func TestNew_TypeValkey_ReturnsRedisClient(t *testing.T) {
	c, err := NewCache(config.CacheConfig{Type: "valkey", Host: "localhost", Port: 6379})
	if err != nil {
		t.Fatalf("NewCache(valkey) error: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("close cache: %v", err)
		}
	})
	if _, ok := c.(*redisCache); !ok {
		t.Errorf("NewCache(valkey) type = %T; want *redisCache", c)
	}
}

func TestNew_UnsupportedTypeFallsBackToMemory(t *testing.T) {
	c, err := NewCache(config.CacheConfig{Type: "memcache", Host: "localhost", Port: 11211})
	if err != nil {
		t.Fatalf("NewCache(unsupported type) error: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("close cache: %v", err)
		}
	})
	if _, ok := c.(*memoryCache); !ok {
		t.Errorf("NewCache(unsupported type) = %T; want *memoryCache", c)
	}
}

func TestNew_InvalidRedisURL_ReturnsError(t *testing.T) {
	_, err := NewCache(config.CacheConfig{Type: "redis", URL: "://bad-url"})
	if err == nil {
		t.Error("NewCache(redis, bad URL) expected error, got nil")
	}
}

// --- noop backend ---

func TestNoopCache_GetAlwaysNotFound(t *testing.T) {
	c := newNoopCache()
	_, err := c.Get(context.Background(), "key")
	if err != ErrNotFound {
		t.Errorf("noop Get = %v; want ErrNotFound", err)
	}
}

func TestNoopCache_SetNeverErrors(t *testing.T) {
	c := newNoopCache()
	if err := c.Set(context.Background(), "k", []byte("v"), time.Second); err != nil {
		t.Errorf("noop Set error: %v", err)
	}
}

func TestNoopCache_DeleteNeverErrors(t *testing.T) {
	c := newNoopCache()
	if err := c.Delete(context.Background(), "k"); err != nil {
		t.Errorf("noop Delete error: %v", err)
	}
}

func TestNoopCache_FlushNeverErrors(t *testing.T) {
	c := newNoopCache()
	if err := c.Flush(context.Background()); err != nil {
		t.Errorf("noop Flush error: %v", err)
	}
}

func TestNoopCache_PingNeverErrors(t *testing.T) {
	c := newNoopCache()
	if err := c.Ping(context.Background()); err != nil {
		t.Errorf("noop Ping error: %v", err)
	}
}

// --- memory backend ---

func TestMemoryCache_SetAndGet(t *testing.T) {
	c := newMemoryCache("", time.Hour)
	ctx := context.Background()
	if err := c.Set(ctx, "hello", []byte("world"), 0); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, err := c.Get(ctx, "hello")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got) != "world" {
		t.Errorf("Get = %q; want %q", got, "world")
	}
}

func TestMemoryCache_GetMissing_ReturnsNotFound(t *testing.T) {
	c := newMemoryCache("", time.Hour)
	_, err := c.Get(context.Background(), "no-such-key")
	if err != ErrNotFound {
		t.Errorf("Get missing = %v; want ErrNotFound", err)
	}
}

func TestMemoryCache_Expiry(t *testing.T) {
	c := newMemoryCache("", time.Hour)
	ctx := context.Background()
	if err := c.Set(ctx, "exp", []byte("val"), 1*time.Millisecond); err != nil {
		t.Fatalf("Set: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	_, err := c.Get(ctx, "exp")
	if err != ErrNotFound {
		t.Errorf("expired key Get = %v; want ErrNotFound", err)
	}
}

func TestMemoryCache_Delete(t *testing.T) {
	c := newMemoryCache("", time.Hour)
	ctx := context.Background()
	//nolint:errcheck
	c.Set(ctx, "k", []byte("v"), 0)
	if err := c.Delete(ctx, "k"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	_, err := c.Get(ctx, "k")
	if err != ErrNotFound {
		t.Errorf("after Delete, Get = %v; want ErrNotFound", err)
	}
}

func TestMemoryCache_Flush(t *testing.T) {
	c := newMemoryCache("", time.Hour)
	ctx := context.Background()
	//nolint:errcheck
	c.Set(ctx, "a", []byte("1"), 0)
	//nolint:errcheck
	c.Set(ctx, "b", []byte("2"), 0)
	if err := c.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	for _, k := range []string{"a", "b"} {
		if _, err := c.Get(ctx, k); err != ErrNotFound {
			t.Errorf("after Flush, Get(%q) = %v; want ErrNotFound", k, err)
		}
	}
}

func TestMemoryCache_Prefix(t *testing.T) {
	c := newMemoryCache("pfx:", time.Hour)
	ctx := context.Background()
	//nolint:errcheck
	c.Set(ctx, "key", []byte("val"), 0)
	// Direct access via internal map: the stored key should carry the prefix.
	mc := c.(*memoryCache)
	mc.mu.RLock()
	_, ok := mc.entries["pfx:key"]
	mc.mu.RUnlock()
	if !ok {
		t.Error("expected entry under prefixed key \"pfx:key\"")
	}
}

func TestMemoryCache_PingNeverErrors(t *testing.T) {
	c := newMemoryCache("", time.Hour)
	if err := c.Ping(context.Background()); err != nil {
		t.Errorf("memory Ping error: %v", err)
	}
}

func TestMemoryCache_ValueIsolation(t *testing.T) {
	// Verify that Set and Get return independent copies (no aliasing).
	c := newMemoryCache("", time.Hour)
	ctx := context.Background()
	original := []byte("data")
	//nolint:errcheck
	c.Set(ctx, "k", original, 0)
	// mutate original after Set
	original[0] = 'X'

	got, _ := c.Get(ctx, "k")
	if string(got) != "data" {
		t.Errorf("value aliasing: Get = %q; want %q", got, "data")
	}

	// Mutate returned slice; second Get must still return original.
	got[0] = 'Z'
	got2, _ := c.Get(ctx, "k")
	if string(got2) != "data" {
		t.Errorf("return aliasing: Get2 = %q; want %q", got2, "data")
	}
}

func TestMemoryCache_Close(t *testing.T) {
	c := newMemoryCache("", time.Hour)
	if err := c.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

func TestMemoryCache_DeleteMissing_NoError(t *testing.T) {
	c := newMemoryCache("", time.Hour)
	if err := c.Delete(context.Background(), "nope"); err != nil {
		t.Errorf("Delete missing key: %v", err)
	}
}

func TestMemoryCache_ZeroTTL_UsesDefault(t *testing.T) {
	// A 10ms default TTL; setting with ttl=0 must adopt it.
	c := newMemoryCache("", 10*time.Millisecond)
	ctx := context.Background()
	//nolint:errcheck
	c.Set(ctx, "k", []byte("v"), 0)
	time.Sleep(20 * time.Millisecond)
	_, err := c.Get(ctx, "k")
	if err != ErrNotFound {
		t.Errorf("zero TTL key: Get = %v; want ErrNotFound after expiry", err)
	}
}
