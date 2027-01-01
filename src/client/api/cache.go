package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type responseCache struct {
	dir     string
	ttl     time.Duration
	maxSize int64
}

type cachedResponse struct {
	Namespace      string    `json:"namespace"`
	ExpiresAt      time.Time `json:"expires_at"`
	MustRevalidate bool      `json:"must_revalidate,omitempty"`
	Body           []byte    `json:"body"`
	ETag           string    `json:"etag,omitempty"`
	LastModified   string    `json:"last_modified,omitempty"`
}

func (c *APIClient) cacheForRequest() *responseCache {
	c.cacheMu.RLock()
	defer c.cacheMu.RUnlock()
	return c.cache
}

func (c *APIClient) cacheState() (*responseCache, uint64) {
	c.cacheMu.RLock()
	defer c.cacheMu.RUnlock()
	return c.cache, c.cacheGeneration
}

func (c *APIClient) cachedResponse(cache *responseCache, requestURL, accept, token string) (cachedResponse, bool) {
	if cache == nil {
		return cachedResponse{}, false
	}
	path := filepath.Join(cache.dir, cacheKey(http.MethodGet, requestURL, accept, c.lang, token)+".json")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		if err == nil && !info.IsDir() {
			_ = os.Remove(path)
		}
		return cachedResponse{}, false
	}
	data, err := os.ReadFile(path)
	if err != nil || int64(len(data)) > cache.maxSize {
		_ = os.Remove(path)
		return cachedResponse{}, false
	}
	var entry cachedResponse
	if json.Unmarshal(data, &entry) != nil || entry.ExpiresAt.IsZero() || entry.Namespace != cacheNamespace(c.baseURL, token) {
		_ = os.Remove(path)
		return cachedResponse{}, false
	}
	_ = os.Chtimes(path, time.Now(), time.Now())
	return entry, true
}

func (c *APIClient) storeResponse(cache *responseCache, generation uint64, requestURL, accept, token string, entry cachedResponse) {
	if cache == nil {
		return
	}
	entry.Namespace = cacheNamespace(c.baseURL, token)
	data, err := json.Marshal(entry)
	if err != nil || int64(len(data)) > cache.maxSize {
		return
	}
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if c.cache != cache || c.cacheGeneration != generation {
		return
	}
	if err := os.MkdirAll(cache.dir, 0o700); err != nil {
		return
	}
	if err := os.Chmod(cache.dir, 0o700); err != nil {
		return
	}
	tmp, err := os.CreateTemp(cache.dir, ".response-*.tmp")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = os.Remove(tmpPath)
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return
	}
	if err := tmp.Close(); err != nil {
		return
	}
	path := filepath.Join(cache.dir, cacheKey(http.MethodGet, requestURL, accept, c.lang, token)+".json")
	if err := os.Rename(tmpPath, path); err != nil {
		return
	}
	c.pruneCache(cache)
}

func (c *APIClient) removeCachedResponse(cache *responseCache, requestURL, accept, token string) {
	if cache == nil {
		return
	}
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if c.cache != cache {
		return
	}
	path := filepath.Join(cache.dir, cacheKey(http.MethodGet, requestURL, accept, c.lang, token)+".json")
	_ = os.Remove(path)
}

func (c *APIClient) invalidateCacheForToken(token string) {
	cache, _ := c.cacheState()
	if cache == nil {
		return
	}
	namespace := cacheNamespace(c.baseURL, token)
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if c.cache != cache {
		return
	}
	c.cacheGeneration++
	entries, err := os.ReadDir(cache.dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		path := filepath.Join(cache.dir, entry.Name())
		data, err := os.ReadFile(path)
		var cached cachedResponse
		if err != nil || json.Unmarshal(data, &cached) != nil || cached.Namespace == "" || cached.Namespace == namespace {
			_ = os.Remove(path)
		}
	}
}

func cacheFreshness(headers http.Header, now time.Time, fallback time.Duration) (time.Time, bool, bool, bool) {
	var maxAge time.Duration
	hasMaxAge := false
	noStore := false
	mustRevalidate := false
	for _, directive := range strings.Split(headers.Get("Cache-Control"), ",") {
		key, value, hasValue := strings.Cut(strings.TrimSpace(directive), "=")
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.Trim(strings.TrimSpace(value), `"`)
		switch key {
		case "no-store":
			noStore = true
		case "no-cache":
			mustRevalidate = true
		case "max-age":
			if hasValue {
				seconds, err := strconv.ParseInt(value, 10, 64)
				if err == nil && seconds >= 0 {
					const maxDurationSeconds = int64((1<<63 - 1) / int64(time.Second))
					if seconds > maxDurationSeconds {
						seconds = maxDurationSeconds
					}
					maxAge = time.Duration(seconds) * time.Second
					hasMaxAge = true
				}
			}
		}
	}
	if noStore {
		return time.Time{}, true, mustRevalidate, true
	}
	if hasMaxAge {
		age := cacheResponseAge(headers, now)
		if age >= maxAge {
			maxAge = 0
		} else {
			maxAge -= age
		}
		return now.Add(maxAge), false, mustRevalidate, true
	}
	if value := headers.Get("Expires"); value != "" {
		if expires, err := http.ParseTime(value); err == nil {
			base := now
			if date, err := http.ParseTime(headers.Get("Date")); err == nil {
				base = date
			}
			lifetime := expires.Sub(base)
			age := cacheResponseAge(headers, now)
			if lifetime <= age {
				return now, false, mustRevalidate, true
			}
			return now.Add(lifetime - age), false, mustRevalidate, true
		}
	}
	if mustRevalidate {
		return now, false, true, true
	}
	return now.Add(fallback), false, false, false
}

func cacheResponseAge(headers http.Header, now time.Time) time.Duration {
	var age time.Duration
	const maxDurationSeconds = int64((1<<63 - 1) / int64(time.Second))
	if seconds, err := strconv.ParseInt(strings.TrimSpace(headers.Get("Age")), 10, 64); err == nil && seconds > 0 {
		if seconds > maxDurationSeconds {
			seconds = maxDurationSeconds
		}
		age = time.Duration(seconds) * time.Second
	}
	if date, err := http.ParseTime(headers.Get("Date")); err == nil {
		apparentAge := now.Sub(date)
		if apparentAge > age {
			age = apparentAge
		}
	}
	return age
}

func (c *APIClient) pruneCache(cache *responseCache) {
	entries, err := os.ReadDir(cache.dir)
	if err != nil {
		return
	}
	type cacheFile struct {
		path    string
		size    int64
		modTime time.Time
	}
	files := make([]cacheFile, 0, len(entries))
	var total int64
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(cache.dir, entry.Name())
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		files = append(files, cacheFile{path: path, size: info.Size(), modTime: info.ModTime()})
		total += info.Size()
	}
	sort.Slice(files, func(i, j int) bool { return files[i].modTime.Before(files[j].modTime) })
	for _, file := range files {
		if total <= cache.maxSize {
			break
		}
		if err := os.Remove(file.path); err == nil {
			total -= file.size
		}
	}
}

func cacheKey(method, requestURL, accept, language, token string) string {
	tokenHash := sha256.Sum256([]byte(token))
	digest := sha256.Sum256([]byte(method + "\x00" + requestURL + "\x00" + accept + "\x00" + language + "\x00" + hex.EncodeToString(tokenHash[:])))
	return hex.EncodeToString(digest[:])
}

func cacheNamespace(serverURL, token string) string {
	tokenHash := sha256.Sum256([]byte(token))
	digest := sha256.Sum256([]byte(strings.TrimRight(serverURL, "/") + "\x00" + hex.EncodeToString(tokenHash[:])))
	return hex.EncodeToString(digest[:])
}
