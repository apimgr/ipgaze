package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type responseCache struct {
	dir     string
	ttl     time.Duration
	maxSize int64
}

type cachedResponse struct {
	ExpiresAt time.Time `json:"expires_at"`
	Body      []byte    `json:"body"`
}

func (c *APIClient) cacheForRequest() *responseCache {
	c.cacheMu.RLock()
	defer c.cacheMu.RUnlock()
	return c.cache
}

func (c *APIClient) cachedResponse(requestURL, accept string) ([]byte, bool) {
	cache := c.cacheForRequest()
	if cache == nil {
		return nil, false
	}
	path := filepath.Join(cache.dir, cacheKey(requestURL, accept, c.lang, c.token)+".json")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil || int64(len(data)) > cache.maxSize {
		return nil, false
	}
	var entry cachedResponse
	if json.Unmarshal(data, &entry) != nil || entry.ExpiresAt.IsZero() || !entry.ExpiresAt.After(time.Now()) {
		_ = os.Remove(path)
		return nil, false
	}
	return entry.Body, true
}

func (c *APIClient) storeResponse(requestURL, accept string, body []byte) {
	cache := c.cacheForRequest()
	if cache == nil {
		return
	}
	entry, err := json.Marshal(cachedResponse{ExpiresAt: time.Now().Add(cache.ttl), Body: body})
	if err != nil || int64(len(entry)) > cache.maxSize {
		return
	}
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if c.cache != cache {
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
	if _, err := tmp.Write(entry); err != nil {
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
	path := filepath.Join(cache.dir, cacheKey(requestURL, accept, c.lang, c.token)+".json")
	if err := os.Rename(tmpPath, path); err != nil {
		return
	}
	c.pruneCache(cache)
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

func cacheKey(requestURL, accept, language, token string) string {
	digest := sha256.Sum256([]byte(requestURL + "\x00" + accept + "\x00" + language + "\x00" + token))
	return hex.EncodeToString(digest[:])
}
