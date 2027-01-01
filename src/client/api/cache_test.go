package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestConfigureCacheStoresSuccessfulResponses(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte("Elbonia\n"))
	}))
	defer server.Close()

	client := NewAPIClient(server.URL, "", "test/1", "en")
	client.ConfigureCache(true, t.TempDir(), time.Minute, 1<<20)
	for range 2 {
		got, err := client.GetField(context.Background(), "country")
		if err != nil {
			t.Fatalf("GetField: %v", err)
		}
		if got != "Elbonia" {
			t.Fatalf("GetField = %q, want Elbonia", got)
		}
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("request count = %d, want 1", got)
	}
	entries, err := os.ReadDir(filepath.Clean(client.cacheForRequest().dir))
	if err != nil {
		t.Fatalf("read cache: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("cache entries = %d, want 1", len(entries))
	}
}

func TestConfigureCacheSeparatesTokens(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte("Elbonia\n"))
	}))
	defer server.Close()

	dir := t.TempDir()
	for _, token := range []string{"first", "second"} {
		client := NewAPIClient(server.URL, token, "test/1", "en")
		client.ConfigureCache(true, dir, time.Minute, 1<<20)
		if _, err := client.GetField(context.Background(), "country"); err != nil {
			t.Fatalf("GetField: %v", err)
		}
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("request count = %d, want 2", got)
	}
}

func TestConfigureCacheHonorsSizeCap(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte("Elbonia\n"))
	}))
	defer server.Close()

	client := NewAPIClient(server.URL, "", "test/1", "en")
	client.ConfigureCache(true, t.TempDir(), time.Minute, 8)
	for range 2 {
		if _, err := client.GetField(context.Background(), "country"); err != nil {
			t.Fatalf("GetField: %v", err)
		}
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("request count = %d, want 2 when the cache entry exceeds the cap", got)
	}
}

func TestConfigureCacheRevalidatesExpiredETagEntry(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			w.Header().Set("Cache-Control", "max-age=0")
			w.Header().Set("ETag", `"country-v1"`)
			_, _ = w.Write([]byte("Elbonia\n"))
			return
		}
		if got := r.Header.Get("If-None-Match"); got != `"country-v1"` {
			t.Errorf("If-None-Match = %q, want country validator", got)
		}
		w.Header().Set("Cache-Control", "max-age=60")
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()

	client := NewAPIClient(server.URL, "", "test/1", "en")
	client.ConfigureCache(true, t.TempDir(), time.Minute, 1<<20)
	for range 3 {
		got, err := client.GetField(context.Background(), "country")
		if err != nil || got != "Elbonia" {
			t.Fatalf("GetField() = (%q, %v), want Elbonia", got, err)
		}
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("request count = %d, want initial request plus one revalidation", got)
	}
}

func TestConfigureCacheRevalidatesLastModifiedEntry(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			w.Header().Set("Cache-Control", "max-age=0")
			w.Header().Set("Last-Modified", "Mon, 02 Jan 2006 15:04:05 GMT")
			_, _ = w.Write([]byte("Elbonia\n"))
			return
		}
		if got := r.Header.Get("If-Modified-Since"); got != "Mon, 02 Jan 2006 15:04:05 GMT" {
			t.Errorf("If-Modified-Since = %q, want stored timestamp", got)
		}
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()

	client := NewAPIClient(server.URL, "", "test/1", "en")
	client.ConfigureCache(true, t.TempDir(), time.Minute, 1<<20)
	for range 2 {
		if got, err := client.GetField(context.Background(), "country"); err != nil || got != "Elbonia" {
			t.Fatalf("GetField() = (%q, %v), want Elbonia", got, err)
		}
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("request count = %d, want 2", got)
	}
}

func TestConfigureCacheDoesNotStoreNoStoreResponses(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte("Elbonia\n"))
	}))
	defer server.Close()

	dir := t.TempDir()
	client := NewAPIClient(server.URL, "", "test/1", "en")
	client.ConfigureCache(true, dir, time.Minute, 1<<20)
	for range 2 {
		if _, err := client.GetField(context.Background(), "country"); err != nil {
			t.Fatalf("GetField: %v", err)
		}
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("request count = %d, want 2 for no-store responses", got)
	}
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("no-store cache entries = %d, want none", len(entries))
	}
}

func TestConfigureCacheStoresOnlyOKResponses(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	client := NewAPIClient(server.URL, "", "test/1", "en")
	client.ConfigureCache(true, t.TempDir(), time.Minute, 1<<20)
	for range 2 {
		if _, err := client.doAPIRequest(context.Background(), "/json", "application/json"); err != nil {
			t.Fatalf("doAPIRequest: %v", err)
		}
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("request count = %d, want 2 for non-200 responses", got)
	}
}

func TestCacheHitRefreshesLRUFileTime(t *testing.T) {
	dir := t.TempDir()
	client := NewAPIClient("https://cache.example", "token", "test/1", "en")
	client.ConfigureCache(true, dir, time.Minute, 1<<20)
	requestURL := client.baseURL + "/json"
	entry := cachedResponse{ExpiresAt: time.Now().Add(time.Hour), Body: []byte("{}")}
	cache, generation := client.cacheState()
	client.storeResponse(cache, generation, requestURL, "application/json", "token", entry)
	path := filepath.Join(dir, cacheKey(http.MethodGet, requestURL, "application/json", "en", "token")+".json")
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if _, ok := client.cachedResponse(cache, requestURL, "application/json", "token"); !ok {
		t.Fatal("cachedResponse() did not find the fresh entry")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().After(old) {
		t.Fatalf("cache hit did not update LRU time: %s", info.ModTime())
	}
}

func TestSuccessfulMutationInvalidatesCurrentServerAndToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = w.Write([]byte(`{"ok":true,"data":{"api":{"current_version":"v1"}}}`))
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/server/preferences/tokens" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer current" {
			t.Errorf("mutation Authorization = %q, want current token", got)
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	dir := t.TempDir()
	current := NewAPIClient(server.URL, "current", "test/1", "en")
	otherToken := NewAPIClient(server.URL, "other", "test/1", "en")
	otherServer := NewAPIClient("https://other.example", "current", "test/1", "en")
	for _, client := range []*APIClient{current, otherToken, otherServer} {
		client.ConfigureCache(true, dir, time.Minute, 1<<20)
	}
	for _, item := range []struct {
		client *APIClient
		path   string
		token  string
	}{
		{client: current, path: "/current", token: "current"},
		{client: otherToken, path: "/other-token", token: "other"},
		{client: otherServer, path: "/other-server", token: "current"},
	} {
		cache, generation := item.client.cacheState()
		item.client.storeResponse(cache, generation, item.client.baseURL+item.path, "application/json", item.token, cachedResponse{
			ExpiresAt: time.Now().Add(time.Hour),
			Body:      []byte(item.path),
		})
	}

	if err := current.doTokenJSONRequest(context.Background(), http.MethodPost, "server/preferences/tokens", nil, nil); err != nil {
		t.Fatalf("successful mutation: %v", err)
	}
	cache, _ := current.cacheState()
	if _, ok := current.cachedResponse(cache, server.URL+"/current", "application/json", "current"); ok {
		t.Fatal("current server/token entry remained after successful mutation")
	}
	otherTokenCache, _ := otherToken.cacheState()
	if _, ok := otherToken.cachedResponse(otherTokenCache, server.URL+"/other-token", "application/json", "other"); !ok {
		t.Fatal("different-token cache entry was removed")
	}
	otherServerCache, _ := otherServer.cacheState()
	if _, ok := otherServer.cachedResponse(otherServerCache, otherServer.baseURL+"/other-server", "application/json", "current"); !ok {
		t.Fatal("different-server cache entry was removed")
	}
}

func TestAPIRequestUsesOneTokenSnapshotForAuthAndCache(t *testing.T) {
	firstRequest := make(chan string, 1)
	releaseFirst := make(chan struct{})
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if requests.Add(1) == 1 {
			firstRequest <- token
			<-releaseFirst
		}
		_, _ = w.Write([]byte(token))
	}))
	defer server.Close()

	client := NewAPIClient(server.URL, "first", "test/1", "en")
	client.ConfigureCache(true, t.TempDir(), time.Minute, 1<<20)
	result := make(chan []byte, 1)
	errResult := make(chan error, 1)
	go func() {
		body, err := client.doAPIRequest(context.Background(), "/value", "text/plain")
		result <- body
		errResult <- err
	}()
	if got := <-firstRequest; got != "first" {
		t.Fatalf("first Authorization token = %q, want first", got)
	}
	client.SetBearerToken("second")
	close(releaseFirst)
	if err := <-errResult; err != nil {
		t.Fatalf("first request: %v", err)
	}
	if got := string(<-result); got != "first" {
		t.Fatalf("first response body = %q, want first", got)
	}
	body, err := client.doAPIRequest(context.Background(), "/value", "text/plain")
	if err != nil {
		t.Fatalf("second request: %v", err)
	}
	if got := string(body); got != "second" {
		t.Fatalf("second response body = %q, want second token's response", got)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("request count = %d, want a network request for each token", got)
	}
}

func TestCacheFreshnessUsesResponseLifetimeAndFallback(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name       string
		header     http.Header
		wantExpiry time.Time
		noStore    bool
		mustReval  bool
		provided   bool
	}{
		{name: "max age", header: http.Header{"Cache-Control": []string{"max-age=60"}}, wantExpiry: now.Add(time.Minute), provided: true},
		{name: "age reduces freshness", header: http.Header{"Cache-Control": []string{"max-age=60"}, "Age": []string{"10"}}, wantExpiry: now.Add(50 * time.Second), provided: true},
		{name: "date apparent age makes expires stale", header: http.Header{"Expires": []string{now.Add(-30 * time.Second).Format(http.TimeFormat)}, "Date": []string{now.Add(-time.Minute).Format(http.TimeFormat)}, "Age": []string{"30"}}, wantExpiry: now, provided: true},
		{name: "expires lifetime subtracts age", header: http.Header{"Expires": []string{now.Add(time.Minute).Format(http.TimeFormat)}, "Age": []string{"30"}}, wantExpiry: now.Add(30 * time.Second), provided: true},
		{name: "no cache forces revalidation", header: http.Header{"Cache-Control": []string{"no-cache"}}, wantExpiry: now, mustReval: true, provided: true},
		{name: "no store", header: http.Header{"Cache-Control": []string{"no-store"}}, noStore: true, provided: true},
		{name: "fallback", header: http.Header{}, wantExpiry: now.Add(5 * time.Minute)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotExpiry, gotNoStore, gotMustRevalidate, gotProvided := cacheFreshness(tc.header, now, 5*time.Minute)
			if !gotExpiry.Equal(tc.wantExpiry) || gotNoStore != tc.noStore || gotMustRevalidate != tc.mustReval || gotProvided != tc.provided {
				t.Errorf("cacheFreshness() = (%s, %v, %v, %v), want (%s, %v, %v, %v)", gotExpiry, gotNoStore, gotMustRevalidate, gotProvided, tc.wantExpiry, tc.noStore, tc.mustReval, tc.provided)
			}
		})
	}
}

func TestCacheKeyHashesTokenAndSeparatesRepresentations(t *testing.T) {
	base := cacheKey(http.MethodGet, "https://api.example/ip", "application/json", "en", "secret-token")
	if strings.Contains(base, "secret-token") {
		t.Fatal("cache key contains plaintext token")
	}
	for _, key := range []string{
		cacheKey(http.MethodHead, "https://api.example/ip", "application/json", "en", "secret-token"),
		cacheKey(http.MethodGet, "https://api.example/ip?field=country", "application/json", "en", "secret-token"),
		cacheKey(http.MethodGet, "https://api.example/ip", "text/plain", "en", "secret-token"),
		cacheKey(http.MethodGet, "https://api.example/ip", "application/json", "fr", "secret-token"),
		cacheKey(http.MethodGet, "https://api.example/ip", "application/json", "en", "other-token"),
	} {
		if key == base {
			t.Fatal("cache key did not separate method, URL, representation, language, and token inputs")
		}
	}
}
