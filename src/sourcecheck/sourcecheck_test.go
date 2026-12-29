package sourcecheck

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/blocklist"
	"github.com/apimgr/ipgaze/src/cve"
	"github.com/apimgr/ipgaze/src/geoip"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/apimgr/ipgaze/src/threat"
	"github.com/apimgr/ipgaze/src/updater"
)

type sourceURL struct {
	id  string
	url string
}

type sourceCheckResult struct {
	source    sourceURL
	reachable bool
	gone      int
	err       error
}

func builtInSourceURLs() []sourceURL {
	var sources []sourceURL
	for _, source := range blocklist.DefaultSources {
		sources = append(sources, sourceURL{id: "blocklist_" + source.Name, url: source.URL})
	}
	for _, source := range threat.DefaultSources {
		sources = append(sources, sourceURL{id: "threat_" + source.Name, url: source.URL})
	}
	for _, source := range geoip.DefaultDatabaseSourceURLs() {
		sources = append(sources, sourceURL{id: source.ID, url: source.URL})
	}
	publicIPIDs := netutil.PublicIPSourceIDs()
	for index, source := range netutil.PublicIPSourceURLs() {
		if index < len(publicIPIDs) {
			sources = append(sources, sourceURL{id: "public_ip_" + publicIPIDs[index], url: source})
		}
	}
	sources = append(sources,
		sourceURL{id: "cve_nvd", url: cve.NVDAPIURL + "?resultsPerPage=1&startIndex=0"},
	)
	for _, source := range updater.DefaultReleaseSourceURLs() {
		sources = append(sources, sourceURL{id: "updater_github_releases", url: source})
	}
	return sources
}

func checkSourceURL(client *http.Client, source sourceURL) sourceCheckResult {
	result := sourceCheckResult{source: source}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	headRequest, err := http.NewRequestWithContext(ctx, http.MethodHead, source.url, nil)
	if err != nil {
		result.err = err
		return result
	}
	headResponse, err := client.Do(headRequest)
	if err == nil {
		result.reachable = true
		result.gone = goneStatus(headResponse.StatusCode)
		status := headResponse.StatusCode
		_ = headResponse.Body.Close()
		if status >= http.StatusOK && status < http.StatusMultipleChoices {
			return result
		}
	}

	getRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, source.url, nil)
	if err != nil {
		if result.err == nil {
			result.err = err
		}
		return result
	}
	getRequest.Header.Set("Range", "bytes=0-0")
	getResponse, getErr := client.Do(getRequest)
	if getErr != nil {
		if result.err == nil {
			result.err = getErr
		}
		return result
	}
	result.reachable = true
	if result.gone == 0 {
		result.gone = goneStatus(getResponse.StatusCode)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(getResponse.Body, 1))
	_ = getResponse.Body.Close()
	return result
}

func goneStatus(status int) int {
	if status == http.StatusNotFound || status == http.StatusGone {
		return status
	}
	return 0
}

func TestCheckSourceURLFallsBackToRangeGet(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	var rangeHeader string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		rangeHeader = r.Header.Get("Range")
		mu.Unlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusPartialContent)
	}))
	defer server.Close()

	result := checkSourceURL(server.Client(), sourceURL{id: "test_source", url: server.URL})
	if !result.reachable || result.gone != 0 || result.err != nil {
		t.Fatalf("source check = %#v, want a reachable non-gone source", result)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(methods) != 2 || methods[0] != http.MethodHead || methods[1] != http.MethodGet {
		t.Fatalf("request methods = %v, want HEAD then GET", methods)
	}
	if rangeHeader != "bytes=0-0" {
		t.Fatalf("GET Range = %q, want bytes=0-0", rangeHeader)
	}
}

func TestCheckSourceURLReportsPermanentGoneStatus(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusGone} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
			}))
			defer server.Close()
			result := checkSourceURL(server.Client(), sourceURL{id: "test_source", url: server.URL})
			if result.gone != status {
				t.Fatalf("gone status = %d, want %d", result.gone, status)
			}
		})
	}
}

func TestBuiltInSourceURLs(t *testing.T) {
	sources := builtInSourceURLs()
	if len(sources) == 0 {
		t.Fatal("built-in source URL list is empty")
	}
	client := &http.Client{Timeout: 12 * time.Second}
	jobs := make(chan sourceURL)
	results := make(chan sourceCheckResult, len(sources))
	var workers sync.WaitGroup
	for range 4 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for source := range jobs {
				results <- checkSourceURL(client, source)
			}
		}()
	}
	go func() {
		for _, source := range sources {
			jobs <- source
		}
		close(jobs)
		workers.Wait()
		close(results)
	}()

	var checked, unavailable int
	for result := range results {
		if result.err != nil && !result.reachable {
			unavailable++
			t.Logf("source URL check unavailable for %s (%s): %v", result.source.id, result.source.url, result.err)
			continue
		}
		checked++
		if result.gone != 0 {
			t.Errorf("source %s is gone: HTTP %d for %s", result.source.id, result.gone, result.source.url)
		}
	}
	if checked == 0 {
		t.Skipf("network unavailable; skipped checks for %d built-in source URLs (%d connection failures)", len(sources), unavailable)
	}
}
