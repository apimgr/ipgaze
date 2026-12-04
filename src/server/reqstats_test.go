package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	dbstore "github.com/apimgr/ipgaze/src/db"
)

func TestHealthStatsExcludeProbesAndPersistAcrossRestart(t *testing.T) {
	store, err := dbstore.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := dbstore.EnsureSchema(store); err != nil {
		t.Fatal(err)
	}

	srv := &Server{reqStats: newRequestStats()}
	srv.reqStats.attachStore(store)
	handler := srv.statsMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isExcludedHealthStatPath(r.URL.Path) {
			_, _, active := srv.reqStats.snapshot(time.Now())
			if active != 1 {
				t.Errorf("active requests during health path = %d, want 1", active)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, path := range []string{
		"/server/healthz",
		"/healthz",
		"/api/v1/server/healthz",
		"/api/v1/server/healthz.txt",
		"/api/healthz",
		"/server/metrics",
		"/ordinary/page",
	} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("GET %s status = %d, want 204", path, recorder.Code)
		}
	}
	if total, _, _ := srv.reqStats.snapshot(time.Now()); total != 1 {
		t.Fatalf("counted requests = %d, want only the ordinary page", total)
	}
	ctx := context.Background()
	if err := srv.StopRequestStats(ctx); err != nil {
		t.Fatalf("StopRequestStats: %v", err)
	}

	restarted := &Server{reqStats: newRequestStats()}
	restarted.reqStats.attachStore(store)
	if total, _, _ := restarted.reqStats.snapshot(time.Now()); total != 1 {
		t.Fatalf("reloaded request total = %d, want 1", total)
	}
	restarted.reqStats.recordRequest()
	if err := restarted.StopRequestStats(ctx); err != nil {
		t.Fatalf("second StopRequestStats: %v", err)
	}
	nowHour := time.Now().UTC().Unix() / 3600
	total, buckets, err := store.LoadRequestStats(ctx, nowHour-23, nowHour)
	if err != nil {
		t.Fatalf("LoadRequestStats: %v", err)
	}
	if total != 2 || buckets[nowHour] != 2 {
		t.Fatalf("persisted stats = total %d, buckets %#v; want total 2 and current hour 2", total, buckets)
	}
}

func TestIsExcludedHealthStatPath(t *testing.T) {
	for path, want := range map[string]bool{
		"/server/healthz":              true,
		"/healthz":                     true,
		"/api/healthz":                 true,
		"/api/healthz.txt":             true,
		"/api/v1/server/healthz":       true,
		"/api/v1/server/healthz.txt":   true,
		"/server/metrics":              true,
		"/metrics":                     false,
		"/api/v1/items":                false,
		"/api/v1/items/server/healthz": false,
	} {
		if got := isExcludedHealthStatPath(path); got != want {
			t.Errorf("isExcludedHealthStatPath(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestStatsMiddlewareCountsRejectedRequestLimitResponses(t *testing.T) {
	srv := &Server{reqStats: newRequestStats()}
	var handler http.Handler
	limiter := NewActiveRequestLimiter(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rejected := httptest.NewRecorder()
		handler.ServeHTTP(rejected, httptest.NewRequest(http.MethodGet, "/rejected", nil))
		if rejected.Code != http.StatusServiceUnavailable {
			t.Errorf("nested request status = %d, want 503", rejected.Code)
		}
		w.WriteHeader(http.StatusNoContent)
	}), 1)
	handler = srv.StatsMiddleware(limiter)

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/accepted", nil))
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("accepted request status = %d, want 204", recorder.Code)
	}
	if total, _, active := srv.reqStats.snapshot(time.Now()); total != 2 || active != 0 {
		t.Fatalf("request stats = total %d, active %d; want total 2, active 0", total, active)
	}
}
