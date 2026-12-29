package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	smetrics "github.com/apimgr/ipgaze/src/server/metrics"
	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

func TestMetricsPathBoundsUnmatchedRoutes(t *testing.T) {
	for _, path := range []string{
		"/not-a-route/user-123",
		"/not-a-route/550e8400-e29b-41d4-a716-446655440000",
		"/random/attacker-controlled-value",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if got := metricsPath(req); got != "unmatched" {
			t.Errorf("metricsPath(%q) = %q, want the shared unmatched label", path, got)
		}
	}
}

func TestMetricsPathPreservesChiRoutePattern(t *testing.T) {
	router := chi.NewRouter()
	router.Get("/users/{id}", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := metricsPath(r); got != "/users/{id}" {
			t.Errorf("metricsPath = %q, want chi route pattern", got)
		}
	}))
	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/users/user-123", nil))
}

func TestMetricsMethodUsesFixedLabelSet(t *testing.T) {
	for _, method := range []string{
		http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete,
		http.MethodPatch, http.MethodOptions, http.MethodHead,
	} {
		if got := metricsMethod(method); got != method {
			t.Errorf("metricsMethod(%q) = %q, want same method", method, got)
		}
	}
	for _, method := range []string{"TRACE", "CONNECT", "PROPFIND", "malformed token"} {
		if got := metricsMethod(method); got != "OTHER" {
			t.Errorf("metricsMethod(%q) = %q, want OTHER", method, got)
		}
	}
}

func TestMetricsResponseWriter(t *testing.T) {
	rec := httptest.NewRecorder()
	mw := newMetricsResponseWriter(rec)

	if mw.statusCode != http.StatusOK {
		t.Errorf("default statusCode = %d, want 200", mw.statusCode)
	}

	mw.WriteHeader(http.StatusNotFound)
	if mw.statusCode != http.StatusNotFound {
		t.Errorf("statusCode = %d, want 404", mw.statusCode)
	}

	n, err := mw.Write([]byte("hello"))
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if n != 5 {
		t.Errorf("Write returned %d, want 5", n)
	}
	if mw.bytesWritten != 5 {
		t.Errorf("bytesWritten = %d, want 5", mw.bytesWritten)
	}
}

func TestMetricsMiddlewareDisabled(t *testing.T) {
	s := &Server{}

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	handler := s.metricsMiddleware(next)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ip", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !called {
		t.Error("expected next handler to be called when metrics disabled")
	}
}

func TestMetricsMiddlewareEnabled(t *testing.T) {
	s := &Server{metricsEnabled: true}

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	handler := s.metricsMiddleware(next)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ip", nil)
	req.ContentLength = 42
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !called {
		t.Error("expected next handler to be called when metrics enabled")
	}
}

func TestMetricsMiddlewareCountsChunkedRequestBody(t *testing.T) {
	s := &Server{metricsEnabled: true}
	body := "chunked request body"
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			t.Errorf("read request body: %v", err)
		}
	})
	req := httptest.NewRequest(http.MethodPost, "/metrics/chunked", strings.NewReader(body))
	req.ContentLength = -1
	before := &dto.Metric{}
	metric := smetrics.HTTPRequestSize.WithLabelValues(http.MethodPost, "unmatched")
	if err := metric.(prometheus.Metric).Write(before); err != nil {
		t.Fatalf("read metric before request: %v", err)
	}
	s.metricsMiddleware(next).ServeHTTP(httptest.NewRecorder(), req)
	after := &dto.Metric{}
	if err := metric.(prometheus.Metric).Write(after); err != nil {
		t.Fatalf("read metric after request: %v", err)
	}
	if got := after.GetHistogram().GetSampleSum() - before.GetHistogram().GetSampleSum(); got != float64(len(body)) {
		t.Fatalf("chunked request size increment = %v, want %d", got, len(body))
	}
}

func TestMetricsResponseWriterKeepsFirstStatus(t *testing.T) {
	response := httptest.NewRecorder()
	wrapped := newMetricsResponseWriter(response)
	wrapped.WriteHeader(http.StatusCreated)
	wrapped.WriteHeader(http.StatusInternalServerError)
	if wrapped.statusCode != http.StatusCreated || response.Code != http.StatusCreated {
		t.Fatalf("status = wrapper %d, response %d; want 201", wrapped.statusCode, response.Code)
	}
}
