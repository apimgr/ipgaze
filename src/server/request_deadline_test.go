package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/swagger"
)

type deadlineResponseWriter struct {
	header        http.Header
	body          bytes.Buffer
	status        int
	readDeadline  []time.Time
	writeDeadline []time.Time
}

func (w *deadlineResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *deadlineResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *deadlineResponseWriter) Write(p []byte) (int, error) {
	return w.body.Write(p)
}

func (w *deadlineResponseWriter) SetReadDeadline(deadline time.Time) error {
	w.readDeadline = append(w.readDeadline, deadline)
	return nil
}

func (w *deadlineResponseWriter) SetWriteDeadline(deadline time.Time) error {
	w.writeDeadline = append(w.writeDeadline, deadline)
	return nil
}

func TestStandardRouteSetsConfiguredDeadlines(t *testing.T) {
	writer := &deadlineResponseWriter{}
	before := time.Now()
	handler := withRouteDeadline(swagger.Route{}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}), 2*time.Second, 3*time.Second)
	handler.ServeHTTP(writer, httptestRequest())

	if len(writer.readDeadline) != 1 || writer.readDeadline[0].Before(before.Add(2*time.Second)) {
		t.Fatalf("read deadline = %v, want configured 2s deadline", writer.readDeadline)
	}
	if len(writer.writeDeadline) != 1 || writer.writeDeadline[0].Before(before.Add(3*time.Second)) {
		t.Fatalf("write deadline = %v, want configured 3s deadline", writer.writeDeadline)
	}
}

func TestStandardRouteFindsDeadlinesThroughResponseMiddleware(t *testing.T) {
	writer := &deadlineResponseWriter{}
	wrapped := &responseWriter{ResponseWriter: &recoverResponseWriter{ResponseWriter: writer}}
	handler := withRouteDeadline(swagger.Route{}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), time.Second, time.Second)
	handler.ServeHTTP(wrapped, httptestRequest())
	if len(writer.readDeadline) != 1 || len(writer.writeDeadline) != 1 {
		t.Fatalf("deadline calls through response wrappers = read %d, write %d; want 1 each", len(writer.readDeadline), len(writer.writeDeadline))
	}
}

func TestDownloadRouteRefreshesWriteStallDeadline(t *testing.T) {
	writer := &deadlineResponseWriter{}
	handler := withRouteDeadline(swagger.Route{RequestClass: "download"}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("first"))
		_, _ = w.Write([]byte("second"))
	}), time.Second, time.Second)
	handler.ServeHTTP(writer, httptestRequest())

	if len(writer.readDeadline) != 0 {
		t.Fatalf("download set read deadlines: %v", writer.readDeadline)
	}
	if len(writer.writeDeadline) != 2 {
		t.Fatalf("write deadline refresh count = %d, want 2", len(writer.writeDeadline))
	}
	if writer.writeDeadline[0].After(writer.writeDeadline[1]) {
		t.Fatalf("write stall deadline did not refresh: %v", writer.writeDeadline)
	}
}

func TestUploadRouteRefreshesReadDeadlineAndReturns408OnStall(t *testing.T) {
	writer := &deadlineResponseWriter{}
	request := httptestRequest()
	request.Body = timeoutReadCloser{}
	handler := withRouteDeadline(swagger.Route{RequestClass: "upload"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Body.Read(make([]byte, 1)); err != nil {
			http.Error(w, "upload stalled", http.StatusBadRequest)
		}
	}), time.Second, time.Second)
	before := time.Now()
	handler.ServeHTTP(writer, request)

	if len(writer.readDeadline) != 2 || writer.readDeadline[0].Before(before.Add(transferStallTimeout)) || !writer.readDeadline[1].IsZero() {
		t.Fatalf("upload read deadlines = %v, want a 60s stall deadline and a cleared deadline", writer.readDeadline)
	}
	if writer.status != http.StatusRequestTimeout {
		t.Fatalf("upload stalled response = %d, want 408", writer.status)
	}
}

type timeoutReadCloser struct{}

func (timeoutReadCloser) Read([]byte) (int, error) {
	return 0, readTimeoutError{}
}

func (timeoutReadCloser) Close() error {
	return nil
}

type readTimeoutError struct{}

func (readTimeoutError) Error() string   { return "read timed out" }
func (readTimeoutError) Timeout() bool   { return true }
func (readTimeoutError) Temporary() bool { return true }

func TestTransferLimitRejectsNinthRequestAndExemptsAllowlistedClient(t *testing.T) {
	limiter := newActiveTransferLimiter()
	subject := "ip:192.0.2.8"
	for range perClientTransferLimit {
		if !limiter.acquire(subject) {
			t.Fatal("failed to reserve one of the first eight transfer slots")
		}
	}
	srv := &Server{transferLimiter: limiter}
	route := swagger.Route{RequestClass: "download"}
	handler := srv.withTransferLimit(route, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	request := httptest.NewRequest(http.MethodGet, "/download", nil)
	request.RemoteAddr = "192.0.2.8:1234"
	rejected := httptest.NewRecorder()
	handler.ServeHTTP(rejected, request)
	if rejected.Code != http.StatusTooManyRequests || rejected.Header().Get("Retry-After") != "1" {
		t.Fatalf("limited response = %d, Retry-After %q; want 429 and 1", rejected.Code, rejected.Header().Get("Retry-After"))
	}

	allowlisted := httptest.NewRecorder()
	allowlistedRequest := request.Clone(context.WithValue(request.Context(), ctxKeyAllowlisted, true))
	handler.ServeHTTP(allowlisted, allowlistedRequest)
	if allowlisted.Code != http.StatusOK {
		t.Fatalf("allowlisted response = %d, want 200", allowlisted.Code)
	}
}

func TestTransferLimitReleasesCompletedRequest(t *testing.T) {
	srv := &Server{transferLimiter: newActiveTransferLimiter()}
	handler := srv.withTransferLimit(swagger.Route{RequestClass: "download"}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	request := httptest.NewRequest(http.MethodGet, "/download", nil)
	request.RemoteAddr = "192.0.2.9:1234"
	for range perClientTransferLimit + 1 {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("completed transfer response = %d, want 200", response.Code)
		}
	}
}

func httptestRequest() *http.Request {
	return httptest.NewRequest(http.MethodGet, "/", nil)
}
