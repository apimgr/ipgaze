package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestAPIClientRetriesConfiguredStatuses(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			http.Error(w, "try again", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ready")
	}))
	defer server.Close()

	client := NewAPIClient(server.URL, "", "retry-test", "en")
	client.SetRetryPolicy(2, 0)
	body, err := client.doAPIRequest(context.Background(), "/retry", "text/plain")
	if err != nil {
		t.Fatalf("doAPIRequest: %v", err)
	}
	if string(body) != "ready" || calls.Load() != 2 {
		t.Fatalf("body/calls = %q/%d, want ready/2", body, calls.Load())
	}
}

func TestAPIClientDoesNotRetryUnlistedStatus(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.Error(w, "server failure", http.StatusInternalServerError)
	}))
	defer server.Close()

	client := NewAPIClient(server.URL, "", "retry-test", "en")
	client.SetRetryPolicy(3, 0)
	if _, err := client.doAPIRequest(context.Background(), "/retry", "text/plain"); err == nil {
		t.Fatal("expected the final 500 response to fail")
	}
	if calls.Load() != 1 {
		t.Fatalf("request count = %d, want one attempt for 500", calls.Load())
	}
}

func TestAPIClientDeadlineKeepsLastRetryableResponse(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "5")
		http.Error(w, "retry later", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	client := NewAPIClient(server.URL, "", "retry-test", "en")
	client.SetRetryPolicy(3, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err := client.doAPIRequest(ctx, "/retry", "text/plain")
	if err == nil || calls.Load() != 1 {
		t.Fatalf("err/calls = %v/%d, want final 503 after one attempt", err, calls.Load())
	}
}

func TestNonIdempotentRequestIsNotRetriedAfterWrite(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.Error(w, "try again", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	client := NewAPIClient(server.URL, "", "retry-test", "en")
	client.SetRetryPolicy(3, 0)
	request, err := http.NewRequest(http.MethodPost, server.URL+"/send", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.doWithRetry(context.Background(), request, false)
	if err != nil {
		t.Fatalf("doWithRetry: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable || calls.Load() != 1 {
		t.Fatalf("status/calls = %d/%d, want 503/1", response.StatusCode, calls.Load())
	}
}

type retryRoundTripper struct {
	calls atomic.Int32
}

func (rt *retryRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	if rt.calls.Add(1) == 1 {
		return nil, syscall.ECONNRESET
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("ready")),
		Request:    request,
	}, nil
}

func TestAPIClientRetriesNetworkReset(t *testing.T) {
	transport := &retryRoundTripper{}
	client := NewAPIClient("https://example.invalid", "", "retry-test", "en")
	client.httpClient.Transport = transport
	client.SetRetryPolicy(1, 0)
	request, err := http.NewRequest(http.MethodGet, "https://example.invalid/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.doWithRetry(context.Background(), request, true)
	if err != nil {
		t.Fatalf("doWithRetry: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || transport.calls.Load() != 2 {
		t.Fatalf("status/calls = %d/%d, want 200/2", response.StatusCode, transport.calls.Load())
	}
}

func TestRetryAfterParsingUsesOnlyRetryStatuses(t *testing.T) {
	now := time.Date(2026, time.December, 29, 12, 0, 0, 0, time.UTC)
	if wait, ok := retryAfterForStatus(http.StatusTooManyRequests, "3", now); !ok || wait != 3*time.Second {
		t.Fatalf("Retry-After seconds = %s/%t", wait, ok)
	}
	if wait, ok := retryAfterForStatus(http.StatusServiceUnavailable, now.Add(2*time.Second).Format(http.TimeFormat), now); !ok || wait != 2*time.Second {
		t.Fatalf("Retry-After date = %s/%t", wait, ok)
	}
	if wait, ok := retryAfterForStatus(http.StatusTooManyRequests, now.Add(-time.Second).Format(http.TimeFormat), now); !ok || wait != 0 || !validRetryAfter(now.Add(-time.Second).Format(http.TimeFormat)) {
		t.Fatalf("expired Retry-After date = %s/%t, want immediate replacement", wait, ok)
	}
	if _, ok := retryAfterForStatus(http.StatusInternalServerError, "3", now); ok {
		t.Fatal("500 must not be retryable")
	}
}

func TestIdempotencyKeyAllowsPostRetryWithReplayedBody(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Idempotency-Key") != "delivery-1" {
			t.Errorf("Idempotency-Key = %q", r.Header.Get("Idempotency-Key"))
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		if string(body) != "payload" {
			t.Errorf("request body = %q", body)
		}
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			http.Error(w, "retry", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	client := NewAPIClient(server.URL, "", "retry-test", "en")
	client.SetRetryPolicy(1, 0)
	request, err := http.NewRequest(http.MethodPost, server.URL+"/deliver", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Idempotency-Key", "delivery-1")
	response, err := client.doWithRetry(context.Background(), request, false)
	if err != nil {
		t.Fatalf("doWithRetry: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent || calls.Load() != 2 {
		t.Fatalf("status/calls = %d/%d, want 204/2", response.StatusCode, calls.Load())
	}
}

func TestRetryAfterLargeSecondsDoesNotOverflow(t *testing.T) {
	wait, ok := retryAfterForStatus(http.StatusTooManyRequests, "9223372036854775807", time.Now())
	if !ok || wait <= 0 {
		t.Fatalf("Retry-After = %s/%t, want positive saturated duration", wait, ok)
	}
}
