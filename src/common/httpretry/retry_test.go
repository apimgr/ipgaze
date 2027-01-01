package httpretry

import (
	"context"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func TestDoRetriesOnlyConfiguredStatuses(t *testing.T) {
	for _, test := range []struct {
		status    int
		retries   int
		wantCalls int32
	}{
		{status: http.StatusServiceUnavailable, retries: 3, wantCalls: 2},
		{status: http.StatusInternalServerError, retries: 3, wantCalls: 1},
	} {
		var calls atomic.Int32
		client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			if calls.Add(1) == 1 && test.status == http.StatusServiceUnavailable {
				return &http.Response{StatusCode: test.status, Header: http.Header{"Retry-After": []string{"0"}}, Body: io.NopCloser(strings.NewReader("retry")), Request: request}, nil
			}
			if test.status == http.StatusInternalServerError {
				return &http.Response{StatusCode: test.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("error")), Request: request}, nil
			}
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: request}, nil
		})}
		response, err := Do(context.Background(), client, mustRequest(t, http.MethodGet), test.retries, 0, true)
		if err != nil {
			t.Fatalf("Do() error = %v", err)
		}
		_ = response.Body.Close()
		if got := calls.Load(); got != test.wantCalls {
			t.Errorf("Do() calls = %d, want %d", got, test.wantCalls)
		}
	}
}

func TestDoDeadlineReturnsFinalResponse(t *testing.T) {
	var calls atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{"Retry-After": []string{"1"}}, Body: io.NopCloser(strings.NewReader("busy")), Request: request}, nil
	})}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	response, err := Do(ctx, client, mustRequest(t, http.MethodGet), 3, time.Second, true)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("Do() status = %d, want %d", response.StatusCode, http.StatusServiceUnavailable)
	}
	if calls.Load() != 1 {
		t.Errorf("Do() calls = %d, want 1", calls.Load())
	}
}

func TestDoWithRetryAfterCapBoundsValidHeader(t *testing.T) {
	var calls atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{"Retry-After": []string{"1"}}, Body: io.NopCloser(strings.NewReader("busy")), Request: request}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: request}, nil
	})}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	response, err := DoWithRetryAfterCap(ctx, client, mustRequest(t, http.MethodGet), 1, 0, true, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("DoWithRetryAfterCap() error = %v", err)
	}
	_ = response.Body.Close()
	if calls.Load() != 2 {
		t.Fatalf("DoWithRetryAfterCap() calls = %d, want 2", calls.Load())
	}
}

func TestDoWithRetryAfterCapUsesBaseDelayForMalformedHeader(t *testing.T) {
	var calls atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{"Retry-After": []string{"tomorrow-ish"}}, Body: io.NopCloser(strings.NewReader("busy")), Request: request}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: request}, nil
	})}
	response, err := DoWithRetryAfterCap(context.Background(), client, mustRequest(t, http.MethodGet), 1, 0, true, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("DoWithRetryAfterCap() error = %v", err)
	}
	_ = response.Body.Close()
	if calls.Load() != 2 {
		t.Fatalf("malformed Retry-After prevented retry: got %d calls, want 2", calls.Load())
	}
}

func TestDoRetriesNetworkErrorForIdempotentRequest(t *testing.T) {
	var calls atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			return nil, syscall.ECONNREFUSED
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: request}, nil
	})}
	response, err := Do(context.Background(), client, mustRequest(t, http.MethodGet), 1, 0, true)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	_ = response.Body.Close()
	if calls.Load() != 2 {
		t.Errorf("Do() calls = %d, want 2", calls.Load())
	}
}

func TestDoDoesNotRetryWrittenNonIdempotentPost(t *testing.T) {
	var calls atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls.Add(1)
		if trace := httptrace.ContextClientTrace(request.Context()); trace != nil {
			trace.WroteRequest(httptrace.WroteRequestInfo{})
		}
		return nil, syscall.ECONNRESET
	})}
	request, err := http.NewRequest(http.MethodPost, "https://example.test/resource", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = Do(context.Background(), client, request, 3, 0, false)
	if err == nil {
		t.Fatal("Do() error = nil, want connection reset")
	}
	if calls.Load() != 1 {
		t.Errorf("Do() calls = %d, want 1", calls.Load())
	}
}

func mustRequest(t *testing.T, method string) *http.Request {
	t.Helper()
	request, err := http.NewRequest(method, "https://example.test/resource", nil)
	if err != nil {
		t.Fatal(err)
	}
	return request
}
