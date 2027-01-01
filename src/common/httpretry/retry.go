package httpretry

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const maxBackoff = 30 * time.Second

// HTTPStatusError carries an HTTP status and parsed Retry-After value into the
// retry policy without requiring error-string inspection.
type HTTPStatusError struct {
	Status     int
	RetryAfter time.Duration
}

func (e *HTTPStatusError) Error() string {
	return "HTTP request returned a retryable status"
}

// Do performs one request plus up to retries attempts using the shared
// idempotency, status, Retry-After, deadline, and backoff policy.
func Do(ctx context.Context, client *http.Client, request *http.Request, retries int, delay time.Duration, idempotent bool) (*http.Response, error) {
	return do(ctx, client, request, retries, delay, idempotent, 0)
}

// DoWithRetryAfterCap performs Do with a maximum wait for a valid Retry-After
// value. A non-positive cap preserves the shared uncapped behavior.
func DoWithRetryAfterCap(ctx context.Context, client *http.Client, request *http.Request, retries int, delay time.Duration, idempotent bool, maximumRetryAfter time.Duration) (*http.Response, error) {
	return do(ctx, client, request, retries, delay, idempotent, maximumRetryAfter)
}

func do(ctx context.Context, client *http.Client, request *http.Request, retries int, delay time.Duration, idempotent bool, maximumRetryAfter time.Duration) (*http.Response, error) {
	if client == nil {
		return nil, errors.New("http retry: nil client")
	}
	if request == nil {
		return nil, errors.New("http retry: nil request")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if retries < 0 {
		retries = 0
	}
	if delay < 0 {
		delay = time.Second
	}

	mayRetryStatus := idempotent || isIdempotentMethod(request.Method) || strings.TrimSpace(request.Header.Get("Idempotency-Key")) != ""
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attemptRequest := request.Clone(ctx)
		if attempt > 0 && request.Body != nil {
			if request.GetBody == nil {
				return nil, errors.New("http retry: request body cannot be replayed safely")
			}
			body, err := request.GetBody()
			if err != nil {
				return nil, err
			}
			attemptRequest.Body = body
		}
		var wroteRequest atomic.Bool
		trace := &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) { wroteRequest.Store(true) }}
		attemptRequest = attemptRequest.Clone(httptrace.WithClientTrace(ctx, trace))
		response, err := client.Do(attemptRequest)
		if err != nil {
			canRetryOperation := mayRetryStatus
			if attempt >= retries || !retryableNetworkError(err) || (!canRetryOperation && wroteRequest.Load()) || (request.Body != nil && request.GetBody == nil) {
				return nil, err
			}
			canRetry, waitErr := waitForRetry(ctx, retryDelay(delay, attempt))
			if waitErr != nil {
				return nil, waitErr
			}
			if !canRetry {
				return nil, err
			}
			continue
		}

		retryAfter, retryableStatus := retryAfterForStatus(response.StatusCode, response.Header.Get("Retry-After"), time.Now())
		statusErr := &HTTPStatusError{Status: response.StatusCode, RetryAfter: retryAfter}
		if !retryableStatus || !mayRetryStatus || attempt >= retries || (request.Body != nil && request.GetBody == nil) {
			return response, nil
		}
		if !isRetryableStatus(statusErr) {
			return response, nil
		}
		wait := retryDelay(delay, attempt)
		if hasValidRetryAfter(response.Header.Get("Retry-After")) {
			wait = retryAfter
			if maximumRetryAfter > 0 && wait > maximumRetryAfter {
				wait = maximumRetryAfter
			}
		}
		canRetry, waitErr := waitForRetry(ctx, wait)
		if waitErr != nil {
			return nil, errors.Join(waitErr, closeRetryResponse(response))
		}
		if !canRetry {
			return response, nil
		}
		if err := closeRetryResponse(response); err != nil {
			return nil, err
		}
	}
}

func isIdempotentMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete:
		return true
	default:
		return false
	}
}

func isRetryableStatus(err error) bool {
	var statusErr *HTTPStatusError
	if !errors.As(err, &statusErr) {
		return false
	}
	switch statusErr.Status {
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func retryableNetworkError(err error) bool {
	var networkErr net.Error
	if errors.As(err, &networkErr) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) {
		return true
	}
	var recordHeaderErr tls.RecordHeaderError
	if errors.As(err, &recordHeaderErr) {
		return true
	}
	var certificateErr *tls.CertificateVerificationError
	if errors.As(err, &certificateErr) {
		return true
	}
	var alertErr tls.AlertError
	return errors.As(err, &alertErr)
}

func retryAfterForStatus(status int, value string, now time.Time) (time.Duration, bool) {
	switch status {
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
	default:
		return 0, false
	}
	value = strings.TrimSpace(value)
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds >= 0 {
		if seconds > int64((time.Duration(1<<63-1))/time.Second) {
			return time.Duration(1<<63 - 1), true
		}
		return time.Duration(seconds) * time.Second, true
	}
	if retryAt, err := http.ParseTime(value); err == nil {
		if retryAt.After(now) {
			return retryAt.Sub(now), true
		}
		return 0, true
	}
	return 0, true
}

func hasValidRetryAfter(value string) bool {
	if seconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil && seconds >= 0 {
		return true
	}
	_, err := http.ParseTime(value)
	return err == nil
}

func retryDelay(base time.Duration, attempt int) time.Duration {
	if base <= 0 {
		return 0
	}
	wait := base
	for index := 0; index < attempt; index++ {
		if wait >= maxBackoff/2 {
			wait = maxBackoff
			break
		}
		wait *= 2
	}
	if wait > maxBackoff {
		wait = maxBackoff
	}
	return wait/2 + time.Duration(rand.Int64N(int64(wait/2)+1))
}

func waitForRetry(ctx context.Context, wait time.Duration) (bool, error) {
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < wait {
		return false, nil
	}
	if wait <= 0 {
		return true, ctx.Err()
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case <-timer.C:
		return true, nil
	}
}

func closeRetryResponse(response *http.Response) error {
	if response == nil || response.Body == nil {
		return nil
	}
	_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	return errors.Join(readErr, response.Body.Close())
}
