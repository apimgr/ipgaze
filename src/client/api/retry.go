package api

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

const (
	defaultRetryAttempts = 3
	defaultRetryDelay    = time.Second
	maximumRetryDelay    = 30 * time.Second
)

// retryPolicy stores the number of retries after the first attempt and its
// exponential-backoff base delay.
type retryPolicy struct {
	attempts int
	delay    time.Duration
}

// HTTPStatusError preserves the response status and parsed Retry-After value
// for retry decisions without parsing the response body or error text.
type HTTPStatusError struct {
	Status     int
	RetryAfter time.Duration
}

func (e *HTTPStatusError) Error() string { return "HTTP request returned a retryable status" }

// SetRetryPolicy applies the cli.yml retry settings to this client.
func (c *APIClient) SetRetryPolicy(attempts int, delay time.Duration) {
	if attempts <= 0 {
		attempts = defaultRetryAttempts
	}
	if delay < 0 {
		delay = defaultRetryDelay
	}
	c.retry = retryPolicy{attempts: attempts, delay: delay}
}

func (c *APIClient) doWithRetry(ctx context.Context, request *http.Request, idempotent bool) (*http.Response, error) {
	policy := c.retry
	if policy.attempts <= 0 {
		policy = retryPolicy{attempts: defaultRetryAttempts, delay: defaultRetryDelay}
	}

	for attempt := 0; ; attempt++ {
		attemptRequest := request.Clone(ctx)
		if attempt > 0 && request.Body != nil {
			if request.GetBody == nil {
				return nil, errors.New("request body cannot be replayed safely")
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
		response, err := c.httpClient.Do(attemptRequest)
		if err != nil {
			operationRetryable := (idempotent && isIdempotentMethod(request.Method)) || request.Header.Get("Idempotency-Key") != ""
			if attempt >= policy.attempts || !retryableNetworkError(err) || (!operationRetryable && wroteRequest.Load()) || (request.Body != nil && request.GetBody == nil) {
				return nil, err
			}
			canRetry, waitErr := waitForRetry(ctx, retryDelay(policy.delay, attempt), 0, false)
			if waitErr != nil {
				return nil, waitErr
			}
			if !canRetry {
				return nil, err
			}
			continue
		}

		now := time.Now()
		retryAfterValue := strings.TrimSpace(response.Header.Get("Retry-After"))
		retryAfter, retryableStatus := retryAfterForStatus(response.StatusCode, retryAfterValue, now)
		hasRetryAfter := retryableStatus && validRetryAfter(retryAfterValue)
		statusErr := &HTTPStatusError{Status: response.StatusCode, RetryAfter: retryAfter}
		retryableStatus = retryableStatus && isRetryableHTTPStatus(statusErr)
		mayRetry := (idempotent && isIdempotentMethod(request.Method)) || request.Header.Get("Idempotency-Key") != ""
		if request.Body != nil && request.GetBody == nil {
			mayRetry = false
		}
		if !retryableStatus || !mayRetry || attempt >= policy.attempts {
			return response, nil
		}
		canRetry, waitErr := waitForRetry(ctx, retryDelay(policy.delay, attempt), retryAfter, hasRetryAfter)
		if waitErr != nil {
			return nil, errors.Join(waitErr, response.Body.Close())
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

func isRetryableHTTPStatus(err error) bool {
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

func closeRetryResponse(response *http.Response) error {
	_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	closeErr := response.Body.Close()
	return errors.Join(readErr, closeErr)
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
	if retryAt, err := http.ParseTime(value); err == nil && retryAt.After(now) {
		return retryAt.Sub(now), true
	}
	if _, err := http.ParseTime(value); err == nil {
		return 0, true
	}
	return 0, true
}

func validRetryAfter(value string) bool {
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds >= 0 {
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
		if wait >= maximumRetryDelay/2 {
			wait = maximumRetryDelay
			break
		}
		wait *= 2
	}
	if wait > maximumRetryDelay {
		wait = maximumRetryDelay
	}
	return wait/2 + time.Duration(rand.Int64N(int64(wait/2)+1))
}

func waitForRetry(ctx context.Context, wait time.Duration, retryAfter time.Duration, hasRetryAfter bool) (bool, error) {
	if hasRetryAfter {
		wait = retryAfter
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < wait {
		return false, nil
	}
	if wait <= 0 {
		return true, nil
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
