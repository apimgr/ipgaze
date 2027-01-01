package sourcehealth

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"
)

var sourceStates = struct {
	sync.RWMutex
	states map[string]string
	warned map[string]string
}{states: make(map[string]string), warned: make(map[string]string)}

// MarkGone records a permanent source failure and emits at most one warning
// per source per UTC day. A fail-open source may pass "degraded" as its state.
func MarkGone(id, rawURL string, status int, healthState string) bool {
	if id == "" || (status != 404 && status != 410) {
		return false
	}
	if healthState != "degraded" {
		healthState = "error"
	}
	markGoneAt(id, rawURL, status, healthState, time.Now().UTC())
	return true
}

// MarkConfigurationFailure records a permanent source configuration failure.
func MarkConfigurationFailure(id, rawURL string, status int) bool {
	if id == "" || (status != 401 && status != 403 && status != 405) {
		return false
	}
	markPermanentFailure(id, id, "Data source %s configuration failure: HTTP %d for %s", rawURL, status)
	return true
}

func markPermanentFailure(id, warningKey, format, rawURL string, status int) {
	today := time.Now().UTC().Format(time.DateOnly)
	sourceStates.Lock()
	sourceStates.states[id] = "error"
	shouldWarn := sourceStates.warned[warningKey] != today
	if shouldWarn {
		sourceStates.warned[warningKey] = today
	}
	sourceStates.Unlock()
	if shouldWarn {
		slog.Warn(fmt.Sprintf(format, id, status, RedactURL(rawURL)))
	}
}

func markGoneAt(id, rawURL string, status int, healthState string, now time.Time) {
	today := now.UTC().Format(time.DateOnly)
	sourceStates.Lock()
	sourceStates.states[id] = healthState
	shouldWarn := sourceStates.warned[id] != today
	if shouldWarn {
		sourceStates.warned[id] = today
	}
	sourceStates.Unlock()
	if shouldWarn {
		slog.Warn(fmt.Sprintf("Data source %s is gone: HTTP %d for %s", id, status, RedactURL(rawURL)))
	}
}

// Status returns the recorded health state for id, if one exists.
func Status(id string) (string, bool) {
	sourceStates.RLock()
	defer sourceStates.RUnlock()
	status, ok := sourceStates.states[id]
	return status, ok
}

// MarkDegraded records a recoverable source failure without logging a
// permanent-gone warning. A later successful fetch clears this state.
func MarkDegraded(id string) {
	if id == "" {
		return
	}
	sourceStates.Lock()
	sourceStates.states[id] = "degraded"
	sourceStates.Unlock()
}

// WarnOutdated emits at most one freshness warning per source per UTC day.
func WarnOutdated(id string) {
	if id == "" {
		return
	}
	today := time.Now().UTC().Format(time.DateOnly)
	sourceStates.Lock()
	shouldWarn := sourceStates.warned["outdated:"+id] != today
	if shouldWarn {
		sourceStates.warned["outdated:"+id] = today
	}
	sourceStates.Unlock()
	if shouldWarn {
		slog.Warn("GeoIP database outdated", "source", id)
	}
}

// Clear removes a previous permanent failure after a successful source fetch.
func Clear(id string) {
	sourceStates.Lock()
	delete(sourceStates.states, id)
	sourceStates.Unlock()
}

// RedactURL masks credentials in a source URL before it is included in logs.
func RedactURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "[invalid URL]"
	}
	if parsed.User != nil {
		parsed.User = url.User("xxxxx")
	}
	query := parsed.Query()
	for name := range query {
		switch strings.ToLower(name) {
		case "token", "session", "code", "key", "password", "secret", "auth", "pwd", "api_key", "apikey", "access_token", "refresh_token":
			query.Set(name, "xxxxx")
		}
	}
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

// RedactError removes the request URL from transport errors before logging.
func RedactError(err error) error {
	if err == nil {
		return nil
	}
	var requestErr *url.Error
	if errors.As(err, &requestErr) {
		return fmt.Errorf("%s %s: request failed", requestErr.Op, RedactURL(requestErr.URL))
	}
	return err
}
