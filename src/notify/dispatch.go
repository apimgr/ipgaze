// Package notify — dispatch.go wires configured contact-role webhooks
// (AI.md PART 12) into concrete Notifier instances and sends events to them
// with HMAC signing and retry/backoff.
package notify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/google/uuid"
)

// WebhookTarget is one configured outbound webhook: its destination URL (in
// the transport-specific format from AI.md PART 12's schema table) and the
// HMAC-SHA256 secret auto-generated for it when the URL was first saved.
// webhookTransportError records whether a failed POST may have reached its peer.
type webhookTransportError struct {
	err            error
	requestWritten bool
	retryable      bool
}

func (e *webhookTransportError) Error() string {
	if e == nil || e.err == nil {
		return "webhook transport failed"
	}
	return e.err.Error()
}

func (e *webhookTransportError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

type WebhookTarget struct {
	URL    string
	Secret string
}

// DispatchTargets holds the resolved webhook targets for one contact role.
// Callers build this from config.ResolveContactRole's ResolvedContact.
type DispatchTargets struct {
	Telegram   WebhookTarget
	Discord    WebhookTarget
	Slack      WebhookTarget
	Mattermost WebhookTarget
	Pushover   WebhookTarget
	Gotify     WebhookTarget
	Generic    WebhookTarget
	Custom     map[string]WebhookTarget
}

// WebhookAdapter builds a notifier for an additional configured transport.
type WebhookAdapter func(rawURL string, signing Signing) Notifier

var webhookAdapters = struct {
	sync.RWMutex
	items map[string]WebhookAdapter
}{items: make(map[string]WebhookAdapter)}

// RegisterWebhookAdapter registers an adapter for a custom transport name.
// Names are matched case-insensitively; built-in transport names remain fixed.
func RegisterWebhookAdapter(name string, adapter WebhookAdapter) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || adapter == nil {
		return
	}
	webhookAdapters.Lock()
	webhookAdapters.items[name] = adapter
	webhookAdapters.Unlock()
}

// backoffSchedule is the retry delay sequence for a failed webhook send, per
// AI.md PART 12 → "Failure handling": 1m, 5m, 15m, 1h, 6h, 24h, then drop.
var backoffSchedule = []time.Duration{
	time.Minute, 5 * time.Minute, 15 * time.Minute,
	time.Hour, 6 * time.Hour, 24 * time.Hour,
}

var failureLog = struct {
	mu   sync.Mutex
	last map[string]time.Time
}{last: make(map[string]time.Time)}

// logWebhookFailure logs a notify.webhook_failed line, rate-limited to once
// per minute per role and transport so a permanently-broken receiver can't
// flood the logs (AI.md PART 12).
func logWebhookFailure(name string, err error) {
	failureLog.mu.Lock()
	defer failureLog.mu.Unlock()
	if t, ok := failureLog.last[name]; ok && time.Since(t) < time.Minute {
		return
	}
	failureLog.last[name] = time.Now()
	log.Printf("notify.webhook_failed: %s: %v", name, err)
}

// buildNotifier constructs the Notifier for a named transport from its
// configured URL, wiring in the signing secret, webhook ID, and event name.
// Returns nil for an unknown/unsupported transport name.
func buildNotifier(name, rawURL string, sign Signing) Notifier {
	switch name {
	case "telegram":
		token, chatID := parseTelegramURL(rawURL)
		return &TelegramNotifier{APIURL: rawURL, Token: token, ChatID: chatID, Signing: sign}
	case "discord":
		return &DiscordNotifier{WebhookURL: rawURL, Signing: sign}
	case "slack":
		return &SlackNotifier{WebhookURL: rawURL, Signing: sign}
	case "mattermost":
		return &MattermostNotifier{WebhookURL: rawURL, Signing: sign}
	case "pushover":
		token, user := parsePushoverURL(rawURL)
		return &PushoverNotifier{Token: token, UserKey: user, Signing: sign}
	case "gotify":
		server, token := parseGotifyURL(rawURL)
		return &GotifyNotifier{ServerURL: server, Token: token, Signing: sign}
	case "generic":
		return &GenericWebhookNotifier{URL: rawURL, Signing: sign}
	default:
		webhookAdapters.RLock()
		adapter := webhookAdapters.items[strings.ToLower(strings.TrimSpace(name))]
		webhookAdapters.RUnlock()
		if adapter == nil {
			return nil
		}
		return adapter(rawURL, sign)
	}
}

// parseTelegramURL splits a configured Telegram Bot API URL
// (https://api.telegram.org/bot{TOKEN}/sendMessage?chat_id={CHAT}) into its
// token and chat_id parts. Returns empty strings if rawURL doesn't parse.
func parseTelegramURL(rawURL string) (token, chatID string) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", ""
	}
	chatID = u.Query().Get("chat_id")
	// Path looks like /bot<TOKEN>/sendMessage.
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) > 0 && strings.HasPrefix(parts[0], "bot") {
		token = strings.TrimPrefix(parts[0], "bot")
	}
	return token, chatID
}

// parsePushoverURL extracts the user and token query params from a
// configured Pushover API URL (AI.md PART 12: "Pushover API URL with
// user/token").
func parsePushoverURL(rawURL string) (token, user string) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", ""
	}
	q := u.Query()
	return q.Get("token"), q.Get("user")
}

// parseGotifyURL splits a configured Gotify URL (base server URL with a
// `token` query param) into the server base and the token, per AI.md PART 12
// ("Gotify URL" → `POST {url}/message?token={token}`).
func parseGotifyURL(rawURL string) (server, token string) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL, ""
	}
	token = u.Query().Get("token")
	u.RawQuery = ""
	return strings.TrimRight(u.String(), "/"), token
}

// Event describes one notification to dispatch to a contact role's
// configured webhooks.
type Event struct {
	// Name is the event type, e.g. "contact.general_submitted".
	Name    string
	Subject string
	Body    string
	Level   Level
	URL     string
	// Role is the contact role this event was dispatched for (admin,
	// security, abuse, general), used by GenericWebhookNotifier's payload.
	Role           string
	ProjectName    string
	ProjectVersion string
	AppURL         string
	TrackingID     string
	RequestID      string
}

// Dispatch sends ev to every configured target in targets. Each target is
// attempted once synchronously by the caller's goroutine; a failed send is
// retried in the background on backoffSchedule, reusing the same
// X-Webhook-ID across retries so the receiver can dedupe (AI.md PART 12).
// Retries are in-process only (not persisted) — they do not survive a
// server restart, which is an accepted limitation until a durable queue
// exists.
func Dispatch(targets DispatchTargets, ev Event) {
	send := func(name string, t WebhookTarget) {
		if t.URL == "" {
			return
		}
		webhookID, err := uuid.NewV7()
		webhookIDStr := webhookID.String()
		if err != nil {
			webhookIDStr = uuid.NewString()
		}
		sign := Signing{Secret: t.Secret, WebhookID: webhookIDStr, Event: ev.Name, UserAgent: commonversion.ServerUserAgent(), RequestID: ev.RequestID}
		n := buildNotifier(name, t.URL, sign)
		if n == nil {
			return
		}
		msg := Message{
			Title: ev.Subject, Body: ev.Body, Level: ev.Level, URL: ev.URL,
			Role: ev.Role, Event: ev.Name, Timestamp: time.Now(),
			ProjectName: ev.ProjectName, ProjectVersion: ev.ProjectVersion,
			AppURL: ev.AppURL, TrackingID: ev.TrackingID,
		}
		failureName := name
		if ev.Role != "" {
			failureName = ev.Role + "." + name
		}
		go dispatchWithRetry(failureName, n, msg)
	}
	send("telegram", targets.Telegram)
	send("discord", targets.Discord)
	send("slack", targets.Slack)
	send("mattermost", targets.Mattermost)
	send("pushover", targets.Pushover)
	send("gotify", targets.Gotify)
	send("generic", targets.Generic)
	for name, target := range targets.Custom {
		send(name, target)
	}
}

// dispatchWithRetry sends msg via n, retrying on backoffSchedule until it
// succeeds or the schedule is exhausted, at which point the failure is
// logged via logWebhookFailure.
func dispatchWithRetry(name string, n Notifier, msg Message) {
	ctx := context.Background()
	err := n.Send(ctx, msg)
	if err == nil {
		return
	}
	for _, delay := range backoffSchedule {
		if !retryableWebhookError(err) {
			logWebhookFailure(name, err)
			return
		}
		var responseErr *WebhookHTTPError
		if errors.As(err, &responseErr) {
			if retryAfter := parseRetryAfter(responseErr.RetryAfter, time.Now()); retryAfter > delay {
				delay = retryAfter
			}
		}
		time.Sleep(delay)
		if err = n.Send(ctx, msg); err == nil {
			return
		}
	}
	logWebhookFailure(name, fmt.Errorf("all retries exhausted: %w", err))
}

func retryableWebhookError(err error) bool {
	var responseErr *WebhookHTTPError
	if errors.As(err, &responseErr) {
		return responseErr.StatusCode == 408 || responseErr.StatusCode == 429 || responseErr.StatusCode >= 500
	}
	var transportErr *webhookTransportError
	if !errors.As(err, &transportErr) || transportErr.requestWritten {
		return false
	}
	return transportErr.retryable
}

func isTransientWebhookTransportError(err error) bool {
	cause := err
	var requestErr *url.Error
	if errors.As(cause, &requestErr) {
		cause = requestErr.Err
	}
	var networkErr net.Error
	return errors.As(cause, &networkErr) || errors.Is(cause, context.DeadlineExceeded) || errors.Is(cause, io.EOF) || errors.Is(cause, io.ErrUnexpectedEOF)
}

func parseRetryAfter(value string, now time.Time) time.Duration {
	if seconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil && seconds > 0 {
		const maxDuration = time.Duration(1<<63 - 1)
		if seconds > int64(maxDuration/time.Second) {
			return maxDuration
		}
		return time.Duration(seconds) * time.Second
	}
	if retryAt, err := http.ParseTime(value); err == nil && retryAt.After(now) {
		return retryAt.Sub(now)
	}
	return 0
}
