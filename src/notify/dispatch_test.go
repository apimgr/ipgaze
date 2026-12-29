package notify

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	commonversion "github.com/apimgr/ipgaze/src/common/version"
)

func TestParseTelegramURL(t *testing.T) {
	token, chatID := parseTelegramURL("https://api.telegram.org/bot123:ABC/sendMessage?chat_id=456")
	if token != "123:ABC" {
		t.Errorf("token = %q, want 123:ABC", token)
	}
	if chatID != "456" {
		t.Errorf("chatID = %q, want 456", chatID)
	}
}

func TestParseTelegramURL_Invalid(t *testing.T) {
	token, chatID := parseTelegramURL(":://bad-url")
	if token != "" || chatID != "" {
		t.Errorf("expected empty token/chatID for invalid URL, got %q/%q", token, chatID)
	}
}

func TestParsePushoverURL(t *testing.T) {
	token, user := parsePushoverURL("https://api.pushover.net/1/messages.json?token=T&user=U")
	if token != "T" {
		t.Errorf("token = %q, want T", token)
	}
	if user != "U" {
		t.Errorf("user = %q, want U", user)
	}
}

func TestParsePushoverURL_Invalid(t *testing.T) {
	token, user := parsePushoverURL(":://bad-url")
	if token != "" || user != "" {
		t.Errorf("expected empty token/user for invalid URL, got %q/%q", token, user)
	}
}

func TestParseGotifyURL(t *testing.T) {
	server, token := parseGotifyURL("https://gotify.example.com/?token=T")
	if server != "https://gotify.example.com" {
		t.Errorf("server = %q, want https://gotify.example.com", server)
	}
	if token != "T" {
		t.Errorf("token = %q, want T", token)
	}
}

func TestParseGotifyURL_Invalid(t *testing.T) {
	server, token := parseGotifyURL(":://bad-url")
	if server != ":://bad-url" || token != "" {
		t.Errorf("expected rawURL echoed back with empty token, got %q/%q", server, token)
	}
}

func TestBuildNotifier_AllTransports(t *testing.T) {
	sign := Signing{Secret: "s", WebhookID: "id", Event: "e", UserAgent: "ua"}
	cases := []struct {
		name string
		url  string
		want string
	}{
		{"telegram", "https://api.telegram.org/botT/sendMessage?chat_id=1", "telegram"},
		{"discord", "https://discord.example.com/hook", "discord"},
		{"slack", "https://slack.example.com/hook", "slack"},
		{"mattermost", "https://mattermost.example.com/hook", "mattermost"},
		{"pushover", "https://api.pushover.net/1/messages.json?token=T&user=U", "pushover"},
		{"gotify", "https://gotify.example.com/?token=T", "gotify"},
		{"generic", "https://generic.example.com/hook", "generic"},
	}
	for _, c := range cases {
		n := buildNotifier(c.name, c.url, sign)
		if n == nil {
			t.Errorf("buildNotifier(%q) = nil, want non-nil", c.name)
			continue
		}
		if n.Name() != c.want {
			t.Errorf("buildNotifier(%q).Name() = %q, want %q", c.name, n.Name(), c.want)
		}
	}
}

func TestBuildNotifier_Unknown(t *testing.T) {
	if n := buildNotifier("unknown-transport", "https://example.com", Signing{}); n != nil {
		t.Errorf("buildNotifier(unknown) = %v, want nil", n)
	}
}

func TestDispatch_SendsToConfiguredTargets(t *testing.T) {
	useLocalWebhookClient(t)
	var hits int32
	userAgents := make(chan string, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		userAgents <- r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	Dispatch(DispatchTargets{
		Discord: WebhookTarget{URL: srv.URL, Secret: "sec"},
		Slack:   WebhookTarget{URL: srv.URL, Secret: "sec"},
	}, Event{
		Name: "test.event", Subject: "S", Body: "B", Level: LevelInfo,
		Role: "general", ProjectName: "ipgaze", ProjectVersion: "1.0.0",
		AppURL: "https://example.com",
	})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadInt32(&hits) >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := atomic.LoadInt32(&hits); got < 2 {
		t.Errorf("hits = %d, want >= 2", got)
	}
	for index := 0; index < 2; index++ {
		select {
		case userAgent := <-userAgents:
			if userAgent != commonversion.ServerUserAgent() {
				t.Errorf("webhook User-Agent = %q, want %q", userAgent, commonversion.ServerUserAgent())
			}
		case <-time.After(time.Second):
			t.Fatalf("received %d webhook User-Agent values, want 2", index)
		}
	}
}

func TestDispatchUsesRegisteredCustomTransportAdapter(t *testing.T) {
	useLocalWebhookClient(t)
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.Header.Get("X-Webhook-Event") != "custom.event" {
			t.Errorf("custom webhook event header = %q, want custom.event", r.Header.Get("X-Webhook-Event"))
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	RegisterWebhookAdapter("custom_test_transport", func(rawURL string, signing Signing) Notifier {
		return &GenericWebhookNotifier{URL: rawURL, Signing: signing}
	})

	Dispatch(DispatchTargets{Custom: map[string]WebhookTarget{
		"custom_test_transport": {URL: srv.URL, Secret: "custom-signing-key"},
	}}, Event{Name: "custom.event", Subject: "S", Body: "B", Level: LevelInfo})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadInt32(&hits) > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("registered custom transport adapter was not dispatched")
}

func TestDispatch_SkipsEmptyTargets(t *testing.T) {
	// No targets configured; Dispatch must return immediately without
	// spawning any goroutines or panicking.
	Dispatch(DispatchTargets{}, Event{Name: "test.event"})
}

func TestDispatchWithRetry_SucceedsOnFirstAttempt(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := &GenericWebhookNotifier{URL: srv.URL}
	done := make(chan struct{})
	go func() {
		dispatchWithRetry("generic", n, Message{Title: "T", Body: "B"})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("dispatchWithRetry did not return promptly on success")
	}
}

func TestLogWebhookFailure_RateLimited(t *testing.T) {
	// First call logs, second call within the rate-limit window is a no-op;
	// this just exercises both branches without asserting on log output.
	logWebhookFailure("test-transport-ratelimit", errTest("boom"))
	logWebhookFailure("test-transport-ratelimit", errTest("boom again"))
}

func TestRetryableWebhookError(t *testing.T) {
	cases := []struct {
		status int
		want   bool
	}{
		{http.StatusMovedPermanently, false},
		{http.StatusBadRequest, false},
		{http.StatusRequestTimeout, true},
		{http.StatusTooManyRequests, true},
		{http.StatusInternalServerError, true},
	}
	for _, tc := range cases {
		err := &WebhookHTTPError{StatusCode: tc.status}
		if got := retryableWebhookError(err); got != tc.want {
			t.Errorf("retryableWebhookError(HTTP %d) = %t, want %t", tc.status, got, tc.want)
		}
	}
	if !retryableWebhookError(&webhookTransportError{err: context.DeadlineExceeded, retryable: true}) {
		t.Error("pre-write network timeout should be retryable")
	}
	if retryableWebhookError(&webhookTransportError{err: context.DeadlineExceeded, requestWritten: true, retryable: true}) {
		t.Error("post-write timeout must not be retried")
	}
	if !isTransientWebhookTransportError(&net.DNSError{Err: "lookup failed", IsTimeout: true}) {
		t.Error("DNS timeout should be recognized as a transient transport error")
	}
	if isTransientWebhookTransportError(errors.New("invalid webhook URL")) {
		t.Error("configuration error must not be recognized as a transient transport error")
	}
}

func TestDispatchWithRetryDoesNotRetryPermanentHTTPError(t *testing.T) {
	n := &failingNotifier{err: &WebhookHTTPError{StatusCode: http.StatusForbidden}}
	done := make(chan struct{})
	go func() {
		dispatchWithRetry("security.generic", n, Message{})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("permanent HTTP error was retried")
	}
	if n.calls != 1 {
		t.Errorf("send calls = %d, want 1", n.calls)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, time.January, 15, 10, 0, 0, 0, time.UTC)
	if got := parseRetryAfter("90", now); got != 90*time.Second {
		t.Errorf("delta Retry-After = %s, want 1m30s", got)
	}
	if got := parseRetryAfter(now.Add(2*time.Minute).Format(http.TimeFormat), now); got != 2*time.Minute {
		t.Errorf("date Retry-After = %s, want 2m", got)
	}
	if got := parseRetryAfter("invalid", now); got != 0 {
		t.Errorf("invalid Retry-After = %s, want 0", got)
	}
	if got := parseRetryAfter("9223372036854775807", now); got != time.Duration(1<<63-1) {
		t.Errorf("oversized Retry-After = %s, want maximum duration", got)
	}
}

type errTest string

func (e errTest) Error() string { return string(e) }

type failingNotifier struct {
	err   error
	calls int
}

func (n *failingNotifier) Name() string { return "failing" }

func (n *failingNotifier) Send(context.Context, Message) error {
	n.calls++
	return n.err
}
