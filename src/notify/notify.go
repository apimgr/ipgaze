// Package notify provides webhook notification adapters for various services.
// Supports: telegram, discord, slack, mattermost, pushover, gotify, generic HTTP webhook.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/tor"
)

// signParams carries the outbound webhook signing data for one request, per
// AI.md PART 12 → "Outbound webhook signing". Passed as an optional trailing
// arg to postJSON so unsigned call sites (tests, and any future internal
// use) keep working unchanged.
type signParams struct {
	secret    string
	event     string
	webhookID string
	userAgent string
	requestID string
}

type webhookIPResolver func(context.Context, string) ([]netip.Addr, error)
type webhookHTTPClientFactory func(context.Context, string) (*http.Client, error)

var webhookClientFactoryState = struct {
	sync.RWMutex
	factory webhookHTTPClientFactory
}{factory: newSecureWebhookHTTPClient}

// applySigningHeaders sets the X-Webhook-* headers (and User-Agent) on req.
// The signature always covers the exact bytes about to be sent; a request
// with an empty secret still gets a signature (HMAC with an empty key),
// since every real configured webhook has a non-empty auto-generated secret
// — only ad-hoc/test construction leaves it empty.
func applySigningHeaders(req *http.Request, sp signParams, body []byte) {
	mac := hmac.New(sha256.New, []byte(sp.secret))
	mac.Write(body)
	req.Header.Set("X-Webhook-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	req.Header.Set("X-Webhook-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
	if sp.webhookID != "" {
		req.Header.Set("X-Webhook-ID", sp.webhookID)
	}
	if sp.event != "" {
		req.Header.Set("X-Webhook-Event", sp.event)
	}
	if sp.userAgent != "" {
		req.Header.Set("User-Agent", sp.userAgent)
	}
	if sp.requestID != "" {
		req.Header.Set("X-Request-ID", sp.requestID)
	}
}

// Level represents the notification severity level.
type Level string

const (
	LevelInfo    Level = "info"
	LevelWarning Level = "warning"
	LevelError   Level = "error"
	LevelSuccess Level = "success"
)

// Message is a notification to send.
type Message struct {
	Title string
	Body  string
	Level Level
	URL   string

	// The fields below are additive and only consumed by
	// GenericWebhookNotifier, which sends the literal generic webhook body
	// shape from AI.md PART 12 (role/event/subject/body/severity/timestamp/
	// project_name/project_version/app_url/tracking_id). Other notifiers
	// ignore them.
	Role           string
	Event          string
	Timestamp      time.Time
	ProjectName    string
	ProjectVersion string
	AppURL         string
	TrackingID     string
}

// WebhookHTTPError preserves the response status and Retry-After value so the
// dispatcher can distinguish permanent failures from retryable responses.
type WebhookHTTPError struct {
	StatusCode int
	RetryAfter string
}

func (e *WebhookHTTPError) Error() string {
	return fmt.Sprintf("HTTP %d", e.StatusCode)
}

// Notifier sends a notification message.
type Notifier interface {
	Send(ctx context.Context, msg Message) error
	Name() string
}

// Manager holds multiple notifiers and fans out messages.
type NotifyManager struct {
	notifiers []Notifier
}

// NewNotifyManager creates a new notification manager.
func NewNotifyManager() *NotifyManager {
	return &NotifyManager{}
}

// Register adds a notifier to the manager.
func (m *NotifyManager) Register(n Notifier) {
	m.notifiers = append(m.notifiers, n)
}

// Send fans out msg to all registered notifiers.
// Errors from individual notifiers are collected and returned as a combined error.
func (m *NotifyManager) Send(ctx context.Context, msg Message) error {
	var errs []string
	for _, n := range m.notifiers {
		if err := n.Send(ctx, msg); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", n.Name(), err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("notify errors: %s", strings.Join(errs, "; "))
	}
	return nil
}

// postJSON sends a JSON payload to a URL via HTTP POST. An optional sign
// param signs the request per AI.md PART 12 (X-Webhook-Signature/Timestamp/
// ID/Event headers); omitting it leaves the request unsigned, which existing
// call sites rely on.
func postJSON(ctx context.Context, url string, payload interface{}, sign ...signParams) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	return postBytes(ctx, url, b, "application/json", sign...)
}

// postBytes POSTs a raw body to url, optionally signed. Shared by postJSON
// and any future non-JSON transport.
func postBytes(ctx context.Context, url string, b []byte, contentType string, sign ...signParams) error {
	return postBytesWithHeaders(ctx, url, b, contentType, nil, sign...)
}

func postBytesWithHeaders(ctx context.Context, rawURL string, body []byte, contentType string, headers map[string]string, sign ...signParams) error {
	webhookClientFactoryState.RLock()
	factory := webhookClientFactoryState.factory
	webhookClientFactoryState.RUnlock()
	client, err := factory(ctx, rawURL)
	if err != nil {
		return &webhookTransportError{
			err:       errors.New("prepare outbound webhook: failed"),
			retryable: isTransientWebhookTransportError(err),
		}
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return errors.New("new request: invalid webhook URL")
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	if len(sign) > 0 {
		applySigningHeaders(req, sign[0], body)
	}
	req.Header.Set("User-Agent", commonversion.ServerUserAgent())
	var requestMayHaveReachedPeer atomic.Bool
	trace := &httptrace.ClientTrace{WroteHeaders: func() {
		requestMayHaveReachedPeer.Store(true)
	}}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	resp, err := client.Do(req)
	if err != nil {
		return &webhookTransportError{
			err:            errors.New("do request: outbound connection failed"),
			requestWritten: requestMayHaveReachedPeer.Load(),
			retryable:      isTransientWebhookTransportError(err),
		}
	}
	defer func() { _ = resp.Body.Close() }()
	// Drain the body so the connection can be reused; a drain error is not actionable here.
	//nolint:errcheck
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return &WebhookHTTPError{StatusCode: resp.StatusCode, RetryAfter: resp.Header.Get("Retry-After")}
	}
	return nil
}

func newSecureWebhookHTTPClient(ctx context.Context, rawURL string) (*http.Client, error) {
	shared := tor.NewHTTPClient(10 * time.Second)
	base, ok := shared.Transport.(*http.Transport)
	if !ok {
		base, _ = http.DefaultTransport.(*http.Transport)
	}
	return newSecureWebhookHTTPClientWithDeps(ctx, rawURL, resolveWebhookIPs, base)
}

func newSecureWebhookHTTPClientWithDeps(ctx context.Context, rawURL string, lookup webhookIPResolver, base *http.Transport) (*http.Client, error) {
	u, ips, err := resolveWebhookTarget(ctx, rawURL, lookup)
	if err != nil {
		return nil, err
	}
	if base == nil {
		base, _ = http.DefaultTransport.(*http.Transport)
	}
	transport := base.Clone()
	transport.Proxy = nil
	dial := transport.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	host := normalizeWebhookHost(u.Hostname())
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		dialHost, dialPort, err := net.SplitHostPort(address)
		if err != nil || normalizeWebhookHost(dialHost) != host || dialPort != port {
			return nil, errors.New("webhook dial target was not validated")
		}
		var lastErr error
		for _, ip := range ips {
			conn, err := dial(ctx, network, net.JoinHostPort(ip.String(), dialPort))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			return nil, errors.New("webhook destination has no validated address")
		}
		return nil, lastErr
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func resolveWebhookIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func resolveWebhookTarget(ctx context.Context, rawURL string, lookup webhookIPResolver) (*url.URL, []netip.Addr, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u == nil || !u.IsAbs() || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return nil, nil, errors.New("invalid HTTPS webhook URL")
	}
	host := normalizeWebhookHost(u.Hostname())
	if blockedWebhookHostname(host) {
		return nil, nil, errors.New("webhook destination is prohibited")
	}
	if port := u.Port(); port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return nil, nil, errors.New("invalid HTTPS webhook port")
		}
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		if lookup == nil {
			return nil, nil, errors.New("webhook DNS resolver is unavailable")
		}
		ips, err = lookup(ctx, host)
		if err != nil {
			return nil, nil, fmt.Errorf("webhook destination lookup failed: %w", err)
		}
		if len(ips) == 0 {
			return nil, nil, errors.New("webhook destination lookup failed")
		}
	}
	for _, ip := range ips {
		if blockedWebhookIP(ip) {
			return nil, nil, errors.New("webhook destination resolves to a prohibited address")
		}
	}
	return u, ips, nil
}

func normalizeWebhookHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

func blockedWebhookHostname(host string) bool {
	return host == "localhost" || host == "metadata" || host == "metadata.google" ||
		host == "instance-data.ec2.internal" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal")
}

var blockedWebhookPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
}

func blockedWebhookIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return true
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return true
	}
	for _, prefix := range blockedWebhookPrefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// Signing carries optional outbound-webhook signing data (AI.md PART 12).
// The zero value means the request is sent unsigned — used by direct/test
// construction that predates the signing feature; config-driven dispatch
// always sets it.
type Signing struct {
	Secret    string
	WebhookID string
	Event     string
	UserAgent string
	RequestID string
}

// params converts s to the variadic sign argument postJSON expects: no
// elements when s is the zero value, one element otherwise.
func (s Signing) params() []signParams {
	if s == (Signing{}) {
		return nil
	}
	return []signParams{{secret: s.Secret, event: s.Event, webhookID: s.WebhookID, userAgent: s.UserAgent, requestID: s.RequestID}}
}

// TelegramNotifier sends messages via the Telegram Bot API.
type TelegramNotifier struct {
	// APIURL is the configured Bot API URL, including its chat_id query.
	APIURL  string
	Token   string
	ChatID  string
	Signing Signing
}

// Name returns the notifier name.
func (t *TelegramNotifier) Name() string { return "telegram" }

// Send sends a message via Telegram.
func (t *TelegramNotifier) Send(ctx context.Context, msg Message) error {
	text := telegramMessageText(msg)
	apiURL := t.APIURL
	if apiURL == "" {
		apiURL = fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage?chat_id=%s", t.Token, url.QueryEscape(t.ChatID))
	}
	separator := "?"
	if strings.Contains(apiURL, "?") {
		separator = "&"
	}
	return postBytes(ctx, apiURL+separator+"text="+url.QueryEscape(text), nil, "", t.Signing.params()...)
}

func telegramMessageText(msg Message) string {
	text := fmt.Sprintf("*%s*\n%s", msg.Title, msg.Body)
	if msg.URL != "" {
		text += "\n" + msg.URL
	}
	return text
}

// DiscordNotifier sends messages via Discord webhooks.
type DiscordNotifier struct {
	WebhookURL string
	Signing    Signing
}

// Name returns the notifier name.
func (d *DiscordNotifier) Name() string { return "discord" }

// Send sends a message via Discord webhook.
func (d *DiscordNotifier) Send(ctx context.Context, msg Message) error {
	color := 0x3498db
	switch msg.Level {
	case LevelError:
		color = 0xe74c3c
	case LevelWarning:
		color = 0xf39c12
	case LevelSuccess:
		color = 0x2ecc71
	}
	payload := map[string]interface{}{
		"embeds": []map[string]interface{}{
			{
				"title":       msg.Title,
				"description": msg.Body,
				"color":       color,
				"url":         msg.URL,
			},
		},
	}
	return postJSON(ctx, d.WebhookURL, payload, d.Signing.params()...)
}

// SlackNotifier sends messages via Slack incoming webhooks.
type SlackNotifier struct {
	WebhookURL string
	Signing    Signing
}

// Name returns the notifier name.
func (s *SlackNotifier) Name() string { return "slack" }

// Send sends a message via Slack webhook.
func (s *SlackNotifier) Send(ctx context.Context, msg Message) error {
	text := fmt.Sprintf("*%s*\n%s", msg.Title, msg.Body)
	if msg.URL != "" {
		text += "\n" + msg.URL
	}
	payload := map[string]interface{}{
		"text": text,
	}
	return postJSON(ctx, s.WebhookURL, payload, s.Signing.params()...)
}

// MattermostNotifier sends messages via Mattermost incoming webhooks.
type MattermostNotifier struct {
	WebhookURL string
	Channel    string
	Signing    Signing
}

// Name returns the notifier name.
func (m *MattermostNotifier) Name() string { return "mattermost" }

// Send sends a message via Mattermost webhook.
func (m *MattermostNotifier) Send(ctx context.Context, msg Message) error {
	text := fmt.Sprintf("**%s**\n%s", msg.Title, msg.Body)
	if msg.URL != "" {
		text += "\n" + msg.URL
	}
	payload := map[string]interface{}{
		"text":    text,
		"channel": m.Channel,
	}
	return postJSON(ctx, m.WebhookURL, payload, m.Signing.params()...)
}

// PushoverNotifier sends messages via the Pushover API.
type PushoverNotifier struct {
	Token   string
	UserKey string
	Signing Signing
}

// Name returns the notifier name.
func (p *PushoverNotifier) Name() string { return "pushover" }

// Send sends a message via Pushover.
func (p *PushoverNotifier) Send(ctx context.Context, msg Message) error {
	form := pushoverForm(p.Token, p.UserKey, msg)
	return postBytes(ctx, "https://api.pushover.net/1/messages.json", []byte(form.Encode()), "application/x-www-form-urlencoded", p.Signing.params()...)
}

func pushoverForm(token, user string, msg Message) url.Values {
	priority := 0
	if msg.Level == LevelError {
		priority = 1
	}
	form := url.Values{
		"token":    {token},
		"user":     {user},
		"title":    {msg.Title},
		"message":  {msg.Body},
		"priority": {strconv.Itoa(priority)},
	}
	if msg.URL != "" {
		form.Set("url", msg.URL)
	}
	return form
}

// GotifyNotifier sends messages via a Gotify server.
type GotifyNotifier struct {
	ServerURL string
	Token     string
	Signing   Signing
}

// Name returns the notifier name.
func (g *GotifyNotifier) Name() string { return "gotify" }

// Send sends a message via Gotify.
func (g *GotifyNotifier) Send(ctx context.Context, msg Message) error {
	priority := gotifyPriority(msg.Level)
	payload := map[string]interface{}{
		"title":    msg.Title,
		"message":  msg.Body,
		"priority": priority,
	}
	url := strings.TrimRight(g.ServerURL, "/") + "/message?token=" + g.Token
	return postJSON(ctx, url, payload, g.Signing.params()...)
}

func gotifyPriority(level Level) int {
	switch level {
	case LevelWarning:
		return 5
	case LevelError:
		return 8
	default:
		return 2
	}
}

// GenericWebhookNotifier sends messages to a generic HTTP webhook.
type GenericWebhookNotifier struct {
	URL     string
	Headers map[string]string
	Signing Signing
}

// Name returns the notifier name.
func (g *GenericWebhookNotifier) Name() string { return "generic" }

// Send sends a message to the generic webhook endpoint. The body shape is
// the generic webhook payload from AI.md PART 12:
// {role,event,subject,body,severity,timestamp,project_name,project_version,
// app_url,tracking_id?}.
func (g *GenericWebhookNotifier) Send(ctx context.Context, msg Message) error {
	timestamp := msg.Timestamp
	if timestamp.IsZero() {
		timestamp = time.Now()
	}
	payload := map[string]interface{}{
		"role":            msg.Role,
		"event":           msg.Event,
		"subject":         msg.Title,
		"body":            msg.Body,
		"severity":        string(msg.Level),
		"timestamp":       timestamp.UTC().Format(time.RFC3339),
		"project_name":    msg.ProjectName,
		"project_version": msg.ProjectVersion,
		"app_url":         msg.AppURL,
	}
	if msg.TrackingID != "" {
		payload["tracking_id"] = msg.TrackingID
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	return postBytesWithHeaders(ctx, g.URL, b, "application/json", g.Headers, g.Signing.params()...)
}
