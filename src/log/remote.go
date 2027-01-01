package log

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/tor"
	"github.com/prometheus/client_golang/prometheus"
)

var remoteLogDropped = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "ipgaze_remote_log_dropped_events_total",
	Help: "Remote log events dropped because a sink queue was full.",
}, []string{"sink"})

const (
	lokiBatchSize       = 1000
	lokiFlushInterval   = time.Second
	remoteQueueCapacity = 10000
)

func init() {
	prometheus.MustRegister(remoteLogDropped)
}

type RemoteConfig struct {
	ConfigDir    string
	Program      string
	IncludeDebug bool
	RedactValues []string
	Loki         RemoteLokiConfig
	Syslog       RemoteSyslogConfig
}

type RemoteLokiConfig struct {
	Enabled      bool
	IncludeDebug bool
	PushURL      string
	TenantID     string
	AuthType     string
	BearerToken  string
	Username     string
	Password     string
	Service      string
	Environment  string
	// testTransport allows package tests to route synthetic URLs to local servers.
	testTransport http.RoundTripper
}

type RemoteSyslogConfig struct {
	Enabled        bool
	IncludeDebug   bool
	Address        string
	Transport      string
	AppName        string
	Facility       string
	VerifyPeer     bool
	CAFile         string
	ClientCertFile string
	ClientKeyFile  string
}

type LokiDeliveryStatus struct {
	Enabled         bool       `json:"enabled"`
	State           string     `json:"state"`
	QueueDepth      int        `json:"queue_depth"`
	LastSuccessAt   *time.Time `json:"last_success_at"`
	LastFailureCode *string    `json:"last_failure_code"`
}

type remoteLogEvent struct {
	time     time.Time
	category string
	level    string
	line     string
}

type remoteSink struct {
	name          string
	queue         chan remoteLogEvent
	stop          chan struct{}
	done          chan struct{}
	batchSize     int
	flushInterval time.Duration
	deliver       func(context.Context, []remoteLogEvent) error
	statusMu      sync.RWMutex
	state         string
	lastSuccess   *time.Time
	lastFailure   *string
	dropped       atomic.Uint64
	warningMu     sync.Mutex
	lastWarning   time.Time
	closeOnce     sync.Once
}

type remoteDelivery struct {
	loki               *remoteSink
	syslog             *remoteSink
	includeLokiDebug   bool
	includeSyslogDebug bool
}

func newRemoteDelivery(cfg RemoteConfig) *remoteDelivery {
	delivery := &remoteDelivery{includeLokiDebug: cfg.Loki.IncludeDebug, includeSyslogDebug: cfg.Syslog.IncludeDebug}
	redactions := append([]string(nil), cfg.RedactValues...)
	redactions = append(redactions, cfg.Loki.BearerToken, cfg.Loki.Username, cfg.Loki.Password)
	redactor := newRemoteRedactor(redactions)
	if cfg.Loki.Enabled {
		if sink, err := newLokiSink(cfg.Loki, redactor); err == nil {
			delivery.loki = sink
		} else {
			remoteWarning("loki", err)
		}
	}
	if cfg.Syslog.Enabled {
		if sink, err := newSyslogSink(cfg, redactor); err == nil {
			delivery.syslog = sink
		} else {
			remoteWarning("syslog", err)
		}
	}
	if delivery.loki == nil && delivery.syslog == nil {
		return nil
	}
	return delivery
}

func (d *remoteDelivery) publish(category, level, line string) {
	if d == nil || line == "" {
		return
	}
	event := remoteLogEvent{time: time.Now().UTC(), category: category, level: strings.ToLower(level), line: sanitizeLine(line)}
	if d.loki != nil && (category != "debug") {
		d.loki.enqueue(event)
	}
	if d.syslog != nil && (category != "debug") {
		d.syslog.enqueue(event)
	}
}

func (d *remoteDelivery) publishDebug(line string, enabled bool) {
	if d == nil || line == "" || !enabled && !d.includeLokiDebug && !d.includeSyslogDebug {
		return
	}
	event := remoteLogEvent{time: time.Now().UTC(), category: "debug", level: "debug", line: sanitizeLine(line)}
	if d.loki != nil && (enabled || d.includeLokiDebug) {
		d.loki.enqueue(event)
	}
	if d.syslog != nil && (enabled || d.includeSyslogDebug) {
		d.syslog.enqueue(event)
	}
}

func (d *remoteDelivery) close() {
	if d == nil {
		return
	}
	if d.loki != nil {
		d.loki.close()
	}
	if d.syslog != nil {
		d.syslog.close()
	}
}

func (d *remoteDelivery) lokiStatus() LokiDeliveryStatus {
	if d == nil || d.loki == nil {
		return LokiDeliveryStatus{State: "disabled"}
	}
	return d.loki.lokiStatus()
}

func newRemoteSink(name string, capacity, batchSize int, flush time.Duration, deliver func(context.Context, []remoteLogEvent) error) *remoteSink {
	if capacity < 1 {
		capacity = 1
	}
	if batchSize < 1 {
		batchSize = 1
	}
	if flush <= 0 {
		flush = time.Second
	}
	sink := &remoteSink{
		name: name, queue: make(chan remoteLogEvent, capacity), stop: make(chan struct{}), done: make(chan struct{}),
		batchSize: batchSize, flushInterval: flush, deliver: deliver, state: "idle",
	}
	go sink.run()
	return sink
}

func (s *remoteSink) enqueue(event remoteLogEvent) {
	select {
	case s.queue <- event:
	default:
		s.dropped.Add(1)
		remoteLogDropped.WithLabelValues(s.name).Inc()
		s.warnDropped()
	}
}

func (s *remoteSink) warnDropped() {
	s.warningMu.Lock()
	defer s.warningMu.Unlock()
	now := time.Now()
	if !s.lastWarning.IsZero() && now.Sub(s.lastWarning) < time.Minute {
		return
	}
	s.lastWarning = now
	fmt.Fprintf(os.Stderr, "WARN remote logging: %s queue full; newest events are being dropped\n", s.name)
}

func (s *remoteSink) run() {
	defer close(s.done)
	ticker := time.NewTicker(s.flushInterval)
	defer ticker.Stop()
	batch := make([]remoteLogEvent, 0, s.batchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		s.setSending()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		if err := s.deliverWithRetry(ctx, batch); err != nil {
			s.setFailure(remoteFailureCode(err))
		} else {
			s.setSuccess()
		}
		cancel()
		batch = batch[:0]
	}
	for {
		select {
		case event := <-s.queue:
			batch = append(batch, event)
			if len(batch) >= s.batchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-s.stop:
			for {
				select {
				case event := <-s.queue:
					batch = append(batch, event)
					if len(batch) >= s.batchSize {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

func (s *remoteSink) deliverWithRetry(ctx context.Context, events []remoteLogEvent) error {
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return lastErr
			}
			return err
		}
		if err := s.deliver(ctx, events); err == nil {
			return nil
		} else {
			lastErr = err
			if !isRetryableRemoteError(err) || attempt == 3 {
				break
			}
			wait := time.Second << attempt
			if wait > 30*time.Second {
				wait = 30 * time.Second
			}
			wait = wait/2 + time.Duration(rand.Int63n(int64(wait/2)+1))
			if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < wait {
				return lastErr
			}
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	return lastErr
}

func (s *remoteSink) setSuccess() {
	now := time.Now().UTC()
	s.statusMu.Lock()
	s.state = "idle"
	s.lastSuccess = &now
	s.lastFailure = nil
	s.statusMu.Unlock()
}

func (s *remoteSink) setFailure(code string) {
	s.statusMu.Lock()
	s.state = "error"
	s.lastFailure = &code
	s.statusMu.Unlock()
}

func (s *remoteSink) setSending() {
	s.statusMu.Lock()
	s.state = "sending"
	s.statusMu.Unlock()
}

func (s *remoteSink) lokiStatus() LokiDeliveryStatus {
	s.statusMu.RLock()
	defer s.statusMu.RUnlock()
	return LokiDeliveryStatus{
		Enabled: true, State: s.state, QueueDepth: len(s.queue),
		LastSuccessAt: cloneTimePointer(s.lastSuccess), LastFailureCode: cloneStringPointer(s.lastFailure),
	}
}

func (s *remoteSink) close() {
	s.closeOnce.Do(func() { close(s.stop) })
	<-s.done
}

func cloneTimePointer(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func cloneStringPointer(value *string) *string {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

type remoteHTTPError struct {
	status int
}

func (e remoteHTTPError) Error() string { return "remote HTTP status " + strconv.Itoa(e.status) }

func remoteFailureCode(err error) string {
	var status remoteHTTPError
	if errors.As(err, &status) {
		return "http_" + strconv.Itoa(status.status)
	}
	return "network"
}

func isRetryableRemoteError(err error) bool {
	var network remoteNetworkError
	return errors.As(err, &network) && !network.requestWritten
}

type remoteNetworkError struct {
	err            error
	requestWritten bool
}

func (e remoteNetworkError) Error() string { return e.err.Error() }
func (e remoteNetworkError) Unwrap() error { return e.err }

type lokiPush struct {
	Streams []lokiStream `json:"streams"`
}

type lokiStream struct {
	Stream map[string]string `json:"stream"`
	Values [][]string        `json:"values"`
}

var blockedLokiRanges = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func isBlockedLokiIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return true
	}
	for _, prefix := range blockedLokiRanges {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func newLokiHTTPClient(timeout time.Duration, allowPrivateDestination bool) *http.Client {
	client := tor.NewHTTPClient(timeout)
	base, ok := client.Transport.(*http.Transport)
	if !ok {
		base, _ = http.DefaultTransport.(*http.Transport)
	}
	transport := base.Clone()
	transport.Proxy = nil
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	baseDial := base.DialContext
	if baseDial == nil {
		baseDial = dialer.DialContext
	}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, errors.New("invalid loki destination")
		}
		ips := make([]netip.Addr, 0, 1)
		if parsed, parseErr := netip.ParseAddr(host); parseErr == nil {
			ips = append(ips, parsed)
		} else {
			answers, lookupErr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if lookupErr != nil || len(answers) == 0 {
				return nil, errors.New("loki destination lookup failed")
			}
			ips = answers
		}
		for _, ip := range ips {
			if allowPrivateDestination {
				if !isPrivateLokiIP(ip) {
					return nil, errors.New("HTTP loki destination resolves outside a private network")
				}
			} else if isBlockedLokiIP(ip) {
				return nil, errors.New("loki destination resolves to a prohibited address")
			}
		}
		// The HTTP request retains its hostname for Host and TLS verification; only
		// the socket address is replaced by the address validated above.
		return baseDial(ctx, network, net.JoinHostPort(ips[0].String(), port))
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many loki redirects")
			}
			if !strings.EqualFold(req.URL.Scheme, via[0].URL.Scheme) || !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				return errors.New("cross-origin or insecure loki redirect refused")
			}
			return nil
		},
	}
}

func isPrivateLokiIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate()
}

func isPrivateLokiHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return isPrivateLokiIP(ip)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	answers, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(answers) == 0 {
		return false
	}
	for _, ip := range answers {
		if !isPrivateLokiIP(ip) {
			return false
		}
	}
	return true
}

func newLokiSink(cfg RemoteLokiConfig, redact func(string) string) (*remoteSink, error) {
	u, err := http.NewRequest(http.MethodPost, cfg.PushURL, nil)
	if err != nil || u.URL == nil || u.URL.Host == "" || u.URL.User != nil || !strings.HasSuffix(u.URL.Path, "/loki/api/v1/push") {
		return nil, errors.New("invalid push URL")
	}
	privateHost := isPrivateLokiHost(u.URL.Hostname())
	allowPrivateDestination := privateHost && (strings.EqualFold(u.URL.Scheme, "http") || strings.EqualFold(u.URL.Scheme, "https"))
	if cfg.testTransport == nil {
		if !allowPrivateDestination && !strings.EqualFold(u.URL.Scheme, "https") {
			return nil, errors.New("loki requires HTTPS or private-network HTTP")
		}
		if strings.EqualFold(u.URL.Scheme, "http") && !privateHost {
			return nil, errors.New("HTTP loki destination must be loopback or private-network")
		}
	}
	if cfg.AuthType != "none" && cfg.AuthType != "bearer" && cfg.AuthType != "basic" {
		return nil, errors.New("invalid Loki authentication type")
	}
	if cfg.AuthType == "bearer" && cfg.BearerToken == "" || cfg.AuthType == "basic" && (cfg.Username == "" || cfg.Password == "") {
		return nil, errors.New("loki credentials are incomplete")
	}
	client := newLokiHTTPClient(10*time.Second, allowPrivateDestination)
	if cfg.testTransport != nil {
		client = &http.Client{Timeout: 10 * time.Second, Transport: cfg.testTransport}
	}
	return newRemoteSink("loki", remoteQueueCapacity, lokiBatchSize, lokiFlushInterval, func(ctx context.Context, events []remoteLogEvent) error {
		streams := make(map[string]*lokiStream)
		for _, event := range events {
			labels := map[string]string{"service": cfg.Service, "level": event.level}
			if cfg.Environment != "" {
				labels["environment"] = cfg.Environment
			}
			key := cfg.Service + "\x00" + cfg.Environment + "\x00" + event.level
			stream := streams[key]
			if stream == nil {
				stream = &lokiStream{Stream: labels}
				streams[key] = stream
			}
			stream.Values = append(stream.Values, []string{strconv.FormatInt(event.time.UnixNano(), 10), redact(event.line)})
		}
		push := lokiPush{Streams: make([]lokiStream, 0, len(streams))}
		for _, stream := range streams {
			push.Streams = append(push.Streams, *stream)
		}
		body, err := json.Marshal(push)
		if err != nil {
			return err
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.PushURL, strings.NewReader(string(body)))
		if err != nil {
			return err
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("User-Agent", commonversion.ServerUserAgent())
		if cfg.TenantID != "" {
			request.Header.Set("X-Scope-OrgID", cfg.TenantID)
		}
		switch cfg.AuthType {
		case "bearer":
			request.Header.Set("Authorization", "Bearer "+cfg.BearerToken)
		case "basic":
			request.SetBasicAuth(cfg.Username, cfg.Password)
		}
		var requestWritten atomic.Bool
		trace := &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) { requestWritten.Store(true) }}
		request = request.WithContext(httptrace.WithClientTrace(request.Context(), trace))
		response, err := client.Do(request)
		if err != nil {
			return remoteNetworkError{err: err, requestWritten: requestWritten.Load()}
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		_ = response.Body.Close()
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return remoteHTTPError{status: response.StatusCode}
		}
		return nil
	}), nil
}

func newSyslogSink(cfg RemoteConfig, redact func(string) string) (*remoteSink, error) {
	remote := cfg.Syslog
	if remote.Transport != "udp" && remote.Transport != "tcp" && remote.Transport != "tls" {
		return nil, errors.New("invalid syslog transport")
	}
	address, host, err := syslogAddress(remote.Address, remote.Transport)
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if !remote.VerifyPeer {
		tlsConfig.InsecureSkipVerify = true
	}
	if remote.CAFile != "" {
		caPath, pathErr := remoteTLSPath(cfg.ConfigDir, remote.CAFile)
		if pathErr != nil {
			return nil, pathErr
		}
		data, readErr := os.ReadFile(caPath)
		if readErr != nil {
			return nil, fmt.Errorf("read syslog CA file: %w", readErr)
		}
		pool, poolErr := x509.SystemCertPool()
		if poolErr != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(data) {
			return nil, errors.New("syslog CA file contains no certificates")
		}
		tlsConfig.RootCAs = pool
	}
	if remote.ClientCertFile != "" || remote.ClientKeyFile != "" {
		if remote.ClientCertFile == "" || remote.ClientKeyFile == "" {
			return nil, errors.New("both syslog client certificate and key are required")
		}
		certPath, pathErr := remoteTLSPath(cfg.ConfigDir, remote.ClientCertFile)
		if pathErr != nil {
			return nil, pathErr
		}
		keyPath, pathErr := remoteTLSPath(cfg.ConfigDir, remote.ClientKeyFile)
		if pathErr != nil {
			return nil, pathErr
		}
		if err := os.Chmod(keyPath, 0o600); err != nil {
			return nil, fmt.Errorf("secure syslog client key: %w", err)
		}
		certificate, certErr := tls.LoadX509KeyPair(certPath, keyPath)
		if certErr != nil {
			return nil, fmt.Errorf("load syslog client certificate: %w", certErr)
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
	}
	program := cfg.Program
	if program == "" {
		program = "ipgaze"
	}
	appName := remote.AppName
	if appName == "" {
		appName = program
	}
	if strings.ContainsAny(appName, " \t\r\n") || len(appName) > 48 {
		return nil, errors.New("invalid syslog app_name")
	}
	facility, ok := syslogFacilities[strings.ToLower(remote.Facility)]
	if !ok {
		return nil, errors.New("invalid syslog facility")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return newRemoteSink("syslog", remoteQueueCapacity, 1, time.Second, func(ctx context.Context, events []remoteLogEvent) error {
		for _, event := range events {
			message := formatRFC5424(event, facility, appName, cfg.Program)
			message = redact(message)
			var conn net.Conn
			var dialErr error
			switch remote.Transport {
			case "udp":
				network := "udp"
				if strings.HasPrefix(address, string(filepath.Separator)) {
					network = "unixgram"
				}
				conn, dialErr = dialer.DialContext(ctx, network, address)
			case "tcp":
				network := "tcp"
				if strings.HasPrefix(address, string(filepath.Separator)) {
					network = "unix"
				}
				conn, dialErr = dialer.DialContext(ctx, network, address)
			case "tls":
				var raw net.Conn
				raw, dialErr = dialer.DialContext(ctx, "tcp", address)
				if dialErr == nil {
					secureConn := tls.Client(raw, tlsConfig.Clone())
					dialErr = secureConn.HandshakeContext(ctx)
					if dialErr != nil {
						_ = raw.Close()
					} else {
						conn = secureConn
					}
				}
			}
			if dialErr != nil {
				return remoteNetworkError{err: dialErr}
			}
			if deadline, ok := ctx.Deadline(); ok {
				_ = conn.SetDeadline(deadline)
			}
			payload := []byte(message)
			if remote.Transport == "tcp" || remote.Transport == "tls" {
				payload = []byte(strconv.Itoa(len(payload)) + " " + message)
			}
			if _, err := conn.Write(payload); err != nil {
				_ = conn.Close()
				return remoteNetworkError{err: err, requestWritten: true}
			}
			if err := conn.Close(); err != nil {
				return err
			}
		}
		return nil
	}), nil
}

func remoteTLSPath(configDir, file string) (string, error) {
	if filepath.IsAbs(file) || file == "" {
		return "", errors.New("syslog TLS paths must be relative to config_dir/ssl")
	}
	clean := filepath.Clean(file)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", errors.New("syslog TLS path escapes config_dir/ssl")
	}
	root, err := filepath.EvalSymlinks(filepath.Join(configDir, "ssl"))
	if err != nil {
		return "", fmt.Errorf("resolve syslog TLS directory: %w", err)
	}
	path, err := filepath.EvalSymlinks(filepath.Join(root, clean))
	if err != nil {
		return "", fmt.Errorf("resolve syslog TLS file: %w", err)
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) ||
		filepath.Clean(path) != filepath.Clean(filepath.Join(root, clean)) {
		return "", errors.New("syslog TLS path escapes config_dir/ssl")
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("syslog TLS path must name a regular file")
	}
	return path, nil
}

func syslogAddress(address, transport string) (string, string, error) {
	address = strings.TrimSpace(address)
	if address == "" || strings.ContainsAny(address, "\\@ \t\r\n") {
		return "", "", errors.New("invalid syslog address")
	}
	if strings.HasPrefix(address, string(filepath.Separator)) {
		if transport == "tls" || !filepath.IsAbs(address) || filepath.Clean(address) != address {
			return "", "", errors.New("invalid syslog Unix socket path")
		}
		return address, "", nil
	}
	if strings.Contains(address, "/") {
		return "", "", errors.New("invalid syslog address")
	}
	defaultPort := "514"
	if transport == "tls" {
		defaultPort = "6514"
	}
	if host, port, err := net.SplitHostPort(address); err == nil {
		portNumber, parseErr := strconv.Atoi(port)
		if host == "" || parseErr != nil || portNumber < 1 || portNumber > 65535 {
			return "", "", errors.New("invalid syslog address")
		}
		return net.JoinHostPort(host, port), host, nil
	}
	host := strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")
	if strings.Contains(address, ":") && net.ParseIP(host) == nil {
		return "", "", errors.New("invalid syslog address")
	}
	if host == "" || strings.Contains(address, "]") && !strings.HasSuffix(address, "]") {
		return "", "", errors.New("invalid syslog address")
	}
	return net.JoinHostPort(host, defaultPort), host, nil
}

var syslogFacilities = map[string]int{
	"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6, "news": 7,
	"uucp": 8, "clock": 9, "authpriv": 10, "ftp": 11, "ntp": 12, "audit": 13, "alert": 14, "cron": 15,
	"local0": 16, "local1": 17, "local2": 18, "local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23,
}

func formatRFC5424(event remoteLogEvent, facility int, appName, program string) string {
	severity := 6
	switch strings.ToLower(event.level) {
	case "error", "err", "fatal", "critical":
		severity = 3
	case "warn", "warning":
		severity = 4
	case "debug", "trace":
		severity = 7
	case "security":
		severity = 4
	}
	procID := strconv.Itoa(os.Getpid())
	msgID := event.category
	if msgID == "" {
		msgID = "application"
	}
	if len(msgID) > 32 || strings.ContainsAny(msgID, " \t\r\n") {
		msgID = "application"
	}
	message := sanitizeLine(event.line)
	return fmt.Sprintf("<%d>1 %s %s %s %s %s - %s", facility*8+severity, event.time.UTC().Format(time.RFC3339Nano), hostname(), appName, procID, msgID, message)
}

func newRemoteRedactor(values []string) func(string) string {
	redactions := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			redactions = append(redactions, value)
		}
	}
	return func(value string) string {
		for _, secret := range redactions {
			value = strings.ReplaceAll(value, secret, "xxxxx")
		}
		return value
	}
}

func remoteWarning(sink string, err error) {
	fmt.Fprintf(os.Stderr, "WARN remote logging: %s sink disabled: %v\n", sink, err)
}
