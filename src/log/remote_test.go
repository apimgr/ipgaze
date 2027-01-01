package log

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRemoteLokiDeliveryRedactsAndReportsStatus(t *testing.T) {
	received := make(chan lokiPush, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("X-Scope-OrgID") != "tenant" {
			t.Errorf("unexpected Loki request: %s, tenant %q", r.Method, r.Header.Get("X-Scope-OrgID"))
		}
		var push lokiPush
		if err := json.NewDecoder(r.Body).Decode(&push); err != nil {
			t.Errorf("decode Loki payload: %v", err)
		}
		received <- push
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	cfg := DefaultConfig()
	cfg.Remote.Loki = RemoteLokiConfig{
		Enabled: true, PushURL: server.URL + "/loki/api/v1/push", TenantID: "tenant",
		AuthType: "none", Service: "ipgaze", testTransport: server.Client().Transport,
	}
	cfg.Remote.RedactValues = []string{"sensitive-value"}
	manager, err := NewManager(t.TempDir(), cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	manager.WriteError("error", "request token=sensitive-value")
	select {
	case push := <-received:
		if len(push.Streams) != 1 || len(push.Streams[0].Values) != 1 {
			t.Fatalf("unexpected Loki streams: %#v", push.Streams)
		}
		line := push.Streams[0].Values[0][1]
		if strings.Contains(line, "sensitive-value") || !strings.Contains(line, "xxxxx") {
			t.Fatalf("secret was not redacted: %s", line)
		}
		if _, err := strconv.ParseInt(push.Streams[0].Values[0][0], 10, 64); err != nil {
			t.Fatalf("Loki timestamp is not decimal Unix nanoseconds: %q", push.Streams[0].Values[0][0])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Loki sink did not deliver event")
	}
	deadline := time.Now().Add(time.Second)
	for {
		status := manager.LokiDeliveryStatus()
		if status.Enabled && status.State == "idle" && status.LastSuccessAt != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("unexpected Loki status: %+v", status)
		}
		time.Sleep(time.Millisecond)
	}
	manager.Close()
}

func TestRemoteLokiStatusUsesContractStates(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	sink := newRemoteSink("loki", 2, 1, time.Hour, func(context.Context, []remoteLogEvent) error {
		close(started)
		<-release
		return remoteHTTPError{status: http.StatusBadRequest}
	})
	defer sink.close()
	if status := sink.lokiStatus(); !status.Enabled || status.State != "idle" {
		t.Fatalf("initial Loki status = %+v", status)
	}
	sink.enqueue(remoteLogEvent{time: time.Now(), category: "server", level: "info", line: "test"})
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("Loki delivery did not start")
	}
	if status := sink.lokiStatus(); status.State != "sending" {
		t.Fatalf("in-flight Loki status = %+v, want sending", status)
	}
	close(release)
	deadline := time.Now().Add(time.Second)
	for {
		status := sink.lokiStatus()
		if status.State == "error" {
			if status.LastFailureCode == nil || *status.LastFailureCode != "http_400" {
				t.Fatalf("failure status = %+v, want http_400", status)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("failure status did not settle: %+v", status)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestRemotePostRetryPolicyRejectsResponsesAfterDelivery(t *testing.T) {
	for _, status := range []int{http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		if isRetryableRemoteError(remoteHTTPError{status: status}) {
			t.Errorf("status %d was retryable after the POST reached the receiver", status)
		}
	}
	for _, status := range []int{http.StatusBadRequest, http.StatusInternalServerError, http.StatusNotImplemented, http.StatusNotFound} {
		if isRetryableRemoteError(remoteHTTPError{status: status}) {
			t.Errorf("status %d was retryable", status)
		}
	}
	if !isRetryableRemoteError(remoteNetworkError{err: errors.New("connection refused")}) {
		t.Error("network failure before request write was not retryable")
	}
	if isRetryableRemoteError(remoteNetworkError{err: errors.New("connection reset"), requestWritten: true}) {
		t.Error("network failure after request write was retried")
	}
}

func TestRemoteRetryWaitHonorsContextDeadline(t *testing.T) {
	sink := &remoteSink{
		deliver: func(context.Context, []remoteLogEvent) error {
			return remoteNetworkError{err: errors.New("connection refused")}
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	started := time.Now()
	err := sink.deliverWithRetry(ctx, []remoteLogEvent{{line: "test"}})
	if err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("deliverWithRetry() error = %v, want last delivery error", err)
	}
	if elapsed := time.Since(started); elapsed > 100*time.Millisecond {
		t.Fatalf("retry waited past context deadline: %s", elapsed)
	}
}

func TestRemoteDebugCanTargetLokiWithoutSyslog(t *testing.T) {
	loki := &remoteSink{name: "loki", queue: make(chan remoteLogEvent, 2)}
	syslog := &remoteSink{name: "syslog", queue: make(chan remoteLogEvent, 2)}
	delivery := &remoteDelivery{loki: loki, syslog: syslog, includeLokiDebug: true}
	delivery.publishDebug("debug detail", false)
	if got := len(loki.queue); got != 1 {
		t.Fatalf("Loki debug queue length = %d, want 1", got)
	}
	if got := len(syslog.queue); got != 0 {
		t.Fatalf("syslog debug queue length = %d, want 0", got)
	}
}

func TestRemoteDebugCanTargetSyslogWithoutLoki(t *testing.T) {
	loki := &remoteSink{name: "loki", queue: make(chan remoteLogEvent, 2)}
	syslog := &remoteSink{name: "syslog", queue: make(chan remoteLogEvent, 2)}
	delivery := &remoteDelivery{loki: loki, syslog: syslog, includeSyslogDebug: true}
	delivery.publishDebug("debug detail", false)
	if got := len(syslog.queue); got != 1 {
		t.Fatalf("syslog debug queue length = %d, want 1", got)
	}
	if got := len(loki.queue); got != 0 {
		t.Fatalf("Loki debug queue length = %d, want 0", got)
	}
}

func TestRemoteDebugGlobalSettingTargetsAllSinks(t *testing.T) {
	loki := &remoteSink{name: "loki", queue: make(chan remoteLogEvent, 2)}
	syslog := &remoteSink{name: "syslog", queue: make(chan remoteLogEvent, 2)}
	delivery := &remoteDelivery{loki: loki, syslog: syslog}
	delivery.publishDebug("debug detail", true)
	if got := len(loki.queue); got != 1 {
		t.Fatalf("Loki debug queue length = %d, want 1", got)
	}
	if got := len(syslog.queue); got != 1 {
		t.Fatalf("syslog debug queue length = %d, want 1", got)
	}
}

func TestLokiSinkUsesSpecFixedQueueSettings(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	sink, err := newLokiSink(RemoteLokiConfig{
		PushURL: server.URL + "/loki/api/v1/push", AuthType: "none", Service: "ipgaze", testTransport: server.Client().Transport,
	}, newRemoteRedactor(nil))
	if err != nil {
		t.Fatalf("newLokiSink: %v", err)
	}
	defer sink.close()
	if sink.batchSize != lokiBatchSize || sink.flushInterval != lokiFlushInterval || cap(sink.queue) != remoteQueueCapacity {
		t.Fatalf("Loki settings = batch %d, flush %s, queue %d; want 1000, 1s, 10000", sink.batchSize, sink.flushInterval, cap(sink.queue))
	}
}

func TestLokiSinkAllowsHTTPOnlyForPrivateNetworks(t *testing.T) {
	_, err := newLokiSink(RemoteLokiConfig{
		PushURL: "http://1.1.1.1/loki/api/v1/push", AuthType: "none",
	}, newRemoteRedactor(nil))
	if err == nil {
		t.Fatal("production Loki sink accepted HTTP to a public host")
	}
	sink, err := newLokiSink(RemoteLokiConfig{
		PushURL: "http://127.0.0.1:3100/loki/api/v1/push", AuthType: "none",
	}, newRemoteRedactor(nil))
	if err != nil {
		t.Fatalf("production Loki sink rejected loopback HTTP: %v", err)
	}
	sink.close()
}

func TestLokiDestinationRejectsProhibitedRanges(t *testing.T) {
	for _, raw := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "168.63.129.16", "::1", "fd00::1"} {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		if !isBlockedLokiIP(ip) {
			t.Errorf("prohibited Loki destination %s was accepted", raw)
		}
	}
	for _, raw := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		if isBlockedLokiIP(ip) {
			t.Errorf("public Loki destination %s was rejected", raw)
		}
	}
}

func TestRemoteSyslogAddressAndRFC5424(t *testing.T) {
	address, host, err := syslogAddress("collector.example", "tls")
	if err != nil || address != "collector.example:6514" || host != "collector.example" {
		t.Fatalf("unexpected TLS address %q %q %v", address, host, err)
	}
	if _, _, err := syslogAddress("collector.example:bad", "tcp"); err == nil {
		t.Fatal("invalid explicit port accepted")
	}
	address, host, err = syslogAddress("[2001:db8::1]", "udp")
	if err != nil || address != net.JoinHostPort("2001:db8::1", "514") || host != "2001:db8::1" {
		t.Fatalf("unexpected IPv6 address %q %q %v", address, host, err)
	}
	line := formatRFC5424(remoteLogEvent{
		time: time.Date(2025, 1, 2, 3, 4, 5, 6, time.UTC), category: "error", level: "error", line: "message\nwith newline",
	}, 1, "ipgaze", "ipgaze")
	if !strings.HasPrefix(line, "<11>1 2025-01-02T03:04:05.000000006Z ") || strings.ContainsAny(line, "\r\n") {
		t.Fatalf("invalid RFC 5424 message: %q", line)
	}
}

func TestRemoteSyslogUnixSockets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix syslog sockets are unavailable on Windows")
	}
	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			socketDir, err := os.MkdirTemp(os.TempDir(), "s-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.RemoveAll(socketDir); err != nil {
					t.Errorf("remove Unix socket test directory: %v", err)
				}
			})
			path := filepath.Join(socketDir, "s.sock")
			address, host, err := syslogAddress(path, transport)
			if err != nil || address != path || host != "" {
				t.Fatalf("syslogAddress(%q, %q) = %q %q %v", path, transport, address, host, err)
			}
			if _, _, err := syslogAddress(path, "tls"); err == nil {
				t.Fatal("TLS transport accepted a Unix socket path")
			}
			if transport == "udp" {
				listener, err := net.ListenPacket("unixgram", path)
				if err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := listener.Close(); err != nil {
						t.Errorf("close Unix datagram listener: %v", err)
					}
				}()
				sink, err := newSyslogSink(RemoteConfig{Program: "ipgaze", Syslog: RemoteSyslogConfig{
					Address: path, Transport: transport, AppName: "ipgaze", Facility: "user",
				}}, newRemoteRedactor(nil))
				if err != nil {
					t.Fatal(err)
				}
				defer sink.close()
				got := make(chan string, 1)
				go func() {
					buffer := make([]byte, 2048)
					n, _, readErr := listener.ReadFrom(buffer)
					if readErr != nil {
						got <- "read error: " + readErr.Error()
						return
					}
					got <- string(buffer[:n])
				}()
				sink.enqueue(remoteLogEvent{time: time.Now(), category: "server", level: "info", line: "unix datagram"})
				assertSyslogMessage(t, awaitSyslogMessage(t, got), "unix datagram")
				sink.close()
				return
			}
			listener, err := net.Listen("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := listener.Close(); err != nil {
					t.Errorf("close Unix stream listener: %v", err)
				}
			}()
			got := receiveSyslogTCP(t, listener)
			sink, err := newSyslogSink(RemoteConfig{Program: "ipgaze", Syslog: RemoteSyslogConfig{
				Address: path, Transport: transport, AppName: "ipgaze", Facility: "user",
			}}, newRemoteRedactor(nil))
			if err != nil {
				t.Fatal(err)
			}
			defer sink.close()
			sink.enqueue(remoteLogEvent{time: time.Now(), category: "server", level: "info", line: "unix stream"})
			assertSyslogMessage(t, awaitSyslogMessage(t, got), "unix stream")
			sink.close()
		})
	}
}

func TestRemoteTLSPathStaysInsideSSLDirectory(t *testing.T) {
	root := t.TempDir()
	sslDir := filepath.Join(root, "ssl")
	if err := os.MkdirAll(sslDir, 0o700); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(sslDir, "ca.pem")
	if err := os.WriteFile(inside, []byte("certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if path, err := remoteTLSPath(root, "ca.pem"); err != nil || path != inside {
		t.Fatalf("resolve valid TLS file = %q, %v", path, err)
	}
	outside := filepath.Join(root, "outside.pem")
	if err := os.WriteFile(outside, []byte("certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(sslDir, "linked.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := remoteTLSPath(root, "linked.pem"); err == nil {
		t.Fatal("TLS symlink escaped ssl directory")
	}
}

func TestRemoteSyslogTransports(t *testing.T) {
	t.Run("udp", func(t *testing.T) {
		listener, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := listener.Close(); err != nil {
				t.Errorf("close UDP listener: %v", err)
			}
		}()
		sink, err := newSyslogSink(RemoteConfig{Program: "ipgaze", Syslog: RemoteSyslogConfig{
			Address: listener.LocalAddr().String(), Transport: "udp", AppName: "ipgaze", Facility: "user",
		}}, newRemoteRedactor(nil))
		if err != nil {
			t.Fatal(err)
		}
		defer sink.close()
		got := make(chan string, 1)
		go func() {
			buffer := make([]byte, 2048)
			n, _, readErr := listener.ReadFrom(buffer)
			if readErr != nil {
				got <- "read error: " + readErr.Error()
				return
			}
			got <- string(buffer[:n])
		}()
		sink.enqueue(remoteLogEvent{time: time.Now(), category: "server", level: "info", line: "udp message"})
		assertSyslogMessage(t, awaitSyslogMessage(t, got), "udp message")
		sink.close()
	})

	t.Run("tcp octet counting", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := listener.Close(); err != nil {
				t.Errorf("close TCP listener: %v", err)
			}
		}()
		got := receiveSyslogTCP(t, listener)
		sink, err := newSyslogSink(RemoteConfig{Program: "ipgaze", Syslog: RemoteSyslogConfig{
			Address: listener.Addr().String(), Transport: "tcp", AppName: "ipgaze", Facility: "user",
		}}, newRemoteRedactor(nil))
		if err != nil {
			t.Fatal(err)
		}
		defer sink.close()
		sink.enqueue(remoteLogEvent{time: time.Now(), category: "server", level: "info", line: "tcp message"})
		assertSyslogMessage(t, awaitSyslogMessage(t, got), "tcp message")
		sink.close()
	})

	t.Run("verified tls", func(t *testing.T) {
		certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		certificate := certServer.TLS.Certificates[0]
		certServer.Close()
		root := t.TempDir()
		sslDir := filepath.Join(root, "ssl")
		if err := os.MkdirAll(sslDir, 0o700); err != nil {
			t.Fatal(err)
		}
		certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})
		if err := os.WriteFile(filepath.Join(sslDir, "ca.pem"), certificatePEM, 0o600); err != nil {
			t.Fatal(err)
		}
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := listener.Close(); err != nil {
				t.Errorf("close TLS listener: %v", err)
			}
		}()
		tlsListener := tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
		got := receiveSyslogTLS(t, tlsListener)
		port := listener.Addr().(*net.TCPAddr).Port
		sink, err := newSyslogSink(RemoteConfig{ConfigDir: root, Program: "ipgaze", Syslog: RemoteSyslogConfig{
			Address: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), Transport: "tls", AppName: "ipgaze", Facility: "user",
			VerifyPeer: true, CAFile: "ca.pem",
		}}, newRemoteRedactor(nil))
		if err != nil {
			t.Fatal(err)
		}
		defer sink.close()
		sink.enqueue(remoteLogEvent{time: time.Now(), category: "server", level: "info", line: "tls message"})
		assertSyslogMessage(t, awaitSyslogMessage(t, got), "tls message")
		sink.close()
	})
}

func receiveSyslogTCP(t *testing.T, listener net.Listener) <-chan string {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			got <- "accept error: " + err.Error()
			return
		}
		defer func() {
			if err := conn.Close(); err != nil {
				got <- "close error: " + err.Error()
			}
		}()
		got <- readSyslogFrame(conn)
	}()
	return got
}

func receiveSyslogTLS(t *testing.T, listener net.Listener) <-chan string {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			got <- "accept error: " + err.Error()
			return
		}
		defer func() {
			if err := conn.Close(); err != nil {
				got <- "close error: " + err.Error()
			}
		}()
		tlsConn := conn.(*tls.Conn)
		if err := tlsConn.Handshake(); err != nil {
			got <- "handshake error: " + err.Error()
			return
		}
		got <- readSyslogFrame(tlsConn)
	}()
	return got
}

func readSyslogFrame(conn net.Conn) string {
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	reader := bufio.NewReader(conn)
	lengthText, err := reader.ReadString(' ')
	if err != nil {
		return "frame length error: " + err.Error()
	}
	length, err := strconv.Atoi(strings.TrimSpace(lengthText))
	if err != nil || length < 1 || length > 2048 {
		return "invalid octet-counted frame length: " + lengthText
	}
	message := make([]byte, length)
	if _, err := io.ReadFull(reader, message); err != nil {
		return "frame body error: " + err.Error()
	}
	return string(message)
}

func assertSyslogMessage(t *testing.T, message, text string) {
	t.Helper()
	if !strings.HasPrefix(message, "<14>1 ") {
		t.Errorf("message lacks RFC 5424 PRI/version: %q", message)
	}
	if !strings.HasSuffix(message, text) {
		t.Errorf("message %q does not end with %q", message, text)
	}
}

func awaitSyslogMessage(t *testing.T, messages <-chan string) string {
	t.Helper()
	select {
	case message := <-messages:
		return message
	case <-time.After(5 * time.Second):
		t.Fatal("syslog sink did not deliver a message")
		return ""
	}
}
