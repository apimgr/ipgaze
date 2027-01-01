package urlutil

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/tor"
)

func TestValidateRemoteURL_SchemeRejected(t *testing.T) {
	cfg := DefaultFetchRemoteImageConfig()
	if err := ValidateRemoteURL("http://example.com/logo.png", cfg); err == nil {
		t.Fatal("expected http scheme to be rejected when only https is allowed")
	}
}

func TestValidateRemoteURL_InvalidURL(t *testing.T) {
	cfg := DefaultFetchRemoteImageConfig()
	if err := ValidateRemoteURL("://not a url", cfg); err == nil {
		t.Fatal("expected invalid URL to error")
	}
}

func TestValidateRemoteURL_LocalhostRejected(t *testing.T) {
	cfg := DefaultFetchRemoteImageConfig()
	for _, host := range []string{"https://localhost/logo.png", "https://127.0.0.1/logo.png", "https://[::1]/logo.png"} {
		if err := ValidateRemoteURL(host, cfg); err == nil {
			t.Errorf("expected %q to be rejected as localhost", host)
		}
	}
}

func TestValidateRemoteURL_InternalHostnameRejected(t *testing.T) {
	cfg := DefaultFetchRemoteImageConfig()
	for _, host := range []string{"https://myhost.local/logo.png", "https://myhost.internal/logo.png"} {
		if err := ValidateRemoteURL(host, cfg); err == nil {
			t.Errorf("expected %q to be rejected as internal hostname", host)
		}
	}
}

func TestValidateRemoteURL_PrivateIPRejected(t *testing.T) {
	cfg := DefaultFetchRemoteImageConfig()
	for _, host := range []string{
		"https://10.0.0.1/logo.png",
		"https://192.168.1.1/logo.png",
		"https://172.16.0.1/logo.png",
		"https://169.254.169.254/logo.png",
		"https://100.64.0.1/logo.png",
		"https://168.63.129.16/logo.png",
		"https://100.100.100.200/logo.png",
	} {
		if err := ValidateRemoteURL(host, cfg); err == nil {
			t.Errorf("expected %q to be rejected as private/link-local IP", host)
		}
	}
}

func TestValidateRemoteURL_AllowsPublicHTTPS(t *testing.T) {
	cfg := DefaultFetchRemoteImageConfig()
	// A public IP literal avoids a real DNS lookup flake, since
	// ValidateRemoteURL resolves hostnames via net.LookupIP.
	if err := ValidateRemoteURL("https://8.8.8.8/logo.png", cfg); err != nil {
		t.Errorf("expected public IP to be allowed, got: %v", err)
	}
}

func TestValidateRemoteURL_UnspecifiedHostnameRejected(t *testing.T) {
	cfg := DefaultFetchRemoteImageConfig()
	for _, host := range []string{"https://0.0.0.0/logo.png", "https://[::]/logo.png"} {
		if err := ValidateRemoteURL(host, cfg); err == nil {
			t.Errorf("expected %q to be rejected as unspecified", host)
		}
	}
}

func TestIsBlockedFetchIP(t *testing.T) {
	blocked := []string{
		// loopback
		"127.0.0.1", "::1",
		// private
		"10.0.0.1", "192.168.1.1", "172.16.0.1",
		// link-local unicast
		"169.254.1.1",
		// Carrier-grade NAT.
		"100.64.0.1",
		// Azure metadata/platform address.
		"168.63.129.16",
		// Alibaba metadata address.
		"100.100.100.200",
		// unspecified
		"0.0.0.0", "::",
		// multicast
		"224.0.0.1",
		// link-local multicast (also multicast)
		"239.255.0.1",
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("test bug: %q did not parse as an IP", s)
		}
		if !isBlockedFetchIP(ip) {
			t.Errorf("expected %s to be blocked", s)
		}
	}

	allowed := []string{"8.8.8.8", "1.1.1.1"}
	for _, s := range allowed {
		ip := net.ParseIP(s)
		if isBlockedFetchIP(ip) {
			t.Errorf("expected %s to be allowed", s)
		}
	}
}

func TestFetchRemoteImagePinsValidatedAddressesAndRedirectHops(t *testing.T) {
	var targetURL string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte("image"))
	}))
	defer target.Close()
	targetParsed, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	targetURL = "http://target.example:" + targetParsed.Port() + "/image.png"

	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetURL, http.StatusFound)
	}))
	defer redirect.Close()
	redirectParsed, err := url.Parse(redirect.URL)
	if err != nil {
		t.Fatal(err)
	}
	startURL := "http://source.example:" + redirectParsed.Port() + "/start"

	var mu sync.Mutex
	lookups := map[string]int{}
	lookup := func(_ context.Context, host string) ([]net.IP, error) {
		mu.Lock()
		defer mu.Unlock()
		lookups[host]++
		switch host {
		case "source.example":
			return []net.IP{net.ParseIP("8.8.8.8")}, nil
		case "target.example":
			return []net.IP{net.ParseIP("1.1.1.1")}, nil
		default:
			return nil, errors.New("unexpected lookup")
		}
	}
	var dialed []string
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed = append(dialed, address)
		_, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		var listener string
		switch strings.Split(address, ":")[0] {
		case "8.8.8.8":
			listener = "127.0.0.1:" + redirectParsed.Port()
		case "1.1.1.1":
			listener = "127.0.0.1:" + targetParsed.Port()
		default:
			return nil, errors.New("dial destination was not pinned")
		}
		if port == "" {
			return nil, errors.New("missing destination port")
		}
		return (&net.Dialer{}).DialContext(ctx, network, listener)
	}

	cfg := DefaultFetchRemoteImageConfig()
	cfg.AllowedSchemes = []string{"http"}
	data, _, err := fetchRemoteImage(context.Background(), startURL, cfg, lookup, dial)
	if err != nil {
		t.Fatalf("fetchRemoteImage() error = %v", err)
	}
	if string(data) != "image" {
		t.Fatalf("response body = %q, want image", data)
	}
	if lookups["source.example"] != 1 || lookups["target.example"] != 1 {
		t.Fatalf("DNS lookups = %#v, want each redirect host resolved once", lookups)
	}
	if len(dialed) != 2 || dialed[0] != "8.8.8.8:"+redirectParsed.Port() || dialed[1] != "1.1.1.1:"+targetParsed.Port() {
		t.Fatalf("dial destinations = %#v, want pinned public addresses", dialed)
	}
}

func TestFetchRemoteImageRejectsRedirectToPrivateAddress(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://private.example/image.png", http.StatusFound)
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	startURL := "http://source.example:" + parsed.Port() + "/start"
	cfg := DefaultFetchRemoteImageConfig()
	cfg.AllowedSchemes = []string{"http"}
	lookup := func(_ context.Context, host string) ([]net.IP, error) {
		if host == "source.example" {
			return []net.IP{net.ParseIP("8.8.8.8")}, nil
		}
		return []net.IP{net.ParseIP("10.0.0.1")}, nil
	}
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	_, _, err = fetchRemoteImage(context.Background(), startURL, cfg, lookup, dial)
	if err == nil || !strings.Contains(err.Error(), "redirect blocked") {
		t.Fatalf("fetchRemoteImage() error = %v, want blocked redirect", err)
	}
}

func TestFetchRemoteImageUsesTorDialerForPinnedAddress(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte("image"))
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	var dialAddress string
	tor.SetOutboundHTTPClient(&http.Client{Transport: &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) {
			return nil, errors.New("environment proxy should be disabled")
		},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			dialAddress = address
			return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		},
	}})
	t.Cleanup(func() { tor.SetOutboundHTTPClient(nil) })

	cfg := DefaultFetchRemoteImageConfig()
	cfg.AllowedSchemes = []string{"http"}
	lookup := func(_ context.Context, host string) ([]net.IP, error) {
		if host != "source.example" {
			return nil, errors.New("unexpected DNS lookup")
		}
		return []net.IP{net.ParseIP("8.8.8.8")}, nil
	}
	directDialCalled := false
	dial := func(context.Context, string, string) (net.Conn, error) {
		directDialCalled = true
		return nil, errors.New("direct dial should not be used")
	}
	data, _, err := fetchRemoteImage(context.Background(), "http://source.example:"+parsed.Port()+"/image.png", cfg, lookup, dial)
	if err != nil {
		t.Fatalf("fetchRemoteImage() error = %v", err)
	}
	if string(data) != "image" {
		t.Fatalf("response body = %q, want image", data)
	}
	if directDialCalled {
		t.Fatal("fetch used the direct dialer while Tor routing was configured")
	}
	if dialAddress != "8.8.8.8:"+parsed.Port() {
		t.Fatalf("Tor dial destination = %q, want pinned address", dialAddress)
	}
}

func TestValidateNotPrivateIP_DNSFailure(t *testing.T) {
	if err := validateNotPrivateIPWithLookup("unresolvable.example", func(hostname string) ([]net.IP, error) {
		if hostname != "unresolvable.example" {
			t.Fatalf("lookup hostname = %q, want unresolvable.example", hostname)
		}
		return nil, errors.New("DNS lookup failed")
	}); err == nil {
		t.Fatal("expected DNS lookup failure to error")
	}
}

func TestFetchRemoteImage_LoopbackRejectedEvenWithSchemeAllowed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte("fake-png-bytes"))
	}))
	defer srv.Close()

	cfg := DefaultFetchRemoteImageConfig()
	// httptest servers run on 127.0.0.1 over http — allow the scheme to
	// isolate the loopback-IP check from the scheme check.
	cfg.AllowedSchemes = []string{"http"}
	data, contentType, err := FetchRemoteImage(context.Background(), srv.URL, cfg)
	if err == nil {
		t.Fatalf("expected loopback rejection, got data=%q contentType=%q", data, contentType)
	}
	if !strings.Contains(err.Error(), "private/local IP") {
		t.Errorf("expected loopback IP rejection error, got: %v", err)
	}
}

func TestFetchRemoteImage_ValidationFailureShortCircuits(t *testing.T) {
	cfg := DefaultFetchRemoteImageConfig()
	_, _, err := FetchRemoteImage(context.Background(), "http://evil.example.com/logo.png", cfg)
	if err == nil {
		t.Fatal("expected non-https URL to fail validation before any fetch")
	}
	if !strings.Contains(err.Error(), "URL validation failed") {
		t.Errorf("expected validation-failure wrapping, got: %v", err)
	}
}

func TestDefaultFetchRemoteImageConfig(t *testing.T) {
	cfg := DefaultFetchRemoteImageConfig()
	if cfg.MaxSize != 10*1024*1024 {
		t.Errorf("unexpected default MaxSize: %d", cfg.MaxSize)
	}
	if cfg.Timeout != 30*time.Second {
		t.Errorf("unexpected default Timeout: %v", cfg.Timeout)
	}
	if len(cfg.AllowedSchemes) != 1 || cfg.AllowedSchemes[0] != "https" {
		t.Errorf("unexpected default AllowedSchemes: %v", cfg.AllowedSchemes)
	}
	found := false
	for _, ty := range cfg.AllowedTypes {
		if ty == "image/png" {
			found = true
		}
	}
	if !found {
		t.Error("expected image/png in default AllowedTypes")
	}
}
