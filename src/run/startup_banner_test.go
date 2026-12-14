package run

import (
	"net"
	"net/url"
	"testing"
)

func TestServerListenerPortsUsesBoundPorts(t *testing.T) {
	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := httpListener.Close(); err != nil {
			t.Errorf("close HTTP listener: %v", err)
		}
	})
	httpsListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := httpsListener.Close(); err != nil {
			t.Errorf("close HTTPS listener: %v", err)
		}
	})
	got := serverListenerPorts(httpListener, nil, httpsListener)
	if len(got) != 2 {
		t.Fatalf("serverListenerPorts() = %v, want two ports", got)
	}
	for index, listener := range []net.Listener{httpListener, httpsListener} {
		_, want, splitErr := net.SplitHostPort(listener.Addr().String())
		if splitErr != nil {
			t.Fatal(splitErr)
		}
		if got[index] != want {
			t.Errorf("port %d = %q, want bound port %q", index, got[index], want)
		}
	}
}

func TestServerStartupBannerURLsUseListenerSchemeAndPort(t *testing.T) {
	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := httpListener.Close(); err != nil {
			t.Errorf("close HTTP listener: %v", err)
		}
	})
	httpsListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := httpsListener.Close(); err != nil {
			t.Errorf("close HTTPS listener: %v", err)
		}
	})
	got := serverStartupBannerURLsFrom("https://example.test/base", httpListener, httpsListener)
	if len(got) != 2 {
		t.Fatalf("serverStartupBannerURLsFrom() = %v, want both listener URLs", got)
	}
	for index, item := range []struct {
		listener net.Listener
		scheme   string
	}{{httpListener, "http"}, {httpsListener, "https"}} {
		parsed, parseErr := url.Parse(got[index])
		if parseErr != nil {
			t.Fatalf("invalid startup URL %q: %v", got[index], parseErr)
		}
		_, port, splitErr := net.SplitHostPort(item.listener.Addr().String())
		if splitErr != nil {
			t.Fatal(splitErr)
		}
		if parsed.Scheme != item.scheme || parsed.Host != net.JoinHostPort("example.test", port) || parsed.Path != "/base" {
			t.Errorf("startup URL %q does not reflect listener scheme, port and base path", got[index])
		}
	}
}
