package tor_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/pires/go-proxyproto"
)

func TestTorProxyListenerCarriesCircuitIDIntoRequestIdentity(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for PROXY backend: %v", err)
	}
	proxyListener := &proxyproto.Listener{Listener: listener}
	const onion = "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234.onion"
	trust := netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	trust.SetOnionAddress(onion)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, netutil.GetClientIdentifier(r, trust))
	})}
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(proxyListener) }()
	t.Cleanup(func() {
		_ = server.Close()
		if err := <-serveDone; err != nil && err != http.ErrServerClosed {
			t.Errorf("serve PROXY backend: %v", err)
		}
	})

	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatalf("connect to PROXY backend: %v", err)
	}
	defer client.Close()
	_, err = fmt.Fprintf(client,
		"PROXY TCP6 fd12:3456:789a:bcde:ffff:eeee:0001:000a ::1 43210 80\r\nGET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n",
		onion,
	)
	if err != nil {
		t.Fatalf("send PROXY and HTTP request: %v", err)
	}
	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read request-identity response: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("response status = %d, want %d", response.StatusCode, http.StatusOK)
	}
	var identity strings.Builder
	if _, err := io.Copy(&identity, response.Body); err != nil {
		t.Fatalf("read request identity: %v", err)
	}
	if got := identity.String(); got != "tor:65546" {
		t.Fatalf("request identity = %q, want tor:65546", got)
	}
}
