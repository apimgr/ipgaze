package run

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/apimgr/ipgaze/src/server"
	"github.com/apimgr/ipgaze/src/server/handler"
)

func TestServerRuntimeResolvesCurrentServersAfterReload(t *testing.T) {
	originalHTTP := &http.Server{}
	originalHTTPS := &http.Server{}
	currentHTTP := &http.Server{}
	currentHTTPS := &http.Server{}
	runtime := &serverRuntime{
		httpServer:  originalHTTP,
		httpsServer: originalHTTPS,
		currentHTTPServer: func() *http.Server {
			return currentHTTP
		},
		currentHTTPSServer: func() *http.Server {
			return currentHTTPS
		},
	}
	if runtime.activeHTTPServer() != currentHTTP {
		t.Fatal("activeHTTPServer() did not resolve the replacement HTTP server")
	}
	if runtime.activeHTTPSServer() != currentHTTPS {
		t.Fatal("activeHTTPSServer() did not resolve the replacement HTTPS server")
	}
}

func TestRunRegistersSignalsBeforeReadiness(t *testing.T) {
	if marker := os.Getenv("IPGAZE_SIGNAL_READY_MARKER"); marker != "" {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		var steps []string
		runtime := &serverRuntime{
			httpServer:      &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})},
			startupObserver: func(name string) { steps = append(steps, name) },
			onReady: func() {
				process, findErr := os.FindProcess(os.Getpid())
				if findErr != nil {
					t.Error(findErr)
					return
				}
				if signalErr := process.Signal(syscall.SIGTERM); signalErr != nil {
					t.Error(signalErr)
				}
			},
			cleanup: func(context.Context) error {
				return os.WriteFile(marker, []byte("clean shutdown\n"), 0600)
			},
		}
		if err := run(context.Background(), &ServerRuntimeConfig{Listener: listener, runtime: runtime}); err != nil {
			t.Fatal(err)
		}
		want := []string{startupStepSignals, startupStepHTTPServing, startupStepReadiness, startupStepShutdown}
		if !reflect.DeepEqual(steps, want) {
			t.Fatalf("runtime startup steps = %v, want %v", steps, want)
		}
		return
	}

	marker := t.TempDir() + "/shutdown-marker"
	cmd := exec.Command(os.Args[0], "-test.run=^TestRunRegistersSignalsBeforeReadiness$")
	cmd.Env = append(os.Environ(), "IPGAZE_SIGNAL_READY_MARKER="+marker)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("signal readiness helper failed: %v\n%s", err, output)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("signal was not handled after readiness: %v", err)
	}
}

func TestServerRuntimeSupportsHTTPSOnly(t *testing.T) {
	tlsTemplate := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	tlsConfig := tlsTemplate.TLS.Clone()
	tlsTemplate.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for HTTPS runtime: %v", err)
	}
	ready := make(chan struct{})
	runtime := &serverRuntime{
		httpsServer: &http.Server{TLSConfig: tlsConfig},
		httpsHub:    netutil.NewListenerHub(listener),
	}
	appConfig := &ServerRuntimeConfig{Ready: ready, runtime: runtime}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		result <- run(ctx, appConfig)
	}()

	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("HTTPS-only server did not report readiness")
	}
	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("HTTPS-only server shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("HTTPS-only server did not stop after cancellation")
	}
}

func TestRunServesHealthRouteAndShutsDownOnContextCancellation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on loopback: %v", err)
	}
	ready := make(chan struct{})
	appConfig := config.DefaultConfig()
	appServer := server.NewHTTPServer(nil, server.NewCache(0))
	appServer.SetConfig(appConfig)
	appServer.HealthHandler = handler.NewHealthHandler("test", "commit", "build", "production", time.Now())
	runtimeConfig := &ServerRuntimeConfig{
		App:      appConfig,
		Listener: listener,
		Ready:    ready,
		runtime: &serverRuntime{
			httpServer: &http.Server{Handler: appServer.Handler()},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		result <- run(ctx, runtimeConfig)
	}()

	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("server did not report readiness")
	}

	response, err := http.Get("http://" + listener.Addr().String() + "/api/healthz")
	if err != nil {
		cancel()
		t.Fatalf("request health route: %v", err)
	}
	body, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if readErr != nil {
		cancel()
		t.Fatalf("read health response: %v", readErr)
	}
	if closeErr != nil {
		cancel()
		t.Fatalf("close health response: %v", closeErr)
	}
	if response.StatusCode == http.StatusNotFound || len(body) == 0 {
		cancel()
		t.Fatalf("health request returned status %d and body %q", response.StatusCode, body)
	}

	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("run after cancellation: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return after context cancellation")
	}
}

func TestRunMarksShuttingDownBeforeShutdownCallbacks(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on loopback: %v", err)
	}
	var order []string
	runtime := &serverRuntime{
		httpServer: &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})},
		markShuttingDown: func() {
			order = append(order, "mark")
		},
		onShutdown: func(error) {
			order = append(order, "shutdown")
		},
		cleanup: func(context.Context) error {
			order = append(order, "cleanup")
			return nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	runtime.onReady = cancel
	result := make(chan error, 1)
	go func() {
		result <- run(ctx, &ServerRuntimeConfig{Listener: listener, runtime: runtime})
	}()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("run after readiness cancellation: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not stop after readiness cancellation")
	}
	if len(order) != 3 || order[0] != "mark" || order[1] != "shutdown" || order[2] != "cleanup" {
		t.Fatalf("shutdown callback order = %v, want [mark shutdown cleanup]", order)
	}
}

func TestWaitForUpdateReadinessUsesLocalHTTPAndHTTPSListeners(t *testing.T) {
	for _, test := range []struct {
		name   string
		server *httptest.Server
		tls    bool
	}{
		{name: "http", server: httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))},
		{name: "https", server: httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })), tls: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			defer test.server.Close()
			if err := waitForUpdateReadiness(test.server.Listener, test.tls); err != nil {
				t.Fatalf("waitForUpdateReadiness() error = %v", err)
			}
		})
	}
}
