package server

import (
	"bufio"
	"container/heap"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/netutil"
)

type healthProbe struct {
	index   int
	conn    net.Conn
	reader  *bufio.Reader
	address string
	due     time.Time
}

type healthProbeHeap []healthProbe

func (h healthProbeHeap) Len() int           { return len(h) }
func (h healthProbeHeap) Less(i, j int) bool { return h[i].due.Before(h[j].due) }
func (h healthProbeHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *healthProbeHeap) Push(value any)    { *h = append(*h, value.(healthProbe)) }
func (h *healthProbeHeap) Pop() any {
	old := *h
	last := len(old) - 1
	value := old[last]
	*h = old[:last]
	return value
}

func TestResolveActiveRequestLimitUsesCPUBasedDefault(t *testing.T) {
	limit := ResolveActiveRequestLimit(0)
	if limit < 32 || limit > 4096 {
		t.Fatalf("CPU-scaled limit = %d, want 32..4096", limit)
	}
	if got := ResolveActiveRequestLimit(128); got != 128 {
		t.Fatalf("explicit limit = %d, want 128", got)
	}
	if got := ResolveActiveRequestLimit(65536); got != 65536 {
		t.Fatalf("maximum explicit limit = %d, want 65536", got)
	}
}

func TestActiveRequestLimiterImmediatelyShedsExcess(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	limiter := NewActiveRequestLimiter(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		<-release
		w.WriteHeader(http.StatusNoContent)
	}), 1)
	defer releaseOnce.Do(func() { close(release) })

	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		response := httptest.NewRecorder()
		limiter.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/first", nil))
		firstDone <- response
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("worker did not start the first request")
	}

	rejected := httptest.NewRecorder()
	rejectedRequest := httptest.NewRequest(http.MethodGet, "/second", nil)
	rejectedRequest.Header.Set("Accept", "application/json")
	limiter.ServeHTTP(rejected, rejectedRequest)
	if rejected.Code != http.StatusServiceUnavailable {
		t.Fatalf("saturated status = %d, want %d", rejected.Code, http.StatusServiceUnavailable)
	}
	if rejected.Header().Get("Retry-After") != "1" {
		t.Fatalf("Retry-After = %q, want 1", rejected.Header().Get("Retry-After"))
	}
	if !strings.Contains(rejected.Body.String(), "SERVER_BUSY") {
		t.Fatalf("saturated response = %q, want SERVER_BUSY error", rejected.Body.String())
	}

	releaseOnce.Do(func() { close(release) })
	select {
	case response := <-firstDone:
		if response.Code != http.StatusNoContent {
			t.Fatalf("first request status = %d, want %d", response.Code, http.StatusNoContent)
		}
	case <-time.After(time.Second):
		t.Fatal("first request did not finish")
	}
}

func TestProductionHTTPServerIdleConnectionCapacity(t *testing.T) {
	rawTarget := strings.TrimSpace(os.Getenv("IPGAZE_PERF_CONNECTIONS"))
	if rawTarget == "" {
		t.Skip("set IPGAZE_PERF_CONNECTIONS to run the production HTTP server capacity check")
	}
	target, err := strconv.Atoi(rawTarget)
	if err != nil || target < 1 {
		t.Fatalf("invalid IPGAZE_PERF_CONNECTIONS %q", rawTarget)
	}
	hold := time.Minute
	if rawHold := strings.TrimSpace(os.Getenv("IPGAZE_PERF_HOLD")); rawHold != "" {
		hold, err = time.ParseDuration(rawHold)
		if err != nil || hold <= 0 {
			t.Fatalf("invalid IPGAZE_PERF_HOLD %q", rawHold)
		}
	}
	idleTimeout := 120 * time.Second
	if rawIdleTimeout := strings.TrimSpace(os.Getenv("IPGAZE_PERF_IDLE_TIMEOUT")); rawIdleTimeout != "" {
		idleTimeout, err = time.ParseDuration(rawIdleTimeout)
		if err != nil || idleTimeout <= 0 {
			t.Fatalf("invalid IPGAZE_PERF_IDLE_TIMEOUT %q", rawIdleTimeout)
		}
	}
	probeInterval := idleTimeout/8*3 + idleTimeout%8*3/8
	probeSlack := idleTimeout/2 - probeInterval
	if probeInterval <= 0 {
		t.Fatalf("IPGAZE_PERF_IDLE_TIMEOUT %s is too short for health probes", idleTimeout)
	}

	server := testServer()
	server.rateLimiter = NewRateLimiter(DefaultRateLimitConfig(), netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	defer server.rateLimiter.Stop()
	activeRequestLimit := ResolveActiveRequestLimit(0)
	productionHandler := NewActiveRequestLimiter(server.Handler(), activeRequestLimit)
	dialWorkers := runtime.NumCPU() * 32
	if dialWorkers < 64 {
		dialWorkers = 64
	}
	if dialWorkers > target {
		dialWorkers = target
	}
	if dialWorkers > activeRequestLimit/2 {
		dialWorkers = activeRequestLimit / 2
	}
	if dialWorkers < 1 {
		dialWorkers = 1
	}
	sourceIPCount := target
	if sourceIPCount > 65536 {
		sourceIPCount = 65536
	}
	const listenerCount = 32
	listeners := make([]net.Listener, 0, listenerCount)
	servers := make([]*http.Server, 0, listenerCount)
	connections := make([]net.Conn, target)
	var accepted atomic.Int64
	listenConfig := net.ListenConfig{KeepAlive: -1}
	for range listenerCount {
		listener, listenErr := listenConfig.Listen(context.Background(), "tcp", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatalf("listen for capacity test: %v", listenErr)
		}
		listeners = append(listeners, listener)
		server := &http.Server{
			Handler:     productionHandler,
			IdleTimeout: idleTimeout,
			ConnState: func(_ net.Conn, state http.ConnState) {
				switch state {
				case http.StateNew:
					accepted.Add(1)
				case http.StateClosed, http.StateHijacked:
					accepted.Add(-1)
				}
			},
		}
		servers = append(servers, server)
		go func(srv *http.Server, ln net.Listener) {
			if serveErr := srv.Serve(ln); serveErr != nil && serveErr != http.ErrServerClosed {
				t.Errorf("capacity test server: %v", serveErr)
			}
		}(server, listener)
	}
	t.Cleanup(func() {
		for _, conn := range connections {
			if conn != nil {
				_ = conn.Close()
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		for _, server := range servers {
			_ = server.Shutdown(ctx)
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	probeErrors := make(chan error, 1)
	registeredProbes := make(chan healthProbe, runtime.NumCPU()*64)
	completedProbes := make(chan healthProbe, runtime.NumCPU()*64)
	probeJobs := make(chan healthProbe, runtime.NumCPU()*64)
	var requestCount atomic.Uint64
	var requestMaxLatency atomic.Int64
	probeWorkerCount := activeRequestLimit - dialWorkers
	if probeWorkerCount > target {
		probeWorkerCount = target
	}
	if probeWorkerCount < 1 {
		probeWorkerCount = 1
	}
	var probeWorkers sync.WaitGroup
	for range probeWorkerCount {
		probeWorkers.Add(1)
		go func() {
			defer probeWorkers.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case probe := <-probeJobs:
					started := time.Now()
					if !started.Before(probe.due.Add(probeSlack)) {
						select {
						case probeErrors <- fmt.Errorf("connection %d health probe exceeded half the idle timeout", probe.index):
						default:
						}
						cancel()
						return
					}
					if probeErr := requestHealthz(probe.conn, probe.reader, probe.address); probeErr != nil {
						select {
						case probeErrors <- fmt.Errorf("connection %d health request: %w", probe.index, probeErr):
						default:
						}
						cancel()
						return
					}
					finished := time.Now()
					requestCount.Add(1)
					latency := finished.Sub(started)
					for current := requestMaxLatency.Load(); latency.Nanoseconds() > current; current = requestMaxLatency.Load() {
						if requestMaxLatency.CompareAndSwap(current, latency.Nanoseconds()) {
							break
						}
					}
					probe.due = started.Add(probeInterval)
					select {
					case completedProbes <- probe:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}
	schedulerDone := make(chan struct{})
	go func() {
		defer close(schedulerDone)
		queue := make(healthProbeHeap, 0, probeWorkerCount*4)
		heap.Init(&queue)
		var timer *time.Timer
		for {
			var timerC <-chan time.Time
			var jobC chan healthProbe
			var nextProbe healthProbe
			if len(queue) > 0 {
				now := time.Now()
				nextProbe = queue[0]
				if !now.Before(nextProbe.due) {
					if !now.Before(nextProbe.due.Add(probeSlack)) {
						select {
						case probeErrors <- fmt.Errorf("connection %d missed its staggered health interval by %s", nextProbe.index, now.Sub(nextProbe.due).Round(time.Millisecond)):
						default:
						}
						cancel()
						return
					}
					jobC = probeJobs
				} else {
					delay := time.Until(nextProbe.due)
					if timer == nil {
						timer = time.NewTimer(delay)
					} else {
						if !timer.Stop() {
							select {
							case <-timer.C:
							default:
							}
						}
						timer.Reset(delay)
					}
					timerC = timer.C
				}
			}
			select {
			case <-ctx.Done():
				if timer != nil {
					timer.Stop()
				}
				return
			case probe := <-registeredProbes:
				heap.Push(&queue, probe)
			case probe := <-completedProbes:
				heap.Push(&queue, probe)
			case jobC <- nextProbe:
				heap.Pop(&queue)
			case <-timerC:
			}
		}
	}()
	defer func() {
		cancel()
		<-schedulerDone
		probeWorkers.Wait()
	}()

	var next atomic.Int64
	var workers sync.WaitGroup
	openErr := make(chan error, 1)
	for range dialWorkers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for {
				select {
				case <-ctx.Done():
					return
				default:
				}
				index := int(next.Add(1) - 1)
				if index >= target {
					return
				}
				address := listeners[index%len(listeners)].Addr().String()
				sourceIndex := uint32(index%sourceIPCount) + 1
				sourceIP := net.IPv4(127, byte(sourceIndex>>16), byte(sourceIndex>>8), byte(sourceIndex))
				started := time.Now()
				conn, reader, dialErr := openHealthConnection(ctx, address, sourceIP)
				if dialErr != nil {
					select {
					case openErr <- dialErr:
						cancel()
					default:
					}
					return
				}
				connections[index] = conn
				openedAt := time.Now()
				requestCount.Add(1)
				latency := openedAt.Sub(started)
				for current := requestMaxLatency.Load(); latency.Nanoseconds() > current; current = requestMaxLatency.Load() {
					if requestMaxLatency.CompareAndSwap(current, latency.Nanoseconds()) {
						break
					}
				}
				offset := time.Duration(float64(probeInterval) * float64(index) / float64(target))
				select {
				case registeredProbes <- healthProbe{index: index, conn: conn, reader: reader, address: address, due: openedAt.Add(offset)}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	workers.Wait()
	select {
	case probeErr := <-probeErrors:
		t.Fatalf("staggered health probe while opening connections: %v", probeErr)
	default:
	}
	select {
	case openErr := <-openErr:
		t.Fatalf("open idle connection: %v", openErr)
	default:
	}
	if got := next.Load(); got < int64(target) {
		t.Fatalf("opened %d idle connections, want %d", got, target)
	}

	deadline := time.Now().Add(30 * time.Second)
	for accepted.Load() < int64(target) && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if got := accepted.Load(); got != int64(target) {
		t.Fatalf("server retained %d open connections, want %d", got, target)
	}
	runtime.GC()
	var baseline runtime.MemStats
	runtime.ReadMemStats(&baseline)
	baselineGoroutines := runtime.NumGoroutine()
	maxGoroutineGrowth := target / 1000
	if maxGoroutineGrowth < 128 {
		maxGoroutineGrowth = 128
	}
	idleStarted := time.Now()
	holdStartRequests := requestCount.Load()
	checkInterval := time.Minute
	if hold < checkInterval {
		checkInterval = hold
	}
	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()
	holdTimer := time.NewTimer(hold)
	defer holdTimer.Stop()
holdLoop:
	for {
		select {
		case <-holdTimer.C:
			break holdLoop
		case probeErr := <-probeErrors:
			t.Fatalf("per-connection health probes during idle hold: %v", probeErr)
		case <-ticker.C:
			if got := accepted.Load(); got != int64(target) {
				t.Fatalf("open connections after %s = %d, want %d", time.Since(idleStarted).Round(time.Second), got, target)
			}
			select {
			case probeErr := <-probeErrors:
				t.Fatalf("per-connection health probes during idle hold: %v", probeErr)
			default:
			}
			runtime.GC()
			var current runtime.MemStats
			runtime.ReadMemStats(&current)
			if current.HeapAlloc > baseline.HeapAlloc+baseline.HeapAlloc/4+(64<<20) {
				t.Fatalf("heap grew from %d to %d bytes during idle hold", baseline.HeapAlloc, current.HeapAlloc)
			}
			if goroutines := runtime.NumGoroutine(); goroutines > baselineGoroutines+maxGoroutineGrowth {
				t.Fatalf("goroutines grew from %d to %d during idle hold (maximum growth %d)", baselineGoroutines, goroutines, maxGoroutineGrowth)
			}
			t.Logf("idle capacity after %s: open=%d heap=%d bytes system=%d bytes goroutines=%d health_requests=%d max_health_latency=%s", time.Since(idleStarted).Round(time.Second), accepted.Load(), current.HeapAlloc, current.Sys, runtime.NumGoroutine(), requestCount.Load()-holdStartRequests, time.Duration(requestMaxLatency.Swap(0)))
		}
	}
	if got := accepted.Load(); got != int64(target) {
		t.Fatalf("open connections after %s = %d, want %d", time.Since(idleStarted).Round(time.Second), got, target)
	}
	runtime.GC()
	var final runtime.MemStats
	runtime.ReadMemStats(&final)
	if final.HeapAlloc > baseline.HeapAlloc+baseline.HeapAlloc/4+(64<<20) {
		t.Fatalf("heap grew from %d to %d bytes during idle hold", baseline.HeapAlloc, final.HeapAlloc)
	}
	if goroutines := runtime.NumGoroutine(); goroutines > baselineGoroutines+maxGoroutineGrowth {
		t.Fatalf("goroutines grew from %d to %d during idle hold (maximum growth %d)", baselineGoroutines, goroutines, maxGoroutineGrowth)
	}
	t.Logf("idle capacity final after %s: open=%d heap=%d bytes system=%d bytes goroutines=%d health_requests=%d max_health_latency=%s", time.Since(idleStarted).Round(time.Second), accepted.Load(), final.HeapAlloc, final.Sys, runtime.NumGoroutine(), requestCount.Load()-holdStartRequests, time.Duration(requestMaxLatency.Swap(0)))
	cancel()
	<-schedulerDone
	probeWorkers.Wait()
	select {
	case probeErr := <-probeErrors:
		t.Fatalf("per-connection health probes during idle hold: %v", probeErr)
	default:
	}
	if got := requestCount.Load(); got < uint64(target) {
		t.Fatalf("received %d valid health responses, want at least one for each of %d connections", got, target)
	}
}

func openHealthConnection(ctx context.Context, address string, sourceIP net.IP) (net.Conn, *bufio.Reader, error) {
	dialer := net.Dialer{Timeout: 30 * time.Second, KeepAlive: -1, LocalAddr: &net.TCPAddr{IP: sourceIP}}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, nil, err
	}
	reader := bufio.NewReaderSize(conn, 512)
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if err := requestHealthz(conn, reader, address); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return conn, reader, nil
}

func requestHealthz(conn net.Conn, reader *bufio.Reader, address string) error {
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(conn, "GET /server/healthz HTTP/1.1\r\nHost: %s\r\nAccept: application/json\r\nConnection: keep-alive\r\n\r\n", address); err != nil {
		return err
	}
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		return err
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		_ = response.Body.Close()
		return err
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP status %d, want %d", response.StatusCode, http.StatusOK)
	}
	if response.Close {
		return fmt.Errorf("health response closed a keep-alive connection")
	}
	if !json.Valid(body) {
		return fmt.Errorf("health response is not valid JSON")
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return err
	}
	return nil
}
