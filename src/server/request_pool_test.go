package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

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

func TestExternalHTTPConnectionCapacity(t *testing.T) {
	if strings.TrimSpace(os.Getenv("IPGAZE_PERF_CONNECTIONS")) == "" {
		t.Skip("set IPGAZE_PERF_CONNECTIONS to run external capacity acceptance")
	}
	address := strings.TrimSpace(os.Getenv("IPGAZE_PERF_SERVER_ADDRESS"))
	sshTarget := strings.TrimSpace(os.Getenv("IPGAZE_PERF_SERVER_SSH"))
	if address == "" || sshTarget == "" {
		t.Fatal("IPGAZE_PERF_SERVER_ADDRESS and IPGAZE_PERF_SERVER_SSH are required")
	}
	target, err := strconv.Atoi(envDefault("IPGAZE_PERF_CONNECTIONS", "500000"))
	if err != nil || target < 100 || target > 500000 {
		t.Fatalf("IPGAZE_PERF_CONNECTIONS must be in 100..500000, got %q", os.Getenv("IPGAZE_PERF_CONNECTIONS"))
	}
	longSoak := strings.TrimSpace(os.Getenv("IPGAZE_PERF_MODE")) == "soak"
	if longSoak {
		target /= 10
		if target < 1 {
			target = 1
		}
	}
	var sourceIPs []net.IP
	for _, raw := range strings.Split(os.Getenv("IPGAZE_PERF_SOURCE_IPS"), ",") {
		ip := net.ParseIP(strings.TrimSpace(raw)).To4()
		if ip == nil {
			t.Fatalf("invalid IPv4 source address %q", raw)
		}
		sourceIPs = append(sourceIPs, ip)
	}
	if len(sourceIPs) == 0 || target > len(sourceIPs)*64000 {
		t.Fatalf("%d connections require enough configured source IPs (64,000 ports each); got %d", target, len(sourceIPs))
	}
	holdEnv, holdDefault, holdName := "IPGAZE_PERF_HOLD", "3m", "IPGAZE_PERF_HOLD"
	if longSoak {
		holdEnv, holdDefault, holdName = "IPGAZE_PERF_SOAK_HOLD", "24h", "IPGAZE_PERF_SOAK_HOLD"
	}
	hold, err := time.ParseDuration(envDefault(holdEnv, holdDefault))
	if longSoak && (err != nil || hold <= 0 || hold > 24*time.Hour) {
		t.Fatalf("%s must be greater than 0 and at most 24h", holdName)
	}
	if !longSoak && (err != nil || hold < 2*time.Minute || hold > 3*time.Minute) {
		t.Fatalf("%s must be between 2m and 3m", holdName)
	}
	idleTimeout, err := time.ParseDuration(envDefault("IPGAZE_PERF_IDLE_TIMEOUT", "120s"))
	if err != nil || idleTimeout < 2*time.Second {
		t.Fatalf("IPGAZE_PERF_IDLE_TIMEOUT must be at least 2s")
	}
	probeInterval := idleTimeout / 3
	soakTarget := target / 10
	if soakTarget < 1 {
		soakTarget = 1
	}
	connections := make([]net.Conn, target)
	readers := make([]*bufio.Reader, target)
	ctx := context.Background()
	defer func() {
		for _, conn := range connections {
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()
	workers := runtime.NumCPU() * 4
	if workers < 32 {
		workers = 32
	}
	if workers > 512 {
		workers = 512
	}
	dialRange := func(start, end int) {
		for base := start; base < end; base += 5000 {
			batchEnd := min(base+5000, end)
			batchStart := time.Now()
			jobs := make(chan int, workers*4)
			var wg sync.WaitGroup
			var dialErrors atomic.Uint64
			for range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for index := range jobs {
						conn, reader, dialErr := openHealthConnection(ctx, address, sourceIPs[index%len(sourceIPs)])
						if dialErr != nil {
							dialErrors.Add(1)
							continue
						}
						connections[index], readers[index] = conn, reader
					}
				}()
			}
			for index := base; index < batchEnd; index++ {
				jobs <- index
			}
			close(jobs)
			wg.Wait()
			if failed := dialErrors.Load(); failed != 0 {
				t.Fatalf("ramp criterion failed: %d connections did not receive a valid initial health response", failed)
			}
			if batchEnd < end {
				if delay := time.Second - time.Since(batchStart); delay > 0 {
					time.Sleep(delay)
				}
			}
		}
	}
	probeRange := func(start, end int) ([]time.Duration, uint64) {
		jobs := make(chan int, workers*4)
		latencies := make(chan time.Duration, end-start)
		var successes atomic.Uint64
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for index := range jobs {
					started := time.Now()
					if probeErr := requestHealthz(connections[index], readers[index], address); probeErr != nil {
						continue
					}
					successes.Add(1)
					latencies <- time.Since(started)
				}
			}()
		}
		for index := start; index < end; index++ {
			jobs <- index
		}
		close(jobs)
		wg.Wait()
		close(latencies)
		values := make([]time.Duration, 0, end-start)
		for value := range latencies {
			values = append(values, value)
		}
		return values, successes.Load()
	}
	if err := validatePerfSSH(sshTarget); err != nil {
		t.Fatal(err)
	}
	baselineTarget := max(1, target/100)
	t.Logf("acceptance start: target=%d source_addresses=%d workers=%d probe_interval=%s", target, len(sourceIPs), workers, probeInterval)
	dialRange(0, baselineTarget)
	baselineSamples, baselineSuccess := probeRange(0, baselineTarget)
	if baselineSuccess*1000 < uint64(baselineTarget)*999 {
		t.Fatalf("1%% baseline connection criterion failed: valid=%d target=%d", baselineSuccess, baselineTarget)
	}
	baselineP99 := percentile99(baselineSamples)
	if baselineP99 <= 0 {
		t.Fatal("1% baseline latency criterion failed: no measurable p99")
	}
	t.Logf("1%% baseline: connections=%d valid=%d p99=%s", baselineTarget, baselineSuccess, baselineP99)
	if baselineTarget < target {
		time.Sleep(time.Second)
	}
	dialRange(baselineTarget, target)

	if warmup := hold / 10; warmup > 0 {
		time.Sleep(warmup)
	}
	serverMetric, err := collectServerPerfMetrics(sshTarget)
	if err != nil {
		t.Fatalf("server metrics collection failed: %v", err)
	}
	generatorBaseline, err := collectGeneratorPerfMetrics()
	if err != nil {
		t.Fatalf("generator metrics collection failed: %v", err)
	}
	logPerfMetrics(t, "hold-baseline", generatorBaseline, serverMetric)
	holdTrend := newPerfTrend(generatorBaseline, serverMetric)
	holdEnd := time.Now().Add(hold - hold/10)
	holdStarted := time.Now()
	var holdLatencies []time.Duration
	for time.Now().Before(holdEnd) {
		started := time.Now()
		values, successes := probeRange(0, target)
		holdLatencies = append(holdLatencies, values...)
		if successes*1000 < uint64(target)*999 {
			t.Fatalf("hold connection criterion failed: valid=%d target=%d", successes, target)
		}
		if time.Since(started) > probeInterval {
			t.Fatalf("hold probe interval failed: checked %d sockets in %s, must be shorter than half idle timeout", successes, time.Since(started).Round(time.Second))
		}
		if time.Until(holdEnd) > 0 {
			if err := checkPerfMetrics(t, sshTarget, generatorBaseline, serverMetric, "hold", holdTrend); err != nil {
				t.Fatal(err)
			}
			time.Sleep(max(0, probeInterval-time.Since(started)))
		}
	}
	holdP99 := percentile99(holdLatencies)
	if len(holdLatencies) == 0 {
		t.Fatal("hold latency criterion failed: no successful health request samples")
	}
	if holdP99 > baselineP99*2 {
		t.Fatalf("hold latency criterion failed: p99=%s baseline_1pct_p99=%s maximum=%s", holdP99, baselineP99, baselineP99*2)
	}
	if err := checkPerfMetrics(t, sshTarget, generatorBaseline, serverMetric, "hold-end", holdTrend); err != nil {
		t.Fatal(err)
	}
	phaseName := "hold"
	if longSoak {
		phaseName = "24-hour soak"
	}
	holdRate := float64(len(holdLatencies)) / time.Since(holdStarted).Seconds()
	t.Logf("%s passed: target=%d valid_connections=%d p99=%s baseline_1pct_p99=%s requests=%d request_rate=%.1f/s", phaseName, target, target, holdP99, baselineP99, len(holdLatencies), holdRate)
	if longSoak {
		return
	}

	for end := target; end > soakTarget; {
		start := max(soakTarget, end-5000)
		for index := start; index < end; index++ {
			if connections[index] != nil {
				_ = connections[index].Close()
				connections[index] = nil
			}
		}
		end = start
		if end > soakTarget {
			time.Sleep(time.Second)
		}
	}
	soakPhaseStart := time.Now()
	soakEnd := soakPhaseStart.Add(2 * time.Minute)
	soakBaselineTime := soakPhaseStart.Add(12 * time.Second)
	if _, successes := probeRange(0, soakTarget); successes*1000 < uint64(soakTarget)*999 {
		t.Fatalf("soak connection criterion failed after close reclamation: valid=%d target=%d", successes, soakTarget)
	}
	if delay := time.Until(soakBaselineTime); delay > 0 {
		time.Sleep(delay)
	} else {
		t.Fatal("soak warm-up criterion failed: connection reclamation exceeded the 12-second baseline window")
	}
	soakGeneratorBaseline, err := collectGeneratorPerfMetrics()
	if err != nil {
		t.Fatalf("soak generator baseline collection failed: %v", err)
	}
	soakServerBaseline, err := collectServerPerfMetrics(sshTarget)
	if err != nil {
		t.Fatalf("soak server baseline collection failed: %v", err)
	}
	logPerfMetrics(t, "soak-baseline", soakGeneratorBaseline, soakServerBaseline)
	soakTrend := newPerfTrend(soakGeneratorBaseline, soakServerBaseline)
	soakStarted := time.Now()
	var soakLatencies []time.Duration
	for time.Now().Before(soakEnd) {
		started := time.Now()
		values, successes := probeRange(0, soakTarget)
		soakLatencies = append(soakLatencies, values...)
		if successes*1000 < uint64(soakTarget)*999 {
			t.Fatalf("soak connection criterion failed: valid=%d target=%d", successes, soakTarget)
		}
		if time.Since(started) > probeInterval {
			t.Fatalf("soak probe interval failed: checked %d sockets in %s", successes, time.Since(started).Round(time.Second))
		}
		if time.Until(soakEnd) > 0 {
			if err := checkPerfMetrics(t, sshTarget, soakGeneratorBaseline, soakServerBaseline, "soak", soakTrend); err != nil {
				t.Fatal(err)
			}
			time.Sleep(max(0, probeInterval-time.Since(started)))
		}
	}
	if len(soakLatencies) == 0 {
		t.Fatal("soak criterion failed: no successful health request samples")
	}
	if err := checkPerfMetrics(t, sshTarget, soakGeneratorBaseline, soakServerBaseline, "soak-end", soakTrend); err != nil {
		t.Fatal(err)
	}
	soakRate := float64(len(soakLatencies)) / time.Since(soakStarted).Seconds()
	t.Logf("soak passed: target=%d valid_connections=%d p99=%s requests=%d request_rate=%.1f/s", soakTarget, soakTarget, percentile99(soakLatencies), len(soakLatencies), soakRate)
}

func envDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func percentile99(values []time.Duration) time.Duration {
	if len(values) == 0 {
		return 0
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	index := (len(values)*99+99)/100 - 1
	if index >= len(values) {
		index = len(values) - 1
	}
	return values[index]
}

type perfSnapshot struct {
	pid        string
	rssBytes   uint64
	openFDs    uint64
	threads    uint64
	goroutines uint64
	details    string
}

func validatePerfSSH(target string) error {
	if strings.HasPrefix(target, "-") || strings.ContainsAny(target, " \t\r\n") {
		return fmt.Errorf("IPGAZE_PERF_SERVER_SSH must be one user@host or host target")
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		return fmt.Errorf("required ssh client is missing from generator image: %w", err)
	}
	if os.Getenv("SSH_AUTH_SOCK") == "" {
		return fmt.Errorf("SSH_AUTH_SOCK is not available; use an SSH agent and mount its socket into the generator")
	}
	if _, err := os.Stat(os.Getenv("SSH_AUTH_SOCK")); err != nil {
		return fmt.Errorf("SSH_AUTH_SOCK is not accessible: %w", err)
	}
	return nil
}

const serverPerfCommand = `set -eu
pid=$(pgrep -xo ipgaze)
printf 'pid=%s\n' "$pid"
printf 'cpu_count=%s\n' "$(getconf _NPROCESSORS_ONLN)"
awk '/MemTotal:/{print "memory_total_kb=" $2}' /proc/meminfo
awk '/Max open files/{print "fd_limit=" $4}' "/proc/$pid/limits"
awk '/VmRSS:/{print "rss_kb=" $2} /Threads:/{print "threads=" $2}' "/proc/$pid/status"
printf 'open_fds=%s\n' "$(find "/proc/$pid/fd" -mindepth 1 -maxdepth 1 -type l | wc -l)"
for key in fs.file-max net.core.somaxconn net.ipv4.ip_local_port_range net.ipv4.tcp_max_syn_backlog net.ipv4.tcp_tw_reuse; do
  printf 'sysctl_%s=%s\n' "$key" "$(sysctl -n "$key" 2>/dev/null || printf unavailable)"
done`

func collectServerPerfMetrics(target string) (perfSnapshot, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=yes", target, serverPerfCommand)
	output, err := cmd.Output()
	if err != nil {
		return perfSnapshot{}, fmt.Errorf("read-only SSH metrics request failed (target omitted): %w", err)
	}
	values := parsePerfValues(string(output))
	var snapshot perfSnapshot
	snapshot.pid = values["pid"]
	if snapshot.pid == "" {
		return perfSnapshot{}, fmt.Errorf("server metrics did not report the ipgaze process ID")
	}
	var parseErr error
	snapshot.rssBytes, parseErr = parseMetricUint(values, "rss_kb")
	if parseErr != nil {
		return perfSnapshot{}, parseErr
	}
	snapshot.rssBytes *= 1024
	snapshot.openFDs, parseErr = parseMetricUint(values, "open_fds")
	if parseErr != nil {
		return perfSnapshot{}, parseErr
	}
	snapshot.threads, parseErr = parseMetricUint(values, "threads")
	if parseErr != nil {
		return perfSnapshot{}, parseErr
	}
	snapshot.details = strings.TrimSpace(string(output))
	return snapshot, nil
}

func collectGeneratorPerfMetrics() (perfSnapshot, error) {
	pid := strconv.Itoa(os.Getpid())
	status, err := os.ReadFile("/proc/" + pid + "/status")
	if err != nil {
		return perfSnapshot{}, err
	}
	values := parsePerfValues(string(status))
	rssKB, err := parseMetricUint(values, "VmRSS")
	if err != nil {
		return perfSnapshot{}, err
	}
	threads, err := parseMetricUint(values, "Threads")
	if err != nil {
		return perfSnapshot{}, err
	}
	entries, err := os.ReadDir("/proc/" + pid + "/fd")
	if err != nil {
		return perfSnapshot{}, err
	}
	memInfo, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return perfSnapshot{}, err
	}
	sysctls, err := exec.Command("sysctl", "fs.file-max", "net.core.somaxconn", "net.ipv4.ip_local_port_range", "net.ipv4.tcp_max_syn_backlog", "net.ipv4.tcp_tw_reuse").Output()
	if err != nil {
		return perfSnapshot{}, fmt.Errorf("read generator kernel settings: %w", err)
	}
	return perfSnapshot{rssBytes: rssKB * 1024, openFDs: uint64(len(entries)), threads: threads, goroutines: uint64(runtime.NumGoroutine()), details: fmt.Sprintf("cpu_count=%d fd_limit=%s memory=%s kernel_settings=%s", runtime.NumCPU(), currentFDLimit(), strings.TrimSpace(strings.SplitN(string(memInfo), "\n", 2)[0]), strings.ReplaceAll(strings.TrimSpace(string(sysctls)), "\n", ","))}, nil
}

func currentFDLimit() string {
	data, err := os.ReadFile("/proc/self/limits")
	if err != nil {
		return "unavailable"
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Max open files") {
			return strings.TrimSpace(strings.TrimPrefix(line, "Max open files"))
		}
	}
	return "unavailable"
}

func parsePerfValues(raw string) map[string]string {
	values := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			key, value, ok = strings.Cut(line, ":")
		}
		if ok {
			values[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return values
}

func parseMetricUint(values map[string]string, key string) (uint64, error) {
	value := strings.Fields(values[key])
	if len(value) == 0 {
		return 0, fmt.Errorf("required performance metric %q missing", key)
	}
	parsed, err := strconv.ParseUint(value[0], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid performance metric %q: %w", key, err)
	}
	return parsed, nil
}

func logPerfMetrics(t *testing.T, phase string, generator, server perfSnapshot) {
	t.Helper()
	t.Logf("%s metrics generator: %s rss_bytes=%d fds=%d threads=%d goroutines=%d", phase, generator.details, generator.rssBytes, generator.openFDs, generator.threads, generator.goroutines)
	t.Logf("%s metrics server: %s", phase, strings.ReplaceAll(server.details, "\n", " "))
}

type perfTrend struct {
	previous []uint64
	rising   []int
}

func newPerfTrend(generator, server perfSnapshot) *perfTrend {
	return &perfTrend{
		previous: []uint64{generator.rssBytes, generator.openFDs, generator.threads, generator.goroutines, server.rssBytes, server.openFDs, server.threads},
		rising:   make([]int, 7),
	}
}

func checkPerfMetrics(t *testing.T, sshTarget string, generatorBaseline, serverBaseline perfSnapshot, phase string, trend *perfTrend) error {
	t.Helper()
	generator, err := collectGeneratorPerfMetrics()
	if err != nil {
		return fmt.Errorf("%s generator metrics failed: %w", phase, err)
	}
	server, err := collectServerPerfMetrics(sshTarget)
	if err != nil {
		return fmt.Errorf("%s server metrics failed: %w", phase, err)
	}
	for index, item := range []struct {
		name string
		base uint64
		got  uint64
	}{
		{"generator RSS", generatorBaseline.rssBytes, generator.rssBytes},
		{"generator FDs", generatorBaseline.openFDs, generator.openFDs},
		{"generator threads", generatorBaseline.threads, generator.threads},
		{"generator goroutines", generatorBaseline.goroutines, generator.goroutines},
		{"server RSS", serverBaseline.rssBytes, server.rssBytes},
		{"server FDs", serverBaseline.openFDs, server.openFDs},
		{"server threads", serverBaseline.threads, server.threads},
	} {
		if !withinTenPercent(item.base, item.got) {
			return fmt.Errorf("%s %s criterion failed: baseline=%d current=%d (10%% maximum drift)", phase, item.name, item.base, item.got)
		}
		if item.got > trend.previous[index] {
			trend.rising[index]++
		} else {
			trend.rising[index] = 0
		}
		trend.previous[index] = item.got
		if trend.rising[index] >= 3 {
			return fmt.Errorf("%s %s criterion failed: metric rose in three consecutive samples", phase, item.name)
		}
	}
	if server.pid != serverBaseline.pid {
		return fmt.Errorf("%s server restart criterion failed: process ID changed from %s to %s", phase, serverBaseline.pid, server.pid)
	}
	t.Logf("%s metrics sample: generator={%s rss=%d fds=%d threads=%d goroutines=%d} server={pid=%s rss=%d fds=%d threads=%d details=%s}", phase, generator.details, generator.rssBytes, generator.openFDs, generator.threads, generator.goroutines, server.pid, server.rssBytes, server.openFDs, server.threads, strings.ReplaceAll(server.details, "\n", " "))
	return nil
}

func withinTenPercent(baseline, current uint64) bool {
	if baseline == 0 {
		return current == 0
	}
	var difference uint64
	if current > baseline {
		difference = current - baseline
	} else {
		difference = baseline - current
	}
	return difference <= baseline/10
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
