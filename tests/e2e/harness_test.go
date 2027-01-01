//go:build e2e

// Package e2e holds the browser end-to-end suite described in AI.md PART 28
// ("Browser E2E Testing"). It is guarded by the `e2e` build tag so neither
// `go build ./src/...` nor the `make test` commit gate ever compiles it, and
// its only entry point is ./tests/e2e.sh.
package e2e

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/db"
	"github.com/apimgr/ipgaze/src/iputil/geo"
	"github.com/apimgr/ipgaze/src/security"
	"github.com/apimgr/ipgaze/src/server"
	"github.com/apimgr/ipgaze/src/threat"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

// browserUserAgent is a desktop Chrome UA string. The server's content
// negotiation returns plain text to recognized non-interactive HTTP tools
// (curl, wget, Go's default client), so every Tier 1 request that expects
// HTML must present a browser UA.
const e2eOperatorToken = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
const e2ePrometheusToken = "prom_0123456789ABCDEFGHIJKLMNOPQRSTUV"
const e2eGrafanaToken = "graf_0123456789ABCDEFGHIJKLMNOPQRSTUV"
const e2eLokiToken = "loki_0123456789ABCDEFGHIJKLMNOPQRSTUV"

const browserUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"

// perTestBrowserTimeout bounds any single browser-driven test so a hung
// navigation fails the run instead of stalling it.
const perTestBrowserTimeout = 5 * time.Minute

var (
	// baseURL is the http origin of the server under test, e.g.
	// http://127.0.0.1:64123.
	baseURL string
	// browserEndpoint is the Chrome DevTools HTTP endpoint of the Chromium
	// sidecar, e.g. http://127.0.0.1:9222.
	browserEndpoint string
	// artifactDir receives the server log and any failure artifacts. It
	// always lives under the tempdir structure, never the project tree.
	artifactDir string
	e2eDataDir  string
)

// e2eGeoIPDatabase is a valid empty MMDB used to keep the suite independent
// of the live GeoIP release service while exercising enabled GeoIP routes.
//
//go:embed testdata/minimal.mmdb
var e2eGeoIPDatabase []byte

type e2eMapGeoReader struct{}

func (e2eMapGeoReader) Country(net.IP) (geo.Country, error) {
	return geo.Country{Name: "Example", ISO: "EX"}, nil
}

func (e2eMapGeoReader) City(net.IP) (geo.City, error) {
	return geo.City{Name: "Fixture City", CoordinatesAvailable: true, Latitude: 37.7749, Longitude: -122.4194, Timezone: "America/Los_Angeles"}, nil
}

func (e2eMapGeoReader) ASN(net.IP) (geo.ASN, error) {
	return geo.ASN{}, nil
}

func (e2eMapGeoReader) IsEmpty() bool { return false }

func (e2eMapGeoReader) HasCountryDatabase() bool { return true }

func newStatelessFixtureServer(t *testing.T, svc *server.Server) string {
	t.Helper()
	handler := svc.Handler()
	svc.HealthHandler.DBRequired = false
	svc.HealthHandler.DiskRequired = false
	svc.HealthHandler.SchedulerRequired = false
	svc.HealthHandler.RefreshCoreChecks()
	appServer := httptest.NewServer(handler)
	t.Cleanup(appServer.Close)
	return appServer.URL
}

func newMapFixtureServer(t *testing.T) string {
	t.Helper()
	tileServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(tileServer.Close)

	cfg := config.DefaultConfig()
	cfg.ThirdParty.Maps.Enabled = true
	cfg.ThirdParty.Maps.Provider = "custom"
	cfg.ThirdParty.Maps.TileURL = tileServer.URL + "/{z}/{x}/{y}.png"
	cfg.ThirdParty.Maps.Attribution = "Deterministic E2E tile fixture"
	svc := server.NewHTTPServer(e2eMapGeoReader{}, server.NewCache(16))
	svc.LookupAddr = func(net.IP) (string, error) { return "fixture.ptr.example.test", nil }
	svc.SetConfig(cfg)
	return newStatelessFixtureServer(t, svc)
}

func newAnalyticsFixtureServer(t *testing.T) string {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Tracking.Type = "simple"
	svc := server.NewHTTPServer(e2eMapGeoReader{}, server.NewCache(16))
	svc.SetConfig(cfg)
	return newStatelessFixtureServer(t, svc)
}

func newCountryPolicyFixtureServer(t *testing.T) string {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.GeoIP.AllowCountries = []string{"US"}
	cfg.Proxy.Trusted = []string{"127.0.0.1/32"}
	svc := server.NewHTTPServer(e2eMapGeoReader{}, server.NewCache(16))
	svc.SetConfig(cfg)
	svc.SetGeoIPCountries(cfg.GeoIP.ResolvedDenyCountries(), cfg.GeoIP.ResolvedAllowCountries())
	return newStatelessFixtureServer(t, svc)
}

type e2eOverlayStatusProvider struct {
	available bool
	running   bool
	status    string
	hostname  string
}

func (p e2eOverlayStatusProvider) IsAvailable() bool { return p.available }
func (p e2eOverlayStatusProvider) IsRunning() bool   { return p.running }
func (p e2eOverlayStatusProvider) Status() string    { return p.status }
func (p e2eOverlayStatusProvider) GetHostname() string {
	return p.hostname
}

func newOverlayFixtureServer(t *testing.T) string {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Server.Tor.Enabled = true
	cfg.Server.Tor.Expose = true
	cfg.Server.I2P.Enabled = true
	cfg.Server.I2P.Expose = true
	svc := server.NewHTTPServer(e2eMapGeoReader{}, server.NewCache(16))
	svc.SetConfig(cfg)
	svc.SetTorStatus(e2eOverlayStatusProvider{available: true, running: true, status: "running", hostname: "fixtureexample.onion"})
	svc.SetI2PStatus(e2eOverlayStatusProvider{available: true, running: true, status: "running", hostname: "fixtureexample.b32.i2p"})
	return newStatelessFixtureServer(t, svc)
}

func newStoppedOverlayFixtureServer(t *testing.T) string {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Server.Tor.Enabled = true
	cfg.Server.Tor.Expose = true
	cfg.Server.I2P.Enabled = true
	cfg.Server.I2P.Expose = true
	svc := server.NewHTTPServer(e2eMapGeoReader{}, server.NewCache(16))
	svc.SetConfig(cfg)
	svc.SetTorStatus(e2eOverlayStatusProvider{available: true, status: "stopped", hostname: "fixtureexample.onion"})
	svc.SetI2PStatus(e2eOverlayStatusProvider{available: true, status: "stopped", hostname: "fixtureexample.b32.i2p"})
	return newStatelessFixtureServer(t, svc)
}

func newThreatFixtureServer(t *testing.T) string {
	t.Helper()
	fixtureDir := filepath.Join(e2eDataDir, "threat-e2e")
	if err := os.MkdirAll(fixtureDir, 0o700); err != nil {
		t.Fatalf("creating local threat fixture: %v", err)
	}
	files := map[string]string{
		"tor.txt":   "8.8.4.4\n",
		"vpn.txt":   "8.8.8.8\n",
		"proxy.txt": "1.1.1.1\n",
	}
	for name, contents := range files {
		if err := os.WriteFile(filepath.Join(fixtureDir, name), []byte(contents), 0o600); err != nil {
			t.Fatalf("writing local threat fixture %s: %v", name, err)
		}
	}
	lookup := &threat.Lookup{}
	sources := []threat.Source{
		{Name: "e2e-tor", File: "tor.txt", Kind: "tor"},
		{Name: "e2e-vpn", File: "vpn.txt", Kind: "vpn"},
		{Name: "e2e-proxy", File: "proxy.txt", Kind: "proxy"},
	}
	if err := lookup.LoadDir(fixtureDir, sources); err != nil {
		t.Fatalf("loading local threat fixture: %v", err)
	}
	cfg := config.DefaultConfig()
	svc := server.NewHTTPServer(e2eMapGeoReader{}, server.NewCache(16))
	svc.SetConfig(cfg)
	svc.SetThreatLookup(lookup)
	return newStatelessFixtureServer(t, svc)
}

func getCountryPolicyFixturePage(t *testing.T, appURL string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, appURL+"/", nil)
	if err != nil {
		t.Fatalf("building country-policy request: %v", err)
	}
	req.Header.Set("User-Agent", browserUserAgent)
	req.Header.Set("X-Forwarded-For", "8.8.8.8")
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("requesting country-policy fixture: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("reading country-policy fixture: %v", err)
	}
	return response.StatusCode, string(body)
}

func getMapFixturePage(t *testing.T, appURL string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, appURL+"/?ip=8.8.8.8", nil)
	if err != nil {
		t.Fatalf("building deterministic map request: %v", err)
	}
	req.Header.Set("User-Agent", browserUserAgent)
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("requesting deterministic map page: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("reading deterministic map page: %v", err)
	}
	return response.StatusCode, string(body)
}

// axeCore is pinned to axe-core v4.14.1 for repeatable WCAG checks.
// Its MPL-2.0 license is preserved beside the vendored script.
//
//go:embed vendor/axe.min.js
var axeCore string

func TestMain(m *testing.M) {
	code, err := runSuite(m)
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e harness: %v\n", err)
		os.Exit(1)
	}
	os.Exit(code)
}

// runSuite owns the whole harness lifecycle: it allocates an isolated
// filesystem root and port, starts the real server binary, waits for it to
// answer, runs the tests, then tears everything down. Routing every path
// through one call site keeps the deferred teardown reachable.
func runSuite(m *testing.M) (int, error) {
	binary := os.Getenv("IPGAZE_E2E_BINARY")
	if binary == "" {
		return 0, fmt.Errorf("IPGAZE_E2E_BINARY is not set (run this suite through ./tests/e2e.sh)")
	}
	if _, err := os.Stat(binary); err != nil {
		return 0, fmt.Errorf("server binary %q is not usable: %w", binary, err)
	}

	browserEndpoint = strings.TrimSuffix(os.Getenv("IPGAZE_E2E_BROWSER"), "/")
	if browserEndpoint == "" {
		return 0, fmt.Errorf("IPGAZE_E2E_BROWSER is not set (run this suite through ./tests/e2e.sh)")
	}

	root, err := suiteTempRoot()
	if err != nil {
		return 0, err
	}
	artifactDir = filepath.Join(root, "artifacts")
	if err := os.MkdirAll(artifactDir, 0o755); err != nil {
		return 0, err
	}

	// Every outbound dependency is routed to a local deterministic stub so
	// first-run downloads and public-IP discovery work without external access.
	outboundStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "E2E outbound dependency stub", http.StatusBadGateway)
	}))
	defer outboundStub.Close()

	port, err := reserveServerPort()
	if err != nil {
		return 0, err
	}
	baseURL = fmt.Sprintf("http://127.0.0.1:%d", port)

	stop, err := startServer(binary, root, port, outboundStub.URL)
	if err != nil {
		return 0, err
	}
	defer stop()

	if err := waitForBrowser(); err != nil {
		return 0, err
	}

	return m.Run(), nil
}

// suiteTempRoot creates the per-run scratch root under the tempdir structure
// mandated by AI.md PART 28 — ${TMPDIR}/{project_org}/{internal_name}/runs/{run-id}.
func suiteTempRoot() (string, error) {
	if explicit := os.Getenv("IPGAZE_E2E_TMPDIR"); explicit != "" {
		if err := os.MkdirAll(explicit, 0o711); err != nil {
			return "", err
		}
		if err := os.Chmod(explicit, 0o711); err != nil {
			return "", err
		}
		return explicit, nil
	}
	projectTempRoot := os.Getenv("PROJECT_TMP_DIR")
	if projectTempRoot == "" {
		base := os.Getenv("TMPDIR")
		if base == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", fmt.Errorf("resolve home directory for E2E temp root: %w", err)
			}
			base = filepath.Join(home, ".local", "tmp")
		}
		projectTempRoot = filepath.Join(base, "apimgr", "ipgaze")
	}
	parent := filepath.Join(projectTempRoot, "runs")
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return "", err
	}
	root, err := os.MkdirTemp(parent, "ipgaze-")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(root, 0o711); err != nil {
		return "", err
	}
	return root, nil
}

// reserveServerPort picks a free port from the 64000-64999 range AI.md PART 5
// reserves for this project, proving it is bindable before handing it over.
func reserveServerPort() (int, error) {
	source := rand.New(rand.NewSource(time.Now().UnixNano()))
	for attempt := 0; attempt < 200; attempt++ {
		candidate := 64000 + source.Intn(1000)
		listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", candidate))
		if err != nil {
			continue
		}
		if err := listener.Close(); err != nil {
			continue
		}
		return candidate, nil
	}
	return 0, fmt.Errorf("no free port found in the 64000-64999 range")
}

// startServer launches the compiled server with every directory pointed at
// the run's scratch root, so the suite is hermetic and never touches the
// developer's real config or database. The returned closure terminates the
// process group and is safe to call once.
func startServer(binary, root string, port int, outboundStubURL string) (func(), error) {
	dirs := map[string]string{}
	for _, name := range []string{"config", "data", "cache", "logs", "backups"} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(path, 0o755); err != nil {
			return nil, err
		}
		dirs[name] = path
	}
	e2eDataDir = dirs["data"]
	if err := seedE2ESecurityData(dirs["data"]); err != nil {
		return nil, err
	}
	if err := seedE2ECLIBinary(dirs["data"]); err != nil {
		return nil, err
	}
	if err := writeE2EServerConfig(dirs["config"]); err != nil {
		return nil, err
	}

	logPath := filepath.Join(artifactDir, "server.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		return nil, err
	}

	cmd := exec.Command(binary,
		"--config", dirs["config"],
		"--data", dirs["data"],
		"--cache", dirs["cache"],
		"--log", dirs["logs"],
		"--backup", dirs["backups"],
		"--address", "127.0.0.1",
		"--port", fmt.Sprintf("%d", port),
		"--debug",
	)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Env = append(os.Environ(), "NO_COLOR=1", "MODE=production", "DOMAIN=e2e.example.com", "DATA_DIR="+dirs["data"], "DATABASE_DIR="+filepath.Join(dirs["data"], "db", "sqlite"),
		"HTTP_PROXY="+outboundStubURL, "HTTPS_PROXY="+outboundStubURL,
		"http_proxy="+outboundStubURL, "https_proxy="+outboundStubURL,
		"NO_PROXY=localhost,127.0.0.1,::1", "no_proxy=localhost,127.0.0.1,::1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		logFile.Close()
		return nil, fmt.Errorf("starting %s: %w", binary, err)
	}

	stop := func() {
		if cmd.Process != nil {
			syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
			done := make(chan struct{})
			go func() {
				cmd.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				<-done
			}
		}
		logFile.Close()
	}

	if err := waitForServer(); err != nil {
		stop()
		return nil, fmt.Errorf("%w (server log: %s)", err, logPath)
	}
	return stop, nil
}

func seedE2ECLIBinary(dataDir string) error {
	const filename = "ipgaze-cli-linux-amd64"
	const version = "1.2.3"
	directory := filepath.Join(dataDir, "cli")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create E2E CLI fixture directory: %w", err)
	}
	binary := []byte("deterministic E2E CLI fixture")
	if err := os.WriteFile(filepath.Join(directory, filename), binary, 0o600); err != nil {
		return fmt.Errorf("write E2E CLI fixture: %w", err)
	}
	if err := os.WriteFile(filepath.Join(directory, "version.txt"), []byte(version+"\n"), 0o600); err != nil {
		return fmt.Errorf("write E2E CLI fixture version: %w", err)
	}
	digest := sha256.Sum256(binary)
	checksum := hex.EncodeToString(digest[:]) + "  " + filename + "\n"
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(checksum), 0o600); err != nil {
		return fmt.Errorf("write E2E CLI fixture checksum: %w", err)
	}
	return nil
}

func seedSecurityReportStatusRoute() (route string, err error) {
	if e2eDataDir == "" {
		return "", fmt.Errorf("E2E data directory is not initialized")
	}
	databaseDir := filepath.Join(e2eDataDir, "db", "sqlite")
	if err := os.MkdirAll(databaseDir, 0o700); err != nil {
		return "", fmt.Errorf("create E2E status-report database directory: %w", err)
	}
	store, err := db.OpenSQLite(filepath.Join(databaseDir, "server.db"))
	if err != nil {
		return "", fmt.Errorf("open E2E status-report database: %w", err)
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close E2E status-report database: %w", closeErr)
		}
	}()
	if err := db.EnsureSchema(store); err != nil {
		return "", fmt.Errorf("ensure E2E status-report schema: %w", err)
	}
	trackingID, err := security.NewSecurityTrackingID()
	if err != nil {
		return "", err
	}
	token, tokenHash, err := security.NewSecurityAccessToken()
	if err != nil {
		return "", err
	}
	if err := security.StoreSecurityReport(store, security.SecurityReportMetadata{
		TrackingID: trackingID, Ciphertext: []byte("E2E encrypted report fixture"), Encryption: "aes-256-gcm",
		Severity: "high", AffectedComponent: "E2E fixture", AccessTokenHash: tokenHash,
	}); err != nil {
		return "", fmt.Errorf("seed E2E status-report record: %w", err)
	}
	return "/server/security/report/" + trackingID + "?token=" + token, nil
}

func seedE2ESecurityData(dataDir string) error {
	databaseDir := filepath.Join(dataDir, "db", "sqlite")
	if err := os.MkdirAll(databaseDir, 0o700); err != nil {
		return fmt.Errorf("create E2E security database directory: %w", err)
	}
	store, err := db.OpenSQLite(filepath.Join(databaseDir, "server.db"))
	if err != nil {
		return fmt.Errorf("open E2E security database: %w", err)
	}
	if err := db.EnsureSchema(store); err != nil {
		store.Close()
		return fmt.Errorf("ensure E2E security schema: %w", err)
	}
	if _, err := security.CurrentSecurityID(store, time.Now()); err != nil {
		store.Close()
		return fmt.Errorf("seed E2E security id: %w", err)
	}
	if err := store.Close(); err != nil {
		return fmt.Errorf("close E2E security database: %w", err)
	}

	geoIPDir := filepath.Join(dataDir, "security", "geoip")
	if err := os.MkdirAll(geoIPDir, 0o700); err != nil {
		return fmt.Errorf("create E2E GeoIP fixture directory: %w", err)
	}
	for _, name := range []string{"origin-asn.mmdb", "user-country.mmdb", "dbip-city-ipv4.mmdb", "dbip-city-ipv6.mmdb"} {
		if err := os.WriteFile(filepath.Join(geoIPDir, name), e2eGeoIPDatabase, 0o600); err != nil {
			return fmt.Errorf("seed E2E GeoIP fixture %s: %w", name, err)
		}
	}
	threatDir := filepath.Join(dataDir, "security", "threat")
	if err := os.MkdirAll(threatDir, 0o700); err != nil {
		return fmt.Errorf("create E2E threat fixture directory: %w", err)
	}
	for _, name := range []string{"tor_exit.txt", "vpn_ipv4.txt", "vpn_ipv6.txt", "proxy_socks.txt", "proxy_http.txt"} {
		if err := os.WriteFile(filepath.Join(threatDir, name), nil, 0o600); err != nil {
			return fmt.Errorf("seed E2E threat fixture %s: %w", name, err)
		}
	}
	return nil
}

// writeE2EServerConfig raises request ceilings for the many-route browser
// suite, isolates expected auth failures from unrelated page checks, and
// enables the optional root health endpoint in its isolated server.
func writeE2EServerConfig(configDir string) error {
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0o700); err != nil {
		return fmt.Errorf("create E2E config drop-in directory: %w", err)
	}
	content := []byte(fmt.Sprintf("server:\n  operator_token: %s\n  debug:\n    runtime_endpoints: true\n  healthz:\n    root:\n      enabled: true\n  rate_limit:\n    read:\n      requests: 10000\n      window: 60\n    write:\n      requests: 10000\n      window: 60\n    health:\n      requests: 10000\n      window: 60\n    strict:\n      requests: 10000\n      window: 60\n    auth_failures:\n      requests: 10000\n      window: 60\n      prefix_requests: 10000\n      global_requests: 10000\n    global_burst: 20000\ncontact:\n  antispam:\n    per_ip: 100\n    per_email: 100\n    global: 1000\nweb:\n  reports:\n    rate_limit_per_minute: 1000\n    rate_limit_per_ip_burst: 100\nproxy:\n  trusted: [127.0.0.1/32]\nmetrics:\n  enabled: true\n  prometheus:\n    token: %s\n  grafana:\n    token: %s\n  loki:\n    token:\n      pull: %s\n", e2eOperatorToken, e2ePrometheusToken, e2eGrafanaToken, e2eLokiToken))
	if err := os.WriteFile(filepath.Join(dropInDir, "e2e.yml"), content, 0o600); err != nil {
		return fmt.Errorf("write E2E server config: %w", err)
	}
	return nil
}

// waitForServer polls the health endpoint until the server answers or the
// budget runs out.
func waitForServer() error {
	deadline := time.Now().Add(60 * time.Second)
	client := &http.Client{Timeout: 2 * time.Second}
	var lastErr error
	for time.Now().Before(deadline) {
		res, err := client.Get(baseURL + "/server/healthz")
		if err == nil {
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return nil
			}
			lastErr = fmt.Errorf("health endpoint returned %d", res.StatusCode)
		} else {
			lastErr = err
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("server did not become healthy at %s: %v", baseURL, lastErr)
}

// waitForBrowser polls the Chromium sidecar's DevTools endpoint so the first
// browser test does not race the container's startup.
func waitForBrowser() error {
	deadline := time.Now().Add(60 * time.Second)
	client := &http.Client{Timeout: 2 * time.Second}
	var lastErr error
	for time.Now().Before(deadline) {
		res, err := client.Get(browserEndpoint + "/json/version")
		if err == nil {
			var payload map[string]any
			decodeErr := json.NewDecoder(res.Body).Decode(&payload)
			res.Body.Close()
			if decodeErr == nil && payload["webSocketDebuggerUrl"] != nil {
				return nil
			}
			lastErr = fmt.Errorf("devtools endpoint returned no webSocketDebuggerUrl")
		} else {
			lastErr = err
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("chromium sidecar not reachable at %s: %v", browserEndpoint, lastErr)
}

// newBrowserContext opens a fresh tab on the Chromium sidecar. Each test gets
// its own tab so cookies set by one test (theme, lang) never leak into
// another.
func newBrowserContext(t *testing.T) context.Context {
	return newBrowserContextWithTimeout(t, perTestBrowserTimeout)
}

func newBrowserContextWithTimeout(t *testing.T, timeout time.Duration) context.Context {
	t.Helper()
	allocCtx, cancelAlloc := chromedp.NewRemoteAllocator(context.Background(), browserEndpoint)
	tabCtx, cancelTab := chromedp.NewContext(allocCtx, chromedp.WithNewBrowserContext())
	timeoutCtx, cancelTimeout := context.WithTimeout(tabCtx, timeout)
	t.Cleanup(func() {
		cancelTimeout()
		cancelTab()
		cancelAlloc()
	})
	if err := chromedp.Run(timeoutCtx, emulation.SetUserAgentOverride(browserUserAgent).WithAcceptLanguage("en-US,en;q=0.9")); err != nil {
		t.Fatalf("setting isolated browser language: %v", err)
	}
	return timeoutCtx
}

func setBrowserPreferenceConsent(t *testing.T, ctx context.Context) {
	t.Helper()
	consent := `%7B%22essential%22%3Atrue%2C%22preferences%22%3Atrue%2C%22analytics%22%3Atrue%2C%22timestamp%22%3A1%7D`
	if err := chromedp.Run(ctx, network.SetCookie("cookie_consent", consent).WithURL(baseURL)); err != nil {
		t.Fatalf("setting browser preference consent: %v", err)
	}
}

// saveArtifact writes a browser artifact (page HTML, a screenshot) into the
// run's artifact directory and reports where it landed.
func saveArtifact(t *testing.T, name string, content []byte) {
	t.Helper()
	path := filepath.Join(artifactDir, name)
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Logf("could not write artifact %s: %v", path, err)
		return
	}
	t.Logf("browser artifact written to %s", path)
}

// browserRequest performs a plain HTTP request that looks like a browser:
// HTML-preferring Accept, English Accept-Language and a desktop Chrome UA.
// Redirects are never followed so status-code assertions stay exact.
func browserRequest(t *testing.T, method, path string, header http.Header) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, baseURL+path, nil)
	if err != nil {
		t.Fatalf("building request for %s: %v", path, err)
	}
	req.Header.Set("User-Agent", browserUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	for key, values := range header {
		req.Header.Del(key)
		for _, value := range values {
			req.Header.Add(key, value)
		}
	}
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("requesting %s: %v", path, err)
	}
	return res
}

// getBody fetches a path as a browser would and returns status and body.
func getBody(t *testing.T, path string, header http.Header) (int, string, http.Header) {
	t.Helper()
	res := browserRequest(t, http.MethodGet, path, header)
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("reading body of %s: %v", path, err)
	}
	return res.StatusCode, string(body), res.Header
}

// mustContain fails the test when needle is absent from haystack, dumping the
// page to the artifact directory so the failure can be inspected.
func mustContain(t *testing.T, artifact, haystack, needle, what string) {
	t.Helper()
	if strings.Contains(haystack, needle) {
		return
	}
	saveArtifact(t, artifact, []byte(haystack))
	t.Errorf("%s: expected to find %q", what, needle)
}
