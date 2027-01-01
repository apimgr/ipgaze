// Package threat downloads and manages VPN, proxy, and Tor exit-node IP lists.
// Lists are stored in {dataDir}/security/threat/ and updated daily via the scheduler.
// Detection is purely local — no external API calls at request time.
package threat

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/ipgaze/src/common/httpretry"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/sourcehealth"
	"github.com/apimgr/ipgaze/src/tor"
)

const (
	downloadTimeout = 2 * time.Minute
	maxSourceAge    = 72 * time.Hour
)

// Source describes one threat intelligence data source.
type Source struct {
	// Name is a short identifier used in log messages.
	Name string
	// URL is the plain-text CIDR/IP list to download.
	URL string
	// File is the local filename within the data directory.
	File string
	// Kind classifies the source (tor, vpn, proxy) for Lookup routing.
	Kind string
}

// DefaultSources are the built-in threat intelligence sources.
// All are freely available without an API key.
var DefaultSources = []Source{
	{
		Name: "tor_exit",
		URL:  "https://check.torproject.org/torbulkexitlist",
		File: "tor_exit.txt",
		Kind: "tor",
	},
	{
		Name: "vpn_ipv4",
		URL:  "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt",
		File: "vpn_ipv4.txt",
		Kind: "vpn",
	},
	{
		Name: "vpn_ipv6",
		URL:  "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv6.txt",
		File: "vpn_ipv6.txt",
		Kind: "vpn",
	},
	{
		Name: "proxy_socks",
		URL:  "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/socks_proxy_7d.ipset",
		File: "proxy_socks.txt",
		Kind: "proxy",
	},
	{
		Name: "proxy_http",
		URL:  "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
		File: "proxy_http.txt",
		Kind: "proxy",
	},
}

// Manager handles downloading and storing threat intelligence lists.
type Manager struct {
	dataDir string
	sources []Source
}

// NewManager creates a new threat intelligence manager.
// dataDir should be {data_dir}/security/threat/.
func NewManager(dataDir string, sources []Source) *Manager {
	if len(sources) == 0 {
		sources = DefaultSources
	}
	return &Manager{dataDir: dataDir, sources: sources}
}

// Initialize downloads any missing lists and returns a populated Lookup.
// Missing files are downloaded; existing files are not re-downloaded at startup
// (the scheduler handles daily refreshes).
func (m *Manager) Initialize() (*Lookup, error) {
	if err := os.MkdirAll(m.dataDir, 0o755); err != nil {
		return nil, fmt.Errorf("threat: create dir: %w", err)
	}

	client := tor.NewHTTPClient(downloadTimeout)

	for _, src := range m.sources {
		dest := filepath.Join(m.dataDir, src.File)
		if _, err := os.Stat(dest); os.IsNotExist(err) {
			log.Printf("threat: %s not found, downloading...", src.Name)
			if err := download(client, src.Name, src.URL, dest, src.Kind); err != nil {
				if _, gone := sourcehealth.Status("threat_" + src.Name); !gone {
					log.Printf("threat: warning: failed to download %s: %v", src.Name, err)
				}
			} else {
				log.Printf("threat: downloaded %s", src.Name)
			}
		}
	}

	lk := &Lookup{}
	if err := lk.LoadDir(m.dataDir, m.sources); err != nil {
		return lk, fmt.Errorf("threat: load: %w", err)
	}
	return lk, nil
}

// HealthStatus reports cached source availability and freshness without network requests.
func (m *Manager) HealthStatus(id string) string {
	if status, ok := sourcehealth.Status("threat_" + id); ok {
		return status
	}
	for _, source := range m.sources {
		if source.Name == id {
			info, err := os.Stat(filepath.Join(m.dataDir, source.File))
			if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
				return "degraded"
			}
			updated, err := readSourceFreshness(m.dataDir, source.Name)
			if err != nil || time.Since(updated) > maxSourceAge || updated.After(time.Now().Add(time.Minute)) {
				return "degraded"
			}
			return "ok"
		}
	}
	return "error"
}

// Update downloads all configured sources unconditionally and reloads the given Lookup.
// Called by the application when threat data is explicitly refreshed.
func (m *Manager) Update(lk *Lookup) error {
	return m.UpdateContext(context.Background(), lk)
}

// UpdateContext downloads configured sources until the caller's run context expires.
func (m *Manager) UpdateContext(ctx context.Context, lk *Lookup) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.MkdirAll(m.dataDir, 0o755); err != nil {
		return fmt.Errorf("threat: create dir: %w", err)
	}

	client := tor.NewHTTPClient(downloadTimeout)
	var lastErr error
	for _, src := range m.sources {
		if err := ctx.Err(); err != nil {
			return err
		}
		dest := filepath.Join(m.dataDir, src.File)
		if err := downloadContext(ctx, client, src.Name, src.URL, dest, src.Kind); err != nil {
			if status, permanent := sourcehealth.Status("threat_" + src.Name); !permanent || status != "error" {
				sourcehealth.MarkDegraded("threat_" + src.Name)
				log.Printf("threat: failed to download %s: %v", src.Name, err)
			}
			lastErr = err
		} else {
			log.Printf("threat: updated %s", src.Name)
		}
	}

	if err := lk.LoadDirContext(ctx, m.dataDir, m.sources); err != nil {
		return fmt.Errorf("threat: reload after update: %w", err)
	}
	return lastErr
}

// download fetches url and writes it atomically to dest (write to temp then rename).
func download(client *http.Client, id, url, dest, kind string) error {
	return downloadContext(context.Background(), client, id, url, dest, kind)
}

func downloadContext(ctx context.Context, client *http.Client, id, url, dest, kind string) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		sourcehealth.MarkDegraded("threat_" + id)
		return fmt.Errorf("threat: source %s has an invalid configured URL", id)
	}
	request.Header.Set("User-Agent", commonversion.ServerUserAgent())
	resp, err := httpretry.Do(ctx, client, request, 3, time.Second, true)
	if err != nil {
		sourcehealth.MarkDegraded("threat_" + id)
		return fmt.Errorf("threat: download source %s: %w", id, sourcehealth.RedactError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		sourceID := "threat_" + id
		if !sourcehealth.MarkGone(sourceID, url, resp.StatusCode, "error") {
			if !sourcehealth.MarkConfigurationFailure(sourceID, url, resp.StatusCode) {
				sourcehealth.MarkDegraded(sourceID)
			}
		}
		return fmt.Errorf("HTTP %d for threat source %s", resp.StatusCode, id)
	}
	// Cap at 50 MB to prevent unbounded reads.
	limited := io.LimitReader(resp.Body, 50*1024*1024)
	data, err := io.ReadAll(limited)
	if err != nil {
		sourcehealth.MarkDegraded("threat_" + id)
		return err
	}
	if err := ctx.Err(); err != nil {
		sourcehealth.MarkDegraded("threat_" + id)
		return err
	}
	if !validThreatList(data, kind) {
		sourcehealth.MarkDegraded("threat_" + id)
		return fmt.Errorf("threat: source %s returned no valid entries", id)
	}
	// Write atomically via a temp file in the same directory.
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		sourcehealth.MarkDegraded("threat_" + id)
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		sourcehealth.MarkDegraded("threat_" + id)
		return err
	}
	if err := writeSourceFreshness(filepath.Dir(dest), id, time.Now().UTC()); err != nil {
		sourcehealth.MarkDegraded("threat_" + id)
		return fmt.Errorf("threat: write freshness marker for %s: %w", id, err)
	}
	sourcehealth.Clear("threat_" + id)
	return nil
}

func validThreatList(data []byte, kind string) bool {
	if len(data) == 0 || kind == "" {
		return false
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if index := strings.IndexAny(line, " \t"); index != -1 {
			line = strings.TrimSpace(line[:index])
		}
		if strings.Contains(line, "/") {
			if _, _, err := net.ParseCIDR(line); err == nil {
				return true
			}
			continue
		}
		if net.ParseIP(line) != nil {
			return true
		}
		if kind == "proxy" {
			address := line
			if separator := strings.LastIndex(address, "@"); separator >= 0 {
				address = address[separator+1:]
			}
			if host, _, err := net.SplitHostPort(address); err == nil && net.ParseIP(host) != nil {
				return true
			}
		}
	}
	return false
}

func writeSourceFreshness(dir, id string, updated time.Time) error {
	path := filepath.Join(dir, id+".last_updated")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(updated.UTC().Format(time.RFC3339)+"\n"), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readSourceFreshness(dir, id string) (time.Time, error) {
	data, err := os.ReadFile(filepath.Join(dir, id+".last_updated"))
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
}

// kindSet holds the parsed entries for one threat kind (tor/vpn/proxy).
type kindSet struct {
	nets    []*net.IPNet
	singles []net.IP
}

// contains returns true if ip is covered by any entry in the set.
func (ks *kindSet) contains(ip net.IP) bool {
	for _, n := range ks.nets {
		if n.Contains(ip) {
			return true
		}
	}
	for _, s := range ks.singles {
		if s.Equal(ip) {
			return true
		}
	}
	return false
}

// Lookup holds in-memory threat data loaded from disk.
// Call LoadDir to populate; call IsTor/IsVPN/IsProxy to query.
type Lookup struct {
	mu    sync.RWMutex
	tor   kindSet
	vpn   kindSet
	proxy kindSet
}

// LoadDir reads all source files from dir and rebuilds the in-memory tables.
// sources controls which file maps to which kind; the map is replaced atomically.
func (l *Lookup) LoadDir(dir string, sources []Source) error {
	return l.LoadDirContext(context.Background(), dir, sources)
}

// LoadDirContext rebuilds lookup data while honoring the caller's deadline.
func (l *Lookup) LoadDirContext(ctx context.Context, dir string, sources []Source) error {
	var tor, vpn, proxy kindSet

	for _, src := range sources {
		if err := ctx.Err(); err != nil {
			return err
		}
		path := filepath.Join(dir, src.File)
		if err := parseFileContext(ctx, path, src.Kind, &tor, &vpn, &proxy); err != nil {
			// Non-fatal: log and continue — partial data beats no data.
			log.Printf("threat: load %s: %v", src.File, err)
		}
	}

	l.mu.Lock()
	l.tor = tor
	l.vpn = vpn
	l.proxy = proxy
	l.mu.Unlock()
	return nil
}

func parseFileContext(ctx context.Context, path, kind string, tor, vpn, proxy *kindSet) (retErr error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer func() {
		retErr = errors.Join(retErr, f.Close())
	}()

	var target *kindSet
	switch kind {
	case "tor":
		target = tor
	case "vpn":
		target = vpn
	case "proxy":
		target = proxy
	default:
		return fmt.Errorf("unknown kind %q", kind)
	}

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		// Strip inline comments.
		if idx := strings.IndexAny(line, " \t"); idx != -1 {
			line = strings.TrimSpace(line[:idx])
		}
		if strings.Contains(line, "/") {
			_, ipnet, err := net.ParseCIDR(line)
			if err == nil {
				target.nets = append(target.nets, ipnet)
			}
		} else {
			ip := net.ParseIP(line)
			if ip == nil && kind == "proxy" {
				address := line
				if separator := strings.LastIndex(address, "@"); separator >= 0 {
					address = address[separator+1:]
				}
				if host, _, err := net.SplitHostPort(address); err == nil {
					ip = net.ParseIP(host)
				}
			}
			if ip != nil {
				target.singles = append(target.singles, ip)
			}
		}
	}
	return scanner.Err()
}

// IsTor returns true when ip is a known Tor exit node.
func (l *Lookup) IsTor(ip net.IP) bool {
	if ip == nil {
		return false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.tor.contains(ip)
}

// IsVPN returns true when ip belongs to a known VPN provider address range.
func (l *Lookup) IsVPN(ip net.IP) bool {
	if ip == nil {
		return false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.vpn.contains(ip)
}

// IsProxy returns true when ip is a known open or data-centre proxy.
func (l *Lookup) IsProxy(ip net.IP) bool {
	if ip == nil {
		return false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.proxy.contains(ip)
}
