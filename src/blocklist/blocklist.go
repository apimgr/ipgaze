// Package blocklist downloads and manages IP/domain blocklists for ipgaze.
// Blocklists are stored in {dataDir}/security/blocklists/ and updated daily.
package blocklist

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/ipgaze/src/common/httpretry"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/apimgr/ipgaze/src/sourcehealth"
	"github.com/apimgr/ipgaze/src/tor"
)

// DefaultSources are the built-in blocklist sources.
var DefaultSources = []Source{
	{
		Name: "firehol_level1",
		Type: "ip",
		URL:  "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
		File: "firehol_level1.txt",
	},
}

const maxBlocklistAge = 72 * time.Hour

type blocklistLookup func(context.Context, string) ([]net.IP, error)
type blocklistDial func(context.Context, string, string) (net.Conn, error)

var blockedBlocklistPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("100.100.100.200/32"),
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

func isBlockedBlocklistIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
		return true
	}
	for _, prefix := range blockedBlocklistPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func lookupBlocklistIPs(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

func dialBlocklist(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	return dialer.DialContext(ctx, network, address)
}

// newBlocklistHTTPClient resolves every source URL and redirect once, validates
// every answer, and pins the transport dial to the approved address. The
// underlying Tor dialer remains in use when server-wide Tor routing is enabled.
func newBlocklistHTTPClient(rawURL string, timeout time.Duration, lookup blocklistLookup, dial blocklistDial) (*http.Client, error) {
	return newBlocklistHTTPClientContext(context.Background(), rawURL, timeout, lookup, dial)
}

func newBlocklistHTTPClientContext(ctx context.Context, rawURL string, timeout time.Duration, lookup blocklistLookup, dial blocklistDial) (*http.Client, error) {
	pins := make(map[string][]net.IP)
	var pinsMu sync.RWMutex
	setPins := func(u *url.URL, ips []net.IP) {
		pinsMu.Lock()
		pins[blocklistPinKey(u)] = ips
		pinsMu.Unlock()
	}
	resolveAndPin := func(ctx context.Context, u *url.URL) error {
		if u == nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
			return errors.New("blocklist source must be a valid HTTPS URL")
		}
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || host == "metadata" {
			return errors.New("blocklist source hostname is local or internal")
		}
		var ips []net.IP
		if ip := net.ParseIP(host); ip != nil {
			ips = []net.IP{ip}
		} else {
			var err error
			ips, err = lookup(ctx, host)
			if err != nil {
				return errors.New("blocklist source DNS lookup failed")
			}
		}
		if len(ips) == 0 {
			return errors.New("blocklist source DNS lookup returned no addresses")
		}
		for _, ip := range ips {
			if isBlockedBlocklistIP(ip) {
				return errors.New("blocklist source resolves to a prohibited address")
			}
		}
		setPins(u, ips)
		return nil
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("invalid blocklist source URL")
	}
	if lookup == nil {
		lookup = lookupBlocklistIPs
	}
	if dial == nil {
		dial = dialBlocklist
	}
	if err := resolveAndPin(ctx, parsed); err != nil {
		return nil, err
	}
	shared := tor.NewHTTPClient(timeout)
	base, ok := shared.Transport.(*http.Transport)
	if !ok {
		base, _ = http.DefaultTransport.(*http.Transport)
	}
	transport := base.Clone()
	transport.Proxy = nil
	baseDial := transport.DialContext
	if dial != nil {
		baseDial = dial
	}
	if baseDial == nil {
		baseDial = dialBlocklist
	}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, errors.New("invalid blocklist destination")
		}
		pinsMu.RLock()
		ips := pins[blocklistPinKeyHost(host, port)]
		pinsMu.RUnlock()
		if len(ips) == 0 {
			return nil, errors.New("blocklist destination was not validated")
		}
		var lastErr error
		for _, ip := range ips {
			if isBlockedBlocklistIP(ip) {
				return nil, errors.New("blocklist destination resolves to a prohibited address")
			}
			conn, err := baseDial(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many blocklist redirects")
			}
			if err := resolveAndPin(req.Context(), req.URL); err != nil {
				return errors.New("blocklist redirect destination refused")
			}
			return nil
		},
	}, nil
}

func blocklistPinKey(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return blocklistPinKeyHost(u.Hostname(), port)
}

func blocklistPinKeyHost(host, port string) string {
	return strings.ToLower(strings.TrimSuffix(host, ".")) + ":" + port
}

// Source describes one blocklist data source.
type Source struct {
	Name   string
	Type   string
	URL    string
	File   string
	Format string
}

// Manager manages blocklist downloads and storage.
type blocklistManager struct {
	dataDir string
	sources []Source
	// testHTTPClient lets package tests serve fixture lists from loopback.
	testHTTPClient *http.Client
}

// NewBlocklistManager creates a new blocklist manager. dataDir should be {data_dir}/security/blocklists/.
func NewBlocklistManager(dataDir string, sources []Source) *blocklistManager {
	if len(sources) == 0 {
		sources = DefaultSources
	}
	return &blocklistManager{dataDir: dataDir, sources: sources}
}

// Update downloads all configured blocklist sources. Errors are logged but not fatal.
func (m *blocklistManager) Update(force ...bool) error {
	return m.UpdateContext(context.Background(), force...)
}

// UpdateContext downloads configured blocklists until ctx is cancelled.
func (m *blocklistManager) UpdateContext(ctx context.Context, force ...bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := os.MkdirAll(m.dataDir, 0o755); err != nil {
		return fmt.Errorf("blocklist: create dir: %w", err)
	}
	var lastErr error
	for _, src := range m.sources {
		if err := ctx.Err(); err != nil {
			return errors.Join(lastErr, err)
		}
		if len(force) == 0 || !force[0] {
			allowed, err := m.updateAllowed(src)
			if err != nil {
				sourcehealth.MarkDegraded("blocklist_" + src.Name)
				lastErr = errors.Join(lastErr, err)
				continue
			}
			if !allowed {
				continue
			}
		}
		if err := m.recordUpdateAttempt(src); err != nil {
			sourcehealth.MarkDegraded("blocklist_" + src.Name)
			lastErr = errors.Join(lastErr, fmt.Errorf("blocklist %s: record update attempt: %w", src.Name, err))
			continue
		}
		client := m.testHTTPClient
		if client == nil {
			var err error
			client, err = newBlocklistHTTPClientContext(ctx, src.URL, 2*time.Minute, lookupBlocklistIPs, nil)
			if err != nil {
				sourcehealth.MarkDegraded("blocklist_" + src.Name)
				lastErr = fmt.Errorf("blocklist %s: failed to prepare source request (%T)", src.Name, err)
				continue
			}
		}
		if err := m.downloadContext(ctx, client, src); err != nil {
			sourcehealth.MarkDegraded("blocklist_" + src.Name)
			if _, gone := sourcehealth.Status("blocklist_" + src.Name); !gone {
				log.Printf("blocklist: failed to download %s: %v", src.Name, err)
			}
			lastErr = err
		} else {
			log.Printf("blocklist: updated %s", src.Name)
		}
	}
	return lastErr
}

// Lookup holds a loaded in-memory copy of all blocklist CIDRs/IPs.
// Call LoadDir to populate from disk; call Contains to check an IP.
type Lookup struct {
	mu            sync.RWMutex
	nets          []*net.IPNet
	singles       []net.IP
	domains       []string
	domainSources map[string][]string
	health        map[string]string
	healthUpdated map[string]time.Time
	skipped       map[string]int
	ruleCounts    map[string]int
}

// SourceSummary contains public-safe metadata about one loaded blocklist.
type SourceSummary struct {
	ID        string    `json:"id"`
	RuleCount int       `json:"rule_count"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Summary reports loaded blocklist source metadata without exposing rules.
type Summary struct {
	Sources    []SourceSummary `json:"sources"`
	TotalRules int             `json:"total_rules"`
}

// LoadDir reads all .txt files in dir and parses each non-comment line as an
// IP address or CIDR block. Existing data is replaced atomically.
func (l *Lookup) LoadDir(dir string) error {
	return l.loadDirWithTypes(dir, nil)
}

func (l *Lookup) loadDirWithTypes(dir string, sourceTypes map[string]string) error {
	return l.LoadDirWithConfig(dir, sourceTypes, nil)
}

func (l *Lookup) LoadDirWithConfig(dir string, sourceTypes, sourceFormats map[string]string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			// nothing to load yet
			return nil
		}
		return err
	}

	var nets []*net.IPNet
	var singles []net.IP
	var domains []string
	domainSources := make(map[string][]string)
	health := make(map[string]string)
	healthUpdated := make(map[string]time.Time)
	skipped := make(map[string]int)
	ruleCounts := make(map[string]int)

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".txt") {
			continue
		}
		key := strings.TrimSuffix(e.Name(), filepath.Ext(e.Name()))
		if sourceTypes != nil {
			if _, enabled := sourceTypes[key]; !enabled {
				continue
			}
		}
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			log.Printf("blocklist: open %s: %v", e.Name(), err)
			continue
		}
		scanner := bufio.NewScanner(f)
		entries := 0
		domainSource := sourceTypes != nil && sourceTypes[key] == "domain"
		format := "auto"
		if sourceFormats != nil && sourceFormats[key] != "" {
			format = sourceFormats[key]
		}
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
				continue
			}
			// Drop inline annotations after the first whitespace or semicolon.
			commentIndex := len(line)
			for _, marker := range []byte{' ', '\t', ';'} {
				if idx := strings.IndexByte(line, marker); idx >= 0 && idx < commentIndex {
					commentIndex = idx
				}
			}
			line = strings.TrimSpace(line[:commentIndex])
			if domainSource {
				domain := strings.TrimSpace(line)
				wildcard := strings.HasPrefix(domain, "*.")
				if wildcard {
					domain = strings.TrimPrefix(domain, "*.")
				}
				domain, ok := NormalizeDomain(domain)
				if ok && validBlocklistDomain(domain) && (!wildcard || !isPublicSuffix(domain)) {
					if wildcard {
						domain = "*." + domain
					}
					domains = append(domains, domain)
					domainSources[domain] = append(domainSources[domain], key)
					entries++
				} else {
					skipped[key]++
				}
			} else if format == "cidr" {
				if !strings.Contains(line, "/") {
					skipped[key]++
					continue
				}
				_, ipnet, err := net.ParseCIDR(line)
				if err == nil {
					nets = append(nets, ipnet)
					entries++
				} else {
					skipped[key]++
				}
			} else if strings.Contains(line, "/") {
				_, ipnet, err := net.ParseCIDR(line)
				if err == nil {
					nets = append(nets, ipnet)
					entries++
				} else {
					skipped[key]++
				}
			} else {
				ip := net.ParseIP(line)
				if ip != nil {
					singles = append(singles, ip)
					entries++
				} else {
					skipped[key]++
				}
			}
		}
		if err := scanner.Err(); err != nil {
			_ = f.Close()
			return fmt.Errorf("scan %s: %w", e.Name(), err)
		}
		_, statErr := e.Info()
		updatedAt, markerErr := readBlocklistUpdatedAt(filepath.Join(dir, key+".last_updated"))
		if markerErr == nil {
			healthUpdated[key] = updatedAt
		}
		switch {
		case entries == 0 || statErr != nil:
			health[key] = "degraded"
		case markerErr != nil || time.Since(updatedAt) > maxBlocklistAge || updatedAt.After(time.Now().Add(time.Minute)):
			health[key] = "degraded"
		default:
			health[key] = "ok"
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("close %s: %w", e.Name(), err)
		}
		if skipped[key] > 0 {
			log.Printf("blocklist: skipped %d invalid entries from %s", skipped[key], key)
		}
		ruleCounts[key] = entries
	}

	l.mu.Lock()
	l.nets = nets
	l.singles = singles
	l.domains = domains
	l.domainSources = domainSources
	l.health = health
	l.healthUpdated = healthUpdated
	l.skipped = skipped
	l.ruleCounts = ruleCounts
	l.mu.Unlock()
	return nil
}

// Summary returns stable, sorted counts and timestamps for loaded sources.
func (l *Lookup) Summary() Summary {
	if l == nil {
		return Summary{Sources: []SourceSummary{}}
	}
	l.mu.RLock()
	defer l.mu.RUnlock()

	ids := make([]string, 0, len(l.ruleCounts))
	for id := range l.ruleCounts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	summary := Summary{Sources: make([]SourceSummary, 0, len(ids))}
	for _, id := range ids {
		updatedAt := l.healthUpdated[id].UTC()
		ruleCount := l.ruleCounts[id]
		summary.Sources = append(summary.Sources, SourceSummary{ID: id, RuleCount: ruleCount, UpdatedAt: updatedAt})
		summary.TotalRules += ruleCount
	}
	return summary
}

func validBlocklistDomain(domain string) bool {
	if domain == "" || strings.Contains(domain, "..") || strings.ContainsAny(domain, "/:@") || net.ParseIP(domain) != nil {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		if strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	return true
}

// NormalizeDomain extracts a hostname from a host, URL, or email domain and
// converts it to the ASCII form used by blocklist entries. IP literals are
// deliberately ignored because they are handled by IP blocklists.
func NormalizeDomain(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", false
	}
	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		if err != nil {
			return "", false
		}
		value = parsed.Hostname()
	} else if at := strings.LastIndex(value, "@"); at >= 0 {
		value = value[at+1:]
	} else if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	} else if strings.ContainsAny(value, "/?#") {
		return "", false
	}
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	value = strings.Trim(value, "[]")
	if value == "" || net.ParseIP(value) != nil {
		return "", false
	}
	ascii, err := idna.Lookup.ToASCII(value)
	if err != nil {
		return "", false
	}
	ascii = strings.ToLower(strings.TrimSuffix(ascii, "."))
	if !validBlocklistDomain(ascii) {
		return "", false
	}
	return ascii, true
}

func isPublicSuffix(domain string) bool {
	suffix, _ := publicsuffix.PublicSuffix(domain)
	return suffix == domain
}

// skippedCount reports malformed or unsafe entries ignored while loading a
// source. A missing source has a skipped count of zero.
func (l *Lookup) skippedCount(id string) int {
	if l == nil {
		return 0
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.skipped[id]
}

// HealthStatus reports the cached health of one parsed list by stable source ID.
func (l *Lookup) HealthStatus(id string) string {
	if _, ok := sourcehealth.Status("blocklist_" + id); ok {
		return "degraded"
	}
	if l == nil {
		return "degraded"
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if status := l.health[id]; status != "" {
		if status == "ok" && time.Since(l.healthUpdated[id]) > maxBlocklistAge {
			return "degraded"
		}
		return status
	}
	return "degraded"
}

// Contains returns true if ip is covered by any entry in the loaded blocklist.
func (l *Lookup) Contains(ip net.IP) bool {
	if ip == nil {
		return false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, ipnet := range l.nets {
		if ipnet.Contains(ip) {
			return true
		}
	}
	for _, s := range l.singles {
		if s.Equal(ip) {
			return true
		}
	}
	return false
}

func (l *Lookup) containsDomain(host string) bool {
	return len(l.MatchingDomainSources(host)) > 0
}

// MatchingDomainSources returns IDs of loaded domain sources matching host.
func (l *Lookup) MatchingDomainSources(host string) []string {
	host, ok := NormalizeDomain(host)
	if !ok {
		return nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	matched := make(map[string]struct{})
	for _, domain := range l.domains {
		match := false
		if strings.HasPrefix(domain, "*.") {
			base := strings.TrimPrefix(domain, "*.")
			if strings.HasSuffix(host, "."+base) {
				match = true
			}
		} else if host == domain {
			match = true
		}
		if match {
			for _, source := range l.domainSources[domain] {
				matched[source] = struct{}{}
			}
		}
	}
	sources := make([]string, 0, len(matched))
	for source := range matched {
		sources = append(sources, source)
	}
	sort.Strings(sources)
	return sources
}

// hasData reports whether at least one parsed blocklist entry is loaded.
func (l *Lookup) hasData() bool {
	if l == nil {
		return false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.nets) > 0 || len(l.singles) > 0 || len(l.domains) > 0
}

func (m *blocklistManager) updateMarker(src Source) string {
	digest := sha256.Sum256([]byte(src.Name))
	return filepath.Join(m.dataDir, ".attempt-"+hex.EncodeToString(digest[:8]))
}

func (m *blocklistManager) updateAllowed(src Source) (bool, error) {
	data, err := os.ReadFile(m.updateMarker(src))
	if os.IsNotExist(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	last, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(data)))
	if err != nil {
		return false, fmt.Errorf("invalid update attempt marker for %s: %w", src.Name, err)
	}
	return time.Since(last) >= time.Hour, nil
}

func (m *blocklistManager) recordUpdateAttempt(src Source) error {
	return writeFileAtomic(m.updateMarker(src), []byte(time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0o600)
}

func (m *blocklistManager) downloadContext(ctx context.Context, client *http.Client, src Source) error {
	request, err := http.NewRequest(http.MethodGet, src.URL, nil)
	if err != nil {
		return fmt.Errorf("blocklist %s: invalid configured source URL", src.Name)
	}
	request = request.WithContext(ctx)
	request.Header.Set("User-Agent", commonversion.ServerUserAgent())
	resp, err := httpretry.Do(ctx, client, request, 3, time.Second, true)
	if err != nil {
		return fmt.Errorf("blocklist %s: %w", src.Name, sourcehealth.RedactError(err))
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			log.Printf("blocklist: close response body for %s: %v", sourcehealth.RedactURL(src.URL), sourcehealth.RedactError(err))
		}
	}()
	if resp.StatusCode != http.StatusOK {
		sourcehealth.MarkGone("blocklist_"+src.Name, src.URL, resp.StatusCode, "degraded")
		return fmt.Errorf("HTTP %d for blocklist source %s", resp.StatusCode, src.Name)
	}
	// cap response body at 50 MB to prevent unbounded reads
	limited := io.LimitReader(resp.Body, 50*1024*1024)
	data, err := io.ReadAll(limited)
	if err != nil {
		return err
	}
	valid, skipped, err := countValidEntries(data, src.Type, src.Format)
	if err != nil {
		return fmt.Errorf("blocklist %s is malformed: %w", src.Name, err)
	}
	if valid == 0 {
		return fmt.Errorf("blocklist %s contains no valid entries", src.Name)
	}
	if skipped > 0 {
		log.Printf("blocklist: skipped %d invalid entries from %s", skipped, src.Name)
	}
	dest := filepath.Join(m.dataDir, src.File)
	if err := writeFileAtomic(dest, data, 0o644); err != nil {
		return err
	}
	marker := filepath.Join(m.dataDir, src.Name+".last_updated")
	if err := writeFileAtomic(marker, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o644); err != nil {
		return fmt.Errorf("write update marker for %s: %w", src.Name, err)
	}
	sourcehealth.Clear("blocklist_" + src.Name)
	return nil
}

func readBlocklistUpdatedAt(markerPath string) (time.Time, error) {
	data, err := os.ReadFile(markerPath)
	if err != nil {
		return time.Time{}, err
	}
	updatedAt, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
	if err != nil {
		return time.Time{}, err
	}
	return updatedAt, nil
}

func countValidEntries(data []byte, sourceType string, formats ...string) (int, int, error) {
	format := "auto"
	if len(formats) > 0 && formats[0] != "" {
		format = formats[0]
	}
	valid, skipped := 0, 0
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if format != "hosts" {
			if index := strings.IndexAny(line, " \t;"); index >= 0 {
				line = strings.TrimSpace(line[:index])
			}
		} else {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			line = fields[0]
		}
		if sourceType == "domain" {
			wildcard := strings.HasPrefix(line, "*.")
			if wildcard {
				line = strings.TrimPrefix(line, "*.")
			}
			domain, ok := NormalizeDomain(line)
			if ok && (!wildcard || !isPublicSuffix(domain)) {
				valid++
			} else {
				skipped++
			}
			continue
		}
		if format == "cidr" {
			if strings.Contains(line, "/") {
				if _, _, err := net.ParseCIDR(line); err == nil {
					valid++
				} else {
					skipped++
				}
			} else {
				skipped++
			}
		} else if strings.Contains(line, "/") {
			if _, _, err := net.ParseCIDR(line); err == nil {
				valid++
			} else {
				skipped++
			}
		} else if net.ParseIP(line) != nil {
			valid++
		} else {
			skipped++
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, skipped, err
	}
	return valid, skipped, nil
}

// writeFileAtomic writes data to a temp file in the same directory as path,
// then renames it into place, so a concurrent Load() or a crash mid-write
// never observes a partially written blocklist file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		if err := os.Remove(tmpPath); err != nil && !os.IsNotExist(err) {
			log.Printf("blocklist: remove temporary file %s: %v", tmpPath, err)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		if closeErr := tmp.Close(); closeErr != nil {
			return errors.Join(err, closeErr)
		}
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}
