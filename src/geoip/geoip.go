package geoip

import (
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
	"sync/atomic"
	"time"

	"github.com/apimgr/ipgaze/src/common/httpretry"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/iputil/geo"
	"github.com/apimgr/ipgaze/src/sourcehealth"
	"github.com/apimgr/ipgaze/src/tor"
	maxminddb "github.com/oschwald/maxminddb-golang"
)

const (
	// Databases are considered stale 21 days after their individual marker.
	updateInterval = 21 * 24 * time.Hour
)

// Download sources per AI.md PART 19 "Database Sources (ip-location-db)".
const (
	geoReleaseBaseURL  = "https://github.com/sapics/ip-location-db/releases/download/latest/"
	asnDownloadURL     = geoReleaseBaseURL + "origin-asn.mmdb"
	countryDownloadURL = geoReleaseBaseURL + "user-country.mmdb"
	cityV4DownloadURL  = geoReleaseBaseURL + "dbip-city-ipv4.mmdb"
	cityV6DownloadURL  = geoReleaseBaseURL + "dbip-city-ipv6.mmdb"
)

// DatabaseSourceURL identifies one built-in GeoIP database download URL.
type DatabaseSourceURL struct {
	ID  string
	URL string
}

// DatabaseInfo contains public-safe metadata for one loaded GeoIP database.
type DatabaseInfo struct {
	File         string `json:"file"`
	DatabaseType string `json:"database_type"`
	BuildEpoch   uint   `json:"build_epoch"`
	Size         int64  `json:"size"`
}

// DefaultDatabaseSourceURLs returns the built-in GeoIP dataset endpoints.
func DefaultDatabaseSourceURLs() []DatabaseSourceURL {
	return []DatabaseSourceURL{
		{ID: "geoip_asn", URL: asnDownloadURL},
		{ID: "geoip_country", URL: countryDownloadURL},
		{ID: "geoip_city_ipv4", URL: cityV4DownloadURL},
		{ID: "geoip_city_ipv6", URL: cityV6DownloadURL},
	}
}

// GeoIPManager handles GeoIP database download, refresh, and lookup delegation.
// Per AI.md PART 19: ASN, Country, and City (IPv4 + IPv6) databases from
// sapics/ip-location-db. The ASN and Country databases use their canonical
// release asset names.
type GeoIPManager struct {
	dataDir        string
	asnFile        string
	countryFile    string
	cityV4File     string
	cityV6File     string
	asnDB          *maxminddb.Reader
	countryDB      *maxminddb.Reader
	cityV4DB       *maxminddb.Reader
	cityV6DB       *maxminddb.Reader
	lastUpdate     time.Time
	updateInterval time.Duration
	// liveReader is the single geo.Reader instance handed out by Reader().
	// It is a thin wrapper that swaps to a freshly opened reader every time
	// loadDatabases() runs, so a caller that stashes
	// the value returned by Reader() once (main.go passes it into
	// server.NewHTTPServer at startup) still sees the weekly-refreshed
	// databases instead of the mmdb file handles that were open at
	// startup.
	liveReader    *liveReader
	asnLoaded     atomic.Bool
	countryLoaded atomic.Bool
	cityV4Loaded  atomic.Bool
	cityV6Loaded  atomic.Bool
}

// NewGeoIPManager creates a new GeoIP manager.
// Per AI.md PART 19: databases stored at {data_dir}/security/geoip/ as
// origin-asn.mmdb, user-country.mmdb, dbip-city-ipv4.mmdb, dbip-city-ipv6.mmdb
// (download sources — see the const block doc comment above).
// These databases do not provide WHOIS or RDAP registrant records.
func NewGeoIPManager(dataDir string) *GeoIPManager {
	return NewGeoIPManagerAtPath(filepath.Join(dataDir, "security", "geoip"))
}

// NewGeoIPManagerAtPath creates a manager that stores databases in geoipDir.
func NewGeoIPManagerAtPath(geoipDir string) *GeoIPManager {
	m := &GeoIPManager{
		dataDir:        geoipDir,
		asnFile:        filepath.Join(geoipDir, "origin-asn.mmdb"),
		countryFile:    filepath.Join(geoipDir, "user-country.mmdb"),
		cityV4File:     filepath.Join(geoipDir, "dbip-city-ipv4.mmdb"),
		cityV6File:     filepath.Join(geoipDir, "dbip-city-ipv6.mmdb"),
		updateInterval: updateInterval,
	}
	empty, _ := geo.Open("", "", "", "")
	m.liveReader = newLiveReader(empty)
	return m
}

// liveReader implements geo.Reader by delegating to whichever reader is
// currently installed via set(). Reads hold a shared lock during lookup;
// set waits for them to finish before closing the replaced reader, so a
// caller that stashes the Reader() value continues to work across refreshes.
type liveReader struct {
	mu      sync.RWMutex
	current geo.Reader
}

func newLiveReader(r geo.Reader) *liveReader {
	return &liveReader{current: r}
}

func (l *liveReader) set(r geo.Reader) {
	l.mu.Lock()
	old := l.current
	l.current = r
	if closer, ok := old.(interface{ Close() error }); ok {
		if err := closer.Close(); err != nil {
			log.Printf("geoip: close replaced live reader: %v", err)
		}
	}
	l.mu.Unlock()
}

func (l *liveReader) Country(ip net.IP) (geo.Country, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.current.Country(ip)
}

func (l *liveReader) City(ip net.IP) (geo.City, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.current.City(ip)
}

func (l *liveReader) ASN(ip net.IP) (geo.ASN, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.current.ASN(ip)
}

func (l *liveReader) IsEmpty() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.current.IsEmpty()
}

func (l *liveReader) HasCountryDatabase() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.current.HasCountryDatabase()
}

// Initialize downloads databases if needed and loads them
func (m *GeoIPManager) Initialize() error {
	// Create data directory
	if err := os.MkdirAll(m.dataDir, 0755); err != nil {
		return fmt.Errorf("failed to create data directory: %w", err)
	}

	// Check if databases exist
	needsDownload := !m.databasesExist()

	if needsDownload {
		log.Println("GeoIP databases not found, downloading...")
		if err := m.DownloadDatabases(); err != nil {
			permanent := false
			for _, source := range DefaultDatabaseSourceURLs() {
				if _, gone := sourcehealth.Status(source.ID); gone {
					permanent = true
					break
				}
			}
			if !permanent {
				log.Printf("geoip: initial download unavailable: %v", err)
			}
		}
	}

	// Load databases
	if err := m.loadDatabases(); err != nil {
		log.Printf("geoip: no database loaded at startup: %v", err)
		m.refreshLiveReader()
	}

	// Keep the aggregate status aligned with the oldest per-database marker.
	// A database's marker, not its file mtime or process start time, records
	// the last successful replacement (AI.md PART 19).
	m.lastUpdate = m.oldestDatabaseMarkerTime()
	log.Println("GeoIP databases loaded successfully")
	return nil
}

// oldestDatabaseMarkerTime returns the oldest valid timestamp across all
// database markers, or zero if any marker is missing or invalid.
func (m *GeoIPManager) oldestDatabaseMarkerTime() time.Time {
	files := []string{m.asnFile, m.countryFile, m.cityV4File, m.cityV6File}
	var oldest time.Time
	for _, file := range files {
		data, err := os.ReadFile(databaseMarkerPath(file))
		if err != nil {
			return time.Time{}
		}
		updatedAt, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
		if err != nil || updatedAt.After(time.Now().Add(time.Minute)) {
			return time.Time{}
		}
		if oldest.IsZero() || updatedAt.Before(oldest) {
			oldest = updatedAt
		}
	}
	return oldest
}

// databasesExist checks if all required databases exist.
func (m *GeoIPManager) databasesExist() bool {
	files := []string{m.asnFile, m.countryFile, m.cityV4File, m.cityV6File}
	for _, file := range files {
		if _, err := os.Stat(file); os.IsNotExist(err) {
			return false
		}
	}
	return true
}

// loadDatabases loads all GeoIP databases into memory.
// Uses maxminddb directly because geoip2-golang rejects the compatibility
// database_type metadata published by these assets.
// Per AI.md PART 19 fail-open behavior, each database is loaded
// independently — a missing/corrupt file for one database leaves the
// others working rather than disabling GeoIP entirely. Any previously
// open readers are closed once the new ones are confirmed open, so a
// weekly refresh never leaks the old mmap'd file descriptors.
func (m *GeoIPManager) loadDatabases() error {
	return m.loadDatabasesContext(context.Background())
}

func (m *GeoIPManager) loadDatabasesContext(ctx context.Context) error {
	oldASN, oldCountry, oldCityV4, oldCityV6 := m.asnDB, m.countryDB, m.cityV4DB, m.cityV6DB

	var loadErrs []error

	newASN, err := maxminddb.Open(m.asnFile)
	if err != nil {
		loadErrs = append(loadErrs, fmt.Errorf("load ASN database: %w", err))
		newASN = nil
	}

	newCountry, err := maxminddb.Open(m.countryFile)
	if err != nil {
		loadErrs = append(loadErrs, fmt.Errorf("load country database: %w", err))
		newCountry = nil
	}

	newCityV4, err := maxminddb.Open(m.cityV4File)
	if err != nil {
		loadErrs = append(loadErrs, fmt.Errorf("load city (IPv4) database: %w", err))
		newCityV4 = nil
	}

	newCityV6, err := maxminddb.Open(m.cityV6File)
	if err != nil {
		loadErrs = append(loadErrs, fmt.Errorf("load city (IPv6) database: %w", err))
		newCityV6 = nil
	}
	if err := ctx.Err(); err != nil {
		for _, reader := range []*maxminddb.Reader{newASN, newCountry, newCityV4, newCityV6} {
			if reader != nil {
				if closeErr := reader.Close(); closeErr != nil {
					err = errors.Join(err, closeErr)
				}
			}
		}
		return err
	}

	if newASN == nil && newCountry == nil && newCityV4 == nil && newCityV6 == nil {
		return fmt.Errorf("no GeoIP databases could be loaded: %w", loadErrs[0])
	}

	// Only swap in a newly opened reader if it actually opened; otherwise
	// keep serving whatever was previously loaded for that database.
	if newASN != nil {
		m.asnDB = newASN
	}
	if newCountry != nil {
		m.countryDB = newCountry
	}
	if newCityV4 != nil {
		m.cityV4DB = newCityV4
	}
	if newCityV6 != nil {
		m.cityV6DB = newCityV6
	}
	m.asnLoaded.Store(m.asnDB != nil)
	m.countryLoaded.Store(m.countryDB != nil)
	m.cityV4Loaded.Store(m.cityV4DB != nil)
	m.cityV6Loaded.Store(m.cityV6DB != nil)

	if newASN != nil && oldASN != nil {
		if err := oldASN.Close(); err != nil {
			log.Printf("geoip: close old ASN database: %v", err)
		}
	}
	if newCountry != nil && oldCountry != nil {
		if err := oldCountry.Close(); err != nil {
			log.Printf("geoip: close old country database: %v", err)
		}
	}
	if newCityV4 != nil && oldCityV4 != nil {
		if err := oldCityV4.Close(); err != nil {
			log.Printf("geoip: close old city IPv4 database: %v", err)
		}
	}
	if newCityV6 != nil && oldCityV6 != nil {
		if err := oldCityV6.Close(); err != nil {
			log.Printf("geoip: close old city IPv6 database: %v", err)
		}
	}

	m.refreshLiveReader()

	for _, e := range loadErrs {
		log.Printf("geoip: %v (continuing with remaining databases)", e)
	}
	return nil
}

// refreshLiveReader opens a fresh geo.Reader from the current database
// files and installs it into m.liveReader, so every holder of the value
// previously returned by Reader() immediately sees the refreshed data.
func (m *GeoIPManager) refreshLiveReader() {
	countryPath, cityV4Path, cityV6Path, asnPath := "", "", "", ""
	if m.countryDB != nil {
		countryPath = m.countryFile
	}
	if m.cityV4DB != nil {
		cityV4Path = m.cityV4File
	}
	if m.cityV6DB != nil {
		cityV6Path = m.cityV6File
	}
	if m.asnDB != nil {
		asnPath = m.asnFile
	}
	r, err := geo.Open(countryPath, cityV4Path, cityV6Path, asnPath)
	if err != nil {
		// Best-effort: keep serving whatever was previously loaded rather
		// than falling back to an empty reader on a transient error.
		log.Printf("geoip: refresh live reader: %v", err)
		return
	}
	m.liveReader.set(r)
}

// DownloadDatabases downloads the 4 GeoIP databases (asn, country, city
// IPv4, city IPv6) from the sources named in the const block above. Per
// AI.md PART 19's fail-open mandate, each file is downloaded independently
// — one failing download (e.g. a transient CDN outage) does not prevent the
// others from being fetched and used. These sources provide no WHOIS or
// RDAP registrant data.
func (m *GeoIPManager) DownloadDatabases() error {
	return m.DownloadDatabasesContext(context.Background())
}

// DownloadDatabasesContext downloads independent GeoIP files until ctx is cancelled.
func (m *GeoIPManager) DownloadDatabasesContext(ctx context.Context) error {
	type dbSpec struct {
		url      string
		filepath string
	}
	specs := []struct {
		name string
		dbSpec
	}{
		{"asn", dbSpec{asnDownloadURL, m.asnFile}},
		{"country", dbSpec{countryDownloadURL, m.countryFile}},
		{"city-ipv4", dbSpec{cityV4DownloadURL, m.cityV4File}},
		{"city-ipv6", dbSpec{cityV6DownloadURL, m.cityV6File}},
	}

	var errs []error
	for _, s := range specs {
		if err := ctx.Err(); err != nil {
			return errors.Join(errors.Join(errs...), err)
		}
		log.Printf("  Downloading %s.mmdb...", s.name)
		if err := m.downloadFileContext(ctx, s.url, s.filepath); err != nil {
			ids := map[string]string{asnDownloadURL: "geoip_asn", countryDownloadURL: "geoip_country", cityV4DownloadURL: "geoip_city_ipv4", cityV6DownloadURL: "geoip_city_ipv6"}
			if _, gone := sourcehealth.Status(ids[s.url]); !gone {
				log.Printf("  Download %s.mmdb failed: %v (continuing with remaining databases)", s.name, err)
			}
			errs = append(errs, fmt.Errorf("download %s: %w", s.name, err))
			continue
		}
	}

	if len(errs) == len(specs) {
		return fmt.Errorf("all GeoIP database downloads failed: %w", errs[0])
	}
	return nil
}

// downloadFile downloads a file from URL to local path
func (m *GeoIPManager) downloadFile(url, localPath string) (resultErr error) {
	return m.downloadFileContext(context.Background(), url, localPath)
}

func (m *GeoIPManager) downloadFileContext(ctx context.Context, url, localPath string) (resultErr error) {
	healthID := databaseHealthID(localPath)
	permanentFailure := false
	defer func() {
		if resultErr != nil && !permanentFailure {
			sourcehealth.MarkDegraded(healthID)
		}
	}()
	// 5-minute timeout for large GeoIP database downloads (~50 MB each)
	client := tor.NewHTTPClient(5 * time.Minute)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	request.Header.Set("User-Agent", commonversion.ServerUserAgent())
	resp, err := httpretry.Do(ctx, client, request, 3, time.Second, true)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		permanentFailure = sourcehealth.MarkGone(healthID, url, resp.StatusCode, "error")
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, resp.Status)
	}
	// Download to a temp file in the same directory, then atomically rename
	// into place so an interrupted download never leaves a corrupt DB live.
	if err := os.MkdirAll(filepath.Dir(localPath), 0755); err != nil {
		return err
	}
	tmpPath := localPath + ".tmp"
	out, err := os.Create(tmpPath)
	if err != nil {
		return err
	}

	if _, err := io.Copy(out, resp.Body); err != nil {
		closeErr := out.Close()
		removeErr := os.Remove(tmpPath)
		return errors.Join(err, closeErr, removeErr)
	}
	if err := out.Close(); err != nil {
		return errors.Join(err, os.Remove(tmpPath))
	}
	reader, err := maxminddb.Open(tmpPath)
	if err != nil {
		return errors.Join(fmt.Errorf("validate downloaded MMDB: %w", err), os.Remove(tmpPath))
	}
	metadata := reader.Metadata
	expected := map[string]string{
		"origin-asn.mmdb":     "ASN (compat=GeoLite2-ASN)",
		"user-country.mmdb":   "Country (compat=GeoLite2-Country)",
		"dbip-city-ipv4.mmdb": "city ipv4",
		"dbip-city-ipv6.mmdb": "city ipv6",
	}[filepath.Base(localPath)]
	if metadata.DatabaseType != expected || metadata.BuildEpoch <= 0 || metadata.NodeCount == 0 || metadata.RecordSize == 0 {
		_ = reader.Close()
		return errors.Join(fmt.Errorf("invalid MMDB metadata for %s", filepath.Base(localPath)), os.Remove(tmpPath))
	}
	var sample any
	knownIP := net.ParseIP("8.8.8.8")
	if strings.Contains(filepath.Base(localPath), "ipv6") {
		knownIP = net.ParseIP("2001:4860:4860::8888")
	}
	if err := reader.Lookup(knownIP, &sample); err != nil {
		_ = reader.Close()
		return errors.Join(fmt.Errorf("known public IP lookup failed: %w", err), os.Remove(tmpPath))
	}
	if err := reader.Close(); err != nil {
		return errors.Join(err, os.Remove(tmpPath))
	}

	if err := os.Rename(tmpPath, localPath); err != nil {
		return errors.Join(err, os.Remove(tmpPath))
	}
	sourcehealth.Clear(healthID)
	marker := databaseMarkerPath(localPath)
	if err := os.WriteFile(marker, []byte(time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0644); err != nil {
		return err
	}
	return nil
}

func databaseHealthID(databasePath string) string {
	ids := map[string]string{
		"origin-asn.mmdb":     "geoip_asn",
		"user-country.mmdb":   "geoip_country",
		"dbip-city-ipv4.mmdb": "geoip_city_ipv4",
		"dbip-city-ipv6.mmdb": "geoip_city_ipv6",
	}
	return ids[filepath.Base(databasePath)]
}

func databaseMarkerPath(databasePath string) string {
	ids := map[string]string{
		"origin-asn.mmdb":     "asn",
		"user-country.mmdb":   "country",
		"dbip-city-ipv4.mmdb": "city_ipv4",
		"dbip-city-ipv6.mmdb": "city_ipv6",
	}
	name := filepath.Base(databasePath)
	id, ok := ids[name]
	if !ok {
		id = strings.TrimSuffix(name, ".mmdb")
	}
	return filepath.Join(filepath.Dir(databasePath), id+".last_updated")
}

func databaseMarkerIsFresh(markerPath string, maxAge time.Duration) bool {
	data, err := os.ReadFile(markerPath)
	if err != nil {
		return false
	}
	updatedAt, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
	if err != nil {
		return false
	}
	age := time.Since(updatedAt)
	return age >= -time.Minute && age <= maxAge
}

// ShouldUpdate checks each database's freshness marker independently.
func (m *GeoIPManager) ShouldUpdate() bool {
	for _, file := range []string{m.asnFile, m.countryFile, m.cityV4File, m.cityV6File} {
		databaseInfo, databaseErr := os.Stat(file)
		if databaseErr != nil || databaseInfo.Size() == 0 || !databaseMarkerIsFresh(databaseMarkerPath(file), m.updateInterval) {
			return true
		}
	}
	return false
}

// LastUpdate returns the last update time
func (m *GeoIPManager) LastUpdate() time.Time {
	return m.lastUpdate
}

// ForceUpdate forces immediate database update (bypasses ShouldUpdate check)
// Per AI.md PART 20: Admin Panel "Update now" button
func (m *GeoIPManager) ForceUpdate() error {
	return m.ForceUpdateContext(context.Background())
}

// ForceUpdateContext forces an update while honoring ctx cancellation.
func (m *GeoIPManager) ForceUpdateContext(ctx context.Context) error {
	log.Println("Force updating GeoIP databases...")
	if err := m.DownloadDatabasesContext(ctx); err != nil {
		return err
	}

	// Reload databases
	if err := m.loadDatabasesContext(ctx); err != nil {
		return err
	}

	m.lastUpdate = m.oldestDatabaseMarkerTime()
	log.Println("GeoIP databases force updated successfully")
	return nil
}

// GeoIPStatus holds the current GeoIP manager status for the admin UI
// Per AI.md PART 20: Admin Panel elements
type GeoIPStatus struct {
	Enabled        bool      `json:"enabled"`
	ASNEnabled     bool      `json:"asn_enabled"`
	CountryEnabled bool      `json:"country_enabled"`
	CityEnabled    bool      `json:"city_enabled"`
	LastUpdate     time.Time `json:"last_update"`
	DatabasesExist bool      `json:"databases_exist"`
}

// GetStatus returns the current GeoIP status.
func (m *GeoIPManager) GetStatus() GeoIPStatus {
	return GeoIPStatus{
		Enabled:        true,
		ASNEnabled:     m.asnDB != nil,
		CountryEnabled: m.countryDB != nil,
		CityEnabled:    m.cityV4DB != nil || m.cityV6DB != nil,
		LastUpdate:     m.lastUpdate,
		DatabasesExist: m.databasesExist(),
	}
}

// GetDatabaseInfo returns metadata for valid database files without exposing
// database contents or retaining additional readers.
func (m *GeoIPManager) GetDatabaseInfo() []DatabaseInfo {
	files := []string{m.asnFile, m.countryFile, m.cityV4File, m.cityV6File}
	info := make([]DatabaseInfo, 0, len(files))
	for _, path := range files {
		reader, err := maxminddb.Open(path)
		if err != nil {
			continue
		}
		stat, statErr := os.Stat(path)
		if statErr == nil {
			metadata := reader.Metadata
			info = append(info, DatabaseInfo{
				File: filepath.Base(path), DatabaseType: metadata.DatabaseType,
				BuildEpoch: metadata.BuildEpoch, Size: stat.Size(),
			})
		}
		if err := reader.Close(); err != nil {
			log.Printf("geoip: close metadata reader %s: %v", filepath.Base(path), err)
		}
	}
	return info
}

// HealthChecks reports public-safe GeoIP dataset state keyed by stable names.
// It only inspects file metadata; database parsing happens during load/update,
// never while a health request is being served.
func (m *GeoIPManager) HealthChecks() map[string]string {
	files := map[string]string{
		"geoip_asn":       m.asnFile,
		"geoip_country":   m.countryFile,
		"geoip_city_ipv4": m.cityV4File,
		"geoip_city_ipv6": m.cityV6File,
	}
	results := make(map[string]string, len(files))
	loaded := map[string]bool{
		"geoip_asn":       m.asnLoaded.Load(),
		"geoip_country":   m.countryLoaded.Load(),
		"geoip_city_ipv4": m.cityV4Loaded.Load(),
		"geoip_city_ipv6": m.cityV6Loaded.Load(),
	}
	for key, file := range files {
		databaseInfo, databaseErr := os.Stat(file)
		stale := loaded[key] && databaseErr == nil && databaseInfo.Size() > 0 && !databaseMarkerIsFresh(databaseMarkerPath(file), updateInterval)
		if stale {
			sourcehealth.WarnOutdated(key)
		}
		if status, ok := sourcehealth.Status(key); ok {
			results[key] = status
			continue
		}
		if !loaded[key] || databaseErr != nil || databaseInfo.Size() == 0 {
			results[key] = "degraded"
		} else if stale {
			results[key] = "degraded"
		} else {
			results[key] = "ok"
		}
	}
	return results
}

// Update updates the databases if needed
func (m *GeoIPManager) Update() error {
	return m.UpdateContext(context.Background())
}

// UpdateContext updates the databases if needed and honors task cancellation.
func (m *GeoIPManager) UpdateContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if !m.ShouldUpdate() {
		return nil
	}

	log.Println("Updating GeoIP databases...")
	if err := m.DownloadDatabasesContext(ctx); err != nil {
		return err
	}

	// Reload databases
	if err := m.loadDatabasesContext(ctx); err != nil {
		return err
	}

	m.lastUpdate = m.oldestDatabaseMarkerTime()
	log.Println("GeoIP databases updated successfully")
	return nil
}

// Reader returns a geo.Reader backed by the loaded databases. The returned
// value is stable across the manager's lifetime and safe to store — it
// transparently picks up newly downloaded databases after every
// Initialize/Update/ForceUpdate call, so callers never need to re-fetch it.
func (m *GeoIPManager) Reader() geo.Reader {
	return m.liveReader
}
