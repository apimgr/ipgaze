// Package cve downloads and stores NVD JSON 2.0 vulnerability feeds.
package cve

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/apimgr/ipgaze/src/common/httpretry"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/sourcehealth"
	"github.com/apimgr/ipgaze/src/tor"
)

// NVDFeedURL is the base directory for the NVD JSON 2.0 data feeds.
const NVDFeedURL = "https://nvd.nist.gov/feeds/json/cve/2.0"

const (
	feedMaxMetaBytes = 64 * 1024
	feedMaxGzipBytes = 512 * 1024 * 1024
	feedMaxJSONBytes = 4 * 1024 * 1024 * 1024
	fullRefreshAge   = 7 * 24 * time.Hour
	maxHealthDataAge = 72 * time.Hour
)

// CVEManager manages verified NVD feed files and the merged JSON database.
type CVEManager struct {
	dataDir     string
	feedBaseURL string
	client      *http.Client
	lastFailure atomic.Bool
	validated   atomic.Bool
	usable      atomic.Bool
}

// NewCVEManager creates a manager for {data_dir}/security/cve/ and accepts a
// base directory URL for the NVD JSON 2.0 data feeds.
func NewCVEManager(dataDir, feedBaseURL string) *CVEManager {
	if strings.TrimSpace(feedBaseURL) == "" {
		feedBaseURL = NVDFeedURL
	}
	return &CVEManager{
		dataDir:     dataDir,
		feedBaseURL: strings.TrimRight(feedBaseURL, "/"),
		client:      tor.NewHTTPClient(5 * time.Minute),
	}
}

// Update refreshes NVD data feeds using a background context.
func (m *CVEManager) Update() error {
	return m.UpdateContext(context.Background())
}

// UpdateContext refreshes NVD data feeds until the caller's run context ends.
func (m *CVEManager) UpdateContext(ctx context.Context) error {
	err := m.update(ctx)
	m.lastFailure.Store(err != nil)
	if err != nil {
		var permanentErr *permanentFeedFailure
		if errors.As(err, &permanentErr) {
			if permanentErr.status == http.StatusNotFound || permanentErr.status == http.StatusGone {
				sourcehealth.MarkGone("cve_nvd", permanentErr.rawURL, permanentErr.status, "error")
			} else {
				sourcehealth.MarkConfigurationFailure("cve_nvd", permanentErr.rawURL, permanentErr.status)
			}
		} else {
			sourcehealth.MarkDegraded("cve_nvd")
		}
		return err
	}
	m.usable.Store(true)
	m.validated.Store(true)
	sourcehealth.Clear("cve_nvd")
	return nil
}

type permanentFeedFailure struct {
	rawURL string
	status int
}

func (failure *permanentFeedFailure) Error() string {
	return fmt.Sprintf("cve: HTTP %d from NVD feed", failure.status)
}

func (m *CVEManager) update(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(m.dataDir, "feeds"), 0o755); err != nil {
		return fmt.Errorf("cve: create feed directory: %w", err)
	}
	if err := os.MkdirAll(m.dataDir, 0o755); err != nil {
		return fmt.Errorf("cve: create data directory: %w", err)
	}

	feedsDir := filepath.Join(m.dataDir, "feeds")
	fullRefresh := !validDatabase(filepath.Join(m.dataDir, "nvd.json")) || !recentMarker(filepath.Join(m.dataDir, ".last_updated"), fullRefreshAge)
	if fullRefresh {
		for year := 2002; year <= time.Now().UTC().Year(); year++ {
			if err := m.updateFeed(ctx, feedsDir, strconv.Itoa(year)); err != nil {
				return err
			}
		}
	}
	if err := m.updateFeed(ctx, feedsDir, "modified"); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	records, skipped, firstSkipped, err := loadAllFeeds(feedsDir, time.Now().UTC().Year())
	if err != nil {
		if skipped > 0 {
			slog.Warn("cve: skipped invalid NVD records", "count", skipped, "first_cve_id", firstSkipped)
		}
		return err
	}
	if skipped > 0 {
		slog.Warn("cve: skipped invalid NVD records", "count", skipped, "first_cve_id", firstSkipped)
	}
	if len(records) == 0 {
		return errors.New("cve: NVD feeds contained no valid CVE records")
	}
	ids := make([]string, 0, len(records))
	for id := range records {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	data, err := json.Marshal(makeRecords(ids, records))
	if err != nil {
		return fmt.Errorf("cve: encode database: %w", err)
	}
	destination := filepath.Join(m.dataDir, "nvd.json")
	if err := writeAtomic(destination, data, 0o644); err != nil {
		return fmt.Errorf("cve: replace database: %w", err)
	}
	now := time.Now().UTC()
	if err := writeAtomic(filepath.Join(m.dataDir, ".last_updated"), []byte(now.Format(time.RFC3339)+"\n"), 0o644); err != nil {
		return fmt.Errorf("cve: write freshness marker: %w", err)
	}
	slog.Info("cve: updated database", "cves", len(records), "bytes", len(data))
	return nil
}

type feedMetadata struct {
	SHA256  string
	Size    int64
	ZipSize int64
	GZSize  int64
}

func parseFeedMetadata(data []byte) (feedMetadata, error) {
	if len(data) == 0 || len(data) > feedMaxMetaBytes {
		return feedMetadata{}, errors.New("cve: invalid NVD metadata size")
	}
	values := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok {
			values[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	digest := strings.ToLower(values["sha256"])
	decoded, err := hex.DecodeString(digest)
	if err != nil || len(decoded) != sha256.Size {
		return feedMetadata{}, errors.New("cve: NVD metadata has invalid sha256")
	}
	size, err := strconv.ParseInt(values["size"], 10, 64)
	if err != nil || size < 1 || size > feedMaxJSONBytes {
		return feedMetadata{}, errors.New("cve: NVD metadata has invalid uncompressed size")
	}
	zipSize, err := strconv.ParseInt(values["zipSize"], 10, 64)
	if err != nil || zipSize < 1 || zipSize > feedMaxGzipBytes {
		return feedMetadata{}, errors.New("cve: NVD metadata has invalid zip size")
	}
	gzipSize, err := strconv.ParseInt(values["gzSize"], 10, 64)
	if err != nil || gzipSize < 1 || gzipSize > feedMaxGzipBytes {
		return feedMetadata{}, errors.New("cve: NVD metadata has invalid gzip size")
	}
	return feedMetadata{SHA256: digest, Size: size, ZipSize: zipSize, GZSize: gzipSize}, nil
}

func (m *CVEManager) updateFeed(ctx context.Context, feedsDir, name string) error {
	metaURL := m.feedURL(name, ".meta")
	metadataBytes, err := m.fetch(ctx, metaURL, feedMaxMetaBytes)
	if err != nil {
		return fmt.Errorf("cve: read %s metadata: %w", name, err)
	}
	metadata, err := parseFeedMetadata(metadataBytes)
	if err != nil {
		return err
	}
	feedPath := filepath.Join(feedsDir, "nvdcve-2.0-"+name+".json")
	if validFeedFile(feedPath, metadata) {
		return nil
	}
	if err := m.downloadFeed(ctx, feedsDir, name, feedPath, metadata); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(feedsDir, "nvdcve-2.0-"+name+".meta"), metadataBytes, 0o644)
}

func (m *CVEManager) feedURL(name, suffix string) string {
	return m.feedBaseURL + "/nvdcve-2.0-" + name + suffix
}

func (m *CVEManager) downloadFeed(ctx context.Context, feedsDir, name, destination string, metadata feedMetadata) error {
	compressed, err := m.fetch(ctx, m.feedURL(name, ".json.gz"), feedMaxGzipBytes)
	if err != nil {
		return fmt.Errorf("cve: download %s feed: %w", name, err)
	}
	if int64(len(compressed)) != metadata.GZSize {
		return fmt.Errorf("cve: %s compressed feed size does not match its metadata", name)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return fmt.Errorf("cve: open %s gzip feed: %w", name, err)
	}
	defer reader.Close()
	stage, err := os.CreateTemp(feedsDir, ".nvd-feed-*.tmp")
	if err != nil {
		return fmt.Errorf("cve: stage %s feed: %w", name, err)
	}
	stagePath := stage.Name()
	defer os.Remove(stagePath)
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(stage, hasher), io.LimitReader(reader, feedMaxJSONBytes+1))
	closeErr := stage.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		return fmt.Errorf("cve: extract %s feed: %w", name, err)
	}
	if written != metadata.Size || written > feedMaxJSONBytes || hex.EncodeToString(hasher.Sum(nil)) != metadata.SHA256 {
		return fmt.Errorf("cve: %s feed size or sha256 does not match its metadata", name)
	}
	if !validFeedJSON(stagePath) {
		return fmt.Errorf("cve: %s feed is not a valid NVD JSON feed", name)
	}
	if err := replaceFeedFile(stagePath, destination); err != nil {
		return fmt.Errorf("cve: install %s feed: %w", name, err)
	}
	return nil
}

func (m *CVEManager) fetch(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return nil, errors.New("cve: invalid NVD feed URL")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("cve: build feed request: %w", err)
	}
	request.Header.Set("Accept", "application/octet-stream")
	request.Header.Set("User-Agent", commonversion.ServerUserAgent())
	response, err := httpretry.DoWithRetryAfterCap(ctx, m.client, request, 3, time.Second, true, 5*time.Minute)
	if err != nil {
		return nil, fmt.Errorf("cve: fetch feed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		switch response.StatusCode {
		case http.StatusNotFound, http.StatusGone, http.StatusUnauthorized, http.StatusForbidden, http.StatusMethodNotAllowed:
			return nil, &permanentFeedFailure{rawURL: rawURL, status: response.StatusCode}
		default:
			sourcehealth.MarkDegraded("cve_nvd")
		}
		return nil, fmt.Errorf("cve: HTTP %d from NVD feed", response.StatusCode)
	}
	if response.ContentLength > limit {
		return nil, errors.New("cve: NVD feed response exceeds size limit")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("cve: read NVD feed response: %w", err)
	}
	if int64(len(body)) > limit || response.ContentLength >= 0 && int64(len(body)) != response.ContentLength {
		return nil, errors.New("cve: NVD feed response is oversized or truncated")
	}
	return body, nil
}

func validFeedFile(path string, metadata feedMetadata) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != metadata.Size {
		return false
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil || hex.EncodeToString(hasher.Sum(nil)) != metadata.SHA256 {
		return false
	}
	return validFeedJSON(path)
}

type nvdFeed struct {
	Vulnerabilities *[]struct {
		CVE json.RawMessage `json:"cve"`
	} `json:"vulnerabilities"`
}

func validFeedJSON(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, feedMaxJSONBytes+1))
	var feed nvdFeed
	if decoder.Decode(&feed) != nil || feed.Vulnerabilities == nil {
		return false
	}
	var trailing any
	return errors.Is(decoder.Decode(&trailing), io.EOF)
}

func loadAllFeeds(feedsDir string, currentYear int) (map[string]json.RawMessage, int, string, error) {
	feeds := make([]string, 0, currentYear-2000)
	for year := 2002; year <= currentYear; year++ {
		feeds = append(feeds, "nvdcve-2.0-"+strconv.Itoa(year)+".json")
	}
	feeds = append(feeds, "nvdcve-2.0-modified.json")
	records := make(map[string]json.RawMessage)
	skipped := 0
	firstSkipped := ""
	for _, name := range feeds {
		file, err := os.Open(filepath.Join(feedsDir, name))
		if err != nil {
			return nil, skipped, firstSkipped, fmt.Errorf("cve: open verified feed %s: %w", name, err)
		}
		decoder := json.NewDecoder(io.LimitReader(file, feedMaxJSONBytes+1))
		var feed nvdFeed
		decodeErr := decoder.Decode(&feed)
		closeErr := file.Close()
		if err := errors.Join(decodeErr, closeErr); err != nil {
			return nil, skipped, firstSkipped, fmt.Errorf("cve: decode verified feed %s: %w", name, err)
		}
		if feed.Vulnerabilities == nil {
			return nil, skipped, firstSkipped, fmt.Errorf("cve: verified feed %s has no vulnerabilities array", name)
		}
		validInFeed := 0
		for _, vulnerability := range *feed.Vulnerabilities {
			id, valid := validCVERecord(vulnerability.CVE)
			if !valid {
				skipped++
				if firstSkipped == "" {
					firstSkipped = cveIDForWarning(vulnerability.CVE)
				}
				continue
			}
			records[id] = vulnerability.CVE
			validInFeed++
		}
		if len(*feed.Vulnerabilities) > 0 && validInFeed == 0 {
			return nil, skipped, firstSkipped, fmt.Errorf("cve: non-empty verified feed %s contains no valid CVE records", name)
		}
	}
	return records, skipped, firstSkipped, nil
}

func validCVERecord(record json.RawMessage) (string, bool) {
	if len(record) == 0 || !json.Valid(record) {
		return "", false
	}
	var value struct {
		ID           string `json:"id"`
		Published    string `json:"published"`
		LastModified string `json:"lastModified"`
	}
	if json.Unmarshal(record, &value) != nil || strings.TrimSpace(value.ID) == "" {
		return "", false
	}
	if _, err := parseNVDTime(value.Published); err != nil {
		return "", false
	}
	if _, err := parseNVDTime(value.LastModified); err != nil {
		return "", false
	}
	return value.ID, true
}

func cveIDForWarning(record json.RawMessage) string {
	var value struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(record, &value) != nil || strings.TrimSpace(value.ID) == "" {
		return "[unknown]"
	}
	return value.ID
}

func parseNVDTime(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return parsed.UTC(), nil
	}
	for _, layout := range []string{"2006-01-02T15:04:05.000", "2006-01-02T15:04:05"} {
		if parsed, err := time.ParseInLocation(layout, value, time.UTC); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, errors.New("invalid NVD timestamp")
}

func makeRecords(ids []string, records map[string]json.RawMessage) []json.RawMessage {
	result := make([]json.RawMessage, 0, len(ids))
	for _, id := range ids {
		result = append(result, records[id])
	}
	return result
}

func validDatabase(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	var records []json.RawMessage
	decoder := json.NewDecoder(file)
	if decoder.Decode(&records) != nil || len(records) == 0 {
		return false
	}
	for _, record := range records {
		if _, valid := validCVERecord(record); !valid {
			return false
		}
	}
	return true
}

func recentMarker(path string, maximumAge time.Duration) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	updated, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
	return err == nil && !updated.After(time.Now().Add(time.Minute)) && time.Since(updated) <= maximumAge
}

// HealthStatus reports NVD availability and freshness without network requests.
func (m *CVEManager) HealthStatus() string {
	if status, ok := sourcehealth.Status("cve_nvd"); ok {
		return status
	}
	if !m.validated.Load() {
		m.usable.Store(validDatabase(filepath.Join(m.dataDir, "nvd.json")))
		m.validated.Store(true)
	}
	if !m.usable.Load() {
		return "error"
	}
	if m.lastFailure.Load() || !recentMarker(filepath.Join(m.dataDir, ".last_updated"), maxHealthDataAge) {
		return "degraded"
	}
	return "ok"
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".nvd-*.tmp")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return replaceFeedFile(temporary, path)
}
