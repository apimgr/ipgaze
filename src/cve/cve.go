// Package cve downloads and stores CVE vulnerability databases for ipgaze.
// CVE data is stored in {dataDir}/security/cve/ and updated daily.
package cve

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/sourcehealth"
	"github.com/apimgr/ipgaze/src/tor"
)

// NVDAPIURL is the NVD (NIST National Vulnerability Database) CVE API 2.0
// endpoint, per AI.md PART 10 "Default Data Sources (Non-GeoIP)".
// The legacy JSON 1.1 data feeds (nvd.nist.gov/feeds/json/cve/1.1) were
// retired by NIST and now answer HTTP 403, so this is a REST API returning
// paginated JSON rather than a single gzipped dump.
const NVDAPIURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

const (
	// maxResultsPerPage is the largest page size the NVD CVE API 2.0 accepts.
	maxResultsPerPage = 2000
	requestDelay      = 6 * time.Second
	keyedRequestDelay = 600 * time.Millisecond
	maxUpdateWindow   = 120 * 24 * time.Hour
	// maxResponseBytes caps a single page response to prevent memory exhaustion.
	maxResponseBytes = 32 * 1024 * 1024
	// nvdTimeLayout is the extended ISO-8601 layout the API expects for the
	// lastModStartDate / lastModEndDate parameters.
	nvdTimeLayout = "2006-01-02T15:04:05.000"
)

// CVEManager manages CVE database downloads and storage.
type CVEManager struct {
	dataDir string
	apiURL  string
	apiKey  string
	client  *http.Client
	// requestDelay is the pause between paginated API requests. It is a
	// field rather than a constant so tests can drive the pagination loop
	// against a local server without waiting on the public rate limit.
	requestDelay time.Duration
	rateMu       sync.Mutex
	lastRequest  time.Time
	lastFailure  atomic.Bool
	validated    atomic.Bool
	usable       atomic.Bool
}

// NewCVEManager creates a new CVE manager. dataDir should be {data_dir}/security/cve/.
// Pass an empty apiURL to use the default NVD CVE API 2.0 endpoint.
func NewCVEManager(dataDir, apiURL string) *CVEManager {
	if apiURL == "" {
		apiURL = NVDAPIURL
	}
	return &CVEManager{
		dataDir:      dataDir,
		apiURL:       apiURL,
		client:       tor.NewHTTPClient(5 * time.Minute),
		requestDelay: requestDelay,
	}
}

// SetAPIKey configures the NVD API key used for authenticated requests.
func (m *CVEManager) SetAPIKey(apiKey string) {
	m.apiKey = apiKey
	if apiKey != "" {
		m.requestDelay = keyedRequestDelay
	} else {
		m.requestDelay = requestDelay
	}
}

// nvdResponse is the NVD CVE API 2.0 response envelope.
type nvdResponse struct {
	ResultsPerPage  int                `json:"resultsPerPage"`
	StartIndex      int                `json:"startIndex"`
	TotalResults    int                `json:"totalResults"`
	Format          string             `json:"format"`
	Version         string             `json:"version"`
	Timestamp       string             `json:"timestamp"`
	Vulnerabilities []nvdVulnerability `json:"vulnerabilities"`
}

// nvdVulnerability wraps a single CVE item in the vulnerabilities array.
type nvdVulnerability struct {
	CVE json.RawMessage `json:"cve"`
}

// nvdCVE is one CVE record as returned by the API 2.0 schema.
type nvdCVE struct {
	ID           string           `json:"id"`
	Published    string           `json:"published"`
	LastModified string           `json:"lastModified"`
	VulnStatus   string           `json:"vulnStatus"`
	Descriptions []nvdDescription `json:"descriptions"`
	Metrics      nvdMetrics       `json:"metrics"`
	References   []nvdReference   `json:"references"`
}

// nvdDescription is one localized description of a CVE.
type nvdDescription struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

// nvdMetrics holds the CVSS scoring blocks. Every field is optional; a CVE
// may carry any combination of scoring versions, or none at all.
type nvdMetrics struct {
	CVSSMetricV40 []nvdCVSSMetric `json:"cvssMetricV40"`
	CVSSMetricV31 []nvdCVSSMetric `json:"cvssMetricV31"`
	CVSSMetricV30 []nvdCVSSMetric `json:"cvssMetricV30"`
	CVSSMetricV2  []nvdCVSSMetric `json:"cvssMetricV2"`
}

// nvdCVSSMetric is one scoring entry. BaseSeverity sits beside cvssData for
// CVSS v2 records and inside cvssData for v3.x and v4.0 records, so both
// positions are decoded and metricSeverity picks whichever is populated.
type nvdCVSSMetric struct {
	Source       string      `json:"source"`
	Type         string      `json:"type"`
	CVSSData     nvdCVSSData `json:"cvssData"`
	BaseSeverity string      `json:"baseSeverity"`
}

// nvdCVSSData is the CVSS vector and score for one scoring entry.
type nvdCVSSData struct {
	Version      string  `json:"version"`
	VectorString string  `json:"vectorString"`
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
}

// nvdReference is one external reference URL for a CVE.
type nvdReference struct {
	URL    string `json:"url"`
	Source string `json:"source"`
}

// CVERecord is a normalized view of an NVD CVE object for callers that need
// only its commonly displayed fields. The on-disk file keeps raw NVD objects.
type CVERecord struct {
	ID           string   `json:"id"`
	Published    string   `json:"published"`
	LastModified string   `json:"last_modified"`
	VulnStatus   string   `json:"vuln_status,omitempty"`
	Description  string   `json:"description,omitempty"`
	Severity     string   `json:"severity,omitempty"`
	BaseScore    float64  `json:"base_score,omitempty"`
	VectorString string   `json:"vector_string,omitempty"`
	References   []string `json:"references,omitempty"`
}

// Update stores the NVD CVE objects as a JSON array and atomically merges
// incremental changes into the last known good database.
func (m *CVEManager) Update() error {
	err := m.update()
	m.lastFailure.Store(err != nil)
	if err == nil {
		m.usable.Store(true)
		m.validated.Store(true)
	}
	return err
}

func (m *CVEManager) update() error {
	if err := os.MkdirAll(m.dataDir, 0o755); err != nil {
		return fmt.Errorf("cve: create dir: %w", err)
	}

	end := time.Now().UTC().Truncate(time.Millisecond)
	dest := filepath.Join(m.dataDir, "nvd.json")
	marker := filepath.Join(m.dataDir, ".last_updated")
	merged := make(map[string]json.RawMessage)
	var start time.Time
	legacyEnvelope := false
	if raw, err := os.ReadFile(dest); err == nil {
		if isLegacyDatabaseEnvelope(raw) {
			legacyEnvelope = true
		} else {
			var existing []json.RawMessage
			if err := json.Unmarshal(raw, &existing); err != nil {
				return fmt.Errorf("cve: decode existing database: %w", err)
			}
			for _, record := range existing {
				id, err := cveID(record)
				if err != nil {
					return fmt.Errorf("cve: validate existing database: %w", err)
				}
				merged[id] = record
			}
			if stamp, err := os.ReadFile(marker); err == nil {
				start, err = time.Parse(time.RFC3339, strings.TrimSpace(string(stamp)))
				if err != nil {
					log.Printf("cve: invalid update marker; next refresh will perform a full download: %v", err)
					start = time.Time{}
				}
			} else if !os.IsNotExist(err) {
				return fmt.Errorf("cve: read update marker: %w", err)
			}
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("cve: read database: %w", err)
	}
	fullDownload := legacyEnvelope || start.IsZero() || len(merged) == 0
	if fullDownload {
		merged = make(map[string]json.RawMessage)
		if err := m.fetchWindow(time.Time{}, end, false, merged); err != nil {
			return err
		}
	} else {
		for windowStart := start; windowStart.Before(end); {
			windowEnd := windowStart.Add(maxUpdateWindow)
			if windowEnd.After(end) {
				windowEnd = end
			}
			if err := m.fetchWindow(windowStart, windowEnd, true, merged); err != nil {
				return err
			}
			windowStart = windowEnd
		}
	}
	ids := make([]string, 0, len(merged))
	for id := range merged {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	data, err := json.Marshal(makeRecords(ids, merged))
	if err != nil {
		return fmt.Errorf("cve: encode database: %w", err)
	}
	if len(ids) == 0 {
		return errors.New("cve: NVD response contained no valid records")
	}
	if err := writeFileAtomic(dest, data, 0o644); err != nil {
		return fmt.Errorf("cve: write file: %w", err)
	}
	log.Printf("cve: updated database (%d CVEs, %d bytes)", len(ids), len(data))
	if err := writeFileAtomic(marker, []byte(end.Format(time.RFC3339)+"\n"), 0o644); err != nil {
		return fmt.Errorf("cve: write update marker: %w", err)
	}
	return nil
}

func isLegacyDatabaseEnvelope(raw []byte) bool {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil || envelope == nil {
		return false
	}
	for _, key := range []string{"source", "updated_at", "range_start", "range_end", "count", "cves"} {
		if len(envelope[key]) == 0 {
			return false
		}
	}
	var records []json.RawMessage
	return json.Unmarshal(envelope["cves"], &records) == nil
}

// HealthStatus reports NVD freshness without making network requests.
func (m *CVEManager) HealthStatus() string {
	if status, ok := sourcehealth.Status("cve_nvd"); ok {
		return status
	}
	if !m.validated.Load() {
		m.usable.Store(m.validateDatabase())
		m.validated.Store(true)
	}
	if !m.usable.Load() {
		if m.validateDatabase() {
			m.usable.Store(true)
		} else {
			return "error"
		}
	}
	if m.lastFailure.Load() {
		return "degraded"
	}
	stamp, err := os.ReadFile(filepath.Join(m.dataDir, ".last_updated"))
	if err != nil {
		return "degraded"
	}
	updated, err := time.Parse(time.RFC3339, strings.TrimSpace(string(stamp)))
	if err != nil || time.Since(updated) > 72*time.Hour || updated.After(time.Now().Add(time.Minute)) {
		return "degraded"
	}
	return "ok"
}

func (m *CVEManager) validateDatabase() bool {
	data, err := os.ReadFile(filepath.Join(m.dataDir, "nvd.json"))
	if err != nil || len(data) == 0 {
		return false
	}
	var records []json.RawMessage
	if json.Unmarshal(data, &records) != nil || len(records) == 0 {
		return false
	}
	for _, record := range records {
		if _, err := cveID(record); err != nil {
			return false
		}
	}
	return true
}

func (m *CVEManager) fetchWindow(start, end time.Time, incremental bool, records map[string]json.RawMessage) error {
	startIndex, expectedTotal := 0, -1
	for {
		resp, err := m.fetchPage(start, end, startIndex, incremental)
		if err != nil {
			return err
		}
		if resp.StartIndex != startIndex || resp.TotalResults < 0 || len(resp.Vulnerabilities) > maxResultsPerPage {
			return fmt.Errorf("cve: invalid NVD pagination at index %d", startIndex)
		}
		if expectedTotal < 0 {
			expectedTotal = resp.TotalResults
		} else if resp.TotalResults != expectedTotal {
			return fmt.Errorf("cve: NVD totalResults changed during pagination")
		}
		if startIndex > expectedTotal || len(resp.Vulnerabilities) > expectedTotal-startIndex {
			return fmt.Errorf("cve: NVD page exceeds totalResults at index %d", startIndex)
		}
		if len(resp.Vulnerabilities) == 0 && startIndex < expectedTotal {
			return fmt.Errorf("cve: incomplete NVD pagination at index %d", startIndex)
		}
		for _, item := range resp.Vulnerabilities {
			id, err := cveID(item.CVE)
			if err != nil {
				return fmt.Errorf("cve: invalid NVD CVE at index %d: %w", startIndex, err)
			}
			records[id] = item.CVE
		}
		startIndex += len(resp.Vulnerabilities)
		if startIndex >= expectedTotal {
			return nil
		}
	}
}

func cveID(record json.RawMessage) (string, error) {
	var value struct {
		ID string `json:"id"`
	}
	if len(record) == 0 || !json.Valid(record) {
		return "", errors.New("empty or invalid CVE object")
	}
	if err := json.Unmarshal(record, &value); err != nil || value.ID == "" {
		return "", errors.New("CVE object has no id")
	}
	return value.ID, nil
}

func makeRecords(ids []string, records map[string]json.RawMessage) []json.RawMessage {
	result := make([]json.RawMessage, 0, len(ids))
	for _, id := range ids {
		result = append(result, records[id])
	}
	return result
}

// fetchPage requests a single page of results from the CVE API 2.0.
func (m *CVEManager) fetchPage(start, end time.Time, startIndex int, incremental bool) (result *nvdResponse, retErr error) {
	m.rateMu.Lock()
	if wait := m.requestDelay - time.Since(m.lastRequest); wait > 0 {
		time.Sleep(wait)
	}
	m.lastRequest = time.Now()
	m.rateMu.Unlock()
	pageURL, err := m.pageURL(start, end, startIndex, incremental)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodGet, pageURL, nil)
	if err != nil {
		return nil, fmt.Errorf("cve: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", commonversion.ServerUserAgent())
	if m.apiKey != "" {
		req.Header.Set("apiKey", m.apiKey)
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cve: download feed: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, resp.Body.Close()) }()
	if resp.StatusCode != http.StatusOK {
		sourcehealth.MarkGone("cve_nvd", m.apiURL, resp.StatusCode, "error")
		return nil, fmt.Errorf("cve: HTTP %d from %s", resp.StatusCode, m.apiURL)
	}
	limited := io.LimitReader(resp.Body, maxResponseBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("cve: read response: %w", err)
	}
	if resp.ContentLength > int64(len(body)) {
		return nil, fmt.Errorf("cve: short response body: got %d of %d bytes", len(body), resp.ContentLength)
	}
	if len(body) == maxResponseBytes {
		return nil, fmt.Errorf("cve: response exceeds %d bytes", maxResponseBytes)
	}
	var parsed nvdResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("cve: decode response: %w", err)
	}
	sourcehealth.Clear("cve_nvd")
	return &parsed, nil
}

// pageURL builds the request URL for one page, carrying the modification
// window and pagination cursor as query parameters. Any query parameters
// already present on the configured endpoint are preserved.
func (m *CVEManager) pageURL(start, end time.Time, startIndex int, incremental ...bool) (string, error) {
	u, err := url.Parse(m.apiURL)
	if err != nil {
		return "", fmt.Errorf("cve: parse source URL: %w", err)
	}
	q := u.Query()
	q.Set("resultsPerPage", strconv.Itoa(maxResultsPerPage))
	q.Set("startIndex", strconv.Itoa(startIndex))
	if len(incremental) > 0 && incremental[0] {
		q.Set("lastModStartDate", start.UTC().Format(nvdTimeLayout)+"Z")
		q.Set("lastModEndDate", end.UTC().Format(nvdTimeLayout)+"Z")
	} else {
		q.Del("lastModStartDate")
		q.Del("lastModEndDate")
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// newCVERecord normalizes one API 2.0 CVE item into its stored form.
func newCVERecord(c nvdCVE) CVERecord {
	rec := CVERecord{
		ID:           c.ID,
		Published:    c.Published,
		LastModified: c.LastModified,
		VulnStatus:   c.VulnStatus,
		Description:  englishDescription(c.Descriptions),
	}
	if metric, ok := primaryMetric(c.Metrics); ok {
		rec.Severity = metricSeverity(metric)
		rec.BaseScore = metric.CVSSData.BaseScore
		rec.VectorString = metric.CVSSData.VectorString
	}
	for _, ref := range c.References {
		if ref.URL != "" {
			rec.References = append(rec.References, ref.URL)
		}
	}
	return rec
}

// englishDescription returns the English description, falling back to the
// first available one when NVD has not published an English text.
func englishDescription(descriptions []nvdDescription) string {
	for _, d := range descriptions {
		if d.Lang == "en" {
			return d.Value
		}
	}
	if len(descriptions) > 0 {
		return descriptions[0].Value
	}
	return ""
}

// primaryMetric returns the highest-precedence CVSS entry available for a
// CVE: v4.0, then v3.1, v3.0, then the legacy v2 score.
func primaryMetric(m nvdMetrics) (nvdCVSSMetric, bool) {
	for _, group := range [][]nvdCVSSMetric{m.CVSSMetricV40, m.CVSSMetricV31, m.CVSSMetricV30, m.CVSSMetricV2} {
		if len(group) > 0 {
			return group[0], true
		}
	}
	return nvdCVSSMetric{}, false
}

// metricSeverity reads baseSeverity from wherever the scoring version puts it.
func metricSeverity(metric nvdCVSSMetric) string {
	if metric.CVSSData.BaseSeverity != "" {
		return metric.CVSSData.BaseSeverity
	}
	return metric.BaseSeverity
}

// writeFileAtomic writes data to a temp file in the same directory as path,
// then renames it into place, so a concurrent reader or a crash mid-write
// never observes a partially written CVE database file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		if err := os.Remove(tmpPath); err != nil && !os.IsNotExist(err) {
			log.Printf("cve: remove temporary file %s: %v", tmpPath, err)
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
