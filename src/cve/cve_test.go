package cve

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/sourcehealth"
)

func TestNewCVEManagerDefaultsToNVDJSONFeedDirectory(t *testing.T) {
	manager := NewCVEManager(t.TempDir(), "")
	if manager.feedBaseURL != NVDFeedURL {
		t.Fatalf("default NVD feed URL = %q, want %q", manager.feedBaseURL, NVDFeedURL)
	}
}

func TestParseFeedMetadataRequiresValidSHAAndSize(t *testing.T) {
	data := []byte("lastModifiedDate:2026-12-01T00:00:00-00:00\nsize:123\nzipSize:45\ngzSize:45\nsha256:" + strings.Repeat("a", 64) + "\n")
	metadata, err := parseFeedMetadata(data)
	if err != nil {
		t.Fatalf("parse valid NVD metadata: %v", err)
	}
	if metadata.Size != 123 || metadata.ZipSize != 45 || metadata.GZSize != 45 || metadata.SHA256 != strings.Repeat("a", 64) {
		t.Fatalf("parsed NVD metadata = %+v", metadata)
	}
	for _, invalid := range [][]byte{
		[]byte("size:12\nsha256:bad\n"),
		[]byte("size:0\nsha256:" + strings.Repeat("a", 64) + "\n"),
	} {
		if _, err := parseFeedMetadata(invalid); err == nil {
			t.Errorf("accepted invalid metadata %q", invalid)
		}
	}
}

func TestParseNVDTimeAcceptsUTCWithoutZoneAndRFC3339(t *testing.T) {
	for _, value := range []string{"2026-12-01T12:30:45.000", "2026-12-01T12:30:45Z", "2026-12-01T07:30:45-05:00"} {
		parsed, err := parseNVDTime(value)
		if err != nil || parsed.Location() != time.UTC || parsed.Hour() != 12 || parsed.Minute() != 30 {
			t.Errorf("parseNVDTime(%q) = %s, %v", value, parsed, err)
		}
	}
	if _, err := parseNVDTime("not-a-time"); err == nil {
		t.Fatal("accepted invalid NVD timestamp")
	}
}

func TestUpdateContextDownloadsVerifiedFeedsAndUsesModifiedIncrementally(t *testing.T) {
	var metadataRequests atomic.Int32
	var archiveRequests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(request.URL.Path), "nvdcve-2.0-"), ".meta")
		if strings.HasSuffix(request.URL.Path, ".meta") {
			metadataRequests.Add(1)
			body := feedFixture(name)
			digest := sha256.Sum256(body)
			compressed := gzipFixture(body)
			fmt.Fprintf(writer, "lastModifiedDate:2026-12-01T00:00:00-00:00\nsize:%d\nzipSize:%d\ngzSize:%d\nsha256:%s\n", len(body), len(compressed), len(compressed), hex.EncodeToString(digest[:]))
			return
		}
		archiveRequests.Add(1)
		body := feedFixture(strings.TrimSuffix(strings.TrimPrefix(filepath.Base(request.URL.Path), "nvdcve-2.0-"), ".json.gz"))
		writer.Header().Set("Content-Type", "application/gzip")
		_, _ = writer.Write(gzipFixture(body))
	}))
	defer server.Close()

	dataDir := t.TempDir()
	manager := NewCVEManager(dataDir, server.URL)
	if err := manager.UpdateContext(context.Background()); err != nil {
		t.Fatalf("initial feed update: %v", err)
	}
	var records []json.RawMessage
	data, err := os.ReadFile(filepath.Join(dataDir, "nvd.json"))
	if err != nil || json.Unmarshal(data, &records) != nil {
		t.Fatalf("read merged NVD database: %v", err)
	}
	expectedYears := time.Now().UTC().Year() - 2002 + 1
	if len(records) != expectedYears+1 {
		t.Fatalf("merged %d records, want %d annual plus modified records", len(records), expectedYears+1)
	}
	firstArchiveCount := archiveRequests.Load()
	firstMetadataCount := metadataRequests.Load()
	if firstArchiveCount != int32(expectedYears+1) || firstMetadataCount != int32(expectedYears+1) {
		t.Fatalf("first load requested %d archives and %d metadata files", firstArchiveCount, firstMetadataCount)
	}
	if err := manager.UpdateContext(context.Background()); err != nil {
		t.Fatalf("incremental unchanged update: %v", err)
	}
	if archiveRequests.Load() != firstArchiveCount || metadataRequests.Load() != firstMetadataCount+1 {
		t.Fatalf("unchanged incremental update requested %d archives and %d metadata files", archiveRequests.Load()-firstArchiveCount, metadataRequests.Load()-firstMetadataCount)
	}
	if _, err := os.Stat(filepath.Join(dataDir, ".last_updated")); err != nil {
		t.Fatalf("freshness marker missing: %v", err)
	}
}

func TestUpdateContextLeavesDatabaseAndMarkerOnMetaFailure(t *testing.T) {
	dataDir := t.TempDir()
	oldDatabase := []byte("[{\"id\":\"CVE-2026-0001\",\"published\":\"2026-01-01T00:00:00.000\",\"lastModified\":\"2026-01-01T00:00:00.000\"}]")
	oldMarker := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339) + "\n"
	if err := os.WriteFile(filepath.Join(dataDir, "nvd.json"), oldDatabase, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, ".last_updated"), []byte(oldMarker), 0o600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.NotFound(writer, request)
	}))
	defer server.Close()
	manager := NewCVEManager(dataDir, server.URL)
	if err := manager.UpdateContext(context.Background()); err == nil {
		t.Fatal("expected missing feed metadata to fail")
	}
	current, err := os.ReadFile(filepath.Join(dataDir, "nvd.json"))
	if err != nil || !bytes.Equal(current, oldDatabase) {
		t.Fatalf("failed update changed last good database: %v", err)
	}
	currentMarker, err := os.ReadFile(filepath.Join(dataDir, ".last_updated"))
	if err != nil || string(currentMarker) != oldMarker {
		t.Fatalf("failed update changed freshness marker: %v", err)
	}
}

func TestTransientNVDFailureReplacesPriorPermanentHealth(t *testing.T) {
	sourcehealth.Clear("cve_nvd")
	t.Cleanup(func() { sourcehealth.Clear("cve_nvd") })
	sourcehealth.MarkGone("cve_nvd", "https://nvd.example/feed", http.StatusNotFound, "error")
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	manager := NewCVEManager(t.TempDir(), server.URL)
	if err := manager.UpdateContext(context.Background()); err == nil {
		t.Fatal("expected transient HTTP failure")
	}
	if status, ok := sourcehealth.Status("cve_nvd"); !ok || status != "degraded" {
		t.Fatalf("health after transient failure = %q, %t; want degraded", status, ok)
	}
}

func TestValidCVERecordSkipsInvalidTimestamps(t *testing.T) {
	valid := json.RawMessage(`{"id":"CVE-2026-1234","published":"2026-01-01T00:00:00.000","lastModified":"2026-01-02T00:00:00Z"}`)
	if _, ok := validCVERecord(valid); !ok {
		t.Fatal("valid NVD record was rejected")
	}
	invalid := json.RawMessage(`{"id":"CVE-2026-1234","published":"bad","lastModified":"2026-01-02T00:00:00Z"}`)
	if _, ok := validCVERecord(invalid); ok {
		t.Fatal("record with invalid timestamp was accepted")
	}
}

func TestLoadAllFeedsRejectsNonEmptyFeedWithoutValidRecords(t *testing.T) {
	feedsDir := t.TempDir()
	currentYear := time.Now().UTC().Year()
	for year := 2002; year <= currentYear; year++ {
		data := []byte(`{"vulnerabilities":[]}`)
		if year == 2002 {
			data = []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2002-0001","published":"invalid","lastModified":"invalid"}}]}`)
		}
		if err := os.WriteFile(filepath.Join(feedsDir, fmt.Sprintf("nvdcve-2.0-%d.json", year)), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(feedsDir, "nvdcve-2.0-modified.json"), []byte(`{"vulnerabilities":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := loadAllFeeds(feedsDir, currentYear); err == nil {
		t.Fatal("accepted a non-empty feed with no valid CVE records")
	}
}

func TestValidFeedJSONRequiresNVDShapeAndNoTrailingData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "feed.json")
	for _, data := range [][]byte{[]byte(`{}`), []byte(`{"vulnerabilities":[]} {}`)} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if validFeedJSON(path) {
			t.Errorf("accepted invalid NVD feed JSON %q", data)
		}
	}
}

func feedFixture(name string) []byte {
	id := "CVE-2026-9999"
	if year, err := strconv.Atoi(name); err == nil {
		id = fmt.Sprintf("CVE-%04d-0001", year)
	}
	return []byte(fmt.Sprintf(`{"vulnerabilities":[{"cve":{"id":%q,"published":"2026-01-01T00:00:00.000","lastModified":"2026-01-02T00:00:00.000"}}]}`, id))
}

func gzipFixture(data []byte) []byte {
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	_, _ = writer.Write(data)
	_ = writer.Close()
	return buffer.Bytes()
}
