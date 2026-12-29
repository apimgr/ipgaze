// Package trivy manages the optional Trivy vulnerability database.
package trivy

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/apimgr/ipgaze/src/tor"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

const (
	layerMediaType     = "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"
	maxDatabaseBytes   = int64(2 << 30)
	maxMetadataBytes   = int64(1 << 20)
	maxHealthDataAge   = 72 * time.Hour
	defaultPullTimeout = 10 * time.Minute
)

// Metadata is the subset of Trivy DB metadata used for freshness decisions.
type Metadata struct {
	NextUpdate time.Time `json:"nextUpdate"`
}

// Manager downloads, validates, and atomically replaces a Trivy database.
type Manager struct {
	DataDir string
	Source  string
	Enabled bool

	lastFailure atomic.Bool
}

// NewManager creates a manager for {data_dir}/security/trivy/.
func NewManager(dataDir, source string, enabled bool) *Manager {
	return &Manager{DataDir: dataDir, Source: source, Enabled: enabled}
}

// Update refreshes the database unless its metadata says an update is not due.
func (m *Manager) Update() (retErr error) {
	return m.UpdateContext(context.Background())
}

// UpdateContext refreshes the database until its pull timeout or caller context expires.
func (m *Manager) UpdateContext(parent context.Context) (retErr error) {
	if !m.Enabled {
		return nil
	}
	defer func() { m.lastFailure.Store(retErr != nil) }()
	if m.hasFutureNextUpdate() {
		return nil
	}
	if m.Source == "" {
		return errors.New("trivy: source is empty")
	}
	ref, err := name.ParseReference(m.Source)
	if err != nil {
		return fmt.Errorf("trivy: parse source: %w", err)
	}
	ctx, cancel := context.WithTimeout(parent, defaultPullTimeout)
	defer cancel()
	client := tor.NewHTTPClient(defaultPullTimeout)
	options := []remote.Option{remote.WithContext(ctx)}
	if client.Transport != nil {
		options = append(options, remote.WithTransport(client.Transport))
	}
	img, err := remote.Image(ref, options...)
	if err != nil {
		return fmt.Errorf("trivy: pull image: %w", err)
	}
	return m.replaceFromImage(ctx, img)
}

func (m *Manager) replaceFromImage(ctx context.Context, img v1.Image) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.DataDir), 0o755); err != nil {
		return fmt.Errorf("trivy: create data parent: %w", err)
	}
	stage, err := os.MkdirTemp(filepath.Dir(m.DataDir), ".trivy-update-*")
	if err != nil {
		return fmt.Errorf("trivy: create staging directory: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(stage); err != nil && !os.IsNotExist(err) {
			log.Printf("trivy: remove staging directory: %v", err)
		}
	}()
	if err := os.Chmod(stage, 0o755); err != nil {
		return fmt.Errorf("trivy: set staging permissions: %w", err)
	}
	layers, err := img.Layers()
	if err != nil {
		return fmt.Errorf("trivy: read image layers: %w", err)
	}
	var selected v1.Layer
	for _, layer := range layers {
		mediaType, err := layer.MediaType()
		if err != nil {
			return fmt.Errorf("trivy: read layer media type: %w", err)
		}
		if string(mediaType) == layerMediaType {
			if selected != nil {
				return errors.New("trivy: image contains multiple Trivy database layers")
			}
			selected = layer
		}
	}
	if selected == nil {
		return fmt.Errorf("trivy: image has no %s layer", layerMediaType)
	}
	compressed, err := selected.Compressed()
	if err != nil {
		return fmt.Errorf("trivy: read compressed database layer: %w", err)
	}
	if err := extractLayerContext(ctx, compressed, stage); err != nil {
		_ = compressed.Close()
		return err
	}
	if err := compressed.Close(); err != nil {
		return fmt.Errorf("trivy: close compressed layer: %w", err)
	}
	metadataPath := filepath.Join(stage, "metadata.json")
	if _, err := readMetadata(metadataPath); err != nil {
		return err
	}
	dbPath := filepath.Join(stage, "trivy.db")
	dbInfo, err := os.Stat(dbPath)
	if err != nil || !dbInfo.Mode().IsRegular() || dbInfo.Size() == 0 {
		return errors.New("trivy: database file is missing or empty")
	}
	marker := []byte(time.Now().UTC().Format(time.RFC3339) + "\n")
	if err := os.WriteFile(filepath.Join(stage, ".last_updated"), marker, 0o644); err != nil {
		return fmt.Errorf("trivy: write staged freshness marker: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := replaceDirectory(stage, m.DataDir); err != nil {
		return fmt.Errorf("trivy: replace database: %w", err)
	}
	return nil
}

func extractLayer(compressed io.Reader, destination string) error {
	return extractLayerContext(context.Background(), compressed, destination)
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func extractLayerContext(ctx context.Context, compressed io.Reader, destination string) error {
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return fmt.Errorf("trivy: open gzip layer: %w", err)
	}
	buffered := bufio.NewReader(gz)
	reader := tar.NewReader(contextReader{ctx: ctx, reader: buffered})
	seen := map[string]bool{}
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			if _, err := io.Copy(io.Discard, contextReader{ctx: ctx, reader: buffered}); err != nil {
				_ = gz.Close()
				return fmt.Errorf("trivy: verify gzip layer: %w", err)
			}
			break
		}
		if err != nil {
			_ = gz.Close()
			return fmt.Errorf("trivy: read tar layer: %w", err)
		}
		cleanName := path.Clean(header.Name)
		if path.IsAbs(cleanName) || cleanName == ".." || strings.HasPrefix(cleanName, "../") {
			_ = gz.Close()
			return fmt.Errorf("trivy: unsafe archive path %q", header.Name)
		}
		if header.Typeflag == tar.TypeDir {
			continue
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != 0 {
			_ = gz.Close()
			return fmt.Errorf("trivy: unsupported archive entry type for %q", header.Name)
		}
		base := path.Base(cleanName)
		limit := int64(0)
		switch base {
		case "trivy.db":
			limit = maxDatabaseBytes
		case "metadata.json":
			limit = maxMetadataBytes
		default:
			continue
		}
		if seen[base] {
			_ = gz.Close()
			return fmt.Errorf("trivy: duplicate %s in archive", base)
		}
		if header.Size <= 0 || header.Size > limit {
			_ = gz.Close()
			return fmt.Errorf("trivy: invalid size for %s", base)
		}
		out, err := os.OpenFile(filepath.Join(destination, base), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			_ = gz.Close()
			return fmt.Errorf("trivy: create %s: %w", base, err)
		}
		written, copyErr := io.Copy(out, io.LimitReader(reader, limit+1))
		closeErr := out.Close()
		if copyErr != nil || closeErr != nil {
			_ = gz.Close()
			return fmt.Errorf("trivy: extract %s: %w", base, errors.Join(copyErr, closeErr))
		}
		if written != header.Size {
			_ = gz.Close()
			return fmt.Errorf("trivy: short %s entry: got %d of %d bytes", base, written, header.Size)
		}
		seen[base] = true
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("trivy: close gzip layer: %w", err)
	}
	if !seen["trivy.db"] || !seen["metadata.json"] {
		return errors.New("trivy: layer must contain non-empty trivy.db and metadata.json files")
	}
	if _, err := readMetadata(filepath.Join(destination, "metadata.json")); err != nil {
		return fmt.Errorf("trivy: validate metadata: %w", err)
	}
	return nil
}

func readMetadata(path string) (metadata Metadata, retErr error) {
	file, err := os.Open(path)
	if err != nil {
		return metadata, fmt.Errorf("trivy: open metadata: %w", err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil && retErr == nil {
			retErr = fmt.Errorf("trivy: close metadata: %w", closeErr)
		}
	}()
	data, err := io.ReadAll(io.LimitReader(file, maxMetadataBytes+1))
	if err != nil {
		return metadata, fmt.Errorf("trivy: read metadata: %w", err)
	}
	if len(data) == 0 || int64(len(data)) > maxMetadataBytes {
		return metadata, errors.New("trivy: metadata is empty or too large")
	}
	if err := json.Unmarshal(data, &metadata); err != nil {
		return metadata, fmt.Errorf("trivy: decode metadata: %w", err)
	}
	if metadata.NextUpdate.IsZero() {
		return metadata, errors.New("trivy: metadata has no nextUpdate")
	}
	return metadata, nil
}

func (m *Manager) hasFutureNextUpdate() bool {
	dbInfo, err := os.Stat(filepath.Join(m.DataDir, "trivy.db"))
	if err != nil || !dbInfo.Mode().IsRegular() || dbInfo.Size() == 0 {
		return false
	}
	metadata, err := readMetadata(filepath.Join(m.DataDir, "metadata.json"))
	return err == nil && metadata.NextUpdate.After(time.Now())
}

// HealthStatus reports local database availability and freshness without network access.
func (m *Manager) HealthStatus() string {
	dbInfo, dbErr := os.Stat(filepath.Join(m.DataDir, "trivy.db"))
	_, metaErr := readMetadata(filepath.Join(m.DataDir, "metadata.json"))
	if dbErr != nil || !dbInfo.Mode().IsRegular() || dbInfo.Size() == 0 || metaErr != nil {
		return "error"
	}
	if m.lastFailure.Load() {
		return "degraded"
	}
	stamp, err := os.ReadFile(filepath.Join(m.DataDir, ".last_updated"))
	if err != nil {
		return "degraded"
	}
	updated, err := time.Parse(time.RFC3339, strings.TrimSpace(string(stamp)))
	if err != nil || time.Since(updated) > maxHealthDataAge || updated.After(time.Now().Add(time.Minute)) {
		return "degraded"
	}
	return "ok"
}

func replaceDirectory(staged, destination string) error {
	if info, err := os.Lstat(destination); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("existing data path is not a directory")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	backup := staged + ".previous"
	hadPrevious := false
	if _, err := os.Lstat(destination); err == nil {
		if err := os.Rename(destination, backup); err != nil {
			return err
		}
		hadPrevious = true
	}
	if err := os.Rename(staged, destination); err != nil {
		if hadPrevious {
			if restoreErr := os.Rename(backup, destination); restoreErr != nil {
				return errors.Join(err, fmt.Errorf("restore prior database: %w", restoreErr))
			}
		}
		return err
	}
	if hadPrevious {
		if err := os.RemoveAll(backup); err != nil {
			log.Printf("trivy: remove replaced database: %v", err)
		}
	}
	return nil
}
