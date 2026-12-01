package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/apimgr/ipgaze/src/common/urlutil"
	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp"
)

// brandingLogoRefreshInterval is the fixed remote-logo refresh interval from
// AI.md "Branding & SEO" → "Image Scaling" → "Scaling Rules".
const brandingLogoRefreshInterval = 24 * time.Hour

// brandingLogoCacheSubdir stores source images and generated variants under
// DataDir; pages never hotlink remote image URLs.
const brandingLogoCacheSubdir = "branding"

// brandingLogoMIMEExt maps the content types FetchRemoteImage accepts to a
// file extension used for the on-disk cache and the Content-Type served back.
var brandingLogoMIMEExt = map[string]string{
	"image/png":     "png",
	"image/jpeg":    "jpg",
	"image/gif":     "gif",
	"image/webp":    "webp",
	"image/x-icon":  "ico",
	"image/svg+xml": "svg",
}

var embeddedBrandingLogoVariants sync.Map

// brandingLogoCache holds the in-memory copy of the currently served logo so
// that most requests never touch disk. It is safe for concurrent use.
type brandingLogoCache struct {
	mu          sync.RWMutex
	data        []byte
	variants    map[int][]byte
	contentType string
	fetchedAt   time.Time
	sourceURL   string
	fetching    bool
}

// newBrandingLogoCache returns an empty cache; the embedded default is served
// until the first successful remote fetch populates it.
func newBrandingLogoCache() *brandingLogoCache {
	return &brandingLogoCache{}
}

// get returns the currently cached image (if any) and whether a refresh is
// warranted (empty, or older than brandingLogoRefreshInterval, or the
// configured source URL changed).
func (c *brandingLogoCache) get(logoURL string) (data []byte, contentType string, needsRefresh bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	stale := c.data == nil || c.sourceURL != logoURL || time.Since(c.fetchedAt) > brandingLogoRefreshInterval
	return c.data, c.contentType, stale && !c.fetching
}

// beginFetch marks a fetch as in-flight, returning false if one is already
// running (so callers never stack concurrent fetches of the same URL).
func (c *brandingLogoCache) beginFetch() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fetching {
		return false
	}
	c.fetching = true
	return true
}

func (c *brandingLogoCache) endFetch() {
	c.mu.Lock()
	c.fetching = false
	c.mu.Unlock()
}

func (c *brandingLogoCache) set(data []byte, contentType, sourceURL string) {
	c.mu.Lock()
	c.data = data
	c.variants = make(map[int][]byte, 2)
	for _, width := range []int{50, 200} {
		if variant, err := resizeBrandingLogo(data, width); err == nil {
			c.variants[width] = variant
		} else if contentType == "image/svg+xml" || contentType == "image/x-icon" {
			c.variants[width] = data
		}
	}
	c.contentType = contentType
	c.sourceURL = sourceURL
	c.fetchedAt = time.Now()
	c.mu.Unlock()
}

func (c *brandingLogoCache) variant(width int) []byte {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.variants[width]
}

// brandingLogoCacheFilePath returns the on-disk cache path for a given
// source URL and content type, keyed by a hash of the URL so switching the
// configured logo URL never serves a stale file from a previous one.
func brandingLogoCacheFilePath(dataDir, sourceURL, contentType string) string {
	ext := brandingLogoMIMEExt[contentType]
	if ext == "" {
		ext = "bin"
	}
	sum := sha256.Sum256([]byte(sourceURL))
	name := "logo-" + hex.EncodeToString(sum[:8]) + "." + ext
	return filepath.Join(dataDir, brandingLogoCacheSubdir, name)
}

// loadBrandingLogoFromDisk reads a previously-cached logo for sourceURL, if
// present, regardless of how stale it is (used as a fallback while a fresh
// fetch is attempted).
func loadBrandingLogoFromDisk(dataDir, sourceURL string) (data []byte, contentType string, ok bool) {
	for ct, ext := range brandingLogoMIMEExt {
		path := filepath.Join(dataDir, brandingLogoCacheSubdir, "logo-"+brandingLogoURLHash(sourceURL)+"."+ext)
		if b, err := os.ReadFile(path); err == nil {
			return b, ct, true
		}
	}
	return nil, "", false
}

func brandingLogoURLHash(sourceURL string) string {
	sum := sha256.Sum256([]byte(sourceURL))
	return hex.EncodeToString(sum[:8])
}

func resizeBrandingLogo(data []byte, width int) ([]byte, error) {
	if width <= 0 {
		return nil, errors.New("invalid logo width")
	}
	config, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || config.Width <= 0 || config.Height <= 0 || config.Width > 12000 || config.Height > 12000 || int64(config.Width)*int64(config.Height) > 20_000_000 {
		return nil, errors.New("logo contents or dimensions are invalid")
	}
	source, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	bounds := source.Bounds()
	sourceWidth := bounds.Dx()
	sourceHeight := bounds.Dy()
	if sourceWidth <= 0 || sourceHeight <= 0 || int64(sourceWidth)*int64(sourceHeight) > 20_000_000 {
		return nil, errors.New("logo dimensions exceed the image limit")
	}
	height := (sourceHeight*width + sourceWidth/2) / sourceWidth
	if height < 1 {
		height = 1
	}
	if height > 16384 {
		return nil, errors.New("scaled logo exceeds the image limit")
	}
	destination := image.NewRGBA(image.Rect(0, 0, width, height))
	draw.CatmullRom.Scale(destination, destination.Bounds(), source, bounds, draw.Src, nil)
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, destination); err != nil {
		return nil, err
	}
	return encoded.Bytes(), nil
}

func readBrandingImage(ctx context.Context, configDir, source string) ([]byte, string, error) {
	if strings.HasPrefix(source, "http://") || strings.HasPrefix(source, "https://") {
		cfg := urlutil.DefaultFetchRemoteImageConfig()
		data, contentType, err := urlutil.FetchRemoteImage(ctx, source, cfg)
		if err != nil {
			return nil, "", err
		}
		return validateBrandingImage(data, contentType)
	}
	if strings.HasPrefix(source, "data:") {
		if len(source) > 800_000 {
			return nil, "", errors.New("branding image data URI exceeds 256 KiB")
		}
		metadata, encoded, found := strings.Cut(source, ",")
		if !found {
			return nil, "", errors.New("invalid branding image data URI")
		}
		metadata = strings.TrimPrefix(metadata, "data:")
		isBase64 := strings.HasSuffix(strings.ToLower(metadata), ";base64")
		if isBase64 {
			metadata = metadata[:len(metadata)-len(";base64")]
		}
		mediaType, _, err := mime.ParseMediaType(metadata)
		if err != nil || (mediaType != "image/png" && mediaType != "image/jpeg" && mediaType != "image/webp" && mediaType != "image/x-icon" && mediaType != "image/svg+xml") {
			return nil, "", errors.New("invalid branding image data URI type")
		}
		var data []byte
		if isBase64 {
			data, err = base64.StdEncoding.DecodeString(encoded)
		} else {
			var decoded string
			decoded, err = url.PathUnescape(encoded)
			data = []byte(decoded)
		}
		if err != nil {
			return nil, "", errors.New("invalid branding image data URI payload")
		}
		if len(data) > 256<<10 {
			return nil, "", errors.New("branding image data URI exceeds 256 KiB")
		}
		return validateBrandingImage(data, mediaType)
	}
	if configDir == "" || source == "" || filepath.Base(source) != source || strings.ContainsAny(source, `/\\`) {
		return nil, "", errors.New("branding image must be an HTTPS URL, data URI, or asset filename")
	}
	assetTypes := map[string]string{
		".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon",
		".webp": "image/webp", ".jpg": "image/jpeg",
	}
	contentType, ok := assetTypes[strings.ToLower(filepath.Ext(source))]
	if !ok {
		return nil, "", errors.New("branding asset extension is not supported")
	}
	assetsDir := filepath.Join(configDir, "assets")
	resolvedDir, err := filepath.EvalSymlinks(assetsDir)
	if err != nil {
		return nil, "", err
	}
	resolvedPath, err := filepath.EvalSymlinks(filepath.Join(assetsDir, source))
	if err != nil {
		return nil, "", err
	}
	relative, err := filepath.Rel(resolvedDir, resolvedPath)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return nil, "", errors.New("branding asset path escapes the assets directory")
	}
	file, err := os.Open(resolvedPath)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, (2<<20)+1))
	if err != nil {
		return nil, "", err
	}
	if len(data) > 2<<20 {
		return nil, "", errors.New("branding asset exceeds 2 MiB")
	}
	return validateBrandingImage(data, contentType)
}

func validateBrandingImage(data []byte, contentType string) ([]byte, string, error) {
	if len(data) == 0 || len(data) > 10<<20 {
		return nil, "", errors.New("branding image size is invalid")
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, "", errors.New("branding image content type is invalid")
	}
	if _, ok := brandingLogoMIMEExt[mediaType]; !ok {
		return nil, "", errors.New("branding image type is not supported")
	}
	if mediaType == "image/svg+xml" {
		if err := validateBrandingSVG(data); err != nil {
			return nil, "", err
		}
		return data, mediaType, nil
	}
	if mediaType == "image/x-icon" {
		if len(data) < 6 || data[0] != 0 || data[1] != 0 || (data[2] != 1 && data[2] != 2) || data[3] != 0 || data[4] == 0 && data[5] == 0 {
			return nil, "", errors.New("branding icon contents are invalid")
		}
		return data, mediaType, nil
	}
	config, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || config.Width <= 0 || config.Height <= 0 || config.Width > 12000 || config.Height > 12000 || int64(config.Width)*int64(config.Height) > 20_000_000 {
		return nil, "", errors.New("branding image contents or dimensions are invalid")
	}
	return data, mediaType, nil
}

func validateBrandingSVG(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("branding SVG is not valid UTF-8")
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	rootSeen := false
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return errors.New("branding SVG is not valid XML")
		}
		switch element := token.(type) {
		case xml.StartElement:
			name := strings.ToLower(element.Name.Local)
			if !rootSeen {
				if name != "svg" {
					return errors.New("branding SVG has no svg root element")
				}
				rootSeen = true
			}
			if name == "script" || name == "foreignobject" {
				return errors.New("branding SVG contains active content")
			}
			for _, attribute := range element.Attr {
				attributeName := strings.ToLower(attribute.Name.Local)
				value := strings.TrimSpace(strings.ToLower(attribute.Value))
				if strings.HasPrefix(attributeName, "on") || ((attributeName == "href" || attributeName == "src") && value != "" && !strings.HasPrefix(value, "#")) || strings.Contains(value, "url(") {
					return errors.New("branding SVG contains an external reference or event handler")
				}
			}
		}
	}
	if !rootSeen {
		return errors.New("branding SVG has no svg root element")
	}
	return nil
}

// fetchAndCacheBrandingLogo fetches logoURL via the SSRF-safe urlutil helper
// (AI.md "Remote URL Fetching") and persists it to DataDir/branding/, per
// "Scaling Rules" → "Cache scaled versions locally".
func fetchAndCacheBrandingLogo(ctx context.Context, dataDir, logoURL string, configDirs ...string) (data []byte, contentType string, err error) {
	configDir := ""
	if len(configDirs) > 0 {
		configDir = configDirs[0]
	}
	data, contentType, err = readBrandingImage(ctx, configDir, logoURL)
	if err != nil {
		return nil, "", err
	}

	path := brandingLogoCacheFilePath(dataDir, logoURL, contentType)
	if writeErr := writeBrandingCacheFile(path, data); writeErr != nil {
		slog.Warn("branding logo cache write failed", "error", writeErr.Error())
	}
	persistBrandingLogoVariants(dataDir, logoURL, data, contentType)
	return data, contentType, nil
}

func brandingLogoVariantCacheFilePath(dataDir, sourceURL string, width int) string {
	return filepath.Join(dataDir, brandingLogoCacheSubdir, "logo-"+brandingLogoURLHash(sourceURL)+"-"+strconv.Itoa(width)+".png")
}

func writeBrandingCacheFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".branding-logo-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func persistBrandingLogoVariants(dataDir, sourceURL string, data []byte, contentType string) {
	for _, width := range []int{50, 200} {
		variant, err := resizeBrandingLogo(data, width)
		if err != nil {
			if contentType != "image/svg+xml" && contentType != "image/x-icon" {
				continue
			}
			variant = data
		}
		path := brandingLogoVariantCacheFilePath(dataDir, sourceURL, width)
		if contentType == "image/svg+xml" || contentType == "image/x-icon" {
			path = strings.TrimSuffix(path, ".png") + "." + brandingLogoMIMEExt[contentType]
		}
		if err := writeBrandingCacheFile(path, variant); err != nil {
			slog.Warn("branding logo variant cache write failed", "width", width, "error", err.Error())
		}
	}
}

// refreshBrandingLogo fetches logoURL (falling back to any on-disk cache on
// failure) and stores the result in cache. Errors are logged but never
// propagated — callers always have the embedded default as a last resort.
func refreshBrandingLogo(cache *brandingLogoCache, dataDir, logoURL string, configDirs ...string) {
	if !cache.beginFetch() {
		return
	}
	defer cache.endFetch()

	ctx, cancel := context.WithTimeout(context.Background(), urlutil.DefaultFetchRemoteImageConfig().Timeout)
	defer cancel()

	data, contentType, err := fetchAndCacheBrandingLogo(ctx, dataDir, logoURL, configDirs...)
	if err != nil {
		slog.Warn("branding logo fetch failed, using cached/default", "url", logoURL, "error", err.Error())
		if diskData, diskCT, ok := loadBrandingLogoFromDisk(dataDir, logoURL); ok {
			cache.set(diskData, diskCT, logoURL)
			persistBrandingLogoVariants(dataDir, logoURL, diskData, diskCT)
		}
		return
	}
	cache.set(data, contentType, logoURL)
}

// brandingLogoHandler serves the configured locally cached branding logo,
// fetching it on first use and periodically refreshing it thereafter, per
// AI.md "Branding & SEO". It never exposes the remote URL to the browser —
// the page's <img src> always points here. Falls back to the embedded
// default icon if no remote logo has ever been fetched successfully.
func (s *Server) brandingLogoHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		size := 0
		switch r.URL.Query().Get("size") {
		case "50":
			size = 50
		case "200":
			size = 200
		}
		logoURL := ""
		if s.config != nil {
			logoURL = s.config.Server.Branding.LogoURL
		}
		if logoURL == "" {
			serveEmbeddedBrandingLogo(w, r, size)
			return
		}

		// NewHTTPServer always allocates brandingCache; this only guards a
		// Server built without it (e.g. a test stub), never mutating the
		// shared field here to avoid the concurrent-request init race.
		cache := s.brandingCache
		if cache == nil {
			cache = newBrandingLogoCache()
		}

		data, contentType, needsRefresh := cache.get(logoURL)
		if needsRefresh {
			if data == nil {
				// Serve immediately while the configured remote image is fetched.
				go refreshBrandingLogo(cache, s.DataDir, logoURL, s.ConfigDir)
				serveEmbeddedBrandingLogo(w, r, size)
				return
			} else {
				// Serve the stale copy now, refresh in the background.
				go refreshBrandingLogo(cache, s.DataDir, logoURL, s.ConfigDir)
			}
		}

		if data == nil {
			serveEmbeddedBrandingLogo(w, r, size)
			return
		}
		if size != 0 {
			if variant := cache.variant(size); len(variant) > 0 {
				data = variant
				if contentType != "image/svg+xml" && contentType != "image/x-icon" {
					contentType = "image/png"
				}
			}
		}

		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(data)
	}
}

func serveEmbeddedBrandingLogo(w http.ResponseWriter, r *http.Request, size int) {
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	if b, err := staticFS.ReadFile("static/icons/icon-192.png"); err == nil {
		if size != 0 {
			if cached, ok := embeddedBrandingLogoVariants.Load(size); ok {
				b = cached.([]byte)
			} else if scaled, err := resizeBrandingLogo(b, size); err == nil {
				cached, _ := embeddedBrandingLogoVariants.LoadOrStore(size, scaled)
				b = cached.([]byte)
			} else {
				_, _ = w.Write(b)
				return
			}
		}
		_, _ = w.Write(b)
		return
	}
	http.NotFound(w, r)
}
