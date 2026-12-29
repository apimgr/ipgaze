package server

import (
	"compress/gzip"
	"net/http"
	"strconv"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/publicjson"
	"github.com/apimgr/ipgaze/src/config"
)

// parseByteSize converts a "10MB"/"512KB"/"1GB" style config value (or a bare
// byte count) to bytes. Returns 0 when the value is empty or unparseable, in
// which case the caller must fall back to a safe default rather than leaving
// the body unbounded.
func parseByteSize(v string) int64 {
	size, err := config.ParseByteSize(v)
	if err != nil || size <= 0 {
		return 0
	}
	return size
}

// BodyLimitMiddleware enforces limit.max_body_size (AI.md PART 12
// "Request Limits"). A Content-Length that already exceeds the ceiling is
// rejected immediately; every request body is additionally wrapped in
// http.MaxBytesReader so a chunked or lying-Content-Length body still stops
// at the same limit once the handler reads past it.
func BodyLimitMiddleware(maxBytes int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if maxBytes <= 0 {
				next.ServeHTTP(w, r)
				return
			}
			if r.ContentLength > maxBytes {
				writePayloadTooLarge(w, r)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			next.ServeHTTP(w, r)
		})
	}
}

// writePayloadTooLarge keeps the canonical JSON envelope for API/tool clients;
// browsers use the shared themed error renderer with the hardcoded fallback
// reserved for renderer failures.
func writePayloadTooLarge(w http.ResponseWriter, r *http.Request) {
	message := i18n.T(r.Context(), "errors.request_too_large")
	if detectClientType(r) == "html" {
		writeNegotiatedError(w, r, http.StatusRequestEntityTooLarge, "CONTENT_TOO_LARGE", message)
		return
	}
	w.Header().Set("Content-Type", jsonMediaType)
	body, err := publicjson.Marshal(struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}{false, "CONTENT_TOO_LARGE", message}, false)
	if err != nil {
		http.Error(w, message, http.StatusRequestEntityTooLarge)
		return
	}
	w.WriteHeader(http.StatusRequestEntityTooLarge)
	_, _ = w.Write(body)
}

// compressionResponseWriter defers the compress-or-not decision to the first
// WriteHeader/Write call so the wrapped handler's own Content-Type is always
// what decides eligibility (AI.md PART 12 "Response Compression" — only the
// configured MIME types are compressed).
type compressionResponseWriter struct {
	http.ResponseWriter
	types    map[string]bool
	level    int
	encoding string
	decided  bool
	compress bool
	gz       *gzip.Writer
	br       *brotli.Writer
}

func (w *compressionResponseWriter) decide() {
	if w.decided {
		return
	}
	w.decided = true
	ct := w.Header().Get("Content-Type")
	if idx := strings.IndexByte(ct, ';'); idx >= 0 {
		ct = ct[:idx]
	}
	if w.types[strings.TrimSpace(strings.ToLower(ct))] {
		w.compress = true
		w.Header().Del("Content-Length")
		w.Header().Set("Content-Encoding", w.encoding)
		w.Header().Add("Vary", "Accept-Encoding")
	}
}

func (w *compressionResponseWriter) WriteHeader(status int) {
	w.decide()
	w.ResponseWriter.WriteHeader(status)
}

func (w *compressionResponseWriter) Write(b []byte) (int, error) {
	w.decide()
	if !w.compress {
		return w.ResponseWriter.Write(b)
	}
	if w.encoding == "br" {
		if w.br == nil {
			w.br = brotli.NewWriterLevel(w.ResponseWriter, w.level)
		}
		return w.br.Write(b)
	}
	if w.gz == nil {
		gz, err := gzip.NewWriterLevel(w.ResponseWriter, w.level)
		if err != nil {
			gz = gzip.NewWriter(w.ResponseWriter)
		}
		w.gz = gz
	}
	return w.gz.Write(b)
}

func (w *compressionResponseWriter) Flush() {
	if w.gz != nil {
		_ = w.gz.Flush()
	}
	if w.br != nil {
		_ = w.br.Flush()
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *compressionResponseWriter) Close() error {
	if w.gz != nil {
		return w.gz.Close()
	}
	if w.br != nil {
		return w.br.Close()
	}
	return nil
}

func acceptedEncodingQuality(header, encoding string) float64 {
	wildcard := -1.0
	for _, item := range strings.Split(header, ",") {
		parts := strings.Split(item, ";")
		name := strings.ToLower(strings.TrimSpace(parts[0]))
		quality := 1.0
		for _, param := range parts[1:] {
			key, value, ok := strings.Cut(strings.TrimSpace(param), "=")
			if ok && strings.EqualFold(strings.TrimSpace(key), "q") {
				parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
				if err != nil || parsed < 0 || parsed > 1 {
					quality = 0
				} else {
					quality = parsed
				}
			}
		}
		if name == encoding {
			return quality
		}
		if name == "*" {
			wildcard = quality
		}
	}
	if wildcard >= 0 {
		return wildcard
	}
	return 0
}

func selectContentEncoding(r *http.Request) string {
	accept := r.Header.Get("Accept-Encoding")
	if acceptedEncodingQuality(accept, "br") > 0 {
		return "br"
	}
	if acceptedEncodingQuality(accept, "gzip") > 0 {
		return "gzip"
	}
	return ""
}

// CompressionMiddleware gzip-encodes responses whose Content-Type is in
// server.compression.types, per AI.md PART 12. Disabled outright when the
// config toggle is off, no types are configured, or the client sent no
// Accept-Encoding: gzip.
func CompressionMiddleware(cfg config.CompressionConfig) func(http.Handler) http.Handler {
	types := make(map[string]bool, len(cfg.Types))
	for _, t := range cfg.Types {
		if t = strings.TrimSpace(strings.ToLower(t)); t != "" {
			types[t] = true
		}
	}
	level := cfg.Level
	if level < 1 || level > 9 {
		level = gzip.DefaultCompression
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			encoding := selectContentEncoding(r)
			if !cfg.Enabled || len(types) == 0 || encoding == "" {
				next.ServeHTTP(w, r)
				return
			}
			gw := &compressionResponseWriter{ResponseWriter: w, types: types, level: level, encoding: encoding}
			defer func() { _ = gw.Close() }()
			next.ServeHTTP(gw, r)
		})
	}
}
