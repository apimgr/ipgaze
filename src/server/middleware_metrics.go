package server

import (
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	smetrics "github.com/apimgr/ipgaze/src/server/metrics"
)

// normalizePath replaces UUIDs and numeric path segments with ":id" so high-cardinality
// paths are collapsed into a single metric label. Used only as a fallback when chi has
// not matched a route pattern (e.g. 404s), so unmatched paths can't still blow up
// cardinality with attacker-chosen segments.
// metricsPath returns the routed chi pattern (e.g. "/api/v1/lookup/{ip}") for the
// metrics label instead of the raw request path, bounding label cardinality to the
// fixed set of registered routes rather than growing per distinct path parameter
// value an attacker can supply. Unmatched requests share one bounded label.
func metricsPath(r *http.Request) string {
	if rctx := chi.RouteContext(r.Context()); rctx != nil {
		if pattern := rctx.RoutePattern(); pattern != "" {
			return pattern
		}
	}
	return "unmatched"
}

func metricsMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete,
		http.MethodPatch, http.MethodOptions, http.MethodHead:
		return method
	default:
		return "OTHER"
	}
}

// metricsResponseWriter wraps http.ResponseWriter to capture status code and bytes written.
type metricsResponseWriter struct {
	http.ResponseWriter
	statusCode   int
	bytesWritten int
	wroteHeader  bool
}

func (mw *metricsResponseWriter) Unwrap() http.ResponseWriter {
	return mw.ResponseWriter
}

type metricsRequestBody struct {
	io.ReadCloser
	bytesRead int64
}

func (b *metricsRequestBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.bytesRead += int64(n)
	return n, err
}

func newMetricsResponseWriter(w http.ResponseWriter) *metricsResponseWriter {
	return &metricsResponseWriter{ResponseWriter: w, statusCode: http.StatusOK}
}

func (mw *metricsResponseWriter) WriteHeader(code int) {
	if mw.wroteHeader {
		return
	}
	mw.wroteHeader = true
	mw.statusCode = code
	mw.ResponseWriter.WriteHeader(code)
}

func (mw *metricsResponseWriter) Write(b []byte) (int, error) {
	if !mw.wroteHeader {
		mw.WriteHeader(http.StatusOK)
	}
	n, err := mw.ResponseWriter.Write(b)
	mw.bytesWritten += n
	return n, err
}

// metricsMiddleware records Prometheus HTTP metrics for every request.
// It is a no-op when metricsEnabled is false.
func (s *Server) metricsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.metricsEnabled {
			next.ServeHTTP(w, r)
			return
		}

		method := metricsMethod(r.Method)

		smetrics.HTTPActiveRequests.Inc()
		defer smetrics.HTTPActiveRequests.Dec()

		requestBody := &metricsRequestBody{ReadCloser: r.Body}
		if r.Body != nil {
			r.Body = requestBody
		}

		wrapped := newMetricsResponseWriter(w)
		start := time.Now()
		next.ServeHTTP(wrapped, r)
		duration := time.Since(start)
		reqSize := r.ContentLength
		if reqSize < 0 {
			reqSize = requestBody.bytesRead
		}

		// Resolved after next.ServeHTTP so chi's RouteContext has the matched
		// pattern populated, bounding the label to the fixed route set rather
		// than the raw (attacker-influenced) request path.
		path := metricsPath(r)

		status := strconv.Itoa(wrapped.statusCode)
		smetrics.HTTPRequestSize.WithLabelValues(method, path).Observe(float64(reqSize))
		smetrics.HTTPRequestsTotal.WithLabelValues(method, path, status).Inc()
		smetrics.HTTPRequestDuration.WithLabelValues(method, path).Observe(duration.Seconds())
		smetrics.HTTPResponseSize.WithLabelValues(method, path).Observe(float64(wrapped.bytesWritten))
	})
}
