package server

import (
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/swagger"
)

const (
	requestHeaderTimeout   = 10 * time.Second
	transferStallTimeout   = 60 * time.Second
	perClientTransferLimit = 8
)

type activeTransferLimiter struct {
	mu     sync.Mutex
	counts map[string]int
}

func newActiveTransferLimiter() *activeTransferLimiter {
	return &activeTransferLimiter{counts: make(map[string]int)}
}

func (l *activeTransferLimiter) acquire(subject string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts[subject] >= perClientTransferLimit {
		return false
	}
	l.counts[subject]++
	return true
}

func (l *activeTransferLimiter) release(subject string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts[subject] <= 1 {
		delete(l.counts, subject)
		return
	}
	l.counts[subject]--
}

func (s *Server) withTransferLimit(route swagger.Route, next http.Handler) http.Handler {
	if route.RequestClass != "upload" && route.RequestClass != "download" && route.RequestClass != "stream" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsAllowlisted(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		s.transferLimiterMu.Lock()
		if s.transferLimiter == nil {
			s.transferLimiter = newActiveTransferLimiter()
		}
		limiter := s.transferLimiter
		s.transferLimiterMu.Unlock()
		subject := "ip:" + s.authClientIP(r)
		if s.rateLimiter != nil {
			subject = s.rateLimiter.requestSubject(r, rateClassStrict)
		}
		if !limiter.acquire(subject) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
			return
		}
		defer limiter.release(subject)
		next.ServeHTTP(w, r)
	})
}

func routeRequestDeadlines(cfg *config.AppConfig) (time.Duration, time.Duration) {
	read, write := 30*time.Second, 30*time.Second
	if cfg == nil {
		return read, write
	}
	if d, err := time.ParseDuration(cfg.Limit.Timeout.Read); err == nil && d > 0 {
		read = d
	}
	if d, err := time.ParseDuration(cfg.Limit.Timeout.Write); err == nil && d > 0 {
		write = d
	}
	return read, write
}

func withRouteDeadline(route swagger.Route, next http.Handler, read, write time.Duration) http.Handler {
	class := route.RequestClass
	if class == "" {
		class = "standard"
	}
	switch class {
	case "upload":
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			controller := http.NewResponseController(w)
			statusWriter := &uploadStallResponseWriter{ResponseWriter: w}
			if r.Body != nil && r.Body != http.NoBody {
				r.Body = &stallReadBody{ReadCloser: r.Body, controller: controller, writer: statusWriter}
			}
			next.ServeHTTP(statusWriter, r)
			if statusWriter.timedOut && !statusWriter.wroteHeader {
				statusWriter.WriteHeader(http.StatusRequestTimeout)
			}
			_ = controller.SetReadDeadline(time.Time{})
		})
	case "download":
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(&stallDeadlineWriter{ResponseWriter: w}, r)
		})
	case "standard", "job":
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			controller := http.NewResponseController(w)
			if err := controller.SetReadDeadline(time.Now().Add(read)); err != nil && !errors.Is(err, http.ErrNotSupported) {
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			if err := controller.SetWriteDeadline(time.Now().Add(write)); err != nil && !errors.Is(err, http.ErrNotSupported) {
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			next.ServeHTTP(w, r)
		})
	case "stream":
		return next
	default:
		return withRouteDeadline(swagger.Route{RequestClass: "standard"}, next, read, write)
	}
}

type stallReadBody struct {
	io.ReadCloser
	controller *http.ResponseController
	writer     *uploadStallResponseWriter
}

func (b *stallReadBody) Read(p []byte) (int, error) {
	if err := b.controller.SetReadDeadline(time.Now().Add(transferStallTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return 0, err
	}
	n, err := b.ReadCloser.Read(p)
	var timeoutErr net.Error
	if errors.As(err, &timeoutErr) && timeoutErr.Timeout() {
		b.writer.timedOut = true
	}
	return n, err
}

type uploadStallResponseWriter struct {
	http.ResponseWriter
	wroteHeader bool
	timedOut    bool
}

func (w *uploadStallResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *uploadStallResponseWriter) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	if w.timedOut {
		status = http.StatusRequestTimeout
	}
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(status)
}

func (w *uploadStallResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

type stallDeadlineWriter struct {
	http.ResponseWriter
}

func (w *stallDeadlineWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *stallDeadlineWriter) Write(p []byte) (int, error) {
	controller := http.NewResponseController(w.ResponseWriter)
	if err := controller.SetWriteDeadline(time.Now().Add(transferStallTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return 0, err
	}
	return w.ResponseWriter.Write(p)
}
