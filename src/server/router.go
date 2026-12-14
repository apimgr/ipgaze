package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
)

// NewChiRouter creates a new chi router instance per AI.md spec
// Uses github.com/go-chi/chi/v5 as required by PART 5
func NewChiRouter() chi.Router {
	return chi.NewRouter()
}

// appHandlerToHTTP converts an appHandler to http.HandlerFunc
// This bridges the appHandler error pattern with chi's standard handlers
func appHandlerToHTTP(h appHandler) http.HandlerFunc {
	return h.ServeHTTP
}

func headOnlyHandler(next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		request := r.Clone(r.Context())
		request.Method = http.MethodGet
		recorder := &headResponseRecorder{header: make(http.Header)}
		next.ServeHTTP(recorder, request)
		for name, values := range recorder.header {
			if strings.EqualFold(name, "Set-Cookie") {
				continue
			}
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		if w.Header().Get("Content-Type") == "" && len(recorder.sample) > 0 {
			w.Header().Set("Content-Type", http.DetectContentType(recorder.sample))
		}
		status := recorder.status
		if status == 0 {
			status = http.StatusOK
		}
		if !recorder.flushed && recorder.written <= 2048 && status >= 200 && status != http.StatusNoContent && status != http.StatusResetContent && status != http.StatusNotModified && w.Header().Get("Content-Length") == "" {
			w.Header().Set("Content-Length", strconv.FormatInt(recorder.written, 10))
		}
		w.WriteHeader(status)
	}
}

type headResponseRecorder struct {
	header  http.Header
	status  int
	written int64
	sample  []byte
	flushed bool
}

func (r *headResponseRecorder) Header() http.Header { return r.header }

func (r *headResponseRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}

func (r *headResponseRecorder) Write(body []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	if len(r.sample) < 512 {
		remaining := 512 - len(r.sample)
		if remaining > len(body) {
			remaining = len(body)
		}
		r.sample = append(r.sample, body[:remaining]...)
	}
	r.written += int64(len(body))
	return len(body), nil
}

func (r *headResponseRecorder) Flush() {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	r.flushed = true
}
