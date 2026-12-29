package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/ipgaze/src/common/i18n"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/server/handler"
)

const formSubmissionRetention = 5 * time.Second

type formSubmissionResponse struct {
	status int
	header http.Header
	body   []byte
}

type formSubmissionEntry struct {
	done     chan struct{}
	response formSubmissionResponse
}

type formSubmissionGuard struct {
	mu         sync.Mutex
	entries    map[string]*formSubmissionEntry
	retention  time.Duration
	logManager *applog.Manager
}

type formSubmissionRecorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *formSubmissionRecorder) Header() http.Header { return w.header }

func (w *formSubmissionRecorder) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *formSubmissionRecorder) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(body)
}

// FormSubmissionGuard coalesces matching POST requests for the response-retention window.
func FormSubmissionGuard(lm *applog.Manager) func(http.Handler) http.Handler {
	return formSubmissionGuardWithRetention(formSubmissionRetention, lm)
}

func formSubmissionGuardWithRetention(retention time.Duration, lm *applog.Manager) func(http.Handler) http.Handler {
	guard := &formSubmissionGuard{entries: make(map[string]*formSubmissionEntry), retention: retention, logManager: lm}
	return guard.middleware
}

func (g *formSubmissionGuard) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		if r.Body == nil {
			r.Body = io.NopCloser(bytes.NewReader(nil))
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				writePayloadTooLarge(w, r)
				return
			}
			writeNegotiatedError(w, r, http.StatusBadRequest, "INVALID_REQUEST", i18n.T(r.Context(), "errors.bad_request"))
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))

		key := formSubmissionKey(r, body)
		g.mu.Lock()
		if entry, found := g.entries[key]; found {
			g.mu.Unlock()
			<-entry.done
			writeFormSubmissionResponse(w, entry.response)
			return
		}
		entry := &formSubmissionEntry{done: make(chan struct{})}
		g.entries[key] = entry
		g.mu.Unlock()

		recorder := &formSubmissionRecorder{header: make(http.Header)}
		complete := func() {
			if recorder.status == 0 {
				recorder.status = http.StatusOK
			}
			entry.response = formSubmissionResponse{
				status: recorder.status,
				header: recorder.header.Clone(),
				body:   bytes.Clone(recorder.body.Bytes()),
			}
			close(entry.done)
			time.AfterFunc(g.retention, func() {
				g.mu.Lock()
				if g.entries[key] == entry {
					delete(g.entries, key)
				}
				g.mu.Unlock()
			})
		}
		defer func() {
			if recovered := recover(); recovered != nil {
				recorder.status = 0
				recorder.header = make(http.Header)
				recorder.body.Reset()
				rw := &recoverResponseWriter{ResponseWriter: recorder}
				respondToRecoveredPanic(g.logManager, rw, recorder, r, recovered)
				complete()
				writeFormSubmissionResponse(w, entry.response)
			}
		}()
		next.ServeHTTP(recorder, r)
		complete()
		writeFormSubmissionResponse(w, entry.response)
	})
}

func formSubmissionKey(r *http.Request, body []byte) string {
	caller := ""
	if cookie, err := r.Cookie(handler.OwnerTokenCookieName); err == nil && cookie.Value != "" {
		digest := sha256.Sum256([]byte(cookie.Value))
		caller = "owner:" + hex.EncodeToString(digest[:])
	} else if identifier, ok := r.Context().Value(ctxKeyClientIdentifier).(string); ok && identifier != "" {
		caller = "client:" + identifier
	} else if ip := extractIP(r); ip != nil {
		caller = "client:" + ip.String()
	} else {
		caller = "client:" + r.RemoteAddr
	}
	if auth := r.Header.Get("Authorization"); auth != "" {
		digest := sha256.Sum256([]byte(auth))
		caller += ":authorization:" + hex.EncodeToString(digest[:])
	}
	if token := r.Header.Get("X-API-Token"); token != "" {
		digest := sha256.Sum256([]byte(token))
		caller += ":api-token:" + hex.EncodeToString(digest[:])
	}
	bodyDigest := sha256.Sum256(body)
	requestPath := r.URL.EscapedPath()
	if r.URL.RawQuery != "" {
		requestPath += "?" + r.URL.RawQuery
	}
	cookieDigest := sha256.Sum256([]byte(r.Header.Get("Cookie")))
	keyMaterial := strings.Join([]string{
		caller,
		r.Method,
		r.Host,
		r.URL.Scheme,
		requestScheme(r),
		r.Header.Get("Forwarded"),
		r.Header.Get("X-Forwarded-Host"),
		r.Header.Get("X-Forwarded-Proto"),
		requestPath,
		hex.EncodeToString(cookieDigest[:]),
		r.Header.Get("Content-Type"),
		r.Header.Get("Accept"),
		r.Header.Get("Accept-Language"),
		r.Header.Get("User-Agent"),
		r.Header.Get("X-Requested-With"),
		r.Header.Get("Prefer"),
		hex.EncodeToString(bodyDigest[:]),
	}, "\x00")
	key := sha256.Sum256([]byte(keyMaterial))
	return hex.EncodeToString(key[:])
}

func requestScheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func writeFormSubmissionResponse(w http.ResponseWriter, response formSubmissionResponse) {
	for name, values := range response.header {
		w.Header().Del(name)
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.WriteHeader(response.status)
	_, _ = w.Write(response.body)
}
