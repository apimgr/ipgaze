package server

import (
	"bytes"
	"mime"
	"net/http"
	"strings"

	"github.com/apimgr/ipgaze/src/common/publicjson"
)

// PublicJSONSanitizationMiddleware is the final JSON response boundary, including
// responses written by protocol handlers that do not use the application writers.
func PublicJSONSanitizationMiddleware(debug bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			wrapped := &publicJSONResponseWriter{ResponseWriter: w, debug: debug}
			defer func() {
				if recovered := recover(); recovered != nil {
					wrapped.abort()
					panic(recovered)
				}
				wrapped.finish()
			}()
			next.ServeHTTP(wrapped, r)
		})
	}
}

type publicJSONResponseWriter struct {
	http.ResponseWriter
	body       bytes.Buffer
	status     int
	started    bool
	jsonOutput bool
	debug      bool
}

func (w *publicJSONResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *publicJSONResponseWriter) Flush() {
	if !w.started {
		w.started = true
		w.status = http.StatusOK
		w.jsonOutput = isJSONResponseType(w.Header().Get("Content-Type"))
		if !w.jsonOutput {
			w.ResponseWriter.WriteHeader(w.status)
		}
	}
	if w.jsonOutput {
		return
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *publicJSONResponseWriter) WriteHeader(status int) {
	if w.started {
		return
	}
	w.started = true
	w.status = status
	w.jsonOutput = isJSONResponseType(w.Header().Get("Content-Type"))
	if !w.jsonOutput {
		w.ResponseWriter.WriteHeader(status)
	}
}

func (w *publicJSONResponseWriter) Write(body []byte) (int, error) {
	if !w.started {
		w.started = true
		w.status = http.StatusOK
		w.jsonOutput = isJSONResponseType(w.Header().Get("Content-Type"))
		if !w.jsonOutput {
			w.ResponseWriter.WriteHeader(w.status)
		}
	}
	if w.jsonOutput {
		return w.body.Write(body)
	}
	return w.ResponseWriter.Write(body)
}

func (w *publicJSONResponseWriter) finish() {
	if !w.started {
		return
	}
	if !w.jsonOutput {
		return
	}
	status := w.status
	if status == 0 {
		status = http.StatusOK
	}
	if status == http.StatusNoContent || status == http.StatusNotModified || w.body.Len() == 0 {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	encoded, err := publicjson.SanitizeDocument(w.body.Bytes(), w.debug)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		status = http.StatusInternalServerError
		encoded = []byte("{\n  \"ok\": false,\n  \"error\": \"SERVER_ERROR\",\n  \"message\": \"Internal server error\"\n}\n")
	}
	w.Header().Del("Content-Length")
	w.ResponseWriter.WriteHeader(status)
	_, _ = w.ResponseWriter.Write(encoded)
}

func (w *publicJSONResponseWriter) abort() {
	w.body.Reset()
}

func isJSONResponseType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	return err == nil && (strings.EqualFold(mediaType, "application/json") || strings.HasSuffix(strings.ToLower(mediaType), "+json"))
}
