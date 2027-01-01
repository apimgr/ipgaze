package server

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/config"
)

func TestWritePayloadTooLargeUsesCanonicalErrorCode(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/test", strings.NewReader("oversized"))
	request = request.WithContext(i18n.WithLang(request.Context(), "en"))
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()

	writePayloadTooLarge(response, request)

	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusRequestEntityTooLarge)
	}
	var body struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if body.OK || body.Error != "CONTENT_TOO_LARGE" || body.Message != "Request body exceeds the maximum allowed size" {
		t.Fatalf("error response = %#v, want canonical CONTENT_TOO_LARGE envelope", body)
	}
}

func TestWritePayloadTooLargeUsesRequestLocale(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/test", strings.NewReader("oversized"))
	request = request.WithContext(i18n.WithLang(request.Context(), "es"))
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()

	writePayloadTooLarge(response, request)

	var body struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode localized error response: %v", err)
	}
	if body.Message != "El cuerpo de la solicitud supera el tamaño máximo permitido" {
		t.Fatalf("localized error message = %q", body.Message)
	}
}

func TestParseByteSizeRejectsOverflow(t *testing.T) {
	if got := parseByteSize("10MB"); got != 10*1024*1024 {
		t.Fatalf("parseByteSize(10MB) = %d, want %d", got, 10*1024*1024)
	}
	if got := parseByteSize("9223372036854775807GB"); got != 0 {
		t.Fatalf("parseByteSize(overflow) = %d, want invalid zero", got)
	}
}

func TestCompressionMiddlewareNegotiatesBrotliAndGzip(t *testing.T) {
	const body = "compressed response content repeated for useful compression"
	cfg := config.CompressionConfig{Level: 5}
	tests := []struct {
		name       string
		accept     string
		wantCoding string
	}{
		{name: "prefers brotli", accept: "br, gzip", wantCoding: "br"},
		{name: "gzip fallback", accept: "gzip", wantCoding: "gzip"},
		{name: "rejects zero quality", accept: "br;q=0, gzip;q=0", wantCoding: ""},
		{name: "uses accepted gzip after rejected br", accept: "br;q=0, gzip;q=0.5", wantCoding: "gzip"},
		{name: "wildcard", accept: "*;q=0.5", wantCoding: "br"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler := CompressionMiddleware(cfg)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				_, _ = io.WriteString(w, body)
			}))
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Header.Set("Accept-Encoding", test.accept)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if got := response.Header().Get("Content-Encoding"); got != test.wantCoding {
				t.Fatalf("Content-Encoding = %q, want %q", got, test.wantCoding)
			}
			if test.wantCoding == "" {
				if response.Body.String() != body {
					t.Fatalf("uncompressed body = %q, want %q", response.Body.String(), body)
				}
				return
			}
			if !strings.Contains(response.Header().Get("Vary"), "Accept-Encoding") {
				t.Fatal("compressed response lacks Vary: Accept-Encoding")
			}
			var decoded []byte
			var err error
			if test.wantCoding == "br" {
				decoded, err = io.ReadAll(brotli.NewReader(response.Body))
			} else {
				var reader *gzip.Reader
				reader, err = gzip.NewReader(response.Body)
				if err == nil {
					decoded, err = io.ReadAll(reader)
					closeErr := reader.Close()
					if err == nil {
						err = closeErr
					}
				}
			}
			if err != nil {
				t.Fatalf("decode %s response: %v", test.wantCoding, err)
			}
			if string(decoded) != body {
				t.Fatalf("decoded body = %q, want %q", decoded, body)
			}
		})
	}
}

func TestCompressionMiddlewareLevelZeroLeavesResponseUncompressed(t *testing.T) {
	const body = "compression is disabled"
	handler := CompressionMiddleware(config.CompressionConfig{Level: 0})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, body)
	}))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Accept-Encoding", "br, gzip")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got := response.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("Content-Encoding = %q, want empty", got)
	}
	if got := response.Body.String(); got != body {
		t.Fatalf("body = %q, want %q", got, body)
	}
}
