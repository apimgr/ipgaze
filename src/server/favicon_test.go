package server

import (
	"bytes"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestDefaultFaviconICOIsWellFormed verifies the embedded favicon is found and
// wrapped in a valid single-image ICO container.
func TestDefaultFaviconICOIsWellFormed(t *testing.T) {
	ico := defaultFaviconICO()
	if len(ico) <= 22 {
		t.Fatalf("favicon is %d bytes, expected an ICO header plus image data", len(ico))
	}
	if got := binary.LittleEndian.Uint16(ico[0:2]); got != 0 {
		t.Errorf("ICONDIR reserved = %d, want 0", got)
	}
	if got := binary.LittleEndian.Uint16(ico[2:4]); got != 1 {
		t.Errorf("ICONDIR type = %d, want 1 (icon)", got)
	}
	if got := binary.LittleEndian.Uint16(ico[4:6]); got != 1 {
		t.Errorf("ICONDIR count = %d, want 1", got)
	}
	if ico[6] != 32 || ico[7] != 32 {
		t.Errorf("ICONDIRENTRY size = %dx%d, want 32x32", ico[6], ico[7])
	}
	offset := binary.LittleEndian.Uint32(ico[18:22])
	if offset != 22 {
		t.Fatalf("image offset = %d, want 22", offset)
	}
	size := binary.LittleEndian.Uint32(ico[14:18])
	if int(offset)+int(size) != len(ico) {
		t.Fatalf("declared image size %d does not fill the container (%d bytes total)", size, len(ico))
	}
	if !bytes.HasPrefix(ico[offset:], []byte{0x89, 'P', 'N', 'G'}) {
		t.Error("payload is not the embedded PNG")
	}
}

func TestFaviconHandlerUsesBuildETagAndRevalidates(t *testing.T) {
	server := &Server{}
	handler := server.faviconHandler()
	first := httptest.NewRecorder()
	handler.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))
	if first.Code != http.StatusOK {
		t.Fatalf("favicon status = %d, want %d", first.Code, http.StatusOK)
	}
	if got := first.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("Cache-Control = %q, want no-cache", got)
	}
	etag := first.Header().Get("ETag")
	if etag == "" {
		t.Fatal("favicon response has no build-stamp ETag")
	}

	conditional := httptest.NewRequest(http.MethodGet, "/favicon.ico", nil)
	conditional.Header.Set("If-None-Match", etag)
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, conditional)
	if second.Code != http.StatusNotModified || second.Body.Len() != 0 {
		t.Fatalf("conditional favicon response = %d %q, want empty 304", second.Code, second.Body.String())
	}

	weakList := httptest.NewRequest(http.MethodGet, "/favicon.ico", nil)
	weakList.Header.Set("If-None-Match", `"other", W/`+etag)
	third := httptest.NewRecorder()
	handler.ServeHTTP(third, weakList)
	if third.Code != http.StatusNotModified {
		t.Fatalf("weak-list favicon response = %d, want %d", third.Code, http.StatusNotModified)
	}
}
