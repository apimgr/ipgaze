package server

import (
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/netutil"
)

const maxMapTileBytes = 2 << 20

type cachedMapTile struct {
	contentType string
	body        []byte
	storedAt    time.Time
}

func (s *Server) mapTileHandler(w http.ResponseWriter, r *http.Request) {
	if s.config == nil || !s.config.ThirdParty.Maps.Enabled || !s.config.ThirdParty.Maps.Proxy {
		http.NotFound(w, r)
		return
	}
	z, errZ := strconv.Atoi(routePathParam(r, "z"))
	x, errX := strconv.Atoi(routePathParam(r, "x"))
	y, errY := strconv.Atoi(routePathParam(r, "y"))
	if errZ != nil || errX != nil || errY != nil || z < 0 || z > 18 {
		http.NotFound(w, r)
		return
	}
	limit := 1 << uint(z)
	if x < 0 || y < 0 || x >= limit || y >= limit {
		http.NotFound(w, r)
		return
	}
	maps := s.config.ThirdParty.Maps
	tileURL := strings.NewReplacer("{z}", strconv.Itoa(z), "{x}", strconv.Itoa(x), "{y}", strconv.Itoa(y)).Replace(maps.TileURL)
	parsed, err := url.Parse(tileURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		http.NotFound(w, r)
		return
	}
	if tile, ok := s.getCachedMapTile(tileURL); ok {
		writeMapTile(w, tile)
		return
	}
	request, err := http.NewRequestWithContext(r.Context(), http.MethodGet, tileURL, nil)
	if err != nil {
		http.Error(w, "map tile unavailable", http.StatusBadGateway)
		return
	}
	request.Header.Set("User-Agent", "ipgaze map tile proxy")
	if referer := netutil.BuildURL(r, s.getTrust(), "/"); referer != "" {
		request.Header.Set("Referer", referer)
	}
	client := &http.Client{
		Transport: s.mapTileTransport,
		Timeout:   8 * time.Second,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) >= 3 || next.URL.Scheme != "https" || !strings.EqualFold(next.URL.Host, parsed.Host) || next.URL.User != nil || next.URL.Fragment != "" {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	response, err := client.Do(request)
	if err != nil {
		http.Error(w, "map tile unavailable", http.StatusBadGateway)
		return
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		if response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusGone {
			http.NotFound(w, r)
		} else {
			http.Error(w, "map tile unavailable", http.StatusBadGateway)
		}
		return
	}
	contentType := strings.ToLower(strings.TrimSpace(strings.Split(response.Header.Get("Content-Type"), ";")[0]))
	if contentType != "image/png" && contentType != "image/jpeg" && contentType != "image/webp" {
		http.Error(w, "map tile unavailable", http.StatusBadGateway)
		return
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxMapTileBytes+1))
	if err != nil || len(body) == 0 || len(body) > maxMapTileBytes {
		http.Error(w, "map tile unavailable", http.StatusBadGateway)
		return
	}
	tile := cachedMapTile{contentType: contentType, body: body, storedAt: time.Now()}
	s.cacheMapTile(tileURL, tile)
	writeMapTile(w, tile)
}

func (s *Server) getCachedMapTile(key string) (cachedMapTile, bool) {
	s.mapTileMu.Lock()
	defer s.mapTileMu.Unlock()
	if tile, ok := s.mapTiles[key]; ok && time.Since(tile.storedAt) < time.Hour {
		return tile, true
	}
	delete(s.mapTiles, key)
	return cachedMapTile{}, false
}

func (s *Server) cacheMapTile(key string, tile cachedMapTile) {
	s.mapTileMu.Lock()
	defer s.mapTileMu.Unlock()
	if s.mapTiles == nil {
		s.mapTiles = make(map[string]cachedMapTile)
	}
	if len(s.mapTiles) >= 512 {
		oldestKey := ""
		oldest := time.Now()
		for cacheKey, entry := range s.mapTiles {
			if entry.storedAt.Before(oldest) {
				oldestKey, oldest = cacheKey, entry.storedAt
			}
		}
		delete(s.mapTiles, oldestKey)
	}
	s.mapTiles[key] = tile
}

func writeMapTile(w http.ResponseWriter, tile cachedMapTile) {
	w.Header().Set("Content-Type", tile.contentType)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(tile.body)
}
