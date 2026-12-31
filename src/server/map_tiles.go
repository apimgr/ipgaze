package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/common/httpretry"
	"github.com/apimgr/ipgaze/src/common/i18n"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/apimgr/ipgaze/src/tor"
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
		http.Error(w, i18n.T(r.Context(), "errors.map_tile_unavailable"), http.StatusBadGateway)
		return
	}
	request.Header.Set("User-Agent", commonversion.ServerUserAgent())
	if requestID := r.Header.Get("X-Request-ID"); requestID != "" {
		request.Header.Set("X-Request-ID", requestID)
	}
	if referer := netutil.BuildURL(r, s.getTrust(), "/"); referer != "" {
		request.Header.Set("Referer", referer)
	}
	transport := s.mapTileTransport
	if transport == nil {
		transport = secureMapTileTransport()
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   8 * time.Second,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) >= 3 || next.URL.Scheme != "https" || !strings.EqualFold(next.URL.Host, parsed.Host) || next.URL.User != nil || next.URL.Fragment != "" || isMapTileMetadataHost(next.URL.Hostname()) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	response, err := httpretry.Do(r.Context(), client, request, 3, time.Second, true)
	if err != nil {
		http.Error(w, i18n.T(r.Context(), "errors.map_tile_unavailable"), http.StatusBadGateway)
		return
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		if response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusGone {
			http.NotFound(w, r)
		} else {
			http.Error(w, i18n.T(r.Context(), "errors.map_tile_unavailable"), http.StatusBadGateway)
		}
		return
	}
	contentType := strings.ToLower(strings.TrimSpace(strings.Split(response.Header.Get("Content-Type"), ";")[0]))
	if contentType != "image/png" && contentType != "image/jpeg" && contentType != "image/webp" {
		http.Error(w, i18n.T(r.Context(), "errors.map_tile_unavailable"), http.StatusBadGateway)
		return
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxMapTileBytes+1))
	if err != nil || len(body) == 0 || len(body) > maxMapTileBytes {
		http.Error(w, i18n.T(r.Context(), "errors.map_tile_unavailable"), http.StatusBadGateway)
		return
	}
	tile := cachedMapTile{contentType: contentType, body: body, storedAt: time.Now()}
	s.cacheMapTile(tileURL, tile)
	writeMapTile(w, tile)
}

// secureMapTileTransport validates DNS answers in the dial path, then connects
// to the exact validated address. The configured Tor dialer remains the
// connection mechanism when server-wide Tor outbound routing is enabled.
func secureMapTileTransport() http.RoundTripper {
	base := http.DefaultTransport.(*http.Transport).Clone()
	shared := tor.NewHTTPClient(8 * time.Second)
	if routed, ok := shared.Transport.(*http.Transport); ok {
		base = routed.Clone()
	}
	dial := base.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: 8 * time.Second}).DialContext
	}
	base.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if isMapTileMetadataHost(host) {
			return nil, fmt.Errorf("map tile metadata destination blocked")
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("map tile DNS lookup failed")
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("map tile DNS lookup returned no addresses")
		}
		for _, resolved := range ips {
			if isBlockedMapTileIP(resolved.IP) {
				return nil, fmt.Errorf("map tile destination address blocked")
			}
		}
		return dial(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
	}
	return base
}

func isMapTileMetadataHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	switch host {
	case "metadata", "metadata.google.internal", "metadata.google", "instance-data.ec2.internal":
		return true
	default:
		return false
	}
}

func isBlockedMapTileIP(ip net.IP) bool {
	if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	for _, cidr := range []string{"100.64.0.0/10", "169.254.169.254/32", "100.100.100.200/32", "fd00:ec2::254/128"} {
		_, network, _ := net.ParseCIDR(cidr)
		if network.Contains(ip) {
			return true
		}
	}
	return false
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
