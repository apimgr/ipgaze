package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/apimgr/ipgaze/src/common/i18n"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/go-chi/chi/v5"
)

func TestMapTileProxyRejectsOutOfRangeCoordinates(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ThirdParty.Maps.Proxy = true
	srv := &Server{config: cfg}
	request := httptest.NewRequest(http.MethodGet, "/server/maps/tiles/2/4/0", nil)
	request = withTilePathParams(request, "2", "4", "0")
	response := httptest.NewRecorder()
	srv.mapTileHandler(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("out-of-range tile status = %d, want 404", response.Code)
	}
}

func TestMapTileProxyFetchesAndCachesConfiguredHostTiles(t *testing.T) {
	var requests atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/3/1/2.png" {
			t.Errorf("tile path = %q, want /3/1/2.png", r.URL.Path)
		}
		if want := commonversion.ServerUserAgent(); r.Header.Get("User-Agent") != want {
			t.Errorf("User-Agent = %q, want %q", r.Header.Get("User-Agent"), want)
		}
		if got := r.Header.Get("X-Request-ID"); got != "request-id-123" {
			t.Errorf("X-Request-ID = %q, want request-id-123", got)
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte("tile bytes"))
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.ThirdParty.Maps.Provider = "custom"
	cfg.ThirdParty.Maps.TileURL = upstream.URL + "/{z}/{x}/{y}.png"
	cfg.ThirdParty.Maps.Proxy = true
	srv := &Server{config: cfg, mapTileTransport: upstream.Client().Transport}
	for range 2 {
		request := httptest.NewRequest(http.MethodGet, "/server/maps/tiles/3/1/2", nil)
		request.Header.Set("X-Request-ID", "request-id-123")
		request = withTilePathParams(request, "3", "1", "2")
		response := httptest.NewRecorder()
		srv.mapTileHandler(response, request)
		if response.Code != http.StatusOK || response.Body.String() != "tile bytes" || !strings.HasPrefix(response.Header().Get("Content-Type"), "image/png") {
			t.Fatalf("tile response = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
		}
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("upstream request count = %d, want cached single request", got)
	}
}

func TestMapTileProxyUsesLocalizedUnavailableMessage(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.ThirdParty.Maps.Provider = "custom"
	cfg.ThirdParty.Maps.TileURL = upstream.URL + "/{z}/{x}/{y}.png"
	cfg.ThirdParty.Maps.Proxy = true
	srv := &Server{config: cfg, mapTileTransport: upstream.Client().Transport}
	request := httptest.NewRequest(http.MethodGet, "/server/maps/tiles/1/0/0", nil)
	request = request.WithContext(i18n.WithLang(request.Context(), "fr"))
	request = withTilePathParams(request, "1", "0", "0")
	response := httptest.NewRecorder()
	srv.mapTileHandler(response, request)
	if response.Code != http.StatusBadGateway || !strings.Contains(response.Body.String(), "Tuile cartographique indisponible") {
		t.Fatalf("tile failure response = %d %q, want localized 502", response.Code, response.Body.String())
	}
}

func TestMapTileProxyRejectsEachOutOfRangeCoordinate(t *testing.T) {
	for _, test := range []struct{ z, x, y string }{
		{z: "19", x: "0", y: "0"},
		{z: "2", x: "4", y: "0"},
		{z: "2", x: "0", y: "4"},
	} {
		t.Run(fmt.Sprintf("%s/%s/%s", test.z, test.x, test.y), func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.ThirdParty.Maps.Proxy = true
			srv := &Server{config: cfg}
			request := httptest.NewRequest(http.MethodGet, "/server/maps/tiles/"+test.z+"/"+test.x+"/"+test.y, nil)
			request = withTilePathParams(request, test.z, test.x, test.y)
			response := httptest.NewRecorder()
			srv.mapTileHandler(response, request)
			if response.Code != http.StatusNotFound {
				t.Fatalf("out-of-range tile status = %d, want 404", response.Code)
			}
		})
	}
}

func withTilePathParams(request *http.Request, z, x, y string) *http.Request {
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("z", z)
	routeContext.URLParams.Add("x", x)
	routeContext.URLParams.Add("y", y)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
}

func TestMapTileProxyRequiresEnabledProxyConfig(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ThirdParty.Maps.Proxy = false
	srv := &Server{config: cfg}
	response := httptest.NewRecorder()
	srv.mapTileHandler(response, httptest.NewRequest(http.MethodGet, "/server/maps/tiles/1/0/0", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled proxy route status = %d, want 404", response.Code)
	}
}

func TestMapTileOutboundPolicyBlocksNonPublicDestinations(t *testing.T) {
	for _, address := range []string{
		"127.0.0.1",
		"10.0.0.1",
		"169.254.169.254",
		"100.64.0.1",
		"100.100.100.200",
		"::1",
		"fd00::1",
		"fd00:ec2::254",
	} {
		t.Run(address, func(t *testing.T) {
			if !isBlockedMapTileIP(net.ParseIP(address)) {
				t.Fatalf("%s was not blocked", address)
			}
		})
	}
	if isBlockedMapTileIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("public address 8.8.8.8 was blocked")
	}
}

func TestMapTileOutboundPolicyBlocksMetadataHostnames(t *testing.T) {
	for _, hostname := range []string{
		"metadata",
		"metadata.google.internal",
		"metadata.google",
		"instance-data.ec2.internal",
	} {
		if !isMapTileMetadataHost(hostname) {
			t.Errorf("metadata hostname %q was not blocked", hostname)
		}
	}
	if isMapTileMetadataHost("tile.openstreetmap.org") {
		t.Fatal("public tile hostname was blocked")
	}
}

func TestMapTileProxyRejectsLoopbackWhenUsingProductionTransport(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ThirdParty.Maps.Enabled = true
	cfg.ThirdParty.Maps.Proxy = true
	cfg.ThirdParty.Maps.TileURL = "https://127.0.0.1/{z}/{x}/{y}.png"
	srv := &Server{config: cfg}
	request := httptest.NewRequest(http.MethodGet, "/server/maps/tiles/1/0/0", nil)
	request = withTilePathParams(request, "1", "0", "0")
	response := httptest.NewRecorder()
	srv.mapTileHandler(response, request)
	if response.Code != http.StatusBadGateway {
		t.Fatalf("loopback tile status = %d, want 502", response.Code)
	}
}
