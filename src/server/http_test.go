package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/graphql"
	"github.com/apimgr/ipgaze/src/iputil/geo"
	appmode "github.com/apimgr/ipgaze/src/mode"
	"github.com/apimgr/ipgaze/src/netutil"
	serverhandler "github.com/apimgr/ipgaze/src/server/handler"
	"github.com/apimgr/ipgaze/src/server/model"
	"github.com/apimgr/ipgaze/src/swagger"
	"github.com/go-chi/chi/v5"
)

func lookupAddr(net.IP) (string, error) { return "localhost", nil }
func lookupPort(net.IP, uint64) error   { return nil }

func TestBaseURLPrefixMiddleware(t *testing.T) {
	trust := netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	trust.SetBaseURLPath("/myproject")
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.URL.Path)
	})
	h := baseURLPrefixMiddleware(next, trust)
	for _, test := range []struct {
		path string
		want string
		code int
	}{
		{path: "/myproject", want: "/", code: http.StatusOK},
		{path: "/myproject/server/healthz", want: "/server/healthz", code: http.StatusOK},
		{path: "/server/healthz", code: http.StatusNotFound},
	} {
		r := httptest.NewRequest(http.MethodGet, test.path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != test.code || test.code == http.StatusOK && w.Body.String() != test.want {
			t.Errorf("%s: got status %d body %q, want status %d body %q", test.path, w.Code, w.Body.String(), test.code, test.want)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("X-Forwarded-Prefix", "/proxy")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Body.String() != "/" {
		t.Errorf("trusted proxy prefix: got status %d body %q, want 200 /", w.Code, w.Body.String())
	}
	redirect := baseURLPrefixMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/server/preferences", http.StatusSeeOther)
	}), trust)
	r = httptest.NewRequest(http.MethodGet, "/myproject/server/contact", nil)
	w = httptest.NewRecorder()
	redirect.ServeHTTP(w, r)
	if got := w.Header().Get("Location"); got != "/myproject/server/preferences" {
		t.Errorf("redirect Location = %q, want /myproject/server/preferences", got)
	}
}

func TestBaseURLPrefixMiddlewareLearnsTrustedProxyDomains(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	trust := netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	trust.SetURLConfig(config.DefaultConfig())
	handler := baseURLPrefixMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), trust)
	for _, host := range []string{"www.example.com", "www.example.com", "www.example.com"} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = "192.168.1.8:1234"
		r.Header.Set("X-Forwarded-Host", host)
		r.Header.Set("X-Forwarded-Proto", "https")
		handler.ServeHTTP(httptest.NewRecorder(), r)
	}
	if got := trust.WildcardDomain(); got != "*.example.com" {
		t.Fatalf("WildcardDomain() = %q, want *.example.com", got)
	}
}

func TestCacheStartupUnavailableIsReportedAsFallback(t *testing.T) {
	s := &Server{}
	if s.cacheFallbackActive() {
		t.Fatal("cache fallback is active before a startup failure")
	}
	s.SetCacheStartupUnavailable(true)
	if !s.cacheFallbackActive() {
		t.Fatal("cache fallback is not active after a startup failure")
	}
}

func TestCORSPreflightAllowsHead(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	req, err := http.NewRequest(http.MethodOptions, ts.URL+"/api/v1/ip", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "https://example.test")
	req.Header.Set("Access-Control-Request-Method", http.MethodHead)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("preflight status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
	if got := resp.Header.Get("Access-Control-Allow-Methods"); !strings.Contains(got, http.MethodHead) {
		t.Fatalf("allowed methods = %q, want HEAD", got)
	}
}

func TestTrustedProxyCORSOriginLearning(t *testing.T) {
	t.Setenv("DOMAIN", "")
	learned := &sync.Map{}
	trust := netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	urlConfig := config.DefaultConfig()
	urlConfig.Server.Mode = "development"
	trust.SetURLConfig(urlConfig)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			if _, ok := learned.Load(origin); !ok {
				t.Errorf("origin %q was not learned before handler", origin)
			}
		}
	})
	handler := learnTrustedProxyCORSOrigins(next, trust, learned)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.168.1.8:1234"
	req.Header.Set("X-Forwarded-Host", "API.Example.test:8443, internal.local")
	req.Header.Set("X-Forwarded-Proto", "http, https")
	req.Header.Set("Origin", "http://api.example.test:8443")
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if _, ok := learned.Load("http://api.example.test:8443"); !ok {
		t.Fatal("trusted proxy host was not learned")
	}
}

func TestTrustedProxyCORSLearningDisabledWhenMultipleDomainsAreSet(t *testing.T) {
	t.Setenv("DOMAIN", "api.example.test,other.example.test")
	learned := &sync.Map{}
	trust := netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	urlConfig := config.DefaultConfig()
	urlConfig.Server.Mode = "development"
	trust.SetURLConfig(urlConfig)
	handler := learnTrustedProxyCORSOrigins(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), trust, learned)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.168.1.8:1234"
	req.Header.Set("X-Forwarded-Host", "other.example.test")
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if _, ok := learned.Load("https://other.example.test"); ok {
		t.Fatal("proxy host should not be learned when multiple DOMAIN entries are set")
	}
}

func TestTrustedProxyCORSLearningAllowsSubdomainsForSingleDomain(t *testing.T) {
	t.Setenv("DOMAIN", "example.test")
	learned := &sync.Map{}
	trust := netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	urlConfig := config.DefaultConfig()
	urlConfig.Server.Mode = "development"
	trust.SetURLConfig(urlConfig)
	handler := learnTrustedProxyCORSOrigins(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), trust, learned)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.168.1.8:1234"
	req.Header.Set("X-Forwarded-Host", "api.example.test")
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if _, ok := learned.Load("https://api.example.test"); !ok {
		t.Fatal("proxy subdomain was not learned with a single DOMAIN entry")
	}
}

func TestTrustedProxyCORSLearningRejectsOffDomainHost(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	learned := &sync.Map{}
	trust := netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	trust.SetURLConfig(config.DefaultConfig())
	handler := learnTrustedProxyCORSOrigins(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), trust, learned)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.168.1.8:1234"
	req.Header.Set("X-Forwarded-Host", "attacker.example.net")
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if _, ok := learned.Load("https://attacker.example.net"); ok {
		t.Fatal("off-domain host was learned into the CORS allow-list")
	}
}

func TestTrustedProxyCORSOriginRejectsUntrustedAndInvalidHosts(t *testing.T) {
	learned := &sync.Map{}
	trust := netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	handler := learnTrustedProxyCORSOrigins(next, trust, learned)
	for _, tc := range []struct {
		name string
		peer string
		host string
	}{
		{name: "untrusted peer", peer: "203.0.113.7:1234", host: "api.example.test"},
		{name: "invalid host", peer: "192.168.1.8:1234", host: "evil.example/path"},
		{name: "invalid port", peer: "192.168.1.8:1234", host: "api.example.test:70000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.peer
			req.Header.Set("X-Forwarded-Host", tc.host)
			handler.ServeHTTP(httptest.NewRecorder(), req)
			if _, ok := learned.Load("https://" + strings.ToLower(tc.host)); ok {
				t.Fatalf("unexpected learned origin for host %q", tc.host)
			}
		})
	}
}

func TestApplyVersionPurgeNavigationGate(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		dest       string
		mode       string
		wantPurge  bool
		wantCookie bool
	}{
		{name: "old browser navigation", method: http.MethodGet, wantPurge: true, wantCookie: true},
		{name: "modern document navigation", method: http.MethodGet, dest: "document", mode: "navigate", wantPurge: true, wantCookie: true},
		{name: "iframe", method: http.MethodGet, dest: "iframe", mode: "navigate"},
		{name: "fetch", method: http.MethodGet, dest: "empty", mode: "cors"},
		{name: "head", method: http.MethodHead, dest: "document", mode: "navigate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, "/", nil)
			if tt.dest != "" {
				req.Header.Set("Sec-Fetch-Dest", tt.dest)
			}
			if tt.mode != "" {
				req.Header.Set("Sec-Fetch-Mode", tt.mode)
			}
			req.AddCookie(&http.Cookie{Name: versionCookieName, Value: "old-build"})
			rec := httptest.NewRecorder()
			applyVersionPurge(rec, req, "new-build", netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
			if got := rec.Header().Get("Clear-Site-Data") != ""; got != tt.wantPurge {
				t.Errorf("Clear-Site-Data present = %v, want %v", got, tt.wantPurge)
			}
			if got := len(rec.Result().Cookies()) > 0; got != tt.wantCookie {
				t.Errorf("build cookie present = %v, want %v", got, tt.wantCookie)
			}
		})
	}
}

func TestApplyVersionPurgeEmptyBuildCookie(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(&http.Cookie{Name: versionCookieName, Value: ""})
	response := httptest.NewRecorder()

	applyVersionPurge(response, request, "new-build", netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))

	if got := response.Header().Get("Clear-Site-Data"); got != `"cache", "storage"` {
		t.Errorf("Clear-Site-Data = %q, want cache and storage purge", got)
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Value != "new-build" {
		t.Errorf("build cookies = %#v, want refreshed new-build cookie", cookies)
	}
}

type testDb struct{}

func (t *testDb) Country(net.IP) (geo.Country, error) {
	return geo.Country{Name: "Elbonia", ISO: "EB", IsEU: new(bool)}, nil
}

func (t *testDb) City(net.IP) (geo.City, error) {
	return geo.City{Name: "Bornyasherk", CoordinatesAvailable: true, RegionName: "North Elbonia", RegionCode: "1234", MetroCode: 1234, PostalCode: "1234", Latitude: 63.416667, Longitude: 10.416667, Timezone: "Europe/Bornyasherk"}, nil
}

func (t *testDb) ASN(net.IP) (geo.ASN, error) {
	return geo.ASN{AutonomousSystemNumber: 59795, AutonomousSystemOrganization: "Hosting4Real"}, nil
}

func (t *testDb) IsEmpty() bool { return false }

func (t *testDb) HasCountryDatabase() bool { return true }

func testServer() *Server {
	appmode.FromEnv()
	s := &Server{
		HealthHandler: serverhandler.NewHealthHandler("test", "", "", "development", time.Now()),
		csrfSecret:    []byte("0123456789abcdef0123456789abcdef"),
		cache:         NewCache(100),
		gr:            &testDb{},
		LookupAddr:    lookupAddr,
		LookupPort:    lookupPort,
		StartTime:     time.Now(),
		Version:       "test",
		Mode:          "development",
		// Enable root /healthz alias (default config has this enabled).
		HealthzRootEnabled: true,
	}
	s.SwaggerHandler = swagger.Handler(swagger.SwaggerHandlerConfig{
		Version: "test", RegisteredRoutes: s.RegisteredAPIRoutes,
	})
	s.GraphQLHandler = graphql.Handler(graphql.GraphQLHandlerConfig{
		Version: "test", APIVersion: "v1", RegisteredRoutes: s.RegisteredAPIRoutes,
	})
	return s
}

func TestBrowserReportLogIPAlwaysHashesAddress(t *testing.T) {
	srv := testServer()
	got := srv.browserReportLogIP("198.51.100.24")
	if !strings.HasPrefix(got, "sha256:") || got == "198.51.100.24" {
		t.Fatalf("default browser-report IP log value = %q, want a hash", got)
	}
	srv.config = config.DefaultConfig()
	if got := srv.browserReportLogIP("198.51.100.24"); !strings.HasPrefix(got, "sha256:") || got == "198.51.100.24" {
		t.Fatalf("configured browser-report IP log value = %q, want a hash", got)
	}
}

func TestGeoIPRoutesFollowReaderAvailabilityAfterRouterBuild(t *testing.T) {
	srv := testServer()
	srv.gr = nil
	handler := srv.Handler()
	request := httptest.NewRequest(http.MethodGet, "/country", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("country status without GeoIP data = %d, want 404", response.Code)
	}

	srv.gr = &testDb{}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/country", nil))
	if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != "Elbonia" {
		t.Fatalf("country response after GeoIP load = %d %q, want 200 Elbonia", response.Code, response.Body.String())
	}
}

func TestRuntimeRouteRegistryMatchesMountedRoutesAndOpenAPI(t *testing.T) {
	srv := testServer()
	srv.Handler()
	routes := srv.RegisteredAPIRoutes()
	if len(routes) == 0 {
		t.Fatal("runtime route registry is empty")
	}
	spec := swagger.GenerateSpec(swagger.SwaggerHandlerConfig{RegisteredRoutes: srv.RegisteredAPIRoutes}, "http://localhost", "en")
	for _, route := range routes {
		if route.Handler == nil {
			t.Errorf("route %s %s has no runtime handler", route.Method, route.Path)
			continue
		}
		path := route.RuntimePath
		if path == "" {
			path = route.Path
		}
		path = strings.Replace(path, "*", "route-check", 1)
		for strings.Contains(path, "{") {
			start := strings.Index(path, "{")
			end := strings.Index(path[start:], "}")
			if end < 0 {
				break
			}
			path = path[:start] + "route-check" + path[start+end+1:]
		}
		if !srv.router.Match(chi.NewRouteContext(), route.Method, path) {
			t.Errorf("runtime registry route %s %s does not match the mounted router path %q", route.Method, route.Path, path)
		}
		if route.Kind != "api" {
			if item, ok := spec.Paths[route.Path]; ok && routeOperation(item, route.Method) != nil {
				t.Errorf("non-API runtime route %s %s appears in OpenAPI", route.Method, route.Path)
			}
			continue
		}
		if route.Internal || !route.Listed {
			continue
		}
		item, ok := spec.Paths[route.Path]
		if !ok || routeOperation(item, route.Method) == nil {
			t.Errorf("listed runtime route %s %s is missing from OpenAPI", route.Method, route.Path)
		}
	}
}

func routeOperation(item swagger.PathItem, method string) *swagger.Operation {
	switch strings.ToUpper(method) {
	case http.MethodGet:
		return item.Get
	case http.MethodPost:
		return item.Post
	case http.MethodPut:
		return item.Put
	case http.MethodPatch:
		return item.Patch
	case http.MethodDelete:
		return item.Delete
	default:
		return nil
	}
}

func httpGet(url string, acceptMediaType string, userAgent string) (string, int, error) {
	r, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", 0, err
	}
	if acceptMediaType != "" {
		r.Header.Set("Accept", acceptMediaType)
	}
	r.Header.Set("User-Agent", userAgent)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return "", 0, err
	}
	return string(data), res.StatusCode, nil
}

func httpGetFromPublicIP(handler http.Handler, path, acceptMediaType, userAgent string) (string, int, error) {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = "198.51.100.8:1234"
	if acceptMediaType != "" {
		req.Header.Set("Accept", acceptMediaType)
	}
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec.Body.String(), rec.Code, nil
}

func httpGetBearer(url, acceptMediaType, userAgent, token string) (string, int, error) {
	r, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return "", 0, err
	}
	if acceptMediaType != "" {
		r.Header.Set("Accept", acceptMediaType)
	}
	r.Header.Set("User-Agent", userAgent)
	r.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return "", 0, err
	}
	return string(data), res.StatusCode, nil
}

func httpPostBearer(url, body, token string) (*http.Response, string, error) {
	r, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		return nil, "", err
	}
	r.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, "", err
	}
	return res, string(data), nil
}

func httpPost(url, body string) (*http.Response, string, error) {
	r, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		return nil, "", err
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, "", err
	}
	return res, string(data), nil
}

func TestCLIHandlers(t *testing.T) {
	log.SetOutput(io.Discard)
	handler := testServer().Handler()

	var tests = []struct {
		url             string
		out             string
		status          int
		userAgent       string
		acceptMediaType string
	}{
		{"/", "198.51.100.8\n", 200, "curl/7.43.0", ""},
		{"/", "198.51.100.8\n", 200, "foo/bar", textMediaType},
		{"/ip", "198.51.100.8\n", 200, "", ""},
		{"/country", "Elbonia\n", 200, "", ""},
		{"/country-iso", "EB\n", 200, "", ""},
		{"/coordinates", "63.416667,10.416667\n", 200, "", ""},
		{"/city", "Bornyasherk\n", 200, "", ""},
		{"/foo", "Not found", 404, "curl/8.5.0", ""},
		{"/asn", "AS59795\n", 200, "", ""},
		{"/asn-org", "Hosting4Real\n", 200, "", ""},
	}

	for _, tt := range tests {
		out, status, err := httpGetFromPublicIP(handler, tt.url, tt.acceptMediaType, tt.userAgent)
		if err != nil {
			t.Fatal(err)
		}
		if status != tt.status {
			t.Errorf("Expected %d, got %d", tt.status, status)
		}
		if out != tt.out {
			t.Errorf("Expected %q, got %q", tt.out, out)
		}
	}
}

func TestDisabledHandlers(t *testing.T) {
	log.SetOutput(io.Discard)
	server := testServer()
	server.LookupPort = nil
	server.LookupAddr = nil
	server.gr, _ = geo.Open("", "", "", "")
	s := httptest.NewServer(server.Handler())

	var tests = []struct {
		url       string
		out       string
		status    int
		userAgent string
	}{
		{s.URL + "/country", "Not found", 404, "curl/8.5.0"},
		{s.URL + "/country-iso", "Not found", 404, "curl/8.5.0"},
		{s.URL + "/city", "Not found", 404, "curl/8.5.0"},
		{s.URL + "/json", "{\n  \"ip\": \"127.0.0.1\",\n  \"ip_decimal\": 2130706433\n}\n", 200, ""},
	}

	for _, tt := range tests {
		out, status, err := httpGet(tt.url, "", tt.userAgent)
		if err != nil {
			t.Fatal(err)
		}
		if status != tt.status {
			t.Errorf("Expected %d, got %d", tt.status, status)
		}
		if out != tt.out {
			t.Errorf("Expected %q, got %q", tt.out, out)
		}
	}
	_, status, err := httpGet(s.URL+"/port/1337", "", "curl/8.5.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusServiceUnavailable {
		t.Errorf("port page status without port check service = %d, want 503", status)
	}
	_, status, err = httpGet(s.URL+"/api/v1/port/1337", jsonMediaType, "curl/8.5.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusServiceUnavailable {
		t.Errorf("port API status without port check service = %d, want 503", status)
	}
}

func TestPortCheckPageWorksWithoutJavaScript(t *testing.T) {
	server := httptest.NewServer(testServer().Handler())
	defer server.Close()

	body, status, err := httpGet(server.URL+"/port", "text/html", "Mozilla/5.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK || !strings.Contains(body, `name="port"`) || !strings.Contains(body, "Check port") {
		t.Fatalf("port form response: status=%d contains field=%t contains action=%t", status, strings.Contains(body, `name="port"`), strings.Contains(body, "Check port"))
	}
	body, status, err = httpGet(server.URL+"/port", jsonMediaType, "Mozilla/5.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusNotAcceptable || !strings.Contains(body, `"error": "NOT_ACCEPTABLE"`) {
		t.Fatalf("unsubmitted port form JSON response: status=%d body=%s", status, body)
	}

	body, status, err = httpGet(server.URL+"/port/80", "text/html", "Mozilla/5.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK || !strings.Contains(body, "This port is reachable from the server.") || !strings.Contains(body, "127.0.0.1") {
		t.Fatalf("port result response: status=%d contains result=%t contains address=%t", status, strings.Contains(body, "This port is reachable from the server."), strings.Contains(body, "127.0.0.1"))
	}

	body, status, err = httpGet(server.URL+"/port/0", "text/html", "Mozilla/5.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusBadRequest || !strings.Contains(body, "Enter a valid port number") || !strings.Contains(body, `id="port-number"`) || !strings.Contains(body, `aria-invalid="true"`) || !strings.Contains(body, `aria-describedby="port-help port-number-error"`) || !strings.Contains(body, `aria-invalid="true" autofocus`) {
		t.Fatalf("invalid port response: status=%d contains validation message=%t", status, strings.Contains(body, "Enter a valid port number"))
	}

	body, status, err = httpGet(server.URL+"/port?port=80", "text/html", "Mozilla/5.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK || !strings.Contains(body, "This port is reachable from the server.") {
		t.Fatalf("GET form submission response: status=%d contains result=%t", status, strings.Contains(body, "This port is reachable from the server."))
	}
}

func TestJSONHandlers(t *testing.T) {
	log.SetOutput(io.Discard)
	s := httptest.NewServer(testServer().Handler())

	var tests = []struct {
		url    string
		out    string
		status int
	}{
		{s.URL + "/api/v1/port/foo", "{\n  \"ok\": false,\n  \"error\": \"BAD_REQUEST\",\n  \"message\": \"Invalid request format\"\n}\n", 400},
		{s.URL + "/api/v1/port/0", "{\n  \"ok\": false,\n  \"error\": \"BAD_REQUEST\",\n  \"message\": \"Invalid request format\"\n}\n", 400},
		{s.URL + "/api/v1/port/65537", "{\n  \"ok\": false,\n  \"error\": \"BAD_REQUEST\",\n  \"message\": \"Invalid request format\"\n}\n", 400},
		{s.URL + "/api/v1/port/31337", "{\n  \"ok\": true,\n  \"data\": {\n    \"ip\": \"127.0.0.1\",\n    \"port\": 31337,\n    \"reachable\": true\n  }\n}\n", 200},
		{s.URL + "/api/v1/port/80", "{\n  \"ok\": true,\n  \"data\": {\n    \"ip\": \"127.0.0.1\",\n    \"port\": 80,\n    \"reachable\": true\n  }\n}\n", 200},
		{s.URL + "/api/v1/port/80?ip=1.3.3.7", "{\n  \"ok\": true,\n  \"data\": {\n    \"ip\": \"127.0.0.1\",\n    \"port\": 80,\n    \"reachable\": true\n  }\n}\n", 200},
		{s.URL + "/foo", "{\n  \"ok\": false,\n  \"error\": \"NOT_FOUND\",\n  \"message\": \"Not found\"\n}\n", 404},
	}

	for _, tt := range tests {
		out, status, err := httpGet(tt.url, jsonMediaType, "curl/7.2.6.0")
		if err != nil {
			t.Fatal(err)
		}
		if status != tt.status {
			t.Errorf("Expected %d for %s, got %d", tt.status, tt.url, status)
		}
		if out != tt.out {
			t.Errorf("Expected %q for %s, got %q", tt.out, tt.url, out)
		}
	}
}

// TestHealthzHandler tests the /healthz endpoint per PART 16
func TestHealthzHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	s := httptest.NewServer(testServer().Handler())

	// Test JSON response
	out, status, err := httpGet(s.URL+"/healthz", jsonMediaType, "curl/7.2.6.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != 200 {
		t.Errorf("Expected 200 for /healthz, got %d", status)
	}

	// Verify response is valid JSON with required fields
	var health model.HealthResponse
	if err := json.Unmarshal([]byte(out), &health); err != nil {
		t.Fatalf("Failed to parse healthz response: %v", err)
	}
	if health.Status != "healthy" {
		t.Errorf("Expected status 'healthy', got %q", health.Status)
	}
	if health.Version != "test" {
		t.Errorf("Expected version 'test', got %q", health.Version)
	}
	if health.Mode != "development" {
		t.Errorf("Expected mode 'development', got %q", health.Mode)
	}

	// Test /api/v1/server/healthz JSON default per PART 14. An empty User-Agent
	// does not identify an HTTP tool, so it follows the JSON default branch.
	out, status, err = httpGet(s.URL+"/api/v1/server/healthz", "", "ipgaze-cli/1.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != 200 {
		t.Errorf("Expected 200 for /api/v1/server/healthz, got %d", status)
	}
	if err := json.Unmarshal([]byte(out), &health); err != nil {
		t.Fatalf("Failed to parse api/v1/server/healthz response: %v", err)
	}
	if health.Status != "healthy" {
		t.Errorf("Expected status 'healthy', got %q", health.Status)
	}

	// Test /api/v1/server/healthz.txt (PART 14 priority 1: .txt extension always text)
	out, status, err = httpGet(s.URL+"/api/v1/server/healthz.txt", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if status != 200 {
		t.Errorf("Expected 200 for /api/v1/server/healthz.txt, got %d", status)
	}
	if !strings.Contains(out, "status: healthy") {
		t.Errorf("Expected plain-text healthz body to contain %q, got %q", "status: healthy", out)
	}
}

func TestCacheHandler(t *testing.T) {
	t.Setenv("DEBUG", "true")
	log.SetOutput(io.Discard)
	srv := testServer()
	// The global debug mode accessor gates debug-only routes.
	srv.SetConfig(&config.AppConfig{Server: config.ServerConfig{Debug: config.DebugConfig{RuntimeEndpoints: true}}})
	srv.SetOperatorToken("debug-token")
	s := httptest.NewServer(srv.Handler())
	got, _, err := httpGetBearer(s.URL+"/debug/cache", jsonMediaType, "", "debug-token")
	if err != nil {
		t.Fatal(err)
	}
	want := "{\n  \"size\": 0,\n  \"capacity\": 100,\n  \"evictions\": 0\n}\n"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestUnlistedDebugCacheResizeRouteIsNotMounted(t *testing.T) {
	t.Setenv("DEBUG", "true")
	log.SetOutput(io.Discard)
	srv := testServer()
	// The global debug mode accessor gates debug-only routes.
	srv.SetConfig(&config.AppConfig{Server: config.ServerConfig{Debug: config.DebugConfig{RuntimeEndpoints: true}}})
	srv.SetOperatorToken("debug-token")
	s := httptest.NewServer(srv.Handler())
	res, got, err := httpPostBearer(s.URL+"/debug/cache/resize", "10", "debug-token")
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want %d (body %q)", res.StatusCode, http.StatusNotFound, got)
	}
}

func TestDebugEndpointsRequireOperatorBearer(t *testing.T) {
	t.Setenv("DEBUG", "true")
	srv := testServer()
	srv.SetConfig(&config.AppConfig{Server: config.ServerConfig{Debug: config.DebugConfig{Pprof: true, RuntimeEndpoints: true}}})
	srv.SetOperatorToken("debug-token")
	srv.Handler()
	var foundDebug bool
	for _, route := range srv.RegisteredAPIRoutes() {
		if route.Path == "/debug/config" {
			foundDebug = route.Internal && route.Handler != nil && !route.Listed
		}
	}
	if !foundDebug {
		t.Fatal("enabled debug route was not represented as an Internal registry value")
	}
	debugSpec := swagger.GenerateSpec(swagger.SwaggerHandlerConfig{RegisteredRoutes: srv.RegisteredAPIRoutes}, "http://localhost", "en")
	if debugSpec.Paths["/debug/config"].Get != nil {
		t.Fatal("Internal debug route was exposed through OpenAPI")
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	for _, endpoint := range []string{"/debug/vars", "/debug/pprof/cmdline"} {
		_, status, err := httpGet(ts.URL+endpoint, "application/json", "")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusUnauthorized {
			t.Errorf("unauthorized GET %s status = %d, want %d", endpoint, status, http.StatusUnauthorized)
		}
		_, status, err = httpGetBearer(ts.URL+endpoint, "application/json", "", "debug-token")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusOK {
			t.Errorf("authorized GET %s status = %d, want %d", endpoint, status, http.StatusOK)
		}
	}
}

func TestDebugPprofIndexUsesCanonicalPath(t *testing.T) {
	t.Setenv("DEBUG", "true")
	srv := testServer()
	srv.SetConfig(&config.AppConfig{Server: config.ServerConfig{Debug: config.DebugConfig{Pprof: true}}})
	srv.SetOperatorToken("debug-token")
	handler := srv.Handler()

	withoutToken := httptest.NewRecorder()
	handler.ServeHTTP(withoutToken, httptest.NewRequest(http.MethodGet, "/debug/pprof", nil))
	if withoutToken.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized canonical pprof index status = %d, want %d", withoutToken.Code, http.StatusUnauthorized)
	}

	trailingSlash := httptest.NewRecorder()
	handler.ServeHTTP(trailingSlash, httptest.NewRequest(http.MethodGet, "/debug/pprof/", nil))
	if trailingSlash.Code != http.StatusMovedPermanently {
		t.Fatalf("trailing-slash pprof index status = %d, want %d", trailingSlash.Code, http.StatusMovedPermanently)
	}
	if got := trailingSlash.Header().Get("Location"); got != "/debug/pprof" {
		t.Fatalf("trailing-slash pprof index redirect = %q, want %q", got, "/debug/pprof")
	}

	authorized := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/debug/pprof", nil)
	request.Header.Set("Authorization", "Bearer debug-token")
	handler.ServeHTTP(authorized, request)
	if authorized.Code != http.StatusOK {
		t.Fatalf("authorized canonical pprof index status = %d, want %d", authorized.Code, http.StatusOK)
	}
	if !strings.Contains(authorized.Body.String(), "Types of profiles") {
		t.Fatal("authorized canonical pprof index did not render the profile index")
	}
}

func TestDebugError500UsesNegotiatedErrorRenderer(t *testing.T) {
	t.Setenv("DEBUG", "true")
	srv := testServer()
	srv.SetConfig(&config.AppConfig{Server: config.ServerConfig{Debug: config.DebugConfig{RuntimeEndpoints: true}}})
	srv.SetOperatorToken("debug-token")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	_, status, err := httpGet(ts.URL+"/debug/error500", "application/json", "")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusUnauthorized {
		t.Fatalf("unauthorized status = %d, want 401", status)
	}
	body, status, err := httpGetBearer(ts.URL+"/debug/error500", "application/json", "", "debug-token")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body=%s", status, body)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(body), &payload); err != nil || payload["ok"] != false || payload["error"] != "SERVER_ERROR" {
		t.Errorf("error renderer returned noncanonical body: %s", body)
	}
}

func TestIPFromRequestUsesConfiguredProxyResolver(t *testing.T) {
	tests := []struct {
		name         string
		header       http.Header
		clientHeader string
		want         string
	}{
		{
			name:   "walks the forwarded chain from the trusted peer",
			header: http.Header{"X-Forwarded-For": {"8.8.8.8, 10.0.0.2"}},
			want:   "8.8.8.8",
		},
		{
			name:         "pinned header overrides automatic order",
			header:       http.Header{"X-Forwarded-For": {"8.8.8.8"}, "X-Real-Ip": {"9.9.9.9"}},
			clientHeader: "X-Real-IP",
			want:         "9.9.9.9",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = "10.0.0.1:1234"
			req.Header = tt.header
			resolver := netutil.NewTrustResolver(config.TrustedProxiesConfig{IPHeader: tt.clientHeader}, "")
			got, err := ipFromRequestWithResolver(req, false, resolver)
			if err != nil {
				t.Fatalf("ipFromRequestWithResolver() error = %v", err)
			}
			if got.String() != tt.want {
				t.Fatalf("ipFromRequestWithResolver() = %s, want %s", got, tt.want)
			}
		})
	}
}

// TestDetectClientType covers the AI.md PART 14 frontend dispatch: our CLI gets
// JSON, text browsers and regular browsers get HTML, HTTP tools get text.
func TestDetectClientType(t *testing.T) {
	browserUserAgent := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_8_4) " +
		"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/30.0.1599.28 " +
		"Safari/537.36"
	var tests = []struct {
		in  string
		out string
	}{
		{"curl/7.26.0", "text"},
		{"Wget/1.13.4 (linux-gnu)", "text"},
		{"Wget", "html"},
		{"fetch libfetch/2.0", "text"},
		{"HTTPie/0.9.3", "text"},
		{"httpie-go/0.6.0", "text"},
		{"Go 1.1 package server", "text"},
		{"Go-http-client/1.1", "text"},
		{"Go-http-client/2.0", "text"},
		{"ddclient/3.8.3", "text"},
		{"Mikrotik/6.x Fetch", "text"},
		{"", "html"},
		{"ipgaze-cli/1.2.3", "json"},
		{"Lynx/2.9.0dev.10 libwww-FM/2.14", "html"},
		{"w3m/0.5.3+git20230121", "html"},
		{browserUserAgent, "html"},
	}
	for _, tt := range tests {
		r := &http.Request{Header: http.Header{"User-Agent": []string{tt.in}}}
		if got := detectClientType(r); got != tt.out {
			t.Errorf("Expected %q, got %q for %q", tt.out, got, tt.in)
		}
	}
}

func TestDetectClientTypeAcceptPriority(t *testing.T) {
	tests := []struct{ accept, ua, want string }{
		{"application/json", "curl/8.5.0", "json"},
		{"text/html", "ipgaze-cli/1.0", "html"},
		{"text/plain", "ipgaze-cli/1.0", "text"},
		{"*/*", "curl/8.5.0", "text"},
	}
	for _, tt := range tests {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Accept", tt.accept)
		r.Header.Set("User-Agent", tt.ua)
		if got := detectClientType(r); got != tt.want {
			t.Errorf("detectClientType(%q, %q) = %q, want %q", tt.accept, tt.ua, got, tt.want)
		}
	}
}

func TestAPIResponseFormatAcceptPriority(t *testing.T) {
	tests := []struct{ path, accept, ua, want string }{
		{"/api/v1/ip", "", "curl/8.5.0", "text"},
		{"/api/v1/ip", "application/json", "curl/8.5.0", "json"},
		{"/api/v1/ip", "*/*", "curl/8.5.0", "text"},
		{"/api/v1/ip", "application/jsonp", "curl/8.5.0", "text"},
		{"/api/v1/ip", "application/json;q=0", "curl/8.5.0", "text"},
		{"/api/v1/ip", "application/json; charset=utf-8", "curl/8.5.0", "json"},
		{"/api/v1/ip", "text/plain", "Mozilla/5.0", "text"},
		{"/api/v1/ip.txt", "application/json", "curl/8.5.0", "text"},
		{"/api/v1/ip", "", "ipgaze-cli/1.0", "json"},
		{"/api/v1/ip", "", "", "json"},
	}
	for _, tt := range tests {
		r := httptest.NewRequest(http.MethodGet, tt.path, nil)
		r.Header.Set("Accept", tt.accept)
		r.Header.Set("User-Agent", tt.ua)
		if got := apiResponseFormat(r); got != tt.want {
			t.Errorf("apiResponseFormat(%q, %q) = %q, want %q", tt.path, tt.accept, got, tt.want)
		}
	}
}

func TestCsrfConfigFrom_SecureTrue(t *testing.T) {
	got := csrfConfigFrom(config.CSRFConfig{Secure: "true"})
	if got.Secure == nil || !*got.Secure {
		t.Errorf("csrfConfigFrom(Secure=true).Secure = %v, want pointer to true", got.Secure)
	}
}

func TestCsrfConfigFrom_SecureFalse(t *testing.T) {
	got := csrfConfigFrom(config.CSRFConfig{Secure: "false"})
	if got.Secure == nil || *got.Secure {
		t.Errorf("csrfConfigFrom(Secure=false).Secure = %v, want pointer to false", got.Secure)
	}
}

func TestCsrfConfigFrom_SecureAuto_NilMeansAutoDetect(t *testing.T) {
	got := csrfConfigFrom(config.CSRFConfig{Secure: "auto"})
	if got.Secure != nil {
		t.Errorf("csrfConfigFrom(Secure=auto).Secure = %v, want nil", got.Secure)
	}
}

func TestCsrfConfigFrom_SecureEmpty_NilMeansAutoDetect(t *testing.T) {
	got := csrfConfigFrom(config.CSRFConfig{Secure: ""})
	if got.Secure != nil {
		t.Errorf("csrfConfigFrom(Secure=\"\").Secure = %v, want nil", got.Secure)
	}
}

func TestCsrfConfigFrom_UsesFixedTokenNames(t *testing.T) {
	c := config.CSRFConfig{
		Enabled:     true,
		ExemptPaths: []string{"/api/v1/webhooks/*"},
	}
	got := csrfConfigFrom(c)
	if !got.Enabled || got.CookieName != "csrf_token" || got.HeaderName != "X-CSRF-Token" || got.FormField != "csrf_token" {
		t.Errorf("csrfConfigFrom did not use fixed token names: %+v", got)
	}
	found := false
	for _, p := range got.ExemptPaths {
		if p == "/api/v1/webhooks/*" {
			found = true
		}
	}
	if !found {
		t.Errorf("csrfConfigFrom(ExemptPaths) = %v, want to contain /api/v1/webhooks/*", got.ExemptPaths)
	}
}

func TestIPLookupOrNotFoundUncoveredBranches(t *testing.T) {
	log.SetOutput(io.Discard)
	s := httptest.NewServer(testServer().Handler())
	defer s.Close()

	// Path segment with "." but not a valid IP.
	if _, status, err := httpGet(s.URL+"/1.2.3.999", "", ""); err != nil {
		t.Fatal(err)
	} else if status != http.StatusNotFound {
		t.Errorf("GET /1.2.3.999: got status %d, want 404", status)
	}

	// Bracketed IPv6 address is trimmed and parsed.
	if _, status, err := httpGet(s.URL+"/[::1]", "", ""); err != nil {
		t.Fatal(err)
	} else if status != http.StatusOK {
		t.Errorf("GET /[::1]: got status %d, want 200", status)
	}
}

func TestServerLogManagerAndPublicIPSetters(t *testing.T) {
	s := testServer()
	oldIPv4, oldIPv6 := netutil.PublicIPAddresses()
	t.Cleanup(func() { netutil.SetPublicIPAddresses(oldIPv4, oldIPv6) })

	// SetLogManager stores the manager (nil is a valid, no-op value).
	s.SetLogManager(nil)

	// PublicIP is empty until SetPublicIP is called.
	if got := s.PublicIP(); got != "" {
		t.Errorf("PublicIP() before SetPublicIP = %q, want empty", got)
	}
	s.SetPublicIP("203.0.113.5")
	if got := s.PublicIP(); got != "203.0.113.5" {
		t.Errorf("PublicIP() = %q, want %q", got, "203.0.113.5")
	}
	s.SetPublicIPs("203.0.113.6", "2001:db8::6")
	if got := s.PublicIP(); got != "203.0.113.6" {
		t.Errorf("PublicIP() after SetPublicIPs = %q, want %q", got, "203.0.113.6")
	}
	if got := s.PublicIPv6(); got != "2001:db8::6" {
		t.Errorf("PublicIPv6() = %q, want %q", got, "2001:db8::6")
	}
}

func TestServerOperatorTokenSetAndValidate(t *testing.T) {
	s := testServer()

	// No token configured: validation always fails.
	if s.ValidateOperatorToken("anything") {
		t.Error("ValidateOperatorToken() with no token configured = true, want false")
	}

	s.SetOperatorToken("s3cr3t-token")
	if !s.ValidateOperatorToken("s3cr3t-token") {
		t.Error("ValidateOperatorToken() with matching token = false, want true")
	}
	if s.ValidateOperatorToken("wrong-token") {
		t.Error("ValidateOperatorToken() with mismatched token = true, want false")
	}

	// Clearing the token (empty string) disables validation again.
	s.SetOperatorToken("")
	if s.ValidateOperatorToken("s3cr3t-token") {
		t.Error("ValidateOperatorToken() after clearing token = true, want false")
	}
}

func TestAPIV1AuthCheckEndpoint(t *testing.T) {
	srv := testServer()
	srv.SetOperatorToken("test-operator-token")
	db := newAbuseTestDB(t)
	ownerToken := "own_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	digest := sha256.Sum256([]byte(ownerToken))
	if _, err := db.Exec(`INSERT INTO owners(id) VALUES ('auth-check-owner')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO api_tokens(id, owner_id, kind, scope, token_hash, token_prefix, token_last4, token_enc)
		VALUES ('auth-check-token', 'auth-check-owner', 'primary', 'read', ?, ?, 'QRST', 'encrypted')`, hex.EncodeToString(digest[:]), ownerToken[:12]); err != nil {
		t.Fatal(err)
	}
	srv.SetDB(db)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	for _, token := range []string{"", "wrong-token"} {
		req, err := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/server/auth/check", nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("invalid token status = %d, want 401", resp.StatusCode)
		}
	}

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/server/auth/check", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer test-operator-token")
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid token status = %d, want 200", resp.StatusCode)
	}
	var body map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["ok"] != true {
		t.Errorf("valid-token response = %#v, want standard success envelope", body)
	}
	data, ok := body["data"].(map[string]interface{})
	if !ok || data["kind"] != "operator" {
		t.Errorf("valid-token data = %#v, want kind operator", body["data"])
	}
	encoded, _ := json.Marshal(body)
	if strings.Contains(string(encoded), "test-operator-token") {
		t.Fatal("auth check echoed the bearer token")
	}

	ownerRequest, err := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/server/auth/check", nil)
	if err != nil {
		t.Fatal(err)
	}
	ownerRequest.Header.Set("Authorization", "Bearer "+ownerToken)
	ownerRequest.Header.Set("Accept", "application/json")
	ownerResponse, err := http.DefaultClient.Do(ownerRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ownerResponse.Body.Close() }()
	if ownerResponse.StatusCode != http.StatusOK {
		t.Fatalf("valid owner token status = %d, want 200", ownerResponse.StatusCode)
	}
	var ownerBody map[string]interface{}
	if err := json.NewDecoder(ownerResponse.Body).Decode(&ownerBody); err != nil {
		t.Fatal(err)
	}
	ownerData, ok := ownerBody["data"].(map[string]interface{})
	if !ok || ownerData["kind"] != "owner" {
		t.Errorf("valid owner token data = %#v, want kind owner", ownerBody["data"])
	}
	for _, outcome := range []struct {
		name string
		want string
	}{
		{name: "success", want: "2"},
		{name: "failure", want: "2"},
	} {
		var count string
		if err := db.QueryRow(`SELECT value FROM server_state WHERE key = ?`, authCheckOutcomeKeyPrefix+outcome.name).Scan(&count); err != nil {
			t.Fatalf("read %s auth-check outcome count: %v", outcome.name, err)
		}
		if count != outcome.want {
			t.Errorf("%s auth-check outcome count = %q, want %q", outcome.name, count, outcome.want)
		}
	}
}

func TestAuthCheckTokenOutcomeMedianTiming(t *testing.T) {
	srv := testServer()
	srv.SetOperatorToken("timing-test-valid-token")
	db := newAbuseTestDB(t)
	srv.SetDB(db)
	rateConfig := DefaultRateLimitConfig()
	rateConfig.AuthFailures.Limit = 1000
	rateConfig.AuthFailurePrefixRequests = 1000
	rateConfig.AuthFailureGlobalRequests = 1000
	limiter := NewRateLimiter(rateConfig, netutil.NewTrustResolver(config.TrustedProxiesConfig{}, ""))
	srv.SetRateLimiter(limiter)
	t.Cleanup(limiter.Stop)
	handler := http.HandlerFunc(srv.authCheckHandler)
	valid := make([]time.Duration, 0, 200)
	invalid := make([]time.Duration, 0, 200)
	for i := 0; i < 200; i++ {
		for _, outcome := range []struct {
			token string
			want  int
			dest  *[]time.Duration
		}{
			{"timing-test-valid-token", http.StatusOK, &valid},
			{"timing-test-invalid-token", http.StatusUnauthorized, &invalid},
		} {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
			req.RemoteAddr = "192.0.2.20:1234"
			req.Header.Set("Authorization", "Bearer "+outcome.token)
			rec := httptest.NewRecorder()
			start := time.Now()
			handler.ServeHTTP(rec, req)
			*outcome.dest = append(*outcome.dest, time.Since(start))
			if rec.Code != outcome.want {
				t.Fatalf("auth-check status for valid=%t = %d, want %d", outcome.want == http.StatusOK, rec.Code, outcome.want)
			}
		}
	}
	median := func(samples []time.Duration) time.Duration {
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		return samples[len(samples)/2]
	}
	validMedian, invalidMedian := median(valid), median(invalid)
	if validMedian < authResponseFloor || invalidMedian < authResponseFloor {
		t.Fatalf("auth-check medians below floor: valid=%v invalid=%v floor=%v", validMedian, invalidMedian, authResponseFloor)
	}
	delta := validMedian - invalidMedian
	if delta < 0 {
		delta = -delta
	}
	if delta > 25*time.Millisecond {
		t.Fatalf("auth-check outcome medians differ by %v: valid=%v invalid=%v (maximum 25ms)", delta, validMedian, invalidMedian)
	}
	for _, outcome := range []struct {
		name string
		want string
	}{
		{name: "success", want: "200"},
		{name: "failure", want: "200"},
	} {
		var count string
		if err := db.QueryRow(`SELECT value FROM server_state WHERE key = ?`, authCheckOutcomeKeyPrefix+outcome.name).Scan(&count); err != nil {
			t.Fatalf("read %s auth-check outcome count: %v", outcome.name, err)
		}
		if count != outcome.want {
			t.Errorf("%s auth-check outcome count = %q, want %q", outcome.name, count, outcome.want)
		}
	}
}

func TestServerSetThreatLookupNilDoesNotPanic(t *testing.T) {
	s := testServer()

	// SetThreatLookup with a nil ipService must not panic.
	s.SetThreatLookup(nil)
}

func TestServerSetTrust(t *testing.T) {
	s := testServer()
	tr := netutil.NewTrustResolver(config.TrustedProxiesConfig{}, "")
	s.SetTrust(tr)
	if s.trust != tr {
		t.Error("SetTrust did not store the given TrustResolver")
	}
}

type fakeCacheBackendPinger struct {
	err   error
	value []byte
	key   string
	ops   []string
}

func (f *fakeCacheBackendPinger) Ping(_ context.Context) error { return f.err }

func (f *fakeCacheBackendPinger) Get(_ context.Context, key string) ([]byte, error) {
	f.key = key
	f.ops = append(f.ops, "get")
	if f.err != nil {
		return nil, f.err
	}
	return append([]byte(nil), f.value...), nil
}

func (f *fakeCacheBackendPinger) Set(_ context.Context, key string, value []byte, _ time.Duration) error {
	f.key = key
	f.ops = append(f.ops, "set")
	if f.err != nil {
		return f.err
	}
	f.value = append([]byte(nil), value...)
	return nil
}

func (f *fakeCacheBackendPinger) Delete(_ context.Context, key string) error {
	f.key = key
	f.ops = append(f.ops, "delete")
	if f.err != nil {
		return f.err
	}
	f.value = nil
	return nil
}

func TestServerSetCacheBackend(t *testing.T) {
	s := testServer()
	if s.cacheBackend != nil {
		t.Fatal("cacheBackend before SetCacheBackend = non-nil, want nil")
	}
	backend := &fakeCacheBackendPinger{}
	s.SetCacheBackend(backend)
	if s.cacheBackend != backend {
		t.Error("SetCacheBackend did not store the given backend")
	}
}

func TestServerHealthCacheProbeUsesSetGetDelete(t *testing.T) {
	s := testServer()
	backend := &fakeCacheBackendPinger{}
	s.SetCacheBackend(backend)
	s.Handler()
	backend.ops = nil
	if err := s.HealthHandler.CachePing(context.Background()); err != nil {
		t.Fatalf("health cache probe error = %v", err)
	}
	if backend.key != "healthz:probe" {
		t.Errorf("health cache probe key = %q, want healthz:probe", backend.key)
	}
	if got, want := strings.Join(backend.ops, ","), "set,get,delete"; got != want {
		t.Errorf("health cache probe operations = %q, want %q", got, want)
	}
	if len(backend.value) != 0 {
		t.Errorf("health cache probe left a value behind: %q", backend.value)
	}
}

type refreshableCacheBackend struct {
	fakeCacheBackendPinger
	counter *testRateLimitWindowCounter
}

func (b *refreshableCacheBackend) SupportsRateLimitWindow() bool { return true }

func (b *refreshableCacheBackend) RateLimitWindow(ctx context.Context, key string, now time.Time, window time.Duration, threshold int, add bool) (int64, time.Time, error) {
	return b.counter.RateLimitWindow(ctx, key, now, window, threshold, add)
}

func TestRefreshCacheRateLimitCounterReattachesBackend(t *testing.T) {
	s := testServer()
	backend := &refreshableCacheBackend{counter: &testRateLimitWindowCounter{}}
	limiter := NewRateLimiter(DefaultRateLimitConfig(), nil)
	defer limiter.Stop()
	s.cacheBackend = backend
	s.rateLimiter = limiter
	limiter.SetWindowCounter(nil)

	s.RefreshCacheRateLimitCounter()
	active, _ := limiter.currentWindowCounter()
	if active != backend {
		t.Fatal("RefreshCacheRateLimitCounter did not reattach the active cache backend")
	}
}

type ownerTokenTestCache struct {
	values map[string][]byte
	sets   int
}

func (c *ownerTokenTestCache) Get(_ context.Context, key string) ([]byte, error) {
	value, ok := c.values[key]
	if !ok {
		return nil, errors.New("cache miss")
	}
	return value, nil
}

func (c *ownerTokenTestCache) Ping(context.Context) error { return nil }

func (c *ownerTokenTestCache) Set(_ context.Context, key string, value []byte, ttl time.Duration) error {
	if ttl != ownerTokenLookupTTL {
		return fmt.Errorf("cache TTL = %s, want %s", ttl, ownerTokenLookupTTL)
	}
	if c.values == nil {
		c.values = make(map[string][]byte)
	}
	c.values[key] = append([]byte(nil), value...)
	c.sets++
	return nil
}

func (c *ownerTokenTestCache) Delete(_ context.Context, key string) error {
	delete(c.values, key)
	return nil
}

func TestFindOwnerTokenCachesHashedLookup(t *testing.T) {
	db := newAbuseTestDB(t)
	token := "own_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	digest := sha256.Sum256([]byte(token))
	if _, err := db.Exec(`INSERT INTO owners(id) VALUES ('cache-owner')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO api_tokens(id, owner_id, kind, scope, token_hash, token_prefix, token_last4, token_enc)
		VALUES ('cache-token', 'cache-owner', 'primary', 'global', ?, ?, 'QRST', 'encrypted')`, hex.EncodeToString(digest[:]), token[:12]); err != nil {
		t.Fatal(err)
	}
	cache := &ownerTokenTestCache{}
	srv := &Server{}
	srv.SetCacheBackend(cache)
	srv.SetDB(db)
	tokenID, ownerID, scope, ok := srv.findOwnerToken(token)
	if !ok || tokenID != "cache-token" || ownerID != "cache-owner" || scope != "global" {
		t.Fatalf("first lookup = (%q, %q, %q, %v)", tokenID, ownerID, scope, ok)
	}
	if cache.sets != 1 {
		t.Fatalf("cache sets = %d, want 1", cache.sets)
	}
	key := "owner-token:" + hex.EncodeToString(digest[:])
	if _, exists := cache.values[key]; !exists {
		t.Fatalf("hashed lookup key %q was not cached", key)
	}
	for _, value := range cache.values {
		if strings.Contains(string(value), token) {
			t.Fatal("cached lookup contains the raw token")
		}
	}
	tokenID, ownerID, scope, ok = srv.findOwnerToken(token)
	if !ok || tokenID != "cache-token" || ownerID != "cache-owner" || scope != "global" {
		t.Fatalf("cached lookup = (%q, %q, %q, %v)", tokenID, ownerID, scope, ok)
	}
	if cache.sets != 1 {
		t.Fatalf("cache sets after cache hit = %d, want 1", cache.sets)
	}
	if _, err := db.Exec(`UPDATE api_tokens SET revoked_at = strftime('%s', 'now') WHERE id = 'cache-token'`); err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := srv.findOwnerToken(token); ok {
		t.Fatal("cached token remained valid after its database row was revoked")
	}
}

func TestFindOwnerTokenAcceptsSystemOwnerLinkedTokens(t *testing.T) {
	db := newAbuseTestDB(t)
	token := "own_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	digest := sha256.Sum256([]byte(token))
	if _, err := db.Exec(`INSERT INTO api_tokens(id, owner_id, kind, scope, token_hash, token_prefix, token_last4, token_enc)
		VALUES ('system-linked', 'system', 'linked', 'read-write', ?, ?, 'RSTV', 'encrypted')`, hex.EncodeToString(digest[:]), token[:12]); err != nil {
		t.Fatal(err)
	}
	srv := &Server{}
	srv.SetDB(db)
	tokenID, ownerID, scope, ok := srv.findOwnerToken(token)
	if !ok || tokenID != "system-linked" || ownerID != "system" || scope != "read-write" {
		t.Fatalf("system linked lookup = (%q, %q, %q, %v)", tokenID, ownerID, scope, ok)
	}
}

func TestValidateAPITokenHeadDoesNotRecordOwnerUsage(t *testing.T) {
	db := newAbuseTestDB(t)
	token := "own_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	digest := sha256.Sum256([]byte(token))
	if _, err := db.Exec(`INSERT INTO owners(id) VALUES ('head-owner')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO api_tokens(id, owner_id, kind, scope, token_hash, token_prefix, token_last4, token_enc)
		VALUES ('head-token', 'head-owner', 'primary', 'global', ?, ?, 'QRST', 'encrypted')`, hex.EncodeToString(digest[:]), token[:12]); err != nil {
		t.Fatal(err)
	}
	srv := &Server{}
	srv.SetDB(db)
	var initialOwnerUsage sql.NullInt64
	if err := db.QueryRow(`SELECT last_seen_at FROM owners WHERE id = 'head-owner'`).Scan(&initialOwnerUsage); err != nil {
		t.Fatal(err)
	}
	if !srv.ValidateAPITokenScopeForMethod(token, serverhandler.OwnerTokenScopeRead, http.MethodHead) {
		t.Fatal("HEAD validation rejected a valid owner token")
	}
	var tokenUsage, ownerUsage sql.NullInt64
	if err := db.QueryRow(`SELECT last_used_at FROM api_tokens WHERE id = 'head-token'`).Scan(&tokenUsage); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT last_seen_at FROM owners WHERE id = 'head-owner'`).Scan(&ownerUsage); err != nil {
		t.Fatal(err)
	}
	if tokenUsage.Valid || ownerUsage != initialOwnerUsage {
		t.Fatalf("HEAD changed usage timestamps: token=%v owner=%v (initial owner=%v)", tokenUsage, ownerUsage, initialOwnerUsage)
	}
}

func TestServerSetDiskUsageFunc(t *testing.T) {
	s := testServer()
	if s.diskUsageFunc != nil {
		t.Fatal("diskUsageFunc before SetDiskUsageFunc = non-nil, want nil")
	}
	fn := func(_ string) (uint64, int, error) { return 1024, 50, nil }
	s.SetDiskUsageFunc(fn)
	if s.diskUsageFunc == nil {
		t.Fatal("SetDiskUsageFunc did not store the given function")
	}
	bytesFree, pctUsed, err := s.diskUsageFunc("/tmp")
	if err != nil || bytesFree != 1024 || pctUsed != 50 {
		t.Errorf("diskUsageFunc(\"/tmp\") = (%d, %d, %v), want (1024, 50, nil)", bytesFree, pctUsed, err)
	}
}

type fakeOverlayStatusProvider struct {
	available bool
	running   bool
	status    string
	hostname  string
}

func (f *fakeOverlayStatusProvider) IsAvailable() bool   { return f.available }
func (f *fakeOverlayStatusProvider) IsRunning() bool     { return f.running }
func (f *fakeOverlayStatusProvider) Status() string      { return f.status }
func (f *fakeOverlayStatusProvider) GetHostname() string { return f.hostname }

func TestServerSetTorStatus(t *testing.T) {
	s := testServer()
	if s.TorStatus != nil {
		t.Fatal("TorStatus before SetTorStatus = non-nil, want nil")
	}
	ts := &fakeOverlayStatusProvider{available: true, running: true, status: "running", hostname: "abc.onion"}
	s.SetTorStatus(ts)
	if s.TorStatus != ts {
		t.Error("SetTorStatus did not store the given provider")
	}
	if s.TorStatus.GetHostname() != "abc.onion" {
		t.Errorf("TorStatus.GetHostname() = %q, want %q", s.TorStatus.GetHostname(), "abc.onion")
	}
}

func TestServerSetI2PStatus(t *testing.T) {
	s := testServer()
	if s.I2PStatus != nil {
		t.Fatal("I2PStatus before SetI2PStatus = non-nil, want nil")
	}
	is := &fakeOverlayStatusProvider{available: true, running: true, status: "running", hostname: "abc.b32.i2p"}
	s.SetI2PStatus(is)
	if s.I2PStatus != is {
		t.Error("SetI2PStatus did not store the given provider")
	}
	if s.I2PStatus.GetHostname() != "abc.b32.i2p" {
		t.Errorf("I2PStatus.GetHostname() = %q, want %q", s.I2PStatus.GetHostname(), "abc.b32.i2p")
	}
}
