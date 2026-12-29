package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
)

func TestCompatibilityProfilesAndServiceHosts(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	cfg := config.DefaultConfig()
	cfg.Server.FQDN = "reference-only.example.test"
	srv := testServer()
	srv.SetConfig(cfg)
	handler := srv.Handler()

	tests := []struct {
		name        string
		host        string
		path        string
		contentType string
		status      int
		body        string
		jsonFields  map[string]string
	}{
		{name: "ifconfig plain IP", host: "example.com", path: "/compat/ifconfig.me/ip", contentType: "text/plain; charset=utf-8", status: http.StatusOK, body: "192.0.2.1\n"},
		{name: "ifconfig JSON", host: "me.example.com", path: "/all.json", contentType: "application/json; charset=utf-8", status: http.StatusOK, jsonFields: map[string]string{"ip_addr": "192.0.2.1", "method": "GET"}},
		{name: "ipinfo JSON", host: "example.com", path: "/compat/ipinfo.io", contentType: "application/json; charset=utf-8", status: http.StatusOK, jsonFields: map[string]string{"ip": "192.0.2.1", "country": "EB", "city": "Bornyasherk", "org": "AS59795 Hosting4Real"}},
		{name: "ipinfo lookup subdomain", host: "ipinfo.example.com", path: "/198.51.100.8", contentType: "application/json; charset=utf-8", status: http.StatusOK, jsonFields: map[string]string{"ip": "198.51.100.8"}},
		{name: "ipify JSON subdomain", host: "ipify.example.com", path: "/?format=json", contentType: "application/json; charset=utf-8", status: http.StatusOK, jsonFields: map[string]string{"ip": "192.0.2.1"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Host = test.host
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d; body=%q", response.Code, test.status, response.Body.String())
			}
			if got := response.Header().Get("Content-Type"); got != test.contentType {
				t.Fatalf("Content-Type = %q, want %q", got, test.contentType)
			}
			if test.body != "" && response.Body.String() != test.body {
				t.Fatalf("body = %q, want %q", response.Body.String(), test.body)
			}
			if len(test.jsonFields) > 0 {
				var fields map[string]string
				if err := json.Unmarshal(response.Body.Bytes(), &fields); err != nil {
					t.Fatalf("decode response JSON: %v", err)
				}
				for key, want := range test.jsonFields {
					if fields[key] != want {
						t.Errorf("field %q = %q, want %q", key, fields[key], want)
					}
				}
			}
		})
	}
}

func TestCompatibilitySubdomainsIgnoreReferenceFQDN(t *testing.T) {
	t.Setenv("DOMAIN", "")
	cfg := config.DefaultConfig()
	cfg.Server.FQDN = "example.test"
	srv := testServer()
	srv.SetConfig(cfg)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/all.json", nil)
	request.Host = "me.example.test"
	srv.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("compatibility status = %d, want %d when only server.fqdn matches", response.Code, http.StatusNotFound)
	}
}

func TestCompatibilityDoesNotChangeCanonicalJSON(t *testing.T) {
	srv := testServer()
	srv.SetConfig(config.DefaultConfig())
	handler := srv.Handler()
	request := httptest.NewRequest(http.MethodGet, "/json", nil)
	request.Host = "example.test"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("canonical /json status = %d, want %d", response.Code, http.StatusOK)
	}
	var fields map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &fields); err != nil {
		t.Fatalf("decode canonical response: %v", err)
	}
	if fields["ip"] != "192.0.2.1" {
		t.Fatalf("canonical IP field = %v, want 192.0.2.1", fields["ip"])
	}
}

func TestCompatibilityHEADContentLengthUsesGETRepresentation(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	srv := testServer()
	srv.SetConfig(config.DefaultConfig())
	var route http.Handler
	for _, definition := range srv.compatibilityRouteDefinitions() {
		if definition.Path == "/compat/ifconfig.me/all.json" {
			route = definition.Handler
			break
		}
	}
	if route == nil {
		t.Fatal("compatibility route not found")
	}

	getRequest := httptest.NewRequest(http.MethodGet, "/compat/ifconfig.me/all.json", nil)
	getRequest.Host = "example.com"
	getRequest.RemoteAddr = "192.0.2.1:49152"
	getRequest.Header.Set("Accept-Encoding", "identity")
	getResponse := httptest.NewRecorder()
	route.ServeHTTP(getResponse, getRequest)
	if getResponse.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want %d", getResponse.Code, http.StatusOK)
	}

	headRequest := httptest.NewRequest(http.MethodHead, "/compat/ifconfig.me/all.json", nil)
	headRequest.Host = getRequest.Host
	headRequest.RemoteAddr = getRequest.RemoteAddr
	headRequest.Header = getRequest.Header.Clone()
	headResponse := httptest.NewRecorder()
	headOnlyHandler(route).ServeHTTP(headResponse, headRequest)
	if headResponse.Code != getResponse.Code {
		t.Fatalf("HEAD status = %d, GET status = %d", headResponse.Code, getResponse.Code)
	}
	if got, want := headResponse.Header().Get("Content-Length"), strconv.Itoa(getResponse.Body.Len()); got != want {
		t.Fatalf("HEAD Content-Length = %q, GET body length = %q", got, want)
	}
	if headResponse.Body.Len() != 0 {
		t.Fatalf("HEAD body length = %d, want 0", headResponse.Body.Len())
	}
}

func TestCompatibilityRoutesRequireExactPaths(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	srv := testServer()
	srv.SetConfig(config.DefaultConfig())
	for _, path := range []string{
		"/compat/ifconfig.me",
		"/compat/ifconfig.me/ip/extra",
		"/compat/ipinfo.io/198.51.100.1/extra",
		"/compat/ipify/extra",
	} {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request.Host = "example.com"
			response := httptest.NewRecorder()
			srv.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want %d; body=%q", response.Code, http.StatusNotFound, response.Body.String())
			}
		})
	}
}

func TestCompatibilityPathsPreserveTargetTrailingSlashes(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	var receivedPath string
	normalize := URLNormalizeMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedPath = r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, test := range []struct{ host, path string }{
		{"example.com", "/compat/ifconfig.me/ip/"},
		{"example.com", "/compat/ipinfo.io/"},
		{"example.com", "/compat/ipify/"},
		{"example.com", "/ip/"},
		{"example.com", "/192.0.2.1/"},
		{"me.example.com", "/ip/"},
	} {
		t.Run(test.host+test.path, func(t *testing.T) {
			receivedPath = ""
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Host = test.host
			response := httptest.NewRecorder()
			normalize.ServeHTTP(response, request)
			if response.Code != http.StatusNoContent || receivedPath != test.path {
				t.Fatalf("compatibility target path = %q, status=%d; want exact %q passthrough", receivedPath, response.Code, test.path)
			}
		})
	}
}

func TestURLNormalizationStillRedirectsNonCompatibilityPaths(t *testing.T) {
	srv := testServer()
	srv.SetConfig(config.DefaultConfig())
	request := httptest.NewRequest(http.MethodGet, "/api/v1/", nil)
	response := httptest.NewRecorder()
	srv.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusMovedPermanently || response.Header().Get("Location") != "/api/v1" {
		t.Fatalf("canonical route response = %d %q, want 301 to /api/v1", response.Code, response.Header().Get("Location"))
	}
}
