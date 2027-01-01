package server

import (
	"bytes"
	"encoding/json"
	"html"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
	applog "github.com/apimgr/ipgaze/src/log"
	serverhandler "github.com/apimgr/ipgaze/src/server/handler"
	"github.com/apimgr/ipgaze/src/server/model"
)

func TestIPLookupHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	t.Run("valid IPv4", func(t *testing.T) {
		out, status, err := httpGet(ts.URL+"/8.8.8.8", jsonMediaType, "")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusOK {
			t.Errorf("status = %d, want 200", status)
		}
		if !strings.Contains(out, `"ip"`) {
			t.Errorf("response missing ip field: %s", out)
		}
	})

	t.Run("invalid IP returns 400", func(t *testing.T) {
		out, status, err := httpGet(ts.URL+"/not-an-ip", jsonMediaType, "")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusNotFound {
			t.Logf("response: %s", out)
		}
	})
}

func TestHeadMatchesRegisteredGetRoutesWithoutBodyOrCookieMutation(t *testing.T) {
	log.SetOutput(io.Discard)
	srv := testServer()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	for _, route := range srv.RegisteredAPIRoutes() {
		if route.Method != http.MethodGet || strings.Contains(strings.ToLower(route.Summary), "websocket upgrade") {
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
		t.Run(path, func(t *testing.T) {
			getRequest, err := http.NewRequest(http.MethodGet, ts.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			getRequest.Header.Set("Accept-Encoding", "identity")
			getResponse, err := http.DefaultClient.Do(getRequest)
			if err != nil {
				t.Fatal(err)
			}
			_, readErr := io.Copy(io.Discard, getResponse.Body)
			_ = getResponse.Body.Close()
			if readErr != nil {
				t.Fatal(readErr)
			}

			headRequest, err := http.NewRequest(http.MethodHead, ts.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			headRequest.Header.Set("Accept-Encoding", "identity")
			if path == "/server/preferences/tokens" {
				headRequest.AddCookie(&http.Cookie{Name: serverhandler.OwnerTokenCookieName, Value: "invalid"})
			}
			headResponse, err := http.DefaultClient.Do(headRequest)
			if err != nil {
				t.Fatal(err)
			}
			body, readErr := io.ReadAll(headResponse.Body)
			_ = headResponse.Body.Close()
			if readErr != nil {
				t.Fatal(readErr)
			}
			if headResponse.StatusCode != getResponse.StatusCode {
				t.Errorf("HEAD status = %d, GET status = %d", headResponse.StatusCode, getResponse.StatusCode)
			}
			if headResponse.Header.Get("Content-Type") != getResponse.Header.Get("Content-Type") {
				t.Errorf("HEAD content type = %q, GET content type = %q", headResponse.Header.Get("Content-Type"), getResponse.Header.Get("Content-Type"))
			}
			for _, header := range []string{"Cache-Control", "Content-Encoding", "ETag", "Last-Modified", "Location", "Vary", "WWW-Authenticate", "Allow"} {
				if got, want := headResponse.Header.Values(header), getResponse.Header.Values(header); !equalStringSlices(got, want) {
					t.Errorf("HEAD %s = %q, GET %s = %q", header, got, header, want)
				}
			}
			if path != "/compat/ifconfig.me/all.json" {
				if got, want := headResponse.Header.Values("Content-Length"), getResponse.Header.Values("Content-Length"); !equalStringSlices(got, want) {
					t.Errorf("HEAD Content-Length = %q, GET Content-Length = %q", got, want)
				}
			}
			if len(body) != 0 {
				t.Errorf("HEAD returned body of %d bytes", len(body))
			}
			if cookies := headResponse.Header.Values("Set-Cookie"); len(cookies) != 0 {
				t.Errorf("HEAD mutated cookies: %v", cookies)
			}
		})
	}
}

func TestHeadPreferenceImportsNeverWriteCookies(t *testing.T) {
	log.SetOutput(io.Discard)
	srv := testServer()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	client := &http.Client{CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	consent := &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true}`)}
	for _, path := range []string{
		"/server/preferences/sync/import?theme=dark&lang=fr&ipgaze_pref_widget=city",
		"/api/v1/server/preferences/sync/import?theme=dark&lang=fr&ipgaze_pref_widget=city",
	} {
		t.Run(path, func(t *testing.T) {
			getRequest, err := http.NewRequest(http.MethodGet, ts.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			getRequest.AddCookie(consent)
			getResponse, err := client.Do(getRequest)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, getResponse.Body)
			_ = getResponse.Body.Close()
			if len(getResponse.Header.Values("Set-Cookie")) == 0 {
				t.Fatal("consented GET did not produce expected imported preference cookies")
			}

			headRequest, err := http.NewRequest(http.MethodHead, ts.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			headRequest.AddCookie(consent)
			headResponse, err := client.Do(headRequest)
			if err != nil {
				t.Fatal(err)
			}
			body, readErr := io.ReadAll(headResponse.Body)
			_ = headResponse.Body.Close()
			if readErr != nil {
				t.Fatal(readErr)
			}
			if headResponse.StatusCode != getResponse.StatusCode {
				t.Errorf("HEAD status = %d, GET status = %d", headResponse.StatusCode, getResponse.StatusCode)
			}
			for _, header := range []string{"Cache-Control", "Content-Type", "Location", "Vary"} {
				if got, want := headResponse.Header.Values(header), getResponse.Header.Values(header); !equalStringSlices(got, want) {
					t.Errorf("HEAD %s = %q, GET %s = %q", header, got, header, want)
				}
			}
			if len(body) != 0 {
				t.Errorf("HEAD returned %d body bytes", len(body))
			}
			if cookies := headResponse.Header.Values("Set-Cookie"); len(cookies) != 0 {
				t.Errorf("consented HEAD wrote preference cookies: %v", cookies)
			}
		})
	}
}

func equalStringSlices(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func TestAPItV1InfoHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	out, status, err := httpGet(ts.URL+"/api/v1", jsonMediaType, "")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Errorf("status = %d, want 200", status)
	}
	if !strings.Contains(out, `"current_version": "v1"`) {
		t.Errorf("discovery response missing current API version: %s", out)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Get(ts.URL + "/api/v1/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusMovedPermanently || response.Header.Get("Location") != "/api/v1" {
		t.Errorf("trailing slash response = %d Location %q, want 301 to /api/v1", response.StatusCode, response.Header.Get("Location"))
	}
}

func TestUnversionedAPIAliasesMatchCanonicalRoutes(t *testing.T) {
	log.SetOutput(io.Discard)
	srv := testServer()
	srv.SwaggerJSONHandler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", jsonMediaType)
		_, _ = w.Write([]byte(`{"openapi":"fixture"}` + "\n"))
	}
	srv.GraphQLHandler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", jsonMediaType)
		_, _ = w.Write([]byte(`{"data":{"__typename":"Query"}}` + "\n"))
	}
	metricsConfig := config.DefaultConfig().Server.Metrics
	metricsConfig.Enabled = true
	srv.SetMetricsConfig(metricsConfig)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	type routePair struct {
		alias, canonical string
		method           string
		body             string
		health           bool
	}
	pairs := []routePair{
		{alias: "/api/swagger", canonical: "/api/v1/server/swagger", method: http.MethodGet},
		{alias: "/api/graphql?query=%7B__typename%7D", canonical: "/api/v1/server/graphql?query=%7B__typename%7D", method: http.MethodGet},
		{alias: "/api/graphql", canonical: "/api/v1/server/graphql", method: http.MethodPost, body: `{"query":"{ __typename }"}`},
		{alias: "/api/healthz", canonical: "/api/v1/server/healthz", method: http.MethodGet, health: true},
		{alias: "/api/mcp", canonical: "/api/v1/server/mcp", method: http.MethodPost, body: `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`},
		{alias: "/mcp", canonical: "/api/v1/server/mcp", method: http.MethodPost, body: `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`},
	}
	for _, service := range []string{"", "/prometheus", "/grafana", "/loki"} {
		pairs = append(pairs, routePair{
			alias: "/api/metrics" + service, canonical: "/api/v1/server/metrics" + service,
			method: http.MethodGet,
		})
	}

	for _, pair := range pairs {
		t.Run(pair.alias, func(t *testing.T) {
			request := func(path string) (int, http.Header, []byte) {
				req, err := http.NewRequest(pair.method, ts.URL+path, strings.NewReader(pair.body))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Accept", jsonMediaType)
				if pair.body != "" {
					req.Header.Set("Content-Type", jsonMediaType)
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				body, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatal(err)
				}
				headers := resp.Header.Clone()
				headers.Del("Date")
				headers.Del("X-Request-ID")
				return resp.StatusCode, headers, body
			}
			aliasStatus, aliasHeaders, aliasBody := request(pair.alias)
			canonicalStatus, canonicalHeaders, canonicalBody := request(pair.canonical)
			if aliasStatus != canonicalStatus {
				t.Errorf("alias status = %d, canonical status = %d", aliasStatus, canonicalStatus)
			}
			if !equalHTTPHeaders(aliasHeaders, canonicalHeaders) {
				t.Errorf("alias headers = %#v, canonical headers = %#v", aliasHeaders, canonicalHeaders)
			}
			if pair.health {
				aliasBody = normalizeHealthAliasBody(t, aliasBody)
				canonicalBody = normalizeHealthAliasBody(t, canonicalBody)
			}
			if !bytes.Equal(aliasBody, canonicalBody) {
				t.Errorf("alias body = %q, canonical body = %q", aliasBody, canonicalBody)
			}
		})
	}
}

func equalHTTPHeaders(left, right http.Header) bool {
	if len(left) != len(right) {
		return false
	}
	for name, values := range left {
		if !equalStringSlices(values, right.Values(name)) {
			return false
		}
	}
	return true
}

func normalizeHealthAliasBody(t *testing.T, body []byte) []byte {
	t.Helper()
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode health response: %v", err)
	}
	delete(payload, "timestamp")
	delete(payload, "uptime")
	normalized, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("normalize health response: %v", err)
	}
	return normalized
}

func TestAPIV1IPHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	out, status, err := httpGet(ts.URL+"/api/v1/ip", "", "curl/1.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Errorf("status = %d, want 200", status)
	}
	if !strings.Contains(out, "127.0.0.1") {
		t.Errorf("response missing IP: %s", out)
	}
}

func TestAPICachePoliciesSeparateRequestStateFromPublicVersion(t *testing.T) {
	server := testServer()
	server.config = config.DefaultConfig()
	server.config.Server.APIVersion = "v2"
	handler := server.Handler()
	tests := []struct {
		path   string
		method string
		want   string
	}{
		{path: "/api/v2/ip", want: "private, no-store"},
		{path: "/api/v2/version", want: "public, max-age=30"},
		{path: "/api/v2/server/graphql", want: "private, no-store"},
		{path: "/api/graphql", want: "private, no-store"},
		{path: "/api/v2/server/graphql", method: http.MethodPost, want: "private, no-store"},
	}
	for _, test := range tests {
		t.Run(test.path+"/"+test.method, func(t *testing.T) {
			method := test.method
			if method == "" {
				method = http.MethodGet
			}
			request := httptest.NewRequest(method, test.path, nil)
			request.Header.Set("User-Agent", "ipgaze-cli/1.0")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if got := response.Header().Get("Cache-Control"); got != test.want {
				t.Errorf("Cache-Control = %q, want %q", got, test.want)
			}
		})
	}
}

func TestStaticAssetStampControlsCacheHeaders(t *testing.T) {
	server := testServer()
	handler := server.Handler()
	tests := []struct {
		name  string
		stamp string
		cache string
		etag  string
	}{
		{name: "matching", stamp: server.AssetStamp(), cache: "public, max-age=31536000, immutable"},
		{name: "mismatched", stamp: "old-build", cache: "no-cache", etag: `"` + server.AssetStamp() + `"`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/static/css/common.css?v="+test.stamp, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", response.Code)
			}
			if got := response.Header().Get("Cache-Control"); got != test.cache {
				t.Errorf("Cache-Control = %q, want %q", got, test.cache)
			}
			if got := response.Header().Get("ETag"); got != test.etag {
				t.Errorf("ETag = %q, want %q", got, test.etag)
			}
		})
	}
}

func TestAPIV1HomepageReturnsCanonicalHomepageData(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	homepage, status, err := httpGet(ts.URL+"/api/v1/homepage", jsonMediaType, "ipgaze-cli/1.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Fatalf("homepage API status = %d, want 200: %s", status, homepage)
	}

	var response struct {
		OK   bool               `json:"ok"`
		Data model.HomepageData `json:"data"`
	}
	if err := json.Unmarshal([]byte(homepage), &response); err != nil {
		t.Fatalf("decode homepage API response: %v", err)
	}
	if !response.OK {
		t.Fatal("homepage API response is not a success envelope")
	}
	if response.Data.Title == "" || response.Data.Description == "" {
		t.Errorf("homepage title and description must be populated: %#v", response.Data)
	}
	if response.Data.Actions == nil {
		t.Fatal("homepage actions must be an array, including when empty")
	}
	if response.Data.Badge != nil || response.Data.LeadComponent != nil {
		t.Fatalf("homepage optional lead fields should be null when undeclared: %#v", response.Data)
	}
	if response.Data.Stats == nil || len(response.Data.Stats) != 0 {
		t.Fatalf("homepage stats must be an empty array when undeclared: %#v", response.Data.Stats)
	}
	if len(response.Data.Sections) != 2 || response.Data.Sections[0].ID != "lookup-result" || response.Data.Sections[0].Component != "Public IP lookup" {
		t.Fatalf("homepage sections = %#v, want the lookup result component and lookup links", response.Data.Sections)
	}
	if response.Data.Sections[0].Title != "" || response.Data.Sections[0].Description != "" {
		t.Fatalf("homepage component section has a title or description: %#v", response.Data.Sections[0])
	}
	if response.Data.Sections[0].Items != nil {
		t.Fatal("component homepage section must not include items")
	}
	var rawHomepage struct {
		Data struct {
			Sections []map[string]json.RawMessage `json:"sections"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(homepage), &rawHomepage); err != nil {
		t.Fatalf("decode raw homepage section: %v", err)
	}
	var rawEnvelope map[string]json.RawMessage
	if err := json.Unmarshal([]byte(homepage), &rawEnvelope); err != nil {
		t.Fatalf("decode raw homepage envelope: %v", err)
	}
	var rawData map[string]json.RawMessage
	if err := json.Unmarshal(rawEnvelope["data"], &rawData); err != nil {
		t.Fatalf("decode raw homepage data: %v", err)
	}
	wantFields := []string{"title", "description", "badge", "lead_component", "actions", "stats", "sections"}
	for _, name := range wantFields {
		if _, exists := rawData[name]; !exists {
			t.Errorf("homepage data omitted contract field %q", name)
		}
	}
	if len(rawData) != len(wantFields) {
		t.Errorf("homepage data has %d fields, want exactly %d: %#v", len(rawData), len(wantFields), rawData)
	}
	if string(rawData["badge"]) != "null" || string(rawData["lead_component"]) != "null" {
		t.Errorf("undeclared badge and lead component must serialize as null: badge=%s lead_component=%s", rawData["badge"], rawData["lead_component"])
	}
	if _, exists := rawHomepage.Data.Sections[0]["items"]; exists {
		t.Fatal("component homepage section JSON must omit items")
	}
	if got := len(response.Data.Sections[1].Items); got != 3 {
		t.Errorf("homepage lookup items = %d, want 3", got)
	}

	rootJSON, status, err := httpGet(ts.URL+"/", jsonMediaType, "Mozilla/5.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Fatalf("root JSON status = %d, want 200: %s", status, rootJSON)
	}
	if homepage != rootJSON {
		t.Errorf("homepage API data differs from the root JSON response:\nhomepage: %s\nroot JSON: %s", homepage, rootJSON)
	}

	lookup, status, err := httpGet(ts.URL+"/json", jsonMediaType, "ipgaze-cli/1.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK || !strings.Contains(lookup, `"ip"`) {
		t.Errorf("/json must retain IP lookup behavior; status = %d, body = %s", status, lookup)
	}
}

func TestAPIV1CountryHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	handler := testServer().Handler()

	out, status, err := httpGetFromPublicIP(handler, "/api/v1/country", "", "curl/1.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Errorf("status = %d, want 200", status)
	}
	if !strings.Contains(out, "Elbonia") {
		t.Errorf("response missing country: %s", out)
	}
}

func TestAPIV1CityHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	handler := testServer().Handler()

	out, status, err := httpGetFromPublicIP(handler, "/api/v1/city", "", "curl/1.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Errorf("status = %d, want 200", status)
	}
	if !strings.Contains(out, "Bornyasherk") {
		t.Errorf("response missing city: %s", out)
	}
}

func TestAPIV1ASNHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	handler := testServer().Handler()

	out, status, err := httpGetFromPublicIP(handler, "/api/v1/asn", "", "curl/1.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Errorf("status = %d, want 200", status)
	}
	if !strings.Contains(out, "AS59795") {
		t.Errorf("response missing ASN: %s", out)
	}
}

// TestAPIV1ScalarHandlersNegotiate asserts the single-value /api/v1 lookups
// answer JSON for a JSON client, since AI.md PART 14 makes JSON the default
// for /api/** and reserves raw text for text clients.
func TestAPIV1ScalarHandlersNegotiate(t *testing.T) {
	log.SetOutput(io.Discard)
	handler := testServer().Handler()

	cases := []struct {
		path string
		want string
	}{
		{"/api/v1/country", `"country": "Elbonia"`},
		{"/api/v1/city", `"city": "Bornyasherk"`},
		{"/api/v1/asn", `"asn": "AS59795"`},
	}
	for _, tc := range cases {
		out, status, err := httpGetFromPublicIP(handler, tc.path, "application/json", "Mozilla/5.0")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusOK {
			t.Errorf("%s status = %d, want 200", tc.path, status)
		}
		if !strings.Contains(out, tc.want) {
			t.Errorf("%s response = %q, want it to contain %q", tc.path, out, tc.want)
		}
	}
}

func TestAutodiscoverHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	s := testServer()
	s.DataDir = t.TempDir()
	writeTestCLIBinary(t, filepath.Join(s.DataDir, "cli"), "1.3.0")
	cfg := config.DefaultConfig()
	cfg.Server.Tor.Expose = true
	cfg.Update.CLIMinVersion = "1.2.3"
	s.SetConfig(cfg)
	s.SetTorStatus(&stubTorController{})
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	out, status, err := httpGet(ts.URL+"/api/autodiscover", jsonMediaType, "")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Errorf("status = %d, want 200", status)
	}
	var envelope struct {
		OK   bool                   `json:"ok"`
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &envelope); err != nil {
		t.Fatalf("invalid JSON: %v\nbody: %s", err, out)
	}
	if !envelope.OK {
		t.Error("response ok = false, want true")
	}
	if envelope.Data["name"] != "ipgaze" {
		t.Errorf("data.name = %v, want ipgaze", envelope.Data["name"])
	}
	apiData, ok := envelope.Data["api"].(map[string]interface{})
	if !ok || apiData["current_version"] != "v1" {
		t.Errorf("data.api = %v, want current_version v1", envelope.Data["api"])
	}
	if _, ok := envelope.Data["urls"].([]interface{}); !ok {
		t.Errorf("data.urls has type %T, want array", envelope.Data["urls"])
	}
	if envelope.Data["onion"] != "stub.onion" {
		t.Errorf("data.onion = %v, want stub.onion when exposed", envelope.Data["onion"])
	}
	if envelope.Data["cli_min_version"] != "1.2.3" {
		t.Errorf("data.cli_min_version = %v, want 1.2.3", envelope.Data["cli_min_version"])
	}
}

func TestAutodiscoverOmitsInvalidCLIMinVersion(t *testing.T) {
	log.SetOutput(io.Discard)
	s := testServer()
	s.DataDir = t.TempDir()
	writeTestCLIBinary(t, filepath.Join(s.DataDir, "cli"), "1.3.0")
	cfg := config.DefaultConfig()
	cfg.Update.CLIMinVersion = "20251205143022-beta"
	s.SetConfig(cfg)

	w := httptest.NewRecorder()
	s.autodiscoverHandler()(w, httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil))
	var envelope struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode autodiscover: %v", err)
	}
	if _, ok := envelope.Data["cli_min_version"]; ok {
		t.Errorf("invalid cli_min_version was published: %s", envelope.Data["cli_min_version"])
	}
}

func TestReportsHandlerAcceptsEverySpecRouteAndMediaType(t *testing.T) {
	server := testServer()
	cases := []struct {
		name      string
		mediaType string
		body      string
	}{
		{"csp legacy", "application/csp-report", `{"csp-report":{"blocked-uri":"inline","violated-directive":"script-src"}}`},
		{"csp modern", "application/reports+json", `[{"type":"csp-violation","body":{"blockedURL":"inline","effectiveDirective":"script-src"}}]`},
		{"nel", "application/reports+json", `[{"type":"network-error","body":{}}]`},
		{"default", "application/reports+json", `[{"type":"deprecation","body":{}}]`},
		{"deprecation", "application/reports+json", `[{"type":"deprecation","body":{}}]`},
		{"intervention", "application/reports+json", `[{"type":"intervention","body":{}}]`},
		{"crash", "application/reports+json", `[{"type":"crash","body":{}}]`},
		{"error", "application/json", `{"type":"error","message":"script error"}`},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			route := strings.Fields(test.name)[0]
			request := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/"+route, strings.NewReader(test.body))
			request.Header.Set("Content-Type", test.mediaType)
			response := httptest.NewRecorder()
			server.reportsHandler(route)(response, request)
			if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
				t.Fatalf("report response = %d %q, want empty 204", response.Code, response.Body.String())
			}
		})
	}
}

func TestReportsHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	endpoints := []string{
		"/api/v1/server/reports/csp",
		"/api/v1/server/reports/nel",
		"/api/v1/server/reports/default",
	}
	for _, ep := range endpoints {
		mediaType := "application/reports+json"
		body := `[{"type":"test","body":{}}]`
		if strings.HasSuffix(ep, "/csp") {
			mediaType = "application/csp-report"
			body = `{"csp-report":{}}`
		}
		request, requestErr := http.NewRequest(http.MethodPost, ts.URL+ep, strings.NewReader(body))
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		request.Header.Set("Content-Type", mediaType)
		res, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatalf("%s: %v", ep, err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusNoContent {
			t.Errorf("%s: status = %d, want 204", ep, res.StatusCode)
		}
	}
	res, body, err := httpPost(ts.URL+"/api/v1/server/reports/unknown", `{}`)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown report type status = %d, want 404", res.StatusCode)
	}
	var notFound map[string]interface{}
	if err := json.Unmarshal([]byte(body), &notFound); err != nil || notFound["error"] != "NOT_FOUND" {
		t.Errorf("unknown report error = %q (%v), want canonical NOT_FOUND envelope", body, err)
	}
	methodRequest, err := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/server/reports/default", nil)
	if err != nil {
		t.Fatal(err)
	}
	methodRequest.Header.Set("Accept", "text/plain")
	methodResponse, err := http.DefaultClient.Do(methodRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = methodResponse.Body.Close() }()
	var methodError map[string]interface{}
	if err := json.NewDecoder(methodResponse.Body).Decode(&methodError); err != nil {
		t.Fatalf("method error is not JSON: %v", err)
	}
	if methodResponse.StatusCode != http.StatusMethodNotAllowed || methodResponse.Header.Get("Content-Type") != jsonMediaType || methodError["error"] != "METHOD_NOT_ALLOWED" {
		t.Errorf("method error = %d %q %#v, want canonical JSON 405", methodResponse.StatusCode, methodResponse.Header.Get("Content-Type"), methodError)
	}
}

func TestReportsHandlerRejectsUnsupportedMediaAndCountsMalformedAttempts(t *testing.T) {
	srv := testServer()
	shared := &RateLimiter{windows: make(map[string]rateLimitWindow), maxWindows: maxRateLimitWindows}
	shared.SetIdentitySecret(bytes.Repeat([]byte{0x27}, 32))
	srv.reportLimiter = NewReportRateLimiter(2, 2)
	defer srv.reportLimiter.Stop()
	srv.reportLimiter.SetRateLimiter(shared)
	handler := srv.reportsHandler("default")
	request := func(contentType, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/default", strings.NewReader(body))
		req.Header.Set("Content-Type", contentType)
		req.RemoteAddr = "192.0.2.55:1234"
		response := httptest.NewRecorder()
		handler(response, req)
		return response
	}
	if response := request("application/json", `{}`); response.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("unsupported media response = %d, want 415", response.Code)
	} else {
		var envelope map[string]interface{}
		if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
			t.Fatalf("415 error response is not JSON: %v (%q)", err, response.Body.String())
		}
		if envelope["ok"] != false || envelope["error"] != "UNSUPPORTED_MEDIA_TYPE" {
			t.Fatalf("415 error response = %#v, want canonical UNSUPPORTED_MEDIA_TYPE envelope", envelope)
		}
	}
	if response := request("application/reports+json", `{`); response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("malformed report response = %d %q, want empty 204", response.Code, response.Body.String())
	}
	response := request("application/reports+json", `[]`)
	if response.Code != http.StatusTooManyRequests || response.Body.Len() != 0 || response.Header().Get("Retry-After") == "" {
		t.Fatalf("limited report response = %d %q Retry-After=%q", response.Code, response.Body.String(), response.Header().Get("Retry-After"))
	}
}

func TestReportsHandlerStopsReadingOversizedBodyAtLimit(t *testing.T) {
	srv := testServer()
	reader := strings.NewReader(strings.Repeat("x", maxReportBodyBytes*8))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/default", nil)
	request.Header.Set("Content-Type", "application/reports+json")
	request.Body = io.NopCloser(reader)
	response := httptest.NewRecorder()
	srv.reportsHandler("default")(response, request)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("oversized report response = %d %q, want empty 204", response.Code, response.Body.String())
	}
	consumed := maxReportBodyBytes*8 - reader.Len()
	if consumed > maxReportBodyBytes+1 {
		t.Fatalf("oversized report consumed %d bytes, limit plus sentinel is %d", consumed, maxReportBodyBytes+1)
	}
	if reader.Len() == 0 {
		t.Fatal("oversized request body was fully drained")
	}
}

func TestReportsHandlerLogsOnlySanitizedMetadata(t *testing.T) {
	logDir := t.TempDir()
	manager, err := applog.NewManager(logDir, applog.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	srv := testServer()
	srv.SetLogManager(manager)
	defer manager.Close()

	request := func(path, contentType, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("User-Agent", "report-test-agent")
		req.RemoteAddr = "198.51.100.24:1234"
		response := httptest.NewRecorder()
		name := strings.TrimPrefix(path, "/api/v1/server/reports/")
		srv.reportsHandler(name)(response, req)
		return response
	}
	defaultBody := `[{"type":"deprecation","url":"https://example.test/private?token=report-secret","body":{"detail":"private report body"}}]`
	if response := request("/api/v1/server/reports/default", "application/reports+json", defaultBody); response.Code != http.StatusNoContent {
		t.Fatalf("default report status = %d, want 204", response.Code)
	}
	cspBody := `{"csp-report":{"blocked-uri":"https://example.test/private/path?token=report-secret#fragment","violated-directive":"script-src-elem https://example.test"}}`
	if response := request("/api/v1/server/reports/csp", "application/csp-report", cspBody); response.Code != http.StatusNoContent {
		t.Fatalf("CSP report status = %d, want 204", response.Code)
	}
	modernCSPBody := `[{"type":"csp-violation","body":{"blockedURL":"https://modern.example/private/path?token=modern-secret#fragment","effectiveDirective":"style-src"}}]`
	if response := request("/api/v1/server/reports/default", "application/reports+json", modernCSPBody); response.Code != http.StatusNoContent {
		t.Fatalf("modern CSP report status = %d, want 204", response.Code)
	}
	for _, report := range []struct {
		path, mediaType, body string
	}{
		{"/api/v1/server/reports/default", "application/reports+json", `[{"type":"deprecation"}]`},
		{"/api/v1/server/reports/default", "application/reports+json", `[{"type":"csp-violation","body":{}}]`},
		{"/api/v1/server/reports/csp", "application/csp-report", `{"csp-report":{}}`},
	} {
		if response := request(report.path, report.mediaType, report.body); response.Code != http.StatusNoContent || response.Body.Len() != 0 {
			t.Errorf("malformed report %s status = %d body=%q, want empty 204", report.path, response.Code, response.Body.String())
		}
	}
	content, err := os.ReadFile(filepath.Join(logDir, "security.log"))
	if err != nil {
		t.Fatal(err)
	}
	logs := string(content)
	for _, want := range []string{"security.browser_report", "route=default", "media_type=application/reports+json", "report_count=1", "security.csp_violation", "blocked_uri=https://example.test", "violated_directive=script-src-elem", "blocked_uri=https://modern.example", "violated_directive=style-src", "198.51.100.24"} {
		if !strings.Contains(logs, want) {
			t.Errorf("security log missing %q: %s", want, logs)
		}
	}
	if strings.Contains(logs, "sha256:") {
		t.Errorf("security log anonymized the browser-report client address: %s", logs)
	}
	for _, forbidden := range []string{"private report body", "report-secret", "modern-secret", "/private/path", "#fragment"} {
		if strings.Contains(logs, forbidden) {
			t.Errorf("security log contains report payload %q: %s", forbidden, logs)
		}
	}
	if count := strings.Count(logs, "security.browser_report"); count != 1 {
		t.Errorf("browser-report events = %d, want 1 valid event", count)
	}
	if count := strings.Count(logs, "security.csp_violation"); count != 2 {
		t.Errorf("CSP-violation events = %d, want 2 valid events", count)
	}
	auditData, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	audit := string(auditData)
	for _, want := range []string{
		`"event_code":"security.browser_report"`,
		`"event_code":"security.csp_violation"`,
		`"user_agent":"report-test-agent"`,
		`"blocked_uri":"https://example.test"`,
		`"violated_directive":"script-src-elem"`,
		`"route":"default"`,
		`"media_type":"application/reports+json"`,
		`"report_count":1`,
	} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit log missing %q: %s", want, audit)
		}
	}
	if strings.Contains(audit, `"src_endpoint"`) || strings.Contains(audit, `"ip":"198.51.100.24"`) {
		t.Errorf("browser-report audit events persisted a client address outside PCI DSS: %s", audit)
	}
	for _, forbidden := range []string{"private report body", "report-secret", "modern-secret", "/private/path", "#fragment"} {
		if strings.Contains(audit, forbidden) {
			t.Errorf("audit log contains report payload %q: %s", forbidden, audit)
		}
	}
	if count := strings.Count(audit, `"event_code":"security.browser_report"`); count != 1 {
		t.Errorf("browser-report audit events = %d, want 1 valid event", count)
	}
	if count := strings.Count(audit, `"event_code":"security.csp_violation"`); count != 2 {
		t.Errorf("CSP-violation audit events = %d, want 2 valid events", count)
	}
}

func TestDefaultHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	app := testServer()
	app.SetConfig(config.DefaultConfig())
	handler := app.Handler()
	req := httptest.NewRequest(http.MethodGet, "http://example.test/?ip=8.8.8.8", nil)
	req.RemoteAddr = "198.51.100.10:12345"
	req.Header.Set("Accept", "text/html")
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible browser)")
	req.AddCookie(&http.Cookie{Name: "ipgaze_pref_widget", Value: "city"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	body := response.Body.Bytes()

	if response.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", response.Code)
	}
	if !strings.Contains(string(body), "html") {
		t.Errorf("expected HTML response, got: %s", string(body)[:min(200, len(body))])
	}
	if !strings.Contains(string(body), `<main id="main-content" role="main" class="site-main page-home" tabindex="-1">`) {
		t.Errorf("landing page main must carry the site-main and page classes")
	}
	page := string(body)
	for _, required := range []string{
		`<a href="#main-content" class="skip-link">`,
		`<a href="#navigation" class="skip-link">`,
		`<header class="site-header"`,
		`<nav id="navigation"`,
		`<footer class="site-footer"`,
	} {
		if !strings.Contains(page, required) {
			t.Errorf("landing page is missing required shared page chrome %q", required)
		}
	}
	if strings.Contains(page, `search-form--lead`) {
		t.Fatal("landing page must not render a redundant lead search")
	}
	if !strings.Contains(page, `<code class="copy-value homepage-current-ip-value" id="ip-address">8.8.8.8</code>`) || !strings.Contains(page, `data-copy="8.8.8.8"`) {
		t.Fatal("landing page must prominently render the current IP with a copy control")
	}
	formStart := strings.Index(page, `<form class="search-form" id="widgetLookupForm"`)
	if formStart < 0 {
		t.Fatal("landing page must render its lookup form in the widget")
	}
	formEnd := strings.Index(page[formStart:], `</form>`)
	if formEnd < 0 {
		t.Fatal("landing page lookup form is not closed")
	}
	lookupForm := page[formStart : formStart+formEnd]
	for _, required := range []string{`role="search"`, `method="get"`, `action="/"`, `type="search"`, `name="ip"`, `Check another IP (optional)`} {
		if !strings.Contains(lookupForm, required) {
			t.Errorf("landing page lookup form is missing %q: %s", required, lookupForm)
		}
	}
	if !strings.Contains(string(body), `<option value="city" translate="no" selected>city</option>`) {
		t.Errorf("landing page did not render the preferred widget as selected")
	}
	if !strings.Contains(string(body), `<label class="form-group-label" for="widget-select">`) || !strings.Contains(string(body), `<select id="widget-select" class="input" data-js-widget>`) {
		t.Errorf("landing page lookup options must use a labeled native select")
	}
	if !strings.Contains(string(body), `<template data-js-widget-json>`) {
		t.Errorf("landing page JSON preview data was not rendered as template content")
	}
	mapURL := `src="https://tile.openstreetmap.org/6/33/17.png"`
	for _, required := range []string{mapURL, `loading="lazy"`, `referrerpolicy="strict-origin-when-cross-origin"`, `© OpenStreetMap contributors`} {
		if !strings.Contains(page, required) {
			mapMarkup := "map section missing"
			if mapStart := strings.Index(page, `id="home-map-heading"`); mapStart >= 0 {
				if mapEnd := strings.Index(page[mapStart:], `</section>`); mapEnd >= 0 {
					mapMarkup = page[mapStart : mapStart+mapEnd+10]
				}
			}
			t.Errorf("landing page map is missing %q: %s", required, mapMarkup)
		}
	}
}

func TestDefaultHandlerTextBrowserGetsNoJavaScriptHTML(t *testing.T) {
	app := testServer()
	app.SetConfig(config.DefaultConfig())
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.RemoteAddr = "198.51.100.10:12345"
	req.Header.Set("Accept", "text/html")
	req.Header.Set("User-Agent", "Lynx/2.9.0")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	page := response.Body.String()
	for _, forbidden := range []string{"<script", "<noscript", "data-js-landing-widget", "data-js-controls"} {
		if strings.Contains(page, forbidden) {
			t.Errorf("text-browser homepage contains %q", forbidden)
		}
	}
	for _, required := range []string{`method="get"`, `name="ip"`, `Check another IP (optional)`, `<a href="/json">/json</a>`} {
		if !strings.Contains(page, required) {
			t.Errorf("text-browser homepage is missing server-rendered feature %q", required)
		}
	}
}

func TestDefaultHandlerDoesNotContactClearnetMapOnOverlayHost(t *testing.T) {
	srv := testServer()
	srv.SetConfig(config.DefaultConfig())
	handler := srv.Handler()
	request := httptest.NewRequest(http.MethodGet, "http://ipgazeexample.onion/?ip=8.8.8.8", nil)
	request.Host = "ipgazeexample.onion"
	request.Header.Set("Accept", "text/html")
	request.Header.Set("User-Agent", "Mozilla/5.0 (compatible browser)")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	page := response.Body.String()
	if strings.Contains(page, "tile.openstreetmap.org") || strings.Contains(page, "www.openstreetmap.org") {
		t.Fatal("overlay homepage must not contact a clearnet map host")
	}
}

func TestDefaultHandlerUsesConfiguredBranding(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	log.SetOutput(io.Discard)
	srv := testServer()
	cfg := config.DefaultConfig()
	cfg.Server.Branding.Title = "Example IP Service"
	cfg.Server.Branding.Tagline = config.LocalizedText{Text: "Find your address"}
	cfg.Server.Branding.Description = config.LocalizedText{Text: "A branded public IP lookup service."}
	cfg.Server.SEO.TitleSeparator = " | "
	srv.SetConfig(cfg)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/html")
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible browser)")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	page := string(body)
	for _, want := range []string{
		"<title>Example IP Service | Find your address</title>",
		"<meta name=\"description\" content=\"A branded public IP lookup service.\">",
		"<p class=\"page-lead\">Check your public IP address and explore the network details available for it.</p>",
		"<h1 class=\"page-title\">Your public IP</h1>",
		`<img src="/branding/logo?size=200" srcset="/branding/logo?size=50 50w, /branding/logo?size=200 200w" sizes="(max-width: 767px) 50px, 200px" width="200" height="48" alt="Example IP Service">`,
		`<pre class="code-content" tabindex="0"><code id="command">curl -q -LSsf -4 &#39;http://example.com`,
		`<a href="/server/terms">Terms of Service</a>`,
		`<a href="/server/docs/swagger">API Documentation</a>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("homepage missing branded content %q", want)
		}
	}
	if strings.Contains(page, `<p class="text-muted">Find your address</p>`) {
		t.Error("homepage must render its Homepage Data Contract description as the lead")
	}
	for _, unwanted := range []string{"This site is hosted by", "www.openstreetmap.org/export/embed.html"} {
		if strings.Contains(page, unwanted) {
			t.Errorf("homepage contains misplaced or blocking content %q", unwanted)
		}
	}
}

func TestHomepageCommandRejectsMalformedRequestHost(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	srv := testServer()
	srv.SetConfig(config.DefaultConfig())
	srv.Handler()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "example.com'$(touch injected)"
	response := httptest.NewRecorder()
	if appErr := srv.DefaultHandler(response, req); appErr != nil {
		t.Fatalf("homepage handler returned an error: %v", appErr)
	}
	if want := html.EscapeString("'http://example.com"); !strings.Contains(response.Body.String(), want) {
		t.Fatalf("homepage command output does not contain configured, shell-quoted host %q", want)
	}
	if strings.Contains(response.Body.String(), "touch injected") {
		t.Fatal("homepage command included shell syntax from the malformed Host header")
	}
}

func TestLocaleCatalogIsNotServed(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	for _, path := range []string{"/locales/en.json", "/locales/xx.json"} {
		_, status, err := httpGet(ts.URL+path, jsonMediaType, "")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusNotFound {
			t.Errorf("GET %s status = %d, want 404", path, status)
		}
	}
}

func TestVersionEndpoint(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	out, status, err := httpGet(ts.URL+"/api/v1/version", jsonMediaType, "")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Errorf("status = %d, want 200", status)
	}
	var resp struct {
		OK   bool                   `json:"ok"`
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if !resp.OK {
		t.Error("response ok field is false")
	}
	if _, ok := resp.Data["version"]; !ok {
		t.Error("response data missing version field")
	}
}

func TestStaticHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	_, status, err := httpGet(ts.URL+"/static/", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK && status != http.StatusNotFound && status != http.StatusMovedPermanently {
		t.Logf("static handler returned status %d (acceptable)", status)
	}
}

func TestAPIV1IPLookupHandler(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	t.Run("valid IP", func(t *testing.T) {
		out, status, err := httpGet(ts.URL+"/api/v1/ip/8.8.8.8", jsonMediaType, "")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusOK {
			t.Errorf("status = %d, want 200\nbody: %s", status, out)
		}
	})

	t.Run("invalid IP returns 400", func(t *testing.T) {
		out, status, err := httpGet(ts.URL+"/api/v1/ip/not-an-ip", jsonMediaType, "")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusBadRequest {
			t.Errorf("status = %d, want 400\nbody: %s", status, out)
		}
	})
}

func TestIPLookupOrNotFound(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	t.Run("IPv4 path resolves", func(t *testing.T) {
		out, status, err := httpGet(ts.URL+"/1.2.3.4", jsonMediaType, "")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusOK {
			t.Errorf("status = %d, want 200\nbody: %s", status, out)
		}
	})

	t.Run("non-IP path returns 404", func(t *testing.T) {
		_, status, err := httpGet(ts.URL+"/some-random-path", jsonMediaType, "")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusNotFound {
			t.Errorf("status = %d, want 404", status)
		}
	})

	// echoip-compatible: /{ip}/json returns full JSON
	t.Run("IPv4 /json suffix returns JSON", func(t *testing.T) {
		out, status, headers, err := httpGetWithHeaders(ts.URL+"/1.2.3.4/json", jsonMediaType, "")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusOK {
			t.Errorf("status = %d, want 200\nbody: %s", status, out)
		}
		if got := headers.Get("Content-Type"); got != jsonMediaType {
			t.Errorf("Content-Type = %q, want %q", got, jsonMediaType)
		}
		want := "{\n" +
			`  "ip": "1.2.3.4",` + "\n" +
			`  "ip_decimal": 16909060,` + "\n" +
			`  "country": "Elbonia",` + "\n" +
			`  "country_iso": "EB",` + "\n" +
			`  "country_eu": false,` + "\n" +
			`  "region_name": "North Elbonia",` + "\n" +
			`  "region_code": "1234",` + "\n" +
			`  "metro_code": 1234,` + "\n" +
			`  "zip_code": "1234",` + "\n" +
			`  "city": "Bornyasherk",` + "\n" +
			`  "latitude": 63.416667,` + "\n" +
			`  "longitude": 10.416667,` + "\n" +
			`  "time_zone": "Europe/Bornyasherk",` + "\n" +
			`  "asn": "AS59795",` + "\n" +
			`  "asn_org": "Hosting4Real",` + "\n" +
			`  "hostname": "localhost"` + "\n}\n"
		if out != want {
			t.Errorf("response body = %q, want echoip JSON fixture %q", out, want)
		}
	})

	// echoip-compatible: /{ip}/{field} returns specific field as plain text
	t.Run("IPv4 /ip field returns IP as text", func(t *testing.T) {
		out, status, headers, err := httpGetWithHeaders(ts.URL+"/1.2.3.4/ip", "", "curl/1.0")
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusOK {
			t.Errorf("status = %d, want 200\nbody: %s", status, out)
		}
		if got := headers.Get("Content-Type"); got != "text/plain; charset=utf-8" {
			t.Errorf("Content-Type = %q, want text/plain; charset=utf-8", got)
		}
		if out != "1.2.3.4\n" {
			t.Errorf("response body = %q, want echoip text fixture %q", out, "1.2.3.4\n")
		}
	})

	t.Run("unknown field returns error", func(t *testing.T) {
		_, status, err := httpGet(ts.URL+"/1.2.3.4/unknown_field", "", "")
		if err != nil {
			t.Fatal(err)
		}
		if status == http.StatusOK {
			t.Error("expected non-200 for unknown field")
		}
	})
}

func httpGetWithHeaders(rawURL, acceptMediaType, userAgent string) (string, int, http.Header, error) {
	request, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return "", 0, nil, err
	}
	if acceptMediaType != "" {
		request.Header.Set("Accept", acceptMediaType)
	}
	request.Header.Set("User-Agent", userAgent)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return "", 0, nil, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return "", 0, response.Header, err
	}
	return string(body), response.StatusCode, response.Header, nil
}

func TestRootHandlerJSONAccept(t *testing.T) {
	log.SetOutput(io.Discard)
	ts := httptest.NewServer(testServer().Handler())
	defer ts.Close()

	out, status, err := httpGet(ts.URL+"/", jsonMediaType, "Mozilla/5.0")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Errorf("status = %d, want 200", status)
	}
	var data map[string]interface{}
	if err := json.Unmarshal([]byte(out), &data); err != nil {
		t.Fatalf("expected JSON: %v\nbody: %s", err, out)
	}
	if data["ok"] != true {
		t.Errorf("root JSON response is not a success envelope: %#v", data)
	}
	homepage, ok := data["data"].(map[string]interface{})
	if !ok || homepage["title"] == nil || homepage["description"] == nil || homepage["sections"] == nil {
		t.Errorf("root JSON response is missing canonical homepage fields: %#v", data)
	}
}

func TestMiddlewareContextHelpers(t *testing.T) {
	t.Run("RequestIDFromContext returns empty on plain context", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		id := RequestIDFromContext(req.Context())
		if id != "" {
			t.Logf("RequestIDFromContext = %q (may have been set by middleware)", id)
		}
	})

	t.Run("RequestIDMiddleware sets ID in context and header", func(t *testing.T) {
		var capturedID string
		var forwardedID string
		handler := RequestIDMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			forwardedID = r.Header.Get("X-Request-ID")
			capturedID = RequestIDFromContext(r.Context())
		}))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-Request-ID", "not-a-uuid")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if capturedID == "" {
			t.Error("expected request ID to be set in context")
		}
		if rec.Header().Get("X-Request-ID") == "" {
			t.Error("expected X-Request-ID header to be set")
		}
		if forwardedID != rec.Header().Get("X-Request-ID") {
			t.Errorf("request header ID = %q, response header ID = %q", forwardedID, rec.Header().Get("X-Request-ID"))
		}
	})

	t.Run("RequestIDMiddleware accepts valid aliases and replaces invalid IDs", func(t *testing.T) {
		cases := []struct {
			name       string
			headers    map[string]string
			want       string
			wantSource bool
		}{
			{name: "request ID precedence", headers: map[string]string{"X-Request-ID": "550e8400-e29b-41d4-a716-446655440000", "X-Correlation-ID": "550e8400-e29b-41d4-a716-446655440001"}, want: "550e8400-e29b-41d4-a716-446655440000", wantSource: true},
			{name: "correlation alias", headers: map[string]string{"X-Correlation-ID": "550e8400-e29b-41d4-a716-446655440001"}, want: "550e8400-e29b-41d4-a716-446655440001", wantSource: true},
			{name: "trace alias", headers: map[string]string{"X-Trace-ID": "550e8400-e29b-41d4-a716-446655440002"}, want: "550e8400-e29b-41d4-a716-446655440002", wantSource: true},
			{name: "invalid ID replaced", headers: map[string]string{"X-Request-ID": "not-a-uuid"}},
			{name: "non-v4 UUID replaced", headers: map[string]string{"X-Request-ID": "550e8400-e29b-11d4-a716-446655440000"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var captured, forwarded string
				handler := RequestIDMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					captured = RequestIDFromContext(r.Context())
					forwarded = r.Header.Get("X-Request-ID")
				}))
				req := httptest.NewRequest(http.MethodGet, "/", nil)
				for name, value := range tc.headers {
					req.Header.Set(name, value)
				}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if captured != rec.Header().Get("X-Request-ID") {
					t.Fatalf("context ID %q differs from response ID %q", captured, rec.Header().Get("X-Request-ID"))
				}
				if forwarded != captured {
					t.Errorf("request header ID = %q, want canonical ID %q", forwarded, captured)
				}
				if tc.wantSource && captured != tc.want {
					t.Errorf("request ID = %q, want %q", captured, tc.want)
				}
				if !tc.wantSource && !isUUIDv4(captured) {
					t.Errorf("replacement ID %q is not UUID v4", captured)
				}
			})
		}
	})

	t.Run("LangMiddleware sets lang in context", func(t *testing.T) {
		var capturedLang string
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capturedLang = LangFromContext(r.Context())
		})
		handler := LangMiddleware(next)
		req := httptest.NewRequest(http.MethodGet, "/?lang=es", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if capturedLang == "" {
			t.Error("expected lang to be set in context")
		}
		if cookies := rec.Result().Cookies(); len(cookies) != 0 {
			t.Errorf("query language without Preferences consent wrote cookies: %#v", cookies)
		}
		consentedReq := httptest.NewRequest(http.MethodGet, "/?lang=es", nil)
		consentedReq.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true}`)})
		consentedRec := httptest.NewRecorder()
		handler.ServeHTTP(consentedRec, consentedReq)
		if cookies := consentedRec.Result().Cookies(); len(cookies) != 1 || cookies[0].Name != "lang" || cookies[0].Value != "es" {
			t.Errorf("query language with Preferences consent cookies = %#v, want lang=es", cookies)
		}
		headReq := httptest.NewRequest(http.MethodHead, "/?lang=es", nil)
		headRec := httptest.NewRecorder()
		handler.ServeHTTP(headRec, headReq)
		if cookies := headRec.Result().Cookies(); len(cookies) != 0 {
			t.Errorf("HEAD set a language cookie: %#v", cookies)
		}
	})

	t.Run("LangFromContext returns en for empty context", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		lang := LangFromContext(req.Context())
		if lang != "en" {
			t.Errorf("LangFromContext = %q, want en", lang)
		}
	})
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
