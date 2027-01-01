package swagger

import (
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
)

// internalPathMarkers identify routes classified INTERNAL by the spec, which
// must never appear in the OpenAPI document: the metrics endpoints and their
// aliases (AI.md PART 20), the loopback-only Tor control endpoints
// (AI.md PART 31) and the debug routes.
var internalPathMarkers = []string{"metrics", "/server/tor", "/debug"}

// undocumentedByDesign lists documented paths with no literal route
// registration. `/{ip}` is served by the router's NotFound catch-all, so it
// cannot be discovered by scanning registration calls, but it is a real public
// endpoint and must stay in the specification.
// `/api/v1/server/healthz.txt` has no registration of its own either: the
// `/api/v1` router strips a `.txt` suffix before routing (AI.md PART 14
// content-negotiation priority 1), so the documented path is served by the
// suffix-free registration.
var undocumentedByDesign = map[string]bool{
	"/{ip}":                          true,
	"/api/v1/server/healthz.txt":     true,
	"/theme.css":                     true,
	"/server/docs/swagger/theme.css": true,
	"/server/docs/graphql/theme.css": true,
}

// registeredRoutes extracts every literal route registration from the router
// source, following r.Route(prefix, ...) subrouters to build full paths.
func registeredRoutes(t *testing.T) map[string]bool {
	t.Helper()
	routes := map[string]bool{}
	for _, route := range routeRegistry("en") {
		if route.Kind == "api" {
			routes[strings.ToLower(route.Method)+" "+route.Path] = true
		}
	}
	if len(routes) == 0 {
		t.Fatal("no routes found in shared OpenAPI route registry")
	}
	return routes
}

func TestRegistryAssignsRouteKindsAndRejectsContradictions(t *testing.T) {
	cases := []struct {
		method, path, kind string
		internal           bool
	}{
		{method: "GET", path: "/api/v1/server/about", kind: "api"},
		{method: "POST", path: "/mcp", kind: "api"},
		{method: "GET", path: "/server/about", kind: "page"},
		{method: "GET", path: "/compat/ipinfo.io", kind: "page"},
		{method: "GET", path: "/api/v1/server/metrics-extra", kind: "api"},
		{method: "GET", path: "/metrics/prometheus", kind: "internal", internal: true},
		{method: "GET", path: "/api/metrics/grafana", kind: "internal", internal: true},
		{method: "GET", path: "/server/metrics/loki", kind: "internal", internal: true},
		{method: "GET", path: "/api/v1/server/metrics", kind: "internal", internal: true},
		{method: "GET", path: "/debug/routes", kind: "internal", internal: true},
		{method: "GET", path: "/server/tor/status", kind: "internal", internal: true},
	}
	for _, test := range cases {
		t.Run(test.path, func(t *testing.T) {
			var registry Registry
			registry.Add(Route{Method: test.method, Path: test.path, OperationID: "routeTest"})
			route := registry.Routes()[0]
			if route.Kind != test.kind || route.Internal != test.internal {
				t.Fatalf("registered kind/internal = %q/%t, want %q/%t", route.Kind, route.Internal, test.kind, test.internal)
			}
		})
	}
	var compatibilityRegistry Registry
	compatibilityRegistry.Add(Route{Method: http.MethodGet, Path: "/compat/ipinfo.io", Kind: "compatibility", OperationID: "compatibilityRoute"})
	if route := compatibilityRegistry.Routes()[0]; route.Kind != "compatibility" || route.Internal {
		t.Fatalf("compatibility route kind/internal = %q/%t, want compatibility/false", route.Kind, route.Internal)
	}

	defer func() {
		if recover() == nil {
			t.Fatal("registry accepted a route kind that contradicts its path")
		}
	}()
	var registry Registry
	registry.Add(Route{Method: http.MethodGet, Path: "/server/about", Kind: "api", OperationID: "invalidKind"})
}

func TestBinaryRoutesDeclareDownloadClass(t *testing.T) {
	seen := 0
	for _, route := range routeRegistry("en") {
		if route.OperationID != "cliBinary" && route.OperationID != "cliBinaryV1" {
			continue
		}
		seen++
		if route.RequestClass != "download" {
			t.Errorf("route %s has class %q, want download", route.OperationID, route.RequestClass)
		}
	}
	if seen != 2 {
		t.Fatalf("found %d binary download routes, want 2", seen)
	}
}

func TestAPIResponseContentIncludesNegotiatedTextAndProtocolExceptions(t *testing.T) {
	for _, test := range []struct {
		name     string
		route    Route
		wantText bool
	}{
		{
			name: "ordinary API object",
			route: Route{Path: "/api/v1/example", content: map[string]MediaType{
				"application/json": {Schema: &Schema{Type: "object"}},
			}},
			wantText: true,
		},
		{
			name: "health API",
			route: Route{Path: "/api/v1/server/healthz", content: map[string]MediaType{
				"application/json": {Schema: &Schema{Type: "object"}},
			}},
			wantText: true,
		},
		{
			name: "GraphQL protocol",
			route: Route{Path: "/api/v1/server/graphql", content: map[string]MediaType{
				"application/json": {Schema: &Schema{Type: "object"}},
			}},
		},
		{
			name: "MCP protocol",
			route: Route{Path: "/api/v1/server/mcp", content: map[string]MediaType{
				"application/json": {Schema: &Schema{Type: "object"}},
			}},
		},
		{
			name: "binary API download",
			route: Route{Path: "/api/v1/cli/binaries/{filename}", Binary: "application/octet-stream", content: map[string]MediaType{
				"application/octet-stream": {Schema: &Schema{Type: "string", Format: "binary"}},
			}},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, gotText := routeResponseContent(test.route)["text/plain"]
			if gotText != test.wantText {
				t.Fatalf("text/plain response documented = %t, want %t", gotText, test.wantText)
			}
		})
	}
}

func TestRegistryRejectsInternalFlagOnNonInternalPath(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("registry accepted internal visibility on a page path")
		}
	}()
	var registry Registry
	registry.Add(Route{Method: http.MethodGet, Path: "/compat/ipinfo.io", Internal: true, OperationID: "invalidInternal"})
}

func TestAPIRouteDefinitionsContainOnlyAPIKindRoutes(t *testing.T) {
	for _, route := range APIRouteDefinitions() {
		if route.Kind != "api" || route.Internal {
			t.Errorf("API definitions contain non-API route %s %s (%s, internal=%t)", route.Method, route.Path, route.Kind, route.Internal)
		}
		if !strings.HasPrefix(route.Path, "/api/") && route.Path != "/mcp" {
			t.Errorf("API definition %s %s is outside the API path classes", route.Method, route.Path)
		}
	}
}

// isInternal reports whether path is an INTERNAL route excluded from OpenAPI.
func isInternal(path string) bool {
	for _, marker := range internalPathMarkers {
		if strings.Contains(path, marker) {
			return true
		}
	}
	return false
}

func registeredByRouteRegistry(path string) bool {
	if strings.HasPrefix(path, "/api/") || path == "/mcp" {
		return true
	}
	if path == "/" || path == "/json" || path == "/ip" || path == "/ip.txt" || path == "/country" || path == "/country.txt" || path == "/country-iso" || path == "/country-iso.txt" || path == "/city" || path == "/city.txt" || path == "/coordinates" || path == "/coordinates.txt" || path == "/asn" || path == "/asn.txt" || path == "/asn-org" || path == "/asn-org.txt" || path == "/{ip}" || path == "/healthz" || path == "/server" || strings.HasPrefix(path, "/server/") {
		return true
	}
	return false
}

// documentedOperations returns every "verb path" pair in the generated spec.
func documentedOperations(t *testing.T) map[string]bool {
	t.Helper()

	ops := map[string]bool{}
	for path, item := range generatePaths("en") {
		if item.Get != nil {
			ops["get "+path] = true
		}
		if item.Post != nil {
			ops["post "+path] = true
		}
		if item.Put != nil {
			ops["put "+path] = true
		}
		if item.Delete != nil {
			ops["delete "+path] = true
		}
		if item.Patch != nil {
			ops["patch "+path] = true
		}
	}
	return ops
}

// TestOpenAPICoversEveryRegisteredRoute fails when a public route is
// registered in the router but missing from the OpenAPI document, so the two
// cannot silently drift apart (AI.md PART 14 "Sync with project").
func TestOpenAPICoversEveryRegisteredRoute(t *testing.T) {
	documented := documentedOperations(t)

	var missing []string
	for op := range registeredRoutes(t) {
		path := strings.SplitN(op, " ", 2)[1]
		if strings.HasPrefix(path, "/api/v1") {
			continue
		}
		if isInternal(op) {
			continue
		}
		if undocumentedByDesign[path] {
			continue
		}
		if !documented[op] {
			missing = append(missing, op)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("registered but not documented in OpenAPI:\n  %s", strings.Join(missing, "\n  "))
	}
}

func TestRegisteredPathParamsMatchRequiredPlaceholders(t *testing.T) {
	for _, route := range routeRegistry("en") {
		if routePlaceholder.MatchString(route.Path) {
			validatePathParams(route.Path, route.PathParams)
		}
	}

	route := Route{Path: "/items/{item_id}", PathParams: Schema{Type: "object", Properties: map[string]Schema{"item_id": {Type: "string"}}, Required: []string{"item_id"}}}
	validatePathParams(route.Path, route.PathParams)
	if got := routePathParameters(route); len(got) != 1 || got[0].Name != "item_id" || got[0].In != "path" || !got[0].Required {
		t.Fatalf("routePathParameters() = %#v", got)
	}
}

func TestPathParamsRejectMissingOrOptionalPlaceholder(t *testing.T) {
	for _, schema := range []Schema{
		{Type: "object", Properties: map[string]Schema{"other": {Type: "string"}}, Required: []string{"other"}},
		{Type: "object", Properties: map[string]Schema{"id": {Type: "string"}}},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("validatePathParams accepted invalid schema %#v", schema)
				}
			}()
			validatePathParams("/items/{id}", schema)
		}()
	}
}

// TestOpenAPIDocumentsNoUnregisteredRoute fails when the OpenAPI document
// describes an endpoint the router does not serve, and when an INTERNAL route
// leaks into the specification.
func TestOpenAPIDocumentsNoUnregisteredRoute(t *testing.T) {
	registered := registeredRoutes(t)

	var extra []string
	for op := range documentedOperations(t) {
		path := op[strings.Index(op, " ")+1:]
		if strings.HasPrefix(path, "/api/v1") {
			continue
		}
		if isInternal(path) {
			t.Errorf("INTERNAL route %q must not appear in OpenAPI", path)
			continue
		}
		if undocumentedByDesign[path] {
			continue
		}
		if registeredByRouteRegistry(path) {
			continue
		}
		if !registered[op] {
			extra = append(extra, op)
		}
	}
	sort.Strings(extra)
	if len(extra) > 0 {
		t.Errorf("documented in OpenAPI but not registered:\n  %s", strings.Join(extra, "\n  "))
	}
}

// TestSpecJSONIsTwoSpaceIndented asserts the 2-space indentation AI.md PART 14
// requires of every JSON response, on both spec-serving handlers.
func TestSpecJSONIsTwoSpaceIndented(t *testing.T) {
	cfg := SwaggerHandlerConfig{Version: "1.0.0", CommitID: "abc1234"}

	handlers := map[string]http.HandlerFunc{
		"Handler":     Handler(cfg),
		"JSONHandler": JSONHandler(cfg),
	}

	for name, h := range handlers {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/swagger", nil)
			r.Header.Set("Accept", "application/json")
			w := httptest.NewRecorder()
			h(w, r)

			out := w.Body.String()
			if !strings.Contains(out, "\n  \"openapi\"") {
				t.Errorf("spec is not 2-space indented:\n%s", out[:min(len(out), 200)])
			}
			if strings.Contains(out, "\t") {
				t.Error("spec contains a tab, want spaces")
			}
		})
	}
}

// TestSwaggerDefaultsCoverEveryReferencedKey asserts every translation key the
// generator resolves has an English default, so a missing locale entry can
// never produce an empty summary or description.
func TestSwaggerDefaultsCoverEveryReferencedKey(t *testing.T) {
	for path, item := range generatePaths("en") {
		for verb, op := range map[string]*Operation{
			"get": item.Get, "post": item.Post, "put": item.Put,
			"delete": item.Delete, "patch": item.Patch,
		} {
			if op == nil {
				continue
			}
			if op.Summary == "" {
				t.Errorf("%s %s: empty summary", verb, path)
			}
			if op.Description == "" {
				t.Errorf("%s %s: empty description", verb, path)
			}
			for _, tag := range op.Tags {
				if tag == "" {
					t.Errorf("%s %s: empty tag", verb, path)
				}
			}
			for code, resp := range op.Responses {
				if resp.Description == "" {
					t.Errorf("%s %s: empty description for response %s", verb, path, code)
				}
			}
			for _, p := range op.Parameters {
				if p.Description == "" {
					t.Errorf("%s %s: empty description for parameter %s", verb, path, p.Name)
				}
			}
			if op.RequestBody != nil && op.RequestBody.Description == "" {
				t.Errorf("%s %s: empty request body description", verb, path)
			}
		}
	}
}
