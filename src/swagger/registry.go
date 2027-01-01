package swagger

import (
	"net/http"
	"sort"
	"strings"
)

// Route is the shared route contract. Runtime registration attaches the
// handler to a copy; routing and every discovery surface consume its metadata.
type Route struct {
	Method string
	// RequestClass selects the request deadline policy; empty means standard.
	RequestClass string
	// Kind classifies the route for router inventory, OpenAPI and page registry.
	Kind string
	Path string
	// PathParams is the schema for required path placeholders. Its property
	// names must exactly match the placeholders in Path.
	PathParams    any
	OperationID   string
	Summary       string
	Description   string
	Auth          string
	Listed        bool
	Internal      bool
	Request       any
	Response      any
	Primary       string
	Message       string
	Binary        string
	Handler       http.HandlerFunc
	GraphQLField  string
	GraphQLSchema *Schema
	Parameters    []Parameter
	// MountedWhen records the feature or setting that controls route presence.
	MountedWhen string

	RuntimePath  string
	RuntimeAlias bool

	method       string
	path         string
	id           string
	internal     bool
	runtimePath  string
	runtimeAlias bool

	summaryKey    string
	descKey       string
	tagSlug       string
	params        []Parameter
	okSlug        string
	content       map[string]MediaType
	bodySlug      string
	bodySchema    *Schema
	bodyMediaType string
	bodyOptional  bool
	errs          []apiErr
	errorContent  map[string]map[string]MediaType
	statusOK      string
	requiresAuth  bool
	listedSet     bool
}

// APIHandlers binds the implementation functions into the same Route values
// that carry OpenAPI, GraphQL, MCP, discovery, and serializer metadata.
type APIHandlers struct {
	Static, ThemeCSS, BrandingLogo, CLIBinary                                                                         http.HandlerFunc
	Robots, Sitemap, SitemapFile, AtomFeed, RSSFeed, Favicon                                                          http.HandlerFunc
	SecurityTxt, PGPKey, LLMsTxt, WellKnownLLMsTxt                                                                    http.HandlerFunc
	Manifest, ServiceWorker                                                                                           http.HandlerFunc
	Root, JSONRoot, IPRoot, IPTxtRoot, IPLookupRoot                                                                   http.HandlerFunc
	CountryRoot, CountryTxtRoot, CountryISORoot, CountryISOTxtRoot                                                    http.HandlerFunc
	CityRoot, CityTxtRoot, CoordinatesRoot, CoordinatesTxtRoot                                                        http.HandlerFunc
	ASNRoot, ASNTxtRoot, ASNOrgRoot, ASNOrgTxtRoot                                                                    http.HandlerFunc
	Info, JSON, Homepage, IP, IPLookup                                                                                http.HandlerFunc
	Country, City, ASN, CountryISO, Coordinates, ASNOrg, PortCheck                                                    http.HandlerFunc
	Health, HealthText, Version                                                                                       http.HandlerFunc
	About, Help, HelpMCP, Privacy, DPO, Terms, Security, SecurityPolicy, SecurityThanks                               http.HandlerFunc
	ContactGet, ContactPost, AuthCheck                                                                                http.HandlerFunc
	Preferences, PreferencesUpdate, PreferencesSync, PreferencesSyncImport                                            http.HandlerFunc
	TokensList, TokensIssue, TokensPrimaryReveal, TokensPrimaryRotate, TokensPrimaryRevoke                            http.HandlerFunc
	TokensLinkedCreate, TokensLinkedReveal, TokensLinkedRotate, TokensLinkedUpdate, TokensLinkedRevoke                http.HandlerFunc
	Swagger, GraphQLGet, GraphQLPost, Consent, CCPA, Dismiss, MCP                                                     http.HandlerFunc
	Healthz, HealthzText, SwaggerAlias, GraphQLGetAlias, GraphQLPostAlias, Autodiscover                               http.HandlerFunc
	MCPAlias, MCPRootAlias                                                                                            http.HandlerFunc
	Report                                                                                                            http.HandlerFunc
	ServerIndex, ServerAbout, ServerHelp, ServerHelpMCP, ServerPrivacy, ServerDPO                                     http.HandlerFunc
	ServerContactGet, ServerContactPost, ServerTrackingScript, ServerTerms, ServerSecurity                            http.HandlerFunc
	ServerSecurityPolicy, ServerSecurityThanks, ServerSecurityReport, ServerConsent, ServerCCPA                       http.HandlerFunc
	ServerPreferences, ServerPreferencesPost, ServerPreferencesTokens                                                 http.HandlerFunc
	ServerTokenCreate, ServerTokenRestore, ServerTokenReveal, ServerTokenRotate, ServerTokenForget, ServerTokenRevoke http.HandlerFunc
	ServerLinkedTokenCreate, ServerLinkedTokenReveal, ServerLinkedTokenRotate                                         http.HandlerFunc
	ServerLinkedTokenUpdate, ServerLinkedTokenRevoke                                                                  http.HandlerFunc
	ServerPreferencesSync, ServerPreferencesSyncPost, ServerPreferencesSyncImport                                     http.HandlerFunc
	ServerSwagger, ServerGraphQLGet, ServerGraphQLPost                                                                http.HandlerFunc
	ServerHealth, ServerHealthRoot                                                                                    http.HandlerFunc
	ServerMapTile                                                                                                     http.HandlerFunc
}

// Registry stores routes in declaration order and rejects duplicate method/path
// pairs and operation IDs, preventing silent divergence between surfaces.
type Registry struct {
	routes []Route
	ids    map[string]struct{}
	pairs  map[string]struct{}
}

// Add registers one Route and derives its public metadata from the single value.
func (r *Registry) Add(route Route) {
	if r.ids == nil {
		r.ids = make(map[string]struct{})
		r.pairs = make(map[string]struct{})
	}
	method, path, id := route.method, route.path, route.id
	if method == "" {
		method = route.Method
	}
	if path == "" {
		path = route.Path
	}
	if id == "" {
		id = route.OperationID
	}
	if id == "" || path == "" || method == "" {
		panic("swagger route requires method, path, and operation ID")
	}
	kind := routeKind(path)
	if route.Kind == "compatibility" {
		if kind != "page" {
			panic("compatibility route kind contradicts path: " + strings.ToUpper(method) + " " + path)
		}
		kind = "compatibility"
	} else if route.Kind != "" && route.Kind != kind {
		panic("swagger route kind contradicts path: " + strings.ToUpper(method) + " " + path)
	}
	if (route.Internal || route.internal) && kind != "internal" {
		panic("internal visibility contradicts route path: " + strings.ToUpper(method) + " " + path)
	}
	route.Kind = kind
	route.Internal = kind == "internal"
	key := strings.ToUpper(method) + " " + path
	operationID := camelCaseOperationID(id)
	if _, exists := r.ids[operationID]; exists {
		panic("duplicate swagger route operation ID: " + operationID)
	}
	if _, exists := r.pairs[key]; exists {
		panic("duplicate swagger route: " + key)
	}
	r.ids[operationID] = struct{}{}
	r.pairs[key] = struct{}{}
	route.Method = strings.ToUpper(method)
	route.Path = path
	route.OperationID = operationID
	route.Parameters = append([]Parameter(nil), route.params...)
	if route.GraphQLSchema == nil {
		if media, ok := route.content["application/json"]; ok {
			route.GraphQLSchema = media.Schema
		} else if media, ok := route.content["text/plain"]; ok {
			route.GraphQLSchema = media.Schema
		}
	}
	route.RuntimePath = route.runtimePath
	route.RuntimeAlias = route.runtimeAlias
	if route.method == "" {
		route.method = strings.ToLower(method)
	}
	if route.path == "" {
		route.path = path
	}
	if route.id == "" {
		route.id = id
	}
	if route.Summary == "" {
		route.Summary = routeSummary(route)
	}
	if route.Auth == "" {
		route.Auth = routeAuth(route)
	}
	route.Internal = route.Internal || route.internal
	if route.Internal {
		route.Listed = false
	} else if !route.listedSet {
		route.Listed = route.Auth != "operator" && route.Auth != "service"
	}
	route.listedSet = true
	if route.Request == nil {
		if route.bodySchema != nil {
			route.Request = route.bodySchema
		}
	}
	if route.PathParams == nil {
		pathSchema, pathParams := pathParameterSchema(path, route.params)
		route.PathParams = pathSchema
		route.params = pathParams
	} else {
		validatePathParams(path, route.PathParams)
	}
	if route.Response == nil {
		if media, ok := route.content["application/json"]; ok && media.Schema != nil {
			route.Response = media.Schema
		} else {
			mediaTypes := make([]string, 0, len(route.content))
			for mediaType := range route.content {
				mediaTypes = append(mediaTypes, mediaType)
			}
			sort.Strings(mediaTypes)
			for _, mediaType := range mediaTypes {
				if media := route.content[mediaType]; media.Schema != nil {
					route.Response = media.Schema
					break
				}
			}
		}
		if route.Response == nil {
			route.Response = map[string]any{}
		}
	}
	if route.Binary == "" && strings.Contains(route.Path, "/cli/binaries/") {
		route.Binary = "application/octet-stream"
	}
	if route.Message == "" {
		route.Message = defaultRouteMessage(route.Method)
	}
	r.routes = append(r.routes, route)
}

func routeKind(path string) string {
	if pathUnder(path, "/debug") || pathUnder(path, "/metrics") || pathUnder(path, "/server/tor") ||
		pathUnder(path, "/server/metrics") || pathUnder(path, "/api/metrics") || versionedMetricsPath(path) {
		return "internal"
	}
	if strings.HasPrefix(path, "/api/") || path == "/mcp" {
		return "api"
	}
	return "page"
}

func versionedMetricsPath(path string) bool {
	segments := strings.Split(path, "/")
	return len(segments) >= 5 && segments[1] == "api" && segments[2] != "" && segments[3] == "server" && segments[4] == "metrics"
}

func pathUnder(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func camelCaseOperationID(id string) string {
	parts := strings.Split(id, "_")
	if len(parts) == 1 {
		return id
	}
	for i := 1; i < len(parts); i++ {
		if parts[i] == "" {
			continue
		}
		parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
	}
	return strings.Join(parts, "")
}

func defaultRouteMessage(method string) string {
	switch strings.ToUpper(method) {
	case "GET":
		return "Retrieved successfully"
	case "POST":
		return "Created successfully"
	case "PUT", "PATCH":
		return "Updated successfully"
	case "DELETE":
		return "Deleted successfully"
	default:
		return "OK"
	}
}

// Routes returns a copy so consumers cannot mutate registry state.
func (r *Registry) Routes() []Route {
	return append([]Route(nil), r.routes...)
}

// RouteForOperationID returns the canonical route value for a registered ID.
func RouteForOperationID(operationID string) (Route, bool) {
	for _, route := range routeRegistry("en") {
		if route.OperationID == operationID || route.id == operationID {
			return route, true
		}
	}
	return Route{}, false
}
