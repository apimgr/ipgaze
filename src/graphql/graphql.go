package graphql

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"strings"

	gql "github.com/graphql-go/graphql"
	"github.com/graphql-go/graphql/gqlerrors"
	"github.com/graphql-go/graphql/language/ast"
	"github.com/graphql-go/graphql/language/parser"

	i18n "github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/privacysignal"
	"github.com/apimgr/ipgaze/src/server/handler"
	"github.com/apimgr/ipgaze/src/server/model"
	"github.com/apimgr/ipgaze/src/swagger"
)

// Schema represents the GraphQL schema (populated by InitSchema in schema.go)
var Schema gql.Schema
var apiVersionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// GraphQLHandlerConfig holds GraphQL handler configuration.
// Resolver callbacks are optional; a nil callback makes the matching resolver
// return a GraphQL error instead of serving live data. Pass the same server
// methods and page definitions that back REST endpoints (see main.go).
type GraphQLHandlerConfig struct {
	Version    string
	CommitID   string
	APIVersion string
	RenderUI   func(http.ResponseWriter, *http.Request, string) error
	// ClientIP extracts the caller's IP from an incoming HTTP request.
	ClientIP func(r *http.Request, allowOverride bool) (net.IP, error)
	// LookupIP resolves GeoIP/ASN/hostname/threat info for ip.
	LookupIP     func(ip net.IP) (model.IPLookupResponse, error)
	FilterLookup func(r *http.Request, response model.IPLookupResponse) model.IPLookupResponse
	// CheckPort attempts a live TCP connection check.
	CheckPort func(ip net.IP, port uint64) (bool, error)
	// Health returns the same model.HealthResponse the REST health endpoints
	// render, keeping the GraphQL health query functionally equivalent to REST.
	Health           func() model.HealthResponse
	HealthForRequest func(r *http.Request) model.HealthResponse
	AuthCheck        func(r *http.Request) (string, error)
	ContactForm      func(r *http.Request) (map[string]interface{}, error)
	// RegisteredRoutes supplies the handler-bearing route snapshot mounted by
	// the server so GraphQL fields match the active API registry.
	RegisteredRoutes func() []swagger.Route
}

// Handler serves the GraphQL endpoint and GraphiQL UI
func Handler(cfg GraphQLHandlerConfig) http.HandlerFunc {
	if err := verifyEmbeddedSchemaSnapshot(); err != nil {
		return func(w http.ResponseWriter, r *http.Request) {
			lang := i18n.DetectLocale(r)
			writeGraphQLError(w, i18n.T(i18n.WithLang(r.Context(), lang), "errors.server_error"), http.StatusInternalServerError)
		}
	}

	// Wire resolver dependencies from cfg — see Deps in resolvers.go.
	resolverDeps = Deps{
		ClientIP:         cfg.ClientIP,
		LookupIP:         cfg.LookupIP,
		FilterLookup:     cfg.FilterLookup,
		CheckPort:        cfg.CheckPort,
		Health:           cfg.Health,
		HealthForRequest: cfg.HealthForRequest,
	}

	// Initialize schema on first call
	if cfg.RegisteredRoutes == nil && Schema.QueryType() == nil {
		if err := InitSchema(); err != nil {
			return func(w http.ResponseWriter, r *http.Request) {
				lang := i18n.DetectLocale(r)
				writeGraphQLError(w, i18n.T(i18n.WithLang(r.Context(), lang), "errors.server_error"), http.StatusInternalServerError)
			}
		}
	}

	return func(w http.ResponseWriter, r *http.Request) {
		// Handle POST requests (GraphQL queries)
		if r.Method == http.MethodPost {
			handleGraphQLQueryWithRoutes(w, r, cfg.RegisteredRoutes)
			return
		}

		// Handle GET requests (GraphiQL UI)
		if r.Method == http.MethodGet {
			if r.URL.Query().Has("query") {
				handleGraphQLGetQueryWithRoutes(w, r, cfg.RegisteredRoutes)
				return
			}
			if strings.Contains(r.URL.Path, "/api/") {
				writeGraphQLErrorWithoutData(w, "Missing required query parameter: query", http.StatusUnprocessableEntity)
				return
			}
			if strings.HasSuffix(r.URL.Path, "/theme.css") {
				themeName := strings.TrimSpace(r.URL.Query().Get("theme"))
				switch themeName {
				case "light", "dark", "auto":
				default:
					themeName = "dark"
				}
				serveGraphiQLThemeCSS(w, r, cfg, themeName)
				return
			}
			if cfg.RenderUI != nil {
				if err := cfg.RenderUI(w, r, "graphql.tmpl"); err != nil {
					log.Printf("GraphQL UI render failed: %v", err)
					lang := i18n.DetectLocale(r)
					http.Error(w, i18n.T(i18n.WithLang(r.Context(), lang), "errors.server_error"), http.StatusInternalServerError)
					return
				}
				return
			}
			serveGraphiQL(w, r, cfg)
			return
		}

		lang := i18n.DetectLocale(r)
		writeGraphQLError(w, i18n.T(i18n.WithLang(r.Context(), lang), "errors.method_not_allowed"), http.StatusMethodNotAllowed)
	}
}

func handleGraphQLGetQueryWithRoutes(w http.ResponseWriter, r *http.Request, registeredRoutes func() []swagger.Route) {
	params := struct {
		Query         string                 `json:"query"`
		Variables     map[string]interface{} `json:"variables,omitempty"`
		OperationName string                 `json:"operationName,omitempty"`
	}{
		Query:         strings.TrimSpace(r.URL.Query().Get("query")),
		Variables:     make(map[string]interface{}),
		OperationName: strings.TrimSpace(r.URL.Query().Get("operationName")),
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("variables")); raw != "" {
		if err := json.Unmarshal([]byte(raw), &params.Variables); err != nil {
			lang := i18n.DetectLocale(r)
			writeGraphQLError(w, i18n.T(i18n.WithLang(r.Context(), lang), "errors.bad_request"), http.StatusBadRequest)
			return
		}
	}
	if isGraphQLMutation(params.Query, params.OperationName) {
		lang := i18n.DetectLocale(r)
		writeGraphQLError(w, i18n.T(i18n.WithLang(r.Context(), lang), "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	body, err := json.Marshal(params)
	if err != nil {
		writeGraphQLError(w, "invalid GraphQL query parameters", http.StatusBadRequest)
		return
	}
	queryRequest := r.Clone(r.Context())
	queryRequest.Method = http.MethodPost
	queryRequest.Body = io.NopCloser(bytes.NewReader(body))
	queryRequest.ContentLength = int64(len(body))
	handleGraphQLQueryWithRoutes(w, queryRequest, registeredRoutes)
}

func isGraphQLMutation(query, operationName string) bool {
	document, err := parser.Parse(parser.ParseParams{Source: query})
	if err != nil {
		return false
	}
	for _, definition := range document.Definitions {
		operation, ok := definition.(*ast.OperationDefinition)
		if !ok || operation.Operation != "mutation" {
			continue
		}
		if operationName == "" || operation.Name != nil && operation.Name.Value == operationName {
			return true
		}
	}
	return false
}

func serveGraphiQLThemeCSS(w http.ResponseWriter, r *http.Request, cfg GraphQLHandlerConfig, themeName string) {
	stamp := cfg.Version + "-" + cfg.CommitID
	etag := `"` + stamp + "-" + themeName + `"`
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("ETag", etag)
	if strings.TrimSpace(r.URL.Query().Get("v")) == stamp {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	if r.Header.Get("If-None-Match") == etag || r.Header.Get("If-None-Match") == "*" {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = w.Write([]byte(getGraphiQLThemeCSS(themeName)))
}

// handleGraphQLQuery executes a GraphQL query
func handleGraphQLQuery(w http.ResponseWriter, r *http.Request) {
	handleGraphQLQueryWithRoutes(w, r, nil)
}

func handleGraphQLQueryWithRoutes(w http.ResponseWriter, r *http.Request, registeredRoutes func() []swagger.Route) {
	var params struct {
		Query         string                 `json:"query"`
		Variables     map[string]interface{} `json:"variables"`
		OperationName string                 `json:"operationName"`
	}

	// Cap the request body to 1 MiB so a hostile client cannot exhaust memory
	// with an oversized query payload (ReadTimeout bounds time, not size).
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&params); err != nil {
		lang := i18n.DetectLocale(r)
		writeGraphQLError(w, i18n.T(i18n.WithLang(r.Context(), lang), "errors.bad_request"), http.StatusBadRequest)
		return
	}
	params.Query = strings.TrimSpace(params.Query)
	params.OperationName = strings.TrimSpace(params.OperationName)

	// Reject overly deep or alias-heavy queries before execution to prevent
	// alias-based and deep-nesting amplification attacks. Every GraphQL
	// response — success or rejection — must stay valid GraphQL-shaped JSON
	// so a GraphQL client (including GraphiQL) can always parse the body
	// instead of choking on a plain-text 400.
	if err := checkQueryComplexity(params.Query); err != nil {
		writeGraphQLError(w, i18n.T(i18n.WithLang(r.Context(), i18n.DetectLocale(r)), "errors.bad_request"), http.StatusBadRequest)
		return
	}

	lang := i18n.DetectLocale(r)
	schema := schemaForLocale(lang)
	if registeredRoutes != nil {
		var err error
		schema, err = buildSchemaForRoutes(lang, swagger.LocalizeRouteDefinitions(lang, registeredRoutes()))
		if err != nil {
			writeGraphQLError(w, i18n.T(i18n.WithLang(r.Context(), lang), "errors.server_error"), http.StatusInternalServerError)
			return
		}
	}
	result := gql.Do(gql.Params{
		Schema:         schema,
		RequestString:  params.Query,
		VariableValues: params.Variables,
		OperationName:  params.OperationName,
		Context:        withRequest(r.Context(), r),
	})
	if graphQLQueryIsPerRequest(params.Query, params.OperationName) {
		w.Header().Set("Cache-Control", "private, no-store")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=30")
	}
	decorateGraphQLErrors(result.Errors)
	localizeGraphQLErrors(result.Errors, lang)

	w.Header().Set("Content-Type", "application/json")
	// AI.md PART 14: every JSON response is 2-space indented.
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(result); err != nil {
		return
	}
}

func localizeGraphQLErrors(result []gqlerrors.FormattedError, lang string) {
	for index := range result {
		code, _ := result[index].Extensions["code"].(string)
		status, _ := result[index].Extensions["status"].(int)
		key := "errors.bad_request"
		switch code {
		case "VALIDATION_FAILED":
			key = "errors.validation_failed"
		case "NOT_FOUND":
			key = "errors.not_found"
		case "METHOD_NOT_ALLOWED":
			key = "errors.method_not_allowed"
		case "UNAUTHORIZED":
			key = "errors.unauthorized"
		case "TOKEN_EXPIRED":
			key = "errors.token_expired"
		case "TOKEN_INVALID":
			key = "errors.token_invalid"
		case "FORBIDDEN":
			key = "errors.forbidden"
		case "CONFLICT":
			key = "errors.conflict"
		case "RATE_LIMITED":
			key = "errors.rate_limited"
		case "CONTENT_TOO_LARGE":
			key = "errors.request_too_large"
		case "MAINTENANCE", "SERVICE_UNAVAILABLE":
			key = "errors.maintenance_mode"
		case "SERVER_ERROR":
			key = "errors.server_error"
		default:
			if status >= http.StatusInternalServerError {
				key = "errors.server_error"
			}
		}
		result[index].Message = i18n.Translate(lang, key)
	}
}

func graphQLQueryIsPerRequest(query, operationName string) bool {
	document, err := parser.Parse(parser.ParseParams{Source: query})
	if err != nil {
		return true
	}
	privateFields := map[string]bool{
		"health": true, "autodiscover": true, "v1Info": true, "v1Homepage": true,
		"v1Ip": true, "v1IpLookup": true, "v1Json": true, "v1Country": true, "v1CountryIso": true,
		"v1City": true, "v1Coordinates": true, "v1Asn": true, "v1AsnOrg": true,
		"v1PortCheck": true, "v1About": true, "v1Help": true, "v1HelpMcp": true,
		"v1Privacy": true, "v1Terms": true, "v1Security": true, "v1SecurityPolicy": true,
	}
	fragments := map[string]*ast.FragmentDefinition{}
	for _, definition := range document.Definitions {
		if fragment, ok := definition.(*ast.FragmentDefinition); ok {
			fragments[fragment.Name.Value] = fragment
		}
	}
	private := false
	visitedFragments := map[string]bool{}
	var inspect func([]ast.Selection)
	inspect = func(selections []ast.Selection) {
		for _, selection := range selections {
			switch selected := selection.(type) {
			case *ast.Field:
				if privateFields[selected.Name.Value] {
					private = true
				}
				if selected.SelectionSet != nil {
					inspect(selected.SelectionSet.Selections)
				}
			case *ast.FragmentSpread:
				if fragment := fragments[selected.Name.Value]; fragment != nil && !visitedFragments[selected.Name.Value] {
					visitedFragments[selected.Name.Value] = true
					inspect(fragment.SelectionSet.Selections)
				}
			case *ast.InlineFragment:
				inspect(selected.SelectionSet.Selections)
			}
		}
	}
	for _, definition := range document.Definitions {
		operation, ok := definition.(*ast.OperationDefinition)
		if !ok || operationName != "" && (operation.Name == nil || operation.Name.Value != operationName) {
			continue
		}
		inspect(operation.SelectionSet.Selections)
	}
	return private
}

// writeGraphQLError writes a rejection (malformed body, complexity limit) in
// the same GraphQL-standard `{"errors":[{"message":...}]}` envelope that
// gql.Do already produces for execution/validation errors, so callers only
// ever need one parser for this endpoint's responses.
func writeGraphQLError(w http.ResponseWriter, message string, status int) {
	writeGraphQLErrorResponse(w, message, status, true, "application/json")
}

func writeGraphQLErrorWithoutData(w http.ResponseWriter, message string, status int) {
	writeGraphQLErrorResponse(w, message, status, false, "application/graphql-response+json")
}

func writeGraphQLErrorResponse(w http.ResponseWriter, message string, status int, includeData bool, contentType string) {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	// AI.md PART 14: every JSON response is 2-space indented.
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	graphqlError := map[string]interface{}{
		"message": message,
		"extensions": map[string]interface{}{
			"code":   handler.ErrorCodeForStatus(status),
			"status": status,
		},
	}
	response := map[string]interface{}{"errors": []interface{}{graphqlError}}
	if includeData {
		response["data"] = nil
	}
	if err := enc.Encode(response); err != nil {
		log.Printf("GraphQL error response encoding failed: status=%d err=%v", status, err)
	}
}

// serveGraphiQL serves the GraphQL explorer interface.
// All assets are self-contained (no CDN) per AI.md PART 16.
func serveGraphiQL(w http.ResponseWriter, r *http.Request, cfg GraphQLHandlerConfig) {
	lang := i18n.DetectLocale(r)
	assetStamp := cfg.Version + "-" + cfg.CommitID
	themeName := getTheme(r)
	apiVersion := cfg.APIVersion
	if !apiVersionPattern.MatchString(apiVersion) || isUnversionedAPIName(apiVersion) {
		apiVersion = "v1"
	}
	endpoint := "/api/" + apiVersion + "/server/graphql"
	html := `<!DOCTYPE html><html lang="` + lang + `" dir="` + string(i18n.LocaleDirection(lang)) + `" class="theme-` + themeName + `"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>` + tr(lang, "graphql.ui.title") + `</title><link rel="stylesheet" href="/static/css/common.css?v=` + assetStamp + `"><link rel="stylesheet" href="/theme.css?v=` + assetStamp + `"><link rel="stylesheet" href="/static/css/components.css?v=` + assetStamp + `"><link rel="stylesheet" href="/static/css/public.css?v=` + assetStamp + `"><link rel="stylesheet" href="/static/vendor/graphiql/graphiql-3.9.0.min.css"><link rel="stylesheet" href="/server/docs/graphql/theme.css?theme=` + themeName + `"></head><body><a class="skip-link" href="#main-content">` + tr(lang, "accessibility.skip_to_content") + `</a><main id="main-content" class="main-content container container-md"><header class="page-header"><h1 class="page-title">` + tr(lang, "graphql.ui.title") + `</h1><p class="page-lead">` + tr(lang, "graphql.ui.lead") + `</p></header><section class="section-card" aria-labelledby="graphql-explorer-heading"><h2 id="graphql-explorer-heading">` + tr(lang, "graphql.ui.endpoint_link") + `</h2><p><a href="` + endpoint + `">` + tr(lang, "graphql.ui.endpoint_link") + `</a></p><div id="graphiql" class="graphiql" data-endpoint="` + endpoint + `" aria-label="` + tr(lang, "graphql.ui.title") + `"></div></section><noscript><section class="section-card" aria-labelledby="graphql-noscript-heading"><h2 id="graphql-noscript-heading">` + tr(lang, "graphql.ui.javascript_required") + `</h2><p><a href="` + endpoint + `">` + tr(lang, "graphql.ui.endpoint_link") + `</a></p></section></noscript></main><script src="/static/vendor/graphiql/react-18.3.1.production.min.js"></script><script src="/static/vendor/graphiql/react-dom-18.3.1.production.min.js"></script><script src="/static/vendor/graphiql/graphiql-3.9.0.min.js"></script><script src="/static/js/docs-graphql.js"></script></body></html>`
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(html))
}

func isUnversionedAPIName(name string) bool {
	switch name {
	case "autodiscover", "graphql", "healthz", "mcp", "metrics", "swagger":
		return true
	default:
		return false
	}
}

// getTheme gets the current theme from cookie or defaults to dark.
// Per AI.md PART 16: Themes (NON-NEGOTIABLE - PROJECT-WIDE)
func getTheme(r *http.Request) string {
	if privacysignal.OptedOut(r) {
		return "dark"
	}
	if cookie, err := r.Cookie("theme"); err == nil {
		switch cookie.Value {
		case "light", "dark", "auto":
			return cookie.Value
		}
	}
	return "dark"
}
