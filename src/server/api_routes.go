package server

import (
	"net"
	"net/http"
	"strings"

	"github.com/apimgr/ipgaze/src/common/i18n"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/apimgr/ipgaze/src/server/handler"
	"github.com/apimgr/ipgaze/src/server/model"
	"github.com/apimgr/ipgaze/src/swagger"
	"github.com/google/uuid"
)

// apiRoutes returns the canonical versioned API route values with their live
// handlers attached. Router, docs and discovery consume the same values.
func (s *Server) apiRoutes(versionHandler http.Handler, mcpHandler http.Handler) []swagger.Route {
	discoveryHandler := s.autodiscoverHandler()
	staticHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("v") == s.AssetStamp() {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("ETag", `"`+s.AssetStamp()+`"`)
		}
		http.StripPrefix("/static/", StaticHandler()).ServeHTTP(w, r)
	})
	cliBinaryHandler := http.Handler(s.cliBinaryDownloadHandler())
	if s.config != nil && s.config.Server.CLI.BinaryDownload.RequireAuth {
		cliBinaryHandler = s.RequireOperatorToken(cliBinaryHandler)
	}
	linkedTokenPageAction := func(action string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			publicID := routePathParam(r, "id")
			if _, err := uuid.Parse(publicID); err != nil {
				http.Redirect(w, r, "/server/preferences/tokens", http.StatusSeeOther)
				return
			}
			s.PagesHandler.ServerPreferencesLinkedTokenActionHandler(w, r, publicID, action)
		}
	}
	handlers := swagger.APIHandlers{
		Static:           staticHandler,
		ThemeCSS:         s.themeCSSHandler(),
		BrandingLogo:     s.brandingLogoHandler(),
		CLIBinary:        cliBinaryHandler.ServeHTTP,
		Robots:           s.SpecialHandler.RobotsTxtHandler,
		Sitemap:          s.sitemapHandler(),
		SitemapFile:      s.sitemapFileHandler(),
		AtomFeed:         s.feedHandler(true),
		RSSFeed:          s.feedHandler(false),
		Favicon:          s.faviconHandler(),
		SecurityTxt:      s.SpecialHandler.SecurityTxtHandler,
		PGPKey:           s.SpecialHandler.PGPKeyHandler,
		LLMsTxt:          s.SpecialHandler.LLMsTxtHandler,
		WellKnownLLMsTxt: s.SpecialHandler.LLMsTxtHandler,
		Manifest:         s.SpecialHandler.ManifestHandler,
		ServiceWorker:    s.SpecialHandler.ServiceWorkerHandler,
		Locales: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			lang := routePathParam(r, "lang")
			data, err := i18n.LocaleJSON(lang)
			if err != nil {
				detectedLang := i18n.DetectLocale(r)
				writeNegotiatedError(w, r, http.StatusNotFound, "", i18n.T(i18n.WithLang(r.Context(), detectedLang), "errors.not_found"))
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Cache-Control", "public, max-age=86400")
			w.Write(data) //nolint:errcheck
		}).ServeHTTP,
		Root:                  s.rootHandler(),
		JSONRoot:              appHandlerToHTTP(s.JSONHandler),
		IPRoot:                appHandlerToHTTP(s.CLIHandler),
		IPTxtRoot:             appHandlerToHTTP(s.CLIHandler),
		IPLookupRoot:          s.ipLookupOrNotFound(),
		Info:                  discoveryHandler,
		JSON:                  appHandlerToHTTP(s.APIV1InfoHandler),
		Homepage:              appHandlerToHTTP(s.APIV1HomepageHandler),
		IP:                    appHandlerToHTTP(s.APIV1IPHandler),
		IPLookup:              appHandlerToHTTP(s.APIV1IPLookupHandler),
		Health:                s.HealthHandler.APIV1HealthzHandler,
		HealthText:            s.HealthHandler.APIV1HealthzHandler,
		Version:               versionHandler.ServeHTTP,
		About:                 s.PagesHandler.APIV1ServerAboutHandler,
		Help:                  s.PagesHandler.APIV1ServerHelpHandler,
		HelpMCP:               s.PagesHandler.APIV1ServerMCPHelpHandler,
		Privacy:               s.PagesHandler.APIV1ServerPrivacyHandler,
		DPO:                   s.PagesHandler.APIV1ServerDPOHandler,
		Terms:                 s.PagesHandler.APIV1ServerTermsHandler,
		Security:              s.PagesHandler.APIV1ServerSecurityHandler,
		SecurityPolicy:        s.PagesHandler.APIV1ServerSecurityPolicyHandler,
		SecurityThanks:        s.PagesHandler.APIV1ServerSecurityThanksHandler,
		ContactGet:            s.PagesHandler.APIV1ServerContactHandler,
		ContactPost:           s.PagesHandler.APIV1ServerContactHandler,
		AuthCheck:             s.authCheckHandler,
		Preferences:           s.PagesHandler.APIV1ServerPreferencesHandler,
		PreferencesUpdate:     s.PagesHandler.APIV1ServerPreferencesUpdateHandler,
		PreferencesSync:       s.PagesHandler.APIV1ServerPreferencesSyncHandler,
		PreferencesSyncImport: s.PagesHandler.APIV1ServerPreferencesSyncImportHandler,
		TokensList:            s.PagesHandler.APIV1ServerTokensListHandler,
		TokensIssue:           s.PagesHandler.APIV1ServerTokensIssueHandler,
		TokensPrimaryReveal: func(w http.ResponseWriter, r *http.Request) {
			s.PagesHandler.APIV1ServerPrimaryTokenActionHandler(w, r, "reveal")
		},
		TokensPrimaryRotate: func(w http.ResponseWriter, r *http.Request) {
			s.PagesHandler.APIV1ServerPrimaryTokenActionHandler(w, r, "rotate")
		},
		TokensPrimaryRevoke:  s.PagesHandler.APIV1ServerPrimaryTokenRevokeHandler,
		TokensLinkedCreate:   s.PagesHandler.APIV1ServerLinkedTokenCreateHandler,
		TokensLinkedReveal:   s.linkedTokenRouteAction("reveal"),
		TokensLinkedRotate:   s.linkedTokenRouteAction("rotate"),
		TokensLinkedUpdate:   s.linkedTokenRouteAction("update"),
		TokensLinkedRevoke:   s.linkedTokenRouteAction("revoke"),
		Swagger:              s.SwaggerJSONHandler,
		GraphQLGet:           s.GraphQLHandler,
		GraphQLPost:          s.GraphQLHandler,
		Consent:              s.PagesHandler.ConsentHandler,
		CCPA:                 s.PagesHandler.CCPAHandler,
		Dismiss:              s.PagesHandler.DismissAnnouncementHandler,
		MCP:                  mcpHandler.ServeHTTP,
		Healthz:              s.HealthHandler.APIV1HealthzHandler,
		HealthzText:          s.HealthHandler.APIV1HealthzHandler,
		SwaggerAlias:         s.SwaggerJSONHandler,
		GraphQLGetAlias:      s.GraphQLHandler,
		GraphQLPostAlias:     s.GraphQLHandler,
		Autodiscover:         discoveryHandler,
		MCPAlias:             mcpHandler.ServeHTTP,
		MCPRootAlias:         mcpHandler.ServeHTTP,
		ServerIndex:          s.PagesHandler.ServerRedirectHandler,
		ServerAbout:          s.PagesHandler.ServerAboutHandler,
		ServerHelp:           s.PagesHandler.ServerHelpHandler,
		ServerHelpMCP:        s.PagesHandler.ServerMCPHelpHandler,
		ServerPrivacy:        s.PagesHandler.ServerPrivacyHandler,
		ServerDPO:            s.PagesHandler.ServerDPOHandler,
		ServerContactGet:     s.PagesHandler.ServerContactHandler,
		ServerContactPost:    s.PagesHandler.ServerContactHandler,
		ServerTrackingScript: s.PagesHandler.ServerTrackingScript,
		ServerTerms:          s.PagesHandler.ServerTermsHandler,
		ServerSecurity:       s.PagesHandler.ServerSecurityHandler,
		ServerSecurityPolicy: s.PagesHandler.ServerSecurityPolicyHandler,
		ServerSecurityThanks: s.PagesHandler.ServerSecurityThanksHandler,
		ServerSecurityReport: func(w http.ResponseWriter, r *http.Request) {
			s.PagesHandler.ServerSecurityReportHandler(w, r, routePathParam(r, "tracking_id"))
		},
		ServerConsent:               s.PagesHandler.ConsentHandler,
		ServerCCPA:                  s.PagesHandler.CCPAHandler,
		ServerPreferences:           s.PagesHandler.ServerPreferencesHandler,
		ServerPreferencesPost:       s.PagesHandler.ServerPreferencesUpdateHandler,
		ServerPreferencesTokens:     s.PagesHandler.ServerPreferencesTokensHandler,
		ServerTokenCreate:           s.PagesHandler.ServerPreferencesTokenCreateHandler,
		ServerTokenRestore:          s.PagesHandler.ServerPreferencesTokenRestoreHandler,
		ServerTokenReveal:           s.PagesHandler.ServerPreferencesTokenRevealHandler,
		ServerTokenRotate:           s.PagesHandler.ServerPreferencesTokenRotateHandler,
		ServerTokenForget:           s.PagesHandler.ServerPreferencesTokenForgetHandler,
		ServerTokenRevoke:           s.PagesHandler.ServerPreferencesTokenRevokeHandler,
		ServerLinkedTokenCreate:     s.PagesHandler.ServerPreferencesLinkedTokenCreateHandler,
		ServerLinkedTokenReveal:     linkedTokenPageAction("reveal"),
		ServerLinkedTokenRotate:     linkedTokenPageAction("rotate"),
		ServerLinkedTokenUpdate:     linkedTokenPageAction("update"),
		ServerLinkedTokenRevoke:     linkedTokenPageAction("revoke"),
		ServerPreferencesSync:       s.PagesHandler.ServerPreferencesSyncHandler,
		ServerPreferencesSyncPost:   s.PagesHandler.ServerPreferencesSyncHandler,
		ServerPreferencesSyncImport: s.PagesHandler.ServerPreferencesSyncImportHandler,
		ServerSwagger:               s.SwaggerHandler,
		ServerGraphQLGet:            s.GraphQLHandler,
		ServerGraphQLPost:           s.GraphQLHandler,
		ServerHealth:                s.HealthHandler.HealthzHandler,
		Report:                      s.reportsHandler(""),
	}
	if s.config != nil && s.config.ThirdParty.Maps.Enabled && s.config.ThirdParty.Maps.Proxy {
		handlers.ServerMapTile = s.mapTileHandler
	}
	if s.HealthzRootEnabled {
		handlers.ServerHealthRoot = s.HealthHandler.HealthzHandler
	}
	geoIPRoute := func(handler appHandler) http.HandlerFunc {
		adapted := appHandlerToHTTP(handler)
		return func(w http.ResponseWriter, r *http.Request) {
			if s.gr == nil || s.gr.IsEmpty() {
				writeNegotiatedError(w, r, http.StatusNotFound, "", i18n.T(r.Context(), "errors.not_found"))
				return
			}
			adapted.ServeHTTP(w, r)
		}
	}
	handlers.CountryRoot = geoIPRoute(s.CLICountryHandler)
	handlers.CountryTxtRoot = geoIPRoute(s.CLICountryHandler)
	handlers.CountryISORoot = geoIPRoute(s.CLICountryISOHandler)
	handlers.CountryISOTxtRoot = geoIPRoute(s.CLICountryISOHandler)
	handlers.CityRoot = geoIPRoute(s.CLICityHandler)
	handlers.CityTxtRoot = geoIPRoute(s.CLICityHandler)
	handlers.CoordinatesRoot = geoIPRoute(s.CLICoordinatesHandler)
	handlers.CoordinatesTxtRoot = geoIPRoute(s.CLICoordinatesHandler)
	handlers.ASNRoot = geoIPRoute(s.CLIASNHandler)
	handlers.ASNTxtRoot = geoIPRoute(s.CLIASNHandler)
	handlers.ASNOrgRoot = geoIPRoute(s.CLIASNOrgHandler)
	handlers.ASNOrgTxtRoot = geoIPRoute(s.CLIASNOrgHandler)
	handlers.Country = geoIPRoute(s.APIV1CountryHandler)
	handlers.City = geoIPRoute(s.APIV1CityHandler)
	handlers.ASN = geoIPRoute(s.APIV1ASNHandler)
	handlers.CountryISO = geoIPRoute(s.APIV1CountryISOHandler)
	handlers.Coordinates = geoIPRoute(s.APIV1CoordinatesHandler)
	handlers.ASNOrg = geoIPRoute(s.APIV1ASNOrgHandler)
	handlers.PortCheck = appHandlerToHTTP(s.PortHandler)
	var registry swagger.Registry
	for _, route := range swagger.RuntimeRouteDefinitions(handlers) {
		if route.Handler == nil {
			continue
		}
		if (strings.HasPrefix(route.Path, "/api/") && route.OperationID != "reportBrowser") || route.OperationID == "mcpRootAlias" {
			route.Handler = withRouteTextSerializer(route, route.Handler)
		}
		registry.Add(route)
	}
	portFormHandler := func(w http.ResponseWriter, r *http.Request) {
		check := func(req *http.Request, rawPort string) (model.PortResponse, error) {
			return s.newPortResponseForPort(req, rawPort)
		}
		if s.LookupPort == nil {
			check = nil
		}
		s.PagesHandler.PortCheckPageHandler(w, r, "", check)
	}
	registry.Add(swagger.Route{Method: http.MethodGet, Path: "/port", OperationID: "portCheckPageForm", Auth: "none", Handler: portFormHandler})
	portResultHandler := func(w http.ResponseWriter, r *http.Request) {
		check := func(req *http.Request, rawPort string) (model.PortResponse, error) {
			return s.newPortResponseForPort(req, rawPort)
		}
		if s.LookupPort == nil {
			check = nil
		}
		s.PagesHandler.PortCheckPageHandler(w, r, routePathParam(r, "port"), check)
	}
	portPathParams := swagger.Schema{Type: "object", Properties: map[string]swagger.Schema{"port": {Type: "integer", Format: "uint64"}}, Required: []string{"port"}}
	registry.Add(swagger.Route{Method: http.MethodGet, Path: "/port/{port}", OperationID: "portCheckPage", Auth: "none", PathParams: portPathParams, Handler: portResultHandler})
	for _, route := range s.debugRouteDefinitions() {
		registry.Add(route)
	}
	for _, route := range s.torControlRouteDefinitions() {
		registry.Add(route)
	}
	for _, route := range s.compatibilityRouteDefinitions() {
		registry.Add(route)
	}
	if s.metricsEnabled {
		var lokiStatus func() applog.LokiDeliveryStatus
		if s.logManager != nil {
			lokiStatus = s.logManager.LokiDeliveryStatus
		}
		for _, route := range handler.MetricsRouteDefinitionsWithLokiStatus(s.metricsConfig, s.apiVersion(), "ipgaze", lokiStatus, s.auditRejectedCLIToken) {
			registry.Add(route)
		}
	}
	routes := registry.Routes()
	apiPrefix := "/api/" + s.apiVersion()
	for index := range routes {
		routes[index].Path = strings.ReplaceAll(routes[index].Path, "/api/v1", apiPrefix)
		routes[index].RuntimePath = strings.ReplaceAll(routes[index].RuntimePath, "/api/v1", apiPrefix)
	}
	for index := range routes {
		route := &routes[index]
		if route.Handler == nil || !strings.HasPrefix(route.Path, "/api/") && route.OperationID != "mcpRootAlias" {
			continue
		}
		cacheControl := "private, no-store"
		if route.Path == apiPrefix+"/version" || route.Path == apiPrefix+"/server/graphql" || route.Path == "/api/graphql" {
			cacheControl = "public, max-age=30"
		}
		handler := route.Handler
		route.Handler = func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", cacheControl)
			handler(w, r)
		}
	}
	return routes
}

func (s *Server) compatibilityRouteDefinitions() []swagger.Route {
	definitions := []struct {
		path, profile, profilePath, operation string
	}{
		{"/{ip}/json", "echoip", "/json", "compatEchoIPJSON"},
		{"/{ip}/{field}", "echoip", "/{field}", "compatEchoIPField"},
		{"/compat/ifconfig.me/ip", "ifconfig.me", "/ip", "compatIfconfigIP"},
		{"/compat/ifconfig.me/all.json", "ifconfig.me", "/all.json", "compatIfconfigAll"},
		{"/compat/ifconfig.me/{path}", "ifconfig.me", "/{path}", "compatIfconfigPath"},
		{"/compat/ipinfo.io", "ipinfo.io", "/", "compatIPInfo"},
		{"/compat/ipinfo.io/{ip}", "ipinfo.io", "/{ip}", "compatIPInfoIP"},
		{"/compat/ipify", "ipify", "/", "compatIPify"},
	}
	routes := make([]swagger.Route, 0, len(definitions))
	for _, definition := range definitions {
		profile, profilePath := definition.profile, definition.profilePath
		route := swagger.Route{
			Method: http.MethodGet, Path: definition.path, OperationID: definition.operation,
			Kind: "compatibility", Auth: "none",
			Handler: func(w http.ResponseWriter, r *http.Request) {
				switch profile {
				case "echoip":
					ip := net.ParseIP(strings.Trim(routePathParam(r, "ip"), "[]"))
					if ip == nil {
						appHandlerToHTTP(appHandler(NotFoundHandler))(w, r)
						return
					}
					if profilePath == "/json" {
						appHandlerToHTTP(s.IPLookupHandler)(w, r)
						return
					}
					field := routePathParam(r, "field")
					appHandlerToHTTP(s.ipLookupFieldHandler(ip, field))(w, r)
					return
				}
				path := profilePath
				if strings.Contains(profilePath, "{") {
					switch profile {
					case "ipinfo.io":
						path = "/" + routePathParam(r, "ip")
					default:
						path = "/" + routePathParam(r, "path")
					}
				}
				s.serveCompatibility(w, r, profile, path)
			},
		}
		if strings.Contains(definition.path, "{") {
			parameter := "path"
			switch profile {
			case "echoip":
				parameter = "ip"
				properties := map[string]swagger.Schema{"ip": {Type: "string"}}
				if definition.operation == "compatEchoIPField" {
					properties["field"] = swagger.Schema{Type: "string"}
				}
				route.PathParams = swagger.Schema{Type: "object", Properties: properties, Required: []string{"ip"}}
				if definition.operation == "compatEchoIPField" {
					route.PathParams = swagger.Schema{Type: "object", Properties: properties, Required: []string{"ip", "field"}}
				}
			case "ipinfo.io":
				parameter = "ip"
			}
			if profile != "echoip" {
				route.PathParams = swagger.Schema{
					Type: "object", Properties: map[string]swagger.Schema{parameter: {Type: "string"}},
					Required: []string{parameter},
				}
			}
		}
		routes = append(routes, route)
	}
	return routes
}

// RegisteredAPIRoutes returns the handler-bearing API and diagnostic route
// snapshot mounted by the active router. Documentation, GraphQL, MCP, and
// discovery consume these same route values instead of parallel metadata.
func (s *Server) RegisteredAPIRoutes() []swagger.Route {
	if s == nil {
		return nil
	}
	s.routesMu.RLock()
	defer s.routesMu.RUnlock()
	return append([]swagger.Route(nil), s.activeAPIRoutes...)
}

// linkedTokenRouteAction validates the opaque public ID before forwarding an action.
func (s *Server) linkedTokenRouteAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		publicID := routePathParam(r, "id")
		if _, err := uuid.Parse(publicID); err != nil {
			handler.SendAPIResponseErrorForRequest(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.bad_request", nil)
			return
		}
		s.PagesHandler.APIV1ServerLinkedTokenActionHandler(w, r, publicID, action)
	}
}
