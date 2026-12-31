package swagger

import (
	"reflect"
	"strings"

	i18n "github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/server/model"
)

// swaggerDefaults holds the English source text for every `swagger.*` translation
// key used by this package. It is the single source of truth for the English
// wording and the fallback used when a locale file does not define the key yet,
// so the generated OpenAPI document is always complete (AI.md PART 30 puts
// Swagger/OpenAPI summaries and descriptions in i18n scope).
var swaggerDefaults = map[string]string{
	"swagger.info.title":       "IPGaze API",
	"swagger.info.description": "IP address lookup service with GeoIP information, exposed over REST, GraphQL and a plain-text CLI-friendly interface.",
	"swagger.info.server":      "IPGaze API Server",
	"swagger.ui.title":         "IPGaze API - Swagger UI",

	"swagger.tags.ip_lookup":     "IP Lookup",
	"swagger.tags.geoip":         "GeoIP",
	"swagger.tags.port_check":    "Port Check",
	"swagger.tags.system":        "System",
	"swagger.tags.pages":         "Pages",
	"swagger.tags.api_v1":        "API v1",
	"swagger.tags.documentation": "Documentation",
	"swagger.tags.reports":       "Reports",
	"swagger.tags.assets":        "Assets",
	"swagger.tags.well_known":    "Well-Known",

	"swagger.responses.ok":                             "Success",
	"swagger.responses.ip_info":                        "IP address information",
	"swagger.responses.text_value":                     "Plain text value",
	"swagger.responses.html_page":                      "HTML page",
	"swagger.responses.health":                         "Server health status",
	"swagger.responses.version":                        "Build version information",
	"swagger.responses.port_check":                     "Port reachability result",
	"swagger.responses.spec":                           "OpenAPI 3.0 specification document",
	"swagger.responses.graphql":                        "GraphQL execution result",
	"swagger.responses.asset":                          "Static asset content",
	"swagger.responses.manifest":                       "Web application manifest",
	"swagger.responses.script":                         "JavaScript source",
	"swagger.responses.json_object":                    "JSON object",
	"swagger.responses.redirect":                       "Redirect to the target page",
	"swagger.responses.accepted":                       "Report accepted",
	"swagger.responses.binary":                         "Binary file stream",
	"swagger.responses.sitemap":                        "XML sitemap document",
	"swagger.responses.feed":                           "Atom or RSS syndication feed",
	"swagger.responses.invalid_ip":                     "Invalid IP address",
	"swagger.responses.invalid_port":                   "Invalid port number",
	"swagger.responses.not_found":                      "Resource not found",
	"swagger.responses.bad_request":                    "Malformed request",
	"swagger.responses.validation_failed":              "Contact submission validation failed",
	"swagger.responses.unprocessable":                  "GraphQL query parameter is missing",
	"swagger.responses.forbidden":                      "Permission denied",
	"swagger.responses.unauthorized":                   "Bearer token is missing or invalid",
	"swagger.responses.unavailable":                    "Server is unhealthy, in maintenance mode, or shutting down",
	"swagger.responses.too_many_requests":              "Rate limit exceeded",
	"swagger.responses.conflict":                       "The request conflicts with the current token state",
	"swagger.paths.server_tracking_script.summary":     "Load consented analytics",
	"swagger.paths.server_tracking_script.description": "Returns a no-cache analytics loader only when analytics consent is present; unavailable when tracking is disabled or the request uses Tor or I2P.",
	"swagger.paths.server_dpo.summary":                 "View DPO contact details",
	"swagger.paths.server_dpo.description":             "Returns the configured data protection contact page.",

	"swagger.params.ip_query":                    "Optional IP address to look up; defaults to the caller's IP",
	"swagger.params.graphql_query":               "GraphQL query document; required for GET requests",
	"swagger.params.graphql_variables":           "Optional JSON object of GraphQL variables, encoded as a query parameter",
	"swagger.params.graphql_operation_name":      "Optional GraphQL operation name",
	"swagger.params.ip_path":                     "IP address to look up (IPv4 or IPv6)",
	"swagger.params.port_path":                   "Port number to check (1-65535)",
	"swagger.params.lang_path":                   "BCP 47 locale code, for example en, fr or ja",
	"swagger.params.asset_path":                  "Path of the asset below /static/",
	"swagger.params.filename_path":               "Command-line client file name, for example ipgaze-linux-amd64",
	"swagger.params.report_name":                 "Browser reporting group: csp, nel or default",
	"swagger.params.theme_query":                 "Theme to apply: dark, light or auto",
	"swagger.params.ipgaze_pref_widget_query":    "Default lookup example: ip, country, country-iso, city, asn, json or port",
	"swagger.params.lang_query":                  "Locale to apply, as a BCP 47 code",
	"swagger.params.code_query":                  "Base64url-encoded preference code produced by the export endpoint",
	"swagger.params.security_report_tracking_id": "Tracking identifier returned after submitting a security report.",
	"swagger.params.token_id":                    "Opaque UUID of the linked owner token",

	"swagger.bodies.graphql":                             "GraphQL query, variables and operation name",
	"swagger.bodies.contact":                             "Contact form submission",
	"swagger.bodies.consent":                             "Cookie consent selection",
	"swagger.bodies.ccpa":                                "CCPA opt-out selection",
	"swagger.bodies.preferences":                         "Theme and locale preference update",
	"swagger.bodies.preferences_sync":                    "Preference code or link to import",
	"swagger.bodies.report":                              "Browser-generated report payload",
	"swagger.bodies.dismiss":                             "Announcement identifier to dismiss",
	"swagger.bodies.linked_token_update":                 "New linked-token name and expiry value",
	"swagger.bodies.token_confirmation":                  "Confirmation containing the last four characters of the primary token.",
	"swagger.paths.v1_tokens_list.summary":               "List owner tokens",
	"swagger.paths.v1_tokens_list.description":           "Returns masked primary and linked token metadata for the authenticated owner. Token values are never returned by list operations.",
	"swagger.paths.v1_tokens_issue.summary":              "Issue a primary owner token",
	"swagger.paths.v1_tokens_issue.description":          "Creates a new owner and primary token when the caller has no valid token. The raw token is returned in this response only.",
	"swagger.paths.v1_tokens_primary_reveal.summary":     "Reveal the primary owner token",
	"swagger.paths.v1_tokens_primary_reveal.description": "Decrypts and returns the authenticated owner's primary token. Requires the primary token.",
	"swagger.paths.v1_tokens_primary_rotate.summary":     "Rotate the primary owner token",
	"swagger.paths.v1_tokens_primary_rotate.description": "Replaces the authenticated owner's primary token in place; linked tokens remain valid.",
	"swagger.paths.v1_tokens_primary_revoke.summary":     "Revoke the primary owner token",
	"swagger.paths.v1_tokens_primary_revoke.description": "Deletes the authenticated owner, all of its tokens and all owner resources after last-four confirmation.",
	"swagger.paths.v1_tokens_linked_create.summary":      "Create a linked owner token",
	"swagger.paths.v1_tokens_linked_create.description":  "Creates a linked token for the authenticated owner with the supplied name and optional expiry.",
	"swagger.paths.v1_tokens_linked_reveal.summary":      "Reveal a linked owner token",
	"swagger.paths.v1_tokens_linked_reveal.description":  "Decrypts and returns the selected linked token. Requires the owner's primary token.",
	"swagger.paths.v1_tokens_linked_rotate.summary":      "Rotate a linked owner token",
	"swagger.paths.v1_tokens_linked_rotate.description":  "Replaces the selected linked token in place without affecting other owner tokens.",
	"swagger.paths.v1_tokens_linked_update.summary":      "Update a linked owner token",
	"swagger.paths.v1_tokens_linked_update.description":  "Changes the selected linked token's name and expiry.",
	"swagger.paths.v1_tokens_linked_revoke.summary":      "Revoke a linked owner token",
	"swagger.paths.v1_tokens_linked_revoke.description":  "Immediately and permanently revokes the selected linked token.",

	"swagger.common.txt_variant":  "Plain-text variant of the matching endpoint; the .txt suffix forces a text/plain response regardless of the Accept header.",
	"swagger.common.api_mirror":   "JSON mirror of the matching web page, per the web-route to API-route parity rule.",
	"swagger.common.report_intro": "Accepts a browser-generated report and records it in the server log.",

	"swagger.paths.root.summary":               "View the homepage",
	"swagger.paths.root.description":           "Renders the localized homepage and caller lookup details as HTML. The response format is negotiated: the canonical homepage data envelope for Accept: application/json, HTML for browsers, and the echoip-compatible caller IP as plain text for command-line clients.",
	"swagger.paths.json.summary":               "Get full IP info as JSON",
	"swagger.paths.json.description":           "Returns the complete IP record including GeoIP, ASN, reverse DNS and threat classification fields.",
	"swagger.paths.ip.summary":                 "Get your IP as plain text",
	"swagger.paths.ip.description":             "Returns only the caller's IP address, with no surrounding markup.",
	"swagger.paths.ip_txt.summary":             "Get your IP as plain text (.txt)",
	"swagger.paths.ip_lookup.summary":          "Look up a specific IP address",
	"swagger.paths.ip_lookup.description":      "Returns GeoIP, ASN and reverse DNS information for any IPv4 or IPv6 address supplied in the path. Served by the catch-all route, so any unmatched single path segment that parses as an IP address is treated as a lookup.",
	"swagger.paths.country.summary":            "Get country name",
	"swagger.paths.country.description":        "Returns the country name resolved for the caller's IP address.",
	"swagger.paths.country_txt.summary":        "Get country name (.txt)",
	"swagger.paths.country_iso.summary":        "Get country ISO code",
	"swagger.paths.country_iso.description":    "Returns the ISO 3166-1 alpha-2 country code resolved for the caller's IP address.",
	"swagger.paths.country_iso_txt.summary":    "Get country ISO code (.txt)",
	"swagger.paths.city.summary":               "Get city name",
	"swagger.paths.city.description":           "Returns the city name resolved for the caller's IP address.",
	"swagger.paths.city_txt.summary":           "Get city name (.txt)",
	"swagger.paths.coordinates.summary":        "Get coordinates",
	"swagger.paths.coordinates.description":    "Returns the latitude and longitude resolved for the caller's IP address as comma-separated decimal degrees.",
	"swagger.paths.coordinates_txt.summary":    "Get coordinates (.txt)",
	"swagger.paths.asn.summary":                "Get ASN",
	"swagger.paths.asn.description":            "Returns the Autonomous System Number announcing the caller's IP address.",
	"swagger.paths.asn_txt.summary":            "Get ASN (.txt)",
	"swagger.paths.asn_org.summary":            "Get ASN organization",
	"swagger.paths.asn_org.description":        "Returns the organization name that owns the Autonomous System announcing the caller's IP address.",
	"swagger.paths.asn_org_txt.summary":        "Get ASN organization (.txt)",
	"swagger.paths.port_check.summary":         "Check port reachability",
	"swagger.paths.port_check.description":     "Opens a TCP connection from the server back to the caller's IP address on the requested port and reports whether it succeeded.",
	"swagger.paths.healthz.summary":            "Health check",
	"swagger.paths.healthz.description":        "Returns the full server health record: overall status, project identity, build metadata, uptime, mode, enabled features, subsystem checks and request statistics. The format is negotiated: JSON, HTML for browsers, plain text otherwise.",
	"swagger.paths.healthz_root.summary":       "Health check (root alias)",
	"swagger.paths.healthz_root.description":   "Optional root-level alias for /server/healthz, registered only when the root health alias is enabled in server.yml.",
	"swagger.paths.api_healthz.summary":        "Health check (unversioned API alias)",
	"swagger.paths.api_healthz.description":    "Unversioned API alias for the health check. Always returns JSON, with no content negotiation.",
	"swagger.paths.api_healthz_txt.summary":    "Health check (unversioned API alias, .txt)",
	"swagger.paths.static.summary":             "Serve a static asset",
	"swagger.paths.static.description":         "Returns an embedded static asset: stylesheets, scripts, icons, fonts and the vendored Swagger UI files.",
	"swagger.paths.branding_logo.summary":      "Serve the site logo",
	"swagger.paths.branding_logo.description":  "Returns the configured site logo image, cached locally when the logo is configured as a remote URL.",
	"swagger.paths.robots_txt.summary":         "Robots exclusion rules",
	"swagger.paths.robots_txt.description":     "Returns the crawler policy for this server.",
	"swagger.paths.atom_feed.summary":          "Atom syndication feed",
	"swagger.paths.atom_feed.description":      "Returns the Atom 1.0 feed of recent public items; this project currently has no public item stream, so the feed is empty.",
	"swagger.paths.rss_feed.summary":           "RSS syndication feed",
	"swagger.paths.rss_feed.description":       "Returns the RSS 2.0 feed of recent public items; this project currently has no public item stream, so the feed is empty.",
	"swagger.paths.security_txt.summary":       "Security contact policy",
	"swagger.paths.security_txt.description":   "Returns the RFC 9116 security disclosure policy, including the security contact and PGP key location.",
	"swagger.paths.wk_security_txt.summary":    "Security contact policy (well-known)",
	"swagger.paths.wk_pgp_key.summary":         "PGP public key",
	"swagger.paths.wk_pgp_key.description":     "Returns the ASCII-armored PGP public key referenced by the security policy.",
	"swagger.paths.llms_txt.summary":           "Automated agent usage policy",
	"swagger.paths.llms_txt.description":       "Returns the llms.txt policy describing how automated language-model agents may use this service.",
	"swagger.paths.wk_llms_txt.summary":        "Automated agent usage policy (well-known)",
	"swagger.paths.manifest.summary":           "Web application manifest",
	"swagger.paths.manifest.description":       "Returns the progressive web application manifest with the application name, icons, theme colors and display mode.",
	"swagger.paths.service_worker.summary":     "Service worker script",
	"swagger.paths.service_worker.description": "Returns the progressive web application service worker, which caches assets and serves the offline page when the network is unreachable.",
	"swagger.paths.offline.summary":            "Offline fallback page",
	"swagger.paths.offline.description":        "Returns the page the service worker displays when a navigation cannot reach the network.",

	"swagger.paths.docs_swagger.summary":           "Swagger UI",
	"swagger.paths.docs_swagger.description":       "Serves the interactive Swagger user interface, or this OpenAPI document when JSON is requested through the Accept header.",
	"swagger.paths.docs_swagger_theme.summary":     "Swagger theme stylesheet",
	"swagger.paths.docs_swagger_theme.description": "Serves the stylesheet used by the Swagger interface.",
	"swagger.paths.docs_graphql_theme.summary":     "GraphQL theme stylesheet",
	"swagger.paths.docs_graphql_theme.description": "Serves the stylesheet used by the GraphQL explorer.",
	"swagger.paths.theme_css.summary":              "Site theme stylesheet",
	"swagger.paths.theme_css.description":          "Serves the site theme stylesheet.",
	"swagger.paths.api_swagger.summary":            "OpenAPI document",
	"swagger.paths.api_mcp.summary":                "Connect to the MCP endpoint",
	"swagger.paths.api_mcp.description":            "Authenticated JSON-RPC 2.0 endpoint for Model Context Protocol clients.",
	"swagger.paths.mcp_root_alias.summary":         "Connect to the MCP endpoint (root alias)",
	"swagger.paths.mcp_root_alias.description":     "Authenticated JSON-RPC 2.0 alias for the versioned Model Context Protocol endpoint.",
	"swagger.paths.api_swagger.description":        "Returns this OpenAPI 3.0 document as JSON unconditionally, without content negotiation.",
	"swagger.paths.docs_graphql_get.summary":       "GraphQL explorer",
	"swagger.paths.docs_graphql_get.description":   "Executes a read-only GraphQL query supplied in the query parameter. Without query, returns 422 with a GraphQL error response.",
	"swagger.paths.docs_graphql_post.summary":      "Execute a GraphQL query",
	"swagger.paths.docs_graphql_post.description":  "Executes a GraphQL query against the schema that mirrors the REST API. Queries exceeding the depth or alias limits are rejected with a GraphQL-shaped error body.",
	"swagger.paths.api_graphql_get.summary":        "Execute a GraphQL query (unversioned API alias)",
	"swagger.paths.api_graphql_post.summary":       "Execute a GraphQL query (unversioned API alias)",
	"swagger.paths.autodiscover.summary":           "Client autodiscovery",
	"swagger.paths.autodiscover.description":       "Returns the server identity, the published command-line client versions and the minimum client version this server accepts.",
	"swagger.paths.cli_binary.summary":             "Download a command-line client binary",
	"swagger.paths.cli_binary.description":         "Streams the command-line client binary for the requested operating system and architecture.",
	"swagger.paths.cli_binary_v1.summary":          "Download a command-line client binary (API v1)",
	"swagger.paths.cli_binary_v1.description":      "Streams the published command-line client binary for the requested operating system and architecture.",

	"swagger.paths.server_index.summary":                       "Server information index",
	"swagger.paths.server_index.description":                   "Redirects to the server about page.",
	"swagger.paths.server_about.summary":                       "About this server",
	"swagger.paths.server_about.description":                   "Returns the about page describing the service, its version and its operator.",
	"swagger.paths.server_help.summary":                        "Usage help",
	"swagger.paths.server_help.description":                    "Returns the usage page documenting every endpoint with copy-and-paste examples.",
	"swagger.paths.server_help_mcp.summary":                    "MCP connection guide",
	"swagger.paths.server_help_mcp.description":                "Returns the client setup guide for the always-available Model Context Protocol endpoint.",
	"swagger.paths.server_privacy.summary":                     "Privacy policy",
	"swagger.paths.server_privacy.description":                 "Returns the privacy policy, including what is logged, for how long, and the available opt-outs.",
	"swagger.paths.server_contact.summary":                     "Contact page",
	"swagger.paths.server_contact.description":                 "Returns the contact form for reaching the server operator.",
	"swagger.paths.server_contact_post.summary":                "Submit the contact form",
	"swagger.paths.server_contact_post.description":            "Validates and delivers a contact message to the configured operator address.",
	"swagger.paths.server_terms.summary":                       "Terms of service",
	"swagger.paths.server_terms.description":                   "Returns the terms governing use of this service.",
	"swagger.paths.server_security_policy.summary":             "Security disclosure policy",
	"swagger.paths.server_security_policy.description":         "Returns the coordinated disclosure window, in-scope service, exclusions and safe-harbor terms.",
	"swagger.paths.server_security_thanks.summary":             "Security acknowledgments",
	"swagger.paths.server_security_thanks.description":         "Lists researchers who consented to public acknowledgment.",
	"swagger.paths.server_security_report_status.summary":      "Check security report status",
	"swagger.paths.server_security_report_status.description":  "Shows current triage status using the one-shot token from the acknowledgment email.",
	"swagger.paths.server_consent.summary":                     "Record cookie consent",
	"swagger.paths.server_consent.description":                 "Stores the visitor's cookie consent choice in a browser cookie. Consent is per-browser and is never persisted server-side.",
	"swagger.paths.server_ccpa.summary":                        "Record a CCPA opt-out",
	"swagger.paths.server_ccpa.description":                    "Stores the visitor's CCPA do-not-sell opt-out in a browser cookie.",
	"swagger.paths.server_preferences.summary":                 "Preferences page",
	"swagger.paths.server_preferences.description":             "Returns the preferences page for choosing a theme and a locale.",
	"swagger.paths.server_preferences_post.summary":            "Update preferences",
	"swagger.paths.server_preferences_post.description":        "Validates the submitted theme and locale and stores them as browser cookies.",
	"swagger.paths.server_preferences_sync.summary":            "Sync preferences",
	"swagger.paths.server_preferences_sync.description":        "Exports guest preferences or imports a preference code.",
	"swagger.paths.server_preferences_sync_post.summary":       "Import preferences",
	"swagger.paths.server_preferences_sync_post.description":   "Applies validated guest preferences from the submitted code and redirects.",
	"swagger.paths.server_preferences_sync_import.summary":     "Import preferences",
	"swagger.paths.server_preferences_sync_import.description": "Applies validated guest preferences and redirects without retaining the code in the visible URL.",
	"swagger.paths.announcements_dismiss.summary":              "Dismiss an announcement",
	"swagger.paths.announcements_dismiss.description":          "Marks a site announcement as dismissed for this browser.",

	"swagger.paths.v1_info.summary":                        "API discovery document (API v1)",
	"swagger.paths.v1_info.description":                    "Returns the same version and service discovery envelope as /api/autodiscover.",
	"swagger.paths.v1_homepage.summary":                    "Get homepage content (API v1)",
	"swagger.paths.v1_homepage.description":                "Returns the localized title, description and sections rendered by the homepage.",
	"swagger.paths.v1_ip.summary":                          "Get your IP (API v1)",
	"swagger.paths.v1_ip.description":                      "Returns only the caller's IP address.",
	"swagger.paths.v1_ip_lookup.summary":                   "Look up a specific IP (API v1)",
	"swagger.paths.v1_ip_lookup.description":               "Returns GeoIP, ASN and reverse DNS information for any IPv4 or IPv6 address.",
	"swagger.paths.v1_country.summary":                     "Get country (API v1)",
	"swagger.paths.v1_country.description":                 "Returns the country name resolved for the caller's IP address.",
	"swagger.paths.v1_city.summary":                        "Get city (API v1)",
	"swagger.paths.v1_city.description":                    "Returns the city name resolved for the caller's IP address.",
	"swagger.paths.v1_asn.summary":                         "Get ASN (API v1)",
	"swagger.paths.v1_asn.description":                     "Returns the Autonomous System Number announcing the caller's IP address.",
	"swagger.paths.v1_healthz.summary":                     "Health check (API v1)",
	"swagger.paths.v1_healthz.description":                 "Returns the full server health record as JSON. Always JSON, with no content negotiation.",
	"swagger.paths.v1_healthz_txt.summary":                 "Health check (API v1, .txt)",
	"swagger.paths.v1_version.summary":                     "Get build version",
	"swagger.paths.v1_version.description":                 "Returns the running version, the source commit and the build date.",
	"swagger.paths.v1_about.summary":                       "About this server (API v1)",
	"swagger.paths.v1_help.summary":                        "Usage help (API v1)",
	"swagger.paths.v1_help_mcp.summary":                    "MCP connection help (API v1)",
	"swagger.paths.v1_privacy.summary":                     "Privacy policy (API v1)",
	"swagger.paths.v1_dpo.summary":                         "DPO contact details (API v1)",
	"swagger.paths.v1_terms.summary":                       "Terms of service (API v1)",
	"swagger.paths.v1_security_policy.summary":             "Security disclosure policy (API v1)",
	"swagger.paths.v1_security_thanks.summary":             "Security acknowledgments (API v1)",
	"swagger.paths.v1_contact.summary":                     "Submit the contact form (API v1)",
	"swagger.paths.v1_contact.description":                 "Validates and delivers a contact message, returning the result as JSON.",
	"swagger.paths.v1_contact_get.summary":                 "Get contact form definition (API v1)",
	"swagger.paths.v1_contact_get.description":             "Returns the public contact form fields, captcha descriptor, security URL and abuse contact address.",
	"swagger.paths.v1_auth_check.summary":                  "Validate bearer token (API v1)",
	"swagger.paths.v1_auth_check.description":              "Accepts an operator or active owner Authorization: Bearer token. Returns kind operator or owner when valid and 401 otherwise; the token is never returned.",
	"swagger.paths.v1_mcp.summary":                         "Connect to the MCP endpoint",
	"swagger.paths.v1_mcp.description":                     "Authenticated JSON-RPC 2.0 endpoint for Model Context Protocol clients.",
	"swagger.paths.v1_preferences.summary":                 "Get preferences (API v1)",
	"swagger.paths.v1_preferences.description":             "Returns the theme, locale and application preferences currently stored in the caller's cookies.",
	"swagger.paths.v1_preferences_update.summary":          "Update preferences (API v1)",
	"swagger.paths.v1_preferences_update.description":      "Validates the submitted theme, stores it as a browser cookie and returns the updated preferences.",
	"swagger.paths.v1_preferences_sync.summary":            "Sync preferences (API v1)",
	"swagger.paths.v1_preferences_sync.description":        "Returns the current guest preferences as a full import URL and a short base64url code.",
	"swagger.paths.v1_preferences_sync_import.summary":     "Import preferences (API v1)",
	"swagger.paths.v1_preferences_sync_import.description": "Decodes and validates preference values and sets matching cookies.",
	"swagger.paths.v1_swagger.summary":                     "OpenAPI document (API v1)",
	"swagger.paths.v1_swagger.description":                 "Returns this OpenAPI 3.0 document as JSON from the versioned API path.",
	"swagger.paths.v1_graphql_get.summary":                 "Execute a GraphQL query (API v1)",
	"swagger.paths.v1_graphql_post.summary":                "Execute a GraphQL query (API v1)",
	"swagger.paths.v1_json.summary":                        "Get full IP info as JSON (API v1)",
	"swagger.paths.v1_json.description":                    "Returns the complete IP record as JSON, the API mirror of /json.",
	"swagger.paths.v1_country_iso.summary":                 "Get country ISO code (API v1)",
	"swagger.paths.v1_country_iso.description":             "Returns the ISO 3166-1 alpha-2 country code resolved for the caller's IP address.",
	"swagger.paths.v1_coordinates.summary":                 "Get coordinates (API v1)",
	"swagger.paths.v1_coordinates.description":             "Returns the latitude and longitude resolved for the caller's IP address as comma-separated decimal degrees.",
	"swagger.paths.v1_asn_org.summary":                     "Get ASN organization (API v1)",
	"swagger.paths.v1_asn_org.description":                 "Returns the organization name that owns the Autonomous System announcing the caller's IP address.",
	"swagger.paths.v1_port_check.summary":                  "Check port reachability (API v1)",
	"swagger.paths.v1_port_check.description":              "Opens a TCP connection from the server back to the caller's IP address on the requested port and reports whether it succeeded.",
	"swagger.paths.v1_consent.summary":                     "Record cookie consent (API v1)",
	"swagger.paths.v1_consent.description":                 "Stores the visitor's cookie consent choice in a browser cookie and answers 204 with no body.",
	"swagger.paths.v1_ccpa.summary":                        "Record a CCPA opt-out (API v1)",
	"swagger.paths.v1_ccpa.description":                    "Stores the visitor's CCPA do-not-sell opt-out in a browser cookie and answers 204 with no body.",
	"swagger.paths.v1_dismiss.summary":                     "Dismiss an announcement (API v1)",
	"swagger.paths.v1_dismiss.description":                 "Marks a site announcement as dismissed for this browser and answers 204 with no body.",
	"swagger.paths.sitemap.summary":                        "Sitemap",
	"swagger.paths.sitemap.description":                    "Returns the search-engine sitemap listing every public page of this server.",

	"swagger.paths.report_csp.summary":         "Content Security Policy report",
	"swagger.paths.report_nel.summary":         "Network Error Logging report",
	"swagger.paths.report_default.summary":     "Default reporting endpoint",
	"swagger.paths.report_browser.summary":     "Browser report intake",
	"swagger.paths.report_browser.description": "Accepts CSP reports at csp, NEL reports at nel, and modern default-group reports (including deprecation, intervention, crash and other report types) at default. Logs sanitized metadata only and returns 204 without a response body.",
}

// tr returns the localized string for key, falling back to the English default
// declared in swaggerDefaults when the locale files do not define it yet.
// i18n.Translate echoes the key back when it is missing, which is the signal
// used here to fall through to the default.
func tr(lang, key string) string {
	if v := i18n.Translate(lang, key); v != "" && v != key {
		return v
	}
	return swaggerDefaults[key]
}

// apiErr declares a non-2xx response documented for an operation. slug selects
// the swagger.responses.<slug> description key.
type apiErr struct {
	code string
	slug string
}

type routeDoc = Route

// RouteDefinition remains an alias for callers migrating to Route.
type RouteDefinition = Route

// APIV1RouteDefinitions returns the versioned API operations from the same
// catalogue used to generate OpenAPI, MCP tools, and llms.txt.

func APIRouteDefinitions(handlers ...APIHandlers) []RouteDefinition {
	return APIRouteDefinitionsForLocale("en", handlers...)
}

// APIRouteDefinitionsForLocale returns public API routes with localized
// summaries, descriptions, and parameter text for schema consumers.
func APIRouteDefinitionsForLocale(lang string, handlers ...APIHandlers) []RouteDefinition {
	var definitions []RouteDefinition
	for _, doc := range routeRegistry(lang, handlers...) {
		if doc.Kind != "api" || doc.Internal {
			continue
		}
		definitions = append(definitions, doc)
	}
	return definitions
}

// LocalizeRouteDefinitions overlays translated text from the route catalog
// while preserving the mounted handlers and runtime metadata of the input.
func LocalizeRouteDefinitions(lang string, routes []Route) []Route {
	localizedByID := make(map[string]Route)
	for _, route := range routeRegistry(lang) {
		localizedByID[route.OperationID] = route
	}
	localized := append([]Route(nil), routes...)
	for index, route := range localized {
		catalogRoute, exists := localizedByID[route.OperationID]
		if !exists {
			continue
		}
		route.Description = catalogRoute.Description
		route.Parameters = append([]Parameter(nil), catalogRoute.Parameters...)
		localized[index] = route
	}
	return localized
}

func APIV1RouteDefinitions(handlers ...APIHandlers) []RouteDefinition {
	var definitions []RouteDefinition
	for _, route := range APIRouteDefinitions(handlers...) {
		if strings.HasPrefix(route.Path, "/api/v1") {
			definitions = append(definitions, route)
		}
	}
	return definitions
}

// LLMRouteDefinitions returns public API operations, echoip-compatible lookup
// operations, and the public server pages required by AI.md. It derives each
// endpoint from the shared route declarations.
func LLMRouteDefinitions() []RouteDefinition {
	var definitions []RouteDefinition
	for _, route := range routeRegistry("en") {
		if route.Internal || !route.Listed {
			continue
		}
		apiRoute := strings.HasPrefix(route.Path, "/api/") || route.Path == "/mcp"
		echoipRoute := route.tagSlug == "ip_lookup" || route.tagSlug == "geoip"
		discoveryPage := route.Path == "/server/healthz" || route.Path == "/server/about"
		if apiRoute || route.Kind == "compatibility" || echoipRoute || discoveryPage {
			definitions = append(definitions, route)
		}
	}
	return definitions
}

// RuntimeRouteDefinitions returns the handler-bearing route values from the
// same declarations used to generate OpenAPI.
func RuntimeRouteDefinitions(handlers ...APIHandlers) []RouteDefinition {
	var definitions []RouteDefinition
	for _, route := range routeRegistry("en", handlers...) {
		if route.Handler == nil {
			continue
		}
		definitions = append(definitions, route)
	}
	return definitions
}

func routeSummary(doc routeDoc) string {
	key := doc.summaryKey
	if key == "" {
		key = doc.id
	}
	return tr("en", "swagger.paths."+key+".summary")
}

func routeAuth(doc routeDoc) string {
	if doc.requiresAuth {
		return "token"
	}
	return "none"
}

// param builds a documented parameter whose description comes from the
// swagger.params.<slug> key.
func param(lang, name, in, slug string, required bool, schema *Schema) Parameter {
	return Parameter{
		Name:        name,
		In:          in,
		Description: tr(lang, "swagger.params."+slug),
		Required:    required,
		Schema:      schema,
	}
}

// jsonRef returns response content referencing a named component schema.
func jsonRef(name string) map[string]MediaType {
	return map[string]MediaType{
		"application/json": {Schema: &Schema{Ref: "#/components/schemas/" + name}},
	}
}

func jsonSchema(schema *Schema) map[string]MediaType {
	return map[string]MediaType{"application/json": {Schema: schema}}
}

func graphqlResponseContent() map[string]MediaType {
	return map[string]MediaType{
		"application/graphql-response+json": {Schema: &Schema{Ref: "#/components/schemas/GraphQLResponse"}},
	}
}

// jsonObject returns response content for a free-form JSON object body.
func jsonObject() map[string]MediaType {
	return map[string]MediaType{
		"application/json": {Schema: &Schema{Type: "object"}},
	}
}

func graphQLObject(properties map[string]Schema, required ...string) *Schema {
	return &Schema{Type: "object", Properties: properties, Required: required}
}

func successResponseSchema(data *Schema) *Schema {
	return graphQLObject(map[string]Schema{
		"ok":   {Type: "boolean"},
		"data": *data,
	}, "ok", "data")
}

// textPlain returns response content for a plain text body.
func textPlain(example string) map[string]MediaType {
	return map[string]MediaType{
		"text/plain": {Schema: &Schema{Type: "string", Example: example}},
	}
}

// htmlPage returns response content for an HTML page body.
func htmlPage() map[string]MediaType {
	return map[string]MediaType{
		"text/html": {Schema: &Schema{Type: "string"}},
	}
}

func negotiatedPreferences() map[string]MediaType {
	return map[string]MediaType{
		"application/json": {Schema: &Schema{Ref: "#/components/schemas/PreferencesExportResponse"}},
		"text/plain":       {Schema: &Schema{Type: "string", Example: "URL: https://host/server/preferences/sync/import?lang=en&theme=dark\nCode: bGFuZz1lbiZ0aGVtZT1kYXJr\n"}},
		"text/html":        {Schema: &Schema{Type: "string"}},
	}
}

func negotiatedPreferencesCurrent() map[string]MediaType {
	return map[string]MediaType{
		"application/json": {Schema: &Schema{Ref: "#/components/schemas/PreferencesResponse"}},
		"text/plain":       {Schema: &Schema{Type: "string"}},
		"text/html":        {Schema: &Schema{Type: "string"}},
	}
}

// negotiatedHealth returns the content map for the content-negotiating health
// endpoints, which answer with JSON, HTML or plain text depending on Accept.
func negotiatedHealth() map[string]MediaType {
	return map[string]MediaType{
		"application/json": {Schema: &Schema{Ref: "#/components/schemas/HealthResponse"}},
		"text/plain":       {Schema: &Schema{Type: "string", Example: "healthy"}},
		"text/html":        {Schema: &Schema{Type: "string"}},
	}
}

func negotiatedHomepage() map[string]MediaType {
	return map[string]MediaType{
		"application/json": {Schema: &Schema{Ref: "#/components/schemas/HomepageEnvelope"}},
		"text/plain":       {Schema: &Schema{Type: "string", Example: "203.0.113.42"}},
		"text/html":        {Schema: &Schema{Type: "string"}},
	}
}

// binaryStream returns response content for an opaque binary body.
func binaryStream() map[string]MediaType {
	return map[string]MediaType{
		"application/octet-stream": {Schema: &Schema{Type: "string"}},
	}
}

// assetContent returns response content for an embedded static asset, whose
// media type varies with the requested file.
func assetContent() map[string]MediaType {
	return map[string]MediaType{
		"*/*": {Schema: &Schema{Type: "string"}},
	}
}

// xmlDocument returns response content for an XML body.
func xmlDocument() map[string]MediaType {
	return map[string]MediaType{
		"application/xml": {Schema: &Schema{Type: "string"}},
	}
}

// scriptContent returns response content for a JavaScript body.
func scriptContent() map[string]MediaType {
	return map[string]MediaType{
		"text/javascript": {Schema: &Schema{Type: "string"}},
	}
}

// stringSchema is the shared schema for string parameters.
func stringSchema() *Schema { return &Schema{Type: "string"} }

// intSchema is the shared schema for integer parameters.
func intSchema() *Schema { return &Schema{Type: "integer"} }

// txtVariantKey is the shared description key used by every `.txt` alias route.
const txtVariantKey = "swagger.common.txt_variant"

// apiMirrorKey is the shared description key used by the `/api/v1` JSON mirrors
// of the public web pages.
const apiMirrorKey = "swagger.common.api_mirror"

// reportIntroKey is the shared description key used by the browser reporting
// endpoints, which differ only in the report type they accept.
const reportIntroKey = "swagger.common.report_intro"

// routeRegistry returns the shared route values used for HTTP registration,
// documentation, discovery and GraphQL adapters. Internal routes are filtered
// from every public representation.
func routeRegistry(lang string, handlers ...APIHandlers) []Route {
	var h APIHandlers
	if len(handlers) > 0 {
		h = handlers[0]
	}
	ipQuery := []Parameter{param(lang, "ip", "query", "ip_query", false, stringSchema())}
	graphqlQuery := []Parameter{
		param(lang, "query", "query", "graphql_query", true, stringSchema()),
		param(lang, "variables", "query", "graphql_variables", false, stringSchema()),
		param(lang, "operationName", "query", "graphql_operation_name", false, stringSchema()),
	}
	ipPath := []Parameter{param(lang, "ip", "path", "ip_path", true, stringSchema())}
	prefsQuery := []Parameter{
		param(lang, "theme", "query", "theme_query", false, stringSchema()),
		param(lang, "lang", "query", "lang_query", false, stringSchema()),
		param(lang, "code", "query", "code_query", false, stringSchema()),
		param(lang, "ipgaze_pref_widget", "query", "ipgaze_pref_widget_query", false, stringSchema()),
	}
	discoverySchema := graphQLObject(map[string]Schema{
		"name": {Type: "string"}, "version": {Type: "string"},
		"api":  {Type: "object", Properties: map[string]Schema{"current_version": {Type: "string"}}},
		"urls": {Type: "array", Items: stringSchema()}, "onion": {Type: "string"}, "i2p": {Type: "string"},
		"cli_versions":    {Type: "object", AdditionalProperties: graphQLObject(map[string]Schema{"version": {Type: "string"}, "sha256": {Type: "string"}})},
		"cli_min_version": {Type: "string"},
	}, "name", "version", "api", "urls", "cli_versions")
	homepageSchema := graphQLObject(map[string]Schema{
		"title": {Type: "string"}, "description": {Type: "string"}, "badge": *graphQLObject(map[string]Schema{"label": {Type: "string"}, "status": {Type: "string"}}),
		"lead_component": {Type: "string"},
		"actions":        {Type: "array", Items: graphQLObject(map[string]Schema{"id": {Type: "string"}, "label": {Type: "string"}, "url": {Type: "string"}, "primary": {Type: "boolean"}})},
		"stats":          {Type: "array", Items: graphQLObject(map[string]Schema{"id": {Type: "string"}, "label": {Type: "string"}, "value": {Type: "string"}})},
		"sections": {Type: "array", Items: graphQLObject(map[string]Schema{
			"id": {Type: "string"}, "title": {Type: "string"}, "description": {Type: "string"}, "component": {Type: "string"},
			"items":    {Type: "array", Items: graphQLObject(map[string]Schema{"id": {Type: "string"}, "label": {Type: "string"}, "url": {Type: "string"}, "description": {Type: "string"}})},
			"commands": {Type: "array", Items: graphQLObject(map[string]Schema{"id": {Type: "string"}, "lang": {Type: "string"}, "command": {Type: "string"}})},
		})},
	}, "title", "description", "actions", "stats", "sections")
	aboutSchema := graphQLObject(map[string]Schema{
		"title": {Type: "string"}, "content": {Type: "string"}, "format": {Type: "string"}, "name": {Type: "string"},
		"tagline": {Type: "string"}, "description": {Type: "string"}, "version": {Type: "string"}, "build_date": {Type: "string"},
		"features": {Type: "array", Items: stringSchema()},
		"links":    {Type: "object", Properties: map[string]Schema{"website": {Type: "string"}, "repository": {Type: "string"}, "docs": {Type: "string"}}},
	}, "title", "content", "format", "name", "description", "version", "features", "links")
	helpSchema := graphQLObject(map[string]Schema{
		"title": {Type: "string"}, "content": {Type: "string"}, "format": {Type: "string"},
		"pages": {Type: "array", Items: graphQLObject(map[string]Schema{"path": {Type: "string"}, "title": {Type: "string"}})},
	}, "title", "content", "format", "pages")
	helpMcpSchema := graphQLObject(map[string]Schema{
		"enabled": {Type: "boolean"}, "url": {Type: "string"}, "aliases": {Type: "array", Items: stringSchema()},
		"auth":    {Type: "object", Properties: map[string]Schema{"scheme": {Type: "string"}}},
		"tools":   {Type: "array", Items: graphQLObject(map[string]Schema{"name": {Type: "string"}, "description": {Type: "string"}})},
		"project": {Type: "string"},
	}, "enabled", "url", "aliases", "auth", "tools", "project")
	privacySchema := graphQLObject(map[string]Schema{
		"extension": {Type: "string"},
		"summary":   {Type: "object", Properties: map[string]Schema{"data_stored_on_server": {Type: "boolean"}, "data_sold": {Type: "boolean"}, "user_control": {Type: "boolean"}}},
		"cookies": {Type: "object", Properties: map[string]Schema{
			"essential":   {Type: "object", Properties: map[string]Schema{"enabled": {Type: "boolean"}, "description": {Type: "string"}}},
			"preferences": {Type: "object", Properties: map[string]Schema{"enabled": {Type: "boolean"}, "description": {Type: "string"}}},
			"analytics":   {Type: "object", Properties: map[string]Schema{"enabled": {Type: "boolean"}, "description": {Type: "string"}}},
		}},
		"data":        {Type: "object", Properties: map[string]Schema{"sold": {Type: "boolean"}, "stored_on_server": {Type: "boolean"}, "sharing": {Type: "array", Items: graphQLObject(map[string]Schema{"condition": {Type: "string"}, "when": {Type: "string"}, "data": {Type: "string"}})}}},
		"tracking":    {Type: "object", Properties: map[string]Schema{"enabled": {Type: "boolean"}, "type": {Type: "string"}, "type_name": {Type: "string"}}},
		"retention":   {Type: "object", Properties: map[string]Schema{"period": {Type: "string"}, "export_available": {Type: "boolean"}, "deletion_available": {Type: "boolean"}}},
		"third_party": {Type: "object", Properties: map[string]Schema{"services": {Type: "array", Items: graphQLObject(map[string]Schema{"name": {Type: "string"}, "purpose": {Type: "string"}, "data_sent": {Type: "string"}, "policy_url": {Type: "string"}})}}},
		"ccpa":        {Type: "object", Properties: map[string]Schema{"applicable": {Type: "boolean"}, "opt_out_url": {Type: "string"}, "user_opted_out": {Type: "boolean"}}},
		"content":     {Type: "object", Properties: map[string]Schema{"consent_message": {Type: "string"}, "data_usage": {Type: "string"}}},
	}, "summary", "cookies", "data", "tracking", "retention", "third_party", "ccpa", "content")
	termsSchema := graphQLObject(map[string]Schema{
		"title": {Type: "string"}, "content": {Type: "string"}, "format": {Type: "string"}, "last_updated": {Type: "string"},
		"sections": {Type: "array", Items: graphQLObject(map[string]Schema{"title": {Type: "string"}, "content": {Type: "string"}})},
	}, "title", "content", "format", "sections", "last_updated")
	securitySchema := graphQLObject(map[string]Schema{
		"security_email": {Type: "string"}, "policy_url": {Type: "string"}, "security_txt": {Type: "string"}, "report_url": {Type: "string"},
		"report_form_url": {Type: "string"}, "abuse_report_url": {Type: "string"}, "expires": {Type: "string"}, "encryption_url": {Type: "string"}, "fingerprint": {Type: "string"},
		"reporting_channels": {Type: "array", Items: graphQLObject(map[string]Schema{"type": {Type: "string"}, "url": {Type: "string"}})},
	}, "policy_url", "security_txt", "report_url", "expires", "reporting_channels")
	securityPolicySchema := graphQLObject(map[string]Schema{
		"disclosure_window": {Type: "string"}, "in_scope": {Type: "array", Items: stringSchema()}, "out_of_scope": {Type: "array", Items: stringSchema()},
		"safe_harbor": {Type: "string"}, "policy_markdown": {Type: "string"},
	}, "disclosure_window", "in_scope", "out_of_scope", "safe_harbor")
	securityThanksSchema := graphQLObject(map[string]Schema{
		"entries": {Type: "array", Items: graphQLObject(map[string]Schema{"credit": {Type: "string"}, "date": {Type: "string"}, "severity": {Type: "string"}})},
	}, "entries")
	ipResponseSchema := graphQLObject(map[string]Schema{
		"ip": {Type: "string"}, "ip_decimal": {Type: "integer"}, "country": {Type: "string"}, "country_iso": {Type: "string"}, "country_eu": {Type: "boolean"},
		"region_name": {Type: "string"}, "region_code": {Type: "string"}, "metro_code": {Type: "integer"}, "zip_code": {Type: "string"}, "city": {Type: "string"},
		"latitude": {Type: "number"}, "longitude": {Type: "number"}, "time_zone": {Type: "string"}, "asn": {Type: "string"}, "asn_org": {Type: "string"},
		"hostname": {Type: "string"}, "user_agent": {Type: "object", Properties: map[string]Schema{"product": {Type: "string"}, "version": {Type: "string"}, "raw_value": {Type: "string"}}},
		"is_vpn": {Type: "boolean"}, "is_proxy": {Type: "boolean"}, "is_tor": {Type: "boolean"}, "is_tor_hidden_service": {Type: "boolean"},
	})

	docs := []routeDoc{
		{path: "/", method: "get", id: "root", tagSlug: "ip_lookup", okSlug: "json_object", content: negotiatedHomepage(), Response: model.HomepageEnvelope{}, Handler: h.Root},
		{Kind: "compatibility", path: "/json", method: "get", id: "json", tagSlug: "ip_lookup", params: ipQuery, okSlug: "ip_info", content: jsonRef("IPResponse"), Handler: h.JSONRoot},
		{Kind: "compatibility", path: "/ip", method: "get", id: "ip", tagSlug: "ip_lookup", okSlug: "text_value", content: textPlain("203.0.113.42"), Handler: h.IPRoot},
		{Kind: "compatibility", path: "/ip.txt", method: "get", id: "ip_txt", descKey: txtVariantKey, tagSlug: "ip_lookup", okSlug: "text_value", content: textPlain("203.0.113.42"), Handler: h.IPTxtRoot},
		{Kind: "compatibility", path: "/{ip}", method: "get", id: "ip_lookup", tagSlug: "ip_lookup", params: ipPath, okSlug: "ip_info", content: jsonRef("IPResponse"), errs: []apiErr{{"400", "invalid_ip"}, {"404", "not_found"}}, Handler: h.IPLookupRoot},
		{Kind: "compatibility", path: "/country", method: "get", id: "country", tagSlug: "geoip", okSlug: "text_value", content: textPlain("United States"), Handler: h.CountryRoot},
		{Kind: "compatibility", path: "/country.txt", method: "get", id: "country_txt", descKey: txtVariantKey, tagSlug: "geoip", okSlug: "text_value", content: textPlain("United States"), Handler: h.CountryTxtRoot},
		{Kind: "compatibility", path: "/country-iso", method: "get", id: "country_iso", tagSlug: "geoip", okSlug: "text_value", content: textPlain("US"), Handler: h.CountryISORoot},
		{Kind: "compatibility", path: "/country-iso.txt", method: "get", id: "country_iso_txt", descKey: txtVariantKey, tagSlug: "geoip", okSlug: "text_value", content: textPlain("US"), Handler: h.CountryISOTxtRoot},
		{Kind: "compatibility", path: "/city", method: "get", id: "city", tagSlug: "geoip", okSlug: "text_value", content: textPlain("Mountain View"), Handler: h.CityRoot},
		{Kind: "compatibility", path: "/city.txt", method: "get", id: "city_txt", descKey: txtVariantKey, tagSlug: "geoip", okSlug: "text_value", content: textPlain("Mountain View"), Handler: h.CityTxtRoot},
		{Kind: "compatibility", path: "/coordinates", method: "get", id: "coordinates", tagSlug: "geoip", okSlug: "text_value", content: textPlain("37.422300,-122.084000"), Handler: h.CoordinatesRoot},
		{Kind: "compatibility", path: "/coordinates.txt", method: "get", id: "coordinates_txt", descKey: txtVariantKey, tagSlug: "geoip", okSlug: "text_value", content: textPlain("37.422300,-122.084000"), Handler: h.CoordinatesTxtRoot},
		{Kind: "compatibility", path: "/asn", method: "get", id: "asn", tagSlug: "geoip", okSlug: "text_value", content: textPlain("AS15169"), Handler: h.ASNRoot},
		{Kind: "compatibility", path: "/asn.txt", method: "get", id: "asn_txt", descKey: txtVariantKey, tagSlug: "geoip", okSlug: "text_value", content: textPlain("AS15169"), Handler: h.ASNTxtRoot},
		{Kind: "compatibility", path: "/asn-org", method: "get", id: "asn_org", tagSlug: "geoip", okSlug: "text_value", content: textPlain("Google LLC"), Handler: h.ASNOrgRoot},
		{Kind: "compatibility", path: "/asn-org.txt", method: "get", id: "asn_org_txt", descKey: txtVariantKey, tagSlug: "geoip", okSlug: "text_value", content: textPlain("Google LLC"), Handler: h.ASNOrgTxtRoot},

		{path: "/server/healthz", method: "get", id: "healthz", tagSlug: "system", okSlug: "health", content: negotiatedHealth(), errs: []apiErr{{"503", "unavailable"}}, Handler: h.ServerHealth},
		{path: "/healthz", method: "get", id: "healthz_root", tagSlug: "system", okSlug: "health", content: negotiatedHealth(), errs: []apiErr{{"503", "unavailable"}}, Handler: h.ServerHealthRoot, MountedWhen: "healthz.root.enabled"},
		{path: "/api/healthz", method: "get", id: "api_healthz", tagSlug: "system", okSlug: "health", content: jsonRef("HealthResponse"), errs: []apiErr{{"503", "unavailable"}}, Response: model.HealthResponse{}, GraphQLField: "health", Handler: h.Healthz},
		{path: "/api/healthz.txt", method: "get", id: "api_healthz_txt", descKey: txtVariantKey, tagSlug: "system", okSlug: "health", content: textPlain("healthy"), errs: []apiErr{{"503", "unavailable"}}, Response: model.HealthResponse{}, GraphQLField: "health", Handler: h.HealthzText},

		{path: "/static/{path}", runtimePath: "/static/*", method: "get", id: "static", tagSlug: "assets", params: []Parameter{param(lang, "path", "path", "asset_path", true, stringSchema())}, okSlug: "asset", content: assetContent(), errs: []apiErr{{"404", "not_found"}}, Handler: h.Static},
		{path: "/theme.css", method: "get", id: "theme_css", tagSlug: "assets", okSlug: "asset", content: textPlain(""), Handler: h.ThemeCSS, listedSet: true},
		{path: "/branding/logo", method: "get", id: "branding_logo", tagSlug: "assets", okSlug: "asset", content: assetContent(), Handler: h.BrandingLogo},
		{path: "/api/v1/cli/binaries/{filename}", method: "get", id: "cli_binary_v1", tagSlug: "assets", params: []Parameter{param(lang, "filename", "path", "filename_path", true, stringSchema())}, okSlug: "binary", content: binaryStream(), errs: []apiErr{{"404", "not_found"}}, Binary: "application/octet-stream", Handler: h.CLIBinary},
		{path: "/cli/binaries/{filename}", method: "get", id: "cli_binary", tagSlug: "assets", params: []Parameter{param(lang, "filename", "path", "filename_path", true, stringSchema())}, okSlug: "binary", content: binaryStream(), errs: []apiErr{{"404", "not_found"}}, Binary: "application/octet-stream", Handler: h.CLIBinary},

		{path: "/robots.txt", method: "get", id: "robots_txt", tagSlug: "well_known", okSlug: "text_value", content: textPlain("User-agent: *"), Handler: h.Robots},
		{path: "/sitemap.xml", method: "get", id: "sitemap", tagSlug: "well_known", okSlug: "sitemap", content: xmlDocument(), Handler: h.Sitemap},
		{path: "/sitemap-{n}.xml", runtimePath: "/sitemap-*", method: "get", id: "sitemap_file", tagSlug: "well_known", params: []Parameter{param("en", "n", "path", "sitemap_file_number", true, intSchema())}, okSlug: "sitemap", content: xmlDocument(), errs: []apiErr{{"404", "not_found"}}, Handler: h.SitemapFile},
		{path: "/feed.xml", method: "get", id: "atom_feed", tagSlug: "well_known", okSlug: "feed", content: xmlDocument(), Handler: h.AtomFeed},
		{path: "/rss.xml", method: "get", id: "rss_feed", tagSlug: "well_known", okSlug: "feed", content: xmlDocument(), Handler: h.RSSFeed},
		{path: "/favicon.ico", method: "get", id: "favicon", tagSlug: "well_known", okSlug: "asset", content: assetContent(), Handler: h.Favicon},
		{path: "/.well-known/security.txt", method: "get", id: "wk_security_txt", descKey: "swagger.paths.security_txt.description", tagSlug: "well_known", okSlug: "text_value", content: textPlain("Contact: mailto:security@example.com"), Handler: h.SecurityTxt},
		{path: "/.well-known/pgp-key.asc", method: "get", id: "wk_pgp_key", tagSlug: "well_known", okSlug: "text_value", content: textPlain("-----BEGIN PGP PUBLIC KEY BLOCK-----"), Handler: h.PGPKey, MountedWhen: "security report PGP keypair exists"},
		{path: "/llms.txt", method: "get", id: "llms_txt", tagSlug: "well_known", okSlug: "text_value", content: textPlain("# IPGaze"), Handler: h.LLMsTxt},
		{path: "/.well-known/llms.txt", method: "get", id: "wk_llms_txt", descKey: "swagger.paths.llms_txt.description", tagSlug: "well_known", okSlug: "text_value", content: textPlain("# IPGaze"), Handler: h.WellKnownLLMsTxt},
		{path: "/manifest.json", method: "get", id: "manifest", tagSlug: "well_known", okSlug: "manifest", content: jsonObject(), Handler: h.Manifest},
		{path: "/sw.js", method: "get", id: "service_worker", tagSlug: "well_known", okSlug: "script", content: scriptContent(), Handler: h.ServiceWorker},
		{path: "/server/tracking.js", method: "get", id: "server_tracking_script", tagSlug: "assets", okSlug: "script", content: scriptContent(), errs: []apiErr{{"404", "not_found"}}, Handler: h.ServerTrackingScript},

		{path: "/server/docs/swagger", method: "get", id: "docs_swagger", tagSlug: "documentation", okSlug: "html_page", content: htmlPage(), Handler: h.ServerSwagger},
		{path: "/server/docs/swagger/theme.css", method: "get", id: "docs_swagger_theme", tagSlug: "assets", okSlug: "asset", content: textPlain(""), Handler: h.ServerSwagger, listedSet: true},
		{path: "/api/swagger", method: "get", id: "api_swagger", tagSlug: "documentation", okSlug: "spec", content: jsonObject(), Handler: h.SwaggerAlias},
		{path: "/server/docs/graphql", method: "get", id: "docs_graphql_get", tagSlug: "documentation", okSlug: "html_page", content: htmlPage(), Handler: h.ServerGraphQLGet},
		{path: "/server/docs/graphql/theme.css", method: "get", id: "docs_graphql_theme", tagSlug: "assets", okSlug: "asset", content: textPlain(""), Handler: h.ServerGraphQLGet, listedSet: true},
		{path: "/api/graphql", method: "get", id: "api_graphql_get", descKey: "swagger.paths.docs_graphql_get.description", tagSlug: "documentation", params: graphqlQuery, okSlug: "graphql", content: jsonRef("GraphQLResponse"), errs: []apiErr{{"422", "unprocessable"}}, errorContent: map[string]map[string]MediaType{"422": graphqlResponseContent()}, Handler: h.GraphQLGetAlias},
		{path: "/api/graphql", method: "post", id: "api_graphql_post", descKey: "swagger.paths.docs_graphql_post.description", tagSlug: "documentation", okSlug: "graphql", content: jsonRef("GraphQLResponse"), bodySlug: "graphql", bodySchema: &Schema{Ref: "#/components/schemas/GraphQLRequest"}, errs: []apiErr{{"400", "bad_request"}}, Handler: h.GraphQLPostAlias},
		{path: "/api/mcp", method: "post", id: "api_mcp", tagSlug: "documentation", okSlug: "json_object", content: jsonObject(), requiresAuth: true, Handler: h.MCPAlias},
		{path: "/mcp", method: "post", id: "mcp_root_alias", tagSlug: "documentation", okSlug: "json_object", content: jsonObject(), requiresAuth: true, Handler: h.MCPRootAlias},
		{path: "/api/autodiscover", method: "get", id: "autodiscover", tagSlug: "system", okSlug: "json_object", content: jsonObject(), Response: model.APIDiscoveryEnvelope{}, GraphQLField: "autodiscover", GraphQLSchema: discoverySchema, Handler: h.Autodiscover},

		{path: "/server", method: "get", id: "server_index", tagSlug: "pages", okSlug: "redirect", content: htmlPage(), statusOK: "302", Handler: h.ServerIndex},
		{path: "/server/about", method: "get", id: "server_about", tagSlug: "pages", okSlug: "html_page", content: htmlPage(), Handler: h.ServerAbout},
		{path: "/server/help", method: "get", id: "server_help", tagSlug: "pages", okSlug: "html_page", content: htmlPage(), Handler: h.ServerHelp},
		{path: "/server/help/mcp", method: "get", id: "server_help_mcp", tagSlug: "pages", okSlug: "html_page", content: htmlPage(), Handler: h.ServerHelpMCP},
		{path: "/server/privacy", method: "get", id: "server_privacy", tagSlug: "pages", okSlug: "html_page", content: htmlPage(), Handler: h.ServerPrivacy},
		{path: "/server/maps/tiles/{z}/{x}/{y}", method: "get", id: "server_map_tile", tagSlug: "pages", params: []Parameter{param(lang, "z", "path", "map_tile_zoom", true, &Schema{Type: "integer"}), param(lang, "x", "path", "map_tile_x", true, &Schema{Type: "integer"}), param(lang, "y", "path", "map_tile_y", true, &Schema{Type: "integer"})}, okSlug: "asset", content: map[string]MediaType{"image/png": {Schema: &Schema{Type: "string", Format: "binary"}}}, Handler: h.ServerMapTile, MountedWhen: "third_party.maps.enabled && third_party.maps.proxy"},
		{path: "/server/dpo", method: "get", id: "server_dpo", tagSlug: "pages", okSlug: "html_page", content: htmlPage(), Handler: h.ServerDPO},
		{path: "/server/contact", method: "get", id: "server_contact", tagSlug: "pages", okSlug: "html_page", content: htmlPage(), Handler: h.ServerContactGet},
		{path: "/server/contact", method: "post", id: "server_contact_post", tagSlug: "pages", okSlug: "html_page", content: htmlPage(), bodySlug: "contact", bodySchema: &Schema{Ref: "#/components/schemas/ContactRequest"}, errs: []apiErr{{"400", "bad_request"}, {"429", "too_many_requests"}}, Handler: h.ServerContactPost},
		{path: "/server/terms", method: "get", id: "server_terms", tagSlug: "pages", okSlug: "html_page", content: htmlPage(), Handler: h.ServerTerms},
		{path: "/server/security", method: "get", id: "server_security", tagSlug: "pages", okSlug: "html_page", Handler: h.ServerSecurity},
		{path: "/server/security/policy", method: "get", id: "server_security_policy", tagSlug: "pages", okSlug: "html_page", content: htmlPage(), Handler: h.ServerSecurityPolicy},
		{path: "/server/security/thanks", method: "get", id: "server_security_thanks", tagSlug: "pages", okSlug: "html_page", content: htmlPage(), Handler: h.ServerSecurityThanks},
		{path: "/server/security/report/{tracking_id}", method: "get", id: "server_security_report_status", tagSlug: "pages", params: []Parameter{param(lang, "tracking_id", "path", "security_report_tracking_id", true, &Schema{Type: "string"})}, okSlug: "html_page", content: htmlPage(), Handler: h.ServerSecurityReport},
		{path: "/server/consent", method: "post", id: "server_consent", tagSlug: "pages", okSlug: "redirect", content: htmlPage(), statusOK: "303", bodySlug: "consent", bodySchema: &Schema{Type: "object"}, Handler: h.ServerConsent},
		{path: "/server/ccpa", method: "post", id: "server_ccpa", tagSlug: "pages", okSlug: "redirect", content: htmlPage(), statusOK: "303", bodySlug: "ccpa", bodySchema: &Schema{Type: "object"}, Handler: h.ServerCCPA},
		{path: "/server/preferences", method: "get", id: "server_preferences", tagSlug: "pages", okSlug: "html_page", content: negotiatedPreferencesCurrent(), Handler: h.ServerPreferences},
		{path: "/server/preferences", method: "post", id: "server_preferences_post", tagSlug: "pages", okSlug: "redirect", statusOK: "303", bodySlug: "preferences", bodySchema: &Schema{Type: "object", Properties: map[string]Schema{"csrf_token": {Type: "string"}, "redirect": {Type: "string"}, "theme": {Type: "string"}, "lang": {Type: "string"}, "ipgaze_pref_widget": {Type: "string"}, "consent_form": {Type: "string"}, "consent_preferences": {Type: "string"}, "consent_analytics": {Type: "string"}, "ccpa_opt_out": {Type: "string"}, "action": {Type: "string"}}}, bodyMediaType: "application/x-www-form-urlencoded", bodyOptional: true, errs: []apiErr{{"403", "forbidden"}}, Handler: h.ServerPreferencesPost},
		{path: "/server/preferences/tokens", method: "get", id: "server_preferences_tokens", summaryKey: "v1_tokens_list", tagSlug: "pages", okSlug: "html_page", content: htmlPage(), Handler: h.ServerPreferencesTokens},
		{path: "/server/preferences/token/create", method: "post", id: "server_preferences_token_create", summaryKey: "v1_tokens_issue", tagSlug: "pages", okSlug: "html_page", content: htmlPage(), bodyMediaType: "application/x-www-form-urlencoded", bodyOptional: true, Handler: h.ServerTokenCreate},
		{path: "/server/preferences/token/restore", method: "post", id: "server_preferences_token_restore", summaryKey: "v1_tokens_issue", tagSlug: "pages", okSlug: "redirect", content: htmlPage(), statusOK: "303", bodySlug: "linked_token_update", bodySchema: &Schema{Type: "object"}, bodyMediaType: "application/x-www-form-urlencoded", Handler: h.ServerTokenRestore},
		{path: "/server/preferences/token/reveal", method: "post", id: "server_preferences_token_reveal", summaryKey: "v1_tokens_primary_reveal", tagSlug: "pages", okSlug: "html_page", content: htmlPage(), Handler: h.ServerTokenReveal},
		{path: "/server/preferences/token/rotate", method: "post", id: "server_preferences_token_rotate", summaryKey: "v1_tokens_primary_rotate", tagSlug: "pages", okSlug: "html_page", content: htmlPage(), Handler: h.ServerTokenRotate},
		{path: "/server/preferences/token/revoke", method: "post", id: "server_preferences_token_revoke", summaryKey: "v1_tokens_primary_revoke", tagSlug: "pages", okSlug: "redirect", statusOK: "303", bodySlug: "token_confirmation", bodySchema: &Schema{Type: "object", Required: []string{"confirm"}, Properties: map[string]Schema{"confirm": {Type: "string"}}}, bodyMediaType: "application/x-www-form-urlencoded", Handler: h.ServerTokenRevoke},
		{path: "/server/preferences/token/forget", method: "post", id: "server_preferences_token_forget", summaryKey: "v1_tokens_list", tagSlug: "pages", okSlug: "redirect", content: htmlPage(), statusOK: "303", bodySlug: "linked_token_update", bodySchema: &Schema{Type: "object"}, bodyMediaType: "application/x-www-form-urlencoded", Handler: h.ServerTokenForget},
		{path: "/server/preferences/tokens", method: "post", id: "server_preferences_tokens_create", summaryKey: "v1_tokens_linked_create", tagSlug: "pages", okSlug: "html_page", content: htmlPage(), bodyMediaType: "application/x-www-form-urlencoded", Handler: h.ServerLinkedTokenCreate},
		{path: "/server/preferences/tokens/{id}/reveal", method: "post", id: "server_preferences_tokens_reveal", summaryKey: "v1_tokens_linked_reveal", tagSlug: "pages", params: []Parameter{param(lang, "id", "path", "token_id", true, stringSchema())}, okSlug: "html_page", content: htmlPage(), Handler: h.ServerLinkedTokenReveal},
		{path: "/server/preferences/tokens/{id}/rotate", method: "post", id: "server_preferences_tokens_rotate", summaryKey: "v1_tokens_linked_rotate", tagSlug: "pages", params: []Parameter{param(lang, "id", "path", "token_id", true, stringSchema())}, okSlug: "html_page", content: htmlPage(), Handler: h.ServerLinkedTokenRotate},
		{path: "/server/preferences/tokens/{id}/update", method: "post", id: "server_preferences_tokens_update", summaryKey: "v1_tokens_linked_update", tagSlug: "pages", params: []Parameter{param(lang, "id", "path", "token_id", true, stringSchema())}, okSlug: "redirect", content: htmlPage(), statusOK: "303", bodySlug: "linked_token_update", bodySchema: &Schema{Type: "object"}, bodyMediaType: "application/x-www-form-urlencoded", Handler: h.ServerLinkedTokenUpdate},
		{path: "/server/preferences/tokens/{id}/revoke", method: "post", id: "server_preferences_tokens_revoke", summaryKey: "v1_tokens_linked_revoke", tagSlug: "pages", params: []Parameter{param(lang, "id", "path", "token_id", true, stringSchema())}, okSlug: "redirect", content: htmlPage(), statusOK: "303", bodySlug: "linked_token_update", bodySchema: &Schema{Type: "object"}, bodyMediaType: "application/x-www-form-urlencoded", Handler: h.ServerLinkedTokenRevoke},
		{path: "/server/preferences/sync", method: "get", id: "server_preferences_sync", tagSlug: "pages", okSlug: "html_page", content: negotiatedPreferences(), Handler: h.ServerPreferencesSync},
		{path: "/server/preferences/sync", method: "post", id: "server_preferences_sync_post", tagSlug: "pages", okSlug: "redirect", statusOK: "303", bodySlug: "preferences_sync", bodySchema: &Schema{Type: "object", Properties: map[string]Schema{"code": {Type: "string"}}}, bodyMediaType: "application/x-www-form-urlencoded", bodyOptional: true, Handler: h.ServerPreferencesSyncPost},
		{path: "/server/preferences/sync/import", method: "get", id: "server_preferences_sync_import", tagSlug: "pages", params: prefsQuery, okSlug: "redirect", statusOK: "303", Handler: h.ServerPreferencesSyncImport},
		{path: "/server/announcements/dismiss", method: "post", id: "announcements_dismiss", tagSlug: "pages", okSlug: "redirect", content: htmlPage(), statusOK: "303", bodySlug: "dismiss", bodySchema: &Schema{Type: "object"}, Handler: h.Dismiss},

		{path: "/api/v1", method: "get", id: "v1_info", tagSlug: "api_v1", okSlug: "json_object", content: jsonObject(), Response: model.APIDiscoveryEnvelope{}, GraphQLField: "v1Info", GraphQLSchema: discoverySchema, Handler: h.Info},
		{path: "/api/v1/homepage", method: "get", id: "v1_homepage", tagSlug: "api_v1", okSlug: "json_object", content: jsonObject(), Response: model.HomepageEnvelope{}, GraphQLField: "v1Homepage", GraphQLSchema: homepageSchema, Handler: h.Homepage},
		{path: "/api/v1/ip", method: "get", id: "v1_ip", tagSlug: "api_v1", okSlug: "text_value", content: map[string]MediaType{"application/json": {Schema: graphQLObject(map[string]Schema{"ip": {Type: "string"}}, "ip")}, "text/plain": {Schema: stringSchema()}}, Primary: "ip", GraphQLField: "v1Ip", GraphQLSchema: graphQLObject(map[string]Schema{"ip": {Type: "string"}}, "ip"), Handler: h.IP},
		{path: "/api/v1/ip/{ip}", runtimePath: "/api/v1/ip/*", method: "get", id: "v1_ip_lookup", tagSlug: "api_v1", params: ipPath, okSlug: "ip_info", content: jsonSchema(successResponseSchema(ipResponseSchema)), errs: []apiErr{{"400", "invalid_ip"}}, GraphQLField: "v1IpLookup", GraphQLSchema: ipResponseSchema, Handler: h.IPLookup},
		{path: "/api/v1/country", method: "get", id: "v1_country", tagSlug: "api_v1", okSlug: "text_value", content: map[string]MediaType{"application/json": {Schema: graphQLObject(map[string]Schema{"country": {Type: "string"}}, "country")}, "text/plain": {Schema: stringSchema()}}, Primary: "country", GraphQLField: "v1Country", GraphQLSchema: graphQLObject(map[string]Schema{"country": {Type: "string"}}, "country"), Response: map[string]any{"country": ""}, Handler: h.Country},
		{path: "/api/v1/city", method: "get", id: "v1_city", tagSlug: "api_v1", okSlug: "text_value", content: map[string]MediaType{"application/json": {Schema: graphQLObject(map[string]Schema{"city": {Type: "string"}}, "city")}, "text/plain": {Schema: stringSchema()}}, Primary: "city", GraphQLField: "v1City", GraphQLSchema: graphQLObject(map[string]Schema{"city": {Type: "string"}}, "city"), Response: map[string]any{"city": ""}, Handler: h.City},
		{path: "/api/v1/asn", method: "get", id: "v1_asn", tagSlug: "api_v1", okSlug: "text_value", content: map[string]MediaType{"application/json": {Schema: graphQLObject(map[string]Schema{"asn": {Type: "string"}}, "asn")}, "text/plain": {Schema: stringSchema()}}, Primary: "asn", GraphQLField: "v1Asn", GraphQLSchema: graphQLObject(map[string]Schema{"asn": {Type: "string"}}, "asn"), Response: map[string]any{"asn": ""}, Handler: h.ASN},
		{path: "/api/v1/server/healthz", method: "get", id: "v1_healthz", tagSlug: "api_v1", okSlug: "health", content: jsonRef("HealthResponse"), errs: []apiErr{{"503", "unavailable"}}, Response: model.HealthResponse{}, GraphQLField: "health", Handler: h.Health},
		{path: "/api/v1/server/healthz.txt", runtimePath: "/api/v1/server/healthz", runtimeAlias: true, method: "get", id: "v1_healthz_txt", descKey: txtVariantKey, tagSlug: "api_v1", okSlug: "health", content: textPlain("healthy"), errs: []apiErr{{"503", "unavailable"}}, GraphQLField: "health", Handler: h.HealthText},
		{path: "/api/v1/version", method: "get", id: "v1_version", tagSlug: "api_v1", okSlug: "version", content: jsonSchema(successResponseSchema(graphQLObject(map[string]Schema{"version": {Type: "string"}, "commit": {Type: "string"}, "date": {Type: "string"}}, "version", "commit", "date"))), GraphQLField: "v1Version", GraphQLSchema: graphQLObject(map[string]Schema{"version": {Type: "string"}, "commit": {Type: "string"}, "date": {Type: "string"}}, "version", "commit", "date"), Handler: h.Version},
		{path: "/api/v1/server/about", method: "get", id: "v1_about", descKey: apiMirrorKey, tagSlug: "api_v1", okSlug: "json_object", content: jsonSchema(successResponseSchema(aboutSchema)), GraphQLField: "v1About", GraphQLSchema: aboutSchema, Handler: h.About},
		{path: "/api/v1/server/help", method: "get", id: "v1_help", descKey: apiMirrorKey, tagSlug: "api_v1", okSlug: "json_object", content: jsonSchema(successResponseSchema(helpSchema)), GraphQLField: "v1Help", GraphQLSchema: helpSchema, Handler: h.Help},
		{path: "/api/v1/server/help/mcp", method: "get", id: "v1_help_mcp", descKey: apiMirrorKey, tagSlug: "api_v1", okSlug: "json_object", content: jsonSchema(successResponseSchema(helpMcpSchema)), GraphQLField: "v1HelpMcp", GraphQLSchema: helpMcpSchema, Handler: h.HelpMCP},
		{path: "/api/v1/server/privacy", method: "get", id: "v1_privacy", descKey: apiMirrorKey, tagSlug: "api_v1", okSlug: "json_object", content: jsonSchema(successResponseSchema(privacySchema)), GraphQLField: "v1Privacy", GraphQLSchema: privacySchema, Handler: h.Privacy},
		{path: "/api/v1/server/dpo", method: "get", id: "v1_dpo", descKey: apiMirrorKey, tagSlug: "api_v1", okSlug: "json_object", content: jsonSchema(successResponseSchema(graphQLObject(map[string]Schema{"name": {Type: "string"}, "email": {Type: "string"}, "privacy_url": {Type: "string"}}, "name", "email", "privacy_url"))), GraphQLField: "v1Dpo", GraphQLSchema: graphQLObject(map[string]Schema{"name": {Type: "string"}, "email": {Type: "string"}, "privacy_url": {Type: "string"}}, "name", "email", "privacy_url"), Handler: h.DPO},
		{path: "/api/v1/server/terms", method: "get", id: "v1_terms", descKey: apiMirrorKey, tagSlug: "api_v1", okSlug: "json_object", content: jsonSchema(successResponseSchema(termsSchema)), GraphQLField: "v1Terms", GraphQLSchema: termsSchema, Handler: h.Terms},
		{path: "/api/v1/server/security", method: "get", id: "v1_security", descKey: apiMirrorKey, tagSlug: "api_v1", okSlug: "json_object", content: jsonSchema(successResponseSchema(securitySchema)), GraphQLField: "v1Security", GraphQLSchema: securitySchema, Handler: h.Security},
		{path: "/api/v1/server/security/policy", method: "get", id: "v1_security_policy", descKey: apiMirrorKey, tagSlug: "api_v1", okSlug: "json_object", content: jsonSchema(successResponseSchema(securityPolicySchema)), GraphQLField: "v1SecurityPolicy", GraphQLSchema: securityPolicySchema, Handler: h.SecurityPolicy},
		{path: "/api/v1/server/security/thanks", method: "get", id: "v1_security_thanks", descKey: apiMirrorKey, tagSlug: "api_v1", okSlug: "json_object", content: jsonSchema(successResponseSchema(securityThanksSchema)), GraphQLField: "v1SecurityThanks", GraphQLSchema: securityThanksSchema, Handler: h.SecurityThanks},
		{path: "/api/v1/server/contact", method: "get", id: "v1_contact_get", tagSlug: "api_v1", okSlug: "json_object", content: jsonObject(), Handler: h.ContactGet},
		{path: "/api/v1/server/contact", method: "post", id: "v1_contact", tagSlug: "api_v1", okSlug: "json_object", content: jsonObject(), bodySlug: "contact", bodySchema: &Schema{Ref: "#/components/schemas/ContactRequest"}, errs: []apiErr{{"400", "bad_request"}, {"422", "validation_failed"}, {"429", "too_many_requests"}}, Handler: h.ContactPost},
		{path: "/api/v1/server/auth/check", method: "get", id: "v1_auth_check", tagSlug: "api_v1", okSlug: "json_object", content: jsonObject(), errs: []apiErr{{"401", "unauthorized"}}, requiresAuth: true, Handler: h.AuthCheck},
		{path: "/api/v1/server/preferences", method: "get", id: "v1_preferences", tagSlug: "api_v1", okSlug: "json_object", content: jsonRef("PreferencesResponse"), Handler: h.Preferences},
		{path: "/api/v1/server/preferences", method: "post", id: "v1_preferences_update", tagSlug: "api_v1", okSlug: "json_object", content: jsonRef("PreferencesResponse"), bodySlug: "preferences", bodySchema: &Schema{Ref: "#/components/schemas/PreferencesRequest"}, Handler: h.PreferencesUpdate},
		{path: "/api/v1/server/preferences/sync", method: "get", id: "v1_preferences_sync", tagSlug: "api_v1", okSlug: "json_object", content: jsonRef("PreferencesExportResponse"), Handler: h.PreferencesSync},
		{path: "/api/v1/server/preferences/sync/import", method: "get", id: "v1_preferences_sync_import", tagSlug: "api_v1", params: prefsQuery, okSlug: "json_object", content: jsonRef("PreferencesResponse"), Handler: h.PreferencesSyncImport},
		{path: "/api/v1/server/preferences/tokens", method: "get", id: "v1_tokens_list", descKey: "swagger.paths.v1_tokens_list.description", tagSlug: "api_v1", okSlug: "json_object", content: jsonObject(), requiresAuth: true, Handler: h.TokensList},
		{path: "/api/v1/server/preferences/tokens/primary", method: "post", id: "v1_tokens_issue", descKey: "swagger.paths.v1_tokens_issue.description", tagSlug: "api_v1", okSlug: "json_object", content: jsonObject(), statusOK: "201", errs: []apiErr{{"409", "conflict"}}, Handler: h.TokensIssue},
		{path: "/api/v1/server/preferences/tokens/primary/reveal", runtimePath: "/api/v1/server/preferences/tokens/primary/reveal", runtimeAlias: true, method: "post", id: "v1_tokens_primary_reveal", descKey: "swagger.paths.v1_tokens_primary_reveal.description", tagSlug: "api_v1", okSlug: "json_object", content: jsonObject(), requiresAuth: true, Handler: h.TokensPrimaryReveal},
		{path: "/api/v1/server/preferences/tokens/primary/rotate", runtimePath: "/api/v1/server/preferences/tokens/primary/rotate", runtimeAlias: true, method: "post", id: "v1_tokens_primary_rotate", descKey: "swagger.paths.v1_tokens_primary_rotate.description", tagSlug: "api_v1", okSlug: "json_object", content: jsonObject(), requiresAuth: true, Handler: h.TokensPrimaryRotate},
		{path: "/api/v1/server/preferences/tokens/primary", method: "delete", id: "v1_tokens_primary_revoke", descKey: "swagger.paths.v1_tokens_primary_revoke.description", tagSlug: "api_v1", okSlug: "json_object", content: jsonObject(), bodySlug: "token_confirmation", bodySchema: &Schema{Type: "object", Required: []string{"confirm"}, Properties: map[string]Schema{"confirm": {Type: "string"}}}, requiresAuth: true, Handler: h.TokensPrimaryRevoke},
		{path: "/api/v1/server/preferences/tokens", method: "post", id: "v1_tokens_linked_create", descKey: "swagger.paths.v1_tokens_linked_create.description", tagSlug: "api_v1", okSlug: "json_object", content: jsonObject(), requiresAuth: true, Handler: h.TokensLinkedCreate},
		{path: "/api/v1/server/preferences/tokens/{id}/reveal", runtimePath: "/api/v1/server/preferences/tokens/{id}/reveal", runtimeAlias: true, method: "post", id: "v1_tokens_linked_reveal", descKey: "swagger.paths.v1_tokens_linked_reveal.description", tagSlug: "api_v1", params: []Parameter{param(lang, "id", "path", "token_id", true, stringSchema())}, okSlug: "json_object", content: jsonObject(), requiresAuth: true, Handler: h.TokensLinkedReveal},
		{path: "/api/v1/server/preferences/tokens/{id}/rotate", runtimePath: "/api/v1/server/preferences/tokens/{id}/rotate", runtimeAlias: true, method: "post", id: "v1_tokens_linked_rotate", descKey: "swagger.paths.v1_tokens_linked_rotate.description", tagSlug: "api_v1", params: []Parameter{param(lang, "id", "path", "token_id", true, stringSchema())}, okSlug: "json_object", content: jsonObject(), requiresAuth: true, Handler: h.TokensLinkedRotate},
		{path: "/api/v1/server/preferences/tokens/{id}", runtimePath: "/api/v1/server/preferences/tokens/{id}", runtimeAlias: true, method: "patch", id: "v1_tokens_linked_update", descKey: "swagger.paths.v1_tokens_linked_update.description", tagSlug: "api_v1", params: []Parameter{param(lang, "id", "path", "token_id", true, stringSchema())}, okSlug: "json_object", content: jsonObject(), bodySlug: "linked_token_update", bodySchema: &Schema{Type: "object", Properties: map[string]Schema{"name": {Type: "string"}, "expiry": {Type: "string"}}}, requiresAuth: true, Handler: h.TokensLinkedUpdate},
		{path: "/api/v1/server/preferences/tokens/{id}", runtimePath: "/api/v1/server/preferences/tokens/{id}", runtimeAlias: true, method: "delete", id: "v1_tokens_linked_revoke", descKey: "swagger.paths.v1_tokens_linked_revoke.description", tagSlug: "api_v1", params: []Parameter{param(lang, "id", "path", "token_id", true, stringSchema())}, okSlug: "json_object", content: jsonObject(), requiresAuth: true, Handler: h.TokensLinkedRevoke},
		{path: "/api/v1/server/swagger", method: "get", id: "v1_swagger", tagSlug: "api_v1", okSlug: "spec", content: jsonObject(), Handler: h.Swagger},
		{path: "/api/v1/server/mcp", method: "post", id: "v1_mcp", tagSlug: "api_v1", okSlug: "json_object", content: jsonObject(), requiresAuth: true, Handler: h.MCP},
		{path: "/api/v1/server/graphql", method: "get", id: "v1_graphql_get", descKey: "swagger.paths.docs_graphql_get.description", tagSlug: "api_v1", params: graphqlQuery, okSlug: "graphql", content: jsonRef("GraphQLResponse"), errs: []apiErr{{"422", "unprocessable"}}, errorContent: map[string]map[string]MediaType{"422": graphqlResponseContent()}, Handler: h.GraphQLGet},
		{path: "/api/v1/json", method: "get", id: "v1_json", tagSlug: "api_v1", params: ipQuery, okSlug: "ip_info", content: jsonSchema(successResponseSchema(ipResponseSchema)), GraphQLField: "v1Json", GraphQLSchema: ipResponseSchema, Handler: h.JSON},
		{path: "/api/v1/country-iso", method: "get", id: "v1_country_iso", tagSlug: "api_v1", okSlug: "json_object", content: jsonSchema(graphQLObject(map[string]Schema{"country_iso": {Type: "string"}}, "country_iso")), Primary: "country_iso", GraphQLField: "v1CountryIso", GraphQLSchema: graphQLObject(map[string]Schema{"country_iso": {Type: "string"}}, "country_iso"), Handler: h.CountryISO},
		{path: "/api/v1/coordinates", method: "get", id: "v1_coordinates", tagSlug: "api_v1", okSlug: "json_object", content: jsonSchema(graphQLObject(map[string]Schema{"coordinates": {Type: "string"}}, "coordinates")), Primary: "coordinates", GraphQLField: "v1Coordinates", GraphQLSchema: graphQLObject(map[string]Schema{"coordinates": {Type: "string"}}, "coordinates"), Handler: h.Coordinates},
		{path: "/api/v1/asn-org", method: "get", id: "v1_asn_org", tagSlug: "api_v1", okSlug: "json_object", content: jsonSchema(graphQLObject(map[string]Schema{"asn_org": {Type: "string"}}, "asn_org")), Primary: "asn_org", GraphQLField: "v1AsnOrg", GraphQLSchema: graphQLObject(map[string]Schema{"asn_org": {Type: "string"}}, "asn_org"), Handler: h.ASNOrg},
		{path: "/api/v1/port/{port}", runtimePath: "/api/v1/port/*", method: "get", id: "v1_port_check", tagSlug: "api_v1", params: []Parameter{param(lang, "port", "path", "port_path", true, intSchema())}, okSlug: "port_check", content: jsonSchema(successResponseSchema(graphQLObject(map[string]Schema{"ip": {Type: "string"}, "port": {Type: "integer", Format: "uint64"}, "reachable": {Type: "boolean"}}, "ip", "port", "reachable"))), errs: []apiErr{{"400", "invalid_port"}}, GraphQLField: "v1PortCheck", GraphQLSchema: graphQLObject(map[string]Schema{"ip": {Type: "string"}, "port": {Type: "integer", Format: "uint64"}, "reachable": {Type: "boolean"}}, "ip", "port", "reachable"), Handler: h.PortCheck},
		{path: "/api/v1/server/graphql", method: "post", id: "v1_graphql_post", descKey: "swagger.paths.docs_graphql_post.description", tagSlug: "api_v1", okSlug: "graphql", content: jsonRef("GraphQLResponse"), bodySlug: "graphql", bodySchema: &Schema{Ref: "#/components/schemas/GraphQLRequest"}, errs: []apiErr{{"400", "bad_request"}}, Handler: h.GraphQLPost},
	}

	// Browser reporting uses one canonical route with a validated report name.
	docs = append(docs, routeDoc{
		path:       "/api/v1/server/reports/{name}",
		method:     "post",
		id:         "report_browser",
		descKey:    reportIntroKey,
		tagSlug:    "reports",
		params:     []Parameter{param(lang, "name", "path", "report_name", true, &Schema{Type: "string", Enum: []string{"csp", "nel", "default"}})},
		okSlug:     "accepted",
		statusOK:   "204",
		Handler: h.Report,
	})

	var registry Registry
	for _, route := range docs {
		descriptionKey := route.descKey
		if descriptionKey == "" {
			descriptionID := route.id
			if route.summaryKey != "" {
				descriptionID = route.summaryKey
			}
			descriptionKey = "swagger.paths." + descriptionID + ".description"
		}
		route.Description = tr(lang, descriptionKey)
		registry.Add(route)
	}
	return registry.Routes()
}

// buildOperation renders one routeDoc into an OpenAPI Operation with every
// human-readable string resolved for lang.
func buildOperation(lang string, d routeDoc) *Operation {
	summaryKey := d.summaryKey
	if summaryKey == "" {
		summaryKey = d.id
	}
	descKey := d.descKey
	if descKey == "" {
		descriptionID := d.id
		if d.summaryKey != "" {
			descriptionID = d.summaryKey
		}
		descKey = "swagger.paths." + descriptionID + ".description"
	}

	okStatus := d.statusOK
	if okStatus == "" {
		okStatus = "200"
	}

	responses := map[string]APIResponse{
		okStatus: {
			Description: tr(lang, "swagger.responses."+d.okSlug),
			Content:     routeResponseContentForStatus(d, okStatus),
		},
	}
	for _, e := range d.errs {
		content := d.errorContent[e.code]
		if content == nil {
			content = jsonRef("Error")
		}
		responses[e.code] = APIResponse{
			Description: tr(lang, "swagger.responses."+e.slug),
			Content:     content,
		}
	}

	op := &Operation{
		OperationID: d.OperationID,
		Summary:     tr(lang, "swagger.paths."+summaryKey+".summary"),
		Description: tr(lang, descKey),
		Tags:        []string{tr(lang, "swagger.tags."+d.tagSlug)},
		Parameters:  append(routePathParameters(d), routeQueryParameters(d)...),
		Responses:   responses,
		MountedWhen: d.MountedWhen,
	}
	if d.requiresAuth {
		op.Security = []map[string][]string{{"BearerAuth": {}}}
	}
	requestSchema := schemaForModel(d.Request)
	if requestSchema == nil {
		requestSchema = d.bodySchema
	}
	if requestSchema != nil {
		mediaType := d.bodyMediaType
		if mediaType == "" {
			mediaType = "application/json"
		}
		op.RequestBody = &RequestBody{
			Description: tr(lang, "swagger.bodies."+d.bodySlug),
			Required:    !d.bodyOptional,
			Content:     map[string]MediaType{mediaType: {Schema: requestSchema}},
		}
	}
	return op
}

func routeResponseContentForStatus(route Route, status string) map[string]MediaType {
	if status == "204" {
		return nil
	}
	return routeResponseContent(route)
}

func routeResponseContent(route Route) map[string]MediaType {
	content := make(map[string]MediaType, len(route.content))
	for mediaType, media := range route.content {
		content[mediaType] = media
	}
	if schema := schemaForModel(route.Response); schema != nil {
		mediaType := "application/json"
		if len(content) == 0 {
			content[mediaType] = MediaType{Schema: schema}
		} else {
			for mediaType, media := range content {
				if strings.Contains(mediaType, "json") {
					media.Schema = schema
					content[mediaType] = media
				}
			}
		}
	}
	if len(content) == 0 {
		return nil
	}
	return content
}

func schemaForModel(model any) *Schema {
	if model == nil {
		return nil
	}
	switch value := model.(type) {
	case *Schema:
		return value
	case Schema:
		return &value
	}
	typeOf := reflect.TypeOf(model)
	for typeOf.Kind() == reflect.Pointer {
		typeOf = typeOf.Elem()
	}
	if typeOf.PkgPath() == "net" && typeOf.Name() == "IP" {
		return &Schema{Type: "string", Format: "ip"}
	}
	if typeOf.PkgPath() == "math/big" && typeOf.Name() == "Int" {
		return &Schema{Type: "integer", Format: "int64"}
	}
	if typeOf.PkgPath() == "time" && typeOf.Name() == "Time" {
		return &Schema{Type: "string", Format: "date-time"}
	}
	if typeOf.Kind() == reflect.Map {
		schema := &Schema{Type: "object", AdditionalProperties: &Schema{}}
		if typeOf.Key().Kind() == reflect.String && reflect.ValueOf(model).Len() > 0 {
			schema.AdditionalProperties = nil
			schema.Properties = make(map[string]Schema)
			values := reflect.ValueOf(model)
			for _, key := range values.MapKeys() {
				value := values.MapIndex(key)
				if value.Kind() == reflect.Interface && !value.IsNil() {
					value = value.Elem()
				}
				if value.IsValid() {
					if property := schemaForType(value.Type()); property != nil {
						schema.Properties[key.String()] = *property
					}
				}
			}
		}
		return schema
	}
	if typeOf.Kind() != reflect.Struct {
		return nil
	}
	schema := &Schema{Type: "object", Properties: make(map[string]Schema)}
	for i := 0; i < typeOf.NumField(); i++ {
		field := typeOf.Field(i)
		if !field.IsExported() {
			continue
		}
		name := strings.Split(field.Tag.Get("json"), ",")[0]
		if name == "-" {
			continue
		}
		if name == "" {
			name = field.Name
		}
		fieldType := field.Type
		for fieldType.Kind() == reflect.Pointer {
			fieldType = fieldType.Elem()
		}
		property := Schema{}
		switch fieldType.Kind() {
		case reflect.String:
			property.Type = "string"
		case reflect.Bool:
			property.Type = "boolean"
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			property.Type = "integer"
		case reflect.Float32, reflect.Float64:
			property.Type = "number"
		case reflect.Slice, reflect.Array:
			if fieldType.Name() == "IP" {
				property.Type = "string"
				property.Format = "ip"
			} else {
				property.Type = "array"
				property.Items = schemaForType(fieldType.Elem())
			}
		case reflect.Map:
			property.Type = "object"
			property.AdditionalProperties = schemaForType(fieldType.Elem())
		case reflect.Struct:
			if nested := schemaForModel(reflect.New(fieldType).Interface()); nested != nil {
				property = *nested
			} else {
				continue
			}
		default:
			continue
		}
		schema.Properties[name] = property
		jsonOptions := strings.Split(field.Tag.Get("json"), ",")[1:]
		optional := false
		for _, option := range jsonOptions {
			if option == "omitempty" {
				optional = true
				break
			}
		}
		if !optional && field.Type.Kind() != reflect.Pointer {
			schema.Required = append(schema.Required, name)
		}
	}
	return schema
}

func schemaForType(typeOf reflect.Type) *Schema {
	for typeOf.Kind() == reflect.Pointer {
		typeOf = typeOf.Elem()
	}
	if typeOf.String() == "net.IP" || (typeOf.PkgPath() == "net" && typeOf.Name() == "IP") {
		return &Schema{Type: "string", Format: "ip"}
	}
	if typeOf.PkgPath() == "math/big" && typeOf.Name() == "Int" {
		return &Schema{Type: "integer", Format: "int64"}
	}
	if typeOf.PkgPath() == "time" && typeOf.Name() == "Time" {
		return &Schema{Type: "string", Format: "date-time"}
	}
	switch typeOf.Kind() {
	case reflect.String:
		return &Schema{Type: "string"}
	case reflect.Bool:
		return &Schema{Type: "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return &Schema{Type: "integer"}
	case reflect.Float32, reflect.Float64:
		return &Schema{Type: "number"}
	case reflect.Map:
		return &Schema{Type: "object", AdditionalProperties: schemaForType(typeOf.Elem())}
	case reflect.Struct:
		return schemaForModel(reflect.New(typeOf).Interface())
	default:
		return &Schema{}
	}
}

// OperationForRoute renders the OpenAPI operation metadata carried by one
// registry value. MCP uses this to build tools from every authorized route,
// including routes omitted from the public Listed surface.
func OperationForRoute(route Route, lang string) *Operation {
	if route.OperationID == "" || route.id == "" {
		return nil
	}
	return buildOperation(lang, route)
}

// generatePaths generates every documented API endpoint for the OpenAPI
// specification, localized for lang. Internal routes never enter the public spec.
func generatePaths(lang string) map[string]PathItem {
	return generatePathsFromRoutes(lang, routeRegistry(lang))
}

// generatePathsForRegistry overlays active API routes with the handler-bearing
// values mounted by the server, then renders the same route definitions into
// OpenAPI. Non-versioned compatibility documentation remains in the catalog.
func generatePathsForRegistry(lang string, registeredRoutes func() []Route) map[string]PathItem {
	if registeredRoutes == nil {
		return generatePaths(lang)
	}
	registered := make(map[string]Route)
	for _, route := range registeredRoutes() {
		if route.Handler != nil {
			registered[route.OperationID] = route
		}
	}
	var routes []Route
	for _, route := range routeRegistry(lang) {
		managedRuntime := strings.HasPrefix(route.Path, "/api/") || route.OperationID == "mcpRootAlias" || route.Path == "/server" || strings.HasPrefix(route.Path, "/server/") || route.OperationID == "healthzRoot" || route.tagSlug == "ip_lookup" || route.tagSlug == "geoip" || route.tagSlug == "port_check"
		switch route.OperationID {
		case "static", "themeCss", "brandingLogo", "cliBinary", "robotsTxt", "sitemap", "atomFeed", "rssFeed", "favicon", "wkSecurityTxt", "wkPgpKey", "llmsTxt", "wkLlmsTxt", "manifest", "serviceWorker":
			managedRuntime = true
		}
		if !managedRuntime {
			routes = append(routes, route)
			continue
		}
		active, ok := registered[route.OperationID]
		if !ok || active.Internal {
			continue
		}
		route.Handler = active.Handler
		route.Kind = active.Kind
		route.Path = active.Path
		route.path = active.Path
		route.Method = active.Method
		route.method = strings.ToLower(active.Method)
		route.Internal = active.Internal
		route.Listed = active.Listed
		route.Primary = active.Primary
		route.Message = active.Message
		route.Binary = active.Binary
		if active.MountedWhen != "" {
			route.MountedWhen = active.MountedWhen
		}
		routes = append(routes, route)
	}
	return generatePathsFromRoutes(lang, routes)
}

func generatePathsFromRoutes(lang string, routes []Route) map[string]PathItem {
	paths := make(map[string]PathItem)

	for _, d := range routes {
		if d.Kind != "api" || d.Internal || d.internal || !d.Listed {
			continue
		}
		op := buildOperation(lang, d)
		item := paths[d.path]
		switch d.method {
		case "get":
			item.Get = op
		case "post":
			item.Post = op
		case "put":
			item.Put = op
		case "delete":
			item.Delete = op
		case "patch":
			item.Patch = op
		}
		paths[d.path] = item
	}

	return paths
}

// generateComponents generates reusable component schemas for the OpenAPI specification.
func generateComponents() Components {
	return Components{
		SecuritySchemes: map[string]SecurityScheme{"BearerAuth": {Type: "http", Scheme: "bearer", BearerFormat: "opaque"}},
		Schemas: map[string]Schema{
			"IPResponse": {
				Type: "object",
				Properties: map[string]Schema{
					"ip":          {Type: "string", Example: "203.0.113.42"},
					"ip_decimal":  {Type: "integer", Example: 3405803818},
					"country":     {Type: "string", Example: "United States"},
					"country_iso": {Type: "string", Example: "US"},
					"country_eu":  {Type: "boolean", Example: false},
					"region_name": {Type: "string", Example: "California"},
					"region_code": {Type: "string", Example: "CA"},
					"metro_code":  {Type: "integer", Example: 807},
					"zip_code":    {Type: "string", Example: "94043"},
					"city":        {Type: "string", Example: "Mountain View"},
					"latitude":    {Type: "number", Example: 37.4223},
					"longitude":   {Type: "number", Example: -122.084},
					"time_zone":   {Type: "string", Example: "America/Los_Angeles"},
					"asn":         {Type: "string", Example: "AS15169"},
					"asn_org":     {Type: "string", Example: "Google LLC"},
					"hostname":    {Type: "string", Example: "dns.google"},
					"user_agent": {
						Type: "object",
						Properties: map[string]Schema{
							"product":   {Type: "string", Example: "curl"},
							"version":   {Type: "string", Example: "7.88.1"},
							"raw_value": {Type: "string", Example: "curl/7.88.1"},
						},
					},
					"is_vpn":   {Type: "boolean", Example: false},
					"is_proxy": {Type: "boolean", Example: false},
					"is_tor":   {Type: "boolean", Example: false},
				},
			},
			"PortResponse": {
				Type: "object",
				Properties: map[string]Schema{
					"ip":        {Type: "string", Example: "203.0.113.42"},
					"port":      {Type: "integer", Example: 443},
					"reachable": {Type: "boolean", Example: true},
				},
			},
			"HealthResponse": {
				Type: "object",
				Properties: map[string]Schema{
					"project": {
						Type: "object",
						Properties: map[string]Schema{
							"name":        {Type: "string", Example: "IPGaze"},
							"tagline":     {Type: "string"},
							"description": {Type: "string"},
						},
					},
					"status":          {Type: "string", Example: "healthy"},
					"pending_restart": {Type: "boolean", Example: false},
					"restart_reason": {
						Type:  "array",
						Items: &Schema{Type: "string"},
					},
					"degraded_reasons": {
						Type:  "array",
						Items: &Schema{Type: "string"},
					},
					"version":    {Type: "string", Example: "1.0.0"},
					"go_version": {Type: "string", Example: "go1.27.0"},
					"build": {
						Type: "object",
						Properties: map[string]Schema{
							"commit": {Type: "string", Example: "a1b2c3d"},
							"date":   {Type: "string", Example: "2026-01-15T10:30:00Z"},
						},
					},
					"uptime":    {Type: "string", Example: "72h13m5s"},
					"mode":      {Type: "string", Example: "production"},
					"timestamp": {Type: "string", Example: "2026-01-15T10:30:00Z"},
					"features": {
						Type: "object",
						Properties: map[string]Schema{
							"tor":   {Ref: "#/components/schemas/TorInfo"},
							"i2p":   {Ref: "#/components/schemas/I2PInfo"},
							"geoip": {Type: "boolean", Example: true},
						},
					},
					"checks": {
						Type: "object",
						Properties: map[string]Schema{
							"database":  {Type: "string", Example: "ok"},
							"cache":     {Type: "string", Example: "ok"},
							"disk":      {Type: "string", Example: "ok"},
							"scheduler": {Type: "string", Example: "ok"},
							"tor":       {Type: "string", Example: "ok"},
							"i2p":       {Type: "string", Example: "ok"},
						},
					},
					"stats": {
						Type: "object",
						Properties: map[string]Schema{
							"requests_total":     {Type: "integer", Example: 128401},
							"requests_24h":       {Type: "integer", Example: 4210},
							"active_connections": {Type: "integer", Example: 7},
						},
					},
				},
			},
			"TorInfo": {
				Type: "object",
				Properties: map[string]Schema{
					"enabled":  {Type: "boolean", Example: false},
					"running":  {Type: "boolean", Example: false},
					"status":   {Type: "string", Example: "disabled"},
					"hostname": {Type: "string"},
				},
			},
			"I2PInfo": {
				Type: "object",
				Properties: map[string]Schema{
					"enabled":  {Type: "boolean", Example: false},
					"running":  {Type: "boolean", Example: false},
					"status":   {Type: "string", Example: "disabled"},
					"hostname": {Type: "string"},
					"provider": {Type: "string", Example: "none"},
				},
			},
			"VersionResponse": {
				Type: "object",
				Properties: map[string]Schema{
					"version": {Type: "string", Example: "1.0.0"},
					"commit":  {Type: "string", Example: "a1b2c3d"},
					"date":    {Type: "string", Example: "2026-01-15T10:30:00Z"},
				},
			},
			"GraphQLRequest": {
				Type: "object",
				Properties: map[string]Schema{
					"query":         {Type: "string", Example: "query { v1Ip { ip } }"},
					"variables":     {Type: "object"},
					"operationName": {Type: "string"},
				},
			},
			"GraphQLResponse": {
				Type: "object",
				Properties: map[string]Schema{
					"data": {Type: "object"},
					"errors": {
						Type: "array",
						Items: &Schema{
							Type: "object",
							Properties: map[string]Schema{
								"message": {Type: "string"},
							},
						},
					},
				},
			},
			"ContactRequest": {
				Type: "object",
				Properties: map[string]Schema{
					"name":                             {Type: "string", Example: "Ada Lovelace"},
					"email":                            {Type: "string", Example: "ada@example.com"},
					"subject":                          {Type: "string", Example: "Question about the API"},
					"message":                          {Type: "string"},
					"security_id":                      {Type: "string"},
					"captcha":                          {Type: "string"},
					"captcha_token":                    {Type: "string"},
					"researcher_gpg":                   {Type: "string"},
					"affected_component":               {Type: "string"},
					"affected_endpoint":                {Type: "string"},
					"severity":                         {Type: "string", Example: "high"},
					"summary":                          {Type: "string"},
					"steps_to_reproduce":               {Type: "string"},
					"impact":                           {Type: "string"},
					"suggested_fix":                    {Type: "string"},
					"cve_requested":                    {Type: "boolean"},
					"disclosure_days":                  {Type: "string", Example: "90"},
					"credit_preference":                {Type: "string", Example: "anonymous"},
					"coordinated_disclosure_agreement": {Type: "boolean"},
				},
			},
			"PreferencesRequest": {
				Type: "object",
				Properties: map[string]Schema{
					"theme":              {Type: "string", Example: "dark"},
					"lang":               {Type: "string", Example: "en"},
					"ipgaze_pref_widget": {Type: "string", Example: "ip"},
					"prefs":              {Type: "object", AdditionalProperties: &Schema{Type: "string"}},
				},
			},
			"PreferencesResponse": {
				Type: "object",
				Properties: map[string]Schema{
					"theme":   {Type: "string", Example: "dark"},
					"lang":    {Type: "string", Example: "en"},
					"prefs":   {Type: "object", AdditionalProperties: &Schema{Type: "string"}},
					"applied": {Type: "array", Items: &Schema{Type: "string"}},
					"ignored": {Type: "array", Items: &Schema{Type: "string"}},
				},
			},
			"PreferencesExportResponse": {
				Type: "object",
				Properties: map[string]Schema{
					"theme": {Type: "string", Example: "dark"},
					"lang":  {Type: "string", Example: "fr"},
					"prefs": {Type: "object", AdditionalProperties: &Schema{Type: "string"}},
					"url":   {Type: "string", Example: "https://ifcfg.us/server/preferences/sync/import?lang=fr&theme=dark"},
					"code":  {Type: "string", Example: "bGFuZz1mciZ0aGVtZT1kYXJr"},
				},
			},
			"Error": {
				Type: "object",
				Properties: map[string]Schema{
					"ok":      {Type: "boolean", Example: false},
					"error":   {Type: "string", Example: "BAD_REQUEST"},
					"message": {Type: "string", Example: "Invalid IP address"},
					"details": {Type: "object"},
				},
			},
		},
	}
}
