# ipgaze

## Project description

IPGaze is a self-hosted IP lookup service inspired by ifconfig.me, ipinfo.io, ipify, whatismyip.com, ipchicken.com, and iplocation.net. It returns the visitor's public IP address along with GeoIP information, VPN/proxy detection, Tor exit-node detection, and EU membership status.

It implements the echoip-compatible API (https://github.com/mpolden/echoip) — same routes, response formats, and CLI user-agent detection — so existing echoip integrations require zero changes. Compatibility profiles for ifconfig.me, ipinfo.io, and ipify use both `/compat/{service}/...` paths and service subdomains when a parent domain is listed in `DOMAIN` or safely learned by the PART 8 URL resolver: `me.{fqdn}` for ifconfig.me, `ipinfo.{fqdn}` for ipinfo.io, and `ipify.{fqdn}` for ipify. These extend the services' public-IP lookup conventions without changing the existing echoip or canonical IPGaze APIs. IPGaze also provides VPN/proxy detection, Tor detection, PWA support, GraphQL, OpenAPI, and Prometheus metrics.

IPGaze supports both IPv4 and IPv6 (curl -4 and curl -6), provides JSON, plain text, and HTML output formats, and includes a web interface. The landing page renders its localized title and description, the visitor's IP and GeoIP details, and the configured lookup links. The configured brand title, tagline, and description are used in page metadata and related branding, and its example commands can show public service addresses when those are known.

## Project variables

project_name:      ipgaze
project_org:       apimgr
internal_org:      apimgr
internal_name:     ipgaze
resource_label_plural: items
app_name:          IPGaze
official_site:     https://ifcfg.us
maintainer_name:   apimgr
maintainer_email:  apimgr@casjay.pro
license:           MIT
repository:        https://github.com/apimgr/ipgaze

## Business logic

### Product scope & non-goals

**In scope:**
- Visitor's own public IP address lookup (IPv4 and IPv6 via curl -4 / curl -6)
- Specific IP address lookup by any client
- GeoIP information: country, city, region, postal code, coordinates, timezone, ASN, EU membership
- Always-on GeoIP with operator-defined request country policy
- VPN/proxy detection using public threat intelligence
- Tor exit-node detection using the Tor exit-node list
- Documented echoip/ifconfig.co-compatible lookup subset (routes, response formats, and user-agent detection behavior listed in the inventory below)
- echoip and ifconfig.co route compatibility inventory (the root route is handled by Smart Content Negotiation):
  | Target route | Status | Notes |
  |---|---|---|
  | `GET /` | Implemented by frontend | HTML for browsers, negotiated JSON or CLI plain text for lookup clients. |
  | `GET /json` | Implemented | Echoip-compatible caller lookup JSON. |
  | `GET /ip` | Implemented | Caller IP as plain text. |
  | `GET /country` | Implemented | Caller country. |
  | `GET /country-iso` | Implemented | Caller ISO country code. |
  | `GET /city` | Implemented | Caller city. |
  | `GET /asn` | Implemented | Caller ASN. |
  | `GET /asn-org` | Implemented | Caller ASN organization. |
  | `GET /{ip}` | Implemented by frontend | Supplied-address lookup is handled by the frontend's lowest-priority vanity lookup route. |
  | `GET /{ip}/json` | Implemented | Echoip-compatible supplied-address JSON. |
  | `GET /{ip}/{field}` | Implemented | Supported lookup fields return plain text. |
  | `GET /port/{port}` | Implemented | Browser result page for the public TCP reachability check. |
  | `GET /coordinates` | Implemented | Caller coordinates. |
  The documented `?ip={address}` selector is accepted on lookup routes except
  port checks; explicit-address lookups are also available at `/{ip}` and
  `/api/{api_version}/ip/{ip}`.
- Echoip and ifconfig.co compatibility collision table:
  | Target route | Project route owner | Resolution | New path |
  |---|---|---|---|
  | None | None | No method/path collisions with project API routes. | None |
- Service compatibility profiles: echoip, ifconfig.me, ipinfo.io, and ipify. The three service profiles expose their public-IP lookup conventions under `/compat/{service}/...` and, when a parent domain is listed in `DOMAIN` or safely learned by the PART 8 URL resolver, on `me.{fqdn}`, `ipinfo.{fqdn}`, and `ipify.{fqdn}` respectively. They do not clone account, token, geolocation-database, or other paid/provider-specific APIs and do not change canonical or echoip behavior.
- Multiple output formats per endpoint: JSON, plain text, HTML (content negotiation)
- Guest preferences for theme, language, and the default landing-page curl example; preference cookies persist only after that device accepts the Preferences cookie category, while a `?lang=` choice still applies to its current response. The UI and CLI support English, Spanish, French, German, Italian, Chinese, Arabic, and Japanese. Visitors can carry preferences between browsers, and these choices never alter echoip-compatible API responses
- CLI user-agent detection: curl, wget, HTTPie, Go HTTP client, Mikrotik, ddclient, xh → plain text response
- Reverse DNS hostname lookup
- TCP port reachability testing
- Remote libSQL, PostgreSQL, MySQL/MariaDB, and MSSQL deployments serve reads and writes from a local SQLite mirror during outages, journal offline writes, and reconcile them against remote row baselines after reconnection; remote values win conflicts. Outage and recovery transitions are logged and audited, reflected in health status, and emailed to the operator when notifications are enabled
- Automatic maintenance that keeps lookup data, threat data, certificates, tokens, logs, backups, and service health current
- During maintenance, the JSON health API retains operator guidance; public text and HTML health views show a localized summary, reason, and recovery state without internal paths
- Integrity-checked self-updates retain the prior binary until the replacement passes local readiness; Windows service installs use an elevated updater to coordinate SCM restarts, while per-user installs stay unelevated and finalize after readiness; a failed startup restores the prior version and alerts the operator
- System service installation reuses an existing qualifying service account without changing it, and user-level installs create no system account. Uninstall removes a system account only when IPGaze recorded that it created the account; failed data cleanup leaves the account for a safe retry.
- Operator notifications by email, including maintenance-recovery notices after self-healing or an operator restart when SMTP is available; maintenance notices go only to `contact.admin.email` (default `webmaster@{fqdn}` when a public FQDN resolves), are skipped when it is empty, and never fall back to a public contact address
- Contact and operator webhook delivery through the built-in Telegram, Discord, Slack, Mattermost, Pushover, Gotify, and generic HTTPS transports; IPGaze defines no additional custom webhook transports
- IPv4/IPv6 allowlists and permanent blocks, with temporary protections against request floods and optional security alerts
- IP/domain threat intelligence that informs request protection
- Blocklist health degrades after 72 hours without a successful source update;
  the last good entries remain active, and never-loaded sources report degraded
- Health reports show localized component labels, using category labels for
  dynamic blocklist and data-source IDs; public-IP lookup is one aggregate
  dependency check regardless of the number of upstream echo services.
- Current vulnerability information for security reporting
- Optional Trivy vulnerability database updates for container scanning
- Installable web app support with offline access to static assets
- Private operator metrics for service monitoring
- GraphQL endpoint for flexible queries
- OpenAPI/Swagger interactive documentation
- MCP tools for public IP and GeoIP lookups; visitors can issue owner tokens and separate linked tokens for MCP clients. Public REST lookups remain available without a token.
- CLI client (`ipgaze-cli`) for public and explicit-address lookups, TCP port reachability checks, and token-based protected operations
- Optional onion and I2P addresses for reaching the service through privacy networks
- About, privacy, terms, contact, DPO, and security information pages
- Public abuse, DMCA, privacy, and security reporting, including private status tracking and researcher acknowledgments; privacy submissions use the configured DPO email with general-role webhook delivery, and webhook notifications use HTTPS and contain summaries without submission content
- Privacy-respecting analytics that loads only after visitor consent

**Non-goals:**
- WebSocket real-time updates (future)
- Multi-tenant or SaaS features
- Feature gating or premium tiers — all functionality is free

### Roles & permissions

| Role | Description | Capabilities |
|------|-------------|-------------|
| **Anonymous** | Any visitor or API client | Public IP/GeoIP lookups, public site pages, and token issuance without an account. |
| **Owner** | Credential-only identity with no profile or login | Use owner-token features, including authenticated MCP access and linked-token management. |
| **Operator** | Person who deploys and manages the server | Configure and maintain the service; can restore `server.operator_token` on the public tokens page to manage the system owner's scoped linked tokens and moderate resources; there is no separate admin web UI. |

The product has no user accounts, passwords, or login sessions. Public lookup endpoints remain available without authentication.

### Data model & sensitivity

**Entities and sensitivity:**
- Owner identity: an opaque identifier that groups a primary API token and its linked tokens; it does not represent a user account.
- API token: a secret credential used for owner or operator access. Token values are sensitive; list operations return metadata only, while authenticated reveal actions expose the selected token.
- Guest preferences: a visitor's theme, language, and landing-page example choices.
- Contact and security reports: submissions may contain reporter contact details and vulnerability information. Security reports are confidential and protected for coordinated disclosure.
- Lookup results: public IP and derived GeoIP information may be sensitive personal data when associated with a visitor.
- Public lookup results include the visitor's IP address and, when available, derived country, city, region, ASN, coordinates, timezone, EU membership, and postal code information. Parsed user-agent details may also be present.

The product has no user accounts, passwords, or login sessions. Public lookup endpoints do not require authentication. Operators can customize public site information and page content.

### Trust boundaries & external services

| External dependency | Trust boundary | User-visible behavior on failure |
|--------------------|---------------|----------------------------------|
| GeoIP data publisher and delivery network | Supplies public lookup data; downloaded data is validated before use | IP lookup remains available without GeoIP fields while data is unavailable |
| Client-IP forwarding metadata | Untrusted unless supplied by a configured trusted proxy | Untrusted forwarding values do not replace the caller address |
| Tor and I2P networks | Optional external access networks; I2P manages `i2pd` when available and uses an external SAM bridge only when the operator explicitly configures `i2p.sam_address` | The service remains available at its regular address if an overlay is unavailable; an unset I2P SAM address does not contact an external router |
| Threat intelligence publishers | External sources for VPN, proxy, Tor, and abuse indicators | Previously available protection data remains in use when an update fails |
| Monosans proxy-list | Supplies the public HTTP proxy IP list used for local proxy detection; only the list URL is requested, and no visitor address is sent. Policy: https://github.com/monosans/proxy-list/blob/main/LICENSE | Previously available proxy data remains in use when an update fails |
| GitHub Releases API | Supplies release metadata for software update checks; the server sends the repository and release query, not visitor data. Policy: https://docs.github.com/en/site-policy/github-terms/github-terms-of-service | Update checks report no update when the source is unavailable |
| NVD/NIST JSON 2.0 data feeds | Public shared vulnerability feeds; no NVD API key or per-application credential is used | Previously verified vulnerability data remains available when a feed update fails |
| Aqua Security Trivy database registry | Optional OCI vulnerability database source | Disabled by default; when enabled, the last good database remains available if an update fails |
| Operator-selected mail service | Sends operator notifications and report acknowledgments | Email delivery may be delayed or unavailable while the service is unreachable |
| Official service | A compatible service available to CLI users | The CLI can be configured to use another compatible server |
| OpenStreetMap | Shows the approximate GeoIP location on the homepage; when its map tile loads, the visitor's browser IP address and origin referrer are sent to OpenStreetMap along with the requested tile coordinates | The homepage keeps showing the coordinates without the map; policy: https://operations.osmfoundation.org/policies/tiles/ |
| Operator-selected map tile provider | An explicitly configured custom tile provider supplies homepage map images; direct mode sends the visitor's browser IP, origin referrer, and requested tile coordinates, while proxy mode sends the server IP and tile coordinates. Its name and policy URL must be configured in `privacy.third_party.services` | The homepage keeps showing the coordinates without the map; the configured provider's policy URL is shown on `/server/privacy` |

### Threat model & abuse cases

**Primary assets being protected:**
- GeoIP database integrity
- Service availability

**Trusted inputs:**
- None before validation; GeoIP data from the selected provider is treated as untrusted until it passes the source-specific database validation in AI.md PART 19

**Untrusted inputs:**
- All inbound HTTP requests: IP headers, query parameters, request body, user-agent string
- Any IP address submitted for lookup via path or query parameter
- Forwarded client-IP metadata unless it comes from an operator-configured trusted proxy

**Attacker/abuser goals:**
- Trigger SSRF via IP lookup of internal/RFC1918 addresses
- Abuse the GeoIP lookup as a DoS amplifier (high-volume requests)
- Inject malformed IP addresses or path traversal via query strings
- Scrape GeoIP data at volume to exhaust download quotas

**Required defenses:**
- Specific IP lookups do not contact the submitted address or trigger outbound connections.

**Intentional non-defenses (documented):**
- GeoIP data is inherently approximate; it is never an authentication factor or sole access gate
- Country blocking is a risk signal that can deny requests but never grants access or replaces authentication and authorization; GeoIP lookup failures fail open

### Security decisions & exceptions

| Decision | Product reason |
|----------|----------------|
| Preserve echoip-compatible request and response behavior | Existing echoip integrations continue to work without changes |
| Treat GeoIP as a deny-only risk signal | GeoIP is approximate and can be bypassed, so it cannot grant access or replace authentication |
| Show the configured map preview directly on the homepage without a separate homepage notice | The map is an expected GeoIP feature; the service and data sent are listed on `/server/privacy`, its map tile is lazy-loaded, and overlay visitors receive the coordinate fallback unless proxy mode is enabled |
| Accept forwarded client addresses only from configured trusted proxies | Untrusted request headers must not let callers impersonate another address |
| Keep security reports private and support coordinated disclosure | Researchers can report vulnerabilities without publishing sensitive details prematurely |

**PGP rotation audit event:** after `--maintenance pgp rotate` activates the replacement key, the server appends `security.pgp_key_rotated` to `audit.log` with category `security`, severity `info`, result `success`, and a system actor. The event records the new `fingerprint` and `previous_key_fp`; startup recovery records the new fingerprint and `recovered: true`. It records no key material and sends no notification. Audit append is separate from the database commit and key-file activation, so a process crash after activation but before the append may leave a completed rotation without this event.

### Homepage content

The public homepage displays the visitor's live IP prominently in its lead,
with a copy control, followed by the GeoIP lookup, a format widget with CLI
examples, and the location map, then these product links. The format widget
contains a browser form for looking up another IPv4 or IPv6 address; its GET
form submits to `/?ip={address}` and works without JavaScript. These source
strings are English defaults; the server localizes them for the active
language.

- Title: `Your public IP`
- Description: `Check your public IP address and explore the network details available for it.`
- Actions: none.
- Section `lookup-result`: component `Public IP lookup`, rendered directly on the page without a title or card.
- Section `lookup`: title `Lookup options`; description `Choose a format for your public IP details or explore the API.`
  - Item `json`: label `JSON response`; URL `/json`; description `Get your public IP address and available network details as JSON.`
  - Item `plain-text`: label `Plain-text response`; URL `/ip`; description `Get only your public IP address as plain text.`
  - Item `api-docs`: label `API documentation`; URL `/server/docs/swagger`; description `Explore the REST API and its response formats.`

### API routes

IPGaze's project-defined lookup API is public and requires no authentication.
The versioned routes expose the canonical lookup operations under
`/api/{api_version}`; `server.api_version` defaults to `v1` and changes the
active prefix when configuration is reloaded.
The echoip compatibility profile is implemented on the existing unversioned
routes. The ifconfig.me, ipinfo.io, and ipify profiles are isolated under
`/compat/{service}/...`; when a parent domain is listed in `DOMAIN` or safely
learned by the PART 8 URL resolver, `me.{fqdn}` serves ifconfig.me,
`ipinfo.{fqdn}` serves ipinfo.io, and `ipify.{fqdn}` serves ipify using each
profile's native paths. These profiles provide public caller-IP lookup only
and do not change the canonical or echoip contracts.

| Method | Path | Auth | GraphQL field | Purpose and request/response summary | Route class |
| -------- | ------ | -------- | -------------- | --------------------------------------------------- | ------------- |
| `GET` | `/` | None | — (HTML page) | Render the localized homepage content and caller IP/GeoIP details as HTML; negotiate the canonical homepage JSON envelope or echoip-compatible caller IP plain text for matching clients. |  |
| `GET` | `/json` | None | — Compatibility | Return the caller's address and lookup fields as JSON. | compatibility |
| `GET` | `/ip` | None | — Compatibility | Return the caller's IP address as plain text. | compatibility |
| `GET` | `/country` | None | — Compatibility | Return the caller's country name when GeoIP data is available. | compatibility |
| `GET` | `/country-iso` | None | — Compatibility | Return the caller's ISO country code when GeoIP data is available. | compatibility |
| `GET` | `/city` | None | — Compatibility | Return the caller's city when GeoIP data is available. | compatibility |
| `GET` | `/coordinates` | None | — Compatibility | Return the caller's latitude and longitude when GeoIP data is available. | compatibility |
| `GET` | `/asn` | None | — Compatibility | Return the caller's autonomous system number when GeoIP data is available. | compatibility |
| `GET` | `/asn-org` | None | — Compatibility | Return the caller's autonomous system organization when GeoIP data is available. | compatibility |
| `GET` | `/{ip}` | None | — Compatibility | Look up the supplied IPv4 or IPv6 address from the path and return its available address and GeoIP fields; invalid addresses are rejected. | compatibility |
| `GET` | `/{ip}/json` | None | — Compatibility | Return the supplied IPv4 or IPv6 address lookup as echoip-compatible JSON, regardless of `Accept`. | compatibility |
| `GET` | `/{ip}/{field}` | None | — Compatibility | Return one of `ip`, `ip_decimal`, `country`, `country_iso`, `region_name`, `region_code`, `city`, `zip_code`, `time_zone`, `asn`, `asn_org`, `hostname`, `latitude`, or `longitude` for the supplied address as plain text; unavailable or unknown fields are rejected. | compatibility |
| `GET` | `/api/{api_version}` | None | v1Info | Return the API discovery envelope with the current version and available service URLs. |  |
| `GET` | `/api/{api_version}/homepage` | None | v1Homepage | Return the canonical localized homepage envelope: title, description and sections; this is the JSON data model rendered by `/`. |  |
| `GET` | `/api/{api_version}/json` | None | v1Json | Return the caller's address and lookup fields as JSON. |  |
| `GET` | `/api/{api_version}/ip` | None | v1Ip | Return the caller's IP address. |  |
| `GET` | `/api/{api_version}/ip/{ip}` | None | v1IpLookup | Look up a supplied IPv4 or IPv6 address and return its available address and GeoIP fields; invalid addresses are rejected. |  |
| `GET` | `/api/{api_version}/country` | None | v1Country | Return the caller's country name when GeoIP data is available. |  |
| `GET` | `/api/{api_version}/country-iso` | None | v1CountryIso | Return the caller's ISO country code when GeoIP data is available. |  |
| `GET` | `/api/{api_version}/city` | None | v1City | Return the caller's city when GeoIP data is available. |  |
| `GET` | `/api/{api_version}/coordinates` | None | v1Coordinates | Return the caller's latitude and longitude when GeoIP data is available. |  |
| `GET` | `/api/{api_version}/asn` | None | v1Asn | Return the caller's autonomous system number when GeoIP data is available. |  |
| `GET` | `/api/{api_version}/asn-org` | None | v1AsnOrg | Return the caller's autonomous system organization when GeoIP data is available. |  |
| `GET` | `/api/{api_version}/port/{port}` | None | v1PortCheck | Check TCP reachability for the requested port and return the result. |  |
| `GET` | `/compat/ifconfig.me/ip` | None | — Compatibility | Return the caller's IP as plain text. | compatibility |
| `GET` | `/compat/ifconfig.me/all.json` | None | — Compatibility | Return ifconfig.me-style JSON for the caller's IP and available lookup fields. | compatibility |
| `GET` | `/compat/ipinfo.io` | None | — Compatibility | Return ipinfo.io-style JSON for the caller's IP and available lookup fields. | compatibility |
| `GET` | `/compat/ipinfo.io/{ip}` | None | — Compatibility | Return ipinfo.io-style JSON for the supplied IPv4 or IPv6 address. | compatibility |
| `GET` | `/compat/ipify` | None | — Compatibility | Return the caller's IP as plain text; `?format=json` returns `{"ip":"..."}`. | compatibility |
| `GET` | `/compat/ifconfig.me/{path}` | None | — Compatibility | Serve a supported ifconfig.me public lookup path. | compatibility |
| `GET` | `/ip.txt` | None | — Compatibility | Plain-text compatibility alias for `/ip`. | compatibility |
| `GET` | `/country.txt` | None | — Compatibility | Plain-text compatibility alias for `/country`. | compatibility |
| `GET` | `/country-iso.txt` | None | — Compatibility | Plain-text compatibility alias for `/country-iso`. | compatibility |
| `GET` | `/city.txt` | None | — Compatibility | Plain-text compatibility alias for `/city`. | compatibility |
| `GET` | `/coordinates.txt` | None | — Compatibility | Plain-text compatibility alias for `/coordinates`. | compatibility |
| `GET` | `/asn.txt` | None | — Compatibility | Plain-text compatibility alias for `/asn`. | compatibility |
| `GET` | `/asn-org.txt` | None | — Compatibility | Plain-text compatibility alias for `/asn-org`. | compatibility |
| `GET` | `/branding/logo` | None | — Binary | Serve the configured or embedded brand logo. |  |
| `GET` | `/static/{path}` | None | — Binary | Serve an allowlisted embedded static asset. |  |
| `GET` | `/theme.css` | None | — Binary | Serve the theme stylesheet for the current request preferences. |  |
| `GET` | `/server/tracking.js` | None | — Binary | Serve configured analytics JavaScript only after analytics consent; return 404 when tracking is disabled, consent is absent, or the request uses an overlay network. |  |
| `GET` | `/cli/binaries/{filename}` | Optional bearer token | — Binary | Download a published CLI binary when binary download authorization is enabled. |  |
| `GET` | `/api/healthz.txt` | None | — | Plain-text response from the unversioned health alias. |  |
| `GET` | `/api/{api_version}/server/healthz.txt` | None | — | Plain-text response from the versioned health endpoint. |  |
| `GET` | `/api/{api_version}/version` | None | v1Version | Return the running server version for CLI compatibility checks. |  |
| `GET` | `/manifest.json` | None | — Binary | Serve the installable web app manifest. |  |
| `GET` | `/sw.js` | None | — Binary | Serve the service worker for offline static assets. |  |
| `GET` | `/robots.txt` | None | — Binary | Serve the crawler policy and sitemap location. |  |
| `GET` | `/sitemap.xml` | None | — Binary | Serve the dynamically generated public-page sitemap. |  |
| `GET` | `/feed.xml` | None | — Binary | Serve the Atom feed; IPGaze returns a valid empty feed because it has no public item collection. |  |
| `GET` | `/rss.xml` | None | — Binary | Serve the RSS feed; IPGaze returns a valid empty feed because it has no public item collection. |  |
| `GET` | `/favicon.ico` | None | — Binary | Serve the embedded or configured browser icon. |  |
| `GET` | `/.well-known/security.txt` | None | — Binary | Publish security reporting contacts, disclosure policy, and request-resolved canonical links. |  |
| `GET` | `/.well-known/llms.txt` | None | — Binary | Serve the generated AI agent discovery document. |  |
| `GET` | `/llms.txt` | None | — Binary | Alias for the generated AI agent discovery document. |  |
| `GET` | `/server/docs/swagger/theme.css` | None | — Binary | Serve the Swagger UI theme stylesheet. |  |
| `GET` | `/server/docs/graphql/theme.css` | None | — Binary | Serve the GraphiQL theme stylesheet. |  |
The echoip compatibility endpoints preserve echoip request and response
behavior. GeoIP-dependent fields are available when lookup data is available.
The versioned lookup routes return the same product information through JSON,
plain text, or HTML as appropriate. The standard GraphQL and CLI capabilities
follow AI.md PARTS 14 and 32.

IPGaze does not store public content records. `geoip.content_restrictions`
therefore remains empty; lookup fields are response data, not content IDs, and
are never masked by country-based content restrictions.
### UI components

| Component | Classes (block and elements) | Variants | States |
|-----------|------------------------------|----------|--------|
| Debug component gallery | `.component-gallery-matrix`, `.component-gallery-variant`, `.component-gallery-states` | Dark/light themes and LTR/RTL direction, shown in four isolated preview panels | Each preview renders independently with theme-scoped color tokens and state examples |
| Public IP lookup | `.page-header`, `.page-header--hero`, `.page-title`, `.page-lead`, `.text-center`, `.badge`, `.badge-{status}`, `.stack`, `.cluster`, `.homepage-current-ip`, `.homepage-current-ip-value`, `.homepage-lookup-grid`, `.search-form`, `.search-form-row`, `.search-form-input`, `.btn`, `.btn-primary`, `.btn-secondary`, `.btn-lg`, `.copy-value`, `.copy-btn`, `.copy-icon`, `.copy-text`, `.table-wrapper`, `.data-table`, `.long-string`, `.visually-hidden`, `.grid`, `.hub-list`, `.hub-item`, `.hub-link`, `.hub-title`, `.hub-desc`, `.text-muted`, `.stats-grid`, `.stat`, `.stat-label`, `.stat-value`, `.form-group`, `.form-group-label`, `.input`, `.input-lg`, `.code-block`, `.code-content`, `.alert`, `.alert-info`, `.map-preview`, `.map-tile`, `.map-marker-overlay` | Caller IP and available GeoIP details, a prominent copyable current IP in the lead, a JavaScript-independent GET form for another IP in the format widget, CLI examples, and the GeoIP map preview; a long IPv6 remains in a constrained, single-line scroll-box beside its copy control without widening the page; results stack above the widget until both columns can fit the table minimum, then use two columns; map attribution and coordinate fallback stay visible when required | The lookup form preserves the requested address in the URL and server-rendered result; GeoIP fields may be unavailable; the Tor/I2P notice appears for hidden services; map tiles load lazily and coordinates remain visible when unavailable |
| GeoIP map preview | `.map-preview`, `.map-tile`, `.map-marker-overlay` | Full-width responsive square preview with a location marker; coordinates and view-larger link remain available if the tile fails, while Tor/I2P shows coordinates only | Tile loading, loaded, unavailable; coordinates remain visible when available |
| Form submission | `.btn` | Actions show visible progress and suppress accidental repeat submissions | Normal, busy, and ready again after an error or restored page |
| PWA lifecycle | `.banner-dock`, `.site-banner`, `[data-js-offline-indicator]`, `[data-install-action]` | Offline status and update/install prompts appear only when their browser events apply; the app remains fully usable without JavaScript or a service worker | Online/offline, update available, dismissed update, install available, installed, and registration failure |

### JavaScript features

| File | Page or component | Feature | User action | Why HTML and CSS cannot do it |
|------|------------------|---------|-------------|--------------------------------|
| `static/js/pages/home.js` | Homepage | Lookup command preview | Visitors change the address, output field, or port to update the displayed result and curl command before opening or copying it. | The preview combines multiple live form values and lookup data; HTML and CSS cannot compute and update that output. |
| `static/js/pages/home.js` | Homepage | GeoIP map tile fallback | Visitors retain the coordinate view when a map tile fails to load. | The browser's resource load/error event identifies tile failure; HTML and CSS cannot react to that event and switch the preview state. |
| `static/js/app.js` | Health page | Accessible refresh countdown | Visitors pause or resume the 30-second refresh; reduced-motion visitors start paused. | The browser must track elapsed seconds, honor the reduced-motion preference, and navigate when the countdown completes. |
| `static/js/components/pwa.js` | PWA lifecycle | Offline status, build recovery, service worker updates, and installation | Visitors see connection state, accept or defer an app update, retry after a build change, or install the app when the browser offers it. | Browser online, service worker, install, and response-build events require event handlers; the server-rendered page and its regular forms remain usable without them. |
| `static/js/app.js` | OpenAPI and GraphQL documentation | Load interactive documentation assets on demand | Visitors open an API documentation page and receive its ordered vendor and page scripts. | The browser must load and sequence JavaScript resources only when the corresponding interactive documentation page is present. |
| `static/js/docs-graphql.js` | GraphQL documentation | Interactive query explorer and editor accessibility | Visitors compose and run GraphQL queries and use labeled, responsive editor controls. | The vendor explorer executes queries and creates its editor controls in the browser; the no-JavaScript form and endpoint link remain server-rendered. |
| `static/js/docs-swagger.js` | OpenAPI documentation | Interactive API explorer and accessibility normalization | Visitors expand operations, inspect server selection, and try API requests with accessible headings and labels. | The vendor explorer renders and executes the interactive API controls in the browser; the OpenAPI endpoint remains available without JavaScript. |

### Page routes

IPGaze provides a public port-check form and result page. Shared contact and
report pages and actions are inventoried in the template specification.

| Path | Method | Page or action | Auth | Purpose | Form fields | Paired API route |
|------|--------|---------------|------|---------|-------------|------------------|
| `/port` | GET | Port check form | None | Accept a port number and display the check result without JavaScript. | `port` (query, integer 1–65535) | `GET /api/v1/port/{port}` |
| `/port/{port}` | GET | Port check result | None | Show the TCP reachability result for the requested port and caller address. | N/A | `GET /api/v1/port/{port}` |
