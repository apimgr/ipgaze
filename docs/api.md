# API Reference

IPGaze accepts requests at the configured server URL. All lookup endpoints are
anonymous. A deployment may apply rate limits and block abusive traffic.
The versioned API prefix defaults to `/api/v1` and follows the live
`server.api_version` setting; the public-service examples below use its default.

The REST API is public. MCP uses the same API but requires an `Authorization:
Bearer` token. Visitors can issue an owner token from the tokens page or
`POST /api/v1/server/preferences/tokens/primary`; use a linked token for each
MCP client. Every MCP request must carry a valid owner, linked, or operator
Bearer token; cookies are not accepted by MCP. The public lookup API does not
require authentication.

API responses that depend on the caller, request headers, or credentials use
`Cache-Control: private, no-store`. Version responses use
`public, max-age=30`. GraphQL GET and POST responses use
`Cache-Control: private, no-store` because a query can include per-request
fields such as `health`.

When deployed behind a trusted proxy, caller identity uses the configured
`proxy.ip_header` selection and validates forwarded
chains against trusted proxy ranges. Addresses are normalized before lookup,
logging, and per-client enforcement; IPv4-mapped IPv6 addresses share their
IPv4 identity. See [Trusted Proxies](configuration.md#reverse-proxy) for the
automatic header order, pinning, and chain-walk behavior.

## Address Lookup

| Request | Result |
|---------|--------|
| `GET /` | The caller's address and lookup data, negotiated as HTML, JSON, or plain text |
| `GET /json` | The caller's lookup data as JSON |
| `GET /ip` | The caller's IP address as plain text |
| `GET /country` | Country name |
| `GET /country-iso` | ISO country code |
| `GET /city` | City |
| `GET /coordinates` | Latitude and longitude |
| `GET /asn` | Autonomous system number |
| `GET /asn-org` | Autonomous system organization |
| `GET /{ip}` | Lookup the supplied IPv4 or IPv6 address |

GeoIP is always active, while unavailable database data is omitted and lookup
continues fail-open. IPGaze has no public content records, so GeoIP content
restrictions do not mask lookup fields; they apply only to project-defined
public content entities. A `.txt` suffix forces plain text for supported field and API
routes. The root route chooses a response based on the request's `Accept`
header and User-Agent.

```bash
# Replace YOUR_SERVER with the deployed server origin.
# Caller IP as text
curl -q -LSsf https://YOUR_SERVER/ip

# Caller information as JSON
curl -q -LSsf https://YOUR_SERVER/json

# Get the localized homepage data model
curl -q -LSsf -H 'Accept: application/json' https://YOUR_SERVER/

# Lookup an address
curl -q -LSsf https://YOUR_SERVER/8.8.8.8
```

## Versioned API

The current API version is `v1`. API routes return JSON by default;
`Accept: text/plain` and `.txt` requests use the documented text representation
where that operation supports it. Health and GraphQL keep their defined bare
JSON contracts, and binary downloads keep their original content type.

Successful JSON responses use the `{ "ok": true, "data": ... }` envelope.
Errors use `{ "ok": false, "error": "CODE", "message": "..." }`.
Health endpoints are the exception and return the bare health document.

| Request | Description |
|---------|-------------|
| `GET /api/v1/homepage` | Localized homepage data (`title`, `description`, and `sections`) |
| `GET /api/v1` | API discovery document (same contract as `/api/autodiscover`) |
| `GET /api/v1/json` | Caller lookup information (JSON alias) |
| `GET /api/v1/ip` | Caller IP |
| `GET /api/v1/ip/{ip}` | Lookup a specific IP address |
| `GET /api/v1/country` | Caller country name |
| `GET /api/v1/country-iso` | Caller ISO country code |
| `GET /api/v1/city` | Caller city |
| `GET /api/v1/coordinates` | Caller latitude and longitude |
| `GET /api/v1/asn` | Caller autonomous system number |
| `GET /api/v1/asn-org` | Caller autonomous system organization |
| `GET /api/v1/port/{port}` | Check TCP reachability for a port |
| `GET /api/v1/server/healthz` | Server health |
| `GET /api/v1/version` | Version, commit, and build date |
| `GET /api/v1/server/about` | Application information |
| `GET /api/v1/server/help` | Help sections |
| `GET /server/help/mcp` | MCP setup guide |
| `GET /api/v1/server/help/mcp` | MCP setup data in the standard JSON envelope |
| `GET /api/v1/server/privacy` | Current privacy and tracking configuration, including the sanitized operator extension when configured |
| `GET /server/dpo` | Public Data Protection Officer contact page |
| `GET /api/v1/server/dpo` | DPO contact JSON (`name`, `email`, `privacy_url`) |
| `GET /server/tracking.js` | Consent-gated tracking script generated from live configuration; returns 404 without analytics consent or over Tor/I2P |
| `GET /api/v1/server/terms` | Terms sections |
| `GET /api/v1/server/security` | Security contact information |
| `GET /server/security/policy` | Coordinated disclosure policy |
| `GET /api/v1/server/security/policy` | Disclosure policy in the standard JSON envelope |
| `GET /server/security/thanks` | Public researcher acknowledgments |
| `GET /api/v1/server/security/thanks` | Acknowledgments in the standard JSON envelope: `entries` contains `{credit, date, severity}` items, newest first; an empty list is returned when no public credits exist |
| `GET /api/v1/server/contact` | Public report-form definition, CAPTCHA challenge, security URL, and abuse contact |
| `GET /api/v1/server/auth/check` | Validate an operator or owner Bearer token; returns `data.kind = "operator"` or `"owner"`, or 401 |
| `GET /server/security/report/{tracking_id}` | Researcher status page; requires the one-shot token when an acknowledgment email was delivered |
| `GET /api/v1/server/preferences` | Current guest preferences |
| `GET /server/preferences/tokens` | Public owner-token management page; lists tokens only with a valid owner cookie |
| `POST /server/preferences/token/create` | Issue an owner token without creating a resource; sets the owner cookie |
| `POST /server/preferences/token/restore` | Restore a primary owner token into this browser |
| `POST /server/preferences/token/reveal` | Reveal the primary token; requires the owner cookie and CSRF token |
| `POST /server/preferences/token/rotate` | Rotate the primary token; requires the owner cookie and CSRF token |
| `POST /server/preferences/token/revoke` | Revoke the primary token and delete its owner, linked tokens, and owned resources; requires typing the primary token's last four characters and a CSRF token |
| `POST /server/preferences/token/forget` | Clear this browser's saved owner token without revoking it |
| `POST /server/preferences/tokens` | Create a linked token; requires the primary owner cookie and CSRF token |
| `POST /server/preferences/tokens/{id}/reveal` | Reveal one linked token; requires the primary owner cookie and CSRF token |
| `POST /server/preferences/tokens/{id}/rotate` | Rotate one linked token; requires the primary owner cookie and CSRF token |
| `POST /server/preferences/tokens/{id}/update` | Rename a linked token or change its expiry; requires the primary owner cookie and CSRF token |
| `POST /server/preferences/tokens/{id}/revoke` | Revoke a linked token; requires the primary owner cookie and CSRF token |
| `GET /api/v1/server/preferences/tokens` | List masked owner and linked token metadata; requires the primary Bearer token |
| `POST /api/v1/server/preferences/tokens/primary` | Issue a primary owner token without other credentials |
| `POST /api/v1/server/preferences/tokens/primary/reveal` | Reveal the primary token; requires the primary Bearer token |
| `POST /api/v1/server/preferences/tokens/primary/rotate` | Rotate the primary token; requires the primary Bearer token |
| `DELETE /api/v1/server/preferences/tokens/primary` | Revoke the primary token and delete its owner; requires the primary Bearer token and `{"confirm":"<last4>"}` |
| `POST /api/v1/server/preferences/tokens` | Create a linked token; requires the primary Bearer token |
| `POST /api/v1/server/preferences/tokens/{id}/reveal` | Reveal a linked token; requires the primary Bearer token |
| `POST /api/v1/server/preferences/tokens/{id}/rotate` | Rotate a linked token; requires the primary Bearer token |
| `PATCH /api/v1/server/preferences/tokens/{id}` | Rename or change linked-token expiry; requires the primary Bearer token |
| `DELETE /api/v1/server/preferences/tokens/{id}` | Revoke a linked token; requires the primary Bearer token |
| `POST /api/v1/server/preferences` | Update guest preferences |
| `GET /server/preferences/sync` | Export guest preferences as a URL and base64url code; negotiates HTML, text, and JSON. Consent and credentials are excluded |
| `POST /server/preferences/sync` | Import guest preferences from the form's `code` field |
| `GET /server/preferences/sync/import` | Apply guest preferences from direct query parameters or a code |
| `GET /api/v1/server/preferences/sync` | Export guest preferences, including the full URL and code |
| `GET /api/v1/server/preferences/sync/import` | Import guest preferences and return applied/ignored fields |
| `POST /api/v1/server/contact` | Submit a report for review, then repeat its fields with the review token and confirmation to deliver it. Security-report success includes its tracking ID and promises an acknowledgment email only when delivery succeeds |
| `POST /server/contact` | Submit a report for review and confirm delivery; the browser form is CSRF-protected |
| `POST /server/announcements/dismiss` | Dismiss a configured dismissible announcement for this browser |
| `POST /server/consent` | Save cookie consent; browser forms redirect back, while fetch requests receive `204` |
| `POST /server/ccpa` | Save the data-sale opt-out choice; browser forms redirect back, while fetch requests receive `204` |
| `POST /api/v1/server/reports/{name}` | Submit browser reports to `csp`, `nel`, `default`, `deprecation`, `intervention`, `crash`, or `error` |
| `GET /api/v1/cli/binaries/{filename}` | Download a published CLI binary; optional bearer auth follows `cli.binary_download.require_auth` |
| `GET /api/v1/server/swagger` | OpenAPI document, negotiated as JSON or plain text |
| `GET` or `POST /api/v1/server/graphql` | Query-only GraphQL endpoint. GET requires `query`; without it, the server returns 422 with `application/graphql-response+json`. POST accepts GraphQL queries, never mutations |
| `POST /api/v1/server/mcp` | MCP Streamable HTTP endpoint |

## echoip-Compatible Address Paths

The unversioned echoip-compatible routes also accept a literal address in the
path. `GET /{ip}/json` returns the full lookup JSON directly, independent of
the `Accept` header. `GET /{ip}/{field}` returns the selected value as plain
text. Supported fields are `ip`, `ip_decimal`, `country`, `country_iso`,
`region_name`, `region_code`, `city`, `zip_code`, `time_zone`, `asn`,
`asn_org`, `hostname`, `latitude`, and `longitude`. Unknown or unavailable
fields return an error.

The `{id}` path value and `id` fields in token responses are opaque UUIDs. The database integer key stays private.

The auth-check endpoint accepts operator and active owner Bearer tokens and
returns their kind without echoing the credential. Browser reports accept the
`csp`, `nel`, `default`, `deprecation`, `intervention`, `crash`, and `error`
route names. CSP accepts legacy `application/csp-report` and modern
`application/reports+json`; `error` accepts `application/json`; the other
routes accept `application/reports+json`. Accepted reports return an empty
`204`; rate-limited reports return an empty `429` with `Retry-After`. Security
logs retain only report metadata and sanitized CSP origin/directive fields,
never report URLs or bodies.

The owner-token list response contains `data.primary`, `data.linked`, and
`data.max_linked`. Token objects use `token_masked` and UTC RFC 3339 timestamps;
raw tokens appear only in issue, create, reveal, or rotate responses. Linked-token
create, reveal, and rotate responses name the raw credential `linked_token`.
Token objects expose `scope`: primary tokens use `global`; linked tokens use
`read` or `read-write`. Linked-token creation accepts an optional `scope` field
(default `read-write`), and the browser token page offers the same choices.
Insufficient scope is rejected with `403` and
`WWW-Authenticate: Bearer error="insufficient_scope"`. Create and update
requests accept `expires` (`never`, `7d`, `30d`, `90d`, or
`1y`) or `expires_on` (`YYYY-MM-DD`), but not both.


Token list responses contain masked values and metadata only. The raw value is
returned only by a token issuance or reveal action; reveal responses disable
caching. Token-management APIs accept the primary owner's Bearer token, while
linked tokens cannot manage other tokens. Token-management routes are not
exposed as MCP tools.

Contact submissions enforce the `max_length` values returned by the form
definition, counting Unicode characters after trimming. Over-limit requests
return `422 VALIDATION_FAILED` with `details.field`, `details.rule`, and
`details.max_length`. A researcher's pasted key has `max_length: 16384`; an
HTTPS key URL has a separate 2048-character validation cap. The metadata keeps
one `max_length` value per field.

When an active PGP report-encryption key is configured, the security status
response includes its 40-character OpenPGP v4 fingerprint and the public-key URL.
Security report submission persists the encrypted report and returns its
tracking ID even when SMTP is unavailable or delivery fails. In that case the
researcher acknowledgment is skipped; use the returned tracking ID for follow-up.

GeoIP field endpoints remain registered when database data is unavailable; port
reachability is always enabled. Some protocol endpoints depend on their
feature configuration. See the live
OpenAPI document (`/api/swagger`) for the deployed route
inventory and request schemas.

## Health Checks

- `GET /server/healthz` is the canonical public route. Browsers receive the
  health page; recognized non-interactive HTTP clients without an explicit
  `Accept` header and `Accept: text/plain` receive localized, human-readable
  text; `Accept: application/json` returns the bare health JSON.
- `GET /api/v1/server/healthz` returns bare JSON by default. It returns
  machine-readable dot-notation text for `.txt`, `Accept: text/plain`, or a
  non-interactive client without an explicit `Accept` header. Explicit
  `Accept: application/json` overrides User-Agent detection.
- `GET /api/healthz` is a direct, versionless alias using the same API
  negotiation rules.
- `GET /healthz` is available only when `healthz.root.enabled` is true;
  it directly uses the canonical frontend handler and never redirects.

Every health route reports the status code from the health state: healthy,
degraded, and restart-required return `200`; unhealthy, maintenance, and
shutting-down return `503`. The public response reports version/build/runtime
information, enabled features, subsystem checks, and aggregate statistics. It
includes cached per-database GeoIP and per-list blocklist checks, plus one
stable `public_ip` aggregate check for the configured echo-service set.
Frontend text translates cache and remote-database fallback state to
enabled/disabled values; API text retains the raw dot-notation fields.
The frontend JSON and API JSON views use the same health snapshot, refreshed
with cached checks. Uptime, timestamp, and persisted request counters therefore
remain identical across those views within a refresh window; only
`stats.active_connections` is sampled per response.
When a degraded configuration condition has no component check, the response
includes `degraded_reasons` with public-safe identifiers such as
`server_token_invalid`, `secrets_unreadable`, and `config_conflict`. The health
page localizes each reason and labels the list with a localized heading.
Those checks expose only `ok`, `degraded`, or `error` and refresh at least
every 60 seconds and after a data update. A blocklist source becomes `degraded`
when its last good copy is older than 72 hours; its last good entries remain
active, and a source that has never loaded reports `degraded`. The response does
not expose private configuration, credentials, or internal addresses. While
maintenance is active, the JSON maintenance guidance can include operator
diagnostics; human-readable text and HTML omit that raw guidance and internal
paths.

The health feature object reports `geoip: "active"`; GeoIP dataset availability
appears only in `checks.geoip_*`. It also reports
`cache.fallback: true` while rate limiting uses the in-process counter after an
external cache outage. During that fallback, `checks.cache` is `error` and the
overall status is `degraded` while local counters continue enforcing limits.
Health responses also report only the database engine family (`db_type`) and
its `db_locality` (`local` or `remote`); they never expose a host or DSN.

While status is `maintenance`, the JSON response includes a `maintenance`
object with the public reason code, operator guidance, start time, and
`self_healing` retry state. The latter reports whether retries are enabled,
whether the configured attempt limit is exhausted, the attempt count, and the
last and next retry timestamps. Frontend text and HTML show a localized
maintenance summary, reason, start time, and recovery state without raw
operator guidance or internal paths; the versioned API text view uses dotted
keys.

## API Documentation and Discovery

| Request | Description |
|---------|-------------|
| `GET /server/docs/swagger` | Interactive Swagger UI |
| `GET /api/swagger` | OpenAPI document, negotiated as JSON or plain text |
| `GET /server/docs/graphql` | GraphiQL UI |
| `GET` or `POST /api/graphql` | Query-only GraphQL direct alias; GET without `query` returns 422 with `application/graphql-response+json` |
| `GET /api/autodiscover` | Unversioned `{ok,data}` discovery document containing `name`, `version`, `api.current_version`, public `urls`, and CLI `cli_versions` / `cli_min_version`; `onion` and `i2p` appear only when their overlay is running and `tor.expose` or `i2p.expose` is true |
| `GET /llms.txt` | Machine-readable service and API summary |
| `GET /.well-known/llms.txt` | Well-known alias for the same summary |

GraphQL execution errors use HTTP `200` and the standard GraphQL response map;
each error includes `extensions.code` (the REST error code) and
`extensions.status` (the corresponding REST HTTP status). Transport and
validation failures use their applicable HTTP status and the same extensions.

`llms.txt` includes the API rate limit, public endpoints, the MCP endpoint and
canonical API/security contact addresses. Operators can disable generated
endpoint and schema sections or append up to ten validated Markdown sections
with `web.llms` configuration. Custom HTML is escaped and links are limited to
HTTPS and relative paths.

## Server-Rendered Pages

These public pages render HTML for browsers and use the same frontend content
negotiation as the lookup pages. Forms submit through server routes, so their
core flows work without JavaScript.

| Page | Purpose |
|------|---------|
| `GET /` | Look up the visitor's address and show the lookup interface |
| `GET /port` | Enter a TCP port number to check reachability from the server; the form works without JavaScript |
| `GET /port/{port}` | Show the reachability result for a TCP port; the page calls the same check as `GET /api/v1/port/{port}` |
| `GET /server` | Redirect to the server About page |
| `GET /server/about` | Application and service information |
| `GET /server/help` | Usage help |
| `GET /server/help/mcp` | MCP client setup instructions |
| `GET /server/healthz` | Public server health page |
| `GET /server/privacy` | Privacy and tracking information |
| `GET /server/terms` | Terms of service |
| `GET /server/contact` | Contact and typed report forms; submissions use `POST /server/contact` |
| `GET /server/dpo` | Data protection contact information |
| `GET /server/security` | Security overview and reporting links |
| `GET /server/security/policy` | Coordinated disclosure policy |
| `GET /server/security/thanks` | Public researcher acknowledgments |
| `GET /server/security/report/{tracking_id}` | Private researcher report status |
| `GET /server/preferences` | Guest theme, language, consent, and lookup preferences |
| `GET /server/preferences/tokens` | Owner and linked token management; credentials gate actions |
| `GET /server/preferences/sync` | Export or import portable guest preferences |
| `GET /server/docs/swagger` | Interactive REST API documentation |
| `GET /server/docs/graphql` | Interactive GraphQL explorer |

`GET /theme.css` serves the shared, build-versioned theme variables as an
external stylesheet. The Swagger and GraphQL theme stylesheets are served at
`GET /server/docs/swagger/theme.css` and
`GET /server/docs/graphql/theme.css`; both use the selected theme. These are
page assets rather than navigable pages. `/server/tracking.js` is a
consent-gated script endpoint, not a page. The service worker and other static
or machine-readable resources are listed in the relevant API and integration
sections.

## Errors and Limits

Invalid IP addresses return a client error. Rate-limited requests return
`429 Too Many Requests`; retry behavior may include a `Retry-After` header.
Detailed error response fields and schemas are defined by the live OpenAPI
document.
