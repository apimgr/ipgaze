# Configuration

Complete configuration reference for **ipgaze**.

## Configuration File

ipgaze creates `server.yml` on first run with only explicitly seeded values;
built-in defaults are not written as a commented configuration template. The
effective configuration is merged from built-in defaults, `server.yml`,
ordered `server.d/*.yml` and `server.d/*.yaml` drop-ins, `secrets.yml`,
every-start environment variables, and command-line flags, in that order.
`server.yml` is the base; drop-ins override it by key; `secrets.yml` contains
credentials. Settings remain in the
file that supplies them. The database stores operational state and issued API
token records; operator settings do not live in the database.

### Default Location

| User Type | Path |
|-----------|------|
| Root | `/etc/apimgr/ipgaze/server.yml` |
| Regular user | `~/.config/apimgr/ipgaze/server.yml` (XDG `$XDG_CONFIG_HOME` honored) |
| Docker container | `/config/ipgaze/server.yml` |

The `--config` flag or the `CONFIG_DIR` environment variable can override the
configuration directory on every startup. The flag takes precedence over the
environment variable.

### Drop-in Files

For optional overrides, place `*.yml` or `*.yaml` files in
`{config_dir}/server.d/`. Drop-ins are read in byte-wise filename order.
Mappings merge recursively; a scalar or list replaces the lower-layer value,
and lists are never appended. Hidden files, backups (`*.bak`, `*~`, `*.orig`),
other extensions, and subdirectories are ignored. A drop-in symlink may point
to any regular file and is read through as a read-only source; changes to a
setting supplied by it are refused, and its target is never chmodded or
replaced. `server.yml`, `secrets.yml`, `server.d/`, and other app-owned paths
may also point to targets outside the configuration directory. The server
repairs modes on app-owned targets, creates dangling targets when it creates
the corresponding file or directory, and preserves the links when writing.

Missing and `null` values do not override lower layers. Empty values also fall
through unless that setting explicitly defines an empty value. Invalid values
are ignored with one warning naming the source file, line, and key. Files that
cannot be parsed are skipped at startup; during a reload, the last good
configuration stays active. Changes to `server.yml`, `server.d/`, or
`secrets.yml` are hot-reloaded, except the settings documented as requiring a
restart.

The first run does not create files in `server.d/`. It writes only values seeded
from init-only environment variables; when the server selects its first random
port, it adds that value to `server.yml`. A setting changed by the server is
written to the file that currently supplies it; a setting supplied only by its
built-in default is written to `server.yml`. Credentials are always written to
`secrets.yml`. Files are updated atomically. `--config` prints the merged
settings and their supplying layer, with secret values masked.

The files `server.yml`, `secrets.yml`, and each drop-in use mode `0600`;
`server.d/` uses `0700`. The server repairs modes when possible. If a
read-only file cannot be changed, a file that is not group- or world-writable
is used with one warning; an unsecurable group- or world-writable drop-in is
ignored, while an unusable `server.yml` or `secrets.yml` stops startup. Backups
include `server.d/` and `secrets.yml` when they exist. The archived copy blanks
`server.token` and `backup.encryption.password`; restore keeps the target host's
operator token.

Older releases used `{config_dir}/yaml.d/`. If `server.d/` is absent, startup
renames `yaml.d/` to `server.d/` once without changing the files. If both
directories exist, `server.d/` is used and a warning is logged; a read-only
configuration directory keeps `yaml.d/` and reads it as `server.d/`.

### Operator Page Content

Optional `server.branding.content.*` settings in `server.yml` or any
`server.d/` drop-in customize About, privacy, terms, header, and footer
content. Markdown, HTML, and text are supported where specified; HTML output
is sanitized, each body is limited to 256 KiB, and edits are hot-reloaded.

Startup logs list loaded drop-ins at info level. Debug logs identify the source
files when a later setting overrides an earlier one; configuration values are
not included in those override messages.

### Migration

If a legacy `server.yaml` is found next to the expected `server.yml` path,
it is automatically renamed to `server.yml` on startup.

### Example Configuration

Configuration is grouped into the sections defined by the key reference,
including `server:`, `web:`, `limit:`, `data:`, `cache:`, and `geoip:`. Page
configuration uses `server.pages:`.

```yaml
# IPGaze Server Configuration
server:
  port: "64123"
  fqdn: "ip.example.com"
  address: "[::]"
  mode: production

  logs:
    level: warn

  seo:
    feed:
      max_items: 50
      title: ""

  database:
    driver: sqlite

  restore:
    max_archive_size: 1G
    max_expanded_size: 4G
    max_files: 10000
    max_file_size: 512M
    max_ratio: 100

compliance:
  gdpr: false
  ccpa: false
  hipaa: false
  soc2: false
  pci_dss: false
  iso27001: false
  fedramp: false
  lgpd: false
  pipeda: false
  appi: false
  pdpa: false

tracking:
  type: ""
  id: ""
  url: ""

third_party:
  maps:
    enabled: true
    provider: openstreetmap
    tile_url: "https://tile.openstreetmap.org/{z}/{x}/{y}.png"
    attribution: "© OpenStreetMap contributors"
    proxy: false
    geocoder_url: "https://nominatim.openstreetmap.org"

healthz:
  root:
    enabled: false

web:
  ui:
    theme: dark
  cors: "*"

geoip:
  deny_countries: []
  allow_countries: []
  unknown_behavior: allow
  tor_behavior: allow
  presets: {}
  content_restrictions: {}
```

Enabling any individual compliance standard requires
encrypted backups. `ipgaze --maintenance compliance report` prints enabled
standards and effective retention settings, owner/token/open-report counts,
retained compliance events from the last 30 days, the last backup time, and
the audit-chain integrity result. A standard flag records the operator's
configured scope; it does not certify that the deployment meets that standard.

## WebUI Toasts

Visitor-facing success and information toasts default to three seconds;
warnings default to five seconds, and errors always require manual dismissal.
Configure placement and durations under `server.notifications.webui`:

```yaml
server:
  notifications:
    webui:
      position: top-right # top-right, top-left, bottom-right, bottom-left
      duration: 3 # success and information; 0 disables auto-dismiss
      warning_duration: 5 # warnings; 0 disables auto-dismiss
```

## Search Crawling and Sitemap

`/robots.txt` is generated from `web.robots.allow` and `web.robots.deny`.
The defaults allow `/` and `/api` and deny no paths. The same rules filter
`/sitemap.xml`, which is always served; there is no enable switch. Only public
frontend pages allowed by those rules appear in the sitemap. AI crawlers use
the same policy as every other crawler; there are no per-crawler rules.

```yaml
web:
  robots:
    allow:
      - /
      - /api
    deny: []

server:
  seo:
    sitemap:
      max_urls: 50000
      include_images: false
```

`server.security.encryption_key` is generated and stored in `secrets.yml` on
first run. It protects sensitive data stored by the application, including
security report contents and researcher credit names. Keep the secrets file
private and preserve its backup with the database.

Closed security reports are removed by the daily `security_cleanup` task
after `server.security.reports.retention_days` days from `closed_at` (default
365). Open reports are retained. Rotated PGP keys used for in-flight reports
are pruned after their 30-day grace period.

```yaml
server:
  security:
    reports:
      retention_days: 365
```

## Configuration Precedence

For the listener port and address, the precedence (highest wins) is:

1. CLI flag (e.g. `--port`, `--address`)
2. Runtime environment variable (`PORT` or `LISTEN`), checked every startup
3. Early config peek (`server.port` or `server.address`)
4. Built-in default

Directory variables are also checked every startup. Their precedence is the
matching CLI flag, then the environment variable, then the platform default.
Initialization-only variables seed their owning config or secrets file on the
first run and are ignored on later starts; see the table below.

## Environment Variables

The server reads only the variables listed here. Every-start variables override
file settings and are never saved. Init-only variables seed the configuration
on the first run and are ignored afterward. Command-scoped variables are read
only by the named command. There is no generic `{PROJECT_NAME}_*` override;
`${NAME}` references inside configured connection strings are the documented
exception.

### Every-Start Variables

| Variable | Description |
|----------|-------------|
| `NO_COLOR` | Disable ANSI color output when set and non-empty |
| `TERM` | Terminal type; `TERM=dumb` disables ANSI color/control sequences and forces CLI mode |
| `DOMAIN` | FQDN override for hostname resolution |
| `PORT` | Listener port; precedence is `--port`, `PORT`, merged config, then default |
| `LISTEN` | Listener address; precedence is `--address`, `LISTEN`, merged config, then `[::]` |
| `MODE` | `production` (default; `prod`), `development` (`dev`, `devel`), or explicit `debug` |
| `DEBUG` | Truthy value enables the debug flag; `--debug` takes precedence |
| `PID_FILE` | PID file path; `--pid` takes precedence |
| `TZ` | Server timezone; defaults to `America/New_York` |

### Directory Variables

Directory variables apply on every start. For data, log, cache, and backup directories,
precedence is the matching flag, then environment variable, then the matching
`data.dir`, `log.dir`, `cache.dir`, or `backup.dir` key, then the platform default. `config.dir`
is not used to locate `server.yml`; `--config` and `CONFIG_DIR` do that.

| Variable | Flag | Description |
|----------|------|-------------|
| `CONFIG_DIR` | `--config` | Configuration directory containing `server.yml` |
| `DATA_DIR` | `--data` | Application data directory |
| `LOG_DIR` | `--log` | Log directory |
| `DATABASE_DIR` | None | SQLite database directory |
| `BACKUP_DIR` | `--backup` | Backup directory |
| `CACHE_DIR` | None | Cache directory |

### Command-Scoped Variables

These are not read by the running server and are never saved:

| Variable | Read by | Description |
|----------|---------|-------------|
| `IPGAZE_OUTPUT_COLOR` | Every binary | Color preference for that binary's terminal output |
| `IPGAZE_OUTPUT_EMOJI` | Every binary | Emoji preference for that binary's terminal output |
| `IPGAZE_BACKUP_PASSWORD` | `--maintenance restore`, `--maintenance backup test` | Archive password; never logged |
| `IPGAZE_BACKUP_PASSWORD_NEW` | `--maintenance restore` | New scheduled-backup password for encrypted restores; never logged |
| `IPGAZE_UPDATE_ATTEMPT` | Re-executed update candidate only | Internal self-update marker, not an operator setting |

### Init-Only Variables (First Run Only)

These seed `server.yml` on the first run, then are ignored. Credentials are
saved to `secrets.yml`:

| Variable | Seeds |
|----------|-------|
| `APPLICATION_NAME` | `server.branding.title` |
| `APPLICATION_TAGLINE` | `server.branding.tagline` |
| `DATABASE_URL` | Database connection string; credential-bearing URLs are saved in `secrets.yml` |
| `DB_TYPE`, `DB_HOST`, `DB_TOKEN` | Separate database driver, host/file URL, and libSQL token when `DATABASE_URL` is unset; the token is saved to `secrets.yml` |
| `DATABASE_DRIVER` | Deprecated alias for `DB_TYPE` |
| `CACHE_URL` | Cache connection string; credential-bearing URLs are saved in `secrets.yml` |
| `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD` | Separate cache settings when `CACHE_URL` is unset; the password is saved to `secrets.yml` |
| `I2P_ENABLED` | `server.i2p.enabled`; the `--i2p` flag applies on every start |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_TLS` | SMTP host, port, username, and TLS mode |
| `SMTP_PASSWORD` | SMTP password in `secrets.yml` |
| `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | SMTP sender name and address |

The database and cache variables are init-only so a saved connection is not
overridden on later starts. Change those settings in the files or through the
supported CLI command. `PORT` and `LISTEN` are every-start variables and are
never written to configuration files.

`DATABASE_URL` takes precedence over `DB_*`, and `CACHE_URL` takes precedence
over `CACHE_*`. SQLite and libSQL do not use `DB_PORT`, `DB_NAME`, `DB_USER`, or
`DB_PASSWORD`; those variables are ignored with a warning. A cache host without
`CACHE_TYPE` selects Valkey. A Unix socket can be supplied as `CACHE_HOST=unix:///run/valkey/valkey.sock`.

Boolean-like values are parsed via the server's truthy-value parser
(`config.ParseBool` / `config.IsTruthy`), not Go's `strconv.ParseBool`.

### Port and Address Resolution

The `--port`/`--address` CLI flags resolve in this order:

- Port: `--port` flag → `PORT` env on every start → `server.port` → random `64xxx` default
- Address: `--address` flag → `LISTEN` environment variable on every start → `server.address` → default `[::]` (dual-stack; falls back to `0.0.0.0` if the kernel has no IPv6)

### Docker Environment

```yaml
environment:
  PORT: 80
  LISTEN: '::'
  DATA_DIR: /data
```

## Port Selection

When no `--port`, `PORT`, or configured `server.port` is supplied, the server
chooses a random unused port in the `64000`-`64999` range and saves it to
`server.yml`. A `PORT` value is re-read on every startup and overrides the
persisted port; otherwise, the configured port is used.

## Scheduler

The built-in scheduler is always active while the server runs. Task state and
run history persist in `server.db`. Configure the scheduler timezone, startup
catch-up window, and individual task schedules under `scheduler`:

```yaml
scheduler:
  timezone: America/New_York
  catch_up_window: 1h
  backup_hourly:
    enabled: false
    schedule: "@hourly"
  blocklist_update:
    schedule: "0 4 * * *"
    retry_on_fail: true
    retry_delay: 1h
```

Schedules accept five-field cron expressions, `@hourly`, `@daily`, `@weekly`,
`@monthly`, and `@every` durations of at least 10 seconds. `geoip_update`,
`blocklist_update`, and `cve_update` accept `enabled`, `schedule`,
`retry_on_fail`, and `retry_delay`; other listed tasks accept `enabled` and
`schedule`, except `database_check` and `disk_check`, which accept only
`schedule`. All configured tasks accept `timeout` (default `1h`). Tasks marked
required in the built-in task list cannot be disabled. The
`--maintenance scheduler` commands inspect task state and history, run enabled
tasks, or change eligible task settings; see the [CLI reference](cli.md).

## GeoIP Databases

Configuration lives under `geoip`:

```yaml
geoip:
  deny_countries: []
  allow_countries: []
  unknown_behavior: allow
  tor_behavior: allow
  presets: {}
  content_restrictions: {}
```

GeoIP is always active. `deny_countries` blocks listed ISO codes;
`allow_countries` permits only listed known countries and takes precedence
when both are set. Unknown-location and Tor requests default to allow and can
be denied separately. All lists and content restrictions are empty by default.
`content_restrictions` applies only to stable IDs of project-defined public
content entities. IPGaze has no such records, so this map must remain empty;
lookup fields are response data and are never masked by content restrictions.

### Automatic Download

GeoIP databases auto-download on first run from
[sapics/ip-location-db](https://github.com/sapics/ip-location-db) and are
stored under `{data_dir}/security/geoip`. ASN (`origin-asn.mmdb`) and Country
(`user-country.mmdb`) data are PDDL. City data
(`dbip-city-ipv4.mmdb` and `dbip-city-ipv6.mmdb`) comes from DB-IP under
CC BY 4.0. Databases are validated before atomic replacement without an
upstream checksum. Each database is considered stale after 21 days and remains
usable while stale; GeoIP failures fail open. The required DB-IP attribution appears on
`/server/about` and in `LICENSE.md`. Databases are refreshed by the
`geoip_update` task (weekly by default).

## Tor

The Tor hidden service starts automatically when the `tor` binary is
available; there is no hidden-service enable or disable flag. The optional
`server.tor.use_network` setting defaults to `false`. When enabled, the
managed Tor process exposes its SOCKS listener only on loopback for
server-originated HTTP connections selected to use Tor. Requests from inbound
hidden-service visitors cannot choose outbound destinations. This includes
app-selected update, threat-data, GeoIP, notification, keyserver, and ACME
HTTP requests. User-supplied remote URLs remain outside the Tor client. If Tor
cannot provide the configured route, routed requests fail instead of falling
back to a direct connection.

```yaml
server:
  tor:
    binary: ""          # Empty means auto-detect
    expose: false        # Publish the onion address in /api/autodiscover
    use_network: false  # Route supported server-originated HTTP requests via Tor
    startup_timeout: 60  # Control-port file wait, 10-300 seconds
    contact_email: ""   # Optional address shown only in Tor responses
  update:
    cli_min_version: "" # Empty means no minimum CLI version is enforced
```

The Tor contact address is `server.tor.contact_email`. If it is empty, Tor
responses omit email contact details and never fall back to the clearnet
contact address. Legacy top-level `tor.contact_email` values are read as a
compatibility fallback.

In the standard Docker layout, Tor stores the onion hostname at
`/data/ipgaze/tor/site/hostname`.

### CLI Release Distribution

The server does not build or download client binaries. Provision release files
in the configured directory; the server reads `version.txt` and `sha256.txt`,
recomputes each binary's SHA-256, and advertises only matching files from
`/api/autodiscover`. A missing directory, metadata file, or binary returns an
empty version map, so clients see no available update. Directory changes are
picked up on the next autodiscover request.

The default directory is `{data_dir}/cli`. These settings belong in
`server.yml` or a `server.d/` drop-in:

```yaml
cli:
  binary_download:
    dir: "{data_dir}/cli"
    require_auth: false
```

Set `require_auth: true` to require an operator bearer token for binary
downloads. See the [CLI reference](cli.md#client-binary-distribution) for the
release filenames and update endpoint.

### Request Flood Detection and Permanent IP Blocks

Flood detection counts every request, including `429` responses, by client IP
and endpoint class. Defaults detect a count greater than 10 times the class
limit in a rolling 60-second window, block the IP for one hour, and send a
security alert. Allowlisted addresses bypass IP blocklists, request rate
limits, GeoIP country blocking, and automatic flood blocks. Authentication,
CSRF, path-security, and TLS checks still apply. Temporary blocks persist in
the database and expire automatically. Permanent blocks and allowlists accept
IPv4/IPv6 addresses or CIDRs; a bare address is treated as `/32` or `/128`.
Invalid entries and overly broad allowlist ranges (IPv4 `/0` through `/7`, IPv6
`/0` through `/15`) are skipped with a warning, without failing startup or
config reload. Allowlist entries are managed through the configuration files;
there is no allowlist API. If a block overlaps an allowlist entry, the
allowlist takes precedence.

IP and domain download lists are configured under `server.security.blocklists`.
The built-in FireHOL source is always present when blocklists are enabled;
`extra_sources` adds operator-managed HTTPS sources. Each source declares its
entry type and persisted line format. `auto` is the default; `plain` accepts
one IP address or CIDR per line, `cidr` accepts CIDRs only, and `hosts` reads
an IP from the first column of a hosts-style line. `cidr` and `hosts` require
`type: ip`. A source must contain at least one valid entry before its file is
replaced. Update attempts for a source are limited to one per hour.

```yaml
server:
  security:
    blocklists:
      enabled: true
      extra_sources:
        - id: threat-feed
          type: ip
          url: https://example.net/blocklist.txt
          format: cidr
          enabled: true
```

```yaml
server:
  security:
    abuse_detection:
      request_flood:
        multiplier: 10
        window: 60s
        block_duration: 1h
      auto_block_ip: true
      auto_alert: true
    blocked_ips:
      - cidr: 198.51.100.0/24
        reason: "Abusive network"
      - cidr: "2001:db8::/32"
        reason: "Abusive IPv6 range"
    allowlist:
      - cidr: 192.0.2.10
        description: "Monitoring host"
      - cidr: "2001:db8:1::/48"
        description: "Trusted monitoring network"
```

## I2P

I2P hosting starts by default in application containers such as Docker and
Podman. It is disabled by default on bare metal, in VMs, and in Incus/LXC
system containers. Set `server.i2p.enabled` to `true` to enable an eepsite on
those hosts or `false` to disable it in an application container. Overlay startup
runs in the background so it does not delay the HTTP listener. Health reports
`starting`, `healthy`, or `unavailable`; an overlay failure does not stop or
restart the clearnet server. IPGaze manages an
`i2pd` process when its binary is available; otherwise it connects to an
external SAMv3 bridge. Tunnel lengths
and quantities apply to the managed `i2pd` provider. `bootstrap_timeout` is
expressed in seconds and must be between 30 and 600. The managed provider
uses an isolated `i2pd.conf`, disables unrelated router services, and creates
the eepsite through a private SAM port; it does not load server tunnels from
other configuration locations. External SAM bridges must support SAM 3.1 or
newer.

Set `server.i2p.expose: true` to publish the active `.b32.i2p` address in
`/api/autodiscover`. Both overlay exposure settings default to `false`.

```yaml
server:
  i2p:
    enabled: false
    expose: false               # Publish the .b32.i2p address in autodiscover
    binary: ""                   # Empty means auto-detect i2pd
    sam_address: "127.0.0.1:7656" # External SAMv3 bridge fallback
    virtual_port: 80
    inbound_length: 3
    outbound_length: 3
    inbound_quantity: 5
    outbound_quantity: 5
    signature_type: 7
    bootstrap_timeout: 300         # Seconds; 5 minutes
```

The I2P data directory and keys are stored under
`/data/ipgaze/i2p/site/`; see [I2P integration](integrations.md#i2p-eepsite)
for provider behavior and the persistent destination.

## Reverse Proxy

When behind a reverse proxy, the built-in proxy-header detection uses
client-IP headers only when the immediate peer is trusted. IPv4-mapped IPv6
addresses are unmapped, IPv6 zones and transport ports are stripped, and all
consumers use the canonical full address. IPv6 addresses are not grouped by
prefix for rate limits or bans. Rate-limit state is bounded and expires.

Standard URL-forwarding headers (`X-Forwarded-Proto`, `X-Forwarded-Port`,
`X-Forwarded-Prefix`) are also accepted from trusted peers. Additional trusted
proxy CIDRs (beyond the private ranges, which are always trusted) can be added under
`proxy.trusted`:

```yaml
proxy:
  ip_header: auto
  trusted:
    - "203.0.113.0/24"
```

`proxy.ip_header: auto` selects the first present client address header in this
order: `X-Forwarded-For`, `Forwarded`, `CF-Connecting-IP`, `True-Client-IP`,
`X-Real-IP`, then `X-Client-IP`. Set it to one of those header names to read only
that header. The default chain headers combine repeated header fields, examine
at most the rightmost 32 hops, and walk from the nearest proxy toward the
client using the configured trusted proxy ranges. Invalid or obfuscated hops
stop the walk at the nearest valid address. Production deployments should pin
the header to the one their front proxy controls.

### nginx

```nginx
location / {
    proxy_pass http://172.17.0.1:64580;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-Port $server_port;
    proxy_set_header X-Forwarded-Prefix $http_x_forwarded_prefix;
    proxy_connect_timeout 3600s;
    proxy_send_timeout 3600s;
    proxy_read_timeout 3600s;
}
```

### Caddy

```
example.com {
    reverse_proxy 172.17.0.1:64580
}
```

### Traefik

```yaml
labels:
  - "traefik.enable=true"
  - "traefik.http.routers.ipgaze.rule=Host(`example.com`)"
  - "traefik.http.services.ipgaze.loadbalancer.server.port=80"
```

## MCP Endpoint

The Streamable HTTP MCP endpoint is always available at `/api/v1/server/mcp`,
with aliases at `/api/mcp` and `/mcp`. MCP requires an owner or operator Bearer token, while the REST API remains publicly accessible. Issue an owner token from the tokens page or API, then use a linked token for each MCP client. The
endpoint is stateless, accepts POST requests, validates the `Origin` header,
and applies the server's rate limits. It does not accept cookies or issue
MCP-specific tokens.

## Caching

Response/lookup caching is configured under `cache`:

```yaml
cache:
  dir: /var/cache/ipgaze
  # type: none, memory (default), valkey, or redis
  type: memory
  url: ""
  host: localhost
  port: 6379
  username: ""
  password: ""
  db: 0
  tls: false
  tls_skip_verify: false
  pool_size: 10
  min_idle: 2
  timeout: "5s"
  prefix: "ipgaze:"
  ttl: "1h"
```

Set `type: none` to disable caching entirely. The supported remote backends are
Valkey and Redis. `cache.dir` selects the cache directory when neither
`--cache` nor `CACHE_DIR` is set.

## Rate Limiting

Rate limiting is always enabled and bucketed by request class under
`limit`:

```yaml
limit:
  # Read: GET/HEAD requests
  read:
    requests: 120
    window: 60
  # Write: POST/PUT/PATCH/DELETE requests
  write:
    requests: 10
    window: 60
  # Health checks: /server/healthz and its configured aliases
  health:
    requests: 120
    window: 60
  # Token reveal, rotation, restore, and issue operations
  strict:
    requests: 10
    window: 900
  # Invalid, revoked, or expired Bearer credentials; lockout is per IP
  auth_failures:
    requests: 5
    window: 900
  # Absolute per-minute ceiling across endpoint classes
  global_burst: 240
```

Counters use sliding windows persisted in `server.db` by default. When
`cache.type` is `valkey` or `redis`, the counters use that external
cache instead, so rate limits are shared across server instances. Anonymous
requests use the normalized client IP; authenticated requests use the
validated token, and strict token actions use the owner identity.
Authentication failures are counted per IP and do not reset after a
successful request. If the external cache becomes unavailable, the limiter
continues with its HMAC-keyed in-process counter, seeded from the latest
`server.db` flush and flushed every 30 seconds and at shutdown. Health reports
`features.cache.fallback: true` while this fallback is active; `checks.cache`
is `error`, and overall health is `degraded` while the local counter continues
enforcing limits.

## Request Limits and Concurrency

Request body and timeout limits, plus active request capacity, are configured
under `limit` in `server.yml` or a `server.d/` drop-in:

```yaml
limit:
  max_body_size: 10MB
  max_active_requests: 128
  read_timeout: 30s
  write_timeout: 30s
  idle_timeout: 120s
```

`max_active_requests` is optional. When omitted, the limit is
`max(32, min(4096, logical CPUs × 64))`. An explicit value must be from 1 to
65,536. An omitted value uses the CPU-scaled default without a warning; a
present but malformed, zero, negative, or out-of-range value uses that default
and emits one warning. The server counts executing handlers;
idle keep-alive connections do not consume this limit. Requests arriving at
capacity receive `503 Service Unavailable` with `Retry-After: 1` immediately,
without a waiting queue. The limit and timeout changes apply by a graceful
HTTP server reload.

### Manual Connection Capacity and Soak

The server package has separate, manually started performance checks. They are
not part of `make test`. `./tests/performance.sh capacity` opens 500,000 HTTP/1.1
keep-alive connections to the production router and confirms each with a
`/server/healthz` request. Every connection continues to send that same health
request at staggered intervals shorter than half the configured idle timeout
throughout the hold. The check counts only connections that remain established
and return valid responses, and records connection count, heap use, goroutine
count, successful health responses, and request latency:

```sh
./tests/performance.sh capacity
```

The 24-hour soak is opt-in. Run it only when explicitly requested:

```sh
./tests/performance.sh soak
```

The soak uses a 25-hour idle timeout so each of the 500,000 sockets can remain
open for the full 24-hour hold while continuing to receive staggered health
requests at intervals shorter than half that timeout. Both modes run in a
dedicated Docker toolchain container
with a 32 GiB memory limit, 16 CPUs, a one-million file-descriptor limit, and a
bounded command timeout. The host must permit at least 1,000,000 open file
descriptors and have enough memory for the process and its socket buffers.
`IPGAZE_PERF_CONNECTIONS`, `IPGAZE_PERF_IDLE_TIMEOUT`, `IPGAZE_PERF_HOLD`,
`IPGAZE_PERF_SOAK_HOLD`, `IPGAZE_PERF_SOAK_IDLE_TIMEOUT`,
`IPGAZE_PERF_MEMORY`, `IPGAZE_PERF_CPUS`, `IPGAZE_PERF_CPU_SHARES`,
`IPGAZE_PERF_TIMEOUT`, and `IPGAZE_PERF_SOAK_TIMEOUT` can adjust a manually
started run. The script is never called by `make test` or CI.

## Owner and Linked Token Settings

Owner tokens can be issued from `/server/preferences/tokens` or the API without
creating an IP lookup resource. The primary token identifies its owner; linked
tokens provide separate credentials for MCP clients.

```yaml
token:
  max_linked: 25
  cookie_max_age: 1y
  idle_purge_days: 0
```

These owner-token settings use the root `token.*` section. Legacy
`server.tokens.*` values are migrated to this section; explicit root values
take precedence when both forms are present.

`cookie_max_age` is a sliding lifetime refreshed when the primary owner cookie
is used. `idle_purge_days: 0` keeps owners indefinitely. A positive value
deletes idle owners that have no owned resources, along with their tokens.

## CORS

`web.cors` is a single string value (not a nested object): an allowed
origin, `*` for any origin, or a comma-separated list of origins.

```yaml
web:
  cors: "*"
```

## Analytics Tracking

Configure an analytics provider under root `tracking`. Supported types are
`google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`, `umami`, `simple`,
and `cloudflare`; set `type: none` to disable tracking.

```yaml
tracking:
  type: plausible
  id: "example.com"
  url: ""
```

The `id` and `url` values depend on the provider. Self-hosted Matomo, Piwik,
OWA, and Umami require a URL; Fathom and Plausible accept an optional
self-hosted URL. Other provider requirements are validated at startup. The
generated same-origin `/server/tracking.js` endpoint waits for explicit
analytics consent, respects the CCPA opt-out and Global Privacy Control
signal, and checks the enforced CSP script allowlist. It returns 404 when
tracking is disabled, consent is absent, or the request is served over Tor or
I2P.
Simple Analytics also uses its no-script pixel only when consent is present
and `img-src` permits its host. For a third-party provider, add its script
host to `web.csp.script_src_extra`.
Clearnet tracking scripts and pixels are never loaded over Tor or I2P.

### Contact CAPTCHA and Disclosure Policy

The contact and security report forms share `server.pages.contact.captcha`. The
built-in `simple` challenge is the default and works without JavaScript. To use
an external provider, configure both keys; a missing key logs one warning and
falls back to `simple` without preventing startup. Provider hosts are added
only for the selected provider, and Tor/I2P requests always use the built-in
challenge. The built-in challenge stores only an answer hash with a
32-character challenge ID, expires after 10 minutes, and is consumed on the
first verification attempt. The report form handles abuse, DMCA, privacy, and
security reports. Each submission first returns a server-rendered review; the
second confirmed submission delivers it. Public form submissions use a 256 KiB
request limit, a hidden honeypot, single-use signed form and review tokens,
same-origin checks for browser posts, markup and link checks, blocked-word and
domain filters, duplicate detection, and in-memory IP, email, and global rate
limits. Repeated honeypot, CAPTCHA, content, origin, replay, or duplicate
rejections temporarily ban the source IP. Tor and I2P submissions skip per-IP
limits and strike bans.

```yaml
server:
  pages:
    contact:
      enabled: true
      success_message: "Thank you for your message. We'll respond soon."
      captcha: simple # simple, recaptcha, or hcaptcha
      captcha_site_key: ""
      captcha_secret_key: ""
      antispam:
        honeypot: true
        min_fill_seconds: 3
        max_age_seconds: 43200
        per_ip: 5
        per_email: 3
        global: 60
        window: 1h
        max_links: 10
        reject_markup: true
        blocked_words: []
        blocked_email_domains: []
        blocked_link_domains: []
        strikes: 3
        ban_hours: 24
        review_min_seconds: 2
        review_max_seconds: 900
        duplicate_window_hours: 24
    help:
      content:
        default: ""
      mcp: |
        IPGaze provides public IP and GeoIP lookup tools through its echoip-compatible API.

        Tools:
        - root returns the requesting address and available lookup data.
        - json returns the requesting address and available lookup data as JSON.
        - ipLookup looks up a supplied IPv4 or IPv6 address.
        - country, countryIso, city, coordinates, asn, and asnOrg return the corresponding GeoIP field for the requesting address.
        - portCheck checks TCP reachability for a supplied port.

        Example prompts:
        - Use root to report my public IP address and available GeoIP details.
        - Use ipLookup to look up 8.8.8.8 and summarize its country, city, and ASN.
        - Use portCheck to check whether port 443 is reachable on my public IP.

        GeoIP fields are returned when their local databases are available. Port checks report reachability only. IPGaze exposes no additional MCP resources or prompts.
  contact:
    dpo:
      name: ""
      email: ""

web:
  security:
    policy: "" # Optional public disclosure policy in Markdown

```

The DPO page uses `server.contact.dpo.email`, falling back to the general
contact address only. The page links to the privacy policy and security page;
it publishes an email address only when one is configured. If neither
address is available, it explains that no DPO email is configured.
`web.security.policy` replaces the default disclosure policy text when
non-empty.

### Security Headers

Security headers are automatically added from secure defaults. HSTS, CSP, and
other headers can be adjusted under `web.hsts`, `web.csp`, and `web.headers`.
Permissions-Policy is fixed by the project and always emitted:

- The default Content-Security-Policy uses `script-src 'self'`; inline scripts
  are blocked. Add a provider host to `web.csp.script_src_extra` only when the
  service is intentionally configured. Analytics loads only after analytics
  consent, and clearnet providers are suppressed for onion requests.
- HSTS is emitted for TLS-enabled service endpoints.
- Permissions Policy and the remaining response headers use the defaults in
  `AI.md` PART 11; per-header configuration can extend or override them.

## Maintenance and Recovery

Self-healing retries database connectivity and data-directory writes while
the service remains available in read-only maintenance mode. Configure retry
pacing and an optional failed-attempt limit in `server.yml`:

```yaml
server:
  maintenance:
    self_healing:
      retry_interval: 30s
      max_attempts: 0
    notify:
      on_enter: true
      on_exit: true
```

`max_attempts: 0` retries without a limit. A positive value stops retries at
that count, leaves `/server/healthz` available with `exhausted: true`, and
requires the operator to fix the cause and restart the service. Health status
then includes attempt and retry timestamps. A restart clears the in-memory
attempt count; if the prior process exhausted retries, the operator receives
the `maintenance_recovered` email after the restarted service passes its
health probe. Non-duplicate database column-add failures also allow startup to
continue and mark the database health check as degraded.

## Server Administration

ipgaze has no admin web UI and no runtime configuration API. Settings are
managed by editing `server.yml` or an appropriate `server.d/` drop-in;
credentials are stored in `secrets.yml`. See
[Server Administration](admin.md) for details.

## Logging

Logging is configured under `server.logs`, with a global level plus
per-file settings for `access`, `server`, `error`, `app`, `auth`,
`audit`, `security`, and `debug` logs:

```yaml
server:
  logs:
    # level: debug, info, warn, error
    level: warn
    defaults:
      custom: ""
      rotate: weekly,50MB
      keep: none
    access:
      format: apache
      rotate: monthly
    audit:
      # filename: audit.log
      # group: "" # system mode only; sets group-readable audit log access
      format: json
      rotate: daily
      compress: false
      include_user_agent: true
      events:
        configuration: true
        security: true
        backup: true
        server: true
```

Each log kind inherits `custom`, `rotate`, and `keep` from `defaults`; a kind
can override those values. Filenames default to the kind name, such as
`access.log` and `audit.log`; set `server.logs.audit.filename` to choose a
different plain filename. In system mode, a valid `server.logs.audit.group`
sets the log directory to mode `2750` and the audit file to `0640` for that
group. Without a valid group, the directory remains `0755` and the audit file
is `0600`. User mode ignores a nonempty group and keeps the directory at
`0700` and the audit file at `0600`.

### Remote Log Delivery

Remote delivery is disabled by default. Enabled Loki and syslog sinks forward
logs asynchronously through bounded queues; queue overflow drops the newest
event and records a metric. Access, server, error, audit, and security events
are forwarded by default. Set `server.logs.remote.include_debug: true` to
include debug events. Remote payloads redact configured secrets.

Loki uses `server.logs.remote.loki.push_url`, which must end in
`/loki/api/v1/push`. It supports optional tenant identity and bearer or Basic
authentication. Set Loki credentials as operator-provided values; they are
migrated into `secrets.yml` and are never generated. Labels are limited to the
configured service and environment plus log level. `GET
/server/metrics/loki` reports local delivery state only.

Remote syslog uses `server.logs.remote.syslog.address` and supports UDP, plain
TCP, and TLS. TCP uses RFC 6587 octet counting; TLS uses RFC 5425 with peer
verification and TLS 1.2 or newer. TLS files are paths relative to
`{config_dir}/ssl/`; the client key is secured as mode `0600` and referenced
files are included in backups. In a cluster, provision these files on each
node; cluster join does not copy them.

```yaml
server:
  logs:
    remote:
      include_debug: false
      loki:
        enabled: false
        push_url: ""
        tenant_id: ""
        auth:
          type: none
          bearer_token: ""
          username: ""
          password: ""
        labels:
          service: ipgaze
          environment: ""
        batch_size: 1000
        flush_interval: 1s
        queue_capacity: 10000
      syslog:
        enabled: false
        address: ""
        transport: udp
        app_name: ipgaze
        facility: user
        tls:
          verify_peer: true
          ca_file: ""
          client_cert_file: ""
          client_key_file: ""
```

## Backups

The scheduled daily task snapshots the application once, then creates and
verifies a cumulative daily incremental against the newest earlier full backup
before writing the new full backup. The incremental contains changed files
since that base, plus deletion records; it is not a chain of hourly or daily
deltas. Keep its referenced full in the backup directory. Restore from an
incremental verifies the base, overlays changed files, and applies deletions.
Restore size and file-count limits apply to the combined result. The first
scheduled run has no previous full, so it creates only a full backup.

The optional hourly task is disabled by default and creates one replaceable
cumulative incremental based on the newest full. Scheduled backups are verified
before retention cleanup. Manual `--maintenance backup` creates a timestamped
full archive. Configure retention under `backup.retention`:

```yaml
backup:
  retention:
    max_backups: 1
    keep_weekly: 0
    keep_monthly: 0
    keep_yearly: 0
    max_total_size: "10%"
```

Retention protects a full backup referenced by the current daily or hourly
incremental. `max_total_size`, when set above zero, may override count-based
retention. Configure the optional encryption password as the secret
`backup.encryption.password` in `secrets.yml`; the read-only
`backup.encryption.enabled` value is derived from whether that password exists.
Compliance mode blocks backups until the password is set.

## Database

```yaml
server:
  database:
    # driver: sqlite (default; also accepts sqlite2, sqlite3) or libsql (also accepts turso)
    driver: sqlite
    # url and token are only used when driver is libsql/turso
    url: ""
    token: ""
```

For remote libSQL, the optional SQLite replica is disabled by default. Enable it
only when a persistent local cache is useful:

```yaml
server:
  database:
    driver: libsql
    url: "${DATABASE_URL}"
    cache:
      enabled: true
      path: "${DATA_DIR}/db/cache.db"
      sync_interval: 30s
      offline_mode: true
      max_age: 1h
```

The remote database remains authoritative. Successful remote writes refresh the
local replica; a failed refresh bypasses the cache until synchronization
succeeds. With `offline_mode: true`, fresh cached reads continue while writes
are rejected during a remote outage. The cache is a separate SQLite file with
mode `0600` in a directory with mode `0700`; it omits application secrets,
audit records, and per-request rate-limit counters. Tables with `updated_at`
use a watermark and reconcile deletions; other cached tables are reread in
full on each synchronization. Reads older than `max_age` use the remote while
it is reachable.

## Representative Example

```yaml
# server.yml - representative configuration example

server:
  port: "64123"
  fqdn: "ip.example.com"
  address: "[::]"
  mode: production

  database:
    driver: sqlite

  schedule:
    enabled: true
    geoip_update: weekly
    timezone: America/New_York

  logs:
    level: warn
    defaults:
      custom: ""
      rotate: weekly,50MB
      keep: none

  branding:
    title: "IPGaze"
    tagline: "IP intelligence, self-hosted"
    description: ""
    favicon: ""
    logo: ""

  seo:
    title_separator: " - "

  ssl:
    enabled: false
    cert: ""
    key: ""
    min_version: "TLS1.2"
    letsencrypt:
      enabled: false

healthz:
  root:
    enabled: false

limit:
  read:
    requests: 120
    window: 60
  write:
    requests: 10
    window: 60

geoip:
  deny_countries: []
  allow_countries: []
  unknown_behavior: allow
  tor_behavior: allow
  presets: {}
  content_restrictions: {}

web:
  ui:
    theme: dark
  cors: "*"
```

### Other top-level settings

These top-level settings are part of the supported configuration surface in
addition to the `server`, `web`, and `pages` settings described above.

| Key | Type | Default | Behavior |
|-----|------|---------|----------|
| `output.color` | boolean, optional | automatic | Selects color output on a TTY. Non-terminal output is always plain; `TERM=dumb` disables configured color unless `--color=on` is explicit. A non-empty `NO_COLOR` always disables color. |
| `output.emoji` | boolean, optional | automatic | Selects emoji output on a TTY. Non-terminal output, `TERM=dumb`, and a non-empty `NO_COLOR` always disable emoji; nothing overrides `NO_COLOR`. |
| `data.cve.source` | URL string | NVD CVE API 2.0 endpoint | Selects the source for the CVE feed. An empty string uses the compiled-in NVD API endpoint. |
| `data.cve.api_key` | secret string, optional | empty | Sends the NVD API key in the request header to increase the allowed update rate. The key is stored in `secrets.yml`. |
| `data.cve.filter_by_cpe` | boolean | `false` | Enables CPE filtering. The default remains false because dependency-to-CPE mappings are not verified and could hide applicable CVEs. |
| `data.trivy.enabled` | boolean | `false` | Enables the optional Trivy OCI vulnerability database update and its non-critical `trivy_db` health check. |
| `data.trivy.source` | OCI image reference | `ghcr.io/aquasecurity/trivy-db:2` | Selects the Trivy database artifact. It is pulled only when enabled and when its stored `NextUpdate` time has passed. |
| `tor.onion_address` | string, optional | empty | Published onion address for clearnet `Onion-Location`. Publication requires this value and `server.tor.expose: true`. |
| `tor.contact_email` | string (legacy) | empty | Migrated to `server.tor.contact_email` when a legacy file is loaded. |

The complete reference is the settings described throughout this page,
including the nested `server`, `web`, `pages`, `data`, `output`, and legacy
`tor` keys. Built-in defaults are compiled into the server, so a fresh
`server.yml` is not a substitute for this operator reference.

### TLS and Let's Encrypt

Set `server.ssl.enabled: true` to serve HTTPS on the configured single port.
For dual ports, the first port serves HTTP and the second serves HTTPS; a
single port of `443` serves HTTPS only even when SSL is disabled. `server.ssl.cert`
and `server.ssl.key` are an optional manual certificate/key pair; configure
both or leave both empty for automatic certificate discovery. With no explicit
pair, ipgaze checks system certbot
paths under `/etc/letsencrypt/live/`, then
`{config_dir}/ssl/letsencrypt/{fqdn}/`, then
`{config_dir}/ssl/local/{fqdn}/`. Certificates must match the configured FQDN
and be unexpired. The `min_version` setting accepts `TLS1.2` (default) or
`TLS1.3`.

Changes to the TLS listener settings (`enabled`, `cert`, `key`, and
`min_version`) require a process restart. Changes under
`server.ssl.letsencrypt.*` are picked up by the ACME client at its next
issuance or renewal and do not require a restart.

To request and renew certificates automatically, set
`server.ssl.letsencrypt.enabled: true` and configure the contact `email`.
Challenges include `http-01` (default), `tls-alpn-01`, and `dns-01`; staging
can be enabled while testing. DNS-01 accepts every provider supported by lego
v5: set `server.ssl.letsencrypt.dns_provider` to its lowercase provider
identifier and put that provider's lego environment variable names and values
in the flat `server.ssl.letsencrypt.dns_credentials` map. The credential map
is encrypted at rest with `server.security.encryption_key` and validated on
startup and before certificate requests. Values are never logged or returned
by the API.

For RFC 2136, use `rfc2136` (or its `dnsupdate` alias) with
`DNSUPDATE_NAMESERVER`; lego v5 also accepts the legacy `RFC2136_*` variable
prefix. TSIG credentials use `DNSUPDATE_TSIG_KEY`,
`DNSUPDATE_TSIG_SECRET`, and optionally `DNSUPDATE_TSIG_ALGORITHM`. A TSIG key
file must be named relative to `{config_dir}/ssl/` with
`DNSUPDATE_TSIG_FILE`; absolute paths and paths outside that directory are
rejected. Without TSIG credentials, the update is unsigned and accepted only
by a DNS server configured to trust the sender. The provider removes only the
TXT record it created after challenge validation. App-managed ACME account
state and certificates are stored under `{config_dir}/ssl/`.
