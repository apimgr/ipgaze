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

| Platform and user | Path |
|-------------------|------|
| Linux root | `/etc/apimgr/ipgaze/server.yml` |
| BSD root | `/usr/local/etc/apimgr/ipgaze/server.yml` |
| Linux/BSD regular user | `~/.config/apimgr/ipgaze/server.yml` |
| macOS root | `/Library/Application Support/apimgr/ipgaze/server.yml` |
| macOS regular user | `~/Library/Application Support/apimgr/ipgaze/server.yml` |
| Windows service | `%ProgramData%\apimgr\ipgaze\config\server.yml` |
| Windows regular user | `%AppData%\apimgr\ipgaze\server.yml` |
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
setting supplied by it are refused, and its target is never replaced. Startup
still enforces the required private mode on the target: it repairs the mode to
`0600` when possible, accepts an already-private mode with one warning when it
cannot be changed, and rejects a group- or world-accessible target that cannot
be secured. `server.yml`, `secrets.yml`, `server.d/`, and other app-owned paths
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

The first run does not create files in `server.d/`. It records the detected
system hostname in the informational `server.fqdn` setting and writes values
seeded from init-only environment variables; when the server selects its first
port, it adds that value to `server.yml` (port `80` in an application
container, otherwise an available random port in `64000`–`64999`). A setting changed by the server is
written to the file that currently supplies it; a setting supplied only by its
built-in default is written to `server.yml`. Credentials are always written to
`secrets.yml`. If the supplying file cannot be written, the change is refused
with an error naming that file; the server never writes it to another layer.
Files are updated atomically. `--maintenance config show` prints the merged
settings and their supplying layer, with secret values masked.

The files `server.yml`, `secrets.yml`, and each drop-in use mode `0600`;
`server.d/` uses `0700`. The server repairs modes when possible. If a mode
cannot be changed, an already-private file that group and others cannot access
(for example, a read-only `0400` file) is used with one warning. A file that
group or others can read or write (for example, a read-only `0644` mount) stops
startup with configuration exit `78`; this applies equally to `server.yml`,
`secrets.yml`, and every drop-in. An unfixable `server.d/` directory also
stops startup. Backups include `server.d/` and `secrets.yml` when they exist.
The archived copy blanks `server.token` and `backup.encryption.password`;
restore keeps the target machine's operator token.

Older releases used `{config_dir}/yaml.d/`. If `server.d/` is absent, startup
renames `yaml.d/` to `server.d/` once without changing the files. If both
directories exist, `server.d/` is used and a warning is logged; a read-only
configuration directory keeps `yaml.d/` and reads it as `server.d/`.

### Operator Page Content

Optional `branding.content.*` settings in `server.yml` or any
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
configuration uses `page:`.

```yaml
# IPGaze Server Configuration
server:
  port: "64123"
  fqdn: "ip.example.com"
  address: "[::]"
  mode: production

log:
  level: warn

seo:
  feed:
    max_items: 50
    title: ""

restore:
  max_archive_size: 20GB
  max_expanded_size: 50GB
  max_files: 1000000
  max_path_length: 4096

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
The audit log's minimum retention is enforced from the strictest enabled
standard: 12 months for GDPR, CCPA, SOC 2, or PCI-DSS; 36 months for ISO 27001;
and 72 months for HIPAA. A longer time-based value or `forever` remains in
effect; count-based retention cannot satisfy this age requirement.

## WebUI Toasts

Visitor-facing success and information toasts default to three seconds;
warnings default to five seconds, and errors always require manual dismissal.
Configure placement and durations under `notify.webui`:

```yaml
notify:
  webui:
    # top-right, top-left, bottom-right, bottom-left
    position: top-right
    # Success and information; 0 disables auto-dismiss
    duration: 3
    # Warnings; 0 disables auto-dismiss
    warning_duration: 5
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

seo:
  sitemap:
    max_urls: 50000
    include_images: false
```

`security.encryption_key` is generated and stored in `secrets.yml` on
first run. It protects sensitive data stored by the application, including
security report contents and researcher credit names. Keep the secrets file
private and preserve its backup with the database.

Closed security reports are removed by the daily `security_cleanup` task
after `security.reports.retention_days` days from `closed_at` (default
365). Open reports are retained. Rotated PGP keys used for in-flight reports
are pruned after their 30-day grace period.

```yaml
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

For example, `server.mode: production` in `server.yml`,
`server.mode: development` in `server.d/20-mode.yml`, `MODE=debug`, and
`--mode production` resolve to `production`. Removing the flag exposes
`debug`; removing `MODE` then exposes `development` from the drop-in.

Directory variables are also checked every startup. Their precedence is the
matching CLI flag, then the environment variable, then the platform default.
Initialization-only variables seed their owning config or secrets file on the
first run and are ignored on later starts; see the table below.

## Environment Variables

The configuration override, first-run seed, and command-scoped variables are
listed here. Operational detection and platform path variables are read only
for the purposes described by their features; they do not override settings or
appear as configuration sources. Every-start variables override file settings
and are never saved. Init-only variables seed the configuration on the first
run and are ignored afterward. Command-scoped variables are read only by the
named command. There is no generic `{PROJECT_NAME}_*` override; `${NAME}`
references inside configured string values are the documented exception.

### Every-Start Variables

| Variable | Description |
|----------|-------------|
| `NO_COLOR` | Disable ANSI color output when set and non-empty |
| `TERM` | Terminal type; `TERM=dumb` disables ANSI color/control sequences and forces CLI mode |
| `DOMAIN` | FQDN override for hostname resolution |
| `HOSTNAME` | Operating-system or container hostname fallback after `os.Hostname()`; never stored |
| `PORT` | Listener port; precedence is `--port`, `PORT`, merged config, then default |
| `LISTEN` | Listener address; precedence is `--address`, `LISTEN`, merged config, then `[::]` |
| `MODE` | `production` (default; `prod`), `development` (`dev`, `devel`), or explicit `debug` |
| `DEBUG` | Truthy value enables the debug flag; `--debug` takes precedence |
| `PID_FILE` | PID file path; `--pid` takes precedence |
| `TZ` | Server timezone; defaults to `America/New_York` |
| `IPGAZE_OUTPUT_COLOR` | Every binary's terminal color preference; loaded as `output.color` |
| `IPGAZE_OUTPUT_EMOJI` | Every binary's terminal emoji preference; loaded as `output.emoji` |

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
| `CACHE_DIR` | `--cache` | Cache directory |

### Command-Scoped Variables

These are not read by the running server and are never saved:

| Variable | Read by | Description |
|----------|---------|-------------|
| `IPGAZE_BACKUP_PASSWORD` | `--maintenance restore`, `--maintenance backup test` | Archive password; never logged |
| `IPGAZE_BACKUP_PASSWORD_NEW` | `--maintenance restore` | New scheduled-backup password for encrypted restores; never logged |
| `IPGAZE_UPDATE_ATTEMPT` | Re-executed update candidate only | Internal self-update marker, not an operator setting |

### Operational Detection and Platform Paths

These variables are read only for session, service-manager, container, locale,
or default-path detection. They do not override configuration keys or appear
as configuration sources:

| Purpose | Variables |
|---------|-----------|
| Display and privilege detection | `DISPLAY`, `WAYLAND_DISPLAY` |
| Container and service-manager detection | `container`, `KUBERNETES_SERVICE_HOST`, `INVOCATION_ID`, `RC_SVCNAME`, `SVDIR`, `S6_LOGGING` |
| Remote session and terminal multiplexers | `SSH_CLIENT`, `SSH_TTY`, `SSH_CONNECTION`, `MOSH`, `TMUX`, `STY` |
| macOS and Windows session detection | `__CFBundleIdentifier`, `SESSIONNAME` |
| Completion shell, CLI locale, and terminal Unicode | `SHELL`; `LANG`, `LC_ALL`, `LC_CTYPE` |
| Terminal system-theme detection | `COLORFGBG` |
| Platform paths and temporary directory | `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `ProgramData`, `TMPDIR` |

### Init-Only Variables (First Run Only)

These seed `server.yml` on the first run, then are ignored. Credentials are
saved to `secrets.yml`:

| Variable | Seeds |
|----------|-------|
| `APPLICATION_NAME` | `branding.title` |
| `APPLICATION_TAGLINE` | `branding.tagline` |
| `DATABASE_URL` | Database connection string; credential-bearing URLs are saved in `secrets.yml` |
| `DB_TYPE`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_TOKEN` | Separate database driver, host/file URL, port, database, user, password, and libSQL token when `DATABASE_URL` is unset; credentials are saved to `secrets.yml` |
| `DATABASE_DRIVER` | Deprecated alias for `DB_TYPE` |
| `CACHE_URL` | Cache connection string; credential-bearing URLs are saved in `secrets.yml` |
| `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD` | Separate cache settings when `CACHE_URL` is unset; the password is saved to `secrets.yml` |
| `I2P_ENABLED` | Seeds `i2p.enabled` on first run; change it later in the configuration files |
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

- Port: `--port` flag → `PORT` env on every start → `server.port` → port `80` in an application container, otherwise an available random port in `64000`–`64999`
- Address: `--address` flag → `LISTEN` environment variable on every start → `server.address` → default `[::]` (dual-stack; falls back to `0.0.0.0` if the kernel has no IPv6)

### API Version

`server.api_version` sets the version segment for versioned API routes under
`/api/{api_version}/`. It defaults to `v1`; changing it takes effect when the
configuration reloads. The value must be one URL path segment containing
letters, digits, dots, underscores, or hyphens, and start with a letter or digit.

### Docker Environment

```yaml
environment:
  PORT: 80
  LISTEN: '::'
  DATA_DIR: /data
```

## Port Selection

When no `--port`, `PORT`, or configured `server.port` is supplied, the server
uses port `80` in an application container, or chooses a random unused port in
the `64000`-`64999` range on a local machine or system container, and saves the choice to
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
be blocked separately with `unknown_behavior` or `tor_behavior` set to `block`
(`deny` is accepted as an alias). Unknown-location policy applies only when a
successful country lookup has no country; lookup failures remain fail-open.
Tor policy applies only when the request host matches the active onion address,
not to clearnet requests from Tor exit nodes. All lists and content restrictions
are empty by default.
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

The Tor hidden service starts when `tor.enabled` is true and the `tor` binary
is available. It is enabled by default; set `tor.enabled: false` to disable it. The optional
`tor.use_network` setting defaults to `false`. When enabled, the
managed Tor process exposes its SOCKS listener only on loopback for
server-originated HTTP connections selected to use Tor. Requests from inbound
hidden-service visitors cannot choose outbound destinations. This includes
app-selected update, threat-data, GeoIP, notification, keyserver, and ACME
HTTP requests. User-supplied remote URLs remain outside the Tor client. If Tor
cannot provide the configured route, routed requests fail instead of falling
back to a direct connection.

```yaml
tor:
  # Empty means auto-detect
  binary: ""
  # Publish the onion address in /api/autodiscover
  expose: false
  # Route supported server-originated HTTP requests via Tor
  use_network: false
  # Control-port file wait, 10-300 seconds
  startup_timeout: 60
  # Optional address shown only in Tor responses
  contact_email: ""

update:
  # Empty means no minimum CLI version is enforced
  cli_min_version: ""
```

The Tor contact address is `tor.contact_email`. If it is empty, Tor
responses omit email contact details and never fall back to the clearnet
contact address. Legacy `server.tor.contact_email` values migrate to canonical
`tor.contact_email`.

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

IP and domain download lists are configured under `security.blocklists`.
The built-in FireHOL source is always present when blocklists are enabled;
`extra_sources` adds operator-managed HTTPS sources. Each source declares its
entry type and persisted line format. `auto` is the default; `plain` accepts
one IP address or CIDR per line, `cidr` accepts CIDRs only, and `hosts` reads
an IP from the first column of a hosts-style line. `cidr` and `hosts` require
`type: ip`. A source must contain at least one valid entry before its file is
replaced. Update attempts for a source are limited to one per hour.

```yaml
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
security:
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
system containers. Set `i2p.enabled` to `true` to enable an eepsite on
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

Set `i2p.expose: true` to publish the active `.b32.i2p` address in
`/api/autodiscover`. Both overlay exposure settings default to `false`.

```yaml
i2p:
  enabled: false
  # Publish the .b32.i2p address in autodiscover
  expose: false
  # Empty means auto-detect i2pd
  binary: ""
  # Set an address to opt in to an external SAMv3 bridge
  sam_address: ""
  virtual_port: 80
  inbound_length: 3
  outbound_length: 3
  inbound_quantity: 5
  outbound_quantity: 5
  signature_type: 7
  # Seconds; 5 minutes
  bootstrap_timeout: 300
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

URL-forwarding headers are accepted only from trusted peers: `X-Forwarded-Host`,
`X-Real-Host`, and `X-Original-Host` resolve the public host;
`X-Forwarded-Proto`, `X-Forwarded-Ssl`, `X-Url-Scheme`, and `Front-End-Https`
resolve the scheme; `X-Forwarded-Port`, `X-Real-Port`, and an explicit port in
the forwarded host resolve the public port; `X-Forwarded-Prefix`,
`X-Forwarded-Path`, and `X-Script-Name` resolve the mount prefix. When no
`DOMAIN` is configured, a request `Host` is used only if it matches a known
server identity. Additional trusted proxy CIDRs (beyond the private ranges,
which are always trusted) can be added under `proxy.trusted`:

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
  tls_skip_verify: true
  pool_size: 10
  min_idle: 2
  timeout: "5s"
  prefix: "ipgaze:"
  ttl: "1h"
```

Set `type: none` to disable caching entirely. The supported remote backends are
Valkey and Redis. `cache.dir` selects the cache directory when neither
`--cache` nor `CACHE_DIR` is set.

When `cache.url` is non-empty, it takes precedence over the individual
connection fields and its scheme selects `valkey` (`valkey://`, `valkeys://`,
or `unix://`) or `redis` (`redis://` or `rediss://`). An invalid or unsupported
URL is ignored with one warning; the next lower configuration layer is used,
then the built-in default. If no URL remains, the individual fields apply.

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

The server package has a separate, manually started external acceptance run. It
is not part of `make test`. The generator runs in a separate Docker container,
opens up to 500,000 HTTP/1.1 keep-alive connections to the production router,
and confirms each with `/server/healthz`. It opens at most 5,000 connections
per second and probes each connection at staggered intervals shorter than half
the configured idle timeout. The hold lasts three minutes. The run samples a
1% target latency baseline, requires hold p99 to stay within twice that value,
then closes all but 10% of connections in steps of at most 5,000 per second
and runs a separate two-minute soak with its own resource baseline. Bounded
dial and probe worker pools are used throughout.

The report includes server and generator CPU count, total memory, FD limits,
kernel connection settings, process RSS, open FDs and threads, plus generator
goroutines, connection counts, successful health responses, and latency
samples. RSS, FDs, threads and goroutines must remain within 10% of each
phase's baseline, and the server process ID must not change. Reports remain in
the project-scoped OS temp directory under `runs/`; the runner prints the
report path on completion or failure.

The generator requires a dedicated source address per fewer than 64,000
connections. Each address must be routable on the selected Docker network and
allowlisted by the server. `IPGAZE_PERF_SERVER_SSH` must identify an SSH
`user@host` or `host` target with access to the server's `/proc` metrics. An
active SSH agent and a readable `$HOME/.ssh/known_hosts` are required. The
runner mounts the agent socket and known-hosts file read-only; it never copies
private keys into the project or report. The server must expose its process as
`ipgaze` to `pgrep`.

```sh
./tests/performance.sh capacity
```

The 24-hour soak is opt-in. Run it only when explicitly requested:

```sh
./tests/performance.sh soak
```

The separately requested 24-hour soak keeps 10% of the configured target open.
The generator container defaults to 32 GiB memory, 16 CPUs, a one-million FD
limit and a bounded timeout. These limits constrain only the generator; the
server's limits are never changed by the runner. `IPGAZE_PERF_CONNECTIONS`,
`IPGAZE_PERF_IDLE_TIMEOUT`, `IPGAZE_PERF_HOLD`, `IPGAZE_PERF_SOAK_HOLD`,
`IPGAZE_PERF_MEMORY`, `IPGAZE_PERF_CPUS`, `IPGAZE_PERF_TIMEOUT`, and
`IPGAZE_PERF_SOAK_TIMEOUT` tune a manually started run. The script is never
called by `make test` or CI.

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
and `img-src` permits its host. The server adds each configured provider's
required script and connection hosts to the enforced CSP automatically;
`web.csp.script_src_extra` is for additional operator-managed origins.
Clearnet tracking scripts and pixels are never loaded over Tor or I2P.

### Contact CAPTCHA and Disclosure Policy

The contact and security report forms share `page.contact.captcha`. The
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
page:
  contact:
    enabled: true
    success_message: "Thank you for your message. We'll respond soon."
    # simple, recaptcha, or hcaptcha
    captcha: simple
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
    # Optional public disclosure policy in Markdown
    policy: ""

```

The DPO page uses `contact.dpo.email`, falling back to the general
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
  are blocked. Configured analytics providers add their required hosts
  automatically. Use `web.csp.script_src_extra` for additional operator-managed
  origins. Analytics loads only after analytics consent, and clearnet providers
  are suppressed for onion requests.
- HSTS is emitted for TLS-enabled service endpoints.
- Permissions Policy and the remaining response headers use the defaults in
  `AI.md` PART 11; per-header configuration can extend or override them.

## Maintenance and Recovery

Self-healing retries database connectivity and data-directory writes while
the service remains available in read-only maintenance mode. Configure retry
pacing and an optional failed-attempt limit in `server.yml`:

```yaml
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

Logging settings use the root `log` section. Each log kind has a format and
file key; shared rotation and retention settings apply unless a per-kind
setting overrides them. Audit logging is enabled by default. In system mode,
`log.audit.group` controls the group-readable audit directory and file; that
setting and `log.audit.file` take effect at the next start.

```yaml
log:
  level: warn
  rotate: weekly,50MB
  keep: none
  access:
    type: apache
    file: access.log
  error:
    type: text
    file: error.log
  audit:
    enabled: true
    type: json
    file: audit.log
    rotate: daily
    group: ""
```

Remote Loki and syslog delivery are configured under `metrics.loki.*` and
`log.syslog.*`. `metrics.loki.debug` and `log.syslog.forward_debug` route debug
lines to only their named sink; `log.include_debug` enables them for both.
Their queues are bounded and delivery is asynchronous. Loki
credentials are not generated except for the pull token protecting the local
status endpoint; syslog TLS verifies peers by default. Configure referenced
TLS files under `{config_dir}/ssl/` and keep private keys mode `0600`.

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
db:
  driver: sqlite
  url: ""
  token: ""
  cache:
    path: "{data_dir}/db/cache.db"
    sync_interval: 30s
    max_age: 1h
  pool:
    max_open: 25
    max_idle: 5
    max_lifetime: 5m
    max_idle_time: 1m
```

For remote libSQL, PostgreSQL, MySQL/MariaDB, or MSSQL, the local SQLite
mirror is maintained automatically. Set `db.driver` to the matching driver
(`libsql`, `postgres`, `mysql`/`mariadb`, or `mssql`) and provide either its
URL or the separate host fields. Examples:

```yaml
db:
  driver: postgres
  url: "${DATABASE_URL}"
  cache:
    path: "{data_dir}/db/cache.db"
    sync_interval: 30s
    max_age: 1h
```

Use `postgresql://`, `mysql://`/`mariadb://`, or `sqlserver://`/`mssql://`
URLs for those drivers. For libSQL, `authToken`, `auth_token`, `jwt`, and
`token` URL values migrate to `db.token` in `secrets.yml`; every libSQL URL
query parameter is removed from the saved URL. MSSQL database names use the `database` query option;
for example, `sqlserver://user:password@db.example:1433?database=ipgaze&encrypt=true`.
Connection credentials are kept in `secrets.yml`. TLS CA and client certificate
files belong under `{config_dir}/ssl/` and use `db.ssl_ca`, `db.ssl_cert`, and
`db.ssl_key`.

The remote database is authoritative during normal operation and for conflicts.
During an outage, writes acknowledged by the mirror are replayed on recovery.
The cache is a separate SQLite file with mode `0600` in a directory with mode
`0700`; it mirrors the standard database tables except per-request rate-limit
counters. `app_secrets` values are encrypted in the mirror. Tables with
`updated_at` use a watermark and reconcile deletions; other cached tables are
reread in full on each synchronization.
Reads older than `max_age` use the remote while it is reachable.

## Representative Example

```yaml
server:
  port: "64123"
  fqdn: "ip.example.com"
  address: "[::]"
  mode: production

log:
  level: warn

scheduler:
  timezone: America/New_York
  catch_up_window: 1h

branding:
  title: "IPGaze"
  description: ""

ssl:
  enabled: false
  cert: ""
  key: ""
  min_version: TLS1.2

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

db:
  driver: sqlite
```

### Complete Configuration Reference

The following is the current canonical key matrix from AI.md PART 12. The
specification defines the default and meaning for every key below. All keys
reload when configuration changes except `server.port`, `server.address`, the
TLS listener keys (`ssl.enabled`, `ssl.cert`, `ssl.key`, `ssl.min_version`),
`db.*`, `server.daemonize`, `server.pid`, `log.audit.group`, and
`log.audit.file`; those take effect at the next start. Legacy names are listed
separately in [Migration](#migration), not as current settings.

#### `server.*`: Server identity

| Key | Default | Description |
|-----|---------|-------------|
| `server.port` | `{random}` | Listen port; empty picks a free port in the 64xxx range at first run, then keeps it |
| `server.address` | `"[::]"` | Listen address; quote it, a bare `[::]` is a YAML list (default dual-stack) |
| `server.mode` | `production` | `production`, `development` or `debug` (explicit opt-in) |
| `server.fqdn` | `{hostname}` | Host name detected at first run, informational: `DOMAIN` fixes the public host |
| `server.api_version` | `v1` | API version prefix of `/api/{api_version}/` routes |
| `server.pid` | `true` | Create and check the PID file at start (false: none outside containers) |
| `server.daemonize` | `false` | Detach from the terminal at start (a service manager is the normal way) |
| `server.baseurl` | `/` | Path prefix when served below a sub-path; empty or `/` serves from the root |
| `server.token` | `(generated)` | Operator token (secret): generated at first run when empty, kept in `secrets.yml` |

#### `output.*`: Terminal output

| Key | Default | Description |
|-----|---------|-------------|
| `output.color` | `auto` | Server terminal color preference; `IPGAZE_OUTPUT_COLOR` overrides the file value. |
| `output.emoji` | unset | Emoji preference; `IPGAZE_OUTPUT_EMOJI` overrides the file value. |

#### `config.*`: Directories

| Key | Default | Description |
|-----|---------|-------------|
| `config.dir` | `{config_dir}` | Configuration directory (`--config`, then `CONFIG_DIR`, then the platform default; the file locates itself through these, so a value written here is informational and never used to find the file) |

#### `data.*`: Directories

| Key | Default | Description |
|-----|---------|-------------|
| `data.dir` | `{data_dir}` | Data directory (`--data`, then `DATA_DIR`, then this key) |
| `data.cve.source` | `"https://services.nvd.nist.gov/rest...` | NVD (NIST National Vulnerability Database) |
| `data.cve.api_key` | `""` | Optional NVD API key (secret) |
| `data.trivy.enabled` | `false` | Aqua Trivy vulnerability database (optional, for container scanning) |
| `data.trivy.source` | `"ghcr.io/aquasecurity/trivy-db:2"` | Trivy database source (OCI layer, schema version 2) |

#### `cache.*`: Cache

| Key | Default | Description |
|-----|---------|-------------|
| `cache.dir` | `{cache_dir}` | Cache directory (`--cache`, then `CACHE_DIR`, then this key) |
| `cache.type` | `memory` | `none`, `memory`, `valkey` or `redis` (external cache backends) |
| `cache.url` | `""` | Connection URL; when set it wins over host, port, password and db |
| `cache.host` | `localhost` | Individual connection settings (alternative to url) |
| `cache.port` | `6379` | Cache port |
| `cache.username` | `""` | ACL username (Redis 6+) |
| `cache.password` | `""` | Cache password (secret) |
| `cache.db` | `0` | Cache database number |
| `cache.tls` | `false` | TLS settings (for secure connections) |
| `cache.tls_skip_verify` | `true` | true = accept any certificate (self-signed) |
| `cache.tls_ca` | `""` | Private CA and client certificate |
| `cache.tls_cert` | `""` | Client certificate for TLS |
| `cache.tls_key` | `""` | Client key for TLS |
| `cache.pool_size` | `10` | Connection pool |
| `cache.min_idle` | `2` | Minimum idle connections |
| `cache.timeout` | `5s` | Operation timeout |
| `cache.prefix` | `"{project_name}:"` | Key prefix to avoid collisions (use unique prefix per app) |
| `cache.ttl` | `1h` | Default TTL |

The server warms two derived metadata entries at startup and after successful
dataset refreshes: `security:blocklist` contains source IDs, valid rule counts,
update times, and the total count (never the rules); `geoip:info` contains
database filenames, type, build epoch, and byte size (never database contents).
Their fixed TTLs are one hour and seven days respectively; cache expiry does not
schedule refreshes.

#### `db.*`: Database

| Key | Default | Description |
|-----|---------|-------------|
| `db.driver` | `sqlite` | `sqlite`, `libsql`, `postgres`, `mysql`/`mariadb`, or `mssql`; empty keeps the SQLite default |
| `db.url` | `""` | Full connection URL; empty uses SQLite at `{db_dir}/server.db`; when set it wins over host, port, name, username and password; `${DATABASE_URL}` ties it to the environment. A libSQL URL's `authToken`, `auth_token`, `jwt`, or `token` query value moves to `db.token` in `secrets.yml`; all libSQL URL query parameters are removed |
| `db.host` | `localhost` | Remote database host or supported Unix socket, used when `db.url` is empty |
| `db.port` | `""` | Driver default port when empty: PostgreSQL 5432, MySQL/MariaDB 3306, MSSQL 1433 |
| `db.name` | `ipgaze` | Remote database name |
| `db.username` | `ipgaze` | Remote database user |
| `db.password` | `""` | Remote database password (secret, kept in `secrets.yml`) |
| `db.sslmode` | `""` | `disable`, `prefer`, `require`, `verify-ca`, or `verify-full`; empty follows connection-string TLS options |
| `db.ssl_ca` | `""` | Private CA certificate path under `{config_dir}/ssl/` |
| `db.ssl_cert` | `""` | Client certificate path under `{config_dir}/ssl/` for mutual TLS |
| `db.ssl_key` | `""` | Client private key path under `{config_dir}/ssl/` for mutual TLS |
| `db.token` | `""` | libSQL auth token (secret, kept in `secrets.yml`; "Secrets File") |
| `db.cache.path` | `{data_dir}/db/cache.db` | Local SQLite mirror file kept beside a remote primary database |
| `db.cache.sync_interval` | `30s` | How often the mirror pulls changes from the remote |
| `db.cache.max_age` | `1h` | Mirror age after which a read goes to the remote while it is reachable |
| `db.pool.max_open` | `25` | Max open connections |
| `db.pool.max_idle` | `5` | Max idle connections |
| `db.pool.max_lifetime` | `5m` | Max connection lifetime |
| `db.pool.max_idle_time` | `1m` | Max idle time before close |

#### `log.*`: Logging

| Key | Default | Description |
|-----|---------|-------------|
| `log.dir` | `{log_dir}` | Log directory (`--log`, then `LOG_DIR`, then this key) |
| `log.level` | `""` | `debug`, `info`, `warn` or `error`; empty follows the mode |
| `log.access.type` | `apache` | Access log layout: `apache`, `nginx`, `json` or `custom` |
| `log.access.file` | `access.log` | Access log file name inside `log.dir` |
| `log.error.file` | `error.log` | Error log file name inside `log.dir` |
| `log.custom` | `""` | Format string used when a kind's `type` is `custom` |
| `log.rotate` | `weekly,50MB` | Rotation policy for every log: `{daily\|weekly\|monthly}[,{size}]` |
| `log.keep` | `none` | Rotated files kept; `none` keeps what the rotation policy leaves |
| `log.access.rotate` | `monthly` | Rotation policy of the access log, overriding `log.rotate` |
| `log.server.type` | `text` | Server log format |
| `log.error.type` | `text` | Error log format |
| `log.audit.enabled` | `true` | Write the audit log |
| `log.audit.type` | `json` | Audit log format |
| `log.audit.rotate` | `daily` | Rotation policy of the audit log |
| `log.audit.compress` | `false` | Compress rotated logs (only useful if keep > 0) |
| `log.security.type` | `fail2ban` | Security log format |
| `log.debug.enabled` | `false` | Debug log has an enabled flag since it's for troubleshooting only |
| `log.debug.type` | `text` | Debug log format |
| `log.protocol.smtp.delivery.file` | `maillog` | Conventional SMTP delivery outcome log filename inside `log.dir` |
| `log.protocol.smtp.delivery.type` | `text` | SMTP delivery log format: `text` or `json` |
| `log.syslog.enabled` | `false` | requires a valid address when enabled |
| `log.syslog.forward_debug` | `false` | true also forwards the debug stream to this sink only |
| `log.syslog.address` | `""` | Syslog target `host:port` or Unix socket path; empty = no syslog |
| `log.syslog.transport` | `udp` | `udp`, `tcp` or `tls` |
| `log.syslog.app_name` | `"{project_name}"` | Syslog APP-NAME |
| `log.syslog.facility` | `user` | Syslog facility |
| `log.syslog.tls_verify_peer` | `true` | Verify the syslog server certificate (TLS only) |
| `log.syslog.tls_ca_file` | `""` | CA bundle for the syslog server |
| `log.syslog.tls_client_cert_file` | `""` | Client certificate for mutual TLS to syslog |
| `log.syslog.tls_client_key_file` | `""` | Client key for mutual TLS to syslog |
| `log.audit.file` | `audit.log` | Audit log file name inside `log.dir` |
| `log.audit.keep` | `none` | none, N, Nd, Nw, Nm |
| `log.audit.group` | `""` | System mode: an existing group that may read the audit log; empty = none |
| `log.audit.include_user_agent` | `true` | Add the User-Agent to audit entries |
| `log.include_debug` | `false` | Include debug lines in every enabled remote log sink; `log.syslog.forward_debug` and `metrics.loki.debug` can enable one sink independently |

The SMTP delivery stream records redacted connection-test and delivery
outcomes, recipient counts, and static failure stages. It never records
addresses, message content, destination hosts, credentials, or raw SMTP error
text. It uses the same rotation and retention settings as the other log files.

#### `metrics.*`: Metrics and Loki

| Key | Default | Description |
|-----|---------|-------------|
| `metrics.loki.url` | `""` | Full Loki push URL ending in `/loki/api/v1/push`; empty = no Loki forwarding |
| `metrics.loki.token.push` | `""` | Bearer token sent to Loki on every push (secret, set by the operator, never generated) |
| `metrics.loki.token.pull` | `""` | Token that protects `/server/metrics/loki` (secret, generated into `secrets.yml` when unset) |
| `metrics.loki.enabled` | `false` | Forward logs to Loki; requires a valid `metrics.loki.url` |
| `metrics.loki.debug` | `false` | true also forwards the debug stream to this sink only |
| `metrics.loki.tenant` | `""` | Loki tenant ID (`X-Scope-OrgID`) |
| `metrics.loki.username` | `""` | secret for Basic authentication |
| `metrics.loki.password` | `""` | secret for Basic authentication |
| `metrics.loki.environment` | `""` | Value of the `environment` label |
| `metrics.enabled` | `true` | Serve the metrics endpoint |
| `metrics.root.enabled` | `true` | Also serve metrics at the root path |
| `metrics.allow_unauthenticated` | `false` | Skip metrics token checks, for firewalled internal networks only |
| `metrics.prometheus.token` | `""` | Per-service bearer tokens - generated into secrets.yml when unset |
| `metrics.grafana.token` | `""` | Bearer token for Grafana scrapes (secret) |
| `metrics.include_system` | `true` | Include system metrics (CPU, memory, disk) |
| `metrics.include_runtime` | `true` | Include runtime metrics |
| `metrics.duration_buckets` | `[0.001, 0.005, 0.01, 0.025, 0.05, 0...` | Histogram buckets for request duration (seconds) |
| `metrics.size_buckets` | `[100, 1000, 10000, 100000, 1000000,...` | Histogram buckets for request size (bytes) |

#### `ssl.*`: TLS

| Key | Default | Description |
|-----|---------|-------------|
| `ssl.enabled` | `false` | Serve HTTPS directly (false: plain HTTP behind a reverse proxy) |
| `ssl.letsencrypt.enabled` | `false` | Obtain and renew certificates from Let's Encrypt |
| `ssl.cert` | `""` | Manual certificate path (PEM, full chain; user managed, no auto-renewal); when set and loadable the pair is used INSTEAD of auto-detection |
| `ssl.key` | `""` | Manual private-key path (PEM); empty means the key is in the `ssl.cert` file; a key without `ssl.cert` is ignored with ONE warning; a pair that cannot be loaded is ONE warning and auto-detection applies ("Startup Never Fails") |
| `ssl.min_version` | `"TLS1.2"` | TLS1.2, TLS1.3 |
| `ssl.letsencrypt.email` | `""` | ACME account e-mail; empty uses `contact.admin.email` |
| `ssl.letsencrypt.challenge` | `http-01` | http-01, tls-alpn-01, dns-01 |
| `ssl.letsencrypt.staging` | `false` | Use staging server for testing |
| `ssl.letsencrypt.domains` | `[]` | Certificate domains |
| `ssl.letsencrypt.dns_provider` | `""` | DNS provider ID; used by the `dns-01` challenge only |
| `ssl.letsencrypt.dns_credentials_{NAME}` | (provider) | One provider credential per `NAME` (for example `DNSUPDATE_TSIG_KEY`), kept in `secrets.yml` |
| `ssl.letsencrypt.dns_credentials` | `{}` | Provider credentials as `KEY: value` pairs (secrets) |
| `ssl.letsencrypt.dns_credentials_DNSUPDATE_NAMESERVER` | `"ns1.example.com:53"` | DNS provider credential `DNSUPDATE_NAMESERVER` (secret) |
| `ssl.letsencrypt.dns_credentials_DNSUPDATE_TSIG_KEY` | `"acme"` | DNS provider credential `DNSUPDATE_TSIG_KEY` (secret) |
| `ssl.letsencrypt.dns_credentials_DNSUPDATE_TSIG_ALGORITHM` | `"hmac-sha256."` | DNS provider credential `DNSUPDATE_TSIG_ALGORITHM` (secret) |
| `ssl.letsencrypt.dns_credentials_DNSUPDATE_TSIG_SECRET` | `"{base64_secret}"` | DNS provider credential `DNSUPDATE_TSIG_SECRET` (secret) |

#### `limit.*`: Limits

| Key | Default | Description |
|-----|---------|-------------|
| `limit.read.requests` | `120` | per minute per IP (per token when authenticated) |
| `limit.read.window` | `60` | Window in seconds of the `read` class |
| `limit.write.requests` | `10` | per minute per IP (per token when authenticated) |
| `limit.write.window` | `60` | Window in seconds of the `write` class |
| `limit.health.requests` | `120` | per minute per IP (per token when authenticated) (health/status endpoints) |
| `limit.health.window` | `60` | Window in seconds of the `health` class |
| `limit.strict.requests` | `10` | Token issue, reveal, rotate and revoke: requests per window |
| `limit.strict.window` | `900` | Window in seconds of the `strict` class |
| `limit.auth_failures.requests` | `5` | Failed authentications per IP before lockout |
| `limit.auth_failures.window` | `900` | Window in seconds of the `auth_failures` class |
| `limit.auth_failures.prefix_requests` | `20` | Failed comparisons against one token prefix, all IPs together |
| `limit.auth_failures.global_requests` | `1000` | failed attempts server-wide |
| `limit.global_burst` | `240` | per minute per IP (per token when authenticated) (absolute ceiling across all endpoint types) |
| `limit.max_body_size` | `10MB` | Largest accepted request body |
| `limit.max_active_requests` | CPU-scaled | Optional override; omit to use `max(32, min(4096, logical CPUs × 64))` |
| `limit.read_timeout` | `30s` | HTTP read timeout |
| `limit.write_timeout` | `30s` | HTTP write timeout |
| `limit.idle_timeout` | `120s` | HTTP keep-alive idle timeout |

#### `compression.*`: Compression

| Key | Default | Description |
|-----|---------|-------------|
| `compression.enabled` | `true` | Compress responses (gzip, brotli) when the client accepts it |
| `compression.level` | `5` | Compression level 1-9 |
| `compression.types` | `- text/html - text/css - text/javas...` | MIME types to compress |

#### `web.*`: Web

| Key | Default | Description |
|-----|---------|-------------|
| `web.cors` | `"*"` | `*` (default: origin resolution continues), `fqdn`, `remote`, an origin list or a mix; empty = no CORS |
| `web.hsts.enabled` | `true` | Send the `Strict-Transport-Security` header |
| `web.hsts.max_age_seconds` | `63072000` | HSTS lifetime in seconds (2 years, preload-list eligible) |
| `web.hsts.include_subdomains` | `true` | Add `includeSubDomains` to the HSTS header |
| `web.hsts.preload` | `true` | Add `preload` to the HSTS header |
| `web.reports.rate_limit_per_minute` | `60` | Public reports endpoints: refill rate per IP |
| `web.reports.rate_limit_per_ip_burst` | `10` | Token-bucket capacity per IP |
| `web.headers.coop` | `"unsafe-none"` | Modern / privacy / cross-origin headers — see subsections below |
| `web.headers.coep` | `"unsafe-none"` | Cross-Origin-Embedder-Policy |
| `web.headers.corp` | `"cross-origin"` | Cross-Origin-Resource-Policy |
| `web.headers.origin_agent_cluster` | `true` | Send the `Origin-Agent-Cluster` header |
| `web.headers.cross_domain_policies` | `"none"` | X-Permitted-Cross-Domain-Policies |
| `web.headers.dns_prefetch_control` | `""` | "" = omit (browser default) |
| `web.headers.honor_sec_gpc` | `true` | Treat a `Sec-GPC: 1` request as an opt-out of sale and sharing |
| `web.headers.honor_dnt` | `false` | DNT is dead in modern browsers — off by default |
| `web.headers.sec_fetch_validation` | `true` | Reject cross-site state-changing requests on frontend routes only (a CSRF defense layer) |
| `web.headers.server_timing_in_debug_only` | `true` | `true`: emit only in debug mode; `false`: never emit; production always omits it |
| `web.headers.clear_site_data_on_token_revocation` | `true` | Send cache and storage clearing on token revocation |
| `web.headers.clear_site_data_on_consent_withdrawal` | `true` | Send `Clear-Site-Data` when consent is withdrawn |
| `web.headers.clear_site_data_execution_contexts` | `false` | Also reload open SPA tabs on token revocation |
| `web.headers.nel_enabled` | `true` | Send Network Error Logging headers |
| `web.headers.nel_max_age_seconds` | `2592000` | NEL `max_age` in seconds (30 days) |
| `web.headers.nel_include_subdomains` | `true` | NEL covers subdomains |
| `web.headers.nel_sample_rate` | `1.0` | 0.0..1.0 — sample failures to control volume |
| `web.csp.enabled` | `true` | Send the `Content-Security-Policy` header |
| `web.csp.mode` | `enforce` | enforce \| report-only |
| `web.csp.reports_enabled` | `true` | Accept and store CSP violation reports |
| `web.csp.reports_sample_rate` | `1.0` | Share of CSP violation reports that are stored, `0.0` to `1.0` |
| `web.robots.allow` | `- / - /api` | `robots.txt` Allow lines |
| `web.robots.deny` | `- /server/{admin_path}` | `robots.txt` Disallow lines |
| `web.security.report_url` | `"https://github.com/{project_org}/{...` | Primary contact — GitHub private vulnerability reporting |
| `web.security.keyservers` | `- keys.openpgp.org` | PGP keyservers the security key is published to |
| `web.security.expires` | `"{1year}"` | Auto-calculated 1 year from generation |
| `web.llms.include_endpoints` | `true` | Auto-generate endpoint list from routes |
| `web.llms.include_schemas` | `false` | Include request/response schemas (verbose) |
| `web.llms.custom_sections` | `[]` | Sections appended after the generated ones, in this order |
| `web.ui.theme` | `dark` | Default theme for visitors without a theme cookie |
| `web.ui.accent` | `""` | Brand color `#RRGGBB`; empty = built-in |
| `web.announcements.enabled` | `true` | Show announcement banners |
| `web.announcements.messages` | `[]` | List of announcement messages |
| `web.csrf.enabled` | `true` | CSRF protection; disable only for an API-only deployment with no browser forms |
| `web.csrf.secure` | `auto` | `Secure` flag of the CSRF cookie: `auto` follows the scheme |
| `web.csrf.exempt_paths` | `[]` | Frontend paths exempt from CSRF (globs); `/api/**` never needs one |
| `web.security.policy` | `""` | Disclosure policy page body (Markdown); empty uses the built-in safe-harbor text |

#### `security.*`: Security

| Key | Default | Description |
|-----|---------|-------------|
| `security.encryption_key` | `""` | Base64 key (32 bytes) for data at rest; empty = generated at first run (secret) |
| `security.encryption_key_version` | `1` | Version of the at-rest key, raised by each rotation; kept in `secrets.yml` next to the key (not a secret itself) |
| `security.blocklists.enabled` | `true` | Master enable/disable for all blocklist enforcement |
| `security.blocklists.extra_sources` | `[]` | Blocklist sources the operator adds (the built-in firehol_level1 is always on) |
| `security.allowlist` | `# IPv4 - cidr: 10.0.0.0/8 descripti...` | IPs and CIDR ranges that bypass blocklists and country blocking |
| `security.reports.retention_days` | `365` | Days closed security reports are kept |
| `security.blocked_ips` | `[]` | IPs and CIDR ranges blocked at start (list) |

#### `import.*`: Archive import

| Key | Default | Description |
|-----|---------|-------------|
| `import.max_archive_size` | `1G` | Largest archive accepted by a user-facing import (only when IDEA.md declares one) |
| `import.max_expanded_size` | `4G` | Largest total expanded size of an import |
| `import.max_files` | `10000` | Most files in an import archive |
| `import.max_file_size` | `512M` | Largest single extracted file |
| `import.max_ratio` | `100` | Largest expanded-to-compressed ratio (100 = 100:1) |

#### `restore.*`: Restore

| Key | Default | Description |
|-----|---------|-------------|
| `restore.max_archive_size` | `20GB` | Largest disaster-recovery archive file |
| `restore.max_expanded_size` | `50GB` | Largest total size of the expanded base plus incremental |
| `restore.max_files` | `1000000` | Most entries in the expansion |
| `restore.max_path_length` | `4096` | Longest entry path in bytes |

#### `proxy.*`: Proxy

| Key | Default | Description |
|-----|---------|-------------|
| `proxy.trusted` | `[]` | Additional IPs/CIDRs to trust (the always-trusted ranges are never listed here) |
| `proxy.ip_header` | `auto` | Header that carries the client IP |

#### `url_detection.*`: URL detection

| Key | Default | Description |
|-----|---------|-------------|
| `url_detection.learning` | `true` | Enable smart domain learning |
| `url_detection.min_samples` | `3` | Trusted-proxy requests from that host before it counts toward wildcard inference |
| `url_detection.sample_window` | `5m` | Time window for pattern analysis (duration) |
| `url_detection.log_changes` | `true` | Log domain changes to application log |
| `url_detection.live_reload` | `true` | Allow live reload without restart |

#### `token.*`: Tokens

| Key | Default | Description |
|-----|---------|-------------|
| `token.cookie_max_age` | `1y` | Owner cookie lifetime; sliding, refreshed on use |
| `token.idle_purge_days` | `0` | Delete owners with no resources after this many idle days; 0 = never |
| `token.max_linked` | `25` | Most active linked tokens per owner |

#### `notify.*`: Notifications

| Key | Default | Description |
|-----|---------|-------------|
| `notify.email.smtp_host` | `""` | SMTP host; empty autodetects a local server |
| `notify.email.smtp_port` | `587` | SMTP port |
| `notify.email.smtp_username` | `""` | SMTP user |
| `notify.email.smtp_password` | `""` | SMTP password (secret) |
| `notify.email.smtp_tls` | `auto` | `auto`, `starttls`, `tls` or `none` |
| `notify.email.from_name` | `""` | Sender name; empty = the application title |
| `notify.email.from_email` | `""` | Sender address; empty = `no-reply@{fqdn}` |
| `notify.email.reply_to` | `""` | Reply-To address of outgoing e-mail; empty = none |
| `notify.database_error.enabled` | `true` | Notify on repeated database errors |
| `notify.database_error.failures` | `3` | Failures before notifying |
| `notify.database_error.repeat` | `24h` | Minimum time between repeats |
| `notify.disk_low.enabled` | `true` | Notify when free disk space is low |
| `notify.disk_low.threshold_percent` | `85` | Used-space percent that triggers it |
| `notify.disk_low.repeat` | `24h` | Minimum time between repeats |
| `notify.webui.position` | `top-right` | Toast position |
| `notify.webui.duration` | `3` | Success and info toast seconds (0 = manual) |
| `notify.webui.warning_duration` | `5` | Warning toast seconds (0 = manual) |
| `notify.email.events_startup` | `false` | E-mail on startup |
| `notify.email.events_shutdown` | `false` | E-mail on shutdown |
| `notify.email.events_backup_complete` | `false` | E-mail on backup complete |
| `notify.email.events_backup_failed` | `true` | E-mail on backup failed |
| `notify.email.events_ssl_expiring` | `true` | E-mail on ssl expiring |
| `notify.email.events_ssl_renewed` | `false` | E-mail on ssl renewed |
| `notify.email.events_ssl_renewal_failed` | `true` | E-mail on ssl renewal failed |
| `notify.email.events_security_alert` | `true` | E-mail on security alert |
| `notify.email.events_scheduler_error` | `true` | E-mail on scheduler error |
| `notify.email.events_update_available` | `false` | E-mail on update available |
| `notify.email.events_update_installed` | `true` | E-mail on update installed |
| `notify.email.events_update_failed` | `true` | E-mail on update failed |
| `notify.email.events_update_staged` | `true` | E-mail on update staged |
| `notify.email.events_ip_blocked` | `false` | E-mail on an IP block (through the `security_alert` template) |

#### `contact.*`: Contacts

| Key | Default | Description |
|-----|---------|-------------|
| `contact.admin.email` | `"webmaster@{fqdn}"` | Server-internal recipient (RFC 2142 role mailbox, never public); empty is the same as unset. |
| `contact.admin.webhooks_telegram` | `""` | Telegram webhook URL for admin contact messages |
| `contact.admin.webhooks_discord` | `""` | Discord webhook URL for admin contact messages |
| `contact.admin.webhooks_slack` | `""` | Slack webhook URL for admin contact messages |
| `contact.admin.webhooks_mattermost` | `""` | Mattermost incoming webhook URL for admin contact messages |
| `contact.admin.webhooks_pushover` | `""` | Pushover API URL and credentials for admin contact messages |
| `contact.admin.webhooks_gotify` | `""` | Gotify endpoint for admin contact messages |
| `contact.admin.webhooks_generic` | `""` | Generic webhook URL for admin contact messages |
| `contact.security.email` | `"security@{fqdn}"` | RFC 2142 standard role mailbox |
| `contact.security.webhooks_telegram` | `""` | Telegram webhook URL for security contact messages |
| `contact.security.webhooks_discord` | `""` | Discord webhook URL for security contact messages |
| `contact.security.webhooks_slack` | `""` | Slack webhook URL for security contact messages |
| `contact.security.webhooks_mattermost` | `""` | Mattermost incoming webhook URL for security contact messages |
| `contact.security.webhooks_pushover` | `""` | Pushover API URL and credentials for security contact messages |
| `contact.security.webhooks_gotify` | `""` | Gotify endpoint for security contact messages |
| `contact.security.webhooks_generic` | `""` | Generic webhook URL for security contact messages |
| `contact.abuse.email` | `""` | RFC 2142 standard role mailbox is abuse@{fqdn} — opt in explicitly |
| `contact.abuse.webhooks_telegram` | `""` | Telegram webhook URL for abuse contact messages |
| `contact.abuse.webhooks_discord` | `""` | Discord webhook URL for abuse contact messages |
| `contact.abuse.webhooks_slack` | `""` | Slack webhook URL for abuse contact messages |
| `contact.abuse.webhooks_mattermost` | `""` | Mattermost incoming webhook URL for abuse contact messages |
| `contact.abuse.webhooks_pushover` | `""` | Pushover API URL and credentials for abuse contact messages |
| `contact.abuse.webhooks_gotify` | `""` | Gotify endpoint for abuse contact messages |
| `contact.abuse.webhooks_generic` | `""` | Generic webhook URL for abuse contact messages |
| `contact.dpo.name` | `""` | Data protection officer name |
| `contact.dpo.email` | `""` | Data protection officer e-mail |
| `contact.general.email` | `""` | General contact e-mail; empty = none |
| `contact.general.webhooks_telegram` | `""` | Telegram webhook URL for general contact messages |
| `contact.general.webhooks_discord` | `""` | Discord webhook URL for general contact messages |
| `contact.general.webhooks_slack` | `""` | Slack webhook URL for general contact messages |
| `contact.general.webhooks_mattermost` | `""` | Mattermost incoming webhook URL for general contact messages |
| `contact.general.webhooks_pushover` | `""` | Pushover API URL and credentials for general contact messages |
| `contact.general.webhooks_gotify` | `""` | Gotify endpoint for general contact messages |
| `contact.general.webhooks_generic` | `""` | Generic webhook URL for general contact messages |

#### `scheduler.*`: Scheduler

| Key | Default | Description |
|-----|---------|-------------|
| `scheduler.geoip_update.enabled` | `true` | Run the geoip update task |
| `scheduler.geoip_update.schedule` | `"0 3 * * 0"` | Cron expression or `@every {duration}` |
| `scheduler.geoip_update.retry_on_fail` | `true` | Retry the geoip update task after a failure |
| `scheduler.geoip_update.retry_delay` | `1h` | Wait before the retry |
| `scheduler.blocklist_update.enabled` | `true` | Run the blocklist update task |
| `scheduler.blocklist_update.schedule` | `"0 4 * * *"` | Cron expression or `@every {duration}` |
| `scheduler.blocklist_update.retry_on_fail` | `true` | Retry the blocklist update task after a failure |
| `scheduler.blocklist_update.retry_delay` | `1h` | Wait before the retry |
| `scheduler.cve_update.enabled` | `true` | Run the cve update task |
| `scheduler.cve_update.schedule` | `"0 5 * * *"` | Cron expression or `@every {duration}` |
| `scheduler.cve_update.retry_on_fail` | `true` | Retry the cve update task after a failure |
| `scheduler.cve_update.retry_delay` | `5m` | Wait before the retry |
| `scheduler.log_rotation.enabled` | `true` | Run the log rotation task |
| `scheduler.log_rotation.schedule` | `"0 0 * * *"` | Cron expression or `@every {duration}` |
| `scheduler.token_cleanup.enabled` | `true` | Run the token cleanup task |
| `scheduler.token_cleanup.schedule` | `"@every 15m"` | Cron expression or `@every {duration}` |
| `scheduler.backup_daily.enabled` | `true` | Run the backup daily task |
| `scheduler.backup_daily.schedule` | `"0 2 * * *"` | Cron expression or `@every {duration}` |
| `scheduler.ssl_renewal.enabled` | `true` | Run the ssl renewal task |
| `scheduler.ssl_renewal.schedule` | `"0 3 * * *"` | Cron expression or `@every {duration}` |
| `scheduler.healthcheck_self.enabled` | `true` | Run the healthcheck self task |
| `scheduler.healthcheck_self.schedule` | `"@every 5m"` | Cron expression or `@every {duration}` |
| `scheduler.tor_health.enabled` | `true` | Run the tor health task |
| `scheduler.tor_health.schedule` | `"@every 10m"` | Cron expression or `@every {duration}` |
| `scheduler.timezone` | `America/New_York` | Timezone of scheduled tasks |
| `scheduler.catch_up_window` | `1h` | Catch-up window |
| `scheduler.update_check.schedule` | `"0 6 * * *"` | Cron expression or `@every {duration}` |
| `scheduler.update_check.enabled` | `true` | Run the update check task |
| `scheduler.public_ip_refresh.schedule` | `"@every 12h"` | Cron expression or `@every {duration}` |
| `scheduler.public_ip_refresh.enabled` | `true` | Run the public ip refresh task |
| `scheduler.keyserver_retry.schedule` | `"@every 15m"` | Cron expression or `@every {duration}` |
| `scheduler.keyserver_retry.enabled` | `true` | Run the keyserver retry task |
| `scheduler.backup_hourly.schedule` | `"@hourly"` | Cron expression or `@every {duration}` |
| `scheduler.backup_hourly.enabled` | `false` | Run the backup hourly task |
| `scheduler.database_check.schedule` | `"@every 1m"` | Cron expression or `@every {duration}` |
| `scheduler.disk_check.schedule` | `"@every 5m"` | Cron expression or `@every {duration}` |
| `scheduler.security_cleanup.enabled` | `true` | Run the security cleanup task |
| `scheduler.security_cleanup.schedule` | `"30 3 * * *"` | Cron expression or `@every {duration}` |
| `scheduler.ip_block_cleanup.enabled` | `true` | Run the ip block cleanup task |
| `scheduler.ip_block_cleanup.schedule` | `"@every 1m"` | Cron expression or `@every {duration}` |
| `scheduler.health_probe.enabled` | `true` | Run the health probe task |
| `scheduler.health_probe.schedule` | `"@every 30s"` | Cron expression or `@every {duration}` |
| `scheduler.i2p_health.enabled` | `true` | Run the i2p health task |
| `scheduler.i2p_health.schedule` | `"@every 10m"` | Cron expression or `@every {duration}` |
| `scheduler.disk_check.enabled` | `true` | Run the disk check task |
| `scheduler.database_check.enabled` | `true` | Run the database check task |

#### `maintenance.*`: Maintenance

| Key | Default | Description |
|-----|---------|-------------|
| `maintenance.self_healing.retry_interval` | `30s` | Time between recovery attempts |
| `maintenance.self_healing.max_attempts` | `0` | Attempts before giving up; 0 = unlimited |
| `maintenance.cleanup.disk_threshold` | `90` | Start cleanup above this used-disk percent |
| `maintenance.cleanup.log_retention_days` | `7` | Days of logs kept by cleanup |
| `maintenance.notify.on_enter` | `true` | Notify when maintenance mode starts |
| `maintenance.notify.on_exit` | `true` | Notify when maintenance mode ends |

#### `backup.*`: Backup

| Key | Default | Description |
|-----|---------|-------------|
| `backup.dir` | `{backup_dir}` | Backup directory (`--backup`, then `BACKUP_DIR`, then this key) |
| `backup.encryption.password` | `""` | Backup password (secret, kept in `secrets.yml`); when set, backups are encrypted with it |
| `backup.encryption.enabled` | `true` | `true` exactly when a backup password is set (derived, read-only) |
| `backup.retention.max_backups` | `1` | Most backups kept (1-365) |
| `backup.retention.keep_weekly` | `0` | Weekly backups kept (0-52) |
| `backup.retention.keep_monthly` | `0` | Monthly backups kept (0-12) |
| `backup.retention.keep_yearly` | `0` | Yearly backups kept (0-10) |
| `backup.retention.max_total_size` | `"10%"` | Hard cap on the total size of all backups |

#### `cli.*`: CLI distribution

| Key | Default | Description |
|-----|---------|-------------|
| `cli.binary_download.dir` | `{data_dir}/cli` | Directory holding the release files the server distributes (a directory: a change needs a restart) |
| `cli.binary_download.require_auth` | `false` | `true`: the CLI binary download needs an `Authorization: Bearer` token; `false`: it is public |

#### `update.*`: Updates

| Key | Default | Description |
|-----|---------|-------------|
| `update.branch` | `stable` | Release channel |
| `update.auto_install` | `false` | Install updates the update check finds (false: notify only) |
| `update.defer_days` | `0` | Adopt a release only after it is this many days old (0-365) |
| `update.cli_min_version` | `""` | Lowest CLI version the server accepts; empty = no minimum |

#### `tor.*`: Tor

| Key | Default | Description |
|-----|---------|-------------|
| `tor.enabled` | `true` | Truthy or falsy: start the hidden service when the `tor` binary exists; false never starts Tor |
| `tor.contact_email` | `""` | E-mail shown on Tor responses; empty = none |
| `tor.binary` | `""` | Path to Tor binary (auto-detected if empty) Leave empty for auto-detection (recommended) |
| `tor.expose` | `false` | Publish the `.onion` address in `/api/autodiscover` |
| `tor.use_network` | `false` | Send outbound requests through Tor |

#### `i2p.*`: I2P

| Key | Default | Description |
|-----|---------|-------------|
| `i2p.enabled` | `false` | Truthy or falsy; the default is true in an application container and false elsewhere |
| `i2p.expose` | `false` | Publish the `.b32.i2p` address in `/api/autodiscover` |
| `i2p.binary` | `""` | Path of `i2pd`; empty = detect |
| `i2p.sam_address` | `""` | External SAM bridge `host:port`, used only when no `i2pd` binary exists |

#### `geoip.*`: GeoIP

| Key | Default | Description |
|-----|---------|-------------|
| `geoip.deny_countries` | `[]` | Block these ISO country codes |
| `geoip.allow_countries` | `[]` | Allow only these ISO country codes (wins over deny) |
| `geoip.unknown_behavior` | `allow` | `allow` or `block` (`deny` alias) successful lookups with no country; independent of the country allowlist |
| `geoip.tor_behavior` | `allow` | `allow` or `block` (`deny` alias) requests whose host matches the active onion address; does not apply to clearnet Tor exit-node IPs |
| `geoip.content_restrictions` | `{}` | Map of ISO country code to restricted content IDs |
| `geoip.presets` | `{}` | Named country lists reused in allow and deny |

#### `privacy.*`: Privacy

| Key | Default | Description |
|-----|---------|-------------|
| `privacy.data.sold` | `false` | Declare that user data is sold (true selects the sale notice) |
| `privacy.data.stored_on_server` | `true` | Where is user data stored? All data on this server (not third-party cloud) |
| `privacy.data.sharing` | `- condition: "analytics" when: "Tra...` | When data MAY be shared with third parties |
| `privacy.retention.period` | `""` | Operator text for the retention statement; accepts one string for every language or a locale map with an optional `default` entry. Empty uses the localized built-in statement. |
| `privacy.retention.export_available` | `true` | Can users export their data? |
| `privacy.retention.deletion_available` | `true` | Can users delete their account? |
| `privacy.consent.show_until_acknowledged` | `true` | Show the banner until the visitor acts |
| `privacy.consent.message` | `"In accordance with the EU GDPR law...` | Non-essential cookies and tracking are OPT-IN |
| `privacy.consent.message_if_sold` | `"In accordance with the EU GDPR law...` | Banner message when `privacy.data.sold` is `true` (dynamic) |
| `privacy.consent.policy_text` | `"Privacy Policy"` | Privacy policy link |
| `privacy.consent.policy_url` | `"/server/privacy"` | Privacy policy URL |
| `privacy.consent.policy_version` | `"1"` | Policy version recorded with every consent event |
| `privacy.consent.buttons_decline` | `"Decline"` | Decline button text |
| `privacy.consent.buttons_accept` | `"I Agree"` | Accept button text |
| `privacy.consent.show_preferences` | `true` | Show "Manage Preferences" link for granular control |
| `privacy.consent.preferences_text` | `"Manage Preferences"` | Preferences link text |
| `privacy.cookies.preferences_enabled` | `true` | Offer the preferences cookie category |
| `privacy.cookies.analytics_enabled` | `true` | Offer the analytics cookie category |
| `privacy.third_party.services` | `[]` | Third-party services declared to visitors (list) |

Cookie category descriptions are translated strings in the locale catalog,
not configuration values. The analytics description uses the sold or not-sold
suffix selected by `privacy.data.sold`.

#### `compliance.*`: Compliance

| Key | Default | Description |
|-----|---------|-------------|
| `compliance.gdpr` | `false` | All disabled by default - enable individually |
| `compliance.ccpa` | `false` | Declare CCPA compliance |
| `compliance.hipaa` | `false` | Declare HIPAA compliance |
| `compliance.soc2` | `false` | Declare SOC2 compliance |
| `compliance.pci_dss` | `false` | Declare PCI_DSS compliance |
| `compliance.iso27001` | `false` | Declare ISO27001 compliance |
| `compliance.fedramp` | `false` | Declare FEDRAMP compliance |
| `compliance.lgpd` | `false` | Declare LGPD compliance |
| `compliance.pipeda` | `false` | Declare PIPEDA compliance |
| `compliance.appi` | `false` | Declare APPI compliance |
| `compliance.pdpa` | `false` | Declare PDPA compliance |

#### `tracking.*`: Tracking

| Key | Default | Description |
|-----|---------|-------------|
| `tracking.type` | `""` | `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`, `umami`, `simple`, `cloudflare` or `none` |
| `tracking.id` | `""` | Tracking/Site ID (format depends on type) |
| `tracking.url` | `""` | Self-hosted analytics URL (required for matomo, piwik, owa, umami) |

#### `third_party.*`: Third-party services

| Key | Default | Description |
|-----|---------|-------------|
| `third_party.maps.enabled` | `false` | The project's source sets the default |
| `third_party.maps.provider` | `openstreetmap` | openstreetmap or custom |
| `third_party.maps.tile_url` | `"https://tile.openstreetmap.org/{z}...` | Map tile URL template |
| `third_party.maps.attribution` | `"© OpenStreetMap contributors"` | Map attribution text |
| `third_party.maps.proxy` | `false` | `true`: the server fetches the tiles and no browser contacts the provider (required for Tor and I2P visitors) |
| `third_party.maps.geocoder_url` | `"https://nominatim.openstreetmap.org"` | Geocoder URL |

#### `branding.*`: Branding

| Key | Default | Description |
|-----|---------|-------------|
| `branding.title` | `"{project_name}"` | Display name (e.g., "Jokes API") |
| `branding.tagline` | `""` | Short slogan: one string for all languages, or a language-tag map resolved by request language, `i18n.default_language`, `en`, then the first available entry |
| `branding.description` | `""` | Longer description for page metadata, health, manifest, and `llms.txt`; one string for all languages or the same request-localized map format as `branding.tagline` |
| `branding.favicon` | `""` | https URL, data |
| `branding.logo` | `""` | https URL, data |
| `branding.content.{name}.format` | `md` | `md` (default), `html` or `txt`; header and footer are HTML only |
| `branding.content.{name}.body` | empty | A string for all languages or a language map with an optional `default` entry |

```yaml
branding:
  content:
    about:
      format: md
      body:
        default: |
          Run by the Example team.
        fr: |
          Géré par l'équipe Example.
    footer:
      format: html
      body: '<p>Powered by <strong>Example</strong></p>'
```

Body language maps select the request language, then `default`, then built-in
content. Every body is sanitized before rendering; a missing or invalid entry
uses the built-in content. Header and footer accept HTML only.

#### `seo.*`: SEO

| Key | Default | Description |
|-----|---------|-------------|
| `seo.keywords` | `[]` | Meta keywords (list) |
| `seo.author` | `""` | Author/organization name |
| `seo.og_image` | `""` | OpenGraph image URL for social sharing |
| `seo.twitter_handle` | `""` | Twitter @handle for cards |
| `seo.title_separator` | `" - "` | Separator between the title and the tagline in <title> |
| `seo.meta_tags` | `{}` | Extra <meta name="..." content="..."> tags |
| `seo.canonical` | `""` | Absolute https URL that replaces the request origin in canonical and og:url links |
| `seo.noindex` | `false` | true = every page is marked noindex,nofollow (a private instance) |
| `seo.opengraph.enabled` | `true` | false = no og:* tags |
| `seo.opengraph.type` | `website` | og:type |
| `seo.opengraph.site_name` | `""` | og:site_name |
| `seo.twitter.enabled` | `true` | false = no twitter:* tags |
| `seo.twitter.card` | `summary_large_image` | summary or summary_large_image |
| `seo.twitter.creator` | `""` | @handle of the content creator |
| `seo.verification.google` | `""` | Google Search Console verification code |
| `seo.verification.bing` | `""` | Bing Webmaster Tools |
| `seo.verification.yandex` | `""` | Yandex Webmaster |
| `seo.verification.baidu` | `""` | Baidu Webmaster |
| `seo.verification.pinterest` | `""` | Pinterest verification |
| `seo.verification.facebook` | `""` | Facebook domain verification |
| `seo.verification.custom` | `[]` | Custom meta tags (see below) |
| `seo.sitemap.max_urls` | `50000` | Sitemap protocol limit |
| `seo.sitemap.include_images` | `false` | Add <image:image> entries for each page's images (see "Sitemap images") |
| `seo.feed.max_items` | `50` | Entries per feed |
| `seo.feed.title` | `""` | Channel/feed title |

#### `page.*`: Pages

| Key | Default | Description |
|-----|---------|-------------|
| `page.contact.enabled` | `true` | Enable the report form (security, abuse, DMCA, privacy) |
| `page.contact.captcha` | `simple` | Captcha type: `simple`, `recaptcha` or `hcaptcha` |
| `page.contact.captcha_site_key` | `""` | Provider keys, required only for recaptcha and hcaptcha (ignored for simple) |
| `page.contact.captcha_secret_key` | `""` | Captcha secret (secret) |
| `page.contact.success_message` | `"Thank you for your message. We'll ...` | Success message after form submission |
| `page.help.content` | `""` | Help page content (markdown supported) Project-specific - must be defined per application |
| `page.help.mcp` | `""` | MCP help section (#project), appended after the base MCP help sections |

#### `i18n.*`: Languages

| Key | Default | Description |
|-----|---------|-------------|
| `i18n.default_language` | `en` | Language used when the visitor has no preference |
| `i18n.available_languages` | `[en, es, fr, de, it, zh, ar, ja]` | Languages offered in the language picker |

#### `debug.*`: Debug

| Key | Default | Description |
|-----|---------|-------------|
| `debug.pprof` | `true` | Serve pprof under `/debug/pprof/` in debug mode |
| `debug.log_queries` | `true` | Log SQL queries in debug mode |
| `debug.log_cache` | `true` | Log cache operations in debug mode |
| `debug.log_bodies` | `false` | Log request and response bodies in debug mode |
| `debug.max_body_log_size` | `10KB` | Largest body logged |
| `debug.block_profile_rate` | `1` | Block profile rate (0 = off) |
| `debug.mutex_profile_fraction` | `1` | Mutex profile fraction (0 = off) |
| `debug.runtime_endpoints` | `true` | Serve runtime endpoints in debug mode |

#### `healthz.*`: Health

| Key | Default | Description |
|-----|---------|-------------|
| `healthz.root.enabled` | `false` | Also mount `/healthz` on the same handler as `/server/healthz` |

#### Keys with defined empty-value behavior

Empty values fall through like missing values unless a key's definition gives
empty an explicit meaning. These are the current keys whose definitions do so:

| Key | Default | Empty-value behavior |
|-----|---------|----------------------|
| `server.port` | `{random}` | Listen port; empty picks a free port in the 64xxx range at first run, then keeps it |
| `server.baseurl` | `/` | Path prefix when served below a sub-path; empty or `/` serves from the root |
| `server.token` | `(generated)` | Operator token (secret): generated at first run when empty, kept in `secrets.yml` |
| `db.driver` | `sqlite` | `sqlite`, `libsql`, `postgres`, `mysql`/`mariadb`, or `mssql`; empty keeps the SQLite default |
| `db.url` | `""` | Full connection URL; empty uses SQLite at `{db_dir}/server.db`; when set it wins over host, port, name, username and password; `${DATABASE_URL}` ties it to the environment. A libSQL URL's `authToken`, `auth_token`, `jwt`, or `token` query value moves to `db.token` in `secrets.yml`; all libSQL URL query parameters are removed |
| `db.host` | `localhost` | Remote database host or supported Unix socket, used when `db.url` is empty |
| `db.port` | `""` | Driver default port when empty: PostgreSQL 5432, MySQL/MariaDB 3306, MSSQL 1433 |
| `db.name` | `ipgaze` | Remote database name |
| `db.username` | `ipgaze` | Remote database user |
| `db.password` | `""` | Remote database password (secret, kept in `secrets.yml`) |
| `db.sslmode` | `""` | `disable`, `prefer`, `require`, `verify-ca`, or `verify-full`; empty follows connection-string TLS options |
| `db.ssl_ca` | `""` | Private CA certificate path under `{config_dir}/ssl/` |
| `db.ssl_cert` | `""` | Client certificate path under `{config_dir}/ssl/` for mutual TLS |
| `db.ssl_key` | `""` | Client private key path under `{config_dir}/ssl/` for mutual TLS |
| `log.level` | `""` | `debug`, `info`, `warn` or `error`; empty follows the mode |
| `log.syslog.address` | `""` | Syslog target `host:port` or Unix socket path; empty = no syslog |
| `log.audit.group` | `""` | System mode: an existing group that may read the audit log; empty = none |
| `metrics.loki.url` | `""` | Full Loki push URL ending in `/loki/api/v1/push`; empty = no Loki forwarding |
| `ssl.key` | `""` | Manual private-key path (PEM); empty means the key is in the `ssl.cert` file; a key without `ssl.cert` is ignored with ONE warning; a pair that cannot be loaded is ONE warning and auto-detection applies ("Startup Never Fails") |
| `ssl.letsencrypt.email` | `""` | ACME account e-mail; empty uses `contact.admin.email` |
| `web.cors` | `"*"` | `*` (default: origin resolution continues), `fqdn`, `remote`, an origin list or a mix; empty = no CORS |
| `web.ui.accent` | `""` | Brand color `#RRGGBB`; empty = built-in |
| `web.security.policy` | `""` | Disclosure policy page body (Markdown); empty uses the built-in safe-harbor text |
| `security.encryption_key` | `""` | Base64 key (32 bytes) for data at rest; empty = generated at first run (secret) |
| `notify.email.smtp_host` | `""` | SMTP host; empty autodetects a local server |
| `notify.email.from_name` | `""` | Sender name; empty = the application title |
| `notify.email.from_email` | `""` | Sender address; empty = `no-reply@{fqdn}` |
| `notify.email.reply_to` | `""` | Reply-To address of outgoing e-mail; empty = none |
| `contact.admin.email` | `"webmaster@{fqdn}"` | Server-internal recipient (RFC 2142 role mailbox, never public); empty is the same as unset. |
| `contact.general.email` | `""` | General contact e-mail; empty = none |
| `update.cli_min_version` | `""` | Lowest CLI version the server accepts; empty = no minimum |
| `tor.contact_email` | `""` | E-mail shown on Tor responses; empty = none |
| `tor.binary` | `""` | Path to Tor binary (auto-detected if empty) Leave empty for auto-detection (recommended) |
| `i2p.binary` | `""` | Path of `i2pd`; empty = detect |

### TLS and Let's Encrypt

Set `ssl.enabled: true` to serve HTTPS on the configured single port.
For dual ports, the first port serves HTTP and the second serves HTTPS; a
single port of `443` serves HTTPS only even when SSL is disabled. `ssl.cert`
and `ssl.key` are an optional manual certificate/key pair; configure
both or leave both empty for automatic certificate discovery. With no explicit
pair, ipgaze checks system certbot
paths under `/etc/letsencrypt/live/`, then
`{config_dir}/ssl/letsencrypt/{fqdn}/`, then
`{config_dir}/ssl/local/{fqdn}/`. Certificates must match the configured FQDN
and be unexpired. The `min_version` setting accepts `TLS1.2` (default) or
`TLS1.3`.

Changes to the TLS listener settings (`enabled`, `cert`, `key`, and
`min_version`) require a process restart. Changes under
`ssl.letsencrypt.*` are picked up by the ACME client at its next
issuance or renewal and do not require a restart.

To request and renew certificates automatically, set
`ssl.letsencrypt.enabled: true` and configure the contact `email`.
Challenges include `http-01` (default), `tls-alpn-01`, and `dns-01`; staging
can be enabled while testing. DNS-01 accepts every provider supported by lego
v5: set `ssl.letsencrypt.dns_provider` to its lowercase provider
identifier and put that provider's lego environment variable names and values
in the flat `ssl.letsencrypt.dns_credentials` map. The credential map
is encrypted at rest with `security.encryption_key` and validated on
startup and before certificate requests. Values are never logged or returned
by the API.

For RFC 2136, use `rfc2136` (or its `dnsupdate` alias) with
`DNSUPDATE_NAMESERVER`; lego v5 also accepts the legacy `RFC2136_*` variable
prefix. TSIG credentials use `DNSUPDATE_TSIG_KEY`,
`DNSUPDATE_TSIG_SECRET`, and optionally `DNSUPDATE_TSIG_ALGORITHM`. A relative
TSIG key file path is resolved under `{config_dir}/ssl/` and cannot traverse
outside that directory; an absolute path is read as given with
`DNSUPDATE_TSIG_FILE`. Startup requires a regular non-symlink file and never
passes the path to lego. Without TSIG credentials, the update is unsigned and accepted only
by a DNS server configured to trust the sender. The provider removes only the
TXT record it created after challenge validation. App-managed ACME account
state and certificates are stored under `{config_dir}/ssl/`.
