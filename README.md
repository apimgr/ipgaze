# ipgaze

[![CI](https://github.com/apimgr/ipgaze/actions/workflows/ci.yml/badge.svg)](https://github.com/apimgr/ipgaze/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/apimgr/ipgaze)](https://github.com/apimgr/ipgaze/releases)
[![License](https://img.shields.io/badge/license-MIT%20source%20%7C%20GPL--3.0%20binaries-blue.svg)](LICENSE.md)
[![Docs](https://img.shields.io/badge/docs-repository-blue)](https://github.com/apimgr/ipgaze/tree/main/docs)

A simple, fast IP address lookup service with full IPv4/IPv6 support and GeoIP location data. Implements the echoip-compatible API for zero-change migration from existing integrations.

## About

**ipgaze** is a lightweight IP address lookup service that returns your public IP address along with GeoIP location data (country, city, coordinates, timezone, ASN). It ships as a single self-contained binary, plus a companion CLI client for scripting and terminal use.

## Official Site

https://ifcfg.us

## Features

- **Instant IP Detection** - Returns your public IP address
- **GeoIP Location Data** - Country, city, coordinates with an approximate homepage OpenStreetMap preview, timezone, ASN; homepage links provide JSON, plain-text, and API documentation options
- **Full IPv6 Support** - Dual-stack IPv4 and IPv6
- **RESTful API** - Versioned API at `/api/v1` by default; `server.api_version` can change the prefix
- **Service Compatibility** - ifconfig.me, ipinfo.io, and ipify lookup profiles at `/compat/` paths and optional service subdomains
- **Multiple Output Formats** - JSON, plain text, or server-rendered HTML
- **Built-In Languages** - Interface and CLI translations in English, Spanish, French, German, Italian, Chinese, Arabic, and Japanese
- **Guest Preferences** - Cookie-based theme, language, and lookup-widget choices with a separate portable URL/code sync page
- **Auto-Updating GeoIP** - Weekly automatic database updates
- **Mobile-Friendly** - Responsive web interface
- **Fast & Lightweight** - Self-contained static binaries that manage their runtime data
- **No API Keys Required** - GeoIP databases auto-download
- **VPN/Proxy & Tor Detection** - `is_vpn`, `is_proxy`, `is_tor` fields from daily-updated threat lists
- **GraphQL Endpoint** - Flexible queries alongside the REST API
- **OpenAPI/Swagger UI** - Interactive API documentation
- **Model Context Protocol (MCP)** - Authenticated Streamable HTTP tools for versioned API operations; visitors can issue owner tokens and separate linked tokens for each client
- **Prometheus Metrics** - Optional authenticated metrics endpoints for operators
- **Atom and RSS Feeds** - Empty `/feed.xml` and `/rss.xml` endpoints, ready for syndication clients
- **PWA Support** - Web app manifest and service worker for offline use; the offline page appears only when the browser reports no connection, while an online request failure reports that the site did not respond
- **Tor Hidden Service** - Auto-enabled when the `tor` binary is present; optional outbound Tor routing via `tor.use_network`
- **I2P Eepsite** - Enabled by default in application containers; opt-in on local machine and Incus/LXC system-container installs via `i2p.enabled`
- **Privacy & Security Pages** - Consent-gated analytics, DPO contact, coordinated disclosure, and typed abuse, DMCA, privacy, and security reports with two-step review, CAPTCHA, markup/link filtering, duplicate suppression, and temporary strike bans
- **Abuse Protection** - IPv4/IPv6 allowlists and blocks with persisted, temporary request-flood blocking
- **Built-in Scheduler** - GeoIP, blocklist, threat, CVE, optional Trivy database, and release checks; cert renewal; backups; log rotation. Release installation is notify-only by default and requires an elevated server start when enabled.

## Production

### Binary Installation

#### Linux (systemd)

```bash
# Download binary (AMD64)
curl -q -LSsf -o ipgaze https://github.com/apimgr/ipgaze/releases/latest/download/ipgaze-linux-amd64
chmod +x ipgaze
sudo mv ipgaze /usr/local/bin/

# Or use installation script
curl -q -LSsf https://raw.githubusercontent.com/apimgr/ipgaze/main/scripts/install.sh | sudo bash
```

The installation script will:
- Download the appropriate binary for your system
- Create systemd service
- Create dedicated user and directories
- Start the service automatically

**Service Management**:

Run these service lifecycle commands on your local system yourself; AI agents
must not execute them against the local system.

```bash
sudo systemctl status ipgaze
sudo systemctl start ipgaze
sudo systemctl stop ipgaze
sudo systemctl restart ipgaze
sudo journalctl -u ipgaze -f
```

**Configuration**: Edit the generated `server.yml` in the configuration
directory. Do not use the service unit as the application configuration.

#### macOS

```bash
# Download binary (ARM64 for Apple Silicon, AMD64 for Intel)
curl -q -LSsf -o ipgaze https://github.com/apimgr/ipgaze/releases/latest/download/ipgaze-darwin-arm64
chmod +x ipgaze
sudo mv ipgaze /usr/local/bin/

# Run
ipgaze --port 64580
```

#### Windows

```powershell
# Download binary
Invoke-WebRequest -Uri "https://github.com/apimgr/ipgaze/releases/latest/download/ipgaze-windows-amd64.exe" -OutFile "ipgaze.exe"

# Run
.\ipgaze.exe --port 64580
```

### Docker Deployment

#### Docker Compose (Production)

Keep the Compose file and its persistent `volumes/` data outside the source
checkout. This example uses a dedicated deployment directory:
```bash
DEPLOY_DIR="$HOME/ipgaze-deployment"
mkdir -p "$DEPLOY_DIR"
curl -q -LSsf -o "$DEPLOY_DIR/docker-compose.yml" \
  https://raw.githubusercontent.com/apimgr/ipgaze/main/docker/docker-compose.yml
```

**Start**:
```bash
cd "$DEPLOY_DIR"
# Set an unused 64xxx host port here when the default 64580 is occupied.
# export IPGAZE_HOST_PORT=64231
docker compose up -d
```

**Access**:
```bash
curl -q -LSsf http://172.17.0.1:64580/
```

**Configuration**: `$DEPLOY_DIR/docker-compose.yml`
```yaml
services:
  ipgaze:
    image: ghcr.io/apimgr/ipgaze:latest
    container_name: ipgaze-app
    restart: always
    environment:
      PORT: 80
      CACHE_URL: valkey://ipgaze-cache:6379
    volumes:
      - './volumes/config:/config:z'
      - './volumes/data:/data:z'
    ports:
      - '172.17.0.1:${IPGAZE_HOST_PORT:-64580}:80'
    depends_on:
      ipgaze-cache:
        condition: service_healthy
    networks:
      - ipgaze

  ipgaze-cache:
    image: valkey/valkey:alpine
    container_name: ipgaze-cache
    restart: always
    volumes:
      - './volumes/data/db/valkey:/data:z'
    networks:
      - ipgaze

networks:
  ipgaze:
    external: false
```

See `docker/docker-compose.yml` for the full reference file (logging,
healthchecks, and SMTP/DOMAIN overrides).

#### Docker Run

```bash
docker run -d \
  --name ipgaze \
  -p 172.17.0.1:64580:80 \
  -v ipgaze-config:/config \
  -v ipgaze-data:/data \
  --restart unless-stopped \
  ghcr.io/apimgr/ipgaze:latest
```

### Server CLI

`ipgaze --help` prints the full reference. Detailed help is available with
`ipgaze --service --help`, `ipgaze --maintenance --help`,
`ipgaze --shell --help`, and `ipgaze --update --help`.

#### Flags

| Flag | Description |
|------|-------------|
| `-h`, `--help` | Show help |
| `-v`, `--version` | Show version information |
| `--status` | Show server status and health (used by the container healthcheck; probes HTTPS for a single TLS listener) |
| `--mode {production\|development\|debug}` | Application mode (default: `production`) |
| `--config DIR` | Configuration directory |
| `--data DIR` | Data directory |
| `--cache DIR` | Cache directory |
| `--log DIR` | Log directory |
| `--backup DIR` | Backup directory |
| `--pid FILE` | PID file path |
| `--address ADDR` | Listen address (default: `[::]`, dual-stack IPv4/IPv6; falls back to IPv4-only `0.0.0.0` when the kernel has no IPv6) |
| `--port PORT` | Listen port (default: random `64xxx`, `80` in a container) |
| `--baseurl PATH` | URL path prefix (default: `/`) |
| `--daemon` | Run as a daemon (detach from the terminal) |
| `--debug` | Enable debug mode (unlocks `/debug/*` only — never bypasses auth) |
| `--color {auto\|on\|off}` | Color output (default: `auto`; truthy/falsey values are accepted; non-empty `NO_COLOR` disables color and emoji) |
| `--lang CODE` | Language for output (default: auto-detect from `LANG`; supported (8): `en`, `es`, `fr`, `de`, `it`, `zh`, `ar`, `ja`) |

The startup banner shows the effective process identity, any detected global
address and bound port, active Tor or I2P URLs, and one resolved FQDN URL for
each active HTTP or HTTPS listener. It preserves the configured base path and
omits clearnet URLs when no FQDN resolves; it never presents a bind address as
a public URL. A token generated on the current first start appears once in the
banner.

#### Subcommands

| Command | Description |
|---------|-------------|
| `--service start\|stop\|restart\|reload\|status` | Control the installed OS service |
| `--service --install\|--uninstall\|--disable` | Install, remove, or disable the detected service (Linux systemd/OpenRC/runit/SysVinit/s6, macOS launchd, BSD rc.d, or Windows Service Control Manager) |
| `--maintenance backup [file] [--include-ssl] [--include-data]` | Create and verify a timestamped full `.tar.gz` archive; modifiers opt in to private keys and the full data directory |
| `--maintenance backup test` | Dry-run restore the backup set and verify the encrypted PGP key decrypts |
| `--maintenance restore <file>` | Restore from a backup archive |
| `--maintenance update` | Alias for `--update yes` — install the newest binary |
| `--maintenance mode` | Show or set maintenance mode |
| `--maintenance setup` | Re-run first-run setup |
| `--maintenance pgp generate\|rotate\|publish\|export\|import\|delete` | Manage the server PGP keypair |
| `--maintenance secret rotate` | Rotate `security.encryption_key` (30-day grace period) |
| `--maintenance security list [--status <status>]` | List non-identifying security report triage metadata |
| `--maintenance security show <tracking-id>` | Show non-identifying metadata for one report |
| `--maintenance security export <tracking-id> [--output FILE]` | Export the encrypted notification payload without decrypting report content |
| `--maintenance security update <tracking-id> [--status STATUS] [--comment TEXT] [--disclosure-date YYYY-MM-DD] [--severity LEVEL] [--cve CVE-ID]` | Update report status, researcher-visible comment, expected disclosure date, severity, or CVE assignment |
| `--maintenance security adopt-legacy` | Manually rebuild the pre-template security report table before first startup on this binary |
| `--maintenance token list\|revoke` | List or revoke issued API tokens (operator authorization required) |
| `--maintenance data export --owner <prefix> [--output FILE]` | Export one owner's data as JSON (`0600` by default) |
| `--maintenance data delete --owner <prefix> [--yes]` | Delete one owner's data and tokens; type the owner ID to confirm unless `--yes` is supplied |
| `--maintenance compliance report` | Show standards/settings, owner/token/report counts, recent compliance events, last backup time, and audit integrity |
| `--maintenance email test [--to ADDRESS]` | Send an authenticated SMTP test email; `--dry-run` previews and validates configured templates without sending |
| `--maintenance tor <status|validate|restart|regenerate|vanity|import-keys>` | Inspect or manage Tor through its loopback-only control channel |

The one-time `security adopt-legacy` command requires a verified database backup,
operator authorization, and a stopped service. Type `BACKUP VERIFIED` when
prompted. It maps `encrypted_body` → `body_enc`, `encryption` → `body_alg`,
`affected_component` → `component`, `credit_preference` → `credit_pref`,
`maintainer_comment` → `researcher_comment`, `access_token_hash` → `token_hash`,
and `last_access_day` → `token_last_used`. Statuses map `Received`, `Triaged`,
`Confirmed`, `Patching`, `Disclosed`, and `Won't Fix` to `received`, `triaged`,
`confirmed`, `patching`, `disclosed`, and `wont_fix`. Credit choices map
`real_name` to `name`, `handle` to `handle`, `anonymous` to `anon`, and `no` to
`no`. The command does not reverse legacy security ID HMACs. MySQL/MariaDB keeps
the original table with an `_adopted` suffix for manual review and removal.
Adoption refuses ambiguous legacy/canonical table pairs, unexpected incoming
foreign keys, unexpected or incomplete legacy schemas, invalid status/credit
values, unparseable creation dates, and credit names over 100 Unicode
characters. Prior `enc:v1:` credit values are decoded with the configured
encryption key; if one cannot be decrypted, adoption stops before the swap.
Report body ciphertext is copied unchanged. Adoption validates and counts copied rows
before swapping; a failed pre-swap check leaves the legacy table in place.
| `--shell --help` | Show shell integration usage and supported shells |
| `--shell completions [SHELL]` | Print completions for bash, zsh, fish, PowerShell, and pwsh; sh, dash, and ksh return a usage error because they have no programmable completion |
| `--shell init [SHELL]` | Print the shell init snippet |
| `--update check` | Check GitHub Releases for a newer binary |
| `--update yes` | Download and install the newer binary |
| `--update branch {stable\|beta\|devel}` | Select the update channel; daily, rolling, dev, and development normalize to devel |

Server updates verify the published checksum before replacement and keep the
previous binary until the new server passes its local readiness check. A failed
startup restores the previous version and reports the rollback to the operator.

Scheduled backups create a full archive and a cumulative daily incremental
based on the previous full. The incremental is verified and retained with its
base; restoring it applies both archives. Hourly incrementals are optional and
disabled by default. See [backup configuration](docs/configuration.md#backups)
for retention and restore details.

Backup copies of `secrets.yml` blank `server.token` and
`backup.encryption.password`. Restore preserves the target machine's operator
token.

## Client

**ipgaze-cli** is the companion terminal client — a scriptable CLI with an interactive TUI mode, built from the same source tree and versioned alongside the server (`make build` produces both binaries).

### Installation

```bash
# Download binary (Linux AMD64)
curl -q -LSsf -o ipgaze-cli https://github.com/apimgr/ipgaze/releases/latest/download/ipgaze-cli-linux-amd64
chmod +x ipgaze-cli
sudo mv ipgaze-cli /usr/local/bin/
```

The default release CLI is statically linked and supports the TUI. Separate
`ipgaze-cli-gui-*` artifacts are optional desktop builds; they are dynamically
linked, and Linux builds require the loader used by their toolchain.

### Usage

```bash
# Lookup an IP (plain text)
ipgaze-cli 8.8.8.8

# Lookup a specific IP
ipgaze-cli 8.8.8.8

# Full JSON output
ipgaze-cli --format json

# One field only
ipgaze-cli --field country

# Check whether the server can reach a TCP port at your IP address
ipgaze-cli port-check 443

# Point at a specific server
ipgaze-cli --server https://YOUR_SERVER

# Shell completions
ipgaze-cli --shell completions bash

# Check for / install CLI updates
ipgaze-cli --update check
ipgaze-cli --update yes
```

Running `ipgaze-cli` with no command launches the GUI when the GUI build and a local display are available, or the TUI in an interactive terminal. A forced TUI mode requires a usable terminal and reports an error for `TERM=dumb`. In a non-interactive session without a command, it prints usage and exits with code 2; configure `server.primary` in `cli.yml` or provide a command. Commands continue to work in headless sessions.
The TUI and GUI show the actual client binary name, version, and resolved server URL in their interface title; one-shot CLI commands print only their result.

### Configuration

The CLI reads/writes `cli.yml` (created automatically on first run, `0600` permissions):

| OS | Path |
|----|------|
| Linux/macOS | `~/.config/apimgr/ipgaze/cli.yml` |
| Windows | `%APPDATA%\apimgr\ipgaze\cli.yml` |

The CLI checks server candidates with `/api/autodiscover` and accepts only an `ok: true` response whose `name` is `ipgaze`. Candidates are tried in this order: `--server`, `IPGAZE_SERVER_PRIMARY`, `DOMAIN` (with `PORT` when set), `server.primary` in `cli.yml`, then the compiled-in `OfficialSite`. A bare `DOMAIN` uses HTTPS, except `PORT=80` uses HTTP. A failed explicit flag or environment variable is an error; failed config and default candidates are skipped. If none pass, an interactive CLI opens setup and noninteractive use prints configuration instructions. A `--server` flag is saved only when `server.primary` is empty or invalid.

The token resolves through `--token`, `--token-file`, `IPGAZE_TOKEN`, and `cli.yml`.

The CLI uses ipgaze's public lookup API without a token. Port reachability
checks use `GET /api/v1/port/{port}`. A token is needed for MCP access or
protected server operations: owner or linked tokens identify the caller, while
the operator token authorizes operator-only operations.
On `/server/preferences/tokens`, an operator can restore `server.token` into
the HttpOnly owner cookie and manage scoped linked tokens for the system owner.
The operator primary remains masked and cannot be revealed, rotated, or revoked
from that page.

## Configuration

ipgaze creates `server.yml` as the base configuration on first run. Optional, byte-wise ordered `server.d/*.yml` and `server.d/*.yaml` files override it; `secrets.yml` holds credentials. Any setting may live in `server.yml` or a drop-in, and the server does not split settings between files. Older configuration names are not migrated; reconfigure settings using the current keys and `server.d/` layout. The database stores operational state, issued API token records, and the audit log.

### Location

| User Type | Path |
|-----------|------|
| Root | `/etc/apimgr/ipgaze/server.yml` |
| Regular user | `~/.config/apimgr/ipgaze/server.yml` |
| Docker container | `/config/ipgaze/server.yml` |

`secrets.yml` stores credentials. Optional files in `server.d/` can override
branding and other settings from `server.yml`.

Override the config directory at any startup with `--config` or `CONFIG_DIR`;
the flag takes precedence over the environment variable.

### Example

```yaml
server:
  port: "64123"
  fqdn: "ip.example.com"
  address: "[::]"
  mode: production

geoip:
  deny_countries: []
  allow_countries: []
  unknown_behavior: allow
  tor_behavior: allow

log:
  level: warn

cache:
  type: memory
  ttl: 1h

ssl:
  enabled: false
  cert: ""
  key: ""
  min_version: TLS1.2

web:
  cors: "*"
```

### Listener precedence

The `--port` and `--address` flags take precedence over `PORT` and `LISTEN`,
which take precedence over the matching `server.yml` keys and built-in defaults.
Directory flags likewise take precedence over their environment variables and
configuration keys. First-run database, cache, SMTP, application-name, and
I2P environment variables seed configuration once; credentials are stored in
`secrets.yml`.

### Key settings

| Section | Purpose |
|---------|---------|
| `server.*` | Process identity, listener, mode, and operator token |
| `db.*` | Database driver, URL, remote mirror, and pool |
| `geoip.*`, `data.*` | Lookup policy and datasets |
| `limit.*`, `cache.*` | Request limits, timeouts, and cache |
| `log.*`, `metrics.*` | Logging, Loki, and Prometheus metrics |
| `ssl.*`, `web.*`, `proxy.*` | TLS, browser security, CORS, and proxy trust |
| `tor.*`, `i2p.*` | Optional overlay services and publication |

See [docs/configuration.md](docs/configuration.md) for the full schema and
precedence details.

## API

### Health Check

`GET /server/healthz` returns the public server status. Browsers receive the
health page by default. Recognized non-interactive HTTP tools such as curl and wget
receive readable text unless a supported `Accept` type selects another format;
an empty `User-Agent` uses the default browser format. `Accept: application/json`
returns bare JSON on either frontend route. The versioned
API route is `GET /api/v1/server/healthz`; it returns JSON by default and text
for `.txt`, `Accept: text/plain`, or a recognized non-interactive client when no
supported explicit `Accept` type selects JSON or text. Media types are matched
exactly, case-insensitively; parameters such as `charset` are ignored, while
`q=0`, `*/*`, and unsupported types count as absent. The root `/healthz` alias
is disabled by default and can be enabled in `server.yml`.
During maintenance, the JSON API retains operator guidance while human-readable
text and HTML show a translated summary, reason, and recovery state without
internal paths. Frontend text labels cache and remote-database fallback as
translated enabled/disabled values; API text keeps the raw dot-notation fields.

The public security contact file is served at `/.well-known/security.txt`; its
absolute links use the resolved request host and trusted proxy protocol.

The versioned API also provides `GET /api/v1/server/contact` for the public
report-form definition and `GET /api/v1/server/auth/check` to validate an
operator or owner Bearer token. Reports use a review-and-confirm submission
flow and enforce the limits returned by the form definition. See
[docs/api.md](docs/api.md) for the complete route list and validation details.

Health checks also include per-database GeoIP and per-list blocklist status
when those features are enabled, plus one aggregate public-IP lookup dependency
check. Results report only `ok`, `degraded`, or `error`; dataset checks refresh
on the scheduler. Blocklists become `degraded`
after 72 hours without a successful update while their last good entries stay
active.

### Quick Examples

Replace `YOUR_SERVER` in these commands with the origin of your deployment.

#### Get Your IP

```bash
# Plain text
curl -q -LSsf https://YOUR_SERVER/
# Output: 203.0.113.42

# JSON
curl -q -LSsf https://YOUR_SERVER/json
```

```json
{
  "ip": "203.0.113.42",
  "ip_decimal": 3405803306,
  "country": "United States",
  "country_iso": "US",
  "city": "Mountain View",
  "latitude": 37.386,
  "longitude": -122.0838,
  "timezone": "America/Los_Angeles",
  "asn": "AS15169",
  "asn_org": "Google LLC"
}
```

#### Lookup Specific IP

The homepage shows your current IP prominently and places the “Check another
IP” form in the format widget. It accepts an IPv4 or IPv6 address and submits
it with a plain GET request, so it works without JavaScript.

```bash
# IPv4
curl -q -LSsf https://YOUR_SERVER/8.8.8.8

# IPv6
curl -q -LSsf https://YOUR_SERVER/2001:4860:4860::8888

# echoip-compatible JSON and field lookups for a specific address
curl -q -LSsf https://YOUR_SERVER/8.8.8.8/json
curl -q -LSsf https://YOUR_SERVER/8.8.8.8/country
```

#### Get Specific Fields

```bash
# Your IP address
curl -q -LSsf https://YOUR_SERVER/ip
# Your country
curl -q -LSsf https://YOUR_SERVER/country
# Your city
curl -q -LSsf https://YOUR_SERVER/city
# Your ASN
curl -q -LSsf https://YOUR_SERVER/asn
```

### API v1 Endpoints

```bash
# Your IP info (JSON)
curl -q -LSsf https://YOUR_SERVER/api/v1

# Lookup specific IP
curl -q -LSsf https://YOUR_SERVER/api/v1/ip/8.8.8.8

# Get specific fields
curl -q -LSsf https://YOUR_SERVER/api/v1/country
curl -q -LSsf https://YOUR_SERVER/api/v1/city
curl -q -LSsf https://YOUR_SERVER/api/v1/asn
```

### IPv6 Support

```bash
# Force IPv4
curl -q -LSsf -4 https://YOUR_SERVER/

# Force IPv6
curl -q -LSsf -6 https://YOUR_SERVER/

# Lookup IPv6 address
curl -q -LSsf https://YOUR_SERVER/2001:4860:4860::8888
```

### Rate Limiting

Rate limiting is enabled by default and bucketed by request class — 120 reads
and 10 writes per 60-second window per client IP. Tune it under
`limit` in `server.yml`.
IPv4 and IPv6 addresses use separate exact-address buckets; IPv6 prefixes are
never grouped automatically. Proxy addresses are used only when the immediate
peer is trusted, and equivalent IPv4-mapped IPv6 forms share the IPv4 bucket.

On the public instance, please keep automated use to
**1 request per minute**.

## Other

- [Security policy](.github/SECURITY.md)
- Report product issues at the [GitHub issue tracker](https://github.com/apimgr/ipgaze/issues).

## Development

Translation contributions are documented in [docs/translating.md](docs/translating.md).

### Requirements

- **Go**: not required locally; the Makefile uses `casjaysdev/go:latest`
- **Make**: GNU Make
- **Docker**: Required for Go builds, tests, and binary execution
- **Git**: For version control

### Build System & Testing

#### Makefile Targets

```bash
# Build for all platforms
make build
# Outputs to: $PROJECT_TMP_DIR/go/bin/

# Run tests
make test

# Manually check 500,000 keep-alive connections (3-minute hold, then 2-minute 10% soak)
./tests/performance.sh capacity

# Opt in to the 24-hour soak only when explicitly requested
./tests/performance.sh soak

# Build Docker images
make docker

# List supported Makefile targets (also the default goal)
make help

# Build release artifacts
make release
# Outputs to: $PROJECT_TMP_DIR/go/release/

# Cleanup
# Remove $PROJECT_TMP_DIR/go/bin/ and $PROJECT_TMP_DIR/go/release/
make clean
```

#### Platform Support

Builds for 8 platforms:
- Linux: amd64, arm64
- macOS: amd64, arm64
- Windows: amd64, arm64
- FreeBSD: amd64, arm64

#### Versioning

Version managed in `release.txt`:
```bash
cat release.txt
# Empty in this checkout; local builds use the short commit ID.

# Build server and CLI debug binaries for all supported platforms
make build
```

### Development Mode

#### Local Development

```bash
# Clone repository
git clone https://github.com/apimgr/ipgaze.git
cd ipgaze

# Build server and CLI debug binaries for development
make build
```

#### Development Flags

```bash
# Run the development image on the Docker bridge
docker run --rm -p 172.17.0.1:64580:80 \
  ghcr.io/apimgr/ipgaze:devel

# With custom directories
docker run --rm -p 172.17.0.1:64580:80 \
  -v ipgaze-config:/config -v ipgaze-data:/data \
  ghcr.io/apimgr/ipgaze:devel
```

#### Debug Features

```bash
# Enable debug mode (unlocks /debug/*, /debug/pprof/*, /debug/vars)
docker run --rm -p 172.17.0.1:64580:80 -e MODE=debug -e DEBUG=true \
  ghcr.io/apimgr/ipgaze:devel

# Access profiler
curl -q -LSsf http://localhost:64580/debug/pprof/
docker run --rm --network host casjaysdev/go:latest \
  go tool pprof -http=:8081 http://127.0.0.1:64580/debug/pprof/heap
```

### CI/CD

#### GitHub Actions

- **Triggers**: Push and pull request to main, weekly schedule, manual
- **Workflows**:
  - `ci.yml` - Lint, tests, builds, coverage, vulnerability and full-history secret scans, image scan, and action SHA policy; main push and pull request, weekly, or manual
  - `licenses.yml` - Dependency license check; main push and pull request, or manual
  - `devel.yml` - Eight-platform devel builds and rolling release; daily, main push, or manual
  - `beta.yml` - Beta builds; immutable timestamped beta tag push or manual run for an existing beta tag
  - `release.yml` - Eight-platform tagged release; version tag or manual
  - `docker.yml` - Multi-architecture Docker images (amd64, arm64); main pushes, version and beta tags, daily, or manual

#### Other CI Providers

GitLab CI, Gitea Actions, Forgejo Actions, and Jenkins provide equivalent
build, test, security, and release workflows. GitLab and Jenkins agents need
Docker Engine access and Python 3 for secret-scan policy evaluation. GitLab
shell runners also need `curl`, Docker Buildx, and ARM64 binfmt support for
multi-architecture release images. Set a masked `GITLAB_TOKEN` CI variable to
a project access token with API scope and Maintainer access so scheduled devel
pipelines can replace the rolling `devel` release and tag. Go builds run in
`casjaysdev/go:latest` containers.

#### Jenkins Pipeline

- **Server**: jenkins.casjay.cc
- **Agents**: amd64, arm64
- **Stages**: Build → Lint → Security → Test → License Check → Docker → Push → Release
- **Artifacts**: Binaries, Docker images, GitHub releases

### Testing

```bash
# Run the full lint, vulnerability, unit-test, coverage, and binary-check gate
make test

# Run Incus systemd and OpenRC integration tests (or pass systemd/openrc)
./tests/incus.sh

# Run only the basic Docker binary tests (also included in make test)
./tests/docker.sh

# Run the three-tier browser suite (SSR, no-JS, and full-JS)
./tests/e2e.sh
```

## Disclaimer

This software is provided "as is" without warranty of any kind. Use at your own risk.

- **No Warranty**: The authors are not responsible for any damages, data loss, or issues arising from use of this software
- **Not Professional Advice**: This software does not constitute legal, financial, medical, or other professional advice
- **Third-Party Services**: If this software connects to external APIs or services, their terms of service apply separately
- **Security**: While we strive to follow security best practices, no software is guaranteed to be free of vulnerabilities
- **Production Use**: Evaluate thoroughly before deploying in production environments

By using this software, you acknowledge that you have read and understood this disclaimer.

## License

Source: MIT. Binaries: GPL-3.0-or-later. See [LICENSE.md](LICENSE.md)

### Credits

- **echoip-compatible API**: implements the same route and response format as echoip for zero-change migrations
- **GeoIP Data**: [sapics/ip-location-db](https://github.com/sapics/ip-location-db), with ASN and Country data under PDDL and City data from DB-IP
- **Maintained by**: [apimgr](https://github.com/apimgr)

### Attribution

GeoIP databases are distributed by [sapics/ip-location-db](https://github.com/sapics/ip-location-db). ASN and Country data are PDDL data. City data is provided by DB-IP under CC BY 4.0; required attribution is shown on `/server/about` and in [LICENSE.md](LICENSE.md).
