# IPGaze

IPGaze is a public IPv4 and IPv6 lookup service with GeoIP and autonomous
system number (ASN) details, plain text and JSON responses, and a companion
command line client.

## Quick Start

Run the production image with persistent configuration and data volumes. The
Compose setup selects a free host port in the 64xxx range and binds it to the
Docker bridge address:

```bash
DEPLOY_DIR="$HOME/ipgaze-deployment"
mkdir -p "$DEPLOY_DIR"
curl -q -LSsf -o "$DEPLOY_DIR/docker-compose.yml" \
  https://raw.githubusercontent.com/apimgr/ipgaze/main/docker/docker-compose.yml
cd "$DEPLOY_DIR"
docker compose up -d
docker compose port ipgaze 80
```

The service listens on container port `80`. See [Installation](installation.md)
for reverse proxy, binary, and service setup.

## Features

- IPv4 and IPv6 address detection and lookup
- GeoIP country, region, city, postal code, timezone, coordinates, and EU membership
- ASN and organization lookup
- VPN, proxy, and Tor exit-node detection
- Reverse DNS and caller port reachability checks
- Plain text, JSON, and server-rendered HTML responses
- echoip-compatible endpoints plus a versioned REST API, OpenAPI, and GraphQL
- Guest theme and language preferences
- Always-on GeoIP; optional cache, metrics, Tor, and I2P services; MCP is always available
- Scheduled GeoIP, threat-list, CVE, optional Trivy database, certificate, log, and backup maintenance
- Server rendered pages and a companion `ipgaze-cli` client

Optional services and their defaults are documented in
[Configuration](configuration.md) and [Integrations](integrations.md).

Visitors can change theme, language, lookup example, cookie consent, and the
data-sale opt-out from `/server/preferences`. The separate
`/server/preferences/sync` page exports or imports a portable preference
link/code. Reset clears site cookies and browser storage while preserving
security credentials.

Manage owner tokens at Preferences → Tokens (`/server/preferences/tokens`); token actions require
the primary owner credential. The MCP setup guide (`/server/help/mcp`)
explains how to create a linked token for each client and connect it to the
Streamable HTTP endpoint.

## Documentation

- [Installation](installation.md) — Docker, binaries, and service management
- [Configuration](configuration.md) — `server.yml` and environment variables
- [API Reference](api.md) — routes, formats, and response behavior
- [CLI Reference](cli.md) — server and client commands
- [Server Administration](admin.md) — file based operator workflows
- [Security](security.md) — public endpoints and reporting
- [Integrations](integrations.md) — discovery and protocol interfaces
- [Development](development.md) — build, test, and contribution workflow
- [Translating](translating.md) — locale contribution and review guide

## Links

- [Official site](https://ifcfg.us)
- [Repository](https://github.com/apimgr/ipgaze)
- [Releases](https://github.com/apimgr/ipgaze/releases)
- Swagger UI (`/server/docs/swagger`)
- GraphQL UI (`/server/docs/graphql`)

## License

IPGaze is licensed under the MIT License. See the
[repository license](https://github.com/apimgr/ipgaze/blob/main/LICENSE.md).
