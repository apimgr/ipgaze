# IPGaze

IPGaze is a public IPv4 and IPv6 lookup service with GeoIP and autonomous
system number (ASN) details, plain text and JSON responses, and a companion
command line client.

## Quick Start

Run the production image with persistent configuration and data volumes:

```bash
docker run -d \
  --name ipgaze \
  -p 172.17.0.1:64580:80 \
  -v ipgaze-config:/config \
  -v ipgaze-data:/data \
  ghcr.io/apimgr/ipgaze:latest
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

Manage owner tokens at [Preferences → Tokens](https://ifcfg.us/server/preferences/tokens); token actions require
the primary owner credential. The [MCP setup guide](https://ifcfg.us/server/help/mcp)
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
- [Swagger UI](https://ifcfg.us/server/docs/swagger)
- [GraphQL UI](https://ifcfg.us/server/docs/graphql)
- [ReadTheDocs](https://apimgr-ipgaze.readthedocs.io)

## License

IPGaze is licensed under the MIT License. See the
[repository license](https://github.com/apimgr/ipgaze/blob/main/LICENSE.md).
