# Project Audit

Started: 2026-12-23

## Pass 1: Security
- [x] `src/server/maintenance_recovery.go`: maintenance alert routing used the security alert event switch instead of the dedicated maintenance rules — FIXED

## Pass 2: Code Quality
- [x] `LICENSE.md`: direct dependencies used by tests lacked third-party license entries — FIXED

## Pass 3: Logic
- [x] `src/server/middleware_maintenance.go`: staged update replacement could fail to restart the new binary while reporting success — FIXED
- [x] `src/server/maintenance_recovery.go`: recovery email ignored `maintenance.notify.on_exit` — FIXED
- [x] `src/server/middleware_maintenance.go`: maintenance exit did not write `server.maintenance_exited` audit event — FIXED

## Pass 4: Documentation
- [x] `README.md`: missing repository documentation badge while no docs host answers — FIXED
- [x] `src/server/map_tiles.go`: map proxy failures returned hardcoded English — FIXED with locale coverage

## Pass 5: Spec Compliance
- [x] `src/server/template/email/`: required maintenance entry and self-healing exhaustion templates were absent — FIXED
- [x] `src/client`: documented `output.pager`, response caching, TTL and size-cap settings had no runtime behavior — FIXED with pager routing, private API response cache, and configuration wiring
- [x] `src/client/tui`: server URLs were wrapped without the required middle truncation — FIXED using the Part 32 helper

## Pass 6: Code Flow Trace
- [x] HTTP route snapshot maps versioned API routes to live handlers; path IP and UUID parameters are validated before dispatch
- [x] Middleware chain checked for request normalization, security, abuse/rate limits, GeoIP, logging, language and route authorization order
- [x] Environment reads inventoried; public configuration variables appear in the configuration guide, and service/terminal detection inputs are operational-only as defined by AI.md
- [x] `Notifier` methods have implementations and both `Send` and `Name` are consumed; cache and health interfaces have concrete consumers
- [x] `src/server/handler/pages.go`: malformed JSON preference fields were silently dropped and absent from the response `ignored` list — FIXED with per-field type handling
- [x] `src/client/tui/layout.go`: truncation helpers were exported despite having no cross-package callers; renamed to the lower-case helper names shown in PART 32 and updated callers/tests

### Go visibility inventory

The declaration/cross-package reference inventory was run over production Go sources. A zero external-reference count below means every exported declaration in that package had an in-repository production reference outside its package. Nonzero counts are candidates, not findings: each needs individual review for exported fields/types, interface method contracts, reflection, build-tagged callers, explicit AI.md API requirements, and package API intent before changing visibility.

- [x] `src/common/boolutil`, `src/common/domainutil`, `src/common/format`, `src/common/httputil`, `src/common/privacysignal`, `src/common/schedule`, `src/common/updatechannel`, `src/iputil`, `src/security/cryptoutil`, `src/sourcehealth`, `src/server/banner`, `src/server/template/email`, `src/trivy`, `src/useragent`: all exported declarations have in-repository production references outside their package.
- [x] `src/blocklist`: reviewed all 6 no-reference candidates. `SourceSummary` remains exported as the element type of the exported summary; `BlocklistManager`, `LoadDirWithTypes`, `SkippedCount`, `ContainsDomain`, and `HasData` are package-local now. Updated the cross-package test to use `LoadDirWithConfig`.
- [x] `src/cache`: `Cache` and `SlidingWindowCounter` are consumed by backends and server limiters; `Reloadable`/`NewReloadable`, `NewLogging`, `NewCache`, `Key`, and `ErrNotFound` are cross-package API. `ApplyEnvOverrides` is an integration hook called by config/server startup.
- [x] `src/client`: `BoolFlag` implements the standard `flag.Value` contract (including `IsBoolFlag`); retain the interface method.
- [x] `src/client/api`: response/error types and `ParseAPIResponse` are retained for typed API use; `GetMyIP` was test-only and is package-local now. `NewAPIClient` accepts the Part 32 two-argument form with the project User-Agent default while preserving optional language/user-agent inputs used by current callers.
- [x] `src/client/cli`: `PrintSuccess`/`PrintError` are retained per the Part 32 output contract; unused warning/info helpers are package-local.
- [x] `src/client/paths`: `ResolveYamlExtension` had only package-local callers and is package-local now.
- [x] `src/client/setup`: all remaining no-reference exports are part of the exported CLI config shape or the Part 32 setup wizard contract; unused accessors/config loader/error helpers were made private, the unused `DefaultCLIConfig` constructor was removed, and `ConfiguredTUIUnicode` exposes the supported Unicode preference to the TUI.
- [x] `src/client/tui`: package consumers and Part 32 were checked; retained the explicitly required layout/style APIs and runner API; implemented missing `CurrentTUIStyles`, `GetSpacingForMode`, `TUISymbols`, `TUISymbolsASCII`, and `GetTUISymbols`; wired symbol selection into status rendering and spinner frames; narrowed package-local render/model/style helpers and `InfoRow`. Added focused tests for palette selection, spacing tiers, Unicode gating, and locale encoding.
- [x] `src/client/updater`: `AuditLogger` is in exported updater signatures; `PlatformKey` and `BinaryFilename` were package-local helpers and are private now.
- [x] `src/common/banner`: the resize watcher is now started with the server lifetime context; the cache is private and the shared renderer consumes the cached dimensions with a fresh-size fallback.
- [x] `src/common/display`: no-reference methods/types are explicit Part 7/32 display contract symbols; `DisplayEnv.SupportsUnicode` now enforces TUI preference, TTY, dumb-terminal, and platform UTF-8 checks required by Part 32.
- [x] `src/common/i18n`: no-reference exports are public APIs exercised by external-package tests or required by the Part 30 locale/middleware contract; `LocaleDirection` has cross-package consumers.
- [x] `src/common/terminal`: no-reference methods are explicit Part 7/32 size/theme contract symbols.
- [x] `src/common/theme`: `IsSystemDarkTheme` is explicit in the theme contract; unused `ReadableTextOn` was made package-local and its inaccurate GraphQL reuse claim was removed.
- [x] `src/common/urlutil`: all candidate exports are explicit Part 32 URL-encoding requirements; `BuildAPIURL` and `BuildQueryString` now follow the required signatures/return shape.
- [x] `src/common/version`: `IsRelease` had no cross-package caller and was renamed `isRelease`; package tests retain coverage.
- [x] `src/config`: reviewed exported declarations as the public configuration schema, YAML-facing nested types/fields, and startup/hot-reload helpers used by consumers. The exported fields are serialization contract, not dead package API; no visibility narrowing is indicated by reference counts alone.
- [x] `src/cve`: removed the unused `CVERecord` type and conversion helper.
- [x] `src/db`: store, reader, row, migration/adoption, state, and anomaly symbols are used by server/config/security/updater consumers or are typed callback contracts; exported data fields form persistence/API structs.
- [x] `src/email`: SMTP config/message/template and manager APIs are consumed by config/server, with exported fields used by template and transport serialization.
- [x] `src/geoip`: manager and status/data types are wired through server and health handlers; no-reference exported fields are response/config shape.
- [x] `src/graphql`: schema and handler config are consumed by startup/HTTP routing; schema exports are the package's documented integration surface.
- [x] `src/i2p`: manager/config/info and provider/error symbols are consumed by server and health paths; exported fields are config/status contracts.
- [x] `src/iputil/geo`: reader/data types are consumed by GeoIP and lookup services; country helper functions are used by policy paths.
- [x] `src/log`: manager/config/event/actor types and constants are consumed across startup, server, and notification paths; exported structs are sink and audit event contracts.
- [x] `src/mode`: `AppMode` and parse functions are consumed by run/config startup.
- [x] `src/netutil`: URL/trust/client-IP/public-IP/listener APIs are consumed across server, client, and runtime paths; request-facing helpers are intentional package APIs.
- [x] `src/notify`: notifier interface is implemented by channel adapters and consumed by dispatch; dispatch/config/event/message types are cross-package contracts.
- [x] `src/paths`: path safety and directory APIs are consumed by config, runtime, client, updater, and tests; exported types/functions are integration surface.
- [x] `src/pgp`: keypair, persistence, rotation, encryption and publication APIs are consumed by server/security startup and endpoints; exported record fields are DB/API shapes.
- [x] `src/run`: exported command/config/run helpers are used by binaries and the service manager; `Config`/error types are caller contracts.
- [x] `src/scheduler`: scheduler/task/config APIs are consumed by runtime and health; exported task/status fields are state contracts.
- [x] `src/security`: secret, password, security-ID and report APIs are used by handlers, config and DB migrations; exported structs are persisted/report contracts.
- [x] `src/server`: classified exported server methods by `api_routes.go` registration and call sites: endpoint handlers are live route targets; public setters, lifecycle/auth/IP APIs have runtime or external package consumers; remaining model/route fields are registry and serialization contracts.
- [x] `src/server/handler`: classified exported handler methods through `api_routes.go` and `RegisteredAPIRoutes`; handler interfaces are concrete dependency-injection contracts, and model/response types are JSON/template schemas. No remaining method is an unreferenced orphan.
- [x] `src/server/metrics`: collector/update APIs are wired by server startup; metric data types are consumed by handlers; Prometheus registrations are externally scraped contracts.
- [x] `src/server/model`: exported structs are JSON response/template payload schemas; their fields are consumed by handlers and marshaling even when static field-name reference counts are zero.
- [x] `src/server/service`: interfaces are implemented by server adapters and consumed by lookup handlers; service struct/constructor are used by server startup.
- [x] `src/signal`: `SignalHandler` is wired by runtime startup; stop request function is consumed by service/update shutdown paths.
- [x] `src/ssl`: manager/config/challenge APIs are consumed by server startup and config reload; public fields are configuration contracts.
- [x] `src/svcmgr`: service detection and lifecycle APIs are used by run/update paths; platform duplicate declarations are build-tag-specific implementations.
- [x] `src/swagger`: route/spec/schema APIs are consumed by routing, MCP, docs and tests; exported JSON model fields are serialization contracts.
- [x] `src/tor`: manager/config/control/status and vanity APIs are consumed by server, health and operator endpoints; exported structs are cross-package contracts.
- [x] `src/updater`: staged-update/recovery APIs are consumed by runtime/service paths; release, rollback and installed-update fields are data contracts.

### Input-to-output trace

- [x] Route path parameters: IP and UUID constraints are applied before route handler dispatch.
- [x] Preferences JSON update: field type, preference enum, consent gate, cookie output, and response `applied`/`ignored` flow checked; malformed typed values are now reported.
- [x] `src/server/handler/{pages,owner_tokens,health,metrics,cache}.go` input/output trace: page query/form/JSON values are allowlisted, bounded by the shared body cap or endpoint-specific limits, authenticated where they mutate token/report state, and flow to escaped server-rendered pages or canonical API responses; redirect destinations are same-site relative only. Health has no body/query state inputs and negotiates from Accept/UA/path. Metrics uses Authorization only with constant-time comparison and logs a short token fingerprint through the audit callback. Cache resize parses the bounded body as an integer before state change; stats is read-only JSON.
- [x] `src/server/{http,mcp,tor_control,middleware_blocklist,middleware_form_submission}.go` request trace: global `BodyLimitMiddleware` wraps all router requests, endpoint handlers add smaller limits where needed, MCP restores body bytes after header/scope parsing, Tor JSON rejects unknown/trailing input and requires confirmation for mutations, blocklist inspection restores the body before downstream handlers, and form dedupe stores/replays the downstream response. Browser report bodies are bounded; malformed reports intentionally return 204 per PART 11, and only sanitized fields/aggregates are logged. Auth and route scope checks precede MCP dispatch.
- [x] `src/client/{main,server_resolution,setup,api,updater,tui_runner}.go` input/output trace: CLI flags override documented env/config chains; server URLs and tokens are validated before network use, token files check permissions, interactive answers flow through the setup validators, API path segments are escaped and responses are capped at 1 MiB, and updater downloads use project temp, verify SHA-256 before atomic replacement, then re-exec. Debug output contains config/server/positional args and no token flag value. Environment references are documented in README/configuration/CLI docs.
- [x] Confirm remaining exported declaration candidates against actual callers, interface and serialized-data contracts, platform build-tag implementations, and Part 32 APIs; no other visibility change indicated.

## Current Audit Findings (2026-12-27)

### Pass 2: Code Quality
- [ ] `src/db/security_report_adoption.go`: legacy adoption used `SELECT *`, contrary to the explicit-column rule; replaced with an allowlisted projection and driver-specific column inspection. Awaiting primary-session validation and commit.
- [ ] `src/server/ratelimit.go`: database cleanup errors were silently discarded; now logged. Awaiting primary-session validation and commit.

### Pass 4: Documentation
- [ ] `LICENSE.md`: required source/binary/attribution section structure and GPL-3.0-or-later binary text were absent; added the three sections, the release-tag/source-archive links, and the verbatim SPDX GPL-3.0 text. Awaiting primary-session validation and commit.
- [ ] `LICENSE.md`: vendored GraphiQL, React and ReactDOM were missing from the third-party attribution inventory; added their pinned versions, licenses and copyright holders. Awaiting primary-session validation and commit.
- [ ] `src/server/static/vendor/VENDOR.md`: required vendor manifest was absent; added rows with the library, version, license and loading page. Awaiting primary-session validation and commit.

### Pass 5: Spec Compliance
- [ ] `IDEA.md`: GeoIP provider data was called trusted despite Part 19 requiring source-specific validation; clarified the trust boundary. Awaiting primary-session validation and commit.
- [ ] `src/server/handler/health.go`: empty health version defaulted to `dev`, while Part 13 requires `devel` when no release or commit identity is available; updated the fallback and its regression test. Awaiting primary-session validation and commit.
- [ ] `src/server/static/js/docs-graphql.js` and GraphQL template/locales: generated fallback aria-label was hardcoded English, contrary to Part 30 translation requirements; wired the localized label through the page and all shipped locales. Awaiting primary-session validation and commit.
