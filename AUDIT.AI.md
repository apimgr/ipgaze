# AI.md Compliance Audit

Scope: confirmed implementation gaps found while comparing the current tree
with AI.md PARTS 6–17, 22, 27, and 30. AI.md remains authoritative and read-only.

## Resolved in this pass

- PART 6: mode-specific logging levels were missing. Effective levels now follow
  runtime mode, with an explicit configured level taking precedence.
- PART 6: debug body logging exposed raw request and response content. Logging
  now redacts sensitive values and omits unsupported body types.
- PART 12: `max_body_size` accepted unitless numbers. Validation now requires a
  byte-size unit.
- PART 17: maintenance security alerts ignored the event setting and selected
  the wrong operator-email language. Both now follow the configured defaults.
- PART 17: SMTP that failed detection was not retried on config reload. Reload
  now probes configured SMTP and repeats auto-detection when no host is set.
- PART 10: replica synchronization performed remote and local reads while a
  cache write transaction was open, and used direct SQL writes. Sync now gathers
  reads before writes and routes cache mutations through `Store.Write` in
  batches of at most 500 rows.
- PART 10: replica watermark read errors were ignored. They now abort sync with
  table context.
- PART 10: SQLite restore seeding used one transaction for the entire import.
  It now closes each source query before writing batches of at most 500 rows
  through `Store.Write`, with a short yield between full batches.
- PART 11: default and custom Permissions-Policy output included disallowed
  features. The defaults and serializer now filter all six prohibited names.
- PART 12: `server.baseurl` and trusted proxy prefix headers did not affect
  route mounting or generated browser URLs. Routes now mount beneath the
  resolved prefix; templates, assets, JavaScript requests, canonical URLs, and
  redirects use that prefix. `robots.txt` allow/deny paths and its sitemap URL
  also use the mounted path. Config and CLI prefixes now follow the SafePath
  rules, normalize repeated slashes, and fall back safely when invalid.
- PART 9/13: cache initialization errors fell back to memory while health
  reported the memory backend as healthy. Health now reports the configured
  backend as unavailable and marks fallback active; startup logs no longer
  include raw connection errors.
- PART 16: the shared `<main>` omitted the required `site-main` class and its
  flex rule used an ID selector. The shell and CSS now use `.site-main`, and
  the structural checks assert the class.
- PART 16: the homepage lookup options used seven toggle buttons instead of a
  labeled native select. They now use a `<select>` as required for more than
  five mutually exclusive choices; JavaScript enhances the preview while the
  server-rendered command remains available without JavaScript.
- PART 16: the consented analytics `<noscript>` pixel was inside `<main>`.
  It now follows the dialogs and precedes the final script, with the document
  structure check allowing only that final tracking fallback in the position.
- PART 11: security acknowledgments now use an independent retention-safe
  `security_thanks` archive. Disclosure writes are transactional, and the page
  and API render the archived credit, date, and severity consistently.
- PART 16: Swagger and GraphQL operation content now appears inside its tool
  card, security subpages link to their hub, and MCP help documents the JSON-RPC
  404 response.
- PART 16: credential copy controls no longer place token values in HTML
  attributes; JavaScript reads the visible value only after Copy is activated.
- PART 16: theme and app preference cookies now use `HttpOnly`; the theme
  enhancement checks the server's consent redirect before changing the page.
  Banner dismissal now waits for the server response and never reads or writes
  its server-managed cookie in JavaScript.
- PART 12: canonical root logging and metrics keys now decode into the existing
  runtime settings, generate under canonical paths, migrate from the previous
  layout, and use the specified restart-only audit log settings.
- PART 12: Loki batch size, flush interval, queue capacity, and service label
  now use the fixed values in AI.md; they are not operator settings.
- PART 12: Loki and syslog debug forwarding now use their separate settings,
  while `log.include_debug` continues to enable debug forwarding to all sinks.
- PART 17: stale GeoIP datasets now emit one WARN per dataset per UTC day,
  including when a failed refresh has already marked the source degraded.
- PART 30: onion and I2P addresses now use accessible single-line scroll boxes
  on narrow layouts, with CSS regression coverage.
- PART 27: GitLab build outputs use explicit paths, GitLab cache paths follow
  the required workspace-local `.ci-tmp` layout, and generated CI output is
  cleaned after the job.
- PART 14: GraphQL GET requests were rewritten as POST without rejecting
  mutations. GET now rejects mutation operations with 405, and has regression
  coverage.
- PART 11: the `security_thanks` schema included an undocumented `handle`
  column. The schema and insert now match the canonical table definition.
- PART 30: optional locale time-format entries could panic when malformed.
  Embedded-locale validation now reports non-string values as errors.
- Pass 2: security maintenance ignored report lookup errors before status
  updates and notifications. Both lookups now log failures and stop the action.
- Pass 2: scheduler lock acquisition ignored `RowsAffected` and lock-release
  errors. Both errors are now logged and prevent task startup.
- PART 11: the homepage map CSP path rebuilt directives after scheme filtering
  and could restore `upgrade-insecure-requests` on plain HTTP. It now preserves
  the filtered directives and has a regression case for the map homepage.
- PART 11: security-report success responses always promised an email even
  when the researcher acknowledgment was skipped or failed, and omitted the
  tracking ID from the message. HTML and API messages now include the ID and
  mention email only after successful delivery; localized copy, regression
  coverage, and API/security docs were updated.
- PART 11: browser report handling omitted the direct deprecation, intervention,
  crash, and error routes, rejected modern reports on the CSP route, and did not
  accept JSON error reports. The route/media matrix now matches the spec, with
  regression cases and updated API documentation.
- PART 11: security pages rejected 40-character OpenPGP v4 fingerprints by
  requiring 64 characters. Security.txt and the JSON mirror now validate and
  emit the 40-character fingerprint in uppercase.
- PART 11: security.txt hardcoded `Preferred-Languages: en`. It now uses the
  configured available locales with the default first, omits the field when
  only one locale is available, and omits it on Tor and I2P requests; tests and
  security documentation cover the behavior.
- PART 11: API abuse detection lacked the token-scoped 10x endpoint-class
  counter and alert. It now uses the validated Bearer identity, preserves
  normal token-scoped throttling, and never creates an IP block for this signal;
  regression coverage checks a shared IP remains unblocked.
- PART 11: enabled compliance standards did not enforce their minimum audit-log
  retention. The strictest defined floor now applies to the audit writer and
  appears in the compliance report; regression coverage covers floors and
  preservation of longer time-based/forever retention.
- PART 11: the compliance report always checked `audit.anchor`, even when the
  configured audit filename used a different stem. Integrity verification now
  derives the anchor from the configured filename, with regression coverage.
- PART 9: the required warmed metadata keys for blocklist and GeoIP data were
  absent. Metadata-only summaries now use the specified keys and TTLs, refresh
  at startup and after successful dataset reloads, and have regression coverage.
- PART 9: API endpoints had no explicit cache policy. Request-dependent API
  responses now use `private, no-store`; the visitor-independent version
  endpoint uses `public, max-age=60`, with regression coverage.
- PART 10: schema index statements could run before additive columns from
  `schemaUpdates`, and the legacy token ID index was created during an earlier
  table migration. Schema setup now creates tables, applies additive columns,
  and only then creates indexes. A regression test checks SQLite `file:///`
  URLs and absolute paths resolve to the same database; administration docs
  describe the existing degraded-start and recovery path for failed migrations.
- PART 11: canonical JSON error paths lacked the optional `_debug` envelope
  field. The shared error writers now add only safe status/request-ID metadata
  when debug is enabled, with production-stripping and debug-mode tests; no
  internal error chain or stack trace is returned.
- PART 8: the server exposed an undocumented top-level `--i2p` flag despite
  the spec's closed flag set. Removed it from flag parsing, localized help,
  completions and configuration guidance; added a parser regression check.
- PART 8: first-run startup selected a random high port in application
  containers instead of the required port 80. Container defaults now use 80;
  host/system-container selection remains random, and configuration docs and
  regression coverage describe the distinction.
- PART 8: generic container markers overrode runit/s6 supervision evidence.
  Container classification and service-manager detection now preserve the
  specified runit/s6 precedence, with regression cases for both markers.
- PART 8: `--daemon` ran before immediate-exit commands and could fork inside
  containers or managed services; config daemonization could do the same.
  Daemonization now runs only for an actual manual server start, with regression
  coverage for manual, container and service contexts.
- PART 8: `--status` always used HTTP, so it could not query an HTTPS-only
  listener. It now selects HTTPS for a single TLS listener and uses a loopback
  TLS transport; an HTTPS health regression case covers the response path.
- Pass 2: the testable stale-PID helper silently discarded PID-read errors.
  It now returns wrapped errors, and its callers in regression coverage assert
  the result.

## Remaining work

- Finish the remaining PART 12 configuration categories and full key matrix
  comparison; tracked in `TODO.AI.md`.
- Finish the line-by-line PARTS 6–15 behavior comparison; tracked in
  `TODO.AI.md`.
- PART 10: PostgreSQL, MySQL/MariaDB, and MSSQL support is being implemented
  across config and secrets, connection/TLS setup, dialect SQL and schema,
  application queries, local mirror/recovery, and remote backup seeding.
  Confirmed portability gaps addressed so far include SQL Server identity
  seeding and filtered indexes, MySQL generated-column index equivalents,
  portable CAPTCHA expiry and single-use handling, bounded deletes, and
  mirror/cache backup paths. The complete app-SQL and driver integration pass
  is still open in `TODO.AI.md`; no validation has been run by this subagent.

## Verification

- Full project gate: `make test` passed in the maintained Go container,
  including vet, staticcheck, govulncheck, shell checks, coverage tests, and
  Docker smoke tests; coverage was 63.6% (minimum 60%).
- Multi-platform build: `make build DOCKER_TIMEOUT=1800` passed for local,
  Linux, macOS, Windows, and FreeBSD server and CLI targets.
- Focused follow-up: `go test -p 1 ./src/config ./src/netutil ./src/server/...`
  passed after the final config-validator edit.
- Final focused follow-up: `go test -p 1 ./src/run ./src/netutil ./src/server/...`
  passed after cache fallback reporting and `robots.txt` prefix handling.
- Latest focused follow-up: `go test -p 1 ./src/config ./src/run ./src/netutil ./src/server/...`
  passed after base URL normalization was added.
- Latest frontend follow-up: `go test -p 1 ./src/server/... -count=1` passed
  after the shell, homepage lookup control, and tracking fallback corrections.
- `golangci-lint run` passed with 0 issues.
- `git diff --check` passed.
- Verification results for the current combined changes are recorded after
  the final primary-session validation passes.
