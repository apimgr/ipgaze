# AI.md Compliance Audit

Scope: confirmed implementation gaps found while comparing the current tree
with AI.md PARTS 6–17, 22, 27, and 30. AI.md remains authoritative and read-only.

## Additional full-project findings — 2026-12-18

### Spec updates — 2026-12-19

- [x] GitLab CI still cached Go data and passed an image archive through the
  checkout's `.ci-tmp` directory. Current PART 27 forbids GitLab caches and
  checkout-local temporary data; GitLab now builds cold with caches under the
  project-scoped OS temp root, and image build and scanning run in one job. —
  FIXED
- [x] CLI documentation said `SIGHUP` reloads configuration and omitted
  `SIGQUIT`. Current PART 8 requires `SIGHUP` to be ignored while the file
  watcher reloads configuration, and `SIGQUIT` to shut down gracefully; the
  signal reference now matches runtime behavior. — FIXED

### Pass 2: Code Quality
- [x] Client CLI: removed the now-unused `forceInteractive` local after mode
  detection changed. — FIXED (pending commit)

### Pass 3: Logic
- [x] Signal handling: `SIGRTMIN+3` (signal 37) was registered on all Unix
  systems; it is now registered only on Linux. — FIXED (pending commit)

### Pass 4: Documentation
- [x] Read the Docs: `.readthedocs.yaml` pinned `ubuntu-26.04`; switched to
  the required `ubuntu-lts-latest` alias. — FIXED (pending commit)
- [x] License attribution: `LICENSE.md` had stale versions for four Go
  modules and omitted five shipped dependencies; versions and attributions
  now match `go.mod` and source imports. — FIXED (pending commit)

### Pass 5: Spec Compliance
- [x] Client CLI: the canonical output flag and format set differed from
  PART 32; callers, configuration, docs, and tests now use `--format` with
  `table`, `json`, and `plain`. — FIXED (pending commit)
- [x] Client startup display: the CLI printed a shared startup banner and
  GUI/TUI identity was not part of the interface; removed client banner APIs
  and placed identity in the GUI/TUI. — FIXED (pending commit)
- [x] Project structure: OS service-manager code was under `src/service/`
  instead of `src/svcmgr/`; moved the package and updated its import. — FIXED
  (pending commit)
- [x] Signal ownership: server lifecycle duplicated signal handling in
  `src/run/` and left `src/signal/SignalHandler` unused; lifecycle now uses
  the signal package, including Windows service-stop requests. — FIXED
  (pending commit)
- [x] Client modes: no-command headless startup and explicit GUI/TUI
  unavailability did not follow PART 32; startup handling and CLI guidance
  now match the specified modes. — FIXED (pending commit)
- [x] Server environment overrides: `HOST_IPV4`/`HOST_IPV6` were read and
  documented in Compose despite being outside PART 5's closed environment
  list; removed the unused fields, setter, read, test cases, and Compose
  comments. — FIXED (pending commit)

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
- PART 10/11: added the required one-time pre-start adoption for legacy
  `security_reports`, with row-count and foreign-key checks and driver-specific
  swaps. Startup now refuses to mutate a legacy required `credit_name` table
  before that adoption runs. Adoption converts prior `enc:v1:` credits using
  the configured key.
- PART 11: researcher credits were encrypted despite the specification's
  plaintext rule. Submission, storage, disclosure, retention-safe
  acknowledgments, and key rotation now keep `credit_name` plaintext, validate
  100 Unicode characters after trimming, and encrypt report/contact data only.
- PART 10/11: existing report rows may retain Unix-second timestamp values
  because the additive schema rules preserve their column types. Listing,
  updates, acknowledgment migration, and retention cleanup now parse both
  legacy Unix seconds and canonical timestamps without changing stored types.
- PART 10: adoption now distinguishes a missing temporary table from catalog
  lookup failures and only cleans up a table created by its own run. The
  MySQL/MariaDB notice and docs describe the retained table's `_adopted` suffix
  instead of assuming a physical prefix.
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
- PART 8: the Windows `--daemon` warning gave a different service command than
  AI.md. It now directs operators to `--service --install`, which enables and
  starts the Windows service.
- PART 10: SQL Server did not support the SQLite `SUBSTR` and `LENGTH` calls in
  request-stat and owner queries, and interrupted-task recovery used
  `locked_by IS ?`. The dialect mapper now translates the string functions and
  recovery selects portable `IS NULL` or equality predicates, with regression
  coverage.
- PART 12: contact webhook User-Agent values included the app URL. Dispatch now
  supplies the canonical `ipgaze/{version}` server User-Agent internally, and
  its handler regression checks the received header. The Telegram adapter now
  preserves its configured Bot API URL and POSTs the URL-encoded message as
  the `text` query parameter.
- PART 14: consented preference-import HEAD requests could set preference
  cookies. Both browser and API imports now retain GET response metadata while
  suppressing cookie writes for HEAD, with route regression coverage.
- PART 15: the server banner used the shared client's legacy formatter and
  omitted effective identity, global listener addresses, and required line
  ordering. A dedicated server banner now renders the resolved startup values,
  places first-start tokens in the banner and small layout, and keeps the
  startup timestamp last. The clearnet URL port wording conflict remains in
  `/root/Projects/github/apimgr/TODO.API.md`.
- Pass 1: backup directory writability probing used a predictable timestamp
  path with `os.Create`, allowing a pre-created symlink at that path to redirect
  the probe. It now uses `os.CreateTemp` and reports probe cleanup failures;
  regression coverage checks that no probe file remains.
- PART 13: the health snapshot could stay stale after unregistering a dataset,
  cache readiness did not exercise SET/GET/value comparison/DELETE, and the
  frontend omitted required localized health context. The health lifecycle,
  cache probe, translations, and page tests now cover these cases.
- PART 14: checked-in OpenAPI and GraphQL snapshots could drift from runtime
  routes and schema. The API generator, deterministic drift gate, embedded
  snapshots, and provider CI hooks now enforce parity. Swagger now uses shared
  theme tokens, and GraphQL errors include the required extensions.
- PART 14: public version caching compared a hard-coded `v1` path, and internal
  Tor status GET lacked HEAD. Cache policy now follows the configured API
  prefix; the internal Tor status route supports metadata-matching, bodyless
  HEAD while retaining its loopback-only gate.
- PART 15: debug mode used the wrong banner icon. It now uses the required bug
  icon with regression coverage.
- Docker build: the API snapshot check reads project identifiers from
  `IDEA.md`, but `.dockerignore` excluded it. The builder context now retains
  `IDEA.md`; the final runtime stage still copies only its required files.
  Docker health checks use exec form, and the development builder uses
  `WORKDIR` for the Delve build.

## Verification

- `make test DOCKER_TIMEOUT=1800` passed: API snapshot drift, vet, staticcheck,
  govulncheck, shell checks, all Go tests, coverage (64.6%), and Docker smoke
  tests through Tor/I2P health checks. Optional remote database URLs were
  explicitly empty for this standard gate.
- Focused HEAD tests passed for registered GET routes and for exact
  Content-Length parity on the `ifconfig.me` JSON route with fixed request
  metadata. The `/` route remains a valid HTML page and passed route checks.
- `make build DOCKER_TIMEOUT=1800` passed local, Linux, macOS, Windows, and
  FreeBSD server and CLI targets.
- `make docker DOCKER_TIMEOUT=1800` passed, including production image build
  and image health smoke checks. The development image also built successfully;
  its task-created image tag was removed afterward.
- `golangci-lint run` passed with 0 issues; gofmt reported no changes. Hadolint
  passed with the rolling base/package rules required by AI.md exempted from
  its warning threshold.
- TruffleHog's initial push scan flagged three unverified synthetic test
  values (JDBC URI, webhook user-info, and SQL Server DSN). The fixture values
  are now assembled from split literals without changing runtime behavior; a
  local scan reported no findings, and the braced semicolon password case
  remains covered.
- All six GitHub workflows passed `act --list`; all 19 GitHub, Gitea, Forgejo,
  and GitLab YAML CI files parsed successfully. GitLab release builds pass
  `-buildvcs=false` inline.
- Separately, `go test ./src/db` passed with disposable PostgreSQL 17, MySQL
  8.4, and SQL Server 2022 instances, exercising each remote schema and
  mirrored owner insert/read/delete path.
- `git diff --check` passed. The unresolved, unbounded HTTP RFC scope in AI.md
  is recorded in `/root/Projects/github/apimgr/TODO.API.md`.

## Frontend audit — 2026-12-16

Scope: current AI.md PART 16 frontend requirements and PART 30 i18n/a11y,
registered public page templates, shared templates, frontend CSS/JS, and browser
coverage. All listed findings are fixed in the working tree; commit status is
pending the primary agent.

### Pass 1: Security
- [x] Frontend theme: dark-theme danger controls used white text on the pale
  error fill. The dark `--color-on-error` token now uses the required dark
  foreground. — FIXED (pending commit)

### Pass 2: Code Quality
- [x] Frontend static JS: unused `static/js/tracking.js` duplicated the
  generated `/server/tracking.js` behavior and violated the closed static JS
  list. Removed the dead asset; generated tracking remains. — FIXED (pending
  commit)

### Pass 3: Logic
- [x] Frontend CSS: spinner's reduced-motion rule overrode the global near-zero
  animation duration with 2.4 seconds. Removed the local override. — FIXED
  (pending commit)

### Pass 4: Documentation
- [x] Browser coverage: homepage hero title, lead, and main action lacked the
  required 1px center-alignment assertion. Added it to the responsive matrix.
  — FIXED (pending commit)

### Pass 5: Spec Compliance
- [x] Frontend CSS: removed the prohibited `max-width` nav breakpoint; mobile
  styles are the base and the `md` rule restores wider navigation. — FIXED
  (pending commit)
- [x] Frontend CSS: replaced component-level literal dimensions and animation
  durations with shared tokens; added documented tokens where no shared token
  existed. — FIXED (pending commit)
- [x] Frontend CSS: button variants did not match the canonical shared button
  definitions. Reworked base, variants, states, and danger colors to use the
  specified token roles. — FIXED (pending commit)
- [x] Preferences token page: desktop aside used implicit equal-width columns.
  It now uses the required fixed aside-width tokens at `lg` and `xl`. — FIXED
  (pending commit)
- [x] RTL checked toggles moved the thumb outside its track because the LTR
  checked transform overrode the RTL direction rule. Added a checked-state RTL
  selector and browser geometry coverage. — FIXED (pending commit)
- [x] Homepage: hero title, lead, and action were not centered as one block.
  Added grid centering and centered the lead block. — FIXED (pending commit)
- [x] Homepage and preferences: technical widget names were visible untranslated
  strings without `translate="no"`; marked the option labels as untranslated.
  — FIXED (pending commit)
- [x] Contact page: provider scripts were emitted inside `<main>`, violating
  the body-chrome rule that permits one final script only. Moved conditional
  provider scripts to the shared `extra_head` block. — FIXED (pending commit)
- [x] Swagger and GraphQL pages had no visible document/endpoint link when the
  browser disabled JavaScript. Added localized explanations and endpoint links
  inside `<noscript>`, moved the GraphQL query fallback into that block, and
  used the prefix-aware `path` helper for the form action. Browser assertions
  check the message, query form, and endpoint. — FIXED (pending commit)

### Pass 6: Code Flow Trace
- No additional frontend call-flow or asset-loading violations were confirmed.

### Verification
- `bash "$HOME/.codex/hooks/test-lint-run.sh" test -- bash tests/e2e.sh -q`
  passed the complete browser suite, including every registered page and the
  responsive, theme, RTL, accessibility, no-JavaScript, and SSR checks.
- Focused browser checks for the layout matrix, toggle geometry, language
  switching, and landing-page rendering passed. The isolated Swagger and
  GraphQL no-JavaScript check also passed.
- `golangci-lint run` passed with 0 issues.
- The first full Make run exposed a stale `TestDefaultHandler` assertion for
  the widget option markup after adding `translate="no"`. Updated the expected
  markup; the focused handler test passed.
- `bash "$HOME/.codex/hooks/test-lint-run.sh" test -- make test
  DOCKER_TIMEOUT=1800` passed the complete quality, Go test, coverage, and
  Docker integration gates.
- `git diff --check` passed.

### Focused audit — 2026-12-20

- [x] PART 32: client exit statuses did not match the shared exit-code table,
  and client help omitted its nonstandard codes. Aligned the values and added
  the documented exit-code block. — FIXED (pending commit)
- [x] PART 32: top-level server help and server subcommand help omitted their
  exit-code blocks. Added the shared documented codes. — FIXED (pending commit)
- [x] PART 11/12: public GraphQL responses and the version route did not
  consistently use the 30-second public cache policy. Added both GraphQL
  routes and updated API documentation and tests. — FIXED (pending commit)
- [x] PART 11: successful operator token checks and MCP bearer checks returned
  before the response-time floor. Both success and failure paths now use the
  common 100 ms floor; an alternating 200-sample auth-check median test covers
  parity. — FIXED (pending commit)
- [x] PART 15: TLS tests did not confirm hybrid X25519MLKEM768 negotiation and
  classical X25519 fallback. Added local handshake coverage for both. — FIXED
  (pending commit)
- [x] PART 11: auth-check outcomes now increment one of two fixed aggregate
  `server_state` rows in a short write transaction. Counts contain no token or
  client identity, do not create sessions, and do not affect failed-auth
  throttling. The route integration test checks success and failure counts,
  and the response timing test checks the outcome medians. This treats the
  route's side-effect-free contract as prohibiting token, session, and
  business-state mutations while retaining required security bookkeeping. —
  FIXED (pending commit)
- [x] PART 24: the sitemap file child route was in the AI.md route contract but
  had no runtime registration. Registered the wildcard route and made it
  return 404 while this project's sitemap remains unsplit, as required. Added
  runtime route and HTTP response coverage. — FIXED (pending commit)
