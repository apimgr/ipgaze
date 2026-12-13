# AI.md Compliance Audit

Scope: confirmed implementation gaps found while comparing the current tree
with AI.md PARTS 6, 9–12, 16, and 17. AI.md remains authoritative and read-only.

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

## Remaining work

- Complete the remaining PART 12 configuration categories tracked in
  `TODO.AI.md`. The canonical key matrix has been added to
  `docs/configuration.md`; the Session-cookie entry was removed because
  AI.md specifies that there is no session cookie or Session config section.
- Complete the PARTS 6–15 implementation comparison; remaining areas are
  tracked in `TODO.AI.md`.
- Finish the PART 17 operator-email matrix; remaining review is tracked in
  `TODO.AI.md`.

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
- Windows runtime behavior and the browser suite remain unverified; these
  limitations and the remaining AI.md comparison work are tracked in
  `TODO.AI.md`.
