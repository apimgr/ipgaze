# AI.md Compliance Audit

Scope: confirmed implementation gaps found while comparing the current tree
with AI.md PARTS 6, 9–12, and 17. AI.md remains authoritative and read-only.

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
  redirects use that prefix.

## Remaining work

- Complete the PART 12 config-key matrix; unresolved categories and the
  contradictory Session-cookie summary/schema are tracked in `TODO.AI.md`.
- Complete the PARTS 6–15 implementation comparison; remaining areas are
  tracked in `TODO.AI.md`.
- Finish the PART 17 operator-email matrix; remaining review is tracked in
  `TODO.AI.md`.

## Verification

- Full test suite: `go test -p 1 ./... -count=1` passed in the maintained Go
  container.
- Focused follow-up: `go test -p 1 ./src/config ./src/netutil ./src/server/...`
  passed after the final config-validator edit.
- Final server follow-up: `go test -p 1 ./src/netutil ./src/server/...` passed
  after redirect prefixing was added.
- `golangci-lint run` passed with 0 issues.
- `git diff --check` passed.
