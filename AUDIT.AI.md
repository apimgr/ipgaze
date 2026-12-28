# Project Audit

Started: 2026-12-28

## Pass 2: Code Quality
- [x] `src/scheduler/scheduler.go`: persisted task-control close/inspection/hostname failures and manual-disable persistence failures were discarded; log them and skip unsafe state updates.
- [x] `src/updater/update.go`: staged-update failure cleanup and temporary-directory removal errors were discarded; join cleanup failures with the update error and log deferred removal failures.
- [x] `src/common/i18n/i18n_test.go`, `src/email/email_test.go`, `src/server/handler/pages_test.go`: language-config cleanup restored only the six minimum locales, leaving zh/ja disabled for later tests; restore from the single locale registry.
- [x] `src/server/handler/metrics.go`: Loki status and Grafana JSON encoder failures were discarded; log response-write failures at debug level.
- [x] `src/ssl/ssl.go`: atomic certificate writes discarded close and temporary-file cleanup errors; join the close error and return cleanup failures with the primary error.

## Pass 4: Documentation
- [x] `IDEA.md`: removed the `/locales/{lang}.json` route entry, which contradicted Part 30’s rule that locale catalogs are embedded and never served through a locale route.

## Pass 5: Spec Compliance
- [x] `src/server/metrics/metrics.go`, `src/run/run.go`, `src/server/handler/metrics.go`, `src/server/http.go`, `src/server/middleware.go`: Part 20 required the `owner_tokens_active` gauge and a matching Grafana panel; added zero-initialized active primary/linked token counts with periodic refresh and aligned failed auth samples with the spec’s `status="failed"` value.
- [x] `src/run/privilege_unix.go`: Part 23 § Escalation Detection only recognized sudo and group membership; implemented permitted doas detection and GUI-gated pkexec/osascript detection, while keeping `su` out of detection.
- [x] `src/paths/safe.go`, `src/paths/safe_test.go`: Part 5 required a distinct case-preserving resource-path validator; added it and covered valid filenames and traversal rejection.
- [x] `.dockerignore`: Part 3 excludes Markdown other than README; removed the IDEA.md exception.
- [x] `src/server/static/js/app.js`: removed unreferenced generic API/CSRF helpers outside the closed shared-JS surface.
- [x] `src/common/i18n/locales/*.json`: Part 19 permits DB-IP city attribution, not the obsolete NRO license claim; removed that key from all locales.
- [ ] `LICENSE.md`: Part 2 § Embedded License Attribution (AI.md lines 5773–5806) requires every shipped third-party dependency to be attributed and directs Go projects to `go-licenses csv ./src/...`. The primary-side scan found 267 shipped/imported module roots, with 229 roots absent from the current 50-root attribution table; the primary agent is inspecting the upstream notices before generating exact rows.
- [ ] `docker/docker-compose.yml`: Part 26 § Port Mapping (AI.md lines 40058–40071) says the external port is a random unused 64xxx port, while the production compose template earlier in Part 26 uses fixed `64580:80` (line 39891), and Parts 3/5 examples also use 64580. The spec itself is contradictory; implementation needs the primary agent to resolve it before changing the human-facing Compose contract.

## Completed
