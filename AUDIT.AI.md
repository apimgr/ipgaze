# Project Audit

Started: 2026-12-28

## Pass 5: Spec Compliance
- [ ] `cookie_key_rotation` (AI.md Parts 11 and 18): the daily scheduler task, config registration, context-aware rotation, timestamp handling, audit event, and regression coverage have been added; primary validation and commit are still pending.
- [ ] Randomized scheduler defaults (AI.md Part 18, “Randomized start time”): GeoIP, blocklist, CVE, and update-check schedules now receive independent cryptographic 03:00–05:59 times persisted to config, replacing missing or former fixed defaults; primary validation and commit are still pending.
- [ ] `csrf_token_secret` (AI.md Part 11): the daily scheduler path now checks the 180-day lifetime, and generated `server.token` paths request immediate rotation with the prior-key guard; no CSRF-specific audit event is defined by AI.md, so none was added. Primary validation and commit are pending.
- [ ] Part 17 SMTP/environment contract, template behavior, notification delivery, and application log sink: partial source/spec review only; full requirement mapping remains.
- [ ] Part 19 GeoIP core/data-source behavior and Part 20 metrics: partial review only; full requirement-to-code mapping remains.
- [ ] Part 21 backup/restore contents, format, encryption, retention, incremental contract, password handling, restore limits, and remote database behavior: spec sections were read and related source/tests located; full requirement mapping remains.
- [ ] Part 22 update release ordering: `src/updater/update.go` now selects stable releases by SemVer, beta releases by their specified format/publication rules, and devel candidates by publication time with the one-hour threshold; scheduled defer filtering occurs before selection. Regression cases were added in `src/updater/update_test.go`. Primary validation and commit are pending.
- [ ] Part 23 existing service accounts: `src/run/privilege_unix.go` now preserves distinct valid system UID/GID values, rejects root/out-of-range IDs and login shells, and fails closed when account lookup or shell inspection fails; tests were updated/added in `src/run/privilege_unix_test.go`. Primary validation and commit are pending. Full platform service-account/startup mapping remains.
- [ ] Part 24 service support/templates, Part 25 Makefile, Part 27 provider workflows, and Part 30 docs/i18n/a11y: structural inventories and sampled checks only; full named-subsection mapping remains.
- [ ] Parts 0–16, Part 18 beyond randomized schedules/key rotation, Part 26 beyond port rules, Part 28 testing, Part 29 documentation, Part 31 overlays, Part 32 client, and Part 33 IDEA reference: requirement-by-requirement checks remain outstanding.
- [ ] AI.md Part 26 has conflicting external-port rules: repeated examples use `64580`, while generic text says random unused 64xxx. Current Compose uses `64580` by default and `IPGAZE_HOST_PORT` as the operator override; treat that as the documented default/override interpretation, but AI.md remains contradictory and read-only.
