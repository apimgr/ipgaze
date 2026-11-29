# Testing Rules (PART 28, 29, 30)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Run Go build/test/run locally; run application binaries on the host; or use `alpine:latest` as the Go toolchain test environment.
- Create test data, coverage files, runtime volumes, or logs in the project tree.
- Test only happy paths or skip host-safety assertions, failure cases, content-negotiation behavior, or integration tiers required by PART 28.
- Leave ReadTheDocs navigation stale or let translations drift from English/source key parity.
- Make core UI/API flows dependent on JavaScript or exclude CLI/TUI outputs from localization/accessibility requirements.

## CRITICAL - ALWAYS DO

- Use `make test` for containerized unit/vet/vulnerability/coverage checks; use Docker for basic integration and Incus for full OS/service tests per PART 28.
- Use the stable `${TMPDIR:-$HOME/.local/tmp}/{project_org}/{internal_name}` root and place each run's artifacts in its unique `runs/{run-id}` child; reuse the project Go caches.
- Exercise invalid inputs, boundaries, IPv4/IPv6, negotiation, security/abuse controls, failure recovery, and server/client integration.
- Keep docs in `docs/` suitable for ReadTheDocs; maintain `mkdocs.yml` navigation and documentation behavior against current code.
- Maintain identical translation key coverage across required locales and both binaries; expose and honor `--lang` as specified.
- Meet WCAG 2.1 AA and the frontend/TUI accessibility rules; test without JavaScript and with `NO_COLOR`/constrained terminal conditions.

## KEY RULES SUMMARY

| Test tier | Environment |
|---|---|
| Build, unit, coverage, vet, vulnerability | Docker `casjaysdev/go:latest` |
| Basic integration | Docker `alpine:latest` running the compiled binary |
| Full system/service | Incus Debian systemd and Alpine OpenRC as required |
| Runtime/test output | `$PROJECT_TMP_DIR/runs/{run-id}/` under the stable project temp root |

- CI duplicates the actual test commands explicitly; it never calls Make.
- ReadTheDocs content, API/config/security/CLI guidance, and translation instructions are current and cross-linked.
- Translations must be complete for English, Spanish, French, German, Italian, Chinese, Arabic, and Japanese where the project enables them.

For complete details, see AI.md PART 28, 29, 30
