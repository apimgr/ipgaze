# Testing, Docs, and I18N Rules (PART 28, 29, 30)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never run Go build/test/run on the host or place generated test data in the repo.
- Never claim a check passed without its actual output or claim a narrow test proves full compliance.
- Never let README, docs, API references, translations, or page content drift from the source spec.
- Never add a locale key to only some language files or leave a user-facing string untranslated.

## CRITICAL - ALWAYS DO
- Use the prescribed Docker/Incus test tiers, shared Go caches, project temp root, and cleanup rules.
- Keep Phase 1 Go unit tests separate from Phase 2 binary validation; `make test` runs the unit gate and basic Docker tier, while Incus, VM, and E2E scripts remain explicit developer-run checks.
- Collect CI coverage with `-test.gocoverdir` and `go tool covdata textfmt` in the project temp root; do not share `-coverprofile` output across test processes.
- Cover SSR, no-JS, and full-JS browser flows as defined; keep E2E separate from the commit gate.
- Map each IDEA.md user-facing feature to a named SSR, no-JS, and full-JS E2E scenario; cover its create/read/update/delete/error paths where applicable and stub every external dependency locally.
- Build documentation with the specified MkDocs/ReadTheDocs setup and verify links, configuration keys, routes, and operator behavior against AI.md.
- Keep locale key sets and interpolation variables identical and test fallback behavior.
- Require `format.date`, `format.time`, and `format.datetime` in every locale; test localized digits, day periods, explicit zones, and UTC timestamps for Tor requests.
- Keep JavaScript `i18nStr` data keys matched to server-rendered `data-i18n-*` attributes.
- Run direct tests and linters through the session test/lint gate.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Does compilation prove completion? | No; verify behavior and the complete flow. | PART 28 |
| What language is the fallback? | English (`en`). | PART 30 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| `Spec-driven test` | A test that asserts behavior defined by AI.md rather than current implementation. |

## QUICK REFERENCE
- Use the required isolated test tiers, run docs and translation checks, and report only checks actually completed.

<!-- Refreshed against AI.md revision 8b5a7b0a604c (2026-12-29). -->

---
For complete details, see AI.md PART 28, PART 29, and PART 30
