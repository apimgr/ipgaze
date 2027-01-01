# Configuration Rules (PART 5, 6, 12)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never make operator-editable configuration database-backed or mutable through an API.
- Never add undocumented environment aliases or a generic `{PROJECT_NAME}_*` override.
- Never make an invalid optional setting fatal when AI.md requires defaulting and one warning.
- Never expose credentials in logs, diagnostics, or sanitized configuration output.

## CRITICAL - ALWAYS DO
- Resolve each setting using its documented precedence; directory variables, init-only seeds, and listener variables have distinct scopes.
- Apply only the exact server environment names in PART 5; keep the variable set closed, and distinguish every-start overrides from first-run-only seeds.
- Set the required audit log format to OCSF JSON Lines by default; accept exactly `ocsf` or `cef` for `logging.audit_log.format`.
- Use the single `logging.compress` setting (default `true`) for every log writer; do not retain an audit-only compression setting.
- During update recovery, validate the configured audit filename and safely open the existing audit file before changing pending records, staged files, or binaries; do not create or reset the audit chain in this phase.
- Keep process identity in `server.yml`, canonical settings in their root sections, ordered drop-ins in `server.d/`, and credentials in `secrets.yml`.
- Preserve the documented distinction between every-start environment variables and first-run-only seed variables.
- Preserve config layering and precedence, validate types/ranges, and reject malformed YAML without partially applying configuration.
- Validate settings; use the documented default and log once for invalid values.
- Resolve mode as `--mode` > `MODE` > `server.mode` > production; resolve debug as `--debug` > non-empty `DEBUG` > `debug` mode default > false.
- Treat `MODE=debug` as explicit mode selection that defaults debug on; explicit `--debug` or non-empty `DEBUG` (including `false`) wins, while empty `DEBUG` counts as unset.
- Keep debug mode distinct from the debug flag: mode changes verbosity/defaults, while only the flag enables debug endpoints and diagnostics; every `/debug/*` route also requires the operator token.
- Keep debug settings inert unless the debug flag is on; never let debug mode bypass authentication, authorization, or security checks.
- Reload only settings declared safe; surface restart-required changes.
- Keep the server's safe defaults and configuration-file-only operator controls; do not add hidden environment overrides.
- Apply PART 12's configured proxy, URL, request-limit, privacy, reporting, contact, analytics, consent, cache, and settings semantics exactly; do not infer alternate fallback behavior.
- Preserve the exact configured origins and fields in CORS and listener profiles; never treat a wildcard hostname as an origin or substitute an undocumented environment value.
- Accept only the seven IDEA.md built-in webhook transports; undeclared transport names are ignored and reported as unknown configuration keys.
- Enforce the Loki push endpoint path `/loki/api/v1/push`; Server-Timing is emitted only when debug is enabled and `server_timing_in_debug_only` is true, and never in production.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Where is operator configuration stored? | Files only; the database stores application state. | PART 5 |
| What is the mode priority? | `--mode`, `MODE`, `server.mode`, then production. | PART 6 |
| Does `MODE=debug` always enable diagnostics? | It defaults debug on; explicit `--debug` or non-empty `DEBUG` wins. | PART 6 |
| What protects debug endpoints? | The debug flag enables them; operator-token auth remains mandatory. | PART 6 |
| How are `Clear-Site-Data` controls named? | Use the flat `web.headers.clear_site_data_*` keys; nested `clear_site_data` is a legacy shape. | PART 12 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| `Drop-in` | An ordered `server.d/*.yml` or `*.yaml` configuration override. |

## QUICK REFERENCE
- Use only documented canonical keys and precedence; preserve each setting in its supplying file and keep credentials in `secrets.yml`.

<!-- Refreshed against AI.md 0.0.202701010244 (2027-01-01). -->

---
For complete details, see AI.md PART 5, PART 6, and PART 12
