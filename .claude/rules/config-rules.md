# Configuration Rules (PART 5, 6, 12)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never make operator-editable configuration database-backed or mutable through an API.
- Never add undocumented environment aliases or a generic `{PROJECT_NAME}_*` override.
- Never make an invalid optional setting fatal when AI.md requires defaulting and one warning.
- Never expose credentials in logs, diagnostics, or sanitized configuration output.

## CRITICAL - ALWAYS DO
- Resolve each setting using its documented precedence; directory variables, init-only seeds, and listener variables have distinct scopes.
- Keep process identity in `server.yml`, canonical settings in their root sections, ordered drop-ins in `server.d/`, and credentials in `secrets.yml`.
- Preserve the documented distinction between every-start environment variables and first-run-only seed variables.
- Validate settings; use the documented default and log once for invalid values.
- Distinguish production, development, and debug; debug-only endpoints require the debug flag.
- Reload only settings declared safe; surface restart-required changes.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Where is operator configuration stored? | Files only; the database stores application state. | PART 5 |
| What is the default mode? | Production. | PART 6 |
| How are `Clear-Site-Data` controls named? | Use the flat `web.headers.clear_site_data_*` keys; nested `clear_site_data` is a legacy shape. | PART 12 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| `Drop-in` | An ordered `server.d/*.yml` or `*.yaml` configuration override. |

## QUICK REFERENCE
- Use only documented canonical keys and precedence; preserve each setting in its supplying file and keep credentials in `secrets.yml`.

---
For complete details, see AI.md PART 5, PART 6, and PART 12
