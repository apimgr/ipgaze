# Configuration Rules (PART 5, 6, 12)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never make operator-editable configuration database-backed or mutable through an API.
- Never add undocumented environment aliases or a generic `{PROJECT_NAME}_*` override.
- Never make an invalid optional setting fatal when AI.md requires defaulting and one warning.
- Never expose credentials in logs, diagnostics, or sanitized configuration output.

## CRITICAL - ALWAYS DO
- Resolve config using CLI flags, documented environment variables, files, then defaults.
- Keep server settings in `server.yml`, drop-ins in `yaml.d/`, and secrets in `secrets.yml`.
- Validate settings; use the documented default and log once for invalid values.
- Distinguish production, development, and debug; debug-only endpoints require the debug flag.
- Reload only settings declared safe; surface restart-required changes.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Where is operator configuration stored? | Files only; the database stores application state. | PART 5 |
| What is the default mode? | Production. | PART 6 |

For complete details, see AI.md PART 5, 6, 12
