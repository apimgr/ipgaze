# Configuration Rules (PART 5, 6, 12)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Read configuration from ad-hoc environment variables at runtime or add a runtime config API/admin UI; configuration is file-only and hot-reloaded.
- Use JSON or `.yaml` for operator configuration; the canonical file is `server.yml`, with `yaml.d/` area files and `secrets.yml` for secrets.
- Treat unknown config keys as fatal, expose secret values in logs/errors, or silently accept invalid defined values.
- Parse booleans with `strconv.ParseBool`; use the project's tolerant `config.ParseBool()`.
- Make a debugging endpoint or debug mode public without the authentication and access rules in AI.md.
- Treat a country/GeoIP result as authoritative access control.

## CRITICAL - ALWAYS DO

- Apply configuration precedence exactly as specified: CLI flags, environment/config bootstrap inputs where applicable, config files, then defaults; runtime settings use the file-only hierarchy.
- Validate config at load and hot reload; invalid values fall back as prescribed and unknown keys produce one warning naming the key.
- Put secrets in the encrypted/secret configuration location and redact them from output.
- Implement defined application modes and privilege/debug behavior consistently across server, CLI, and service paths.
- Define server settings with exact `server.*` keys, ownership area files, defaults, reload behavior, validation, and documentation.
- Keep allowlists, permanent blocks, temporary protections, threat feeds, and GeoIP advisory behavior consistent with PART 12.

## KEY RULES SUMMARY

| Area | Contract |
|---|---|
| Files | `server.yml`, `yaml.d/*.yml`, and `secrets.yml`; file-only, hot-reloaded. |
| Precedence | Follow the exact source hierarchy in PART 5; do not invent a second runtime source. |
| Invalid/unknown | Defined invalid values follow the specified default behavior; unknown keys are ignored with one warning. |
| Modes | Mode detection and debug restrictions follow PART 6. |
| Server settings | Exact names, defaults, ownership, and validation are defined in PART 12. |

For complete details, see AI.md PART 5, 6, 12
