# Backend Rules (PART 9, 10, 11, 31)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Ignore errors, panic/unwrap in production paths, leak internal details to clients, or return inconsistent error/cache behavior.
- Persist plaintext API tokens or secrets; log credentials, tokens, reporter private data, or sensitive lookup details.
- Trust forwarded client-IP headers unless the connection came through an explicitly configured trusted proxy.
- Let a lookup contact the submitted IP or trigger outbound connections; use GeoIP only as local lookup data.
- Use external cron/systemd timers for application jobs or treat country data as an access-control authority.
- Require Tor/I2P for ordinary service operation or fail the service when optional overlay software is unavailable.

## CRITICAL - ALWAYS DO

- Wrap errors with context, propagate failures, and expose safe, stable client errors while logging appropriately.
- Use bounded, correctly invalidated caches and the exact database/schema/migration/transaction rules in PART 10.
- Hash API tokens with SHA-256 at rest; encrypt secret config and backup credentials as specified; use constant-time checks where required.
- Validate every inbound value, use parameterized SQL, rate-limit/abuse-protect public operations, and enforce opaque ownership checks.
- Keep audit/security logs in their required formats, with rotation, retention, masking, and access controls.
- Treat IP intelligence as a risk signal; preserve last-known-good data on failed updates and report stale/missing source health correctly.
- Support Tor and I2P according to PART 31: Tor auto-enables when available; I2P follows its host/container defaults; failures do not remove regular access.

## KEY RULES SUMMARY

| Area | Required behavior |
|---|---|
| Database | SQLite/libsql choices, schema, migrations, and integrity follow PART 10. |
| Tokens | SHA-256 at rest; reveal is explicit and authenticated; avoid enumeration leaks. |
| IP trust | Request addresses are untrusted except for configured proxy metadata; reject SSRF behavior. |
| Logging | Plain-text formats and field masking follow PART 11 and logging conventions. |
| Overlay networks | Optional external access paths; regular service remains available if unavailable. |

For complete details, see AI.md PART 9, 10, 11, 31
