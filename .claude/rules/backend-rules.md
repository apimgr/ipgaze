# Backend Rules (PART 9, 10, 11, 31)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never concatenate user input into SQL or filesystem paths.
- Never log raw tokens, credentials, private data, or secret-bearing URLs.
- Never serve user-controlled active HTML, SVG, or XML as executable same-origin content.
- Never make Tor or I2P availability prevent the ordinary service from starting.

## CRITICAL - ALWAYS DO
- Use parameterized database queries, bounded timeouts, pooling, and automatic additive migrations.
- Preserve data during migrations; remote libSQL uses its local SQLite mirror and journaled recovery, and recoverable database failures enter maintenance with retries.
- Apply security headers, CSRF protection, safe content handling, and configured rate limits.
- Keep 256-bit symmetric keys and hash outputs, negotiate hybrid X25519MLKEM768 TLS, name each signing/encryption algorithm, and retain security-report data encrypted at rest.
- Write structured, append-only audit events and keep raw logs free of ANSI styling.
- Put the request ID in every access-log format: final quoted field for Apache/Nginx, `request_id` in JSON, and `{request_id}` or the server-appended fallback in custom formats.
- Keep `audit.log` authoritative and `audit_log` a queryable mirror; mirror retention follows `log.audit.keep` and compliance minimums, while file hash-chain failures are reported without stopping service.
- Follow PART 31 defaults for Tor and I2P and report unavailable overlays without crashing.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Is a failed migration a startup exit? | No; serve health in maintenance and retry. | PART 10, 12 |
| Are overlay daemons mandatory? | No; use them only when available/configured. | PART 31 |
| What does token revocation clear in browsers? | Cache and storage by default, never cookies; open execution contexts are opt-in. | PART 11 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| `Degraded mode` | A recoverable dependency failure state with explicit health reporting. |

## QUICK REFERENCE
- Preserve last-good data, use bounded operations, and ensure failures do not leak credentials or user data.

---
For complete details, see AI.md PART 9, PART 10, PART 11, and PART 31
