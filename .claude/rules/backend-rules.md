# Backend Rules (PART 9, 10, 11, 31)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never concatenate user input into SQL or filesystem paths.
- Never log raw tokens, credentials, private data, or secret-bearing URLs.
- Never serve user-controlled active HTML, SVG, or XML as executable same-origin content.
- Never make Tor or I2P availability prevent the ordinary service from starting.
- Never collapse IPv6 addresses into prefixes for rate limits, bans, abuse counters, logs, or audit entries.
- Never accept native API credentials from query strings or alternate headers; only compatibility routes may use their declared protocol credential form.
- Never replace app-owned symlinks with real files or directories, or follow nested symlinks during recursive ownership and mode repair.

## CRITICAL - ALWAYS DO
- Use parameterized database queries, bounded timeouts, pooling, and automatic additive migrations. Keep timestamps 64-bit or explicitly schema-declared RFC 3339 UTC text; cover the 2038 boundary and maximum supported date in unit tests.
- Preserve data during migrations; remote libSQL uses its local SQLite mirror and journaled recovery, and recoverable database failures enter maintenance with retries.
- Apply security headers, CSRF protection, safe content handling, and configured rate limits.
- Normalize client addresses as `netip.Addr`, unmap IPv4-mapped IPv6, and use the canonical full address for keys and output. Walk proxy chains from right to left only when the TCP peer is trusted; otherwise ignore proxy headers.
- Bound and expire per-IP limiter state. Persisted limiter rows share the retention horizon `max(48 hours, twice the longest configured rate-limit window)`.
- Give every request a validated UUID v4 request ID, preferring `X-Request-ID`, then `X-Correlation-ID`, then `X-Trace-ID`; generate one when absent, and generate one plus log a warning when invalid. Return it in `X-Request-ID` and propagate it to downstream calls and logs.
- Accept native bearer credentials only as `Authorization: Bearer {token}`. Store one-shot link tokens only as SHA-256 digests, compare in constant time, redact them from logs, and make linked pages `no-referrer` and `no-store`.
- Check filesystem object types and opened handles before use. Create missing paths with parents; report wrong types without replacing them, except a regular non-link file occupying a directory path inside the app's own tree, which is logged before replacement.
- Resolve app-owned symlinks once before startup use and operate on their targets. Recursive repairs do not follow links found below app paths.
- Enforce private-path permissions in two phases: protect every resolvable config file and drop-in before the early config read, then protect file-configured paths before service-managed child processes start; use owner-only access.
- On Unix outside containers, use the server PID path under `/var/run/{internal_org}/{internal_name}/`; service supervisors that require their own PID use the separate `/var/run/{internal_org}-{internal_name}.pid`. Windows and containers do not use a PID file.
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

<!-- Refreshed against AI.md revision 8b5a7b0a604c (2026-12-29). -->

---
For complete details, see AI.md PART 9, PART 10, PART 11, and PART 31
