# Feature Rules (PART 17, 18, 19, 20, 21, 22)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never make missing SMTP, GeoIP, downloaded datasets, metrics, backups, updates, or optional providers fatal to startup unless the spec explicitly marks a dependency critical.
- Never run an external/second scheduler or ignore the built-in scheduler's configured schedules, deadlines, retry policy, or persisted task state.
- Never replace a validated last-good dataset with a missing, stale, partial, or invalid download; never make an enrichment signal the sole access gate.
- Never expose metrics on public health pages or public API docs; never add unbounded/high-cardinality labels, raw client IPs, request IDs, or private request/user data to metrics.
- Never overwrite backup data before a complete validated replacement exists, prune the retained base, or silently restore without integrity and safety checks.
- Never apply an update in place or report success before validation, staging, atomic activation, and recoverable failure handling complete.
- Never send email credentials in cleartext or expose secrets in templates, logs, UI, or API output.

## CRITICAL - ALWAYS DO
- Keep all email templates customizable with embedded defaults and live reload. Include the maintenance recovery template and send it on maintenance exit when configured.
- Treat SMTP availability as runtime transport state: auto-detect local relays on first run, keep discovered values in memory, and continue when no relay works. Use port-aware `tls: auto`; authenticate only after TLS.
- Write SMTP configuration keys in full: `notify.email.smtp_host`, `notify.email.smtp_port`, `notify.email.smtp_username`, `notify.email.smtp_password`, `notify.email.smtp_tls`, `notify.email.from_name`, and `notify.email.from_email`; only the Email settings API uses nested JSON field names.
- Use the built-in scheduler as the only scheduler. Keep task registration, schedules, timeout, retries, heartbeat, durable state, and shutdown behavior aligned with PART 18; health reads cached scheduler state.
- Isolate every scheduled task invocation with panic recovery; a panic marks that run failed and cannot stop the loop or affect other tasks. Persist run state/locks/history, recover stale/interrupted runs, catch up within the configured window, and stop gracefully.
- Register each runtime dataset/dependency health check and stat once using stable snake_case identifiers; disabled features are omitted, health values are public-safe, and failed refreshes preserve last-good data. Validate GeoIP MMDB metadata and a known public lookup, then replace atomically; do not use stale CDN packages or broken upstream checksum sidecars.
- For NVD updates, paginate until `totalResults`, use UTC parsing for its timestamps, retain the prior file unless the full merge validates, and use the scheduled retry policy for retryable network/server failures.
- Treat GeoIP as a risk signal rather than a sole access gate; use the canonical single source per database category, preserve attribution/licensing, and keep country restrictions operator-defined.
- Keep Prometheus, Grafana, and Loki status endpoints on the documented internal routes; use separate generated bearer tokens per service, Authorization headers only, constant-time comparison, and the firewalled-only unauthenticated exception. Normalize path labels and cap cardinality.
- Verify every backup immediately before retention pruning. Encrypt with AES-256-GCM/Argon2id when configured or required by compliance; protect full bases of cumulative daily/hourly incrementals, preserve rolling restore sets, and enforce restore/import limits before touching live files.
- Stage updates in untrusted data storage, independently verify the official checksum from verified HTTPS, promote only a protected copy, and require readiness before finalizing. Preserve `.previous` and pending state until success; roll back an unhealthy candidate and never install automatically from a non-elevated service.
- Store the selected release tag in `{project_name}.new.version` (at most 64 bytes); it selects the official release checksum and never supplies a trusted digest. Delete it before new staging, on failure, at swap, and when it is orphaned.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Does absent SMTP stop startup? | No. Email is unavailable until configured or auto-detected SMTP passes its runtime handshake. | PART 17 |
| What scheduler runs recurring work? | The single built-in scheduler; external schedulers are prohibited. | PART 18 |
| What happens on a failed dataset update? | Keep the prior validated copy, report stale/degraded state as specified, and retry through the scheduler. | PART 13, 19 |
| Is GeoIP an access-control verdict? | No. It is a risk signal and cannot be the sole access gate. | PART 19 |
| Where are metrics exposed? | Internal/authenticated service routes only; excluded from public health, OpenAPI, GraphQL, MCP, and llms listings. | PART 20 |
| What controls backup retention? | The documented `backup.retention` contract; do not invent a second retention setting. | PART 21 |
| How are updates activated? | Validate and stage first, activate atomically, and retain a recoverable failure path. | PART 22 |

## TERMINOLOGY
| Term | Meaning |
|---|---|
| `Last-good data` | The most recent validated dataset retained when a refresh fails. |
| `Runtime SMTP availability` | Successful SMTP handshake state for configured or auto-detected transport; independent of a nonexistent global enable flag. |
| `Built-in scheduler` | The sole in-process task runner with configured schedule, timeout, retry, heartbeat, and persisted task state. |
| `Internal metrics` | Operator/service telemetry that is not part of the public health surface or public API descriptions. |

## QUICK REFERENCE
- Optional service and data failures degrade feature health and retry; do not prevent startup.
- Validate downloaded data and staged updates before atomic replacement; preserve recoverable last-good state.
- Use the documented scheduler, metrics access contract, backup encryption/retention rules, and configurable notification templates.

<!-- Refreshed against AI.md revision 10ad20548e6a (2026-12-27). -->

---
For complete details, see AI.md PART 17, PART 18, PART 19, PART 20, PART 21, and PART 22
