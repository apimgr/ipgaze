# Feature Rules (PART 17, 18, 19, 20, 21, 22)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Depend on an external scheduler or cron for application maintenance.
- Perform destructive backup/restore/update actions without the defined validation, authorization, encryption, atomicity, and recovery steps.
- Treat a missing/stale threat or GeoIP source as a successful fresh update, or discard last-known-good data after a failed update.
- Expose Prometheus metrics publicly or allow them to contain secrets or per-user sensitive data.
- Send operator email without honoring SMTP auto-detection, safe defaults, privacy, and delivery failure handling.
- Make updates install automatically under conditions that PART 22 prohibits.

## CRITICAL - ALWAYS DO

- Implement operator notifications with configurable templates/channels and the SMTP behavior in PART 17.
- Schedule maintenance in-process with persisted task state, locking, retries, timezone rules, and status visibility from PART 18.
- Keep GeoIP lookups local and approximate; support IPv4/IPv6, EU status, and country allow/deny behavior as advisory only (PART 19).
- Keep metrics internal and authenticated; expose only the approved aggregate measurements (PART 20).
- Encrypt backups for compliance, verify checksums, retain safely, and support tested restore and recovery behavior (PART 21).
- Make updates safely discoverable and installable with explicit privilege/service handling, integrity checks, and rollback/error reporting (PART 22).

## KEY RULES SUMMARY

| Feature | Contract |
|---|---|
| Email | SMTP can auto-detect; failed delivery is visible and does not crash service operation. |
| Scheduler | No external schedulers; idempotent jobs and persisted run/lock state. |
| GeoIP/threat | Validate downloaded data; preserve prior good data on failures. |
| Metrics | Internal only, authenticated, aggregate. |
| Backup | Encryption, safe retention, checksums, restore, and failure notification. |
| Update | Notify-only by default; installation follows PART 22 privilege and integrity rules. |

For complete details, see AI.md PART 17, 18, 19, 20, 21, 22
