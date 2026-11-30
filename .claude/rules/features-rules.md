# Feature Rules (PART 17, 18, 19, 20, 21, 22)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never make SMTP, datasets, metrics, backups, updates, or optional integrations fatal to startup.
- Never run a second scheduler or bypass the built-in task configuration.
- Never replace valid GeoIP, threat, or CVE data with an invalid or partial download.
- Never prune a retained backup base or invent a second backup retention setting.
- Never perform an update without validation, safe staging, and recoverable failure handling.

## CRITICAL - ALWAYS DO
- Keep notifications functional without SMTP and queue/retry mail according to the spec.
- Use configured schedules, timeout, retry, and task state persistence.
- Validate and atomically replace each independent dataset; preserve its last good copy.
- Keep metrics internal and apply the defined labels, endpoints, and privacy limits.
- Enforce backup encryption, integrity, restore constraints, and `server.backup.retention`.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Does a failed download stop the server? | No; report degraded and retry. | PART 19, 22 |
| What controls backup retention? | `server.backup.retention` only. | PART 21 |

For complete details, see AI.md PART 17, 18, 19, 20, 21, 22
