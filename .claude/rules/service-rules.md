# Service Rules (PART 23, 24)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never run service lifecycle or privilege commands outside the explicitly defined path.
- Never create an untracked host service, firewall, user, or system configuration workaround.
- Never silently discard service-manager errors or report success before the operation succeeds.

## CRITICAL - ALWAYS DO
- Follow the service manager and privilege-escalation flow for the detected OS.
- Verify identity, permissions, PID ownership, signal handling, and cleanup as specified.
- Keep installation and service documentation synchronized with supported platforms; startup refreshes installed service definitions without restarting running processes.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| May service setup bypass the project lifecycle? | No; use the specified managed service flow. | PART 23, 24 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| `Service definition` | The installed unit or script used by an operating-system service manager. |

## QUICK REFERENCE
- Apply the OS-specific lifecycle exactly; refresh definitions without interrupting a running process when specified.

---
For complete details, see AI.md PART 23 and PART 24
