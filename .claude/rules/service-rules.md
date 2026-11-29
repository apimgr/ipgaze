# Service Rules (PART 23, 24)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Run the network-facing server permanently as root/admin when the service model supports dropping privileges.
- Escalate for informational/help operations or use shell-string execution for privileged commands.
- Invent custom service paths, lifecycle commands, unit names, or unsafe defaults.
- Claim support for an init system without providing its correct service template and lifecycle behavior.

## CRITICAL - ALWAYS DO

- Follow PART 23 privilege detection, safe escalation, ownership, service user/group, and runtime drop-privilege requirements.
- Keep service management separate from server operation; support the exact CLI behavior and exit codes.
- Provide and maintain templates for the supported init systems in PART 24 (systemd, runit, rc.d, launchd as applicable).
- Use stable internal identifiers for service names and paths; install files with restrictive permissions and safe ownership.
- Ensure service start, stop, restart, status, reload, and uninstall handle failures without leaving unsafe state.

## KEY RULES SUMMARY

- Help and version return immediately without escalation.
- Privileged operations must have an explicit, auditable path and never accept shell-injected input.
- Service definitions use the platform's native supervisor and documented paths.
- The app itself handles application maintenance; system timers are not a scheduler substitute.

For complete details, see AI.md PART 23, 24
