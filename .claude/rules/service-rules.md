# Service Rules (PART 23, 24)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never treat `su` as escalation detection or prompt trigger. It is only the final interactive fallback after user consent and detected methods fail; never capture, pass, or store passwords.
- Never request Windows elevation in a background process; UAC requires an interactive desktop and `runas` fallback requires explicit choice in an interactive console.
- Never classify OpenRC as SysVinit, or select init systems based on how the current process was launched; detect the host's running init in the specified order.
- Never uninstall without confirmation or remove service data during disable. Uninstall deletes config, data, cache, logs, backups, PID, and app-created account/group; binary remains.
- Never run a Unix service permanently as root after binding unless SPEC.md explicitly authorizes that behavior and IDEA.md explains its product reason. Windows services use the Virtual Service Account, not LocalSystem.
- Never take over an existing human account, modify an existing account's IDs/shell/home, or reuse root identity/group for privilege dropping.

## CRITICAL - ALWAYS DO
- Detect escalation per OS and skip the prompt when already root/admin or when no supported method is available. Non-root installation uses systemd --user on Linux, a LaunchAgent on macOS, or a per-user Windows Task Scheduler ONLOGON task; Linux OpenRC/runit/s6/SysVinit and BSD have no user service, so print the documented guidance and exit successfully.
- Run the idempotent account and directory setup during startup and before `--service --install`; user installs create no system account. Create a dedicated `{internal_name}` system identity by default, with matching UID/GID selected from the specified safe range and well-known IDs excluded.
- Bind privileged ports before dropping Unix privileges. On macOS, launchd starts as root for privileged startup and the binary drops to the dedicated account; Windows uses `NT SERVICE\\{internal_name}`.
- Detect the host init in order: systemd, running OpenRC, runit, active s6, SysVinit, then platform-specific rc.d/launchd/Windows. Honor service-context signals including `INVOCATION_ID`, `RC_SVCNAME`, `SVDIR`, and `S6_LOGGING`. System containers with systemd/OpenRC are normal service hosts.
- Keep each service manager's supervisor PID separate from the server's own PID. Preserve required writable paths and privilege behavior in generated service definitions.
- Windows system services use the Virtual Service Account; non-elevated installs use the current user's ONLOGON Task Scheduler task and never create a system service or account.
- Set `HOME` to the resolved `{data_dir}` in generated systemd and OpenRC system service definitions; retain it after the process drops privileges.
- For runit, install under `/etc/sv/{internal_name}`, enable through the active `runsvdir` scan directory, wait up to 10 seconds for `supervise/ok`, and use `sv` for lifecycle operations; both scripts are mode `0755`.
- Make `--service --disable` stop and disable while retaining service file, data, and identity; `--service --uninstall` confirms, removes all listed state and identity, and leaves the binary.
- Persist system LaunchDaemon disable state with launchd's service override while keeping the plist installed; report loaded state separately from persistent auto-start state.
- Document service and maintenance commands as specified, including backup/restore/update/setup/security/token/scheduler/config/email/Tor operations and their authorization/confirmation requirements.
- Keep server help's service and maintenance command syntax, exit codes, authorization, and confirmation behavior in sync with PART 8 and PART 23; include only the documented long-form flags plus `-h` and `-v`.
- Localize every human-readable heading, description, status label, and explanatory phrase in service, maintenance, shell, and update help through `cli.*` keys; keep syntax, flags, subcommands, paths, config keys, and exit codes literal.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Does `su` make escalation available? | No; only a post-consent interactive fallback after detected methods fail. | PART 23 |
| What account runs a service? | A dedicated Unix system account after bind-and-drop; Windows uses its VSA. | PART 23, 24 |
| Does disable remove service files or data? | No; it stops and disables while retaining them. | PART 23 |
| What does uninstall remove? | Service definition, all app data/config/cache/log/backup/PID state, and app-created account/group, after confirmation; the binary remains. | PART 23 |
| How is the init system selected? | By host detection in the normative order, with running OpenRC before SysVinit. | PART 23, 24 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| `Service definition` | The installed unit or script used by an operating-system service manager. |
| `Internal name` | Stable lowercase service/account identity independent of a binary rename. |
| `Virtual Service Account` | Windows-managed `NT SERVICE\\{internal_name}` identity used by default. |

## QUICK REFERENCE
- Account IDs created by the app must match; existing eligible system accounts are reused unchanged, while human accounts cause startup failure.
- Keep service supervisor PID files distinct from the application's PID file.
- Service disable preserves data; uninstall is destructive and requires an explicit confirmation.

<!-- Refreshed against AI.md 0.0.202701010244 (2027-01-01). -->

---
For complete details, see AI.md PART 23 and PART 24
