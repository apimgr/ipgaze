# Binary and CLI Rules (PART 7, 8, 32)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never require CGO or an undeclared runtime dependency beyond optional overlay daemons.
- Never run local Go binaries for project validation; use the prescribed container.
- Never omit a required server or client CLI flag, output mode, or supported platform.
- Never expose a client `--output` flag or YAML/CSV output; client output formats are exactly `table`, `json`, and `plain`, selected by `--format`.
- Never silently degrade a forced GUI or TUI mode when its required binary support or display environment is unavailable.
- Never print color or decorative output in `--help` or `--version`.

## CRITICAL - ALWAYS DO
- Build statically with `CGO_ENABLED=0`; embed required assets in the binary.
- Keep any optional GUI client build as a separate artifact that may depend on the system loader; it is never one of the required static binaries.
- Preserve the exact CLI names, flags, exit codes, NO_COLOR behavior, and output rules.
- Keep `--debug` available on every binary; startup banners follow the current responsive row contract, including effective identity, one HTTP `listening on` row, and the first-start token placement.
- During shutdown, flush request counters and the SQLite WAL checkpoint within the shutdown-specific database timeout, then close connections even if that phase times out.
- In the client, map GUI auto-detection to TUI only when GUI support is absent and a usable interactive terminal exists; otherwise use headless behavior. A headless run without a command prints usage and exits `2`; a command still runs as CLI.
- Keep `display.mode: gui` and `display.mode: tui` failures explicit (`gui_unavailable` and `tui_unavailable`); `TERM=dumb` cannot run the TUI.
- Keep the required client in parity with server API, language, and authentication behavior.
- Build the eight required Linux, macOS, Windows, and FreeBSD amd64/arm64 targets with the project toolchain.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Does the server require setup scripts? | No; first-run initialization belongs in the binary. | PART 7 |
| Which client is required? | The project CLI client defined in PART 32. | PART 32 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| `Target` | A required OS and architecture pair from the AI.md build matrix. |

## QUICK REFERENCE
- Build and test in the declared toolchain; keep CLI flags, output, and exit behavior aligned with the specification.

<!-- Refreshed against AI.md revision 8b5a7b0a604c (2026-12-29). -->

---
For complete details, see AI.md PART 7, PART 8, and PART 32
