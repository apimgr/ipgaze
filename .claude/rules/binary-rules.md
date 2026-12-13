# Binary and CLI Rules (PART 7, 8, 32)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never require CGO or an undeclared runtime dependency beyond optional overlay daemons.
- Never run local Go binaries for project validation; use the prescribed container.
- Never omit a required server or client CLI flag, output mode, or supported platform.
- Never print color or decorative output in `--help` or `--version`.

## CRITICAL - ALWAYS DO
- Build statically with `CGO_ENABLED=0`; embed required assets in the binary.
- Preserve the exact CLI names, flags, exit codes, NO_COLOR behavior, and output rules.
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

---
For complete details, see AI.md PART 7, PART 8, and PART 32
