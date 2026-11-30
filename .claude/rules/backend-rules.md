# Backend Rules (PART 9, 10, 11, 31)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never concatenate user input into SQL or filesystem paths.
- Never log raw tokens, credentials, private data, or secret-bearing URLs.
- Never serve user-controlled active HTML, SVG, or XML as executable same-origin content.
- Never make Tor or I2P availability prevent the ordinary service from starting.

## CRITICAL - ALWAYS DO
- Use parameterized database queries, bounded timeouts, pooling, and automatic additive migrations.
- Preserve data during migrations; degrade into maintenance and retry recoverable DB failures.
- Apply security headers, CSRF protection, safe content handling, and configured rate limits.
- Write structured, append-only audit events and keep raw logs free of ANSI styling.
- Follow PART 31 defaults for Tor and I2P and report unavailable overlays without crashing.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Is a failed migration a startup exit? | No; serve health in maintenance and retry. | PART 10, 12 |
| Are overlay daemons mandatory? | No; use them only when available/configured. | PART 31 |

For complete details, see AI.md PART 9, 10, 11, 31
