# Project Structure Rules (PART 2, 3, 4)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never invent project names, paths, features, or third-party attribution.
- Never add root-level `cmd/`, `internal/`, or `pkg/`; required nested paths remain valid.
- Never create runtime config, data, cache, log, or volume directories in the repository.
- Never put product requirements or implementation rules in the wrong spec file.

## CRITICAL - ALWAYS DO
- Use project variables and the frozen internal name for stable on-disk paths.
- Keep source under `src/`, deployment files under `docker/`, and user docs under `docs/`.
- Follow OS-specific path and privilege-mode rules; resolve and cache paths once at startup.
- Preserve the MIT license and include all required embedded-library license notices.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Which name controls storage paths? | The stable `internal_name`. | PART 2, 4 |
| Where do runtime files belong? | OS/project paths, never the source checkout. | PART 3, 4 |

For complete details, see AI.md PART 2, 3, 4
