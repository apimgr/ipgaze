# Project Structure Rules (PART 2, 3, 4)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never invent project names, paths, features, or third-party attribution.
- Never assume attribution alone grants permission to use third-party code or bundled content; never embed content with unknown or unusable terms.
- Never place product description, variables, business logic, implementation rules, or runtime data in the wrong file or directory.
- Never add root-level `cmd/`, `internal/`, or `pkg/`; required nested paths remain valid.
- Never create runtime config, data, cache, log, or volume directories in the repository.
- Never put product requirements or implementation rules in the wrong spec file.

## CRITICAL - ALWAYS DO
- Use project variables and the frozen internal name for stable on-disk paths.
- Keep source under `src/`, deployment files under `docker/`, and user docs under `docs/`; runtime config uses `server.d/` drop-ins.
- Follow OS-specific path and privilege-mode rules; resolve and cache paths once at startup.
- Before using a filesystem path, check its type and the opened handle when another process could swap it. Missing paths are created with parents; wrong types are errors and are never replaced, except a regular file in place of a directory under the app's own tree.
- App-owned symlinks are resolved once and used through their targets; recursive repairs never follow nested links or replace links.
- Keep IDEA.md in its required three-section structure: Project description, Project variables, and Business logic; describe only the product's WHAT there.
- Preserve the MIT license and include all required embedded-library license notices.
- Record third-party content provenance, license terms, modifications, retrieval date, and attribution before embedding; record owner-directed original content in IDEA.md and mark its records `source: "original"`.
- Keep per-OS privileged and user paths distinct; `/config` and `/data` are container-only paths.
- Keep project identity and canonical path variables consistent; internal names used for paths remain frozen after first release.
- Keep root `CLAUDE.md` and `AGENTS.md` byte-identical loaders; each is at most 150 lines and 16 KiB, and each loader carries the whole-topic inventory requirement.
- Keep all 13 `.claude/rules/` summaries current with AI.md; each stays within 200 lines and includes its mapped PART reference and required NEVER/ALWAYS sections.
- Keep the project's fixed directory and package ownership aligned with PART 3, including `src/svcmgr/`; required nested client command paths remain valid while root `cmd/`, `internal/`, and `pkg/` remain prohibited.
- Keep filesystem object-type, symlink, permissions, and PID rules aligned with AI.md PART 9's "Files, Directories, Links and Sockets" section.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Which name controls storage paths? | The stable `internal_name`. | PART 2, 4 |
| Where do runtime files belong? | OS/project paths, never the source checkout. | PART 3, 4 |
| What is required for bundled third-party content? | Verify redistribution terms and preserve item-level provenance and attribution. | PART 2 |
| Where do product requirements belong? | IDEA.md contains description, variables, and business logic; AI.md contains implementation rules. | PART 2 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| `Project root` | The repository root that contains AI.md. |

## QUICK REFERENCE
- Use stable project variables and keep source, deployment, documentation, and runtime data in their prescribed locations.
- Use uppercase Markdown names for project-level files; use lowercase snake_case names for `docs/` pages and files under `.claude/`.

<!-- Refreshed against AI.md revision 8b5a7b0a604c (2026-12-29). -->

---
For complete details, see AI.md PART 2, PART 3, and PART 4
