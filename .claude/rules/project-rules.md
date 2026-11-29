# Project Rules (PART 2, 3, 4)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Use a non-MIT project license, omit `LICENSE.md`, or omit attribution for shipped third-party dependencies.
- Add GPL, AGPL, or LGPL dependencies.
- Put Go source outside `src/`, use forbidden source trees such as `cmd/`, `internal/`, or `pkg/`, or put Dockerfiles at repository root.
- Commit runtime config/data/log/cache, build outputs, secrets, test output, or temporary files to the source tree.
- Hardcode project paths or infer the mutable project name where the stable `internal_name`/`internal_org` identifiers are required.
- Assume OS-specific paths, user/root context, or container paths without using the PART 4 path resolution rules.

## CRITICAL - ALWAYS DO

- Keep `LICENSE.md` MIT and maintain its third-party license inventory when dependencies change. The license badge belongs near the top of README.
- Keep implementation under the defined `src/`, `docker/`, `scripts/`, `tests/`, and `docs/` structure; embed runtime assets for a self-contained binary.
- Resolve persistent paths with `{internal_org}/{internal_name}` and follow platform-specific config, data, cache, log, and service locations from PART 4.
- Keep environment/runtime artifacts under `${TMPDIR:-$HOME/.local/tmp}/{project_org}/{internal_name}/runs/{run-id}`; use owner-only permissions for sensitive artifacts and remove only task-created run data.
- Include repository and documentation files prescribed by AI.md; keep project-local rules and loaders in sync with the canonical specification.

## KEY RULES SUMMARY

- The project's root is `git rev-parse --show-toplevel` inside Git.
- `AI.md` is read-only. Product intent belongs in IDEA.md; implementation rules belong in AI.md.
- `internal_name` and `internal_org` are stable on-disk identifiers and change only under the specified rename/fork migration rules.
- Embedded content and dependencies require provenance/license review as specified in PART 2.
- Use the exact platform path and permission rules in PARTS 3–4; do not invent alternate layouts.

For complete details, see AI.md PART 2, 3, 4
