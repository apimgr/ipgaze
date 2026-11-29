# AI Assistant Rules (PART 0, 1)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Guess about requirements, names, paths, behavior, or values that can be read from the spec, repository, or a command.
- Skip the relevant AI.md PART or cross-referenced PART before implementation; modify AI.md; or treat existing code as the authority over AI.md.
- Rush, leave partial/stub work, silently ignore an issue, or claim success without checking actual results.
- Add unrequested features, patterns absent from the specification, or report-only files in place of fixes.
- Run Go build/test/run commands on the host or run application binaries locally. Use the specified Docker/Incus environment.
- Weaken authentication, TLS, CSRF, CSP, CORS, rate limits, abuse protections, validation, or least-privilege behavior to simplify UX.
- Use client-side rendering, or require JavaScript for core functionality.

## CRITICAL - ALWAYS DO

- Treat AI.md as the implementation source of truth; read the relevant PART completely before each task and follow cross-references.
- Treat IDEA.md as the product WHAT; fix IDEA.md when it contradicts AI.md. Record a genuine project-specific exception in SPEC.md only when directed by the project's rules.
- Read before editing and search before creating. Work in small, complete changes and re-check spec compliance every 3–5 changes.
- Ask only when the specification is silent/ambiguous and the answer materially changes behavior, scope, or safety. Continue independent work while clarification is pending.
- Surface discovered issues and fix them directly unless the user requested analysis only. Verify actual output before claiming completion.
- Keep user-facing documentation synchronized with behavior, including README, docs, OpenAPI, GraphQL, and CLI help.
- Preserve current user changes; keep runtime/build/test artifacts in the required project-scoped OS temp directory.
- Use `gitcommit --dir {project_dir} all` for commits; only the primary session commits/pushes. Run required test and lint gates first.

## KEY RULES SUMMARY

| Rule | Required behavior |
|---|---|
| Reading | Read project loaders and current task files, then the relevant AI.md PARTs and references. |
| Decisions | Never invent product behavior, credentials, or project values. |
| Security | Assume an internet-facing server unless explicitly scoped otherwise; preserve or strengthen controls. |
| Development | Go compilation and tests run in Docker; full OS service testing uses Incus as specified. |
| Completion | Finish all requirements, keep docs current, verify, and report any real blocker plainly. |

For complete details, see AI.md PART 0, 1
