# CI/CD Rules (PART 27)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never use a deprecated provider, Dependabot, unpinned action, or inline tool installation.
- Never expose publish credentials to untrusted pull-request code.
- Never let a failed security, test, lint, build, or workflow-policy gate pass silently.

## CRITICAL - ALWAYS DO
- Keep GitHub, GitLab, Gitea, Forgejo, and Jenkins workflows aligned with the same required gates.
- Use the provider-appropriate toolchain image and exact pinned action/image references.
- Run secret scanning, vulnerability scanning, workflow-policy checks, tests, lint, and builds.
- Verify provider CI after pushing and resolve its failures before declaring completion.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Which Go image is default? | `casjaysdev/go:latest`; no custom build image by default. | PART 27 |
| Is a green local test enough after push? | No; inspect the provider CI run. | PART 27 |

For complete details, see AI.md PART 27
