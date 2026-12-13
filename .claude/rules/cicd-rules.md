# CI/CD Rules (PART 27)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never use a deprecated provider, Dependabot, unpinned action, or inline tool installation.
- Never expose publish credentials to untrusted pull-request code.
- Never let a failed security, test, lint, build, or workflow-policy gate pass silently.

## CRITICAL - ALWAYS DO
- Keep GitHub, GitLab, Gitea, Forgejo, and Jenkins workflows aligned with their provider-specific required gates and pinned supply chain.
- Use the provider-appropriate toolchain image and exact pinned action/image references.
- Run secret scanning, vulnerability scanning, workflow-policy checks, tests, lint, and builds.
- Verify provider CI after pushing and resolve its failures before declaring completion.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Which Go image is default? | `casjaysdev/go:latest`; no custom build image by default. | PART 27 |
| Is a green local test enough after push? | No; inspect the provider CI run. | PART 27 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| `Trusted workflow` | A provider workflow whose permissions, actions, and secrets match the event trust level. |

## QUICK REFERENCE
- Run provider-native checks, pin third-party actions, and verify every applicable post-push CI run.

---
For complete details, see AI.md PART 27
