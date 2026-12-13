# Docker Rules (PART 26)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never copy or symlink prebuilt host binaries into an image.
- Never install unpinned build tools ad hoc or run as root in the final image without specification.
- Never put secrets, runtime volumes, or project test data in the image source tree.
- Never use a health check or entrypoint that masks a failed application process.

## CRITICAL - ALWAYS DO
- Use the prescribed multi-stage build, `casjaysdev/go:latest` toolchain, OCI labels, init handling, and permissions.
- Keep production, development, and test Compose files aligned with their distinct roles.
- Use project-scoped temporary paths for test volumes and remove task-created resources afterward.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| How are binaries built for images? | In the declared toolchain stage, never copied from host. | PART 26 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| `Toolchain stage` | The build stage that compiles the project using the prescribed image. |

## QUICK REFERENCE
- Build from source in the declared stage and keep runtime permissions, volumes, health checks, and entrypoint behavior explicit.

---
For complete details, see AI.md PART 26
