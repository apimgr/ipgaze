# CI/CD Rules (PART 27)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never use Makefile targets, install tooling inline, rely on a runner-host Docker daemon for Go builds, or bind runner-host cache paths in provider workflows. Jenkins is the specified Docker-toolchain exception.
- Never use unpinned third-party GitHub/Gitea/Forgejo actions or unpinned third-party GitLab/Jenkins images; pin images by digest except maintained `casjaysdev/go:latest`.
- Never expose publishing credentials to fork PR code or trust fork-controlled Jenkinsfiles; Jenkins fork discovery uses Trust: Nobody.
- Never let older main pushes cancel tag builds or different release refs; concurrency is scoped to the exact ref/channel as specified.
- Never run `release.txt` or local `VERSION` precedence in CI; never publish devel platform binaries as a container image, or build `:devel` outside its dedicated image job/stage.
- Never filter a workflow/job used as a required check without providing a stable path-independent required status.
- Never allow failed secret scan, workflow policy, vulnerability scan, image scan, lint, test, or build gates to pass silently.

## CRITICAL - ALWAYS DO
- Ship equivalent CI/CD for all five providers: GitHub Actions, Gitea Actions, Forgejo Actions, GitLab CI, and Jenkins; their native config paths and trigger behavior must match the spec.
- The `docs.yml` GitHub Pages workflow is the documented provider exception: only GitHub has it, its MkDocs build always runs for docs changes/manual dispatch, and upload/deploy require `DOCS_PAGES == 'true'`.
- Run Go toolchain jobs in `casjaysdev/go:latest`, set `CGO_ENABLED=0` and `GOFLAGS=-buildvcs=false`, and use canonical job-container cache paths; builds must work cold.
- Set VERSION, COMMIT_ID, and BUILD_EPOCH in artifact/image workflows; derive UTC BUILD_DATE from BUILD_EPOCH for image metadata only. Stable tags are `MAJOR.MINOR.PATCH` with optional `v` or `V`; beta tags are timestamp-beta or semantic-version-beta tags with optional `v` or `V`; devel uses the built commit.
- Run lint, unit tests with at least 60% coverage, explicit build gates, secret scanning, workflow-policy enforcement, vulnerability scanning, and conditional image scanning. Keep schedule runs focused on security jobs (plus scheduled devel/image jobs in their own workflows).
- Secret-scan the correct commit range for push/PR and full history for schedule/new-branch/manual runs; block verified and unknown results on range scans, verified on full-history scans, with the documented exclusion list.
- Pin all third-party actions to full 40-character SHAs. Container jobs on GitHub/Gitea/Forgejo set `options: "--user 0:0"`.
- Build stable, beta, and devel binaries across all 8 OS/architecture targets with explicit flags; release jobs package source, SBOM, checksums, and version metadata as required.
- Build/publish multi-arch images for linux/amd64 and linux/arm64. Stable/beta/commit tags follow PART 27; the dedicated `build-devel`/equivalent builds `docker/Dockerfile.dev` only on main and daily schedule.
- For documentation-only changes, honor provider filtering/`[skip ci]` policy while retaining local verification gates; never make a filtered job a required check.
- After a push, inspect the provider CI run and resolve failures before completion.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Which Go image is default? | `casjaysdev/go:latest`; no custom build image by default. | PART 27 |
| Is a green local test enough after push? | No; inspect the provider CI run. | PART 27 |
| Which providers must have files? | GitHub, GitLab, Gitea, Forgejo, and Jenkins. | PART 27 |
| What is the devel binary version? | The short ID of the commit being built; rolling tag is `devel`. | PART 25, 27 |
| What does a merge to main publish? | CI/devel platform binaries and Docker artifacts as specified; PRs never publish. | PART 27 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| `Trusted workflow` | A provider workflow whose permissions, actions, and secrets match the event trust level. |

## QUICK REFERENCE
- GitHub/Gitea/Forgejo: `ci.yml`, `release.yml`, `beta.yml`, `devel.yml`, and `docker.yml`; GitLab: `.gitlab-ci.yml`; Jenkins: root `Jenkinsfile`.
- GitHub/Gitea/Forgejo CI security jobs include secret-scan, workflow-policy, vulnerability scan, and conditional image scan; weekly scans use full history.
- Stable release tags are `X.Y.Z`, `vX.Y.Z`, or `VX.Y.Z`; beta tags are `YYYYMMDDHHMMSS-beta`, `X.Y.Z-beta`, `vX.Y.Z-beta`, or `VX.Y.Z-beta`; devel release identity is the short built commit ID.
- GitLab scheduled binary release jobs require `SCHEDULE_TARGET=binary`; the Docker devel schedule requires `SCHEDULE_TARGET=image`.
- CI does not run Makefile. Build artifacts directly with explicit Go flags; the CI compile gate uses the toolchain container's own platform.
- GitLab/Jenkins must preserve the same scan contract, coverage floor, eight-platform matrix, release asset set, and standard/devel image separation.

<!-- Refreshed against AI.md revision 9b6e6fd0fc7b (2026-12-27). -->

---
For complete details, see AI.md PART 27
