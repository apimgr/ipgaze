# CI/CD Rules (PART 27)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Invoke Makefile targets in CI or skip required test, coverage, secret, vulnerability, policy, workflow, or image checks.
- Use Dependabot, unpinned third-party actions, unsafe `pull_request_target` execution, broad permissions, or expose secrets/write tokens to fork PRs.
- Install tools inline in jobs (`apk add`, `go install`, `cargo install`, `npm install -g`) or silently downgrade failing gates.
- Push/merge without checking the real provider run; treat pending/failed CI as complete.
- Build/push/publish from untrusted PR code or produce fake checksums, SBOMs, signatures, or attestations.

## CRITICAL - ALWAYS DO

- Maintain equivalent CI for every configured provider (GitHub, GitLab, Gitea/Forgejo, Jenkins) with the required gates.
- Pin all external actions by full commit SHA with version annotations; verify maintenance, runtime, and supply-chain changes when updating pins.
- Run secret scanning and workflow-policy checks; run language dependency scans and critical/high image vulnerability scans where applicable.
- Use Renovate for dependency updates; include required release, build, security, and scheduled workflow files for this public repository.
- Follow dependency order: security checks, optional toolchain image, then CI/release workflows only after implementation and gates are ready.
- Check the triggered CI run after each push and fix failures with a normal follow-up commit.

## KEY RULES SUMMARY

| Provider | Workflow location |
|---|---|
| GitHub | `.github/workflows/` |
| GitLab | `.gitlab-ci.yml` |
| Gitea | `.gitea/workflows/` |
| Forgejo | `.forgejo/workflows/` |
| Jenkins | `Jenkinsfile` |

- Go CI uses `casjaysdev/go:latest` directly; CI contains explicit commands, not Make.
- CI coverage threshold comes from IDEA.md; default is 60% if absent.
- Release workflows validate ownership of tags, publish checksums, release notes, SBOM, and provenance as required.
- Local validation is not a substitute for real provider CI.

For complete details, see AI.md PART 27
