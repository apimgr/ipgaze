# Makefile Rules (PART 25)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Use the Makefile in CI/CD; workflows must spell out build/test/lint commands directly.
- Run Go builds or tests on the host.
- Hardcode project/repository names, organization, release version, output paths, or toolchain configuration that AI.md says to detect.
- Omit Docker cache mounts or per-target cache directory creation.
- Put build/test outputs in project root or use a fixed development output path.

## CRITICAL - ALWAYS DO

- Provide the standard local targets: `build`, `release`, `docker`, `test`, `dev`, and `clean`.
- Infer project name/org from Git and version from `release.txt`; embed version, commit, epoch, and official-site metadata as specified.
- Use `casjaysdev/go:latest`, `CGO_ENABLED=0`, and `GOFLAGS=-buildvcs=false` for Go targets.
- Create `GO_CACHE` and project-scoped `GO_BUILD` directories before Docker mounts; persist both caches.
- Build all 8 OS/architecture targets with exact names; release outputs are stripped and dev builds retain symbols.
- Send dev binaries and test artifacts to the specified temp/output paths; keep `clean` limited to project build artifacts.

## KEY RULES SUMMARY

| Target | Purpose |
|---|---|
| `build` | Debug binaries for all required platforms and host. |
| `release` | Stripped release archives/checksums/source archive. |
| `docker` | Local multi-platform image build; do not push. |
| `test` | Dockerized vet, vulnerability scan, tests, coverage enforcement. |
| `dev` | Quick host-platform build in a project-scoped temp directory. |
| `clean` | Remove only generated `binaries/` and `releases/`. |

For complete details, see AI.md PART 25
