# Makefile Rules (PART 25)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Use the Makefile in CI/CD; workflows must spell out build/test/lint commands directly.
- Run Go builds or tests on the host.
- Hardcode project/repository names, organization, release version, output paths, or toolchain configuration that AI.md says to detect.
- Omit Docker cache mounts or per-target cache directory creation.
- Put build/test outputs in project root or use a fixed development output path.

## CRITICAL - ALWAYS DO

- Provide the six local targets: `build`, `test`, `release`, `docker`, `clean`, and `help`.
- Infer project name/org from Git and version from `release.txt`; embed version, commit, epoch, and official-site metadata as specified.
- Use `casjaysdev/go:latest`, `CGO_ENABLED=0`, and `GOFLAGS=-buildvcs=false` for Go targets.
- Create `GO_CACHE` and project-scoped `GO_BUILD` directories before Docker mounts; persist both caches.
- Build all 8 OS/architecture targets with exact names; release outputs are stripped and dev builds retain symbols.
- Send binaries, release artifacts, caches, and run data under the stable project temp root; keep `clean` limited to `go/bin/` and `go/release/`.

## KEY RULES SUMMARY

| Target | Purpose |
|---|---|
| `build` | Debug binaries for all required platforms and host. |
| `release` | Stripped release archives/checksums/source archive. |
| `docker` | Local multi-platform image build; do not push. |
| `test` | Dockerized vet, vulnerability scan, tests, coverage enforcement. |
| `clean` | Remove only `$PROJECT_TMP_DIR/go/bin/` and `$PROJECT_TMP_DIR/go/release/`. |
| `help` | List supported targets; the default goal. |

For complete details, see AI.md PART 25
