# Makefile Rules (PART 25)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never make CI call `make` when AI.md requires provider-native explicit steps.
- Never build or test Go code on the host.
- Never write generated binaries, coverage, or runtime data into the repository.
- Never add Makefile targets beyond `build`, `test`, `release`, `docker`, `clean`, and `help`; `help` is the default and there is no `all` target.
- Never let local `release` tag, push, publish, or reuse debug binaries; it creates fresh production artifacts only.
- Never use `release.txt` or `VERSION` in CI/CD; CI versions come from the triggering tag or built commit.
- Never create or infer `site.txt`; it is optional user-supplied public-site metadata.

## CRITICAL - ALWAYS DO
- Keep exactly six targets: `build`, `test`, `release`, `docker`, `clean`, `help`; `clean` removes only project temp `go/bin/` and `go/release/` and `help` builds nothing.
- Build and test Go inside `casjaysdev/go:latest`; explicitly set `CGO_ENABLED=0` and `GOFLAGS=-buildvcs=false`, with persistent project-scoped module/build caches.
- Use the one canonical project Go module/build cache location in every local container; test runs, CI jobs, and E2E runs must not create per-run cache copies.
- Put debug outputs in `$PROJECT_TMP_DIR/go/bin/` and fresh production outputs, version metadata, source archive, and checksums in `$PROJECT_TMP_DIR/go/release/`.
- Make `build` produce debug binaries with symbols, DWARF, and optimization/inlining disabled; make `release` produce stripped, optimized binaries for all 8 OS/architecture targets and optional CLI/agent binaries.
- Make `test` run vet, staticcheck, govulncheck, shell checks for test scripts, unit tests with at least 60% coverage (higher IDEA.md override only), then the basic binary checks.
- Make `docker` build only the host platform using `docker buildx` and `docker/Dockerfile`, load locally, and never push.
- Resolve local VERSION from explicit user environment override, non-empty `release.txt`, then short commit ID (or `devel` outside Git); AI agents never set VERSION.
- Embed Version, CommitID, BuildEpoch, OfficialSite; derive BuildDate in UTC at process start. Keep OfficialSite empty unless supplied by `site.txt` or `OFFICIAL_SITE`.
- Normalize stable `MAJOR.MINOR.PATCH` and SemVer beta tags with optional leading `v` or `V`; beta timestamp tags, `devel`, and other text tags have no `v`.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Is Makefile the CI interface? | No; CI spells out the required commands. | PART 25, 27 |
| What does `make release` do? | Builds fresh production artifacts locally; it never tags or publishes. | PART 25 |
| What is the default goal? | `help`, which lists only the six allowed targets. | PART 25 |
| What version source wins locally? | Explicit user `VERSION`, then non-empty root `release.txt`, then short Git commit ID or `devel`. | PART 13, 25 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| `Project temp root` | The project-scoped temporary directory outside the checkout. |

## QUICK REFERENCE
- Platform matrix: Linux, Darwin, Windows, FreeBSD × amd64 and arm64; Windows names end in `.exe`; no `-musl` suffix.
- Stable tags accept `v`, `V`, or no prefix; SemVer beta tags accept the same, while `YYYYMMDDHHMMSS-beta` stays unprefixed.
- `release.txt` is optional local-build input only; `site.txt` is optional public metadata and must never be guessed.
- `make test` is local development verification, not a substitute for provider-specific CI security jobs.
- Never copy/symlink local debug binaries into system paths; run validation inside the specified disposable container/test flow.

<!-- Refreshed against AI.md revision 10ad20548e6a (2026-12-27). -->

---
For complete details, see AI.md PART 25
