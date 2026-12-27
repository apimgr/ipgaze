# Docker Rules (PART 26)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never place Dockerfile or Compose files at repository root; all Compose files belong in `docker/`.
- Never copy a prebuilt host binary into an image, create app directories/users in the Dockerfile, or add a Dockerfile `USER` directive; the binary performs setup and Unix privilege drop.
- Never modify `ENTRYPOINT` or `CMD`; customize through the required minimal `entrypoint.sh`, ending with `exec`.
- Never omit required final image packages `bash`, `curl`, `tor`, `i2pd`, `tini`, `tzdata`, or `ca-certificates`; missing Tor/I2P packages are image bugs, not runtime fallback cases.
- Never set `MODE`/`DEBUG` in production Compose or bake development mode into the production image. Only `Dockerfile.dev` bakes `MODE=development`.
- `MODE=debug` is an explicit debug-mode choice that defaults the debug flag on; explicit `DEBUG` or `--debug` values, including `false`, take precedence.
- Never run production or development Compose as AI, run Compose from the checkout, or mount runtime volumes into the project. The test Compose is only run through a project-scoped temporary copy.
- Never create/commit `.env*` files, use `env_file:`, list-style environment variables, or `${VAR}` without a fallback.
- Never put Docker `LABEL` blocks in Dockerfiles; CI must apply OCI labels and multi-arch manifest annotations.

## CRITICAL - ALWAYS DO
- Use `docker/Dockerfile` as a multi-stage `casjaysdev/go:latest` builder plus `alpine:latest` runtime; root build context, copy `docker/rootfs/` overlay, binary at `/usr/local/bin/{project_name}`.
- Include `tini`, `STOPSIGNAL SIGRTMIN+3`, the prescribed HEALTHCHECK, and `ENTRYPOINT ["tini", "-p", "SIGTERM", "--", "/usr/local/bin/entrypoint.sh"]`; ensure the entrypoint finishes by `exec`-ing the app.
- Keep production Compose human-only, `:latest`, no MODE/DEBUG; dev Compose human-only, `:devel`, development/debug; test Compose automated, `:devel`, no restart, per-run TEST_RUN_NAME and free host port.
- Give production and dev stable matching compose/network/container names; test names, network, volumes, and resources are unique per run and removed by that run's cleanup.
- Mount only `./volumes/config:/config:z` and `./volumes/data:/data:z` in production (dev/test omit `:z`); runtime volumes are deployment/temp artifacts and never committed.
- Use hardcoded sane defaults; use `${VAR:-default}` only for operator-tunable values. Internal container port is always 80; production/test bind host port on `172.17.0.1`, dev binds all interfaces.
- Apply the complete OCI label set both to image builds and multi-arch manifest annotations; keep Dockerfiles free of LABEL blocks.
- Keep `.ci-tmp/` out of image contexts and CI temp data; build and scan image candidates from the specified project-scoped temp paths, not checkout-local staging.
- After each local image build and in CI, check required executables and Tor health within the specified 180-second bootstrap window; when outbound networking is absent accept `starting`/`unavailable` and print the specified skip unless `REQUIRE_OVERLAY=1`.
- Default Tor to enabled and let the binary manage Tor; keep Tor paths under the application config/data tree.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Where do definitions live? | Dockerfiles and all Compose files live under `docker/`; runtime volumes live outside the checkout. | PART 26 |
| What starts the container? | tini runs the minimal entrypoint, which `exec`s the server binary. | PART 26 |
| Which Compose file may AI run? | Only test Compose, copied to a unique temp directory with isolated resources; prefer `tests/` scripts. | PART 26, 28 |
| Where are image labels defined? | At build time, as OCI labels and manifest annotations; no Dockerfile LABEL blocks. | PART 26 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| `Toolchain stage` | The build stage that compiles the project using the prescribed image. |

## QUICK REFERENCE
- Production image defaults to production mode; dev/test explicitly enable `MODE: development` and `DEBUG: true`.
- Compose must work without `.env`; an operator may supply a private `.env` to substitute only fallback-enabled values.
- Container detection and application initialization belong to the binary; entrypoint only sets defaults/flags, starts optional helpers, then execs.
- The Docker health check is `{binary} --status`; image contract verification additionally checks Tor healthy when network access is available.

<!-- Refreshed against AI.md revision 9b6e6fd0fc7b (2026-12-27). -->

---
For complete details, see AI.md PART 26
