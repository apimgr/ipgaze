# Docker Rules (PART 26)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Put Dockerfiles at repository root, copy/symlink prebuilt host binaries into the image, or add an unnecessary Go build-toolchain image.
- Run test/development Compose files from the project directory or persist their volumes in the repository.
- Run the app as root, use mutable unsafe image construction patterns, or expose ports outside the prescribed bind address.
- Put secrets in image layers, committed env files, or build arguments.

## CRITICAL - ALWAYS DO

- Keep `Dockerfile`, `Dockerfile.dev`, Compose files, and FHS rootfs overlay under `docker/`.
- Build a reproducible multi-stage image from source; compile static binaries in the build stage and copy source-built outputs (never prebuilt/symlinked host binaries).
- Include required OCI labels/annotations, tini entrypoint, health check, rootfs overlay, permissions, and non-root runtime behavior.
- Use `ghcr.io/{project_org}/{project_name}` and the prescribed release/devel tags.
- Use the dedicated project-scoped temp directory for dev/test runtime and volumes; test Compose uses tmpfs and the `{project_name}` network.
- Keep production/development/test Compose semantics and external-service behavior aligned with AI.md and actual config.

## KEY RULES SUMMARY

- Go uses the maintained `casjaysdev/go:latest` image directly; no `Dockerfile.build` unless IDEA/SPEC declares a real custom need.
- Host builds and CI build the source; `docker buildx` handles the required platforms.
- Bind app ports as `172.17.0.1:{port}:{internal}` unless AI.md defines an explicit exception.
- Runtime data/config are `/config` and `/data` in containers, backed by deployment or temp locations outside source.
- Use `.dockerignore` to exclude Git, local configs/secrets, caches, binaries, and test artifacts.

For complete details, see AI.md PART 26
