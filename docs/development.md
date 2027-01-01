# Development

Guide for contributing to **ipgaze**.

## Prerequisites

- Docker (required for Go builds and tests)
- Make
- Git

**Note:** Go is not required locally. The Makefile runs Go commands through
`casjaysdev/go:latest` with CGO disabled.

## Getting Started

### Clone Repository

```bash
git clone https://github.com/apimgr/ipgaze.git
cd ipgaze
```

### Build

```bash
# Build debug binaries for the local platform and all supported platforms
make build
```

### Debug Build

```bash
make build
```

This creates debug binaries for the local platform and all supported platforms
in `$PROJECT_TMP_DIR/go/bin/`. Run the service in Docker; do not execute the Go
binary on the local machine.

### Run Tests

```bash
# Run the full lint, vulnerability, unit-test, coverage, and binary-check gate
make test
```

## Project Structure

```
ipgaze/
├── src/                    # Go source code
│   ├── main.go             # Entry point
│   ├── server/             # HTTP server (anonymous, public)
│   ├── config/             # Configuration (file-only, server.yml)
│   ├── geoip/              # GeoIP database manager
│   ├── scheduler/          # Built-in task scheduler
│   ├── blocklist/          # IP blocklist manager
│   └── tor/                # Tor hidden service manager
├── docker/                 # Docker files, compose files, and rootfs overlay
├── docs/                   # ReadTheDocs documentation
├── tests/                  # Test scripts
│   ├── run_tests.sh        # Test runner
│   ├── docker.sh           # Docker tests
│   ├── incus.sh            # Incus systemd and OpenRC integration tests
│   └── e2e.sh              # Docker-wrapped SSR, no-JS, and browser E2E tests
├── .github/                # GitHub Actions
├── .gitlab-ci.yml          # GitLab CI pipeline
├── .gitea/workflows/       # Gitea Actions workflows
├── .forgejo/workflows/     # Forgejo Actions workflows
└── Jenkinsfile             # Jenkins pipeline
```

## Coding Standards

### Go Style

- Follow standard Go formatting (`gofmt`)
- Use intent-revealing names
- Comments above code (never inline)
- No generic package names (`utils`, `helpers`, `common`)

### Naming Conventions

| Type | Convention | Example |
|------|------------|---------|
| Packages | lowercase, singular | `server`, `config` |
| Files | snake_case | `user_service.go` |
| Functions | PascalCase (exported) | `HandleRequest` |
| Variables | camelCase | `userCount` |
| Constants | PascalCase | `DefaultPort` |

### Error Handling

- Always check errors
- Return errors, don't panic
- Use descriptive error messages

```go
// Good
if err != nil {
    return fmt.Errorf("failed to open config: %w", err)
}

// Bad
if err != nil {
    panic(err)
}
```

## Building

### Build

```bash
make build
```

`make build` creates the local-platform binary and binaries for all eight supported
platforms in `$PROJECT_TMP_DIR/go/bin/`, with debug symbols and version metadata.

Builds for eight platforms:

- linux-amd64, linux-arm64
- darwin-amd64, darwin-arm64
- windows-amd64, windows-arm64
- freebsd-amd64, freebsd-arm64

### Release Archive

```bash
make release
```

Builds all platforms and prepares checksummed release archives under
`$PROJECT_TMP_DIR/go/release/`.

### Docker Image

```bash
make docker
```

## Testing

### Unit Tests

```bash
make test
```

### Integration Tests

The basic integration runner is Docker-only and runs as part of `make test`.
Incus systemd and OpenRC lifecycle coverage is a separate, developer-started
full-app check. `tests/incus.sh` accepts `systemd` or `openrc` when a single
service tier is needed.

```bash
./tests/incus.sh all
```

`make test` already runs the basic Docker integration tier. Use the standalone
runner below when you want to rerun that tier without the full commit gate.

```bash
./tests/run_tests.sh
```

The remote database integration test is opt-in. Point one or more of these
variables at dedicated disposable databases before running the Go tests:
`IPGAZE_TEST_POSTGRES_URL`, `IPGAZE_TEST_MYSQL_URL`, and
`IPGAZE_TEST_MSSQL_URL`. Each configured case applies the application schema,
checks a mirrored owner insert/read/delete, and uses a temporary local SQLite
cache. It leaves the standard application schema in place, so never point these
variables at a database containing production or other valuable data. With no
variables set, the remote cases are skipped.

The date/time compatibility suite is separate from `make test` and ordinary
push or pull-request jobs. Run it at least quarterly and whenever a SQL
driver, schema, or date/time mapping changes. Run it manually against
disposable local database instances with:

```bash
./tests/database_compatibility.sh
```

The script starts SQLite plus disposable libSQL, PostgreSQL, MySQL, MariaDB,
and MSSQL containers on a private run-scoped Docker network. It assigns unique
container names, generates a fresh MSSQL password for each run, and removes
the containers and network on exit. Use
`IPGAZE_DB_COMPAT_ONLY_DRIVER=postgres ./tests/database_compatibility.sh` to
rerun one remote engine while debugging; accepted values are `libsql`,
`postgres`, `mysql`, `mariadb`, and `mssql`. This suite needs Docker and does
not connect to external database endpoints. The GitHub, Gitea, and Forgejo
workflows schedule it quarterly; GitLab and Jenkins need their provider
schedule configured as described below.

For GitLab, create a pipeline schedule in **Project → Build → Pipeline
schedules** with cron `0 5 1 */3 *`, timezone `UTC`, target branch `main`,
and variable `SCHEDULE_TARGET=database-compatibility`. The `.gitlab-ci.yml`
job runs only for that scheduled pipeline. For Jenkins, enable the quarterly
`0 5 1 */3 *` timer already declared in the `Jenkinsfile`; the compatibility
stage is gated to timer-triggered builds.

### Docker Tests

```bash
./tests/docker.sh
```

### Performance Acceptance

The 500,000-connection check and 24-hour soak are opt-in, manually started, and
not part of `make test`. Run the 24-hour soak only when explicitly requested.
They use separate Docker containers with a one-million
file-descriptor limit and their own time ceilings:

```bash
./tests/performance.sh capacity
./tests/performance.sh soak
```

See [configuration](configuration.md#manual-connection-capacity-and-soak) for resource
requirements and the available `IPGAZE_PERF_*` overrides.

### Browser E2E Tests

Run the three-tier suite for server-rendered, no-JavaScript, and full browser
flows. It uses Docker for the Go test process and Chromium sidecar.

```bash
./tests/e2e.sh
```

Use `--skip-build` to reuse an existing server binary, `--quiet` to hide
individual test names, or `--run REGEX` to select tests by name. Run
`./tests/e2e.sh --help` for the option summary. The harness also accepts
`IPGAZE_E2E_BROWSER_IMAGE`, `IPGAZE_E2E_TIMEOUT`, and
`IPGAZE_E2E_CONTAINER_TIMEOUT` to configure Chromium, the Go test deadline,
and the Docker container deadline. The default Go test deadline is 35 minutes
to cover the full page, theme, language, and viewport matrix.

Check that each CI provider has the required Part 27 workflow files with:

```bash
./tests/provider_workflow_inventory.sh
```

This checks workflow inventory only. Provider workflow behavior is exercised
by the configured provider pipelines.

## Documentation

### Build Docs Locally

```bash
# Install dependencies
python -m pip install -r docs/requirements.txt

# Serve locally
mkdocs serve
```

Access at `http://localhost:8000`

### Documentation Files

- `docs/index.md` - Homepage
- `docs/installation.md` - Installation guide
- `docs/configuration.md` - Configuration reference
- `docs/api.md` - API documentation
- `docs/cli.md` - CLI reference
- `docs/admin.md` - Server administration (file-based)
- `docs/security.md` - Security model and reporting channels
- `docs/integrations.md` - API and protocol integrations
- `docs/translating.md` - Translation contribution and validation guide
- `docs/development.md` - This file

## Git Workflow

### Branches

| Branch | Purpose |
|--------|---------|
| `main` | Production-ready code |
| `feature/*` | New features |
| `fix/*` | Bug fixes |
| `release/*` | Release preparation |

### Commit Messages

Follow conventional commits:

```
feat: add reverse DNS lookup
fix: correct IPv6 parsing
docs: update API reference
refactor: simplify cache logic
test: add integration tests
```

### Pull Requests

1. Fork the repository
2. Create feature branch
3. Make changes
4. Run tests (`make test`)
5. Submit PR

## CI/CD

The project maintains equivalent build, test, security, and release pipelines
for GitHub Actions, GitLab CI, Gitea Actions, Forgejo Actions, and Jenkins.
GitLab and Jenkins runners require Docker Engine access and Python 3 for
secret-scan policy evaluation. GitLab shell runners also need `curl`, Docker
Buildx, and ARM64 binfmt support for multi-architecture release images. Set a
masked `GITLAB_TOKEN` CI variable to a project access token with API scope and
Maintainer access so scheduled devel pipelines can replace the rolling `devel`
release and tag. Go commands run in `casjaysdev/go:latest` containers.

### Workflows

| Workflow | Trigger | Description |
|----------|---------|-------------|
| `ci.yml` | Push/pull request to main, weekly schedule, or manual | Tests, lint, build, coverage, vulnerability and full-history secret scans, image scan, and action SHA policy |
| `licenses.yml` | Push/pull request to main, or manual | Dependency license check |
| `devel.yml` | Daily schedule, push to main, or manual | Eight-platform build and rolling release |
| `beta.yml` | Immutable timestamped beta tag push or manual run for an existing beta tag | Beta builds |
| `release.yml` | Version tag push or manual | Tagged releases for eight platforms |
| `docker.yml` | Main pushes, version and beta tags, daily schedule, or manual | Multi-architecture Docker image builds for amd64 and arm64 |

### Release Process

1. Update version in code
2. Create tag: `git tag v1.0.0`
3. Push tag: `git push origin v1.0.0`
4. CI builds all artifacts
5. Release created automatically

## Makefile Targets

| Target | Description |
|--------|-------------|
| `make build` | Build debug binaries for the local platform and all eight supported platforms |
| `make test` | Run lint, vulnerability, unit, coverage, and basic binary checks |
| `make release` | Build stripped production binaries and local release archives |
| `make docker` | Build the Docker image for the local platform |
| `make clean` | Remove `$PROJECT_TMP_DIR/go/bin/` and `$PROJECT_TMP_DIR/go/release/` |
| `make help` | List the supported targets; this is the default goal |

## Dependencies

The direct and indirect Go dependency set is maintained in `go.mod` and
`go.sum`. The scheduled task runner is implemented in `src/scheduler/` and
does not use an external cron library. License and attribution details are
listed in the root `LICENSE.md`.

## Troubleshooting

### Build Fails

```bash
# Clean and rebuild
make clean
make build
```

### Tests Fail

```bash
# Check Docker is running
docker ps

# Run the project test target with verbose output
make test
```

### Docker Issues

```bash
# Check that the Docker daemon is available
docker info
make docker
```

## Resources

- [Repository](https://github.com/apimgr/ipgaze)
- [Issues](https://github.com/apimgr/ipgaze/issues)
- Swagger UI (`/server/docs/swagger`)
- GraphQL UI (`/server/docs/graphql`)
