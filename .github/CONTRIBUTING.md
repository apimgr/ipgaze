# Contributing to ipgaze

Thank you for your interest in contributing to ipgaze, a public IP lookup service with an echoip-compatible API.

## Local Setup

All builds run inside Docker — no local Go installation required.

```bash
git clone https://github.com/apimgr/ipgaze.git
cd ipgaze

# Build both server and client binaries for all 8 platforms
make build

# Run lint, vulnerability, unit, coverage, and basic binary checks
make test

# Run full service lifecycle checks in Incus when needed
./tests/incus.sh

# Build and serve documentation
python -m pip install -r docs/requirements.txt
mkdocs serve
```

## Branch and PR Workflow

- `main` — stable, protected branch; all changes require a pull request
- Feature branches: `feat/short-description`
- Bug fix branches: `fix/short-description`
- All PRs must pass build, test, lint, and security checks before merge
- Direct pushes to `main` are not permitted except for emergency maintainer bypasses

## What Needs Tests and Docs

Every code change must:
- Include or update `*_test.go` tests alongside changed source files
- Update `docs/` pages when any user-facing, admin-facing, operator-facing, or API-facing behavior changes
- Update `IDEA.md` when features or data models change
- Keep `README.md` current with usage/installation changes

## Translation Contributions

See the [translation guide](../docs/translating.md) for locale files, key and
placeholder rules, review steps, and language credits.

## Security Vulnerabilities

**Do not open a public GitHub issue for security vulnerabilities.**

Use [GitHub Private Vulnerability Reporting](https://github.com/apimgr/ipgaze/security/advisories/new)
as the primary channel. The email address `apimgr@casjay.pro` is a secondary
contact and may be copied on a report; do not use it instead of the private
reporting flow. Reports from mirrors should go to the GitHub origin repository.

See [`.github/SECURITY.md`](SECURITY.md) and [`/.well-known/security.txt`](https://ifcfg.us/.well-known/security.txt) for the full disclosure process.
