#!/usr/bin/env bash
# @@License : WTFPL
# Manual date/time and database compatibility checks (AI.md PART 10).
set -euo pipefail
umask 077

DATABASE_COMPAT_ROOT="$(cd -- "${BASH_SOURCE[0]%/*}/.." && pwd)"
DATABASE_COMPAT_PROJECT_TMP="${PROJECT_TMP_DIR:-${TMPDIR:-$HOME/.local/tmp}/apimgr/ipgaze}"
DATABASE_COMPAT_RUNS="$DATABASE_COMPAT_PROJECT_TMP/runs"
DATABASE_COMPAT_TEMP=""
DATABASE_COMPAT_GOMOD="$DATABASE_COMPAT_PROJECT_TMP/go/mod"
DATABASE_COMPAT_GOCACHE="$DATABASE_COMPAT_PROJECT_TMP/go/build"
DATABASE_COMPAT_CONTAINER="ipgaze-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"

__cleanup() {
  local status=$?
  local cleanup_status=0
  trap - EXIT INT TERM
  if command -v docker >/dev/null 2>&1 && docker container inspect "$DATABASE_COMPAT_CONTAINER" >/dev/null 2>&1; then
    docker stop --time 10 "$DATABASE_COMPAT_CONTAINER" >/dev/null 2>&1 || cleanup_status=1
    docker rm -v "$DATABASE_COMPAT_CONTAINER" >/dev/null 2>&1 || cleanup_status=1
  fi
  if [[ -n "$DATABASE_COMPAT_TEMP" && -d "$DATABASE_COMPAT_TEMP" && ! -L "$DATABASE_COMPAT_TEMP" ]]; then
    if [[ "$DATABASE_COMPAT_TEMP" == "$DATABASE_COMPAT_RUNS/ipgaze-db-compat-"* ]]; then
      if ! rm -r -- "$DATABASE_COMPAT_TEMP"; then
        printf 'ERROR: failed to remove temporary directory %s\n' "$DATABASE_COMPAT_TEMP" >&2
        status=1
      fi
    else
      printf 'ERROR: refusing to clean unexpected path %s\n' "$DATABASE_COMPAT_TEMP" >&2
      cleanup_status=1
    fi
  fi
  if [[ "$status" -eq 0 && "$cleanup_status" -ne 0 ]]; then
    status=$cleanup_status
  fi
  exit "$status"
}
trap __cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ "$#" -ne 0 ]]; then
  printf 'Usage: %s\n' "${BASH_SOURCE[0]}" >&2
  exit 2
fi
if [[ "$(uname -s)" != Linux ]]; then
  printf 'ERROR: Docker host networking is required; run this manual suite on Linux\n' >&2
  exit 69
fi
if ! command -v docker >/dev/null 2>&1; then
  printf 'ERROR: Docker is required for the database compatibility suite\n' >&2
  exit 69
fi

mkdir -p "$DATABASE_COMPAT_RUNS" "$DATABASE_COMPAT_GOMOD" "$DATABASE_COMPAT_GOCACHE"
DATABASE_COMPAT_TEMP="$(mktemp -d "$DATABASE_COMPAT_RUNS/ipgaze-db-compat-XXXXXX")"
chmod 0700 "$DATABASE_COMPAT_TEMP"

DATABASE_COMPAT_ARGS=(
  timeout -k 30 3600 docker run --rm --no-healthcheck --network host
  --name "$DATABASE_COMPAT_CONTAINER"
  -v "$DATABASE_COMPAT_ROOT:/app:ro"
  -v "$DATABASE_COMPAT_TEMP:/compat-temp"
  -v "$DATABASE_COMPAT_GOMOD:/usr/local/share/go/pkg/mod"
  -v "$DATABASE_COMPAT_GOCACHE:/usr/local/share/go/cache"
  -w /app
  -e CGO_ENABLED=0
  -e GOFLAGS=-buildvcs=false
  -e GOMODCACHE=/usr/local/share/go/pkg/mod
  -e GOCACHE=/usr/local/share/go/cache
  -e TMPDIR=/compat-temp
)
for DATABASE_COMPAT_NAME in \
  IPGAZE_DB_COMPAT_LIBSQL_URL IPGAZE_DB_COMPAT_POSTGRES_URL \
  IPGAZE_DB_COMPAT_MYSQL_URL IPGAZE_DB_COMPAT_MSSQL_URL \
  IPGAZE_DB_COMPAT_REQUIRE_LIBSQL IPGAZE_DB_COMPAT_REQUIRE_POSTGRES \
  IPGAZE_DB_COMPAT_REQUIRE_MYSQL IPGAZE_DB_COMPAT_REQUIRE_MSSQL; do
  if [[ -n "${!DATABASE_COMPAT_NAME:-}" ]]; then
    DATABASE_COMPAT_ARGS+=(-e "$DATABASE_COMPAT_NAME")
  fi
done
DATABASE_COMPAT_ARGS+=(
  casjaysdev/go:latest
  go test -v -tags=database_compatibility ./src/security -run '^TestDatabaseCompatibilityManual$' -count=1
)
"${DATABASE_COMPAT_ARGS[@]}"
