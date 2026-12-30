#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612291628-git
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
# @@License          :  WTFPL
# @@ReadME           :  tests/database_compatibility.sh
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Tuesday, December 29, 2026 16:28 EST
# @@File             :  database_compatibility.sh
# @@Description      :  Run disposable database compatibility checks.
# @@Changelog        :  Added isolated disposable database engine coverage.
# @@TODO             :  None
# @@Other            :  Implements AI.md PART 10 manual compatibility checks.
# @@Resource         :  None
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC2034
VERSION="202612291659-git"
set -euo pipefail
umask 077

DATABASE_COMPAT_ROOT="$(cd -- "${BASH_SOURCE[0]%/*}/.." && pwd)"
DATABASE_COMPAT_PROJECT_TMP="${PROJECT_TMP_DIR:-${TMPDIR:-$HOME/.local/tmp}/apimgr/ipgaze}"
DATABASE_COMPAT_RUNS="$DATABASE_COMPAT_PROJECT_TMP/runs"
DATABASE_COMPAT_TEMP=""
DATABASE_COMPAT_NETWORK=""
DATABASE_COMPAT_GOMOD="$DATABASE_COMPAT_PROJECT_TMP/go/mod"
DATABASE_COMPAT_GOCACHE="$DATABASE_COMPAT_PROJECT_TMP/go/build"
DATABASE_COMPAT_RUN_ID="$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
DATABASE_COMPAT_CURRENT_CONTAINER=""
DATABASE_COMPAT_MSSQL_PASSWORD="Aa1!$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
declare -a DATABASE_COMPAT_CONTAINERS=()

__cleanup() {
  local status=$?
  local cleanup_status=0
  trap - EXIT INT TERM
  for DATABASE_COMPAT_NAME in "${DATABASE_COMPAT_CONTAINERS[@]}"; do
    if command -v docker >/dev/null 2>&1 && docker container inspect "$DATABASE_COMPAT_NAME" >/dev/null 2>&1; then
      if [[ "$(docker inspect --format '{{.State.Running}}' "$DATABASE_COMPAT_NAME" 2>/dev/null || true)" == true ]]; then
        docker stop --time 10 "$DATABASE_COMPAT_NAME" >/dev/null 2>&1 || {
          printf 'ERROR: failed to stop database compatibility container %s\n' "$DATABASE_COMPAT_NAME" >&2
          cleanup_status=1
        }
      fi
      if docker container inspect "$DATABASE_COMPAT_NAME" >/dev/null 2>&1; then
        docker rm -v "$DATABASE_COMPAT_NAME" >/dev/null 2>&1 || {
          printf 'ERROR: failed to remove database compatibility container %s\n' "$DATABASE_COMPAT_NAME" >&2
          cleanup_status=1
        }
      fi
    fi
  done
  if [[ -n "$DATABASE_COMPAT_NETWORK" ]] && docker network inspect "$DATABASE_COMPAT_NETWORK" >/dev/null 2>&1; then
    docker network rm "$DATABASE_COMPAT_NETWORK" >/dev/null || {
      printf 'ERROR: failed to remove database compatibility network %s\n' "$DATABASE_COMPAT_NETWORK" >&2
      cleanup_status=1
    }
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
if ! command -v docker >/dev/null 2>&1; then
  printf 'ERROR: Docker is required for the database compatibility suite\n' >&2
  exit 69
fi

mkdir -p "$DATABASE_COMPAT_RUNS" "$DATABASE_COMPAT_GOMOD" "$DATABASE_COMPAT_GOCACHE"
DATABASE_COMPAT_TEMP="$(mktemp -d "$DATABASE_COMPAT_RUNS/ipgaze-db-compat-XXXXXX")"
chmod 0700 "$DATABASE_COMPAT_TEMP"
DATABASE_COMPAT_NETWORK="ipgaze-${DATABASE_COMPAT_RUN_ID}-compat"
timeout -k 30 60 docker network create "$DATABASE_COMPAT_NETWORK" >/dev/null

__start_database_container() {
  local suffix="$1"
  shift
  DATABASE_COMPAT_CURRENT_CONTAINER="ipgaze-${DATABASE_COMPAT_RUN_ID}-${suffix}"
  timeout -k 30 900 docker run -d --rm --network "$DATABASE_COMPAT_NETWORK" --name "$DATABASE_COMPAT_CURRENT_CONTAINER" "$@" >/dev/null
  DATABASE_COMPAT_CONTAINERS+=("$DATABASE_COMPAT_CURRENT_CONTAINER")
}

__wait_for_mysql_database() {
  local container="$1"
  local client="$2"
  for ((attempt = 0; attempt < 120; attempt++)); do
    if [[ "$(timeout -k 3 3 docker exec "$container" "$client" --protocol=socket -uroot -Nse "SELECT 1 FROM INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME='ipgaze'" 2>/dev/null || true)" == 1 ]]; then
      return 0
    fi
    sleep 2
  done
  printf 'ERROR: database container %s did not initialize the ipgaze database\n' "$container" >&2
  return 1
}

__run_database_compatibility() {
  local DATABASE_COMPAT_DRIVER="$1"
  local DATABASE_COMPAT_URL DATABASE_COMPAT_UPPER DATABASE_COMPAT_EXIT DATABASE_COMPAT_OOM
  local DATABASE_COMPAT_LOG_FILE DATABASE_COMPAT_STATUS_FILE DATABASE_COMPAT_TEST_STATUS
  local DATABASE_COMPAT_DATABASE_CONTAINER
  case "$DATABASE_COMPAT_DRIVER" in
    postgres)
      __start_database_container postgres \
        --memory=512m --cpus=1 \
        --env POSTGRES_HOST_AUTH_METHOD=trust \
        postgres:17-alpine
      ;;
    mysql)
      __start_database_container mysql \
        --memory=768m --cpus=1 \
        --env MYSQL_ALLOW_EMPTY_PASSWORD=yes \
        --env MYSQL_DATABASE=ipgaze \
        mysql:8.4
      __wait_for_mysql_database "$DATABASE_COMPAT_CURRENT_CONTAINER" mysql
      ;;
    mariadb)
      __start_database_container mariadb \
        --memory=768m --cpus=1 \
        --env MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=yes \
        --env MARIADB_DATABASE=ipgaze \
        mariadb:11.4
      __wait_for_mysql_database "$DATABASE_COMPAT_CURRENT_CONTAINER" mariadb
      ;;
    libsql)
      __start_database_container libsql \
        --memory=512m --cpus=1 \
        --env SQLD_NODE=standalone \
        ghcr.io/tursodatabase/libsql-server:latest
      ;;
    mssql)
      __start_database_container mssql \
        --memory=2g --cpus=2 \
        --env ACCEPT_EULA=Y \
        --env MSSQL_PID=Developer \
        --env "MSSQL_SA_PASSWORD=$DATABASE_COMPAT_MSSQL_PASSWORD" \
        mcr.microsoft.com/mssql/server:2022-latest
      ;;
    *)
      printf 'ERROR: unsupported database compatibility driver %s\n' "$DATABASE_COMPAT_DRIVER" >&2
      return 2
      ;;
  esac

  DATABASE_COMPAT_DATABASE_CONTAINER="$DATABASE_COMPAT_CURRENT_CONTAINER"
  DATABASE_COMPAT_DATABASE_IP="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$DATABASE_COMPAT_DATABASE_CONTAINER")"
  if [[ -z "$DATABASE_COMPAT_DATABASE_IP" ]]; then
    printf 'ERROR: database container %s has no compatibility network address\n' "$DATABASE_COMPAT_DATABASE_CONTAINER" >&2
    return 1
  fi
  case "$DATABASE_COMPAT_DRIVER" in
    postgres) DATABASE_COMPAT_URL="postgres://postgres@${DATABASE_COMPAT_DATABASE_IP}:5432/postgres?sslmode=disable" ;;
    mysql | mariadb) DATABASE_COMPAT_URL="mysql://root@${DATABASE_COMPAT_DATABASE_IP}:3306/ipgaze?parseTime=true" ;;
    libsql) DATABASE_COMPAT_URL="http://${DATABASE_COMPAT_DATABASE_IP}:8080" ;;
    mssql) DATABASE_COMPAT_URL="sqlserver://sa:${DATABASE_COMPAT_MSSQL_PASSWORD}@${DATABASE_COMPAT_DATABASE_IP}:1433?database=master&encrypt=disable" ;;
  esac
  DATABASE_COMPAT_UPPER="${DATABASE_COMPAT_DRIVER^^}"
  DATABASE_COMPAT_RUNNER_CONTAINER="ipgaze-${DATABASE_COMPAT_RUN_ID}-runner-${DATABASE_COMPAT_DRIVER}"
  # Positional arguments expand inside the container shell after Docker starts.
  # shellcheck disable=SC2016
  DATABASE_COMPAT_ARGS=(
    timeout -k 30 3600 docker run -d --no-healthcheck --network "$DATABASE_COMPAT_NETWORK"
    --name "$DATABASE_COMPAT_RUNNER_CONTAINER"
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
    -e "IPGAZE_DB_COMPAT_ONLY_DRIVER=$DATABASE_COMPAT_DRIVER"
    -e "IPGAZE_DB_COMPAT_ALLOWED_HOST=$DATABASE_COMPAT_DATABASE_IP"
    -e "IPGAZE_DB_COMPAT_${DATABASE_COMPAT_UPPER}_URL=$DATABASE_COMPAT_URL"
    -e "IPGAZE_DB_COMPAT_REQUIRE_${DATABASE_COMPAT_UPPER}=1"
    casjaysdev/go:latest
    sh -c 'set +e; printf "starting compatibility test\n" >"$1"; go test -v -tags=database_compatibility ./src/security -run "^TestDatabaseCompatibilityManual$" -count=1 >>"$1" 2>&1; status=$?; printf "%s\n" "$status" >"$2"; exit "$status"'
    database-compat
    "/compat-temp/${DATABASE_COMPAT_DRIVER}.log"
    "/compat-temp/${DATABASE_COMPAT_DRIVER}.status"
  )
  "${DATABASE_COMPAT_ARGS[@]}" >/dev/null
  DATABASE_COMPAT_CONTAINERS+=("$DATABASE_COMPAT_RUNNER_CONTAINER")
  DATABASE_COMPAT_EXIT="$(timeout -k 30 3600 docker wait "$DATABASE_COMPAT_RUNNER_CONTAINER")"
  DATABASE_COMPAT_OOM="$(docker inspect --format '{{.State.OOMKilled}}' "$DATABASE_COMPAT_RUNNER_CONTAINER")"
  DATABASE_COMPAT_LOG_FILE="$DATABASE_COMPAT_TEMP/${DATABASE_COMPAT_DRIVER}.log"
  DATABASE_COMPAT_STATUS_FILE="$DATABASE_COMPAT_TEMP/${DATABASE_COMPAT_DRIVER}.status"
  DATABASE_COMPAT_TEST_STATUS="$DATABASE_COMPAT_EXIT"
  if [[ -r "$DATABASE_COMPAT_STATUS_FILE" ]]; then
    IFS= read -r DATABASE_COMPAT_TEST_STATUS <"$DATABASE_COMPAT_STATUS_FILE"
  fi
  if [[ -r "$DATABASE_COMPAT_LOG_FILE" ]]; then
    cat -- "$DATABASE_COMPAT_LOG_FILE"
  fi
  if [[ ! -r "$DATABASE_COMPAT_STATUS_FILE" && "$DATABASE_COMPAT_EXIT" -ne 0 ]]; then
    docker inspect --format 'runner state={{json .State}} path={{json .Path}} args={{json .Args}}' "$DATABASE_COMPAT_RUNNER_CONTAINER" >&2
    docker logs "$DATABASE_COMPAT_RUNNER_CONTAINER" >&2 || true
  fi
  docker rm -v "$DATABASE_COMPAT_RUNNER_CONTAINER" >/dev/null
  if [[ ! "$DATABASE_COMPAT_TEST_STATUS" =~ ^[0-9]+$ || "$DATABASE_COMPAT_TEST_STATUS" -ne 0 ]]; then
    printf 'ERROR: %s compatibility test exited with status %s (container status %s, OOMKilled=%s)\n' "$DATABASE_COMPAT_DRIVER" "$DATABASE_COMPAT_TEST_STATUS" "$DATABASE_COMPAT_EXIT" "$DATABASE_COMPAT_OOM" >&2
    return 1
  fi
  docker stop --time 10 "$DATABASE_COMPAT_DATABASE_CONTAINER" >/dev/null || {
    printf 'ERROR: failed to stop database compatibility container %s\n' "$DATABASE_COMPAT_DATABASE_CONTAINER" >&2
    return 1
  }
}

DATABASE_COMPAT_DRIVERS=(libsql postgres mysql mariadb mssql)
if [[ -n "${IPGAZE_DB_COMPAT_ONLY_DRIVER:-}" ]]; then
  DATABASE_COMPAT_DRIVERS=("$IPGAZE_DB_COMPAT_ONLY_DRIVER")
fi
for DATABASE_COMPAT_DRIVER in "${DATABASE_COMPAT_DRIVERS[@]}"; do
  __run_database_compatibility "$DATABASE_COMPAT_DRIVER"
done

# - - - - - - - - - - - - - - - - - - - - - - - - -
# ex: ts=2 sw=2 et filetype=sh
