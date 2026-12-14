#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202611302220-git
# @@Author           :  apimgr
# @@Contact          :  apimgr@casjay.pro
# @@License          :  WTFPL
# @@ReadME           :  tests/performance.sh --help
# @@Copyright        :  Copyright: (c) 2026 apimgr
# @@Created          :  Monday, November 30, 2026 21:45 EST
# @@File             :  tests/performance.sh
# @@Description      :  Run an explicitly selected connection-capacity acceptance check.
# @@Changelog        :  Add explicit performance script in place of extra Makefile targets.
# @@TODO             :  none
# @@Other            :  Capacity and 24-hour soak runs are never routine gates.
# @@Resource         :  AI.md PART 1, PART 25, PART 28
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
set -eo pipefail

VERSION="202611302220-git"

IPGAZE_PERF_ROOT="$(cd -- "${BASH_SOURCE[0]%/*}/.." && pwd)"
IPGAZE_PERF_NAME="$(sed -n 's/^project_name:[[:space:]]*//p' "$IPGAZE_PERF_ROOT/IDEA.md" | head -n1)"
IPGAZE_PERF_ORG="$(sed -n 's/^project_org:[[:space:]]*//p' "$IPGAZE_PERF_ROOT/IDEA.md" | head -n1)"
IPGAZE_PERF_INTERNAL="$(sed -n 's/^internal_name:[[:space:]]*//p' "$IPGAZE_PERF_ROOT/IDEA.md" | head -n1)"
IPGAZE_PERF_TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}"
IPGAZE_PERF_PROJECT_TMP="${PROJECT_TMP_DIR:-$IPGAZE_PERF_TMP_ROOT/$IPGAZE_PERF_ORG/$IPGAZE_PERF_INTERNAL}"
IPGAZE_PERF_GO_CACHE="${GO_CACHE:-$IPGAZE_PERF_PROJECT_TMP/go/mod}"
IPGAZE_PERF_GO_BUILD="${GO_BUILD:-$IPGAZE_PERF_PROJECT_TMP/go/build}"
IPGAZE_PERF_CONNECTIONS="${IPGAZE_PERF_CONNECTIONS:-500000}"
IPGAZE_PERF_MEMORY="${IPGAZE_PERF_MEMORY:-32g}"
IPGAZE_PERF_CPUS="${IPGAZE_PERF_CPUS:-16}"
IPGAZE_PERF_CPU_SHARES="${IPGAZE_PERF_CPU_SHARES:-512}"
IPGAZE_PERF_CONTAINER=""
IPGAZE_PERF_RUN_ID=""
IPGAZE_PERF_RUN_DIR=""

__usage() {
  cat <<'EOF'
Usage: tests/performance.sh capacity|soak

Runs one explicitly selected HTTP/1.1 connection-capacity check in Docker.
The soak mode holds 500,000 connections for 24 hours and is opt-in.

Modes:
  capacity  One-minute acceptance check (override with IPGAZE_PERF_HOLD)
  soak      Separate 24-hour soak (run only when explicitly requested)

Environment overrides:
  IPGAZE_PERF_CONNECTIONS       Connection count (default 500000)
  IPGAZE_PERF_HOLD              Capacity hold duration (default 1m)
  IPGAZE_PERF_IDLE_TIMEOUT      Capacity idle timeout (default 120s)
  IPGAZE_PERF_SOAK_HOLD         Soak hold duration (default 24h)
  IPGAZE_PERF_SOAK_IDLE_TIMEOUT Soak idle timeout (default 25h)
  IPGAZE_PERF_TIMEOUT           Capacity container timeout in seconds (default 3600)
  IPGAZE_PERF_SOAK_TIMEOUT      Soak container timeout in seconds (default 90000)
  IPGAZE_PERF_MEMORY            Docker memory limit (default 32g)
  IPGAZE_PERF_CPUS              Docker CPU limit (default 16)
  IPGAZE_PERF_CPU_SHARES        Docker CPU shares (default 512)
EOF
}

__cleanup() {
  local status=$?
  local IPGAZE_PERF_CONTAINER_INFO
  local IPGAZE_PERF_CONTAINER_ID
  local IPGAZE_PERF_CONTAINER_RUN_ID
  set +e
  if [ -n "$IPGAZE_PERF_CONTAINER" ] && [ -n "$IPGAZE_PERF_RUN_ID" ]; then
    IPGAZE_PERF_CONTAINER_INFO="$(docker inspect --format '{{.Id}}|{{ index .Config.Labels "com.apimgr.ipgaze.perf-run" }}' "$IPGAZE_PERF_CONTAINER" 2>/dev/null)"
    IFS='|' read -r IPGAZE_PERF_CONTAINER_ID IPGAZE_PERF_CONTAINER_RUN_ID <<<"$IPGAZE_PERF_CONTAINER_INFO"
    if [ -n "$IPGAZE_PERF_CONTAINER_ID" ] && [ "$IPGAZE_PERF_CONTAINER_RUN_ID" = "$IPGAZE_PERF_RUN_ID" ]; then
      docker stop --time 10 "$IPGAZE_PERF_CONTAINER_ID" >/dev/null 2>&1
      docker rm -v "$IPGAZE_PERF_CONTAINER_ID" >/dev/null 2>&1
    fi
  fi
  if [ -n "$IPGAZE_PERF_RUN_DIR" ] && [ -d "$IPGAZE_PERF_RUN_DIR" ] && [ ! -L "$IPGAZE_PERF_RUN_DIR" ]; then
    case "$IPGAZE_PERF_RUN_DIR" in
      "$IPGAZE_PERF_PROJECT_TMP/runs/$IPGAZE_PERF_INTERNAL-"*) rm -r -- "$IPGAZE_PERF_RUN_DIR" ;;
    esac
  fi
  exit "$status"
}

trap __cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [ "$#" -ne 1 ]; then
  __usage >&2
  exit 2
fi
if [ "$1" = "--help" ] || [ "$1" = "-h" ]; then
  __usage
  printf 'Runner version: %s\n' "$VERSION"
  exit 0
fi

case "$1" in
  capacity)
    IPGAZE_PERF_IDLE_TIMEOUT="${IPGAZE_PERF_IDLE_TIMEOUT:-120s}"
    IPGAZE_PERF_HOLD="${IPGAZE_PERF_HOLD:-1m}"
    IPGAZE_PERF_TIMEOUT="${IPGAZE_PERF_TIMEOUT:-3600}"
    ;;
  soak)
    IPGAZE_PERF_IDLE_TIMEOUT="${IPGAZE_PERF_SOAK_IDLE_TIMEOUT:-25h}"
    IPGAZE_PERF_HOLD="${IPGAZE_PERF_SOAK_HOLD:-24h}"
    IPGAZE_PERF_TIMEOUT="${IPGAZE_PERF_SOAK_TIMEOUT:-90000}"
    ;;
  *)
    __usage >&2
    exit 2
    ;;
esac

if [ -z "$IPGAZE_PERF_NAME" ] || [ -z "$IPGAZE_PERF_ORG" ] || [ -z "$IPGAZE_PERF_INTERNAL" ]; then
  printf 'ERROR: IDEA.md must define project_name, project_org, and internal_name\n' >&2
  exit 78
fi
for IPGAZE_PERF_TOOL in docker timeout mktemp; do
  if ! command -v "$IPGAZE_PERF_TOOL" >/dev/null 2>&1; then
    printf 'ERROR: required tool not found: %s\n' "$IPGAZE_PERF_TOOL" >&2
    exit 69
  fi
done

IPGAZE_PERF_PROJECT_TMP="$(mkdir -p "$IPGAZE_PERF_PROJECT_TMP/runs" && cd -- "$IPGAZE_PERF_PROJECT_TMP" && pwd)"
IPGAZE_PERF_RUN_DIR="$(mktemp -d "$IPGAZE_PERF_PROJECT_TMP/runs/$IPGAZE_PERF_INTERNAL-XXXXXX")"
chmod 0700 "$IPGAZE_PERF_RUN_DIR"
mkdir -p "$IPGAZE_PERF_GO_CACHE" "$IPGAZE_PERF_GO_BUILD"
IPGAZE_PERF_CONTAINER="$IPGAZE_PERF_NAME-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
IPGAZE_PERF_RUN_ID="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"

if [ "$1" = "soak" ]; then
  printf 'Starting explicitly requested 24-hour soak for %s connections.\n' "$IPGAZE_PERF_CONNECTIONS"
else
  printf 'Starting connection-capacity check for %s connections.\n' "$IPGAZE_PERF_CONNECTIONS"
fi

timeout -k 30 "$IPGAZE_PERF_TIMEOUT" docker run --rm --no-healthcheck \
  --name "$IPGAZE_PERF_CONTAINER" \
  --label "com.apimgr.ipgaze.perf-run=$IPGAZE_PERF_RUN_ID" \
  --memory="$IPGAZE_PERF_MEMORY" --cpus="$IPGAZE_PERF_CPUS" --cpu-shares="$IPGAZE_PERF_CPU_SHARES" \
  --ulimit nofile=1048576:1048576 \
  -v "$IPGAZE_PERF_ROOT:/app" \
  -v "$IPGAZE_PERF_PROJECT_TMP:$IPGAZE_PERF_PROJECT_TMP" \
  -v "$IPGAZE_PERF_RUN_DIR:$IPGAZE_PERF_RUN_DIR" \
  -v "$IPGAZE_PERF_GO_CACHE:/usr/local/share/go/pkg/mod" \
  -v "$IPGAZE_PERF_GO_BUILD:/usr/local/share/go/cache" \
  -w /app \
  -e CGO_ENABLED=0 \
  -e PROJECT_TMP_DIR="$IPGAZE_PERF_PROJECT_TMP" \
  -e TMPDIR="$IPGAZE_PERF_RUN_DIR" \
  -e GOMODCACHE=/usr/local/share/go/pkg/mod \
  -e GOCACHE=/usr/local/share/go/cache \
  -e GOFLAGS=-buildvcs=false \
  -e IPGAZE_PERF_CONNECTIONS="$IPGAZE_PERF_CONNECTIONS" \
  -e IPGAZE_PERF_IDLE_TIMEOUT="$IPGAZE_PERF_IDLE_TIMEOUT" \
  -e IPGAZE_PERF_HOLD="$IPGAZE_PERF_HOLD" \
  casjaysdev/go:latest \
  go test -timeout "${IPGAZE_PERF_TIMEOUT}s" ./src/server -run '^TestProductionHTTPServerIdleConnectionCapacity$' -count=1 -v
