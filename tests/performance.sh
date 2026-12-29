#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612191900-git
# @@Author           :  apimgr
# @@Contact          :  apimgr@casjay.pro
# @@License          :  WTFPL
# @@ReadME           :  tests/performance.sh --help
# @@Copyright        :  Copyright: (c) 2026 apimgr
# @@Created          :  Monday, November 30, 2026 21:45 EST
# @@File             :  tests/performance.sh
# @@Description      :  Run an explicitly selected connection-capacity acceptance check.
# @@Changelog        :  Use a separate external production server and generator.
# @@TODO             :  none
# @@Other            :  Acceptance and 24-hour soak runs are never routine gates.
# @@Resource         :  AI.md PART 1, PART 25, PART 28
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
set -eo pipefail

VERSION="202612191900-git"
IPGAZE_PERF_ROOT="$(cd -- "${BASH_SOURCE[0]%/*}/.." && pwd)"
IPGAZE_PERF_NAME="$(sed -n 's/^project_name:[[:space:]]*//p' "$IPGAZE_PERF_ROOT/IDEA.md" | head -n1)"
IPGAZE_PERF_ORG="$(sed -n 's/^project_org:[[:space:]]*//p' "$IPGAZE_PERF_ROOT/IDEA.md" | head -n1)"
IPGAZE_PERF_INTERNAL="$(sed -n 's/^internal_name:[[:space:]]*//p' "$IPGAZE_PERF_ROOT/IDEA.md" | head -n1)"
IPGAZE_PERF_PROJECT_TMP="${PROJECT_TMP_DIR:-${TMPDIR:-$HOME/.local/tmp}/$IPGAZE_PERF_ORG/$IPGAZE_PERF_INTERNAL}"
IPGAZE_PERF_CONNECTIONS="${IPGAZE_PERF_CONNECTIONS:-500000}"
IPGAZE_PERF_SERVER_ADDRESS="${IPGAZE_PERF_SERVER_ADDRESS:-}"
IPGAZE_PERF_SERVER_SSH="${IPGAZE_PERF_SERVER_SSH:-}"
IPGAZE_PERF_SOURCE_IPS="${IPGAZE_PERF_SOURCE_IPS:-}"
IPGAZE_PERF_NETWORK="${IPGAZE_PERF_NETWORK:-bridge}"
IPGAZE_PERF_TIMEOUT="${IPGAZE_PERF_TIMEOUT:-3600}"
IPGAZE_PERF_RUN_DIR=""
IPGAZE_PERF_CONTAINER=""

__usage() {
  cat <<'EOF'
Usage: tests/performance.sh capacity|soak

Runs a generator container against a separately running production server.
The source addresses must be routable on the selected Docker network and
allowlisted by the server. Server metrics use a read-only SSH command as the
configured ipgaze process owner.

Required environment:
  IPGAZE_PERF_SERVER_ADDRESS  Server host:port
  IPGAZE_PERF_SERVER_SSH      SSH user@host for read-only metrics
  IPGAZE_PERF_SOURCE_IPS      Comma-separated generator source IPv4 addresses

Optional environment:
  IPGAZE_PERF_NETWORK         Docker network (default bridge)
  IPGAZE_PERF_MEMORY          Generator memory limit (default 32g)
  IPGAZE_PERF_CPUS            Generator CPU limit (default 16)
  IPGAZE_PERF_CONNECTIONS     Target connection count (default 500000)
  IPGAZE_PERF_HOLD            Full-target hold (default 3m)
  IPGAZE_PERF_ACCEPTANCE_SOAK Soak duration (default 2m)
  IPGAZE_PERF_IDLE_TIMEOUT    Server idle timeout (default 120s)
  IPGAZE_PERF_TIMEOUT         Generator timeout seconds (default 3600)
  IPGAZE_PERF_SOAK_TIMEOUT    Long-soak timeout seconds (default 90000)
  IPGAZE_PERF_SOAK_HOLD       Long-soak duration (default 24h)

SSH_AUTH_SOCK must point to an active agent socket. The script mounts that
socket and ~/.ssh/known_hosts read-only into the generator; private keys are
never copied into the project or report. The remote host needs ssh, pgrep,
getconf, awk, find, wc and sysctl, and the ipgaze process must be named ipgaze.
EOF
}

__cleanup() {
  local status=$?
  local cleanup_status=0
  if [ -n "$IPGAZE_PERF_CONTAINER" ] && command -v docker >/dev/null 2>&1 && docker container inspect "$IPGAZE_PERF_CONTAINER" >/dev/null 2>&1; then
    docker stop --time 10 "$IPGAZE_PERF_CONTAINER" >/dev/null 2>&1 || {
      printf 'ERROR: failed to stop performance container %s\n' "$IPGAZE_PERF_CONTAINER" >&2
      cleanup_status=1
    }
    docker rm -v "$IPGAZE_PERF_CONTAINER" >/dev/null 2>&1 || {
      printf 'ERROR: failed to remove performance container %s\n' "$IPGAZE_PERF_CONTAINER" >&2
      cleanup_status=1
    }
  fi
  if [ -n "$IPGAZE_PERF_RUN_DIR" ] && [ -d "$IPGAZE_PERF_RUN_DIR" ] && [ ! -L "$IPGAZE_PERF_RUN_DIR" ]; then
    case "$IPGAZE_PERF_RUN_DIR" in
      "$IPGAZE_PERF_PROJECT_TMP/runs/$IPGAZE_PERF_INTERNAL-"*)
        rm -r -- "$IPGAZE_PERF_RUN_DIR" || cleanup_status=1
        ;;
      *)
        printf 'ERROR: refusing to clean unexpected performance-test path %s\n' "$IPGAZE_PERF_RUN_DIR" >&2
        cleanup_status=1
        ;;
    esac
  fi
  if [ "$status" -eq 0 ] && [ "$cleanup_status" -ne 0 ]; then status=$cleanup_status; fi
  exit "$status"
}
trap __cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [ "$#" -eq 1 ] && { [ "$1" = "--help" ] || [ "$1" = "-h" ]; }; then
  __usage
  printf 'Runner version: %s\n' "$VERSION"
  exit 0
fi
if [ "$#" -ne 1 ] || { [ "$1" != capacity ] && [ "$1" != soak ]; }; then
  __usage >&2
  exit 2
fi
if [ -z "$IPGAZE_PERF_SERVER_ADDRESS" ] || [ -z "$IPGAZE_PERF_SERVER_SSH" ] || [ -z "$IPGAZE_PERF_SOURCE_IPS" ]; then
  printf 'ERROR: IPGAZE_PERF_SERVER_ADDRESS, IPGAZE_PERF_SERVER_SSH, and IPGAZE_PERF_SOURCE_IPS are required.\n' >&2
  exit 2
fi
if [ -z "${SSH_AUTH_SOCK:-}" ] || [ ! -S "$SSH_AUTH_SOCK" ]; then
  printf 'ERROR: SSH_AUTH_SOCK must name an active SSH agent socket.\n' >&2
  exit 2
fi
if [ ! -r "$HOME/.ssh/known_hosts" ]; then
  printf 'ERROR: $HOME/.ssh/known_hosts is required for strict host-key verification.\n' >&2
  exit 2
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
if [ -z "$IPGAZE_PERF_NAME" ]; then
  printf 'ERROR: IDEA.md must define project_name.\n' >&2
  exit 78
fi
IPGAZE_PERF_CONTAINER="$IPGAZE_PERF_NAME-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
if [ "$1" = soak ]; then
  IPGAZE_PERF_TIMEOUT="${IPGAZE_PERF_SOAK_TIMEOUT:-90000}"
  IPGAZE_PERF_HOLD="${IPGAZE_PERF_SOAK_HOLD:-24h}"
  IPGAZE_PERF_ACCEPTANCE_SOAK=""
  printf 'Starting explicitly requested 24-hour 10%% long soak.\n'
else
  IPGAZE_PERF_HOLD="${IPGAZE_PERF_HOLD:-3m}"
  IPGAZE_PERF_ACCEPTANCE_SOAK="${IPGAZE_PERF_ACCEPTANCE_SOAK:-2m}"
  printf 'Starting external production-server capacity run for %s connections.\n' "$IPGAZE_PERF_CONNECTIONS"
fi
printf 'Acceptance report will be printed at the end of the run.\n'
mkdir -p "$IPGAZE_PERF_RUN_DIR/tmp"
timeout -k 30 "$IPGAZE_PERF_TIMEOUT" docker run --rm --name "$IPGAZE_PERF_CONTAINER" --network "$IPGAZE_PERF_NETWORK" --cap-add NET_ADMIN \
  --memory="${IPGAZE_PERF_MEMORY:-32g}" --cpus="${IPGAZE_PERF_CPUS:-16}" \
  --ulimit nofile=1048576:1048576 \
  -v "$IPGAZE_PERF_ROOT:/app:ro" -v "$IPGAZE_PERF_RUN_DIR:/run-report" \
  -v "$SSH_AUTH_SOCK:/run/ssh-agent:ro" -v "$HOME/.ssh/known_hosts:/root/.ssh/known_hosts:ro" -w /app \
  -e SSH_AUTH_SOCK=/run/ssh-agent \
  -e TMPDIR=/run-report/tmp \
  -e IPGAZE_PERF_CONNECTIONS="$IPGAZE_PERF_CONNECTIONS" \
  -e IPGAZE_PERF_IDLE_TIMEOUT="${IPGAZE_PERF_IDLE_TIMEOUT:-120s}" \
  -e IPGAZE_PERF_HOLD="$IPGAZE_PERF_HOLD" \
  -e IPGAZE_PERF_SOAK_HOLD="${IPGAZE_PERF_SOAK_HOLD:-24h}" \
  -e IPGAZE_PERF_ACCEPTANCE_SOAK="$IPGAZE_PERF_ACCEPTANCE_SOAK" \
  -e IPGAZE_PERF_MODE="$1" \
  -e IPGAZE_PERF_SERVER_ADDRESS="$IPGAZE_PERF_SERVER_ADDRESS" \
  -e IPGAZE_PERF_SERVER_SSH="$IPGAZE_PERF_SERVER_SSH" \
  -e IPGAZE_PERF_SOURCE_IPS="$IPGAZE_PERF_SOURCE_IPS" \
  -e IPGAZE_PERF_TEST_TIMEOUT="${IPGAZE_PERF_TIMEOUT}s" \
  casjaysdev/go:latest bash -c '
    IFS=, read -r -a addresses <<< "$IPGAZE_PERF_SOURCE_IPS"
    for address in "${addresses[@]}"; do
      ip addr replace "$address/32" dev eth0
    done
    if IPGAZE_PERF_REPORT=/run-report/report.txt go test \
      -timeout "$IPGAZE_PERF_TEST_TIMEOUT" ./src/server \
      -run "^TestExternalHTTPConnectionCapacity$" -count=1 -v \
      > /run-report/report.txt 2>&1; then
      cat /run-report/report.txt
    else
      status=$?
      cat /run-report/report.txt
      exit "$status"
    fi
  '
