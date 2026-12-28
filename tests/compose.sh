#!/usr/bin/env bash
# @@License : WTFPL
# Run the optional full-stack test Compose file in an isolated project temp dir.
set -euo pipefail
umask 077

TEST_COMPOSE_ROOT="$(cd -- "${BASH_SOURCE[0]%/*}/.." && pwd)"
cd "$TEST_COMPOSE_ROOT"

__idea_value() {
  awk -v key="$1:" '$1 == key { $1 = ""; sub(/^[[:space:]]+/, ""); print; exit }' IDEA.md
}

TEST_COMPOSE_PROJECT_NAME="$(__idea_value project_name)"
TEST_COMPOSE_INTERNAL_NAME="$(__idea_value internal_name)"
TEST_COMPOSE_TEMP_ROOT="${TMPDIR:-$HOME/.local/tmp}/apimgr/$TEST_COMPOSE_INTERNAL_NAME"
TEST_COMPOSE_RUNS="$TEST_COMPOSE_TEMP_ROOT/runs"
TEST_COMPOSE_TEMP=""
TEST_RUN_NAME=""
TEST_HOST_PORT=""

__cleanup() {
  local status=$?
  local cleanup_status=0
  trap - EXIT INT TERM

  if [[ -n "$TEST_COMPOSE_TEMP" && -d "$TEST_COMPOSE_TEMP" && ! -L "$TEST_COMPOSE_TEMP" ]]; then
    if [[ "$TEST_COMPOSE_TEMP" == "$TEST_COMPOSE_RUNS/$TEST_COMPOSE_INTERNAL_NAME-"* ]]; then
      if ! (cd -- "$TEST_COMPOSE_TEMP" && docker compose down -v --remove-orphans); then
        printf 'ERROR: failed to stop test Compose run %s\n' "$TEST_RUN_NAME" >&2
        cleanup_status=1
      fi
      if ! rm -r -- "$TEST_COMPOSE_TEMP"; then
        printf 'ERROR: failed to remove test temp directory %s\n' "$TEST_COMPOSE_TEMP" >&2
        cleanup_status=1
      fi
    else
      printf 'ERROR: refusing to clean unexpected test path %s\n' "$TEST_COMPOSE_TEMP" >&2
      cleanup_status=1
    fi
  fi

  if [[ "$status" -eq 0 && "$cleanup_status" -ne 0 ]]; then
    status=$cleanup_status
  fi
  exit "$status"
}

__choose_host_port() {
  python3 - <<'PY'
import random
import socket
import sys

ports = list(range(64000, 65000))
random.SystemRandom().shuffle(ports)
for port in ports:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("172.17.0.1", port))
    except OSError:
        continue
    else:
        print(port)
        break
    finally:
        sock.close()
else:
    sys.exit("no free host port in the 64000-64999 range")
PY
}

if [[ -z "$TEST_COMPOSE_PROJECT_NAME" || -z "$TEST_COMPOSE_INTERNAL_NAME" ]]; then
  printf 'ERROR: IDEA.md must define project_name and internal_name\n' >&2
  exit 78
fi
if [[ "$#" -ne 0 ]]; then
  printf 'Usage: %s\n' "${BASH_SOURCE[0]}" >&2
  exit 2
fi
if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  printf 'ERROR: Docker Compose v2 is required for the full-stack test\n' >&2
  exit 69
fi
if ! command -v python3 >/dev/null 2>&1; then
  printf 'ERROR: python3 is required to select an unused test host port\n' >&2
  exit 69
fi

mkdir -p "$TEST_COMPOSE_RUNS"
TEST_COMPOSE_TEMP="$(mktemp -d "$TEST_COMPOSE_RUNS/$TEST_COMPOSE_INTERNAL_NAME-XXXXXX")"
trap __cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

TEST_RUN_NAME="$TEST_COMPOSE_PROJECT_NAME-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
TEST_HOST_PORT="$(__choose_host_port)"
export TEST_RUN_NAME TEST_HOST_PORT
mkdir -p "$TEST_COMPOSE_TEMP/volumes/config" "$TEST_COMPOSE_TEMP/volumes/data"
cp "$TEST_COMPOSE_ROOT/docker/docker-compose.test.yml" "$TEST_COMPOSE_TEMP/docker-compose.yml"

printf 'Starting isolated test Compose run %s on 172.17.0.1:%s\n' "$TEST_RUN_NAME" "$TEST_HOST_PORT"
cd "$TEST_COMPOSE_TEMP"
docker compose up --abort-on-container-exit
