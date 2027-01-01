#!/usr/bin/env bash
set -euo pipefail

if [[ "${IPGAZE_ROOT_CONTAINER_TEST:-}" != "1" ]]; then
  printf '%s\n' 'set IPGAZE_ROOT_CONTAINER_TEST=1 inside the disposable test container' >&2
  exit 2
fi
if [[ "$(id -u)" != "0" ]]; then
  printf '%s\n' 'this test must run as root inside a disposable container' >&2
  exit 2
fi
if [[ ! -e /.dockerenv && ! -e /run/.containerenv ]]; then
  printf '%s\n' 'refusing to run outside a container' >&2
  exit 2
fi
if [[ "${TMPDIR:-}" != *'/apimgr/ipgaze/'* ]]; then
  printf '%s\n' 'TMPDIR must be a project-scoped apimgr/ipgaze test directory' >&2
  exit 2
fi
if [[ -z "${IPGAZE_BIN:-}" || ! -x "$IPGAZE_BIN" ]]; then
  printf '%s\n' 'IPGAZE_BIN must name the built executable' >&2
  exit 2
fi

test_root=$(mktemp -d "$TMPDIR/startup-root-XXXXXX")
chmod 0711 "$test_root"
config_dir="$test_root/config"
data_dir="$test_root/data"
cache_dir="$test_root/cache"
log_dir="$test_root/logs"
backup_dir="$test_root/backup"
db_dir="$test_root/db"
pid_file="$test_root/run/ipgaze.pid"
app_pid=''
service_uid=''
runtime_dirs=(
  "$config_dir" "$data_dir" "$cache_dir" "$log_dir" "$backup_dir" "$db_dir"
  "$config_dir/ssl" "$config_dir/tor" "$data_dir/assets"
  "$data_dir/security" "$data_dir/security/geoip" "$data_dir/security/blocklists"
  "$data_dir/security/threat" "$data_dir/security/cve" "$data_dir/security/trivy"
  "$data_dir/tor" "$data_dir/tor/site" "$data_dir/tor/vanity" "$test_root/run"
)

cleanup() {
  if [[ -n "$app_pid" ]] && kill -0 "$app_pid" 2>/dev/null; then
    kill -TERM "$app_pid" 2>/dev/null || true
    wait "$app_pid" 2>/dev/null || true
  fi
  rm -r -- "$test_root"
}
trap cleanup EXIT

export CONFIG_DIR="$config_dir"
export DATA_DIR="$data_dir"
export CACHE_DIR="$cache_dir"
export LOG_DIR="$log_dir"
export BACKUP_DIR="$backup_dir"
export DATABASE_DIR="$db_dir"
export PID_FILE="$pid_file"

"$IPGAZE_BIN" --config "$config_dir" --data "$data_dir" --cache "$cache_dir" \
  --log "$log_dir" --backup "$backup_dir" --pid "$pid_file" \
  --address 127.0.0.1 --port 18080 >"$test_root/startup.log" 2>&1 &
app_pid=$!

ready=0
for _ in {1..60}; do
  if ! kill -0 "$app_pid" 2>/dev/null; then
    cat "$test_root/startup.log" >&2
    printf '%s\n' 'server exited before root-startup assertions' >&2
    exit 1
  fi
  service_uid=$(id -u ipgaze 2>/dev/null || true)
  if [[ -n "$service_uid" ]]; then
    ready=1
    for directory in "${runtime_dirs[@]}"; do
      if [[ ! -d "$directory" ]] || [[ "$(stat -c '%u' "$directory")" != "$service_uid" ]]; then
        ready=0
        break
      fi
    done
    if [[ "$ready" == "1" ]]; then
      break
    fi
  fi
  sleep 1
done
if [[ "$ready" != "1" ]]; then
  cat "$test_root/startup.log" >&2
  printf '%s\n' 'server did not create its runtime directories' >&2
  exit 1
fi

for directory in "${runtime_dirs[@]}"; do
  if [[ ! -d "$directory" ]]; then
    printf 'runtime directory was not created: %s\n' "$directory" >&2
    exit 1
  fi
  owner_uid=$(stat -c '%u' "$directory")
  if [[ "$owner_uid" != "$service_uid" ]]; then
    printf 'runtime directory %s owner uid=%s, want service uid=%s\n' \
      "$directory" "$owner_uid" "$service_uid" >&2
    exit 1
  fi
  su -s /bin/sh -c 'test -w "$1"' ipgaze startup-root-check "$directory" || {
    printf 'service user cannot write runtime directory: %s\n' "$directory" >&2
    exit 1
  }
done
