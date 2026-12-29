#!/usr/bin/env bash
set -eo pipefail

# Check if incus is available
if ! command -v incus &>/dev/null; then
  echo "ERROR: incus not found. Install incus or use tests/docker.sh" >&2
  exit 69
fi

for required_tool in timeout docker awk sed grep tr head; do
  if ! command -v "$required_tool" &>/dev/null; then
    echo "ERROR: required tool not found: $required_tool" >&2
    exit 69
  fi
done

# Usage: tests/incus.sh [systemd|openrc|all]   (default: all)
# systemd runs in a Debian container, openrc in an Alpine container; each gets the full test run
MODE="${1:-all}"
case "$MODE" in
  systemd | openrc) MODES="$MODE" ;;
  all) MODES="systemd openrc" ;;
  *)
    echo "Usage: $0 [systemd|openrc|all]" >&2
    exit 2
    ;;
esac

# Detect project info
PROJECT_NAME=$(sed -n 's/^project_name:[[:space:]]*//p' IDEA.md | head -n1)
INTERNAL_NAME="$(sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md | head -n1)"
PROJECT_ORG="$(sed -n 's/^project_org:[[:space:]]*//p' IDEA.md | head -n1)"
PROJECT_TMP_DIR="${PROJECT_TMP_DIR:-${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME}"
INTERNAL_ORG="${INTERNAL_ORG:-$PROJECT_ORG}"
CONTAINERS=()
TEST_TEMP=""
DOCKER_BUILD_CONTAINER=""

# Incus images, one per init system: systemd uses the latest Debian stable, OpenRC uses the
# latest stable Alpine release (update both when new stable releases ship)
INCUS_IMAGE_SYSTEMD="images:debian/trixie"
INCUS_IMAGE_OPENRC="images:alpine/3.24"

# Resource caps for every instance (the counterparts of DOCKER_CPUS and DOCKER_MEM); override from the environment
INCUS_CPUS="${INCUS_CPUS:-2}"
INCUS_MEM="${INCUS_MEM:-4GiB}"

# CPU priority for a container (0 lowest, 10 highest, the Incus default); only matters while CPU is contended
INCUS_CPU_PRIORITY="${INCUS_CPU_PRIORITY:-2}"

# Ceilings in seconds: one quick exec step, a package install, and the whole remote test run; override from the environment
INCUS_OP_TIMEOUT="${INCUS_OP_TIMEOUT:-60}"
INCUS_INSTALL_TIMEOUT="${INCUS_INSTALL_TIMEOUT:-900}"
INCUS_RUN_TIMEOUT="${INCUS_RUN_TIMEOUT:-3600}"

__cleanup() {
  local status=$?
  local cleanup_status=0
  local c
  if [ -n "$DOCKER_BUILD_CONTAINER" ] && command -v docker >/dev/null 2>&1 && docker container inspect "$DOCKER_BUILD_CONTAINER" >/dev/null 2>&1; then
    docker stop --time 10 "$DOCKER_BUILD_CONTAINER" >/dev/null 2>&1 || {
      printf 'ERROR: failed to stop build container %s\n' "$DOCKER_BUILD_CONTAINER" >&2
      cleanup_status=1
    }
    docker rm -v "$DOCKER_BUILD_CONTAINER" >/dev/null 2>&1 || {
      printf 'ERROR: failed to remove build container %s\n' "$DOCKER_BUILD_CONTAINER" >&2
      cleanup_status=1
    }
  fi
  if command -v incus >/dev/null 2>&1; then
    for c in "${CONTAINERS[@]}"; do
      if timeout "$INCUS_OP_TIMEOUT" incus info "$c" >/dev/null 2>&1; then
        timeout "$INCUS_OP_TIMEOUT" incus delete "$c" --force >/dev/null 2>&1 || {
          printf 'ERROR: failed to delete Incus test instance %s\n' "$c" >&2
          cleanup_status=1
        }
      fi
    done
  fi
  if [ -n "$TEST_TEMP" ] && [ -d "$TEST_TEMP" ] && [ ! -L "$TEST_TEMP" ]; then
    case "$TEST_TEMP" in
      "$PROJECT_TMP_DIR/runs/${INTERNAL_NAME}-"*)
        rm -r -- "$TEST_TEMP" || cleanup_status=1
        ;;
      *)
        printf 'ERROR: refusing to clean unexpected Incus test path %s\n' "$TEST_TEMP" >&2
        cleanup_status=1
        ;;
    esac
  fi
  if [ "$status" -eq 0 ] && [ "$cleanup_status" -ne 0 ]; then status=$cleanup_status; fi
  exit "$status"
}
trap __cleanup EXIT INT TERM
trap 'exit 130' INT
trap 'exit 143' TERM

# The test build is isolated from repository release and binary directories.
TEST_TEMP_BASE="$PROJECT_TMP_DIR/runs"
mkdir -p "$TEST_TEMP_BASE"
TEST_TEMP="$(mktemp -d "$TEST_TEMP_BASE/${INTERNAL_NAME}-XXXXXX")"
chmod 0700 "$TEST_TEMP"
BIN_DIR="$TEST_TEMP/bin"
GO_CACHE="${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}"
GO_BUILD="${GO_BUILD:-$PROJECT_TMP_DIR/go/build}"

echo "Building local-platform server and client in casjaysdev/go:latest..."
mkdir -p "$BIN_DIR" "$GO_CACHE" "$GO_BUILD"
DOCKER_BUILD_CONTAINER="${PROJECT_NAME}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
# shellcheck disable=SC2016
timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run --rm --no-healthcheck \
  --name "$DOCKER_BUILD_CONTAINER" \
  --memory="${DOCKER_MEM:-4g}" --cpus="${DOCKER_CPUS:-2}" --cpu-shares="${DOCKER_CPU_SHARES:-256}" \
  -v "$PWD:/app:ro" \
  -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" \
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
  -v "$GO_BUILD:/usr/local/share/go/cache" \
  -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
  -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
  -e "PROJECT_NAME=$PROJECT_NAME" -e "BIN_DIR=$BIN_DIR" \
  casjaysdev/go:latest sh -ec ' \
		go build -buildvcs=false -gcflags="all=-N -l" -o "$BIN_DIR/$PROJECT_NAME" ./src; \
		if [ -d src/client ]; then go build -buildvcs=false -gcflags="all=-N -l" -o "$BIN_DIR/$PROJECT_NAME-cli" ./src/client; fi'

REMOTE_LIB=$(
  cat <<'REMOTE_LIB_EOF'
mkdir -p /testdata/tmp
    export TMPDIR=/testdata/tmp PROJECT_TMP_DIR=/testdata/tmp
INTERNAL_NAME="${INTERNAL_NAME:-$PROJECT_NAME}"
INTERNAL_ORG="${INTERNAL_ORG:-$PROJECT_ORG}"
FAILURES=0
__fail() { echo "✗ FAILED: $*" >&2; FAILURES=$((FAILURES + 1)); }
__pass() { echo "✓ $*"; }
__check() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then __pass "$d"; else __fail "$d"; fi; }
__check_not() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then __fail "$d"; else __pass "$d"; fi; }
__wait_for() { local n="$1" i; shift; for i in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

# A native service listens on the random 64xxx port saved in server.yml.
# Port 80 is only the container default, so read the configured port there.
CONFIG_FILE="/etc/${INTERNAL_ORG}/${INTERNAL_NAME}/server.yml"
# Read server.port inside the server: section at any indentation.
# For dual ports such as "8090,8443", use the first number.
__port() {
	awk '
		/^server:/ { s = 1; next }
		/^[^[:space:]#]/ { s = 0 }
		s && /^[[:space:]]+port:/ {
			v = $2
			gsub(/[^0-9,]/, "", v)
			sub(/,.*/, "", v)
			print v
			exit
		}
	' "$CONFIG_FILE" 2>/dev/null
}
__api() { echo "http://localhost:$(__port)/api/v1/server/healthz"; }
# The health helper requests JSON; without Accept, curl gets plain text and jq checks fail.
__healthz() { curl -q -LSsf --max-time 10 -H 'Accept: application/json' "$(__api)"; }
__healthz_up() { __healthz | jq -e '.status' >/dev/null; }
__overlay() { __healthz | jq -r ".features.$1.$2"; }

# One set of service helpers per init system; the test steps are identical for both
if [ "$INIT_MODE" = "systemd" ]; then
    UNIT_FILE="/etc/systemd/system/${INTERNAL_NAME}.service"
    __svc_active()  { systemctl is-active --quiet "$INTERNAL_NAME"; }
    __svc_enabled() { systemctl is-enabled --quiet "$INTERNAL_NAME"; }
    __svc_pid()     { systemctl show -p MainPID --value "$INTERNAL_NAME"; }
else
    UNIT_FILE="/etc/init.d/${INTERNAL_NAME}"
    __svc_active()  { rc-service "$INTERNAL_NAME" status 2>&1 | grep -q -- started; }
    __svc_enabled() { rc-update show default | grep -qw -- "$INTERNAL_NAME"; }
    __svc_pid()     { cat "/var/run/${INTERNAL_ORG}/${INTERNAL_NAME}/${INTERNAL_NAME}.pid"; }
fi
__svc_stopped() { ! __svc_active; }
__service_can_write() {
    su -s /bin/sh -c 'for path do [ -w "$path" ] || exit 1; done' "$INTERNAL_NAME" sh "$@"
}
REMOTE_LIB_EOF
)

REMOTE_MAIN=$(
  cat <<'REMOTE_MAIN_EOF'
echo "=== [$INIT_MODE] Init system identity ==="
if [ "$INIT_MODE" = "systemd" ]; then
    __check "PID 1 is systemd" test "$(< /proc/1/comm)" = "systemd"
else
    __check "OpenRC is running" test -d /run/openrc
    __check "no systemd in this container" test ! -d /run/systemd/system
fi

echo "=== Version Check ==="
${PROJECT_NAME} --version

echo "=== Help Check ==="
${PROJECT_NAME} --help

echo "=== Binary Info ==="
ls -lh /usr/local/bin/${PROJECT_NAME}
file /usr/local/bin/${PROJECT_NAME}

echo "=== [$INIT_MODE] Preparing integration-test rate limits ==="
TEST_RATE_LIMIT_DIR="/etc/${INTERNAL_ORG}/${INTERNAL_NAME}/server.d"
mkdir -p "$TEST_RATE_LIMIT_DIR"
cat > "$TEST_RATE_LIMIT_DIR/00-incus-test-rate-limit.yml" <<'RATE_LIMIT_EOF'
limit:
  read:
    requests: 100000
    window: 60
  write:
    requests: 100000
    window: 60
  health:
    requests: 100000
    window: 60
  auth_failures:
    requests: 100000
    window: 60
    prefix_requests: 100000
    global_requests: 100000
  global_burst: 100000
RATE_LIMIT_EOF

echo "=== [$INIT_MODE] Service install (--service --install also enables and starts) ==="
${PROJECT_NAME} --service --install
__check "service file installed at ${UNIT_FILE}" test -f "$UNIT_FILE"
if [ "$INIT_MODE" = "openrc" ]; then
    __check "init script starts with #!/sbin/openrc-run" sh -c "head -1 '$UNIT_FILE' | grep -- '^#!/sbin/openrc-run' >/dev/null"
    __check "init script is executable" test -x "$UNIT_FILE"
    __check_not "init script is not a SysV script" grep -q -- 'BEGIN INIT INFO' "$UNIT_FILE"
fi
__check "service enabled at boot" __svc_enabled
__check "service active after install" __wait_for 30 __svc_active
__check "health endpoint answers after install" __wait_for 60 __healthz_up
__check "service account exists" getent passwd "$INTERNAL_NAME"
__check "server runs as the service account after the privilege drop" test "$(stat -c %U /proc/$(__svc_pid))" = "$INTERNAL_NAME"
RUNTIME_DIRS=("/etc/${INTERNAL_ORG}/${INTERNAL_NAME}" "/var/lib/${INTERNAL_ORG}/${INTERNAL_NAME}" "/var/lib/${INTERNAL_ORG}/${INTERNAL_NAME}/db" "/var/cache/${INTERNAL_ORG}/${INTERNAL_NAME}" "/var/log/${INTERNAL_ORG}/${INTERNAL_NAME}" "/var/run/${INTERNAL_ORG}/${INTERNAL_NAME}")
for runtime_dir in "${RUNTIME_DIRS[@]}"; do
    __check "service user owns $runtime_dir" test "$(stat -c %U "$runtime_dir")" = "$INTERNAL_NAME"
done
__check "service user can write runtime directories" __service_can_write "${RUNTIME_DIRS[@]}"

echo "=== [$INIT_MODE] Service restart ==="
OLD_PID=$(__svc_pid)
${PROJECT_NAME} --service restart
__check "service active after restart" __wait_for 30 __svc_active
__check "health endpoint answers after restart" __wait_for 60 __healthz_up
__check "restart replaced the process" test "$(__svc_pid)" != "$OLD_PID"

echo "=== [$INIT_MODE] Service stop and start ==="
${PROJECT_NAME} --service stop
__check "service stopped" __wait_for 30 __svc_stopped
__check_not "health endpoint is down while stopped" curl -q -LSsf --max-time 3 "$(__api)"
${PROJECT_NAME} --service start
__check "service active after start" __wait_for 30 __svc_active
__check "health endpoint answers after start" __wait_for 60 __healthz_up

echo "=== API Endpoint Tests ==="
# JSON response (default)
curl -q -LSsf http://localhost:$(__port)/api/v1/server/healthz || __fail "/api/v1/server/healthz"
# .txt extension (plain text)
curl -q -LSsf http://localhost:$(__port)/api/v1/server/healthz.txt || __fail "/api/v1/server/healthz.txt"
# Accept: application/json
curl -q -LSsf -H 'Accept: application/json' http://localhost:$(__port)/server/healthz || __fail "Accept JSON"
# Accept: text/plain
curl -q -LSsf -H 'Accept: text/plain' http://localhost:$(__port)/server/healthz || __fail "Accept text/plain"

echo "=== Project-Specific Endpoint Tests ==="
for route in \
	/ /json /ip /country /country-iso /city /coordinates /asn /asn-org \
	/ip.txt /country.txt /country-iso.txt /city.txt /coordinates.txt /asn.txt /asn-org.txt \
	/robots.txt /.well-known/security.txt /api/v1 /api/v1/json /api/v1/ip \
	/api/v1/country /api/v1/country-iso /api/v1/city /api/v1/coordinates \
	/api/v1/asn /api/v1/asn-org /api/v1/server/healthz; do
    __check "GET $route" curl -q -LSsf --max-time 10 "http://localhost:$(__port)$route"
done
__check "security.txt is not exposed at the legacy path" test "$(curl -q -LSs --max-time 10 -o /dev/null -w '%{http_code}' "http://localhost:$(__port)/security.txt")" = 404
__check "JSON endpoint returns IP field" sh -c \
	"curl -q -LSsf --max-time 10 http://localhost:$(__port)/json | jq -e 'has(\"ip\")' >/dev/null"
__check "HTML content negotiation" sh -c "curl -q -LSsfI --max-time 10 -H 'Accept: text/html' http://localhost:$(__port)/ | grep -i -- 'text/html' >/dev/null"
__check "plain text content negotiation" sh -c "curl -q -LSsf --max-time 10 -H 'Accept: text/plain' http://localhost:$(__port)/ | grep -v -- '<html' >/dev/null"

echo "=== Open API Smoke Test ==="
# No token needed for the public endpoints; MCP, metrics and token routes are checked separately (a missing token answers 401)
if curl -q -LSsf -H 'Accept: application/json' \
	http://localhost:$(__port)/server/healthz | jq -e '.status' >/dev/null; then
	__pass "Health endpoint works"
else
	__fail "Health endpoint"
fi

echo "=== Binary Rename Tests ==="
# Binaries show the ACTUAL name in --help/--version (not hardcoded)
cp /usr/local/bin/${PROJECT_NAME} $TMPDIR/renamed-server
chmod +x $TMPDIR/renamed-server
if "$TMPDIR/renamed-server" --help 2>&1 | grep -- 'renamed-server' >/dev/null; then
	__pass "Server binary rename works (--help shows actual name)"
else
	__fail "Server --help does not show renamed binary name"
fi

echo "=== Client Tests (if exists) ==="
if [ -f /usr/local/bin/${PROJECT_NAME}-cli ]; then
    ${PROJECT_NAME}-cli --version || __fail "CLI --version"
    ${PROJECT_NAME}-cli --help || __fail "CLI --help"

    cp /usr/local/bin/${PROJECT_NAME}-cli $TMPDIR/renamed-cli
    chmod +x $TMPDIR/renamed-cli
    if $TMPDIR/renamed-cli --help 2>&1 | grep -- 'renamed-cli' >/dev/null; then __pass "CLI binary rename works"; else __fail "CLI --help does not show renamed binary name"; fi

    echo '--- CLI Full Functionality Tests ---'
    if [ -n "${API_TOKEN:-}" ]; then
        ${PROJECT_NAME}-cli --server "http://localhost:$(__port)" --token "$API_TOKEN" --format json || __fail "CLI self lookup with token"
    else
        ${PROJECT_NAME}-cli --server "http://localhost:$(__port)" --format json || __fail "CLI self lookup without token"
    fi
    ${PROJECT_NAME}-cli --server "http://localhost:$(__port)" --field ip 8.8.8.8 || __fail "CLI single-field IP lookup"
else
    echo 'client not installed - skipping'
fi

echo "=== Agent Tests (if exists) ==="

echo "=== [$INIT_MODE] Tor hidden service (tor is installed in this container) ==="
DATA_ROOT="/var/lib/${INTERNAL_ORG}/${INTERNAL_NAME}"
CONF_ROOT="/etc/${INTERNAL_ORG}/${INTERNAL_NAME}"
__check "tor binary is installed" command -v tor
__check "features.tor.enabled is true" test "$(__overlay tor enabled)" = "true"
case "$(__overlay tor status)" in
    disabled|starting|healthy|unavailable) __pass "features.tor.status is one of the four contract words" ;;
    *) __fail "features.tor.status is not one of the four contract words" ;;
esac
# Bootstrap needs outbound network. REQUIRE_OVERLAY=1 makes a missing network a failure instead of a SKIP.
for _ in $(seq 1 "${TOR_WAIT:-300}"); do
    tor_status=$(__overlay tor status) || tor_status=unavailable
    [ "$tor_status" = "healthy" ] && break
    [ "$tor_status" = "starting" ] || break
    sleep 1
done
if [ "$(__overlay tor status)" = "healthy" ]; then
    if [[ "$(__overlay tor hostname)" =~ ^[a-z2-7]{56}\.onion$ ]]; then __pass "tor hostname is a v3 onion address"; else __fail "tor hostname is not a v3 onion address"; fi
    __check "features.tor.running is true" test "$(__overlay tor running)" = "true"
    __check "checks.tor is ok" test "$(__healthz | jq -r '.checks.tor')" = "ok"
    __check "onion hostname file persisted" test -s "${DATA_ROOT}/tor/site/hostname"
    for d in "${CONF_ROOT}/tor" "${DATA_ROOT}/tor" "${DATA_ROOT}/tor/site"; do
        __check "$d is mode 700" test "$(stat -c %a "$d")" = "700"
    done
elif [ "${REQUIRE_OVERLAY:-0}" = "1" ]; then
    __fail "Tor did not become healthy within ${TOR_WAIT:-300}s"
else
    echo "SKIP: Tor did not bootstrap within ${TOR_WAIT:-300}s (no outbound network?). The contract is still checked." >&2
    case "$(__overlay tor status)" in
        starting) __check "starting maps to checks.tor ok" test "$(__healthz | jq -r '.checks.tor')" = "ok" ;;
        unavailable) __check "unavailable maps to checks.tor degraded" test "$(__healthz | jq -r '.checks.tor')" = "degraded" ;;
        *) __fail "Tor is neither starting nor unavailable while not healthy" ;;
    esac
fi
if __healthz | grep -E -- '/(etc|var|home|config|data)/'; then __fail "health response leaks a filesystem path"; else __pass "health response carries no filesystem path"; fi

echo "=== [$INIT_MODE] Tor missing binary (must be disabled, never an error) ==="
TOR_BIN=$(readlink -f "$(command -v tor)")
mv "$TOR_BIN" "${TOR_BIN}.hidden"
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up
__check "enabled is false without the binary" test "$(__overlay tor enabled)" = "false"
__check "running is false" test "$(__overlay tor running)" = "false"
__check "status is disabled" test "$(__overlay tor status)" = "disabled"
__check "hostname is empty" test -z "$(__overlay tor hostname)"
__check "checks.tor is omitted" test "$(__healthz | jq '(.checks | has("tor"))')" = "false"
mv "${TOR_BIN}.hidden" "$TOR_BIN"
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up

echo "=== [$INIT_MODE] I2P (off by default in a system container, i2pd is installed) ==="
__check "i2pd binary is installed" command -v i2pd
__check "server.yml is 0600 after start" test "$(stat -c %a "${CONF_ROOT}/server.yml")" = "600"
__check "features.i2p.enabled is false by default in a system container" test "$(__overlay i2p enabled)" = "false"
__check "status is disabled by default" test "$(__overlay i2p status)" = "disabled"
__check "checks.i2p is omitted by default" test "$(__healthz | jq '(.checks | has("i2p"))')" = "false"

echo "=== [$INIT_MODE] I2P enabled by a drop-in (opt-in, i2pd is installed) ==="
mkdir -p "${CONF_ROOT}/server.d"
printf 'i2p:\n  enabled: true\n' > "${CONF_ROOT}/server.d/50-i2p.yml"
chown "${INTERNAL_NAME}:${INTERNAL_NAME}" "${CONF_ROOT}/server.d" "${CONF_ROOT}/server.d/50-i2p.yml"
chmod 0700 "${CONF_ROOT}/server.d"
chmod 0600 "${CONF_ROOT}/server.d/50-i2p.yml"
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up
__check "features.i2p.enabled is true after opting in" test "$(__overlay i2p enabled)" = "true"
__check "features.i2p.provider is i2pd" test "$(__overlay i2p provider)" = "i2pd"
case "$(__overlay i2p status)" in
    starting|healthy|unavailable) __pass "features.i2p.status is a contract word for an enabled network" ;;
    *) __fail "features.i2p.status is not valid for an enabled network" ;;
esac
for _ in $(seq 1 "${I2P_WAIT:-600}"); do
    i2p_status=$(__overlay i2p status) || i2p_status=unavailable
    [ "$i2p_status" = "healthy" ] && break
    [ "$i2p_status" = "starting" ] || break
    sleep 1
done
if [ "$(__overlay i2p status)" = "healthy" ]; then
    if [[ "$(__overlay i2p hostname)" =~ ^[a-z2-7]{52}\.b32\.i2p$ ]]; then __pass "i2p hostname is a .b32.i2p address"; else __fail "i2p hostname is not a .b32.i2p address"; fi
    __check "features.i2p.running is true" test "$(__overlay i2p running)" = "true"
    __check "checks.i2p is ok" test "$(__healthz | jq -r '.checks.i2p')" = "ok"
    __check "destination key persisted" sh -c "find '${DATA_ROOT}/i2p/site' -type f -size +0 | grep -- . >/dev/null"
elif [ "${REQUIRE_OVERLAY:-0}" = "1" ]; then
    __fail "I2P did not become healthy within ${I2P_WAIT:-600}s"
else
    echo "SKIP: I2P did not build tunnels within ${I2P_WAIT:-600}s (no outbound network?). The contract is still checked." >&2
fi
if __healthz | grep -E -- '/(etc|var|home|config|data)/'; then __fail "health response leaks a filesystem path"; else __pass "health response carries no filesystem path"; fi

echo "=== [$INIT_MODE] I2P missing provider (enabled by the drop-in, no i2pd: disabled, never an error) ==="
I2PD_BIN=$(command -v i2pd)
mv "$I2PD_BIN" "${I2PD_BIN}.hidden"
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up
__check "enabled is false without a provider" test "$(__overlay i2p enabled)" = "false"
__check "status is disabled" test "$(__overlay i2p status)" = "disabled"
__check "provider is none" test "$(__overlay i2p provider)" = "none"
__check "checks.i2p is omitted" test "$(__healthz | jq '(.checks | has("i2p"))')" = "false"
mv "${I2PD_BIN}.hidden" "$I2PD_BIN"
rm -- "${CONF_ROOT}/server.d/50-i2p.yml"
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up

[ "$FAILURES" -eq 0 ] || { echo "$FAILURES check(s) failed" >&2; exit 1; }
echo "=== [$INIT_MODE] Main tests passed ==="
REMOTE_MAIN_EOF
)

REMOTE_AFTER=$(
  cat <<'REMOTE_AFTER_EOF'
echo "=== [$INIT_MODE] Boot persistence (container was restarted) ==="
__check "service still enabled after reboot" __svc_enabled
__check "service came back after reboot" __wait_for 120 __svc_active
__check "health endpoint answers after reboot" __wait_for 120 __healthz_up

echo "=== [$INIT_MODE] Service disable (keeps the service file) ==="
${PROJECT_NAME} --service --disable
__check_not "service not enabled after --disable" __svc_enabled
__check "service not active after --disable" __wait_for 30 __svc_stopped
__check "service file kept after --disable" test -f "$UNIT_FILE"

echo "=== [$INIT_MODE] Service re-install ==="
${PROJECT_NAME} --service --install
__check "service enabled again" __svc_enabled
__check "service active again" __wait_for 30 __svc_active
__check "health endpoint answers again" __wait_for 60 __healthz_up

echo "=== [$INIT_MODE] Service uninstall (confirmation prompt answered with y) ==="
printf 'y\n' | ${PROJECT_NAME} --service --uninstall
__check_not "service file removed" test -e "$UNIT_FILE"
__check_not "service not enabled" __svc_enabled
__check "service not active" __wait_for 30 __svc_stopped
__check_not "data directory removed" test -d "/var/lib/${INTERNAL_ORG}/${INTERNAL_NAME}"

[ "$FAILURES" -eq 0 ] || { echo "$FAILURES check(s) failed" >&2; exit 1; }
echo "=== [$INIT_MODE] All tests passed ==="
REMOTE_AFTER_EOF
)

# Every exec step has a ceiling: iexec SECONDS CONTAINER COMMAND...
__iexec() {
  local secs="$1" container="$2"
  shift 2
  timeout "$secs" incus exec "$container" -- "$@"
}

# Run a script inside the container with the init mode and project names
# Every script fragment is its own argument: printf puts a newline after each one, because $(cat <<EOF) strips the trailing newline of a heredoc
__remote() {
  local container="$1" init="$2"
  shift 2
  printf '%s\n' "$@" | timeout "$INCUS_RUN_TIMEOUT" incus exec "$container" -- env INIT_MODE="$init" PROJECT_NAME="$PROJECT_NAME" PROJECT_ORG="$PROJECT_ORG" \
    INTERNAL_NAME="$INTERNAL_NAME" INTERNAL_ORG="$INTERNAL_ORG" TMPDIR="/testdata/tmp" PROJECT_TMP_DIR="/testdata/tmp" REQUIRE_OVERLAY="${REQUIRE_OVERLAY:-0}" \
    TOR_WAIT="${TOR_WAIT:-300}" I2P_WAIT="${I2P_WAIT:-600}" bash -s
}

# Wait until the container accepts commands, its init system finished booting and the network is up
__wait_boot() {
  local container="$1" init="$2" i state
  for i in $(seq 1 60); do
    __iexec "$INCUS_OP_TIMEOUT" "$container" true 2>/dev/null && break
    sleep 1
  done
  if [ "$init" = "systemd" ]; then
    # "degraded" is normal in a container; only "starting" means boot is unfinished
    for i in $(seq 1 90); do
      state=$(__iexec "$INCUS_OP_TIMEOUT" "$container" systemctl is-system-running 2>/dev/null || true)
      [ -n "$state" ] && [ "$state" != "starting" ] && break
      sleep 1
    done
  else
    for i in $(seq 1 60); do
      __iexec "$INCUS_OP_TIMEOUT" "$container" test -d /run/openrc 2>/dev/null && break
      sleep 1
    done
  fi
  i=0
  while [ "$i" -lt 60 ]; do
    __iexec "$INCUS_OP_TIMEOUT" "$container" sh -c 'ip route | grep -- "^default" >/dev/null' 2>/dev/null && break
    i=$((i + 1))
    sleep 1
  done
}

__run_mode() {
  local init="$1" image container
  if [ "$init" = "systemd" ]; then image="$INCUS_IMAGE_SYSTEMD"; else image="$INCUS_IMAGE_OPENRC"; fi
  container="${PROJECT_NAME}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
  CONTAINERS+=("$container")

  echo "=== [$init] Launching Incus container ($image) ==="
  timeout "$INCUS_OP_TIMEOUT" incus launch "$image" "$container" -c limits.cpu="$INCUS_CPUS" -c limits.memory="$INCUS_MEM" -c limits.cpu.priority="$INCUS_CPU_PRIORITY"
  __wait_boot "$container" "$init"

  echo "=== [$init] Installing test tools, tor and i2pd ==="
  if [ "$init" = "systemd" ]; then
    __iexec "$INCUS_INSTALL_TIMEOUT" "$container" bash -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl jq file tor i2pd' >/dev/null
    # The distro tor/i2pd services are NOT what is tested: the server runs its own dedicated, isolated instances (PART 31)
    __iexec "$INCUS_OP_TIMEOUT" "$container" systemctl disable --now tor.service tor@default.service i2pd.service 2>/dev/null || true
  else
    __iexec "$INCUS_INSTALL_TIMEOUT" "$container" sh -c \
      "apk add --no-cache bash curl jq file tor i2pd tzdata ca-certificates &&
			 mkdir -p /testdata/tmp &&
			 printf 'export TMPDIR=/testdata/tmp\\nexport PROJECT_TMP_DIR=/testdata/tmp\\n' > '/etc/conf.d/$INTERNAL_NAME'" \
      >/dev/null
    __iexec "$INCUS_OP_TIMEOUT" "$container" sh -c 'rc-service tor stop; rc-service i2pd stop; rc-update del tor; rc-update del i2pd' 2>/dev/null || true
  fi

  echo "=== [$init] Copying binaries to container ==="
  timeout "$INCUS_OP_TIMEOUT" incus file push "${BIN_DIR}/${PROJECT_NAME}" "$container/usr/local/bin/"
  __iexec "$INCUS_OP_TIMEOUT" "$container" chmod +x "/usr/local/bin/${PROJECT_NAME}"
  if [ -f "${BIN_DIR}/${PROJECT_NAME}-cli" ]; then
    timeout "$INCUS_OP_TIMEOUT" incus file push "${BIN_DIR}/${PROJECT_NAME}-cli" "$container/usr/local/bin/"
    __iexec "$INCUS_OP_TIMEOUT" "$container" chmod +x "/usr/local/bin/${PROJECT_NAME}-cli"
  fi

  echo "=== [$init] Running tests in Incus ==="
  __remote "$container" "$init" "$REMOTE_LIB" "$REMOTE_MAIN"

  echo "=== [$init] Restarting the container (boot persistence) ==="
  timeout "$INCUS_OP_TIMEOUT" incus restart "$container"
  __wait_boot "$container" "$init"
  __remote "$container" "$init" "$REMOTE_LIB" "$REMOTE_AFTER"
}

# One container per init system, run one after the other (never in parallel)
__run_mode_list() {
  local init
  for init in $MODES; do
    __run_mode "$init"
  done
}
__run_mode_list

echo "Incus tests completed successfully ($MODES)"
