#!/usr/bin/env bash
set -eo pipefail

# =============================================================================
# Container Entrypoint Script - MINIMAL
# Only: set env, start services, start binary, handle signals
# Binary handles: directories, permissions, user/group, Tor, migrations, etc.
# =============================================================================

APP_NAME="ipgaze"
APP_BIN="/usr/local/bin/${APP_NAME}"

# Export environment defaults (binary reads these)
export TZ="${TZ:-America/New_York}"
export CONFIG_DIR="${CONFIG_DIR:-/config/${APP_NAME}}"
export DATA_DIR="${DATA_DIR:-/data/${APP_NAME}}"

__log() { echo "[entrypoint] $(date '+%Y-%m-%dT%H:%M:%S%z') $*"; }
# =============================================================================
# Start main application
# =============================================================================
__log "Starting ${APP_NAME}..."

# Build flags from environment; LISTEN defaults to dual-stack on IPv4/IPv6.
FLAGS=(--port "${PORT:-80}")
[ "${DEBUG:-false}" = "true" ] && FLAGS+=(--debug)

# Start binary (binary handles ALL setup: dirs, perms, user/group, Tor, etc.)
exec "$APP_BIN" --address "${LISTEN:-[::]}" "${FLAGS[@]}" "$@"
