#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  YYYYMMDDHHMM-git
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
# @@License          :  WTFPL
# @@ReadME           :  tests/database_compatibility_test.sh
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Tuesday, December 29, 2026 16:28 EST
# @@File             :  database_compatibility_test.sh
# @@Description      :  Run the standalone database compatibility suite.
# @@Changelog        :  Added a test gate entry point for database compatibility.
# @@TODO             :  None
# @@Other            :  Executes tests/database_compatibility.sh.
# @@Resource         :  None
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC2034
VERSION="YYYYMMDDHHMM-git"
set -euo pipefail

DATABASE_COMPAT_TEST_DIR="$(cd -- "${BASH_SOURCE[0]%/*}" && pwd)"
exec "$DATABASE_COMPAT_TEST_DIR/database_compatibility.sh" "$@"

# - - - - - - - - - - - - - - - - - - - - - - - - -
# ex: ts=2 sw=2 et filetype=sh
