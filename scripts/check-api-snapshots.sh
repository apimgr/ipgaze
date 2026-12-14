#!/usr/bin/env bash
set -euo pipefail

project_org="${PROJECT_ORG:-$(sed -n 's/^project_org:[[:space:]]*//p' IDEA.md | head -n1)}"
internal_name="${INTERNAL_NAME:-$(sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md | head -n1)}"
if [[ -z "$project_org" || -z "$internal_name" ]]; then
	printf '%s\n' 'PROJECT_ORG and INTERNAL_NAME must be available in IDEA.md or the environment' >&2
	exit 1
fi

project_tmp_dir="${PROJECT_TMP_DIR:-${TMPDIR:-$HOME/.local/tmp}/${project_org}/${internal_name}}"
mkdir -p "${project_tmp_dir}/runs"
run_dir="$(mktemp -d "${project_tmp_dir}/runs/${internal_name}-XXXXXX")"
cleanup() {
	if [[ -d "$run_dir" && ! -L "$run_dir" ]]; then
		rm -r -- "$run_dir"
	fi
}
trap cleanup EXIT

candidate_dir="${run_dir}/generated-api"
mkdir -p "$candidate_dir"
export PROJECT_ORG="$project_org"
export INTERNAL_NAME="$internal_name"
export PROJECT_TMP_DIR="$project_tmp_dir"
export GOMODCACHE="${GOMODCACHE:-${project_tmp_dir}/go/mod}"
export GOCACHE="${GOCACHE:-${project_tmp_dir}/go/build}"
export TMPDIR="$run_dir"
mkdir -p "$GOMODCACHE" "$GOCACHE"
go run ./src/cmd/apigen -out "$candidate_dir"
cmp -- "$candidate_dir/openapi.json" src/swagger/openapi.json
cmp -- "$candidate_dir/schema.graphql" src/graphql/schema.graphql
