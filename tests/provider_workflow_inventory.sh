#!/usr/bin/env bash
# @@License : WTFPL
# Check the required Part 27 workflow inventory across all five providers.
set -euo pipefail

PROJECT_ROOT="$(dirname -- "$(dirname -- "$(realpath -- "${BASH_SOURCE[0]}")")")"
required_workflows=(ci release beta devel docker)

check_workflow() {
  local provider="$1" file="$2"
  if [[ ! -s "$file" ]]; then
    printf 'Missing or empty %s workflow: %s\n' "$provider" "${file#"$PROJECT_ROOT"/}" >&2
    return 1
  fi
}

for workflow in "${required_workflows[@]}"; do
  check_workflow GitHub "$PROJECT_ROOT/.github/workflows/$workflow.yml"
  check_workflow Gitea "$PROJECT_ROOT/.gitea/workflows/$workflow.yml"
  check_workflow Forgejo "$PROJECT_ROOT/.forgejo/workflows/$workflow.yml"
done
check_workflow GitLab "$PROJECT_ROOT/.gitlab-ci.yml"
check_workflow Jenkins "$PROJECT_ROOT/Jenkinsfile"

printf 'Part 27 workflow inventory is present for GitHub, GitLab, Gitea, Forgejo, and Jenkins.\n'
