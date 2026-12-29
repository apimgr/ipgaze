#!/bin/bash
# scripts/verify-licenses.sh — check shipped dependencies against approved licenses (AI.md PART 2)
# ver: 2026.11.26

set -eo pipefail

VERIFY_LICENSES_SCRIPTDIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VERIFY_LICENSES_PROJECTDIR="$(cd -- "${VERIFY_LICENSES_SCRIPTDIR}/.." && pwd)"

cd -- "${VERIFY_LICENSES_PROJECTDIR}"

echo "Checking for incompatible licenses..."

# Require go-licenses — it is pre-installed in casjaysdev/go:latest; never install inline.
command -v go-licenses >/dev/null 2>&1 || {
	echo "ERROR: go-licenses not found — run inside casjaysdev/go:latest" >&2
	exit 69
}

# Build scanner ignores from reviewed overrides. The scanner reads module and
# SPDX fields; the review note remains in the committed override file.
VERIFY_LICENSES_IGNORE=()
while read -r module _; do
	[ -n "${module}" ] || continue
	[[ "${module}" == \#* ]] && continue
	VERIFY_LICENSES_IGNORE+=(--ignore "${module}")
done <.github/license-overrides.txt

# Capture scanner output first so scanner failures fail closed under set -e.
echo "Scanning shipped dependencies..."
VERIFY_LICENSES_REPORT="$(go-licenses csv ./src/... "${VERIFY_LICENSES_IGNORE[@]}")"
VERIFY_LICENSES_REPORT="${VERIFY_LICENSES_REPORT}"$'\n'"$(awk 'NF && $1 !~ /^#/ { print $1 "," $2 }' .github/license-overrides.txt 2>/dev/null || true)"
VERIFY_LICENSES_EXCEPTIONS="$(awk 'NF && $1 !~ /^#/ { print $1 }' .github/license-exceptions.txt 2>/dev/null || true)"
VERIFY_LICENSES_AUDIT="$(awk -F, -v report="${VERIFY_LICENSES_REPORT}" -v exceptions="${VERIFY_LICENSES_EXCEPTIONS}" '
function allowed_license(value) {
  return value == "MIT" || value == "BSD-2-Clause" || value == "BSD-3-Clause" || value == "Apache-2.0" || value == "Apache-2.0 WITH LLVM-exception" || value == "ISC" || value == "MPL-2.0" || value == "Zlib" || value == "BSL-1.0" || value == "Unicode-DFS-2016" || value == "Unicode-3.0" || value == "CC0-1.0" || value == "Unlicense" || value == "GPL-2.0-or-later" || value ~ /^LGPL-2\.1(-.*)?$/ || value ~ /^LGPL-3\.0(-.*)?$/ || value ~ /^GPL-3\.0(-.*)?$/
}
BEGIN {
  count = split(report, rows, "\n")
  exception_count = split(exceptions, exception_rows, "\n")
  for (i = 1; i <= exception_count; i++) if (exception_rows[i] != "") approved[exception_rows[i]] = 1
  while ((getline line < "LICENSE.md") > 0) {
    if (line !~ /^\| /) continue
    split(line, columns, "|")
    path = columns[2]
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", path)
    license = columns[4]
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", license)
    if (path != "Library" && path != "---------") {
      paths[path] = license
    }
  }
  close("LICENSE.md")
  for (i = 1; i <= count; i++) {
    if (rows[i] == "") continue
    fields = split(rows[i], item, ",")
    package = item[1]
    license = (fields >= 3 ? item[3] : item[2])
    if (package ~ /^github.com\/apimgr\/ipgaze(\/|$)/) continue
    if (license == "Unknown" || license == "" || license ~ /unknown/i) {
      printf "Unclassified dependency license: %s (%s)\n", package, license
      failed = 1
      continue
    }
    best = ""
    for (path in paths) {
      if ((package == path || index(package, path "/") == 1) && length(path) > length(best)) best = path
    }
    if (best == "") {
      printf "Missing LICENSE.md attribution: %s (%s)\n", package, license
      failed = 1
      continue
    }
    count_licenses = split(paths[best], alternatives, /[[:space:]]*\/[[:space:]]*/)
    matched = 0
    for (j = 1; j <= count_licenses; j++) if (alternatives[j] == license) matched = 1
    if (!matched && license == "GPL-2.0" && approved[best]) {
      for (j = 1; j <= count_licenses; j++) if (alternatives[j] == "GPL-2.0-or-later") matched = 1
    }
    if (!matched) {
      printf "License mismatch: %s reports %s, LICENSE.md has %s\n", package, license, paths[best]
      failed = 1
    }
    if (!allowed_license(license)) {
      exception_ok = approved[best] && (license ~ /^AGPL/ || license == "GPL-2.0")
      if (exception_ok && license ~ /^AGPL/) {
        command = "grep -F -q -- \"" best "\" IDEA.md"
        if (system(command) != 0) exception_ok = 0
      }
      if (!exception_ok) {
        printf "Denied or unapproved dependency license: %s (%s)\n", package, license
        failed = 1
      }
    }
  }
  exit failed
}')" || {
  printf '%s\n' "${VERIFY_LICENSES_AUDIT}" >&2
  echo "ERROR: dependency attribution or license policy check failed" >&2
  exit 1
}

echo "✓ All licenses are compatible"

# Keep generated reports in a disposable run directory under the project root.
echo "Generating license report..."
VERIFY_LICENSES_TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}"
VERIFY_LICENSES_PROJECT_TMP="${PROJECT_TMP_DIR:-$VERIFY_LICENSES_TMP_ROOT/apimgr/ipgaze}"
mkdir -p "$VERIFY_LICENSES_PROJECT_TMP/runs"
VERIFY_LICENSES_LICDIR="$(mktemp -d "$VERIFY_LICENSES_PROJECT_TMP/runs/ipgaze-XXXXXX")"
trap 'rm -r -- "${VERIFY_LICENSES_LICDIR}"' EXIT
printf '%s\n' "${VERIFY_LICENSES_REPORT}" >"${VERIFY_LICENSES_LICDIR}/licenses.csv"
go-licenses save ./src/... "${VERIFY_LICENSES_IGNORE[@]}" --save_path="${VERIFY_LICENSES_LICDIR}/third_party_licenses"

echo "✓ License report generated in ${VERIFY_LICENSES_LICDIR}:"
cat "${VERIFY_LICENSES_LICDIR}/licenses.csv"
