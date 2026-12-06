#!/usr/bin/env bash
# Run from any directory; CI and local use the same commands.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

proof_sources=(MigrationGuard.lean Checks.lean)
for file in "${proof_sources[@]}"; do
  test -f "$file"
done
if grep -En '(^|[^[:alnum:]_])(sorry|admit|axiom|native_decide|unsafe)([^[:alnum:]_]|$)' "${proof_sources[@]}"; then
  echo 'Proof check rejected an admission, custom axiom, or unsupported proof escape.' >&2
  exit 1
fi

lake build
audit="$(lake env lean -DwarningAsError=true Checks.lean)"
printf '%s\n' "$audit"
theorems="$(printf '%s\n' "$audit" | grep -E "^'MigrationGuard\.")"
count="$(printf '%s\n' "$theorems" | sort -u | wc -l | tr -d '[:space:]')"
if [[ "$count" != 9 ]]; then
  echo 'Expected nine distinct theorem dependency reports.' >&2
  exit 1
fi
if printf '%s\n' "$theorems" | grep -Ev "(does not depend on any axioms|depends on axioms: \[propext\])$"; then
  echo 'Unexpected theorem dependency.' >&2
  exit 1
fi
