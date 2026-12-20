#!/usr/bin/env bash
# Nonprivileged, isolated fixture tests for optional operator validation harnesses.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export PYTHONDONTWRITEBYTECODE=1
if [[ $EUID == 0 ]]; then
  echo 'Run validation-harness fixture tests as an ordinary user, not root.' >&2
  exit 2
fi
for test in tools/validation/test-*.py; do
  printf 'Running %s\n' "$test"
  python3 -u "$test"
done
echo 'PASS: optional validation harness fixture tests'
