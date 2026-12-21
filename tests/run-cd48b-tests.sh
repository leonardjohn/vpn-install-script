#!/usr/bin/env bash
# Isolated fixture tests only; no access to target VPSs.
set -Eeuo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export PYTHONDONTWRITEBYTECODE=1
[[ $EUID -ne 0 ]] || { echo 'Run fixtures as an ordinary user.' >&2; exit 2; }
bash tests/run-cd48a-tests.sh
python3 -B tests/test-cd48b-quota-reset.py
