#!/usr/bin/env bash
# Offline fixtures only; never run on a live deployment as root.
set -Eeuo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export PYTHONDONTWRITEBYTECODE=1
[[ $EUID -ne 0 ]] || { echo 'Run fixtures as an ordinary user.' >&2; exit 2; }
bash tests/run-cd49c-tests.sh
# Match the actual installed publisher/controller interpreter, not a custom
# Python distribution that may automatically inject extra trust anchors.
/usr/bin/python3 -I -B tests/test-cd49d-ipv4.py
