#!/usr/bin/env bash
# Selected CD4.9 and SSH fixtures; never execute on a live deployment as root.
set -Eeuo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
[[ $EUID -ne 0 ]] || { echo 'Run fixtures as an ordinary user.' >&2; exit 2; }
export PYTHONDONTWRITEBYTECODE=1
bash tests/run-cd49d-tests.sh
bash tests/run-ssh-pq-tests.sh
python3 -B tests/test-cd49-ssh-integration.py
