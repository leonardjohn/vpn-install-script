#!/usr/bin/env bash
# Offline fixtures only. Never run as root on a deployed target.
set -Eeuo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export PYTHONDONTWRITEBYTECODE=1
[[ $EUID -ne 0 ]] || { echo 'Run fixtures as an ordinary user.' >&2; exit 2; }
for f in install.sh install-vpn.sh lib/platform.sh; do bash -n "$f"; done
python3 -B - <<'PY'
import ast
from pathlib import Path
for path in ('scripts/stage-debian13-cert.py','tools/audit/managed_debian13.py','tests/test-cd49b-debian13.py'):
    ast.parse(Path(path).read_text(),filename=path)
print('CD4.9B Python syntax passed')
PY
bash tests/run-cd49a-tests.sh
python3 -B tests/test-certificates.py
python3 -B tests/test-cd49b-debian13.py
