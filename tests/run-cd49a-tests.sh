#!/usr/bin/env bash
# Offline fixtures; do not run on a production VPS as root.
set -Eeuo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export PYTHONDONTWRITEBYTECODE=1
[[ $EUID -ne 0 ]] || { echo 'Run fixtures as an ordinary user.' >&2; exit 2; }
bash -n install-vpn.sh
python3 -B - <<'PY'
import ast
from pathlib import Path
for f in ('tools/lifecycle/deploy_vpn.py','tests/test-cd49a-deploy.py'):
    ast.parse(Path(f).read_text(), filename=f)
print('CD4.9A Python syntax passed')
PY
bash tests/run-cd48b-tests.sh
python3 -B tests/test-cd49a-deploy.py
