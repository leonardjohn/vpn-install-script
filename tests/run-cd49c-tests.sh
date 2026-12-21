#!/usr/bin/env bash
# Offline fixtures only; never run on a live deployment as root.
set -Eeuo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export PYTHONDONTWRITEBYTECODE=1
[[ $EUID -ne 0 ]] || { echo 'Run fixtures as an ordinary user.' >&2; exit 2; }
bash -n install-vpn.sh
python3 -B - <<'PY'
import ast
from pathlib import Path
for folder in ('scripts','tools/lifecycle','tools/audit','tools/traffic'):
    for p in Path(folder).glob('*.py'):
        ast.parse(p.read_text(),filename=str(p),feature_version=(3,9))
print('Python 3.9 grammar compatibility check passed (not native runtime acceptance)')
PY
bash tests/run-cd49b-tests.sh
python3 -B tests/test-cd49c-oracle9.py
