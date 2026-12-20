#!/usr/bin/env bash
# Selected isolated CD4.7 and existing CD4.5 traffic fixtures; no live VPS access.
set -Eeuo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export PYTHONDONTWRITEBYTECODE=1
[[ $EUID -ne 0 ]] || { printf '%s\n' 'Run selected fixture tests as an ordinary user.' >&2; exit 2; }
bash -n vpn-toolkit.sh
python3 - <<'PY'
import ast
from pathlib import Path
paths=[*Path('tools/lifecycle').glob('*.py'),Path('tools/audit/deployment.py')]
for p in paths:ast.parse(p.read_text(),filename=str(p))
print('CD4.7 Python syntax passed')
PY
for t in tests/test-cd47a-audit.py tests/test-cd47b1-plan.py tests/test-cd47b2-billing.py tests/test-cd47b3-prepare.py tests/test-cd47c-traffic.py tests/test-cd47d-subscription.py tests/test-cd45-tools.py; do
    printf '\n========== %s ==========\n' "$t"
    python3 -B "$t"
done
