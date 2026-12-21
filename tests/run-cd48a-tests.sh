#!/usr/bin/env bash
# Selected isolated fixture suites. No SSH, native firewall or service actions.
set -Eeuo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export PYTHONDONTWRITEBYTECODE=1
[[ $EUID -ne 0 ]] || { echo 'Run fixtures as an ordinary user.' >&2; exit 2; }
for file in install.sh install-with-traffic.sh scripts/vpnctl vpn-toolkit.sh; do bash -n "$file"; done
python3 - <<'PY'
import ast
from pathlib import Path
for path in [*Path('tools/lifecycle').glob('*.py'),Path('tests/test-cd48a-unified.py')]:
    ast.parse(path.read_text(),filename=str(path))
print('CD4.8A Python syntax passed')
PY
bash tests/run-cd47-tests.sh
python3 -B tests/test-cd48a-unified.py
python3 -B tests/test-installer-integration.py
python3 -B tests/test-pre10-upgrade.py
python3 -B tests/test-platform-support.py
bash tests/test-pre9-cli.sh
bash tests/test-installer-metadata.sh
