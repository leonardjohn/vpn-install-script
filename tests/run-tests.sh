#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export PYTHONDONTWRITEBYTECODE=1
[[ $EUID -ne 0 ]] || { echo "Run fixture tests as an ordinary user, not root." >&2; exit 2; }

for program in qrencode zbarimg; do
  if ! command -v "$program" >/dev/null; then
    printf 'Full regression suite requires %s on PATH.\n' "$program" >&2
    exit 1
  fi
done

if ! command -v git >/dev/null; then
  printf 'SKIP: git diff --check (Git is unavailable).\n'
elif [[ "$(git rev-parse --is-inside-work-tree 2>/dev/null)" == true ]]; then
  git diff --check -- .
  printf 'PASS: git diff --check\n'
else
  printf 'SKIP: git diff --check (source is outside a Git working tree).\n'
fi

if [[ -f bootstrap.sh ]]; then bash -n bootstrap.sh; fi
bash -n install.sh
bash -n upgrade.sh
bash -n vpn-bbr-update.sh

bash -n scripts/vpn-dns
for script in lib/*.sh scripts/*.sh tests/*.sh tools/*/*.sh; do
  bash -n "$script"
done
python3 - <<'PY'
from pathlib import Path

paths = [*Path('scripts').glob('*.py'), Path('scripts/vpn-sub'),
         *Path('tests').glob('*.py'), *Path('tools').rglob('*.py')]
for path in paths:
    compile(path.read_bytes(), str(path), 'exec')
print(f'Python syntax passed for {len(paths)} files.')
PY
for test in tests/test-*.py; do
  printf 'Running %s\n' "$test"
  python3 -u "$test"
done
for test in tests/test-*.sh; do
  if [[ "$test" == tests/test-bootstrap.sh && ! -f bootstrap.sh ]]; then
    printf 'SKIP: %s (standalone bootstrap is absent from installation payload).\n' "$test"
    continue
  fi
  printf 'Running %s\n' "$test"
  bash "$test"
done

echo "========== OPTIONAL VALIDATION HARNESS FIXTURES =========="
bash tests/run-validation-harness-tests.sh
