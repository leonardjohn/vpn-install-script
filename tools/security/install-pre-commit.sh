#!/usr/bin/env bash
# Opt-in, local-only hook installation. Refuse to replace existing hooks.
set -euo pipefail
umask 077
root=$(git rev-parse --show-toplevel 2>/dev/null) || { echo 'ERROR: Run inside a Git checkout.' >&2; exit 2; }
cd -- "$root"
command -v gitleaks >/dev/null || { echo 'ERROR: Install Gitleaks first.' >&2; exit 2; }
if git config --get core.hooksPath >/dev/null 2>&1; then
  echo 'ERROR: Custom core.hooksPath is configured; integrate the staged scan into your existing hook manager.' >&2
  exit 2
fi
hook=$(git rev-parse --git-path hooks/pre-commit)
if [[ -e "$hook" || -L "$hook" ]]; then
  echo 'ERROR: Existing pre-commit hook preserved. Integrate the staged scan manually.' >&2
  exit 2
fi
mkdir -p -- "$(dirname -- "$hook")"
(
  set -C
  cat >"$hook" <<'HOOK'
#!/usr/bin/env bash
set -euo pipefail
cd -- "$(git rev-parse --show-toplevel)"
bash tools/security/scan-secrets.sh --staged
HOOK
)
# BSD/macOS chmod does not accept -- after the mode.
chmod 700 "$hook"
echo 'PASS: Local pre-commit secret scan installed.'
