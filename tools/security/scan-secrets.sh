#!/usr/bin/env bash
# Read-only scan. Never print raw Gitleaks findings or store reports in the checkout.
set -euo pipefail
umask 077

if [[ $# != 1 ]]; then
  echo 'Usage: bash tools/security/scan-secrets.sh --history|--staged' >&2
  exit 2
fi
case "$1" in
  --history) mode=history ;;
  --staged) mode=staged ;;
  *) echo 'Choose --history or --staged.' >&2; exit 2 ;;
esac
command -v git >/dev/null || { echo 'ERROR: Git is required.' >&2; exit 2; }
command -v gitleaks >/dev/null || { echo 'ERROR: Install Gitleaks 8.30.1 (or review a compatible newer version).' >&2; exit 2; }
root=$(git rev-parse --show-toplevel 2>/dev/null) || { echo 'ERROR: Run inside a Git checkout.' >&2; exit 2; }
cd -- "$root"
root=$(pwd -P)
if [[ "$mode" == history ]]; then
  [[ "$(git rev-parse --is-shallow-repository)" == false ]] || {
    echo 'ERROR: History is shallow; fetch the complete history before scanning.' >&2
    exit 2
  }
  opts=(--log-opts="--all --full-history -m")
else
  opts=(--pre-commit --staged)
fi

# Use a private external directory, default rules, and no project-controlled
# ignore files. No report or log is persisted by default, including on failures.
work=$(mktemp -d "${TMPDIR:-/tmp}/vpn-secret-scan.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
work=$(cd -- "$work" && pwd -P)
case "$work/" in
  "$root/"*) echo 'ERROR: Temporary scan directory must be outside the checkout.' >&2; exit 2 ;;
esac
cat >"$work/rules.toml" <<'RULES'
title = "VPN source secret scan"
[extend]
useDefault = true
RULES
: >"$work/.gitleaksignore"
rc=0
gitleaks git "${opts[@]}" --config="$work/rules.toml" \
  --gitleaks-ignore-path="$work/.gitleaksignore" --ignore-gitleaks-allow \
  --redact=100 --exit-code=10 --no-banner --no-color \
  . >"$work/scan.log" 2>&1 || rc=$?
case "$rc" in
  0) echo "PASS: Gitleaks $mode scan (no findings)." ;;
  10) echo "FAIL: Potential secrets detected in $mode scan; investigate privately." >&2; exit 10 ;;
  *) echo "ERROR: Gitleaks failed (exit $rc); investigate privately." >&2; exit 2 ;;
esac
