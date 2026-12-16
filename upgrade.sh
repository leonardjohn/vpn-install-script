#!/usr/bin/env bash
set -Eeuo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
[[ "$(id -u)" == 0 ]] || { echo "Run with sudo: bash upgrade.sh" >&2; exit 1; }
exec python3 "$HERE/scripts/pre10-upgrade.py" --source-root "$HERE" "$@"
