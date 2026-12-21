#!/usr/bin/env bash
# Opt-in fresh core + CD4.7 traffic candidate. Does not upgrade existing servers.
set -Eeuo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
exec python3 -I -B "$HERE/tools/lifecycle/fresh_install.py" "$@"
