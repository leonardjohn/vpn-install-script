#!/usr/bin/env bash
# CD4.9D opt-in provider-neutral fresh installer. Existing installs are refused.
set -Eeuo pipefail
umask 077
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
if [[ ! -x /usr/bin/python3 ]]; then
  printf 'Python 3 is required. Install it from your trusted OS repository first.\n' >&2
  exit 2
fi
exec /usr/bin/python3 -I -B "$HERE/tools/lifecycle/deploy_vpn.py" "$@"
