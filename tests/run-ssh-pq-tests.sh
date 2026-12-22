#!/usr/bin/env bash
set -Eeuo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
[[ $EUID -ne 0 ]] || { echo 'Run SSH PQ fixtures as an ordinary user.' >&2; exit 2; }
export PYTHONDONTWRITEBYTECODE=1
bash -n scripts/vpnctl
bash -n scripts/vpn-fleet
bash -n vpn-toolkit.sh
python3 -B tests/test-ssh-pq.py
