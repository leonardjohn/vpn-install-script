#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
source "$ROOT/lib/platform.sh"
CONFIG="$ROOT/config/server.env"
while (($#)); do
  case "$1" in
    --config) CONFIG=${2:?missing config path}; shift 2;;
    *) echo "Usage: $0 [--config PATH]" >&2; exit 2;;
  esac
done
[[ $EUID -eq 0 ]] || { echo 'Run with sudo/root.' >&2; exit 1; }
platform_detect || { echo 'ERROR: unsupported platform.' >&2; exit 1; }
bash "$ROOT/scripts/validate-server-config.sh" "$CONFIG"
echo
echo '========== SERVER PREFLIGHT (READ ONLY) =========='
printf 'OS: %s\n' "$PLATFORM_LABEL"
printf 'Architecture: %s\n' "$PLATFORM_ARCH"
network_mode=$(PYTHONPATH="$ROOT/scripts" python3 -c 'import sys; from config_reader import parse_env; print(parse_env(sys.argv[1]).get("TCP_CONGESTION_CONTROL", "default"))' "$CONFIG")
python3 "$ROOT/scripts/bbr.py" check "$network_mode"
echo; echo '--- Package health ---'
if [[ "$PLATFORM_FAMILY" == debian ]]; then
  dpkg --audit
  apt-get check
else
  dnf check
fi
for cmd in xray sing-box nginx; do
  if command -v "$cmd" >/dev/null 2>&1; then echo "CONFLICT: $cmd already exists at $(command -v "$cmd")"; else echo "OK: $cmd not installed"; fi
done
for svc in xray sing-box nginx; do
  state=$(systemctl is-active "$svc" 2>/dev/null || true)
  [[ "$state" == active ]] && echo "CONFLICT: $svc service is active" || echo "OK: $svc service not active"
done
echo; echo '--- Listening sockets ---'
ss -tulpen
 echo; echo '--- Firewall tooling ---'
for cmd in nft iptables ufw firewall-cmd; do command -v "$cmd" || true; done
 echo; echo '--- Time synchronization ---'
timedatectl status --no-pager || true
 echo; echo 'Preflight completed. No packages, services, firewall rules, or files were changed.'
