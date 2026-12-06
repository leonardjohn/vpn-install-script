#!/usr/bin/env bash
# Called by the installer under its installation lock. No queue changes.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mode=${2:?mode required}
backup=${3:?backup directory required}
sys=/etc/sysctl.d/99-vpn-network.conf
mod=/etc/modules-load.d/vpn-network.conf
fail(){ echo "Network optimization: $*" >&2; exit 1; }
[[ $mode =~ ^(auto|bbr|cubic)$ ]] || fail 'invalid mode'
[[ $mode != auto ]] || exit 0
case ${1:?action required} in
check)
  for f in "$sys" "$mod"; do
    [[ ! -e $f && ! -L $f ]] || fail "existing configuration: $f"
  done
  for d in /etc/sysctl.d /run/sysctl.d /usr/local/lib/sysctl.d /usr/lib/sysctl.d /lib/sysctl.d; do
    for f in "$d"/*.conf; do
      [[ -f $f ]] || continue
      if grep -Eq '^[[:space:]]*-?net[./]ipv4[./]tcp_congestion_control[[:space:]]*=' "$f"; then fail "conflicting setting: $f"; fi
    done
  done
  if [[ -f /etc/sysctl.conf ]] && grep -Eq '^[[:space:]]*-?net[./]ipv4[./]tcp_congestion_control[[:space:]]*=' /etc/sysctl.conf; then fail 'conflicting legacy setting'; fi
  if ! sysctl -n net.ipv4.tcp_available_congestion_control | tr ' ' '\n' | grep -Fxq "$mode"; then
    modprobe -n "tcp_$mode" || fail "unsupported algorithm: $mode"
  fi
  echo "Network optimization preflight: PASS ($mode)"
  ;;
apply)
  bash "$0" check "$mode" "$backup"
  mkdir -m 700 "$backup"
  sysctl -n net.ipv4.tcp_congestion_control > "$backup/original"
  sysctl -n net.core.default_qdisc > "$backup/qdisc"
  if ! sysctl -n net.ipv4.tcp_available_congestion_control | tr ' ' '\n' | grep -Fxq "$mode"; then modprobe "tcp_$mode"; fi
  sysctl -n net.ipv4.tcp_available_congestion_control | tr ' ' '\n' | grep -Fxq "$mode"
  if [[ $mode == bbr ]]; then
    (set -o noclobber; printf '# VPN Deployment Toolkit\ntcp_bbr\n' > "$mod")
    touch "$backup/module-created"
    chmod 644 "$mod"
  fi
  (set -o noclobber; printf '# VPN Deployment Toolkit\nnet.ipv4.tcp_congestion_control = %s\n' "$mode" > "$sys")
  touch "$backup/sysctl-created"
  chmod 644 "$sys"
  sysctl -p "$sys"
  [[ $(sysctl -n net.ipv4.tcp_congestion_control) == "$mode" ]]
  [[ $(sysctl -n net.core.default_qdisc) == "$(cat "$backup/qdisc")" ]]
  ;;
rollback)
  [[ -f $backup/original ]] || exit 0
  rc=0
  if [[ -f $backup/sysctl-created ]]; then rm -f "$sys" || rc=1; fi
  if [[ -f $backup/module-created ]]; then rm -f "$mod" || rc=1; fi
  sysctl -w "net.ipv4.tcp_congestion_control=$(cat "$backup/original")" || rc=1
  exit "$rc"
  ;;
*) fail 'invalid action';;
esac
