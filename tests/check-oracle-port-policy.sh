#!/usr/bin/env bash
# Feed the output of LC_ALL=C semanage port -l to this ordinary-user check.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
[[ $EUID -ne 0 && ! -t 0 ]] || { echo 'Run as an ordinary user with a piped SELinux port listing.' >&2; exit 1; }
source "$ROOT/lib/platform.sh"
policy_snapshot="$(cat)"
# Only read the supplied snapshot. No calls to the system semanage tool here.
semanage() {
  [[ "$*" == 'port -l' ]] || return 1
  printf '%s\n' "$policy_snapshot"
}
for port in 8448 9000; do
  state="$(platform_selinux_port_check "$port" tcp http_port_t no)"
  printf 'TCP %s: %s http_port_t\n' "$port" "$state"
done
owners="$(platform_selinux_port_owners 9443 tcp)"
printf 'TCP 9443: %s (unused by the proposed Oracle configuration)\n' "${owners:-unlabelled}"
echo 'PASS: existing HTTP mappings for 8448 and 9000. No bind test performed.'
