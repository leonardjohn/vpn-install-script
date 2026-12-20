#!/usr/bin/env bash
# Stop only the two opt-in timers. Keep private accounting and backup intact; no quota policy may remain.
set -euo pipefail
[[ $# == 1 && $1 == --apply && $EUID == 0 ]] || { echo 'Usage: bash tools/traffic/disable-timers.sh --apply (root)'; exit 2; }
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
# Never disable accounting while a live quota gate or transaction remains.
for name in quota-policy.json quota-journal.json quota.blocked; do
  [[ ! -e "/var/lib/vpn-deploy-traffic/$name" && ! -L "/var/lib/vpn-deploy-traffic/$name" ]] || {
    echo 'Disable quota enforcement safely before stopping timers.'; exit 1; }
done
# Do not operate on unrelated or customized unit files.
for unit in vpn-traffic-meter.service vpn-traffic-sample.service vpn-traffic-sample.timer vpn-traffic-publish.service vpn-traffic-publish.timer; do
  cmp -s "$unit" "/etc/systemd/system/$unit" || { echo "Unexpected unit: $unit";exit 1; }
done
systemctl disable --now vpn-traffic-sample.timer vpn-traffic-publish.timer
for unit in vpn-traffic-sample.service vpn-traffic-publish.service; do
  state="$(systemctl show -p ActiveState --value "$unit")"
  [[ "$state" == inactive || "$state" == failed ]] || {
    echo "PENDING: $unit still running; let it finish before removing header."; exit 2; }
done
systemctl stop vpn-traffic-meter.service
echo 'PASS: traffic timers stopped; ledger, unit files and last published header retained.'
echo 'To remove the displayed header, run usage.py remove-header --apply separately.'
