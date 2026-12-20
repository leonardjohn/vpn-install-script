#!/usr/bin/env bash
# Explicit opt-in. Run only after manual header acceptance.
set -Eeuo pipefail
umask 077
[[ $# == 1 && $1 == --apply && $EUID == 0 ]] || {
  echo 'Usage (root, from verified source): bash tools/traffic/enable-timers.sh --apply'; exit 2; }
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PATH=/usr/sbin:/usr/bin:/sbin:/bin
. /etc/os-release
case "$ID:$VERSION_ID:$(uname -m)" in ol:9*:aarch64|debian:12:x86_64) ;; *) echo 'Unsupported platform'; exit 1 ;; esac
# Initialization and a manual successful publish must precede this step.
test -f /var/lib/vpn-deploy-traffic/nginx-original.conf
python3 -B "$HERE/usage.py" verify-header
[[ ! -e /var/lib/vpn-deploy-traffic/meter.retired ]] || { echo "Retired meter; review before setup"; exit 1; }
target=/opt/vpn-toolkit-traffic
units=(vpn-traffic-meter.service vpn-traffic-sample.service vpn-traffic-sample.timer vpn-traffic-publish.service vpn-traffic-publish.timer)
[[ ! -e "$target" && ! -L "$target" ]] || { echo 'Existing add-on directory: review manually'; exit 1; }
for unit in "${units[@]}"; do
  [[ ! -e "/etc/systemd/system/$unit" && ! -L "/etc/systemd/system/$unit" ]] ||
    { echo "Existing unit: $unit"; exit 1; }
  [[ "$(systemctl show -p LoadState --value "$unit")" == not-found ]] ||
    { echo "Conflicting unit: $unit"; exit 1; }
done
created=()
made=0
rollback(){
  rc=$?
  if (( rc != 0 )); then
    set +e
    systemctl disable --now vpn-traffic-sample.timer vpn-traffic-publish.timer >/dev/null 2>&1
    # Do not interrupt a potentially executing header transaction.
    for service in vpn-traffic-sample.service vpn-traffic-publish.service; do
      if systemctl is-active --quiet "$service" || [[ "$(systemctl show -p ActiveState --value "$service")" == activating ]]; then
        echo "REVIEW: $service may still be active; units and script retained. Inspect manually."
        return "$rc"
      fi
    done
    for file in "${created[@]}"; do rm -f -- "$file"; done
    (( made == 0 )) || rm -rf -- "$target"
    systemctl daemon-reload
    echo 'STOP: timer setup failed; reviewed ledger/header retained.'
  fi
}
trap rollback EXIT
mkdir -m 0700 "$target"; made=1
install -m 0700 "$HERE/usage.py" "$HERE/port_meter.py" "$HERE/quota.py" "$target/"
for unit in "${units[@]}"; do
  path="/etc/systemd/system/$unit"
  (set -o noclobber; cat "$HERE/$unit" > "$path")
  created+=("$path")
  chmod 0644 "$path"
done
if [[ "$ID" == ol && "$(getenforce)" != Disabled ]]; then
  restorecon -v "$target" "$target/usage.py" "$target/port_meter.py" "$target/quota.py" "${created[@]}"
fi
systemctl daemon-reload
systemctl enable --now vpn-traffic-sample.timer vpn-traffic-publish.timer
systemctl is-active --quiet vpn-traffic-sample.timer
systemctl is-active --quiet vpn-traffic-publish.timer
trap - EXIT
echo 'PASS: optional traffic timers installed. No VPN engine restart or firewall change requested.'
