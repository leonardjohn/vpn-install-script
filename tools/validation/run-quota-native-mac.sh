#!/usr/bin/env bash
# Run on an ordinary Mac user account; target format: ssh-alias:sudo or :root.
set -Eeuo pipefail
umask 077
[[ $# -ge 1 ]] || { echo "Usage: bash $0 server-alias:sudo server-alias:root"; exit 2; }
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ZIP="${VPN_QUOTA_TEST_ARCHIVE:-$HERE/vpn-install-script-v0.1.0-pre10-phase-cd4.5.zip}"
LAB="${VPN_QUOTA_TEST_HARNESS:-$HERE/CD4.5.4A-QUOTA-NATIVE.py}"
if [[ ! -f "$LAB" && -f "$HERE/quota-native.py" ]]; then LAB="$HERE/quota-native.py"; fi
ZIP_SHA="4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b"
LAB_SHA="6b5f33d02aa74fef12916bd3ed3040211ab25c4546acd26fd431ed0b48f19d9c"
[[ "$ZIP_SHA" =~ ^[a-f0-9]{64}$ && "$LAB_SHA" =~ ^[a-f0-9]{64}$ ]] || { echo 'Invalid expected digest'; exit 1; }
[[ -f "$ZIP" && -f "$LAB" ]]
for item in "$ZIP" "$LAB"; do
  [[ "$(basename "$item")" =~ ^[A-Za-z0-9._-]+$ ]] || { echo 'Unsafe file name'; exit 1; }
done
printf '%s  %s\n%s  %s\n' "$ZIP_SHA" "$ZIP" "$LAB_SHA" "$LAB" | shasum -a 256 -c -
echo 'PASS: local archive and acceptance script integrity'
# Validate every target before prompting or making network connections.
for target in "$@"; do
  host="${target%:*}"; mode="${target##*:}"
  [[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && ( "$mode" == sudo || "$mode" == root ) ]] || { echo 'Invalid target'; exit 1; }
done
printf 'Targets: %s\n' "$@"
echo 'This lab temporarily creates unique dummy systemd units/drop-ins and reloads the host unit manager.'
echo 'It starts/stops ONLY those dummy services; production VPNs, Nginx, SSH and firewall are not operated.'
echo 'No real quota activated, no production traffic accounted, no clock adjusted.'
echo 'A failed cleanup needs manual review. Do not run during host maintenance.'
[[ -t 0 ]] || { echo 'Interactive confirmation required.'; exit 2; }
read -r -p 'Type TEST DISPOSABLE QUOTA UNITS to proceed: ' answer
[[ "$answer" == 'TEST DISPOSABLE QUOTA UNITS' ]] || { echo 'Cancelled before upload.'; exit 0; }

mkdir -p "$HOME/vpn-validation-evidence"
EVIDENCE="$(mktemp -d "$HOME/vpn-validation-evidence/CD4.5.4A-QUOTA.XXXXXXXX")"
overall=0
for target in "$@"; do
  host="${target%:*}"; mode="${target##*:}"
  [[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && ( "$mode" == sudo || "$mode" == root ) ]] || { echo 'Invalid target'; exit 1; }
  echo "========== STAGE: $host =========="
  upload="$(ssh "$host" 'umask 077; mktemp -d /var/tmp/cd45-quota-upload.XXXXXXXX')"
  [[ "$upload" =~ ^/var/tmp/cd45-quota-upload\.[A-Za-z0-9]+$ ]] || { echo 'Unexpected upload directory'; exit 1; }
  scp "$ZIP" "$LAB" "$host:$upload/"
  command='bash -s'
  [[ "$mode" != sudo ]] || command='sudo -n bash -s'
  if ssh -T "$host" "$command -- $upload $(basename "$ZIP") $(basename "$LAB") $ZIP_SHA $LAB_SHA" <<'REMOTE' 2>&1 | tee "$EVIDENCE/$host.log"
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 ]]
UPLOAD=$1; ZIP=$2; LAB=$3; ZIP_SHA=$4; LAB_SHA=$5
[[ "$UPLOAD" =~ ^/var/tmp/cd45-quota-upload\.[A-Za-z0-9]+$ ]]
[[ "$ZIP" =~ ^[A-Za-z0-9._-]+$ && "$LAB" =~ ^[A-Za-z0-9._-]+$ ]]
[[ "$ZIP_SHA" =~ ^[a-f0-9]{64}$ && "$LAB_SHA" =~ ^[a-f0-9]{64}$ ]]
ROOT_STAGE="$(mktemp -d /var/tmp/cd45-quota-root.XXXXXXXX)"
[[ "$ROOT_STAGE" =~ ^/var/tmp/cd45-quota-root\.[A-Za-z0-9]+$ ]]
trap 'rm -rf -- "$ROOT_STAGE"' EXIT
# Copy to a new root-owned 0700 directory BEFORE checking and executing.
# The upload can be owned by the ordinary SSH account.
install -m 0600 -- "$UPLOAD/$ZIP" "$ROOT_STAGE/release.zip"
install -m 0600 -- "$UPLOAD/$LAB" "$ROOT_STAGE/quota-native.py"
cd "$ROOT_STAGE"
printf '%s  release.zip\n%s  quota-native.py\n' "$ZIP_SHA" "$LAB_SHA" | sha256sum -c -
echo 'PASS: private root-stage archive and harness verified'
grep '^PRETTY_NAME=' /etc/os-release
uname -m
nft --version
python3 -I -B quota-native.py --archive release.zip --sha256 "$ZIP_SHA" --apply-disposable-units
echo 'PASS: disposable worker returned success'
REMOTE
  then
    echo "PASS: $host disposable quota lifecycle"
  else
    overall=1
    echo "REVIEW: $host disposable quota lifecycle did not complete; stopping before later hosts"
    break
  fi
done
(
  cd "$EVIDENCE"
  shasum -a 256 ./*.log > SHA256SUMS.txt
  shasum -a 256 -c SHA256SUMS.txt
)
echo "Private evidence directory: $EVIDENCE"
if (( overall == 0 )); then echo 'CD4.5.4A all target runs: PASS'; else echo 'CD4.5.4A: REVIEW REQUIRED'; fi
echo 'Local terminal remains open.'
exit "$overall"
