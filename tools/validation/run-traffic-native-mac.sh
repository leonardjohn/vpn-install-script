#!/usr/bin/env bash
# Run on an ordinary Mac user account; target format: ssh-alias:sudo or :root.
set -Eeuo pipefail
umask 077
[[ $# -ge 1 ]] || { echo "Usage: bash $0 server-alias:sudo server-alias:root"; exit 2; }
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ZIP="${VPN_NATIVE_ARCHIVE:-$HERE/vpn-install-script-v0.1.0-pre10-phase-cd4.5.zip}"
LAB="${VPN_NATIVE_HARNESS:-$HERE/CD4.5.3B-TRAFFIC-NATIVE.py}"
if [[ ! -f "$LAB" && -f "$HERE/traffic-native.py" ]]; then LAB="$HERE/traffic-native.py"; fi
ZIP_SHA="${VPN_NATIVE_ARCHIVE_SHA256:-4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b}"
LAB_SHA="${VPN_NATIVE_HARNESS_SHA256:-899278b6d134f70cb0ddc6e767b58ca3c5e1b329906a0d10c31eb5ee2f2189d6}"
[[ "$ZIP_SHA" =~ ^[a-f0-9]{64}$ && "$LAB_SHA" =~ ^[a-f0-9]{64}$ ]] || { echo 'Invalid expected digest'; exit 1; }
[[ -f "$ZIP" && -f "$LAB" ]]
for item in "$ZIP" "$LAB"; do
  [[ "$(basename "$item")" =~ ^[A-Za-z0-9._-]+$ ]] || { echo 'Unsafe file name'; exit 1; }
done
printf '%s  %s\n%s  %s\n' "$ZIP_SHA" "$ZIP" "$LAB_SHA" "$LAB" | shasum -a 256 -c -
echo 'PASS: local archive and acceptance script integrity'
mkdir -p "$HOME/vpn-validation-evidence"
EVIDENCE="$(mktemp -d "$HOME/vpn-validation-evidence/CD4.5.3B-NATIVE.XXXXXXXX")"
overall=0
for target in "$@"; do
  host="${target%:*}"; mode="${target##*:}"
  [[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && ( "$mode" == sudo || "$mode" == root ) ]] || { echo 'Invalid target'; exit 1; }
  echo "========== STAGE: $host =========="
  upload="$(ssh "$host" 'umask 077; mktemp -d /var/tmp/cd45-native-upload.XXXXXXXX')"
  [[ "$upload" =~ ^/var/tmp/cd45-native-upload\.[A-Za-z0-9]+$ ]] || { echo 'Unexpected upload directory'; exit 1; }
  scp "$ZIP" "$LAB" "$host:$upload/"
  command='bash -s'
  [[ "$mode" != sudo ]] || command='sudo -n bash -s'
  if ssh -T "$host" "$command -- $upload $(basename "$ZIP") $(basename "$LAB") $ZIP_SHA $LAB_SHA" <<'REMOTE' 2>&1 | tee "$EVIDENCE/$host.log"
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 ]]
UPLOAD=$1; ZIP=$2; LAB=$3; ZIP_SHA=$4; LAB_SHA=$5
[[ "$UPLOAD" =~ ^/var/tmp/cd45-native-upload\.[A-Za-z0-9]+$ ]]
[[ "$ZIP" =~ ^[A-Za-z0-9._-]+$ && "$LAB" =~ ^[A-Za-z0-9._-]+$ ]]
[[ "$ZIP_SHA" =~ ^[a-f0-9]{64}$ && "$LAB_SHA" =~ ^[a-f0-9]{64}$ ]]
ROOT_STAGE="$(mktemp -d /var/tmp/cd45-native-root.XXXXXXXX)"
[[ "$ROOT_STAGE" =~ ^/var/tmp/cd45-native-root\.[A-Za-z0-9]+$ ]]
trap 'rm -rf -- "$ROOT_STAGE"' EXIT
# Copy to a new root-owned 0700 directory BEFORE checking and executing.
# The upload can be owned by the ordinary SSH account.
install -m 0600 -- "$UPLOAD/$ZIP" "$ROOT_STAGE/release.zip"
install -m 0600 -- "$UPLOAD/$LAB" "$ROOT_STAGE/traffic-native.py"
cd "$ROOT_STAGE"
printf '%s  release.zip\n%s  traffic-native.py\n' "$ZIP_SHA" "$LAB_SHA" | sha256sum -c -
echo 'PASS: private root-stage archive and harness verified'
grep '^PRETTY_NAME=' /etc/os-release
uname -m
nft --version
python3 -I -B traffic-native.py --archive release.zip --sha256 "$ZIP_SHA" --apply-isolated
echo 'PASS: isolated worker returned success'
REMOTE
  then
    echo "PASS: $host isolated native acceptance"
  else
    overall=1
    echo "REVIEW: $host isolated native acceptance did not complete"
  fi
done
(
  cd "$EVIDENCE"
  shasum -a 256 ./*.log > SHA256SUMS.txt
  shasum -a 256 -c SHA256SUMS.txt
)
echo "Private evidence directory: $EVIDENCE"
if (( overall == 0 )); then echo 'CD4.5.3B all target runs: PASS'; else echo 'CD4.5.3B: REVIEW REQUIRED'; fi
echo 'Local terminal remains open.'
exit "$overall"
