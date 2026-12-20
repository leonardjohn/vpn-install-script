#!/usr/bin/env bash
# Run from ordinary Mac account. Debian-only, never enforce quota.
set -Eeuo pipefail
umask 077
[[ $# == 2 ]] || { echo "Usage: bash $0 debian-alias:root:interface quota-bytes"; exit 2; }
target=$1; quota=$2
host="${target%%:*}"; rest="${target#*:}"; mode="${rest%%:*}"; iface="${rest#*:}"
[[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && "$mode" == root &&
   "$iface" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ && "$iface" != lo &&
   "$quota" =~ ^[1-9][0-9]{0,18}$ ]] || { echo 'Invalid target or quota bytes'; exit 2; }
[[ "$(uname -s)" == Darwin && $EUID != 0 ]] || { echo 'Run from ordinary Mac account'; exit 2; }
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ZIP="${VPN_TRAFFIC_PILOT_ARCHIVE:-$HERE/vpn-install-script-v0.1.0-pre10-phase-cd4.5.zip}"
PREFLIGHT="${VPN_TRAFFIC_PILOT_PREFLIGHT:-$HERE/CD4.5.5A-TRAFFIC-PREFLIGHT.py}"
OLD="${VPN_TRAFFIC_PILOT_HARNESS:-$HERE/CD4.5.5B-TRAFFIC-METER-PILOT.py}"
LAB="${VPN_TRAFFIC_DEBIAN_PILOT:-$HERE/CD4.5.7A-TRAFFIC-DEBIAN-METER.py}"
if [[ ! -f "$PREFLIGHT" && -f "$HERE/traffic-rollout-preflight.py" ]]; then PREFLIGHT="$HERE/traffic-rollout-preflight.py"; fi
if [[ ! -f "$OLD" && -f "$HERE/traffic-meter-pilot.py" ]]; then OLD="$HERE/traffic-meter-pilot.py"; fi
if [[ ! -f "$LAB" && -f "$HERE/traffic-debian-meter-pilot.py" ]]; then LAB="$HERE/traffic-debian-meter-pilot.py"; fi
ZIP_SHA=4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b
PRE_SHA=4802ea11a951856aeadd1ec594bbe4310bfe87c0e99f0f3a58b53f1ce0388659
OLD_SHA=33d933821d3858823ca8a52135e7f4c178177961ce143d66eeda79300a97449d
LAB_SHA=ee5a62de99bb5308b24bfcb7468ac78b114ea35299b859575f1cdd8056000c0f
for item in "$ZIP" "$PREFLIGHT" "$OLD" "$LAB"; do
  [[ -f "$item" && "$(basename "$item")" =~ ^[A-Za-z0-9._-]+$ ]] || { echo 'Missing or unsafe staged input'; exit 1; }
done
printf '%s  %s\n%s  %s\n%s  %s\n%s  %s\n' "$ZIP_SHA" "$ZIP" "$PRE_SHA" "$PREFLIGHT" "$OLD_SHA" "$OLD" "$LAB_SHA" "$LAB" | shasum -a 256 -c -
echo 'PASS: pinned archive, previously validated preflight and pilot integrity'
printf 'Debian-only target: %s\nExternal NIC: %s\nMonthly display allowance: %s bytes\n' "$host" "$iface" "$quota"
echo 'This creates a private recovery archive and exactly one counter-only nftables table plus a root-only ledger.'
echo 'No header publication, timers, quota enforcement, production service start/stop/reload, SSH or existing firewall changes.'
echo 'No Oracle changes. Accounting starts now; usage before initialization is not reconstructed. A failed or interrupted init must be reviewed, not repeated.'
[[ -t 0 ]] || { echo 'Interactive confirmation required.'; exit 2; }
read -r -p 'Type INITIALIZE RACKNERD ACCOUNTING to proceed: ' answer
[[ "$answer" == 'INITIALIZE RACKNERD ACCOUNTING' ]] || { echo 'Cancelled before upload.'; exit 0; }

mkdir -p "$HOME/vpn-validation-evidence"
EVIDENCE="$(mktemp -d "$HOME/vpn-validation-evidence/CD4.5.7A-RACKNERD-PILOT.XXXXXXXX")"
echo "========== STAGE: $host =========="
upload="$(ssh "$host" 'umask 077; mktemp -d /var/tmp/cd457a-upload.XXXXXXXX')"
[[ "$upload" =~ ^/var/tmp/cd457a-upload\.[A-Za-z0-9]+$ ]] || { echo 'Unexpected upload directory'; exit 1; }
scp "$ZIP" "$PREFLIGHT" "$OLD" "$LAB" "$host:$upload/"
command='bash -s'
overall=0
if ssh -T "$host" "$command -- $upload $(basename "$ZIP") $(basename "$PREFLIGHT") $(basename "$OLD") $(basename "$LAB") $ZIP_SHA $PRE_SHA $OLD_SHA $LAB_SHA $iface $quota" <<'REMOTE' 2>&1 | tee "$EVIDENCE/$host.log"
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 && $# == 11 ]]
UPLOAD=$1; ZIP=$2; PRE=$3; OLD=$4; LAB=$5; ZIP_SHA=$6; PRE_SHA=$7; OLD_SHA=$8; LAB_SHA=$9; IFACE=${10}; QUOTA=${11}
[[ "$UPLOAD" =~ ^/var/tmp/cd457a-upload\.[A-Za-z0-9]+$ &&
   "$ZIP" =~ ^[A-Za-z0-9._-]+$ && "$PRE" =~ ^[A-Za-z0-9._-]+$ && "$OLD" =~ ^[A-Za-z0-9._-]+$ && "$LAB" =~ ^[A-Za-z0-9._-]+$ &&
   "$ZIP_SHA" =~ ^[a-f0-9]{64}$ && "$PRE_SHA" =~ ^[a-f0-9]{64}$ && "$OLD_SHA" =~ ^[a-f0-9]{64}$ && "$LAB_SHA" =~ ^[a-f0-9]{64}$ &&
   "$IFACE" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ && "$IFACE" != lo && "$QUOTA" =~ ^[1-9][0-9]{0,18}$ ]]
ROOT_STAGE="$(mktemp -d /var/tmp/cd457a-root.XXXXXXXX)"
[[ "$ROOT_STAGE" =~ ^/var/tmp/cd457a-root\.[A-Za-z0-9]+$ ]]
trap 'rm -rf -- "$ROOT_STAGE"' EXIT
# Open only non-symlink regular staged files, verify bounded bytes before
# writing to private root staging. No user-controlled path is imported.
python3 -I -B - "$UPLOAD" "$ROOT_STAGE" "$ZIP" "$PRE" "$OLD" "$LAB" "$ZIP_SHA" "$PRE_SHA" "$OLD_SHA" "$LAB_SHA" <<'PY'
import hashlib,os,stat,sys
upload,target,*items=sys.argv[1:]
names=items[:4];digests=items[4:]
directory=os.open(upload,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    for name,digest,dest,limit in zip(names,digests,('release.zip','preflight.py','pilot.py','debian.py'),(32*1024*1024,1024*1024,1024*1024,1024*1024)):
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
        with os.fdopen(fd,'rb') as f:
            info=os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or not 0<info.st_size<limit:raise SystemExit('STOP: unsafe input')
            raw=f.read(limit)
        if hashlib.sha256(raw).hexdigest()!=digest:raise SystemExit('STOP: staged input digest mismatch')
        with open(os.path.join(target,dest),'xb') as f:f.write(raw)
        print(dest+': OK',flush=True)
finally:os.close(directory)
PY
cd "$ROOT_STAGE"
echo 'PASS: all staged inputs verified in private root directory'
python3 -I -B debian.py --archive release.zip --preflight preflight.py --pilot pilot.py --interface "$IFACE" --quota-bytes "$QUOTA" --apply-accounting-only
REMOTE
then
  grep -qx 'CD4.5.7A DEBIAN ACCOUNTING-ONLY PILOT: PASS' "$EVIDENCE/$host.log" || overall=1
  if (( overall == 0 )); then echo 'PASS: Debian accounting-only pilot'; fi
else
  overall=1
  echo 'REVIEW: Debian pilot incomplete. Do not rerun initialization or manually delete a meter table.'
fi
(
 cd "$EVIDENCE"
 shasum -a 256 ./*.log > SHA256SUMS.txt
 shasum -a 256 -c SHA256SUMS.txt
)
echo "Private local evidence directory: $EVIDENCE"
if (( overall == 0 )); then echo 'CD4.5.7A: PASS'; else echo 'CD4.5.7A: REVIEW REQUIRED'; fi
echo 'Local terminal remains open.'
exit "$overall"
