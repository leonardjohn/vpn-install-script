#!/usr/bin/env bash
# Run from ordinary Mac account. Oracle-only, never enforce quota.
set -Eeuo pipefail
umask 077
[[ $# == 2 ]] || { echo "Usage: bash $0 oracle-alias:sudo:interface quota-bytes"; exit 2; }
target=$1; quota=$2
host="${target%%:*}"; rest="${target#*:}"; mode="${rest%%:*}"; iface="${rest#*:}"
[[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && ( "$mode" == sudo || "$mode" == root ) &&
   "$iface" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ && "$iface" != lo &&
   "$quota" =~ ^[1-9][0-9]{0,18}$ ]] || { echo 'Invalid target or quota bytes'; exit 2; }
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ZIP="${VPN_TRAFFIC_PILOT_ARCHIVE:-$HERE/vpn-install-script-v0.1.0-pre10-phase-cd4.5.zip}"
PREFLIGHT="${VPN_TRAFFIC_PILOT_PREFLIGHT:-$HERE/CD4.5.5A-TRAFFIC-PREFLIGHT.py}"
LAB="${VPN_TRAFFIC_PILOT_HARNESS:-$HERE/CD4.5.5B-TRAFFIC-METER-PILOT.py}"
if [[ ! -f "$PREFLIGHT" && -f "$HERE/traffic-rollout-preflight.py" ]]; then PREFLIGHT="$HERE/traffic-rollout-preflight.py"; fi
if [[ ! -f "$LAB" && -f "$HERE/traffic-meter-pilot.py" ]]; then LAB="$HERE/traffic-meter-pilot.py"; fi
ZIP_SHA=4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b
PRE_SHA=4802ea11a951856aeadd1ec594bbe4310bfe87c0e99f0f3a58b53f1ce0388659
LAB_SHA=33d933821d3858823ca8a52135e7f4c178177961ce143d66eeda79300a97449d
for item in "$ZIP" "$PREFLIGHT" "$LAB"; do
  [[ -f "$item" && "$(basename "$item")" =~ ^[A-Za-z0-9._-]+$ ]] || { echo 'Missing or unsafe staged input'; exit 1; }
done
printf '%s  %s\n%s  %s\n%s  %s\n' "$ZIP_SHA" "$ZIP" "$PRE_SHA" "$PREFLIGHT" "$LAB_SHA" "$LAB" | shasum -a 256 -c -
echo 'PASS: pinned archive, previously validated preflight and pilot integrity'
printf 'Oracle-only target: %s\nExternal NIC: %s\nMonthly display allowance: %s bytes\n' "$host" "$iface" "$quota"
echo 'This creates a private recovery archive and exactly one counter-only nftables table plus a root-only ledger.'
echo 'No header publication, timers, quota enforcement, production service start/stop/reload, SSH or existing firewall changes.'
echo 'Accounting starts now; usage before initialization is not reconstructed. A failed or interrupted init must be reviewed, not repeated.'
[[ -t 0 ]] || { echo 'Interactive confirmation required.'; exit 2; }
read -r -p 'Type INITIALIZE ORACLE ACCOUNTING to proceed: ' answer
[[ "$answer" == 'INITIALIZE ORACLE ACCOUNTING' ]] || { echo 'Cancelled before upload.'; exit 0; }

mkdir -p "$HOME/vpn-validation-evidence"
EVIDENCE="$(mktemp -d "$HOME/vpn-validation-evidence/CD4.5.5B-ORACLE-PILOT.XXXXXXXX")"
echo "========== STAGE: $host =========="
upload="$(ssh "$host" 'umask 077; mktemp -d /var/tmp/cd455b-upload.XXXXXXXX')"
[[ "$upload" =~ ^/var/tmp/cd455b-upload\.[A-Za-z0-9]+$ ]] || { echo 'Unexpected upload directory'; exit 1; }
scp "$ZIP" "$PREFLIGHT" "$LAB" "$host:$upload/"
command='bash -s'
[[ "$mode" != sudo ]] || command='sudo -n bash -s'
overall=0
if ssh -T "$host" "$command -- $upload $(basename "$ZIP") $(basename "$PREFLIGHT") $(basename "$LAB") $ZIP_SHA $PRE_SHA $LAB_SHA $iface $quota" <<'REMOTE' 2>&1 | tee "$EVIDENCE/$host.log"
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 ]]
UPLOAD=$1; ZIP=$2; PRE=$3; LAB=$4; ZIP_SHA=$5; PRE_SHA=$6; LAB_SHA=$7; IFACE=$8; QUOTA=$9
[[ "$UPLOAD" =~ ^/var/tmp/cd455b-upload\.[A-Za-z0-9]+$ &&
   "$ZIP" =~ ^[A-Za-z0-9._-]+$ && "$PRE" =~ ^[A-Za-z0-9._-]+$ && "$LAB" =~ ^[A-Za-z0-9._-]+$ &&
   "$ZIP_SHA" =~ ^[a-f0-9]{64}$ && "$PRE_SHA" =~ ^[a-f0-9]{64}$ && "$LAB_SHA" =~ ^[a-f0-9]{64}$ &&
   "$IFACE" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ && "$IFACE" != lo && "$QUOTA" =~ ^[1-9][0-9]{0,18}$ ]]
ROOT_STAGE="$(mktemp -d /var/tmp/cd455b-root.XXXXXXXX)"
[[ "$ROOT_STAGE" =~ ^/var/tmp/cd455b-root\.[A-Za-z0-9]+$ ]]
trap 'rm -rf -- "$ROOT_STAGE"' EXIT
# Open only non-symlink regular staged files, verify bounded bytes before
# writing to private root staging. No user-controlled path is imported.
python3 -I -B - "$UPLOAD" "$ROOT_STAGE" "$ZIP" "$PRE" "$LAB" "$ZIP_SHA" "$PRE_SHA" "$LAB_SHA" <<'PY'
import hashlib,os,stat,sys
upload,target,*items=sys.argv[1:]
names=items[:3];digests=items[3:]
directory=os.open(upload,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    for name,digest,dest,limit in zip(names,digests,('release.zip','preflight.py','pilot.py'),(32*1024*1024,1024*1024,1024*1024)):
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
python3 -I -B pilot.py --archive release.zip --preflight preflight.py --interface "$IFACE" --quota-bytes "$QUOTA" --apply-accounting-only
REMOTE
then
  echo 'PASS: Oracle accounting-only pilot'
else
  overall=1
  echo 'REVIEW: Oracle pilot incomplete. Do not rerun initialization or manually delete a meter table.'
fi
(
 cd "$EVIDENCE"
 shasum -a 256 ./*.log > SHA256SUMS.txt
 shasum -a 256 -c SHA256SUMS.txt
)
echo "Private local evidence directory: $EVIDENCE"
if (( overall == 0 )); then echo 'CD4.5.5B: PASS'; else echo 'CD4.5.5B: REVIEW REQUIRED'; fi
echo 'Local terminal remains open.'
exit "$overall"
