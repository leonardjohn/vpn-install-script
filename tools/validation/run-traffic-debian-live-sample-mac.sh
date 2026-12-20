#!/usr/bin/env bash
# RackNerd accounting-only acceptance (Mac). No production service action.
set -Eeuo pipefail
umask 077
[[ $# == 6 ]] || { echo "Usage: bash $0 debian-alias:root:interface quota-bytes pilot-dir subscription-host server-host egress-ip"; exit 2; }
target=$1; quota=$2; parent=$3; subhost=$4; server=$5; egress=$6
host="${target%%:*}"; rest="${target#*:}"; mode="${rest%%:*}"; iface="${rest#*:}"
[[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && "$mode" == root &&
   "$iface" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ && "$iface" != lo &&
   "$quota" =~ ^[1-9][0-9]{0,18}$ && "$parent" =~ ^/root/vpn-cd457a-[A-Za-z0-9_]+$ ]] || { echo 'Invalid RackNerd pilot arguments'; exit 2; }
for name in "$subhost" "$server"; do
  [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9.-]+[A-Za-z0-9]$ ]] || { echo 'Invalid hostname'; exit 2; }
done
[[ "$(uname -s)" == Darwin && $EUID != 0 ]] || { echo 'Run from your ordinary Mac account'; exit 2; }
python3 -c 'import ipaddress,sys;ipaddress.IPv4Address(sys.argv[1]);assert 0<int(sys.argv[2])<=2**63-1' "$egress" "$quota"
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ZIP="${VPN_TRAFFIC_LIVE_ARCHIVE:-$HERE/vpn-install-script-v0.1.0-pre10-phase-cd4.5.zip}"
PRE="${VPN_TRAFFIC_LIVE_PREFLIGHT:-$HERE/CD4.5.5A-TRAFFIC-PREFLIGHT.py}"
PILOT="${VPN_TRAFFIC_LIVE_PILOT:-$HERE/CD4.5.5B-TRAFFIC-METER-PILOT.py}"
LAB="${VPN_TRAFFIC_LIVE_HARNESS:-$HERE/CD4.5.7B-TRAFFIC-DEBIAN-LIVE.py}"
[[ -f "$PRE" || ! -f "$HERE/traffic-rollout-preflight.py" ]] || PRE="$HERE/traffic-rollout-preflight.py"
[[ -f "$PILOT" || ! -f "$HERE/traffic-meter-pilot.py" ]] || PILOT="$HERE/traffic-meter-pilot.py"
[[ -f "$LAB" || ! -f "$HERE/traffic-debian-live-sample.py" ]] || LAB="$HERE/traffic-debian-live-sample.py"
ZIP_SHA=4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b
PRE_SHA=4802ea11a951856aeadd1ec594bbe4310bfe87c0e99f0f3a58b53f1ce0388659
PILOT_SHA=33d933821d3858823ca8a52135e7f4c178177961ce143d66eeda79300a97449d
LAB_SHA=090aa999edec5dbd2fef9ccd69bf5b551250bbfa796d81a7658e377fd5af4d9b
for item in "$ZIP" "$PRE" "$PILOT" "$LAB"; do
  [[ -f "$item" && "$(basename "$item")" =~ ^[A-Za-z0-9._-]+$ ]] || { echo 'Missing or unsafe staged input'; exit 1; }
done
printf '%s  %s\n%s  %s\n%s  %s\n%s  %s\n' "$ZIP_SHA" "$ZIP" "$PRE_SHA" "$PRE" "$PILOT_SHA" "$PILOT" "$LAB_SHA" "$LAB" | shasum -a 256 -c -
work="$(mktemp -d "${TMPDIR:-/tmp}/cd457b-client.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
# Extract exactly one reviewed member, never extract the rest of the ZIP.
python3 -I -B - "$ZIP" "$work/client.py" "$ZIP_SHA" <<'PY'
import hashlib,io,sys,zipfile
from pathlib import Path
zip_path,dest,digest=sys.argv[1:]
raw=Path(zip_path).read_bytes()
if hashlib.sha256(raw).hexdigest()!=digest:raise SystemExit('STOP: archive changed')
with zipfile.ZipFile(io.BytesIO(raw)) as z:
    candidates=[n for n in z.namelist() if n.endswith('/tools/validation/client-acceptance.py')]
    if len(candidates)!=1:raise SystemExit('STOP: unexpected client member')
    data=z.read(candidates[0])
if hashlib.sha256(data).hexdigest()!='58987b53e603f321664adbe6e91b14978a8705d56d0098312a4c12c472f726f8':
    raise SystemExit('STOP: client script mismatch')
with open(dest,'xb') as f:f.write(data)
print('PASS: exact released isolated client-acceptance script')
PY
core='/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo'
[[ -x "$core" ]] || { echo 'Expected existing Clash Verge Mihomo binary absent; stop before sampling'; exit 1; }
printf 'RackNerd: %s\nInterface: %s\nMonthly bytes: %s\n' "$host" "$iface" "$quota"
echo 'This samples the existing ledger before and after a small isolated real VPN client test.'
echo 'No Oracle changes, header publication, new nft table, firewall changes, timers, quota or production service operations.'
[[ -t 0 ]] || { echo 'Interactive confirmation required'; exit 2; }
read -r -p 'Type TEST RACKNERD LIVE METER to proceed: ' answer
[[ "$answer" == 'TEST RACKNERD LIVE METER' ]] || { echo 'Cancelled'; exit 0; }
mkdir -p "$HOME/vpn-validation-evidence"
EVIDENCE="$(mktemp -d "$HOME/vpn-validation-evidence/CD4.5.7B-RACKNERD-LIVE.XXXXXXXX")"
echo "Private local evidence directory: $EVIDENCE"
upload="$(ssh "$host" 'umask 077; mktemp -d /var/tmp/cd457b-upload.XXXXXXXX')"
[[ "$upload" =~ ^/var/tmp/cd457b-upload\.[A-Za-z0-9]+$ ]] || { echo 'Invalid upload directory'; exit 1; }
scp "$ZIP" "$PRE" "$PILOT" "$LAB" "$host:$upload/"
sample() {
  phase=$1; session_arg=$2
  ssh -T "$host" "bash -s -- $upload $(basename "$ZIP") $(basename "$PRE") $(basename "$PILOT") $(basename "$LAB") $ZIP_SHA $PRE_SHA $PILOT_SHA $LAB_SHA $iface $quota $parent $subhost $server $phase $session_arg" <<'REMOTE'
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 && $# == 16 ]]
UPLOAD=$1; ZIP=$2; PRE=$3; PILOT=$4; LAB=$5; ZIP_SHA=$6; PRE_SHA=$7; PILOT_SHA=$8; LAB_SHA=$9
IFACE=${10}; QUOTA=${11}; PARENT=${12}; SUBHOST=${13}; SERVER=${14}; PHASE=${15}; SESSION=${16}
[[ "$UPLOAD" =~ ^/var/tmp/cd457b-upload\.[A-Za-z0-9]+$ && "$PARENT" =~ ^/root/vpn-cd457a-[A-Za-z0-9_]+$ ]]
for n in "$ZIP" "$PRE" "$PILOT" "$LAB"; do [[ "$n" =~ ^[A-Za-z0-9._-]+$ && "$n" != . && "$n" != .. ]]; done
for d in "$ZIP_SHA" "$PRE_SHA" "$PILOT_SHA" "$LAB_SHA"; do [[ "$d" =~ ^[a-f0-9]{64}$ ]]; done
[[ "$IFACE" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ && "$QUOTA" =~ ^[1-9][0-9]{0,18}$ &&
   "$SUBHOST" =~ ^[A-Za-z0-9][A-Za-z0-9.-]+[A-Za-z0-9]$ &&
   "$SERVER" =~ ^[A-Za-z0-9][A-Za-z0-9.-]+[A-Za-z0-9]$ ]]
args=()
case "$PHASE" in
  before) [[ "$SESSION" == none ]];;
  after) [[ "$SESSION" =~ ^/root/vpn-cd457b-[A-Za-z0-9_]+$ ]]; args=(--session "$SESSION");;
  *) exit 2;;
esac
ROOT_STAGE="$(mktemp -d /var/tmp/cd457b-root.XXXXXXXX)"
[[ "$ROOT_STAGE" =~ ^/var/tmp/cd457b-root\.[A-Za-z0-9]+$ ]]
trap 'rm -rf -- "$ROOT_STAGE"' EXIT
python3 -I -B - "$UPLOAD" "$ROOT_STAGE" "$ZIP" "$PRE" "$PILOT" "$LAB" "$ZIP_SHA" "$PRE_SHA" "$PILOT_SHA" "$LAB_SHA" <<'PY'
import hashlib,os,stat,sys
upload,target,*items=sys.argv[1:]
directory=os.open(upload,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    for name,digest,dest,limit in zip(items[:4],items[4:],('release.zip','preflight.py','pilot.py','live.py'),(32*1024*1024,1024*1024,1024*1024,1024*1024)):
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or not 0<st.st_size<limit:raise SystemExit('STOP: unsafe input')
            raw=f.read(limit)
        if hashlib.sha256(raw).hexdigest()!=digest:raise SystemExit('STOP: staged input mismatch')
        with open(os.path.join(target,dest),'xb') as f:f.write(raw)
finally:os.close(directory)
print('PASS: root stage verified')
PY
cd "$ROOT_STAGE"
# Empty array expansion is fine in this Bash 4+ server environment.
python3 -I -B live.py "$PHASE" --archive release.zip --preflight preflight.py --pilot pilot.py --pilot-dir "$PARENT" --interface "$IFACE" --quota-bytes "$QUOTA" --subscription-host "$SUBHOST" --server "$SERVER" "${args[@]}"
REMOTE
}
overall=0
if sample before none 2>&1 | tee "$EVIDENCE/before.log"; then
  session="$(sed -n 's/^Private live sample session: //p' "$EVIDENCE/before.log")"
  [[ "$session" =~ ^/root/vpn-cd457b-[A-Za-z0-9_]+$ ]] || { echo 'Missing private session'; exit 1; }
  if python3 -I -B "$work/client.py" --host "$host" --subscription-host "$subhost" --server "$server" --egress-ip "$egress" --subscription-port 8448 --mihomo "$core" 2>&1 | tee "$EVIDENCE/client.log"; then
    echo 'PASS: real isolated client acceptance'
  else
    overall=1
    echo 'REVIEW: client acceptance failed; collecting post-test meter evidence only'
  fi
  if ! sample after "$session" 2>&1 | tee "$EVIDENCE/after.log"; then overall=1; fi
else
  overall=1
  echo 'REVIEW: pre-client sample failed; no client test run'
fi
(cd "$EVIDENCE"; shasum -a 256 ./*.log > SHA256SUMS.txt; shasum -a 256 -c SHA256SUMS.txt)
echo "Private local evidence directory: $EVIDENCE"
if (( overall == 0 )); then echo 'CD4.5.7B RACKNERD LIVE METER ACCEPTANCE: PASS'; else echo 'CD4.5.7B: REVIEW REQUIRED; do not reinitialize the meter'; fi
echo 'Local terminal remains open.'
exit "$overall"
