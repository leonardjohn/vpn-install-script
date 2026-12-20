#!/usr/bin/env bash
# CD4.5.8C1 RackNerd natural quota reconciliation + isolated client acceptance.
set -Eeuo pipefail
umask 077
[[ $# == 6 ]] || { echo "Usage: bash $0 debian-alias:root:interface 7000000000000 activation-dir subscription-host server-host egress-ip"; exit 2; }
[[ "$(uname -s)" == Darwin && $EUID != 0 ]] || { echo 'Run from your ordinary Mac account'; exit 2; }
target=$1; quota=$2; parent=$3; subhost=$4; server=$5; egress=$6
host="${target%%:*}"; rest="${target#*:}"; mode="${rest%%:*}"; iface="${rest#*:}"
[[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && "$mode" == root && "$iface" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ && "$iface" != lo && "$quota" == 7000000000000 && "$parent" =~ ^/root/vpn-cd458c-[A-Za-z0-9_]+$ ]] || { echo 'Invalid Debian audit arguments'; exit 2; }
for name in "$subhost" "$server"; do [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9.-]+[A-Za-z0-9]$ ]] || { echo 'Invalid hostname'; exit 2; }; done
python3 -c 'import ipaddress,sys;ipaddress.IPv4Address(sys.argv[1])' "$egress"
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ZIP="${VPN_QUOTA_READINESS_ARCHIVE:-$HERE/vpn-install-script-v0.1.0-pre10-phase-cd4.5.zip}"
PRE="${VPN_QUOTA_READINESS_PREFLIGHT:-$HERE/CD4.5.5A-TRAFFIC-PREFLIGHT.py}"
PILOT="${VPN_QUOTA_READINESS_PILOT:-$HERE/CD4.5.5B-TRAFFIC-METER-PILOT.py}"
READY="${VPN_QUOTA_READINESS_HARNESS:-$HERE/CD4.5.8A2-QUOTA-PREFLIGHT.py}"
ACT="${VPN_QUOTA_ACTIVATION_HARNESS:-$HERE/CD4.5.8C-QUOTA-DEBIAN-ACTIVATION.py}"
HEADER="${VPN_QUOTA_HEADER_HARNESS:-$HERE/CD4.5.7C-TRAFFIC-DEBIAN-HEADER.py}"
LAB="${VPN_QUOTA_AUDIT_HARNESS:-$HERE/CD4.5.8C1-QUOTA-DEBIAN-AUDIT.py}"
[[ -f "$PRE" || ! -f "$HERE/traffic-rollout-preflight.py" ]] || PRE="$HERE/traffic-rollout-preflight.py"
[[ -f "$PILOT" || ! -f "$HERE/traffic-meter-pilot.py" ]] || PILOT="$HERE/traffic-meter-pilot.py"
[[ -f "$READY" || ! -f "$HERE/quota-rollout-preflight.py" ]] || READY="$HERE/quota-rollout-preflight.py"
[[ -f "$ACT" || ! -f "$HERE/quota-debian-activation.py" ]] || ACT="$HERE/quota-debian-activation.py"
[[ -f "$HEADER" || ! -f "$HERE/traffic-debian-header-pilot.py" ]] || HEADER="$HERE/traffic-debian-header-pilot.py"
[[ -f "$LAB" || ! -f "$HERE/quota-debian-scheduled-audit.py" ]] || LAB="$HERE/quota-debian-scheduled-audit.py"
ZIP_SHA=4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b
PRE_SHA=4802ea11a951856aeadd1ec594bbe4310bfe87c0e99f0f3a58b53f1ce0388659
PILOT_SHA=33d933821d3858823ca8a52135e7f4c178177961ce143d66eeda79300a97449d
READY_SHA=1faec1422d849f6eabc34a0a308c2a869ce0a622235f7a9dfd2df6a8c59037b6
ACT_SHA=59f36eb9373c154ecddcadec808897bcb942aa9c66bfefe63c2b6af93a1e7189
HEADER_SHA=418280c4e3bb3b993b83a5ac4d5620e0c06982faa942a6ac4ed4148f62146a1c
LAB_SHA=90ea192b46e487c1033824152eb9606515aeb7916f7985e83abaef827a67403d
files=("$ZIP" "$PRE" "$PILOT" "$READY" "$ACT" "$HEADER" "$LAB")
digests=("$ZIP_SHA" "$PRE_SHA" "$PILOT_SHA" "$READY_SHA" "$ACT_SHA" "$HEADER_SHA" "$LAB_SHA")
names=()
for i in 0 1 2 3 4 5 6; do
  item="${files[$i]}"
  [[ -f "$item" && "$(basename "$item")" =~ ^[A-Za-z0-9._-]+$ ]] || { echo 'Missing or unsafe input'; exit 1; }
  printf '%s  %s\n' "${digests[$i]}" "$item" | shasum -a 256 -c -
  names+=("$(basename "$item")")
done
work="$(mktemp -d "${TMPDIR:-/tmp}/cd458c1-client.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
python3 -I -B - "$ZIP" "$work/client.py" "$ZIP_SHA" <<'PY_CLIENT'
import hashlib,io,sys,zipfile
from pathlib import Path
zip_path,dest,digest=sys.argv[1:]
raw=Path(zip_path).read_bytes()
if hashlib.sha256(raw).hexdigest()!=digest:raise SystemExit('STOP: archive changed')
with zipfile.ZipFile(io.BytesIO(raw)) as z:
    candidates=[n for n in z.namelist() if n.endswith('/tools/validation/client-acceptance.py')]
    if len(candidates)!=1:raise SystemExit('STOP: unexpected client member')
    data=z.read(candidates[0])
if hashlib.sha256(data).hexdigest()!='58987b53e603f321664adbe6e91b14978a8705d56d0098312a4c12c472f726f8':raise SystemExit('STOP: client script mismatch')
with open(dest,'xb') as f:f.write(data)
print('PASS: exact released isolated client-acceptance script')
PY_CLIENT
core='/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo'
[[ -x "$core" ]] || { echo 'Expected existing Clash Verge Mihomo binary absent'; exit 1; }
echo "RackNerd target: $host; interface $iface; monthly allowance $quota bytes"
echo 'Read-only native quota audit, then a small isolated external client test, followed by another read-only audit.'
echo 'No manual sample, publish, quota action, meter restart, policy edit, service operation or firewall change. No Oracle operation.'
echo 'If the new natural timer event is pending, no client test is run. Do not manually start either traffic service.'
[[ -t 0 ]] || { echo 'Interactive confirmation required'; exit 2; }
read -r -p 'Type TEST RACKNERD ARMED QUOTA to proceed: ' answer
[[ "$answer" == 'TEST RACKNERD ARMED QUOTA' ]] || { echo 'Cancelled'; exit 0; }
mkdir -p "$HOME/vpn-validation-evidence"
EVIDENCE="$(mktemp -d "$HOME/vpn-validation-evidence/CD4.5.8C1-RACKNERD-QUOTA-AUDIT.XXXXXXXX")"
echo "Private local evidence directory: $EVIDENCE"
upload="$(ssh "$host" 'umask 077; mktemp -d /var/tmp/cd458c1-upload.XXXXXXXX')"
[[ "$upload" =~ ^/var/tmp/cd458c1-upload\.[A-Za-z0-9]+$ ]] || { echo 'Invalid upload directory'; exit 1; }
scp "${files[@]}" "$host:$upload/"
audit() {
  ssh -T "$host" "bash -s -- $upload ${names[*]} ${digests[*]} $iface $quota $parent $subhost $server" <<'REMOTE'
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 && $# == 20 ]]
UPLOAD=$1; shift
names=("$1" "$2" "$3" "$4" "$5" "$6" "$7"); shift 7
digests=("$1" "$2" "$3" "$4" "$5" "$6" "$7"); shift 7
IFACE=$1; QUOTA=$2; PARENT=$3; SUBHOST=$4; SERVER=$5
[[ "$UPLOAD" =~ ^/var/tmp/cd458c1-upload\.[A-Za-z0-9]+$ && "$PARENT" =~ ^/root/vpn-cd458c-[A-Za-z0-9_]+$ && "$IFACE" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ && "$IFACE" != lo && "$QUOTA" == 7000000000000 ]]
for n in "$SUBHOST" "$SERVER"; do [[ "$n" =~ ^[A-Za-z0-9][A-Za-z0-9.-]+[A-Za-z0-9]$ ]]; done
for n in "${names[@]}"; do [[ "$n" =~ ^[A-Za-z0-9._-]+$ && "$n" != . && "$n" != .. ]]; done
for d in "${digests[@]}"; do [[ "$d" =~ ^[a-f0-9]{64}$ ]]; done
ROOT_STAGE="$(mktemp -d /var/tmp/cd458c1-root.XXXXXXXX)"
[[ "$ROOT_STAGE" =~ ^/var/tmp/cd458c1-root\.[A-Za-z0-9]+$ ]]
trap 'rm -rf -- "$ROOT_STAGE"' EXIT
python3 -I -B - "$UPLOAD" "$ROOT_STAGE" "${names[@]}" "${digests[@]}" <<'PY_STAGE'
import hashlib,os,stat,sys
upload,target,*items=sys.argv[1:]
directory=os.open(upload,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    for name,digest,dest,limit in zip(items[:7],items[7:],('release.zip','preflight.py','pilot.py','readiness.py','activation.py','header.py','audit.py'),(32*1024*1024,)+(1024*1024,)*6):
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or not 0<st.st_size<limit:raise SystemExit('STOP: unsafe input')
            raw=f.read(limit)
        if hashlib.sha256(raw).hexdigest()!=digest:raise SystemExit('STOP: staged input mismatch')
        with open(os.path.join(target,dest),'xb') as f:f.write(raw)
finally:os.close(directory)
print('PASS: private root stage verified')
PY_STAGE
cd "$ROOT_STAGE"
python3 -I -B audit.py --archive release.zip --preflight preflight.py --pilot pilot.py --readiness readiness.py --activation activation.py --header header.py --activation-dir "$PARENT" --interface "$IFACE" --quota-bytes "$QUOTA" --subscription-host "$SUBHOST" --server "$SERVER"
REMOTE
}
pass_line='CD4.5.8C1 RACKNERD SCHEDULED QUOTA AUDIT: PASS (ARMED, NOT BLOCKED)'
overall=0
if audit 2>&1 | tee "$EVIDENCE/before.log" && grep -qx "$pass_line" "$EVIDENCE/before.log"; then
  if python3 -I -B "$work/client.py" --host "$host" --subscription-host "$subhost" --server "$server" --egress-ip "$egress" --subscription-port 8448 --expected-usage-total "$quota" --mihomo "$core" 2>&1 | tee "$EVIDENCE/client.log"; then
    echo 'PASS: isolated public HTTPS and eight nodes/UDP relay'
  else overall=1; echo 'REVIEW: client test incomplete'; fi
  if audit 2>&1 | tee "$EVIDENCE/after.log" && grep -qx "$pass_line" "$EVIDENCE/after.log"; then
    if (( overall == 0 )); then
      if python3 - "$EVIDENCE/before.log" "$EVIDENCE/after.log" <<'PY_DELTA'
import pathlib,re,sys
def count(p):
    hits=re.findall(r'^Projected native bytes: ([0-9]+)$',pathlib.Path(p).read_text(),re.M)
    if len(hits)!=1:raise SystemExit('REVIEW: projected counter evidence missing')
    return int(hits[0])
before,after=map(count,sys.argv[1:])
if after<=before:raise SystemExit('REVIEW: native projected counter did not advance after client test')
print('PASS: projected native usage advanced by',after-before,'bytes; background traffic may be included')
PY_DELTA
      then :; else overall=1; fi
    fi
  else
    if grep -q '^PENDING:' "$EVIDENCE/after.log" && (( overall == 0 )); then overall=2; else overall=1; fi
  fi
else
  if grep -q '^PENDING:' "$EVIDENCE/before.log"; then overall=2; else overall=1; fi
  echo 'No client test run.'
fi
(cd "$EVIDENCE"; shasum -a 256 ./*.log > SHA256SUMS.txt; shasum -a 256 -c SHA256SUMS.txt)
echo "Private local evidence directory: $EVIDENCE"
if (( overall == 0 )); then echo 'CD4.5.8C1 RACKNERD NATURAL ENFORCEMENT AND CLIENT ACCEPTANCE: PASS'
elif (( overall == 2 )); then echo 'CD4.5.8C1: PENDING; wait for the natural timer/lock and repeat only this audit.'
else echo 'CD4.5.8C1: REVIEW REQUIRED; do not rerun activation, stop/restart meter or edit policy.'; fi
echo 'Local terminal remains open.'
exit "$overall"
