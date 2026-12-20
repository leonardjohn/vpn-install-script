#!/usr/bin/env bash
# Read-only CD4.5.8A2 quota admission gate, run from an ordinary Mac account.
set -Eeuo pipefail
umask 077
[[ $# == 4 ]] || { echo "Usage: bash $0 oracle-alias:sudo:interface oracle-quota-bytes debian-alias:root:interface debian-quota-bytes"; exit 2; }
[[ "$(uname -s)" == Darwin && $EUID != 0 ]] || { echo 'Run from your ordinary Mac account'; exit 2; }
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ZIP="${VPN_QUOTA_READINESS_ARCHIVE:-$HERE/vpn-install-script-v0.1.0-pre10-phase-cd4.5.zip}"
PRE="${VPN_QUOTA_READINESS_PREFLIGHT:-$HERE/CD4.5.5A-TRAFFIC-PREFLIGHT.py}"
PILOT="${VPN_QUOTA_READINESS_PILOT:-$HERE/CD4.5.5B-TRAFFIC-METER-PILOT.py}"
LAB="${VPN_QUOTA_READINESS_HARNESS:-$HERE/CD4.5.8A2-QUOTA-PREFLIGHT.py}"
[[ -f "$PRE" || ! -f "$HERE/traffic-rollout-preflight.py" ]] || PRE="$HERE/traffic-rollout-preflight.py"
[[ -f "$PILOT" || ! -f "$HERE/traffic-meter-pilot.py" ]] || PILOT="$HERE/traffic-meter-pilot.py"
[[ -f "$LAB" || ! -f "$HERE/quota-rollout-preflight.py" ]] || LAB="$HERE/quota-rollout-preflight.py"
ZIP_SHA=4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b
PRE_SHA=4802ea11a951856aeadd1ec594bbe4310bfe87c0e99f0f3a58b53f1ce0388659
PILOT_SHA=33d933821d3858823ca8a52135e7f4c178177961ce143d66eeda79300a97449d
LAB_SHA=1faec1422d849f6eabc34a0a308c2a869ce0a622235f7a9dfd2df6a8c59037b6
files=("$ZIP" "$PRE" "$PILOT" "$LAB")
digests=("$ZIP_SHA" "$PRE_SHA" "$PILOT_SHA" "$LAB_SHA")
names=()
for i in 0 1 2 3; do
  item="${files[$i]}"
  [[ -f "$item" && "$(basename "$item")" =~ ^[A-Za-z0-9._-]+$ ]] || { echo 'Missing or unsafe input'; exit 1; }
  printf '%s  %s\n' "${digests[$i]}" "$item" | shasum -a 256 -c -
  names+=("$(basename "$item")")
done
targets=("$1" "$3"); quotas=("$2" "$4"); platforms=(oracle debian); modes=(sudo root)
# Validate all arguments before any staging.
for i in 0 1; do
  target="${targets[$i]}"; quota="${quotas[$i]}"; host="${target%%:*}"; rest="${target#*:}"; mode="${rest%%:*}"; iface="${rest#*:}"
  [[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && "$mode" == "${modes[$i]}" && "$iface" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ && "$iface" != lo && "$quota" =~ ^[1-9][0-9]{0,18}$ ]] || { echo 'Invalid quota target'; exit 2; }
  python3 -c 'import sys;assert 0<int(sys.argv[1])<=2**63-1' "$quota"
done
[[ "${1%%:*}" != "${3%%:*}" ]] || { echo 'Provide distinct target aliases'; exit 2; }
echo 'Read-only gate: no quota enable, backup, meter sample, publication, timer/service operation, or firewall change.'
mkdir -p "$HOME/vpn-validation-evidence"
EVIDENCE="$(mktemp -d "$HOME/vpn-validation-evidence/CD4.5.8A2-QUOTA-READINESS.XXXXXXXX")"
echo "Private local evidence directory: $EVIDENCE"
overall=0
for i in 0 1; do
  target="${targets[$i]}"; quota="${quotas[$i]}"; kind="${platforms[$i]}"
  host="${target%%:*}"; rest="${target#*:}"; mode="${rest%%:*}"; iface="${rest#*:}"
  printf '\n========== READINESS: %s (%s) ==========%s\n' "$host" "$kind" " allowance $quota bytes"
  upload="$(ssh "$host" 'umask 077; mktemp -d /var/tmp/cd458a2-upload.XXXXXXXX')"
  [[ "$upload" =~ ^/var/tmp/cd458a2-upload\.[A-Za-z0-9]+$ ]] || { echo 'Invalid upload directory'; exit 1; }
  scp "${files[@]}" "$host:$upload/"
  cmd='bash -s'; [[ "$mode" != sudo ]] || cmd='sudo -n bash -s'
  if ssh -T "$host" "$cmd -- $upload ${names[*]} ${digests[*]} $kind $iface $quota" <<'REMOTE' 2>&1 | tee "$EVIDENCE/$kind.log"
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 && $# == 12 ]]
UPLOAD=$1; shift
names=("$1" "$2" "$3" "$4"); shift 4
digests=("$1" "$2" "$3" "$4"); shift 4
KIND=$1; IFACE=$2; QUOTA=$3
[[ "$UPLOAD" =~ ^/var/tmp/cd458a2-upload\.[A-Za-z0-9]+$ && ( "$KIND" == oracle || "$KIND" == debian ) && "$IFACE" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ && "$QUOTA" =~ ^[1-9][0-9]{0,18}$ ]]
for n in "${names[@]}"; do [[ "$n" =~ ^[A-Za-z0-9._-]+$ && "$n" != . && "$n" != .. ]]; done
for d in "${digests[@]}"; do [[ "$d" =~ ^[a-f0-9]{64}$ ]]; done
ROOT_STAGE="$(mktemp -d /var/tmp/cd458a2-root.XXXXXXXX)"
[[ "$ROOT_STAGE" =~ ^/var/tmp/cd458a2-root\.[A-Za-z0-9]+$ ]]
trap 'rm -rf -- "$ROOT_STAGE"' EXIT
python3 -I -B - "$UPLOAD" "$ROOT_STAGE" "${names[@]}" "${digests[@]}" <<'PY_STAGE'
import hashlib,os,stat,sys
upload,target,*items=sys.argv[1:]
directory=os.open(upload,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    for name,digest,dest,limit in zip(items[:4],items[4:],('release.zip','preflight.py','pilot.py','readiness.py'),(32*1024*1024,1024*1024,1024*1024,1024*1024)):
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
python3 -I -B readiness.py --archive release.zip --preflight preflight.py --pilot pilot.py --platform "$KIND" --interface "$IFACE" --quota-bytes "$QUOTA"
REMOTE
  then
    if grep -qx 'CD4.5.8A2 LIVE QUOTA READINESS: PASS (NOT ENABLED)' "$EVIDENCE/$kind.log"; then echo "PASS: $host readiness; enforcement remains disabled"
    else overall=1; echo "REVIEW: $host missing acceptance line"; fi
  else
    if grep -q '^PENDING:' "$EVIDENCE/$kind.log"; then [[ $overall == 1 ]] || overall=2; echo "PENDING: $host readiness; retry later"
    else overall=1; echo "REVIEW: $host readiness incomplete"; fi
  fi
done
(cd "$EVIDENCE"; shasum -a 256 ./*.log > SHA256SUMS.txt; shasum -a 256 -c SHA256SUMS.txt)
echo "Private local evidence directory: $EVIDENCE"
if (( overall == 0 )); then echo 'CD4.5.8A2 ALL TARGETS: PASS (QUOTA NOT ENABLED)'; elif (( overall == 2 )); then echo 'CD4.5.8A2: PENDING; retry only the read-only audit'; else echo 'CD4.5.8A2: REVIEW REQUIRED'; fi
echo 'Local terminal remains open.'
exit "$overall"
