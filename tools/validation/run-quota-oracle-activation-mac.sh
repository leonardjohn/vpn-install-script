#!/usr/bin/env bash
# Explicit Oracle-only CD4.5.8B quota activation from an ordinary Mac account.
set -Eeuo pipefail
umask 077
[[ $# == 2 ]] || { echo "Usage: bash $0 oracle-alias:sudo:interface 10000000000000"; exit 2; }
[[ "$(uname -s)" == Darwin && $EUID != 0 ]] || { echo 'Run from your ordinary Mac account'; exit 2; }
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ZIP="${VPN_QUOTA_READINESS_ARCHIVE:-$HERE/vpn-install-script-v0.1.0-pre10-phase-cd4.5.zip}"
PRE="${VPN_QUOTA_READINESS_PREFLIGHT:-$HERE/CD4.5.5A-TRAFFIC-PREFLIGHT.py}"
PILOT="${VPN_QUOTA_READINESS_PILOT:-$HERE/CD4.5.5B-TRAFFIC-METER-PILOT.py}"
READY="${VPN_QUOTA_READINESS_HARNESS:-$HERE/CD4.5.8A2-QUOTA-PREFLIGHT.py}"
LAB="${VPN_QUOTA_ACTIVATION_HARNESS:-$HERE/CD4.5.8B-QUOTA-ORACLE-ACTIVATION.py}"
[[ -f "$PRE" || ! -f "$HERE/traffic-rollout-preflight.py" ]] || PRE="$HERE/traffic-rollout-preflight.py"
[[ -f "$PILOT" || ! -f "$HERE/traffic-meter-pilot.py" ]] || PILOT="$HERE/traffic-meter-pilot.py"
[[ -f "$READY" || ! -f "$HERE/quota-rollout-preflight.py" ]] || READY="$HERE/quota-rollout-preflight.py"
[[ -f "$LAB" || ! -f "$HERE/quota-oracle-activation.py" ]] || LAB="$HERE/quota-oracle-activation.py"
ZIP_SHA=4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b
PRE_SHA=4802ea11a951856aeadd1ec594bbe4310bfe87c0e99f0f3a58b53f1ce0388659
PILOT_SHA=33d933821d3858823ca8a52135e7f4c178177961ce143d66eeda79300a97449d
READY_SHA=1faec1422d849f6eabc34a0a308c2a869ce0a622235f7a9dfd2df6a8c59037b6
LAB_SHA=1fa424608b391084a47d507c686bf77e31d176621e46d7b28de57e9ac7e04304
files=("$ZIP" "$PRE" "$PILOT" "$READY" "$LAB")
digests=("$ZIP_SHA" "$PRE_SHA" "$PILOT_SHA" "$READY_SHA" "$LAB_SHA")
names=()
for i in 0 1 2 3 4; do
  item="${files[$i]}"
  [[ -f "$item" && "$(basename "$item")" =~ ^[A-Za-z0-9._-]+$ ]] || { echo 'Missing or unsafe input'; exit 1; }
  printf '%s  %s\n' "${digests[$i]}" "$item" | shasum -a 256 -c -
  names+=("$(basename "$item")")
done
target="$1"; quota="$2"; host="${target%%:*}"; rest="${target#*:}"; mode="${rest%%:*}"; iface="${rest#*:}"
[[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && "$mode" == sudo && "$iface" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ && "$iface" != lo && "$quota" == 10000000000000 ]] || { echo 'Invalid Oracle activation target or allowance'; exit 2; }
echo "Oracle-only target: $host"
echo "Interface: $iface"
echo "Monthly allowance: $quota bytes; existing usage preserved"
echo 'Creates a private recovery archive, repeats the exact readiness gate, starts only the meter oneshot, adds two quota drop-ins and reloads systemd.'
echo 'The next fresh sample will enforce the allowance; at exhaustion Xray/sing-box can stop. Nginx and SSH stay available. No forced exhaustion, allowance change, clock change, engine restart, or RackNerd operation is requested.'
echo 'This is a sampled VPN-port allowance, not a hard provider billing cap.'
echo 'After arming, do not manually stop or restart the required meter service: it can stop or restart the VPN engines.'
echo 'Proceed only with independent SSH/console access, another working connection, no concurrent maintenance, and sufficient recovery disk space.'
printf 'Type ENABLE ORACLE 10TB QUOTA to proceed: '
IFS= read -r confirmation
[[ "$confirmation" == 'ENABLE ORACLE 10TB QUOTA' ]] || { echo 'Cancelled; no remote activation attempted.'; exit 0; }
mkdir -p "$HOME/vpn-validation-evidence"
EVIDENCE="$(mktemp -d "$HOME/vpn-validation-evidence/CD4.5.8B-ORACLE-QUOTA.XXXXXXXX")"
echo "Private local evidence directory: $EVIDENCE"
upload="$(ssh "$host" 'umask 077; mktemp -d /var/tmp/cd458b-upload.XXXXXXXX')"
[[ "$upload" =~ ^/var/tmp/cd458b-upload\.[A-Za-z0-9]+$ ]] || { echo 'Invalid upload directory'; exit 1; }
scp "${files[@]}" "$host:$upload/"
if ssh -T "$host" "sudo -n bash -s -- $upload ${names[*]} ${digests[*]} $iface $quota" <<'REMOTE' 2>&1 | tee "$EVIDENCE/oracle.log"
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 && $# == 13 ]]
UPLOAD=$1; shift
names=("$1" "$2" "$3" "$4" "$5"); shift 5
digests=("$1" "$2" "$3" "$4" "$5"); shift 5
IFACE=$1; QUOTA=$2
[[ "$UPLOAD" =~ ^/var/tmp/cd458b-upload\.[A-Za-z0-9]+$ && "$IFACE" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ && "$IFACE" != lo && "$QUOTA" == 10000000000000 ]]
for n in "${names[@]}"; do [[ "$n" =~ ^[A-Za-z0-9._-]+$ && "$n" != . && "$n" != .. ]]; done
for d in "${digests[@]}"; do [[ "$d" =~ ^[a-f0-9]{64}$ ]]; done
ROOT_STAGE="$(mktemp -d /var/tmp/cd458b-root.XXXXXXXX)"
[[ "$ROOT_STAGE" =~ ^/var/tmp/cd458b-root\.[A-Za-z0-9]+$ ]]
trap 'rm -rf -- "$ROOT_STAGE"' EXIT
python3 -I -B - "$UPLOAD" "$ROOT_STAGE" "${names[@]}" "${digests[@]}" <<'PY_STAGE'
import hashlib,os,stat,sys
upload,target,*items=sys.argv[1:]
directory=os.open(upload,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    for name,digest,dest,limit in zip(items[:5],items[5:],('release.zip','preflight.py','pilot.py','readiness.py','activation.py'),(32*1024*1024,1024*1024,1024*1024,1024*1024,1024*1024)):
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
python3 -I -B activation.py --archive release.zip --preflight preflight.py --pilot pilot.py --readiness readiness.py --platform oracle --interface "$IFACE" --quota-bytes "$QUOTA" --apply
REMOTE
then
  if grep -qx 'CD4.5.8B ORACLE QUOTA ACTIVATION: PASS (ARMED, NOT BLOCKED)' "$EVIDENCE/oracle.log"; then overall=0
  else overall=1; fi
else overall=1; fi
(cd "$EVIDENCE"; shasum -a 256 ./oracle.log > SHA256SUMS.txt; shasum -a 256 -c SHA256SUMS.txt)
echo "Private local evidence directory: $EVIDENCE"
if (( overall == 0 )); then echo 'CD4.5.8B: PASS'
else echo 'CD4.5.8B: REVIEW REQUIRED; inspect evidence before any retry. Do not blindly rerun or restore.'; fi
echo 'Local terminal remains open.'
exit "$overall"
