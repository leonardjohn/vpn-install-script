#!/usr/bin/env bash
# RackNerd display-only timer installation. Run from ordinary macOS.
set -Eeuo pipefail
umask 077
[[ $# == 5 ]] || { echo "Usage: bash $0 debian-alias:root:interface quota-bytes header-session subscription-host server-host"; exit 2; }
target=$1; quota=$2; session=$3; subhost=$4; server=$5
host="${target%%:*}"; rest="${target#*:}"; mode="${rest%%:*}"; iface="${rest#*:}"
[[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && "$mode" == root &&
   "$iface" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ && "$iface" != lo &&
   "$quota" =~ ^[1-9][0-9]{0,18}$ && "$session" =~ ^/root/vpn-cd457c-[A-Za-z0-9_]+$ ]] || { echo 'Invalid RackNerd timer arguments'; exit 2; }
for name in "$subhost" "$server"; do
  [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9.-]+[A-Za-z0-9]$ ]] || { echo 'Invalid hostname'; exit 2; }
done
[[ "$(uname -s)" == Darwin && $EUID != 0 ]] || { echo 'Run from your ordinary Mac account'; exit 2; }
python3 -c 'import sys;assert 0<int(sys.argv[1])<=2**63-1' "$quota"
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ZIP="${VPN_TRAFFIC_TIMER_ARCHIVE:-$HERE/vpn-install-script-v0.1.0-pre10-phase-cd4.5.zip}"
PRE="${VPN_TRAFFIC_TIMER_PREFLIGHT:-$HERE/CD4.5.5A-TRAFFIC-PREFLIGHT.py}"
PILOT="${VPN_TRAFFIC_TIMER_PILOT:-$HERE/CD4.5.5B-TRAFFIC-METER-PILOT.py}"
LIVE="${VPN_TRAFFIC_TIMER_LIVE:-$HERE/CD4.5.7B-TRAFFIC-DEBIAN-LIVE.py}"
HEADER="${VPN_TRAFFIC_TIMER_HEADER:-$HERE/CD4.5.7C-TRAFFIC-DEBIAN-HEADER.py}"
LAB="${VPN_TRAFFIC_TIMER_HARNESS:-$HERE/CD4.5.7D-TRAFFIC-DEBIAN-TIMER.py}"
[[ -f "$PRE" || ! -f "$HERE/traffic-rollout-preflight.py" ]] || PRE="$HERE/traffic-rollout-preflight.py"
[[ -f "$PILOT" || ! -f "$HERE/traffic-meter-pilot.py" ]] || PILOT="$HERE/traffic-meter-pilot.py"
[[ -f "$LIVE" || ! -f "$HERE/traffic-debian-live-sample.py" ]] || LIVE="$HERE/traffic-debian-live-sample.py"
[[ -f "$HEADER" || ! -f "$HERE/traffic-debian-header-pilot.py" ]] || HEADER="$HERE/traffic-debian-header-pilot.py"
[[ -f "$LAB" || ! -f "$HERE/traffic-debian-timer-pilot.py" ]] || LAB="$HERE/traffic-debian-timer-pilot.py"
ZIP_SHA=4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b
PRE_SHA=4802ea11a951856aeadd1ec594bbe4310bfe87c0e99f0f3a58b53f1ce0388659
PILOT_SHA=33d933821d3858823ca8a52135e7f4c178177961ce143d66eeda79300a97449d
LIVE_SHA=090aa999edec5dbd2fef9ccd69bf5b551250bbfa796d81a7658e377fd5af4d9b
HEADER_SHA=418280c4e3bb3b993b83a5ac4d5620e0c06982faa942a6ac4ed4148f62146a1c
LAB_SHA=7f067c90a9d1ac31f8482d6625ac2e35077c3a120b5489d72e1f6496e8ba55c6
files=("$ZIP" "$PRE" "$PILOT" "$LIVE" "$HEADER" "$LAB")
digests=("$ZIP_SHA" "$PRE_SHA" "$PILOT_SHA" "$LIVE_SHA" "$HEADER_SHA" "$LAB_SHA")
names=()
for i in 0 1 2 3 4 5; do
  item="${files[$i]}"
  [[ -f "$item" && "$(basename "$item")" =~ ^[A-Za-z0-9._-]+$ ]] || { echo 'Missing or unsafe input'; exit 1; }
  printf '%s  %s\n' "${digests[$i]}" "$item" | shasum -a 256 -c -
  names+=("$(basename "$item")")
done
printf 'RackNerd target: %s\nInterface: %s\nMonthly display bytes: %s\n' "$host" "$iface" "$quota"
echo 'This installs exact released accounting and publishing timers; runs only their two oneshot services.'
echo 'Expected: systemd daemon-reload; optional graceful Nginx reload. No quota activation, engine restart, or existing firewall edits.'
echo 'Do not run during maintenance, renewal or near UTC reset. No Oracle changes.'
[[ -t 0 ]] || { echo 'Interactive confirmation required'; exit 2; }
read -r -p 'Type ENABLE RACKNERD DISPLAY TIMERS to proceed: ' answer
[[ "$answer" == 'ENABLE RACKNERD DISPLAY TIMERS' ]] || { echo 'Cancelled'; exit 0; }
mkdir -p "$HOME/vpn-validation-evidence"
EVIDENCE="$(mktemp -d "$HOME/vpn-validation-evidence/CD4.5.7D-RACKNERD-TIMERS.XXXXXXXX")"
echo "Private local evidence directory: $EVIDENCE"
upload="$(ssh "$host" 'umask 077; mktemp -d /var/tmp/cd457d-upload.XXXXXXXX')"
[[ "$upload" =~ ^/var/tmp/cd457d-upload\.[A-Za-z0-9]+$ ]] || { echo 'Invalid upload directory'; exit 1; }
scp "${files[@]}" "$host:$upload/"
overall=0
if ssh -T "$host" "bash -s -- $upload ${names[*]} ${digests[*]} $iface $quota $session $subhost $server" <<'REMOTE' 2>&1 | tee "$EVIDENCE/timers.log"
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 && $# == 18 ]]
UPLOAD=$1; shift
names=("$1" "$2" "$3" "$4" "$5" "$6"); shift 6
digests=("$1" "$2" "$3" "$4" "$5" "$6"); shift 6
IFACE=$1; QUOTA=$2; SESSION=$3; SUBHOST=$4; SERVER=$5
[[ "$UPLOAD" =~ ^/var/tmp/cd457d-upload\.[A-Za-z0-9]+$ && "$SESSION" =~ ^/root/vpn-cd457c-[A-Za-z0-9_]+$ ]]
for n in "${names[@]}"; do [[ "$n" =~ ^[A-Za-z0-9._-]+$ && "$n" != . && "$n" != .. ]]; done
for d in "${digests[@]}"; do [[ "$d" =~ ^[a-f0-9]{64}$ ]]; done
[[ "$IFACE" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ && "$QUOTA" =~ ^[1-9][0-9]{0,18}$ &&
   "$SUBHOST" =~ ^[A-Za-z0-9][A-Za-z0-9.-]+[A-Za-z0-9]$ && "$SERVER" =~ ^[A-Za-z0-9][A-Za-z0-9.-]+[A-Za-z0-9]$ ]]
ROOT_STAGE="$(mktemp -d /var/tmp/cd457d-root.XXXXXXXX)"
[[ "$ROOT_STAGE" =~ ^/var/tmp/cd457d-root\.[A-Za-z0-9]+$ ]]
trap 'rm -rf -- "$ROOT_STAGE"' EXIT
python3 -I -B - "$UPLOAD" "$ROOT_STAGE" "${names[@]}" "${digests[@]}" <<'PY_STAGE'
import hashlib,os,stat,sys
upload,target,*items=sys.argv[1:]
directory=os.open(upload,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    for name,digest,dest,limit in zip(items[:6],items[6:],('release.zip','preflight.py','pilot.py','live.py','header.py','timer.py'),(32*1024*1024,1024*1024,1024*1024,1024*1024,1024*1024,1024*1024)):
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or not 0<st.st_size<limit:raise SystemExit('STOP: unsafe input')
            raw=f.read(limit)
        if hashlib.sha256(raw).hexdigest()!=digest:raise SystemExit('STOP: staged input mismatch')
        with open(os.path.join(target,dest),'xb') as f:f.write(raw)
finally:os.close(directory)
print('PASS: root stage verified')
PY_STAGE
cd "$ROOT_STAGE"
python3 -I -B timer.py --archive release.zip --preflight preflight.py --pilot pilot.py --live live.py --header header.py --header-session "$SESSION" --interface "$IFACE" --quota-bytes "$QUOTA" --subscription-host "$SUBHOST" --server "$SERVER" --apply
REMOTE
then
  grep -qx 'CD4.5.7D RACKNERD AUTOMATIC DISPLAY SETUP: PASS' "$EVIDENCE/timers.log" || overall=1
else
  overall=1
fi
(cd "$EVIDENCE"; shasum -a 256 ./*.log > SHA256SUMS.txt; shasum -a 256 -c SHA256SUMS.txt)
echo "Private local evidence directory: $EVIDENCE"
if (( overall == 0 )); then echo 'CD4.5.7D: PASS'; else echo 'CD4.5.7D REVIEW REQUIRED; do not repeat installation blindly'; fi
echo 'Local terminal remains open.'
exit "$overall"
