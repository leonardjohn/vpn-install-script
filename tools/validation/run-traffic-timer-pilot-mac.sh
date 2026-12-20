#!/usr/bin/env bash
# Oracle display-only timer installation. Run from ordinary macOS.
set -Eeuo pipefail
umask 077
[[ $# == 5 ]] || { echo "Usage: bash $0 oracle-alias:sudo:interface quota-bytes header-session subscription-host server-host"; exit 2; }
target=$1; quota=$2; session=$3; subhost=$4; server=$5
host="${target%%:*}"; rest="${target#*:}"; mode="${rest%%:*}"; iface="${rest#*:}"
[[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && "$mode" == sudo &&
   "$iface" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ && "$iface" != lo &&
   "$quota" =~ ^[1-9][0-9]{0,18}$ && "$session" =~ ^/root/vpn-cd455c2-[A-Za-z0-9_]+$ ]] || { echo 'Invalid Oracle timer arguments'; exit 2; }
for name in "$subhost" "$server"; do
  [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9.-]+[A-Za-z0-9]$ ]] || { echo 'Invalid hostname'; exit 2; }
done
[[ "$(uname -s)" == Darwin && $EUID != 0 ]] || { echo 'Run from your ordinary Mac account'; exit 2; }
python3 -c 'import sys;assert 0<int(sys.argv[1])<=2**63-1' "$quota"
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ZIP="${VPN_TRAFFIC_TIMER_ARCHIVE:-$HERE/vpn-install-script-v0.1.0-pre10-phase-cd4.5.zip}"
PRE="${VPN_TRAFFIC_TIMER_PREFLIGHT:-$HERE/CD4.5.5A-TRAFFIC-PREFLIGHT.py}"
PILOT="${VPN_TRAFFIC_TIMER_PILOT:-$HERE/CD4.5.5B-TRAFFIC-METER-PILOT.py}"
LIVE="${VPN_TRAFFIC_TIMER_LIVE:-$HERE/CD4.5.5C1-TRAFFIC-LIVE-SAMPLE.py}"
HEADER="${VPN_TRAFFIC_TIMER_HEADER:-$HERE/CD4.5.5C2-TRAFFIC-HEADER-PILOT.py}"
LAB="${VPN_TRAFFIC_TIMER_HARNESS:-$HERE/CD4.5.6A-TRAFFIC-TIMER-PILOT.py}"
ZIP_SHA=4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b
PRE_SHA=4802ea11a951856aeadd1ec594bbe4310bfe87c0e99f0f3a58b53f1ce0388659
PILOT_SHA=33d933821d3858823ca8a52135e7f4c178177961ce143d66eeda79300a97449d
LIVE_SHA=d5f5fd6ae8303e3c40247e5d7e5d1fa36dd0414192e9b93a8e5977010321fcd3
HEADER_SHA=9e62449b7894d329aa4d0129e3e86b762e8ded98c56babfac076ac48d944533a
LAB_SHA=3dd9ccb00243fa9cd2b31b02d4448bb66bee274def63cdbdcffa240dac908a30
files=("$ZIP" "$PRE" "$PILOT" "$LIVE" "$HEADER" "$LAB")
digests=("$ZIP_SHA" "$PRE_SHA" "$PILOT_SHA" "$LIVE_SHA" "$HEADER_SHA" "$LAB_SHA")
names=()
for i in 0 1 2 3 4 5; do
  item="${files[$i]}"
  [[ -f "$item" && "$(basename "$item")" =~ ^[A-Za-z0-9._-]+$ ]] || { echo 'Missing or unsafe input'; exit 1; }
  printf '%s  %s\n' "${digests[$i]}" "$item" | shasum -a 256 -c -
  names+=("$(basename "$item")")
done
printf 'Oracle target: %s\nInterface: %s\nMonthly display bytes: %s\n' "$host" "$iface" "$quota"
echo 'This installs exact released accounting and publishing timers; runs only their two oneshot services.'
echo 'Expected: systemd daemon-reload; optional graceful Nginx reload. No quota activation, engine restart, or existing firewall edits.'
echo 'Do not run during maintenance, renewal or near UTC reset. No RackNerd changes.'
[[ -t 0 ]] || { echo 'Interactive confirmation required'; exit 2; }
read -r -p 'Type ENABLE ORACLE DISPLAY TIMERS to proceed: ' answer
[[ "$answer" == 'ENABLE ORACLE DISPLAY TIMERS' ]] || { echo 'Cancelled'; exit 0; }
mkdir -p "$HOME/vpn-validation-evidence"
EVIDENCE="$(mktemp -d "$HOME/vpn-validation-evidence/CD4.5.6A-ORACLE-TIMERS.XXXXXXXX")"
echo "Private local evidence directory: $EVIDENCE"
upload="$(ssh "$host" 'umask 077; mktemp -d /var/tmp/cd456a-upload.XXXXXXXX')"
[[ "$upload" =~ ^/var/tmp/cd456a-upload\.[A-Za-z0-9]+$ ]] || { echo 'Invalid upload directory'; exit 1; }
scp "${files[@]}" "$host:$upload/"
overall=0
if ssh -T "$host" "sudo -n bash -s -- $upload ${names[*]} ${digests[*]} $iface $quota $session $subhost $server" <<'REMOTE' 2>&1 | tee "$EVIDENCE/timers.log"
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 && $# == 18 ]]
UPLOAD=$1; shift
names=("$1" "$2" "$3" "$4" "$5" "$6"); shift 6
digests=("$1" "$2" "$3" "$4" "$5" "$6"); shift 6
IFACE=$1; QUOTA=$2; SESSION=$3; SUBHOST=$4; SERVER=$5
[[ "$UPLOAD" =~ ^/var/tmp/cd456a-upload\.[A-Za-z0-9]+$ && "$SESSION" =~ ^/root/vpn-cd455c2-[A-Za-z0-9_]+$ ]]
for n in "${names[@]}"; do [[ "$n" =~ ^[A-Za-z0-9._-]+$ && "$n" != . && "$n" != .. ]]; done
for d in "${digests[@]}"; do [[ "$d" =~ ^[a-f0-9]{64}$ ]]; done
[[ "$IFACE" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ && "$QUOTA" =~ ^[1-9][0-9]{0,18}$ &&
   "$SUBHOST" =~ ^[A-Za-z0-9][A-Za-z0-9.-]+[A-Za-z0-9]$ && "$SERVER" =~ ^[A-Za-z0-9][A-Za-z0-9.-]+[A-Za-z0-9]$ ]]
ROOT_STAGE="$(mktemp -d /var/tmp/cd456a-root.XXXXXXXX)"
[[ "$ROOT_STAGE" =~ ^/var/tmp/cd456a-root\.[A-Za-z0-9]+$ ]]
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
  grep -qx 'CD4.5.6A ORACLE AUTOMATIC DISPLAY SETUP: PASS' "$EVIDENCE/timers.log" || overall=1
else
  overall=1
fi
(cd "$EVIDENCE"; shasum -a 256 ./*.log > SHA256SUMS.txt; shasum -a 256 -c SHA256SUMS.txt)
echo "Private local evidence directory: $EVIDENCE"
if (( overall == 0 )); then echo 'CD4.5.6A: PASS'; else echo 'CD4.5.6A REVIEW REQUIRED; do not repeat installation blindly'; fi
echo 'Local terminal remains open.'
exit "$overall"
