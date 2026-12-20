#!/usr/bin/env bash
# Explicitly authorized first RackNerd usage-header publication; Mac operator.
set -Eeuo pipefail
umask 077
[[ $# == 6 ]] || { echo "Usage: bash $0 debian-alias:root:interface quota-bytes live-session subscription-host server-host egress-ip"; exit 2; }
target=$1; quota=$2; session=$3; subhost=$4; server=$5; egress=$6
host="${target%%:*}"; rest="${target#*:}"; mode="${rest%%:*}"; iface="${rest#*:}"
[[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && "$mode" == root &&
   "$iface" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ && "$iface" != lo &&
   "$quota" =~ ^[1-9][0-9]{0,18}$ && "$session" =~ ^/root/vpn-cd457b-[A-Za-z0-9_]+$ ]] || { echo 'Invalid RackNerd pilot arguments'; exit 2; }
for name in "$subhost" "$server"; do
  [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9.-]+[A-Za-z0-9]$ ]] || { echo 'Invalid hostname'; exit 2; }
done
[[ "$(uname -s)" == Darwin && $EUID != 0 ]] || { echo 'Run from your ordinary Mac account'; exit 2; }
python3 -c 'import ipaddress,sys;ipaddress.IPv4Address(sys.argv[1]);assert 0<int(sys.argv[2])<=2**63-1' "$egress" "$quota"
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ZIP="${VPN_TRAFFIC_HEADER_ARCHIVE:-$HERE/vpn-install-script-v0.1.0-pre10-phase-cd4.5.zip}"
PRE="${VPN_TRAFFIC_HEADER_PREFLIGHT:-$HERE/CD4.5.5A-TRAFFIC-PREFLIGHT.py}"
PILOT="${VPN_TRAFFIC_HEADER_PILOT:-$HERE/CD4.5.5B-TRAFFIC-METER-PILOT.py}"
LIVE="${VPN_TRAFFIC_HEADER_LIVE:-$HERE/CD4.5.7B-TRAFFIC-DEBIAN-LIVE.py}"
LAB="${VPN_TRAFFIC_HEADER_HARNESS:-$HERE/CD4.5.7C-TRAFFIC-DEBIAN-HEADER.py}"
[[ -f "$PRE" || ! -f "$HERE/traffic-rollout-preflight.py" ]] || PRE="$HERE/traffic-rollout-preflight.py"
[[ -f "$PILOT" || ! -f "$HERE/traffic-meter-pilot.py" ]] || PILOT="$HERE/traffic-meter-pilot.py"
[[ -f "$LIVE" || ! -f "$HERE/traffic-debian-live-sample.py" ]] || LIVE="$HERE/traffic-debian-live-sample.py"
[[ -f "$LAB" || ! -f "$HERE/traffic-debian-header-pilot.py" ]] || LAB="$HERE/traffic-debian-header-pilot.py"
ZIP_SHA=4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b
PRE_SHA=4802ea11a951856aeadd1ec594bbe4310bfe87c0e99f0f3a58b53f1ce0388659
PILOT_SHA=33d933821d3858823ca8a52135e7f4c178177961ce143d66eeda79300a97449d
LIVE_SHA=090aa999edec5dbd2fef9ccd69bf5b551250bbfa796d81a7658e377fd5af4d9b
LAB_SHA=418280c4e3bb3b993b83a5ac4d5620e0c06982faa942a6ac4ed4148f62146a1c
for item in "$ZIP" "$PRE" "$PILOT" "$LIVE" "$LAB"; do
  [[ -f "$item" && "$(basename "$item")" =~ ^[A-Za-z0-9._-]+$ ]] || { echo 'Missing or unsafe staged input'; exit 1; }
done
printf '%s  %s\n%s  %s\n%s  %s\n%s  %s\n%s  %s\n' "$ZIP_SHA" "$ZIP" "$PRE_SHA" "$PRE" "$PILOT_SHA" "$PILOT" "$LIVE_SHA" "$LIVE" "$LAB_SHA" "$LAB" | shasum -a 256 -c -
core='/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo'
[[ -x "$core" ]] || { echo 'Expected existing Clash Verge Mihomo binary absent; stop before publication'; exit 1; }
printf 'RackNerd: %s\nInterface: %s\nMonthly display bytes: %s\n' "$host" "$iface" "$quota"
echo 'This samples the existing ledger, backs up Nginx privately, adds three token-protected usage headers, tests config and gracefully reloads Nginx.'
echo 'Existing subscription URLs and profile bodies remain unchanged. A reload replaces workers; a brief service impact is possible.'
echo 'No quota enforcement, traffic timers, firewall change, engine restart, or Oracle changes.'
[[ -t 0 ]] || { echo 'Interactive confirmation required'; exit 2; }
read -r -p 'Type PUBLISH RACKNERD USAGE HEADER to proceed: ' answer
[[ "$answer" == 'PUBLISH RACKNERD USAGE HEADER' ]] || { echo 'Cancelled'; exit 0; }
mkdir -p "$HOME/vpn-validation-evidence"
EVIDENCE="$(mktemp -d "$HOME/vpn-validation-evidence/CD4.5.7C-RACKNERD-HEADER.XXXXXXXX")"
echo "Private local evidence directory: $EVIDENCE"
upload="$(ssh "$host" 'umask 077; mktemp -d /var/tmp/cd457c-upload.XXXXXXXX')"
[[ "$upload" =~ ^/var/tmp/cd457c-upload\.[A-Za-z0-9]+$ ]] || { echo 'Invalid upload directory'; exit 1; }
scp "$ZIP" "$PRE" "$PILOT" "$LIVE" "$LAB" "$host:$upload/"
overall=0
if ssh -T "$host" "bash -s -- $upload $(basename "$ZIP") $(basename "$PRE") $(basename "$PILOT") $(basename "$LIVE") $(basename "$LAB") $ZIP_SHA $PRE_SHA $PILOT_SHA $LIVE_SHA $LAB_SHA $iface $quota $session $subhost $server" <<'REMOTE' 2>&1 | tee "$EVIDENCE/publish.log"
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 && $# == 16 ]]
UPLOAD=$1; ZIP=$2; PRE=$3; PILOT=$4; LIVE=$5; LAB=$6
ZIP_SHA=$7; PRE_SHA=$8; PILOT_SHA=$9; LIVE_SHA=${10}; LAB_SHA=${11}
IFACE=${12}; QUOTA=${13}; SESSION=${14}; SUBHOST=${15}; SERVER=${16}
[[ "$UPLOAD" =~ ^/var/tmp/cd457c-upload\.[A-Za-z0-9]+$ && "$SESSION" =~ ^/root/vpn-cd457b-[A-Za-z0-9_]+$ ]]
for n in "$ZIP" "$PRE" "$PILOT" "$LIVE" "$LAB"; do [[ "$n" =~ ^[A-Za-z0-9._-]+$ && "$n" != . && "$n" != .. ]]; done
for d in "$ZIP_SHA" "$PRE_SHA" "$PILOT_SHA" "$LIVE_SHA" "$LAB_SHA"; do [[ "$d" =~ ^[a-f0-9]{64}$ ]]; done
[[ "$IFACE" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ && "$QUOTA" =~ ^[1-9][0-9]{0,18}$ &&
   "$SUBHOST" =~ ^[A-Za-z0-9][A-Za-z0-9.-]+[A-Za-z0-9]$ && "$SERVER" =~ ^[A-Za-z0-9][A-Za-z0-9.-]+[A-Za-z0-9]$ ]]
ROOT_STAGE="$(mktemp -d /var/tmp/cd457c-root.XXXXXXXX)"
[[ "$ROOT_STAGE" =~ ^/var/tmp/cd457c-root\.[A-Za-z0-9]+$ ]]
trap 'rm -rf -- "$ROOT_STAGE"' EXIT
python3 -I -B - "$UPLOAD" "$ROOT_STAGE" "$ZIP" "$PRE" "$PILOT" "$LIVE" "$LAB" "$ZIP_SHA" "$PRE_SHA" "$PILOT_SHA" "$LIVE_SHA" "$LAB_SHA" <<'PY'
import hashlib,os,stat,sys
upload,target,*items=sys.argv[1:]
directory=os.open(upload,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    for name,digest,dest,limit in zip(items[:5],items[5:],('release.zip','preflight.py','pilot.py','live.py','header.py'),(32*1024*1024,1024*1024,1024*1024,1024*1024,1024*1024)):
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
python3 -I -B header.py publish --archive release.zip --preflight preflight.py --pilot pilot.py --live live.py --live-session "$SESSION" --interface "$IFACE" --quota-bytes "$QUOTA" --subscription-host "$SUBHOST" --server "$SERVER" --apply
REMOTE
then
    value="$(sed -n 's/^Published metadata: //p' "$EVIDENCE/publish.log")"
    if [[ ! "$value" =~ ^upload=[0-9]+\;\ download=[0-9]+\;\ total=[0-9]+$ ]]; then
      echo 'REVIEW: no exact published header received; do not republish'
      overall=1
    elif ! python3 -I -B "$LAB" client --archive "$ZIP" --quota-bytes "$quota" --subscription-host "$subhost" --server "$server" --host "$host" --egress-ip "$egress" --expected-header "$value" --mihomo "$core" 2>&1 | tee "$EVIDENCE/client.log"; then
      echo 'REVIEW: live external verification incomplete. Header may already be published; do not republish or change quota.'
      overall=1
    fi
else
    echo 'REVIEW: server publication incomplete; inspect private evidence, do not retry blindly'
    overall=1
fi
(cd "$EVIDENCE"; shasum -a 256 ./*.log > SHA256SUMS.txt; shasum -a 256 -c SHA256SUMS.txt)
echo "Private local evidence directory: $EVIDENCE"
if (( overall == 0 )); then echo 'CD4.5.7C RACKNERD SUBSCRIPTION HEADER ACCEPTANCE: PASS'; else echo 'CD4.5.7C: REVIEW REQUIRED'; fi
echo 'Local terminal remains open.'
exit "$overall"
