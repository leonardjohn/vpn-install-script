#!/usr/bin/env python3
"""Redacted, read-only host audit; can also be sent over SSH as Python stdin."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys

STATE = Path('/etc/vpn-deploy')
SHARED = Path('/etc/ssl/vpn/shared')
COMPONENTS = ('certificates.py', 'vpn_dns.py', 'vpn-dns', 'vpnctl-info.py')
RELEASE_HASHES={
    'certificates.py':'1ad190e8fad4de2483a352c5da25218e60c12ec7f9705258f696cc83dfe38333',
    'vpn_dns.py':'479f3210a6dc60c83d119821419253fb45b85328d5928324b447917da07e4ce6',
    'vpn-dns':'aec806111aea9ffd69af21a1e08618e50806edd24c1c773f25f3ea8cfc904780',
    'vpnctl-info.py':'8f033092c72a44eb3c4d2eb3e5cec3e8b70747bc08f6f1a297b5959220506de6'}
SERVICES = ('nginx.service', 'xray.service', 'sing-box.service', 'vpn-cert-renew.timer')
TIMER, RENEW = SERVICES[-1], 'vpn-cert-renew.service'

def run(*args, data=None, timeout=30):
    return subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          check=True, timeout=timeout).stdout

def show(unit, *keys):
    raw = run('systemctl', 'show', unit, *['--property='+k for k in keys]).decode()
    result = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)
    if not set(keys) <= result.keys():
        raise ValueError('missing systemd properties')
    return {k: result[k] for k in keys}

def digest(path):
    with path.open('rb') as f:
        h = hashlib.sha256()
        for block in iter(lambda: f.read(1048576), b''): h.update(block)
    return h.hexdigest()

def epoch(value):
    if not value or value == 'n/a': return 0
    try: return int(run('date', '-d', value, '+%s').strip())
    except (ValueError, subprocess.CalledProcessError): return 0

def scheduled_result(timer, renew, upgraded, now):
    trigger = epoch(timer['LastTriggerUSec'])
    started = epoch(renew['ExecMainStartTimestamp'])
    ended = epoch(renew['ExecMainExitTimestamp'])
    if renew['ActiveState'] != 'inactive':
        return 'REVIEW' if renew['ActiveState'] == 'failed' else 'PENDING'
    if trigger <= upgraded:
        return 'PENDING'
    if (trigger <= started <= trigger+300 and started <= ended <= now+2
        and renew['Result'] == 'success' and renew['ExecMainCode'] == '1'
        and renew['ExecMainStatus'] == '0'):
        return 'PASS'
    return 'REVIEW'

def audit():
    if os.geteuid() or platform.system() != 'Linux':
        raise ValueError('run on the supported Linux VPS as root')
    os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C', TZ='UTC')
    release = dict(line.split('=',1) for line in Path('/etc/os-release').read_text().splitlines() if '=' in line)
    system, version = release.get('ID','').strip('"'), release.get('VERSION_ID','').strip('"')
    machine = platform.machine()
    if not ((system=='ol' and version.split('.')[0]=='9' and machine=='aarch64')
            or (system=='debian' and version=='12' and machine=='x86_64')):
        raise ValueError('unsupported target platform')
    print('Host:', platform.node(), system, version, machine)
    print('UTC:', dt.datetime.now(dt.timezone.utc).isoformat())
    meta_path = STATE/'component-state.json'
    meta = json.loads(meta_path.read_text())
    state = json.loads((STATE/'state.json').read_text())
    if meta['deployment_version'] != state['version'] or set(meta['components']) != set(COMPONENTS):
        raise ValueError('component metadata mismatch')
    print('Management:', meta['version'], 'Original deployment:', state['version'])
    for name in COMPONENTS:
        if digest(STATE/'scripts'/name) != meta['components'][name]:
            raise ValueError('component digest mismatch: '+name)
    if meta['version']=='0.1.0-pre10-phase-cd3.3.8':
        if meta['components']!=RELEASE_HASHES: raise ValueError('CD3.3.8 payload differs from reviewed release')
        print('PASS: component hashes match reviewed CD3.3.8 payload')
    else:
        print('PASS: installed component hashes match metadata only; unknown release not independently authenticated')
    sv = {s:show(s,'ActiveState','SubState','UnitFileState','MainPID','NRestarts') if s!=TIMER
          else show(s,'ActiveState','SubState','UnitFileState') for s in SERVICES}
    for s, status in sv.items():
        print(s, json.dumps(status, sort_keys=True))
    healthy = all(s['ActiveState']=='active' and s['UnitFileState']=='enabled' for s in sv.values())
    timer_keys=('LastTriggerUSec','NextElapseUSecRealtime','Unit')
    renew_keys=('ActiveState','Result','ExecMainCode','ExecMainStatus','ExecMainStartTimestamp','ExecMainExitTimestamp')
    timer,renew = show(TIMER,*timer_keys),show(RENEW,*renew_keys)
    cmd = show(RENEW,'ExecStart')['ExecStart']
    if timer['Unit'] != RENEW or 'argv[]=/usr/bin/python3 /etc/vpn-deploy/scripts/certificates.py renew ;' not in cmd:
        raise ValueError('unexpected effective renewal command')
    print('Timer:',json.dumps(timer)); print('Last renewal:',json.dumps(renew))
    pointer = os.readlink(SHARED/'current')
    if not re.fullmatch(r'cert-[A-Za-z0-9_-]+',pointer):
        raise ValueError('unexpected certificate pointer')
    cert,key = SHARED/'fullchain.pem',SHARED/'private.key'
    cert_hash=digest(cert)
    print('Certificate generation:',pointer)
    print(run('openssl','x509','-in',str(cert),'-noout','-dates','-serial','-fingerprint','-sha256').decode().strip())
    public=run('openssl','x509','-in',str(cert),'-noout','-pubkey')
    if not public or public!=run('openssl','pkey','-in',str(key),'-pubout'):
        raise ValueError('certificate/key mismatch')
    run('openssl','x509','-in',str(cert),'-noout','-checkend','0')
    print('PASS: current certificate valid and key matches')
    if system=='ol':
        enforce=run('getenforce').decode().strip()
        print('SELinux:',enforce)
        healthy &= enforce=='Enforcing'
        for name in ('xray','sing-box'):
            run('matchpathcon','-V','/usr/local/bin/'+name)
        print('PASS: executable context verification')
    for name in ('tcp_congestion_control','tcp_available_congestion_control'):
        print(name+':',Path('/proc/sys/net/ipv4',name).read_text().strip())
    print('default_qdisc:',Path('/proc/sys/net/core/default_qdisc').read_text().strip())
    print('Managed DNS manifest:', (Path('/etc/vpn-dns/registration.json').is_file()))
    print('Listener inventory (no process command lines):')
    print(run('ss','-lntu').decode().strip())
    if (timer != show(TIMER,*timer_keys) or renew != show(RENEW,*renew_keys)
        or pointer!=os.readlink(SHARED/'current') or cert_hash!=digest(cert)):
        print('PENDING: renewal state changed while measuring; repeat audit')
        return 2
    result=scheduled_result(timer,renew,int(meta_path.stat().st_mtime),int(dt.datetime.now().timestamp()))
    print(result+': post-management-update timer evaluation')
    print('Actual new certificate issuance is a separate gate.')
    print('PASS: service baseline currently healthy' if healthy else 'REVIEW: service baseline')
    return 0 if healthy and result!='REVIEW' else 1

def main():
    try: return audit()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        # Do not emit command stderr or arbitrary exception texts (may contain secrets).
        print('STOP: audit incomplete ('+type(exc).__name__+'). Inspect locally.',file=sys.stderr)
        return 1

if __name__=='__main__': sys.exit(main())
