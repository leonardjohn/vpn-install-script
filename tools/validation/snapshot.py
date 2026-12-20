#!/usr/bin/env python3
"""Private runtime fingerprints for read-only before/after validation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

STATE=Path('/etc/vpn-deploy')
SHARED=Path('/etc/ssl/vpn/shared')
MANAGED=('certificates.py','vpn_dns.py','vpn-dns','vpnctl-info.py')
UNITS=('nginx.service','xray.service','sing-box.service','vpn-cert-renew.timer')
PROTECTED=[STATE/p for p in ('state.json','server.env','secrets/credentials.json',
    'engine/xray/config.json','engine/sing-box/config.json','subscriptions/mihomo.yaml',
    'subscriptions/shadowrocket.txt','subscriptions/v2rayng.txt')]
PROTECTED += [SHARED/p for p in ('fullchain.pem','private.key','current')]
PROTECTED += [Path(p) for p in ('/usr/local/bin/xray','/usr/local/bin/sing-box',
    '/etc/nginx/conf.d/vpn-deploy.conf','/etc/vpn-dns/registration.json')]
MGMT=[STATE/'scripts'/p for p in MANAGED]+[STATE/'component-state.json',Path('/usr/local/bin/vpn-dns')]
def sha(p):
    with p.open('rb') as f:
        h=hashlib.sha256()
        for b in iter(lambda:f.read(1048576),b''):h.update(b)
        return h.hexdigest()
def fingerprint(p,details=False):
    if not os.path.lexists(p):
        return {'absent':True}
    st=p.lstat()
    d={'mode':stat.S_IMODE(st.st_mode),'uid':st.st_uid,'gid':st.st_gid}
    if stat.S_ISLNK(st.st_mode):
        d['link']=os.readlink(p)
        if p in (SHARED/'fullchain.pem',SHARED/'private.key'):
            expected='current/'+p.name
            if d['link']!=expected:raise ValueError('unexpected certificate path')
            target=(SHARED/'current').resolve()
            if target.parent!=SHARED or not target.name.startswith('cert-'):raise ValueError('unexpected certificate generation')
            d['sha256']=sha(p)
    elif stat.S_ISREG(st.st_mode): d['sha256']=sha(p)
    else: raise ValueError('unexpected file object')
    if details:
        d.update(inode=st.st_ino,device=st.st_dev,mtime=st.st_mtime_ns,ctime=st.st_ctime_ns)
        try:d['selinux']=os.getxattr(p,'security.selinux',follow_symlinks=False).decode().rstrip('\0')
        except OSError:pass
    return d
def run(*args):
    return subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=True).stdout.decode()
def capture():
    protected={str(p):fingerprint(p) for p in PROTECTED}
    if any(v.get('absent') for k,v in protected.items() if k!='/etc/vpn-dns/registration.json'):
        raise ValueError('required protected path absent')
    mgmt={str(p):fingerprint(p,True) for p in MGMT}
    services={}
    for unit in UNITS:
        keys=['ActiveState','SubState','UnitFileState']+(['MainPID','NRestarts'] if not unit.endswith('.timer') else [])
        s=dict(l.split('=',1) for l in run('systemctl','show',unit,*['--property='+k for k in keys]).splitlines() if '=' in l)
        if not set(keys)<=s.keys() or s['ActiveState']!='active':raise ValueError('incomplete or inactive service baseline')
        services[unit]=s
    backup=STATE/'upgrade-backups/0.1.0-pre10-phase-cd3.3.8/backup.json'
    return dict(schema=1,boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        protected=protected,management=mgmt,backup=fingerprint(backup,True),services=services,
        network={str(p):p.read_text().strip() for p in (Path('/proc/sys/net/ipv4/tcp_congestion_control'),Path('/proc/sys/net/core/default_qdisc'))})
def compare(before,after,mode):
    if before['schema']!=1 or after['schema']!=1:raise ValueError('unknown snapshot schema')
    differences=[]
    for k in ('protected','network'):
        if before[k]!=after[k]:differences.append(k)
    if mode=='idempotency':
        for k in ('management','backup','services','boot'):
            if before[k]!=after[k]:differences.append(k)
    elif mode=='upgrade':
        for k in ('services','boot'):
            if before[k]!=after[k]:differences.append(k)
    elif mode=='reboot':
        if before['boot']==after['boot']:differences.append('boot ID did not change')
        for unit,b in before['services'].items():
            a=after['services'][unit]
            if (a['ActiveState'],a['SubState'],a['UnitFileState'])!=(b['ActiveState'],b['SubState'],b['UnitFileState']):
                differences.append(unit)
        # Reboot validation intentionally ignores inode/timestamps and service PIDs.
        reduced=lambda x:{p:{k:v for k,v in s.items() if k not in ('inode','device','mtime','ctime')} for p,s in x.items()}
        if reduced(before['management'])!=reduced(after['management']):differences.append('management')
        if reduced({'backup':before['backup']})!=reduced({'backup':after['backup']}):differences.append('backup')
    return differences
def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='action',required=True)
    sub.add_parser('capture',help='run as root, redirect JSON into a mode-600 file')
    c=sub.add_parser('compare');c.add_argument('before',type=Path);c.add_argument('after',type=Path);c.add_argument('--mode',choices=('upgrade','idempotency','reboot'),required=True)
    a=p.parse_args()
    try:
        if a.action=='capture':
            if os.geteuid()!=0:raise ValueError('run as root')
            os.environ['PATH']='/usr/sbin:/usr/bin:/sbin:/bin'
            print(json.dumps(capture(),indent=2,sort_keys=True));return 0
        differences=compare(json.loads(a.before.read_text()),json.loads(a.after.read_text()),a.mode)
        print('REVIEW: '+', '.join(differences) if differences else 'PASS: selected snapshot invariants')
        return int(bool(differences))
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as e:
        print('STOP: snapshot incomplete ('+type(e).__name__+')',file=sys.stderr);return 1
if __name__=='__main__':sys.exit(main())
