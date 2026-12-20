#!/usr/bin/env python3
"""Explicit opt-in monthly VPN-port quota gate; never stops SSH or Nginx."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import usage

DATA=usage.DATA
UNITS=('xray.service','sing-box.service')
DROP_ROOT=Path('/etc/systemd/system')
DROP_NAME='90-vpn-toolkit-traffic-quota.conf'
DROP=b'''[Unit]
Requires=vpn-traffic-meter.service
After=vpn-traffic-meter.service
ConditionPathExists=!/var/lib/vpn-deploy-traffic/quota.blocked
'''
POLICY={'schema':1,'auto_resume':'next-utc-month','source':'vpn-ports'}
def call(*args):
    result=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60,check=True)
    return result.stdout.decode().strip()
def active(unit):
    if unit not in UNITS:raise usage.UsageError('unsupported unit')
    return call('systemctl','show','-p','ActiveState','--value',unit)
def enabled(unit):return call('systemctl','show','-p','UnitFileState','--value',unit)
def action(verb,unit):
    if verb not in ('stop','start') or unit not in UNITS:raise usage.UsageError('unsupported service action')
    call('systemctl',verb,unit)
def put(path,obj):usage.atomic(path,(json.dumps(obj,sort_keys=True)+'\n').encode())
def get(path):return json.loads(usage.regular(path,True)[0])
def owned_gates():
    for unit in UNITS:
        path=DROP_ROOT/(unit+'.d')/DROP_NAME
        raw,_=usage.regular(path)
        if raw!=DROP:raise usage.UsageError('quota gate differs from reviewed drop-in')
def should_block(s):return s['upload']+s['download']>=s['quota']
def should_resume(s,j):return s['month']!=j['month'] and not should_block(s)

def reconcile(s,force_release=False):
    policy=DATA/'quota-policy.json';journal=DATA/'quota-journal.json';gate=DATA/'quota.blocked'
    if not os.path.lexists(policy):
        if os.path.lexists(journal) or os.path.lexists(gate):raise usage.UsageError('orphan quota state; review')
        print('Quota enforcement not enabled.');return
    if get(policy)!=POLICY or s['source']!='vpn-ports' or s['period']!='monthly':
        raise usage.UsageError('invalid enforcement policy or source')
    owned_gates()
    if not 0<=int(time.time())-s['last_sample']<=360:
        raise usage.UsageError('meter sample too old; no service action')
    # Interlock with certificate rotation and all other quota/publish commands.
    with usage.certificate_guard():
        j=get(journal) if os.path.lexists(journal) else None
        if j is not None:
            if (set(j)!= {'month','phase','resume'} or j['phase'] not in ('blocked','resuming')
                or not isinstance(j['resume'],dict) or not set(j['resume'])<=set(UNITS)
                or not all(v=='enabled' for v in j['resume'].values())):
                raise usage.UsageError('invalid quota journal')
        if j is None and os.path.lexists(gate):raise usage.UsageError('quota marker has no journal')
        if j is None and should_block(s):
            # Only previously active AND enabled engines are eligible for auto-resume.
            original={u:'enabled' for u in UNITS if active(u)=='active' and enabled(u)=='enabled'}
            j={'month':s['month'],'phase':'blocked','resume':original}
            put(journal,j)
        if j is None:
            print('Quota below allowance; no engine changes.');return
        if (j['phase']=='resuming' or should_resume(s,j) or force_release) and not should_block(s):
            j['phase']='resuming';put(journal,j)
            if os.path.lexists(gate):
                usage.regular(gate,True);gate.unlink();usage.sync_dir(DATA)
            # Do not start a unit disabled or masked by the operator during the block.
            for unit in list(j['resume']):
                try: current_enabled=enabled(unit)
                except subprocess.CalledProcessError:current_enabled='not enabled'
                if current_enabled=='enabled' and active(unit)!='active':
                    action('start',unit)
                    if active(unit)!='active':raise usage.UsageError('engine resume not confirmed')
                del j['resume'][unit];put(journal,j)
            journal.unlink();usage.sync_dir(DATA)
            print('PASS: quota gate released; only eligible toolkit-stopped engines resumed.');return
        if j['phase']=='resuming':
            # If the quota was changed while resuming, re-establish a block.
            j['phase']='blocked';j['month']=s['month']
            j['resume'].update({u:'enabled' for u in UNITS if active(u)=='active' and enabled(u)=='enabled'});put(journal,j)
        if not os.path.lexists(gate):
            usage.atomic(gate,b'blocked\n')
        else:usage.regular(gate,True)
        for unit in UNITS:
            if active(unit)!='inactive':action('stop',unit)
            if active(unit)!='inactive':raise usage.UsageError('engine stop not confirmed')
        print('PASS: quota blocked Xray/sing-box only; SSH and subscription HTTPS not stopped.')

def enable(s):
    if s['source']!='vpn-ports' or s['period']!='monthly':
        raise usage.UsageError('enforcement requires monthly VPN-port accounting')
    if any(os.path.lexists(DATA/name) for name in ('quota-policy.json','quota-journal.json','quota.blocked')):
        raise usage.UsageError('existing quota state; refusing replacement')
    # Meter unit and both timers must already be installed and active as reviewed.
    call('systemctl','is-active','--quiet','vpn-traffic-sample.timer')
    call('systemctl','is-active','--quiet','vpn-traffic-publish.timer')
    call('systemctl','is-active','--quiet','vpn-traffic-meter.service')
    created=[]
    try:
        for unit in UNITS:
            parent=DROP_ROOT/(unit+'.d')
            parent.mkdir(mode=0o755,exist_ok=True)
            st=parent.lstat()
            if not parent.is_dir() or parent.is_symlink() or st.st_uid or st.st_mode&0o022:
                raise usage.UsageError('unsafe drop-in directory')
            path=parent/DROP_NAME
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o644)
            created.append(path)
            with os.fdopen(fd,'wb') as f:f.write(DROP);f.flush();os.fsync(f.fileno())
            if Path('/sys/fs/selinux/enforce').exists():call('restorecon',str(path))
        call('systemctl','daemon-reload')
        owned_gates()
        put(DATA/'quota-policy.json',POLICY)
    except BaseException:
        if not os.path.lexists(DATA/'quota-policy.json'):
            for path in created:path.unlink(missing_ok=True)
            call('systemctl','daemon-reload')
        raise
    print('PASS: monthly VPN quota policy armed; next fresh sample enforces the allowance.')
def main():
    os.umask(0o077);os.environ['PATH']='/usr/sbin:/usr/bin:/sbin:/bin'
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('enable','reconcile','release','disable','status'))
    p.add_argument('--apply',action='store_true')
    a=p.parse_args()
    if os.geteuid()!=0 or (a.action!='status' and not a.apply):p.error('root and explicit --apply required for service actions')
    try:
        usage.platform_gate()
        # Ensure the meter unit OUTSIDE the usage lock: its ExecStart takes that
        # same lock. This avoids a systemd/collector deadlock on first enable.
        if a.action=='enable':
            with usage.locked():
                current=usage.read_state()
                if current['source']!='vpn-ports' or current['period']!='monthly' or os.path.lexists(DATA/'meter.retired'):
                    raise usage.UsageError('enforcement requires active monthly VPN-port accounting')
        if a.action=='enable' or (a.action in ('reconcile','release') and (DATA/'quota-policy.json').is_file()):
            call('systemctl','start','vpn-traffic-meter.service')
        with usage.locked():
            s=usage.read_state()
            if a.action=='status':
                print('Policy enabled:',(DATA/'quota-policy.json').is_file())
                print('Blocked:',(DATA/'quota.blocked').is_file())
                print('Used / allowance bytes:',s['upload']+s['download'],'/',s['quota'])
            elif a.action=='enable':enable(s)
            elif a.action=='disable':
                if any(os.path.lexists(DATA/n) for n in ('quota-journal.json','quota.blocked')):
                    raise usage.UsageError('release the block safely before disabling enforcement')
                if get(DATA/'quota-policy.json')!=POLICY:raise usage.UsageError('unexpected policy')
                owned_gates()
                removed=[]
                try:
                    for unit in UNITS:
                        path=DROP_ROOT/(unit+'.d')/DROP_NAME
                        path.unlink();removed.append(path)
                    call('systemctl','daemon-reload')
                    (DATA/'quota-policy.json').unlink();usage.sync_dir(DATA)
                except BaseException:
                    for path in removed:
                        if not os.path.lexists(path):
                            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
                            with os.fdopen(fd,'wb') as f:f.write(DROP)
                    call('systemctl','daemon-reload')
                    raise
                print('PASS: quota policy and owned service gates removed; no engine changes.')
            else:
                # Obtain a fresh sample under the same lock; when blocked count
                # no client-port attempts. This also handles month reset.
                reading=usage.counters(s['interface'],s['source'])
                s=usage.advance(s,reading,int(time.time()),paused=usage.quota_paused());usage.store(s)
                reconcile(s,a.action=='release')
        return 0
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as exc:
        print('STOP: quota reconciliation incomplete ('+type(exc).__name__+'); inspect service/marker state privately.',file=sys.stderr)
        return 1
if __name__=='__main__':sys.exit(main())
