#!/usr/bin/env python3
"""CD4.7C isolated counter-only runtime. Never edits Nginx, VPN or firewall policy."""
import argparse
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import uuid

ROOT=Path('/opt/vpn-toolkit-traffic')
DATA=Path('/var/lib/vpn-deploy-traffic')
PATH='/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin'
SCHEMA='cd4.7c-runtime-v1'
# The installed script and sibling modules live in a root-only directory.
if __name__=='__main__':
    sys.path.insert(0,str(ROOT))
import billing_cycle as billing
import port_meter as meter
import usage
import deployment as audit

def require(ok, message):
    if not ok: raise ValueError(message)

def encode(value):
    return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()

def secure_dir(path):
    usage.safe_dir(path)
    for parent in path.parents:
        s=parent.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'unsafe parent directory')

def load(path):
    return audit.json_object(usage.regular(path,True)[0])

def make_plan(c):
    ports=c['ports']
    expected=set(audit.PORTS)
    require(set(ports)==expected and type(c['fallback']) is int,'invalid port plan')
    text=''.join(k+'_PORT='+str(v)+'\n' for k,v in sorted(ports.items()))
    return text+'FALLBACK_PORT='+str(c['fallback'])+'\n'

def config():
    secure_dir(ROOT);secure_dir(DATA)
    c=load(DATA/'config.json')
    require(set(c)=={'schema','interface','ports','fallback','policy','nft','adapter'} and c['schema']==SCHEMA,'invalid config')
    billing.validate_policy(c['policy'])
    billing.iface(c['interface'])
    require(c['nft'] in ('/usr/sbin/nft','/sbin/nft',str(ROOT/'deps/usr/sbin/nft'),str(ROOT/'deps/sbin/nft')),'invalid nft path')
    require(all(type(v) is int and 1<=v<=65535 for v in c['ports'].values()),'invalid port')
    meter.plan_text(make_plan(c),c['interface'])
    return c

def command(args, data=None, timeout=30, env=None, cwd=None):
    env=env or {'PATH':PATH,'LC_ALL':'C','TZ':'UTC'}
    try:
        r=subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                         timeout=timeout,check=True,env=env,cwd=cwd)
    except (OSError,subprocess.SubprocessError) as e:
        raise ValueError('native command failed: '+Path(args[0]).name) from e
    require(len(r.stdout)<=16*1024*1024,'native output too large')
    return r.stdout

def nft_command(c,*args,data=None):
    env={'PATH':PATH,'LC_ALL':'C','TZ':'UTC'}
    if c['nft'].startswith(str(ROOT/'deps')+'/'):
        env['LD_LIBRARY_PATH']=':'.join(str(ROOT/'deps'/x) for x in ('usr/lib/x86_64-linux-gnu','lib/x86_64-linux-gnu'))
    return command([c['nft'],*args],data,30,env)

def attach(c):
    meter.nft=lambda *args,data=None:nft_command(c,*args,data=data)

def live_bindings(c):
    # Verify the exact public socket owners again, independently of the
    # legacy sing-box command-line layout; never edit either engine.
    p=audit.Probe()
    ext=audit.route(p)
    require(ext and ext['name']==c['interface'],'default interface changed')
    rows,_=audit.listeners(p,c['ports'])
    require(set(rows)==set(audit.PORTS),'listener set changed')
    for k,entries in rows.items():
        require(all(v['port']==c['ports'][k] and v['wildcard_expected_owner'] for v in entries.values()),'public listener not verified')
    text=command(['ss','-H','-lntup']).decode()
    counted=set(c['ports'].values())-{c['ports']['SUBSCRIPTION']}
    ssh_seen=False;fallback_seen=False
    for line in text.splitlines():
        fields=line.split(None,6)
        require(len(fields)>=6,'invalid socket listing')
        port=int(fields[4].rsplit(':',1)[1])
        if fields[0]=='tcp' and len(fields)>6 and ('"sshd"' in fields[6] or '"sshd-session"' in fields[6]):
            ssh_seen=True
            require(port not in counted,'SSH port overlaps meter')
        if fields[0]=='tcp' and len(fields)>6 and port==c['fallback'] and fields[4].rsplit(':',1)[0] in ('127.0.0.1','[::1]','::1') and '"nginx"' in fields[6]:
            fallback_seen=True
    require(ssh_seen and fallback_seen and c['fallback'] not in counted,'SSH/fallback exclusion no longer verified')

@contextlib.contextmanager
def locked():
    secure_dir(DATA)
    fd=os.open(DATA/'lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    with os.fdopen(fd,'rb+') as f:
        s=os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o077,'unsafe lock')
        fcntl.flock(f,fcntl.LOCK_EX)
        yield

def persist(path,value):
    usage.atomic(path,encode(value))

def read_ledger(c):
    value=billing.validate(load(DATA/'usage.json'))
    require(value['policy']==c['policy'] and value['interface']==c['interface'],'ledger policy mismatch')
    return value

def sample_read(c,initialize=False):
    attach(c)
    live_bindings(c)
    return meter.read(c['interface'],make_plan(c),DATA,usage.regular,usage.atomic,initialize)

def reset_state(old,counters,now):
    """Account pending bytes before reset; archive them; rebase without nft reset."""
    before=billing.advance(old,counters,now)
    after=billing.new_ledger(before['interface'],before['policy'],counters,now)
    require(before['period_start']==after['period_start'] and before['period_end']==after['period_end'],'billing period mismatch')
    return before,after

def report(s,action,archive=None):
    d=billing.overview(s['policy'],s['last_sample'])
    return {'schema':SCHEMA,'complete':True,'action':action,'meter_active':True,
            'upload_bytes':s['upload'],'download_bytes':s['download'],'total_bytes':s['upload']+s['download'],
            'quota_bytes':s['policy']['quota_bytes'],'remaining_bytes':max(0,s['policy']['quota_bytes']-s['upload']-s['download']),
            'period_start_local':d['period_start_local'],'next_reset_local':d['period_end_local'],
            'next_reset_utc':d['period_end_utc'],'last_sample_epoch':s['last_sample'],'started_epoch':s['started'],
            'discontinuities':s['discontinuities'],'subscription_header_published':False,
            'quota_enforcement_authorized':False,'provider_usage_imported':False,'manual_reset_archive':archive}

def run_action(action):
    c=config()
    with locked():
        if action in ('status','reset'):
            require(load(DATA/'installed.json').get('schema')=='cd4.7c-install-v1','installation not committed')
        old=read_ledger(c)
        counters=sample_read(c)
        now=int(time.time())
        if action=='reset':
            before,after=reset_state(old,counters,now)
            history=DATA/'manual-resets'
            secure_dir(history)
            name=str(now)+'-'+str(uuid.uuid4())+'.json'
            # Archive first; any failed ledger commit leaves the pre-reset
            # ledger intact. An orphan archive does not reset the counter.
            persist(history/name,{'schema':SCHEMA,'reset_at':now,'original':old,'previous':before,'replacement':after})
            persist(DATA/'usage.json',after)
            return report(after,action,name)
        new=billing.advance(old,counters,now)
        persist(DATA/'usage.json',new)
        return report(new,action)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['sample','status','reset'])
    parser.add_argument('--confirm-reset',action='store_true')
    args=parser.parse_args()
    if os.geteuid()!=0 or (args.action=='reset')!=args.confirm_reset:return 2
    try:
        result=run_action(args.action)
        if args.action!='sample':
            try:result['timer_active']=command(['systemctl','is-active','vpn-traffic-sample.timer']).strip()==b'active'
            except ValueError:result['timer_active']=False
        if args.action!='sample': print(json.dumps(result,sort_keys=True))
        return 0
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
        print(json.dumps({'schema':SCHEMA,'complete':False,'action':args.action,'error':'runtime failed; review root-only state locally'}))
        return 1

if __name__=='__main__':sys.exit(main())
