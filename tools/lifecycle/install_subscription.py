#!/usr/bin/env python3
"""CD4.7D fleet dispatch: install publisher, status or explicit refresh."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]
SCHEMA='cd4.7d-fleet-v1'
BASE={'deployment':'tools/audit/deployment.py','billing_cycle':'tools/lifecycle/billing_cycle.py',
      'port_meter':'tools/traffic/port_meter.py','usage':'tools/traffic/usage.py','traffic_runtime':'tools/lifecycle/traffic_runtime.py'}
NEW={'subscription_layout':'tools/lifecycle/subscription_layout.py',
     'subscription_publisher':'tools/lifecycle/subscription_publisher.py'}
# Remote bootstrap is sent over already authenticated SSH stdin. It verifies
# the existing installed CD4.7C runtime's metadata and hashes before importing
# it and only stages the two new root-only modules.
BOOTSTRAP=r'''
import hashlib,json,os,stat,sys,types
from pathlib import Path
root=Path('/opt/vpn-toolkit-traffic')
def check(ok):
    if not ok:raise ValueError('existing CD4.7C identity or publisher source conflict')
def trusted_dir(path,private=False):
    s=path.lstat()
    check(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&(0o077 if private else 0o022))
def private_read(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        check(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o077 and s.st_size<2*1024*1024)
        return f.read()
def install_remote(t,base,new):
    check(sys.platform=='linux' and os.geteuid()==0)
    trusted_dir(root,True)
    for p in root.parents:trusted_dir(p)
    for n,h in base.items():
        check(hashlib.sha256(private_read(root/(n+'.py'))).hexdigest()==h)
    sys.path.insert(0,str(root))
    # Load bundle sources in memory (no arbitrary paths/commands from JSON).
    for n,s in new.items():
        m=types.ModuleType(n);m.__file__=str(root/(n+'.py'));sys.modules[n]=m
        exec(compile(s,m.__file__,'exec'),m.__dict__)
    pub=sys.modules['subscription_publisher']
    with pub.publication_lock():
        c=pub.meter_gate(base,t['billing'])
        for n,s in new.items():
            path=root/(n+'.py')
            if os.path.lexists(path):check(private_read(path)==s.encode())
            else:pub.exclusive(path,s.encode())
        return pub.install(c)
try:
    result=install_remote(TARGET,BASE_HASHES,NEW_SOURCES)
except (Exception,KeyboardInterrupt) as exc:
    result={'schema':'cd4.7d-subscription-v1','complete':False,'action':'install','error':'publisher preflight stopped; core meter not modified'}
    # Only authored fixed gate strings; do not leak tokens/configuration.
    mod=sys.modules.get('subscription_layout')
    if mod and isinstance(exc,mod.Gate):result['gate']=str(exc)
print(json.dumps(result,sort_keys=True))
sys.exit(0 if result.get('complete') is True else 1)
'''
def payload(target):
    base={n:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for n,p in BASE.items()}
    new={n:(ROOT/p).read_text() for n,p in NEW.items()}
    if target.get('cd49c_fresh') is True:
        if target.get('cd48_fresh') is not True or target.get('cd49b_fresh') is True:
            raise ValueError('invalid Oracle fresh publication authorization')
        spec=importlib.util.spec_from_file_location('cd49c_oracle_publisher',ROOT/'tools/lifecycle/oracle_publisher.py')
        m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        new=m.variants(new)
    if target.get('cd49d_ipv4') is True:
        if target.get('cd48_fresh') is not True:raise ValueError('invalid IPv4 fresh publication authorization')
        spec=importlib.util.spec_from_file_location('cd49dvariants',ROOT/'tools/lifecycle/ipv4_variants.py')
        m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        base['traffic_runtime']=m.digest(m.runtime((ROOT/BASE['traffic_runtime']).read_text()))
        new=m.publisher(new,target.get('cd49c_fresh') is True)
    return ("TARGET="+repr(target)+"\nBASE_HASHES="+repr(base)+"\nNEW_SOURCES="+repr(new)+"\n"+BOOTSTRAP).encode()

def dispatch(t,action):
    argv=['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=10',
          '-o','ClearAllForwardings=yes','-o','PermitLocalCommand=no','-o','ControlMaster=no','--',t['alias']]
    if t['ssh_mode']=='sudo':argv+=['/usr/bin/sudo','-n']
    argv+=['/usr/bin/python3','-I','-B'];data=None
    if action=='install':argv+=['-'];data=payload(t)
    else:argv+=['/opt/vpn-toolkit-traffic/subscription_publisher.py',action]
    try:
        r=subprocess.run(argv,input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=900)
        if r.returncode not in (0,1) or len(r.stdout)>262144:raise ValueError()
        result=json.loads(r.stdout)
        if result.get('schema')!='cd4.7d-subscription-v1' or type(result.get('complete')) is not bool or result['complete']!=(r.returncode==0):raise ValueError()
        return {'target':t['alias'],'report':result}
    except (OSError,ValueError,TypeError,subprocess.SubprocessError):
        return {'target':t['alias'],'report':None,'error':'SSH or publisher result unavailable; inspect before retrying'}
def main(action):
    spec=importlib.util.spec_from_file_location('cd47prepare',ROOT/'tools/lifecycle/prepare.py')
    p=importlib.util.module_from_spec(spec);sys.modules['cd47prepare']=p;spec.loader.exec_module(p)
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--fleet-policy',type=Path,required=True);ap.add_argument('--target')
    ap.add_argument('--confirm-publish',action='store_true')
    a=ap.parse_args()
    try:
        if a.confirm_publish!=(action in ('install','refresh')):raise ValueError()
        targets=[t for t in p.safe_policy_file(a.fleet_policy) if a.target is None or t['alias']==a.target]
        if not targets:raise ValueError()
    except (OSError,ValueError,KeyError,TypeError):
        print('STOP: invalid policy, target or explicit publication confirmation; no SSH',file=sys.stderr);return 2
    results=[]
    for t in targets:
        print(f'{action} subscription traffic {t["alias"]}...',file=sys.stderr,flush=True)
        results.append(dispatch(t,action))
    complete=all(x['report'] and x['report']['complete'] for x in results)
    print(json.dumps({'schema':SCHEMA,'complete':complete,'action':action,'targets':results},indent=2,sort_keys=True))
    return 0 if complete else 1
if __name__=='__main__':
    if len(sys.argv)<2 or sys.argv[1] not in ('install','status','refresh'):sys.exit(2)
    action=sys.argv.pop(1);sys.exit(main(action))
