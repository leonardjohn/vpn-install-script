#!/usr/bin/env python3
"""Oracle-only accounting pilot: recovery backup + owned counter table/ledger.

Never publish a header, install traffic timers, arm quota enforcement,
reload or restart production services, or modify other firewall tables.
Run only with explicit operator approval, exact source and previous harness.
If interrupted after init, retain all evidence and inspect; never blindly
repeat initialization or delete a partially created table.
"""
import argparse
import hashlib
import importlib
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tempfile
import time
import zipfile

ARCHIVE_SHA='4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b'
PREFLIGHT_SHA='4802ea11a951856aeadd1ec594bbe4310bfe87c0e99f0f3a58b53f1ce0388659'
DATA=Path('/var/lib/vpn-deploy-traffic')
TABLE=('inet','vpn_toolkit_usage')
FAMILIES={'ip','ip6','inet','arp','bridge','netdev'}
class Check(RuntimeError):pass
def require(ok,message):
    if not ok:raise Check(message)
def sha(data):return hashlib.sha256(data).hexdigest()
def read_pinned(path,expected,limit=32*1024*1024):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno());require(stat.S_ISREG(st.st_mode) and 0<st.st_size<limit,'unsafe input file')
        raw=f.read(limit)
    require(sha(raw)==expected,'pinned input digest mismatch')
    return raw
def load_module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
def write(path,raw):
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
def write_json(path,value):write(path,(json.dumps(value,indent=2,sort_keys=True)+'\n').encode())
def run(*args,data=None,timeout=30):
    return subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=timeout).stdout
def extract(archive,preflight,dest):
    # Invoke the exact previous independently pinned validator, which checks
    # every archive manifest entry before allowing deployment module imports.
    raw=read_pinned(preflight,PREFLIGHT_SHA,1024*1024)
    write(dest/'preflight.py',raw)
    p=load_module('pilot_preflight',dest/'preflight.py')
    require(p.ZIP_SHA==ARCHIVE_SHA,'preflight archive identity mismatch')
    p.extract(archive,dest)
    # Additional exact recovery modules; no general ZIP extraction.
    source=read_pinned(archive,ARCHIVE_SHA)
    paths=('tools/backup/recovery.py','tools/validation/snapshot.py')
    with zipfile.ZipFile(io.BytesIO(source)) as z:
        root={Path(x).parts[0] for x in z.namelist()}
        require(len(root)==1,'unexpected archive root')
        prefix=root.pop()+'/'
        for rel in paths:
            target=dest/rel;target.parent.mkdir(parents=True,exist_ok=True)
            write(target,z.read(prefix+rel))
    sys.path.insert(0,str(dest))
    usage,meter,health=[importlib.import_module(n) for n in ('usage','port_meter','health')]
    backup=load_module('pilot_recovery',dest/'tools/backup/recovery.py')
    return p,usage,meter,health,backup

def parse_tables(raw):
    result=[]
    for obj in json.loads(raw)['nftables']:
        if 'table' not in obj:
            require(set(obj)=={'metainfo'},'unexpected nft table listing object')
            continue
        t=obj['table'];f=t['family'];n=t['name']
        require(f in FAMILIES and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}',n),
                'nonstandard firewall table name requires review')
        require((f,n) not in result,'duplicate firewall table')
        result.append((f,n))
    return result

def other_tables():
    tables=parse_tables(run('nft','-j','list','tables'))
    return {f+'/'+n:sha(run('nft','-s','list','table',f,n)) for f,n in sorted(tables) if (f,n)!=TABLE}
def protected(p,backup):
    snap=p.snapshot()
    # Full ruleset is allowed to gain ONLY the owned meter table, so compare
    # exact hashes of all existing non-meter tables instead.
    del snap['firewall']
    return dict(host=snap,firewall=other_tables(),runtime=backup.protected_snapshot(),
                renewal=p.show('vpn-cert-renew.service','ActiveState','ExecMainStartTimestamp','ExecMainExitTimestamp','Result'))
def compare(before,after):
    require(set(before)==set(after),'baseline schema changed')
    changed=[k for k in before if before[k]!=after[k]]
    require(not changed,'protected production baseline changed: '+', '.join(changed))
def quota_bytes(value):
    require(type(value)==int and 0<value<=2**63-1,'invalid quota bytes')
    return value
def renewal_window(p,min_seconds):
    require(p.show('vpn-cert-renew.service','ActiveState')['ActiveState']=='inactive','certificate renewal not idle')
    next_time=p.show('vpn-cert-renew.timer','NextElapseUSecRealtime')['NextElapseUSecRealtime']
    require(next_time and next_time!='n/a','cannot establish next renewal window')
    epoch=int(run('date','-d',next_time,'+%s').strip())
    require(epoch-int(time.time())>=min_seconds,'too close to next scheduled certificate check; wait and review')
def no_enforcement(p):
    require(not os.path.lexists('/opt/vpn-toolkit-traffic'),'unexpected installed traffic program')
    for unit in p.ADDED_UNITS:
        require(p.load_state(unit)=='not-found' and not os.path.lexists('/etc/systemd/system/'+unit)
                and not os.path.lexists('/etc/systemd/system/'+unit+'.d'),'unexpected traffic unit')
    for unit in ('xray.service','sing-box.service'):
        require(not os.path.lexists('/etc/systemd/system/'+unit+'.d/90-vpn-toolkit-traffic-quota.conf'),
                'unexpected engine quota gate')
    for name in ('quota-policy.json','quota-journal.json','quota.blocked','meter.retired','nginx-original.conf'):
        require(not os.path.lexists(DATA/name),'unexpected traffic policy/header/retirement state')

def owned_meter(usage,meter,interface):
    usage.safe_dir(DATA)
    raw=usage.regular(DATA/'port-meter.json',True)[0]
    record=json.loads(raw)
    require(set(record)=={'schema','plan','signature','generation'} and record['schema']==1
            and re.fullmatch('[a-f0-9]{64}',record['signature'])
            and re.fullmatch('[0-9a-f-]{36}',record['generation']),'invalid owned meter record')
    cfg=usage.regular(usage.STATE/'server.env',True)[0].decode()
    require(record['plan']==sha(meter.plan_text(cfg,interface).encode()),'meter plan identity mismatch')
    require(meter.exists() and meter.signature()==record['signature'],'owned native table missing/shape changed')
    return record
def ledger_shape(s,interface,amount):
    require(s['interface']==interface and s['source']=='vpn-ports' and s['period']=='monthly'
            and s['quota']==amount and s['expiry']==0 and s['discontinuities']==0,
            'unexpected pilot ledger configuration or counter discontinuity')
def exact_delta(start,end):
    require(all(start[k]==end[k] for k in ('started','month','boot','ifindex','source','interface','period','quota','expiry')),
            'sample identity or month changed')
    require(end['last_sample']>=start['last_sample'] and end['discontinuities']==start['discontinuities'],
            'sample chronology/discontinuity changed')
    for count,raw in [('upload','rx'),('download','tx')]:
        require(end[raw]>=start[raw] and end[count]-start[count]==end[raw]-start[raw],
                'ledger delta not equal to native counter delta')
def cli(usage,*args):
    # Enforce scope at the adapter boundary, not merely at the call sites.
    valid_init=(len(args)==10 and args[:4]==('init','--source','vpn-ports','--interface')
                and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}',args[4]) and args[4]!='lo'
                and args[5]=='--quota-bytes' and re.fullmatch(r'[1-9][0-9]{0,18}',args[6])
                and args[7:]==('--period','monthly','--apply'))
    require(args==('sample',) or valid_init,'pilot usage action not allowed')
    if valid_init:quota_bytes(int(args[6]))
    old=sys.argv[:]
    try:
        sys.argv=['usage.py',*args]
        require(usage.main()==0,'released usage command did not succeed: '+args[0])
    finally:sys.argv=old

def pilot(p,usage,meter,health,backup,interface,amount):
    usage.platform_gate()
    # This gate is intentionally limited to the Oracle pilot; Debian remains
    # untouched until separately reviewed and approved.
    require(platform.machine()=='aarch64','Oracle ARM64 pilot only')
    quota_bytes(amount)
    p.preflight(interface,usage,meter,health)
    renewal_window(p,900)
    require(usage.next_month(int(time.time()))-int(time.time())>900,'too close to UTC month reset')
    initial=protected(p,backup)
    p.occupied()
    no_enforcement(p)
    # The recovery helper demands a private directory. Create one under /root
    # without changing the existing /root directory permissions.
    parent=Path(tempfile.mkdtemp(prefix='vpn-cd455b-',dir='/root'))
    backup.private_dir(parent)
    print('Private Oracle pilot evidence/recovery parent:',parent,flush=True)
    write_json(parent/'before.json',initial)
    backup.create(parent)
    directories=[x for x in parent.iterdir() if x.is_dir() and x.name.startswith('vpn-recovery-')]
    require(len(directories)==1,'unexpected recovery archive inventory')
    backup.verify(directories[0])
    compare(initial,protected(p,backup))
    print('PASS: fresh recovery archive verified; pre-pilot protected state unchanged',flush=True)
    # No certificate rotation may overlap the initial meter transaction.
    renewal_window(p,120)
    require(usage.next_month(int(time.time()))-int(time.time())>120,'too close to UTC month rollover')
    try:
        with usage.certificate_guard():
            p.occupied();no_enforcement(p)
            compare(initial,protected(p,backup))
            print('========== INITIALIZE ACCOUNTING ONLY ==========',flush=True)
            cli(usage,'init','--source','vpn-ports','--interface',interface,'--quota-bytes',str(amount),'--period','monthly','--apply')
            start=usage.read_state();ledger_shape(start,interface,amount)
            require(start['upload']==start['download']==0,'initial ledger was not zero')
            record=owned_meter(usage,meter,interface)
            require(start['boot']==record['generation'],'ledger generation mismatch')
            write_json(parent/'initial-ledger.json',start)
            print('PASS: owned native counter table, zero-usage baseline and explicit monthly allowance',flush=True)
            time.sleep(3)
            require(owned_meter(usage,meter,interface)==record,'meter changed before sample')
            cli(usage,'sample')
            end=usage.read_state();ledger_shape(end,interface,amount);exact_delta(start,end)
            require(owned_meter(usage,meter,interface)==record,'meter identity changed during sample')
            rx,tx=meter.parse_counters(meter.nft('-j','list','table',*TABLE))
            require(rx>=end['rx'] and tx>=end['tx'],'native counters below recorded sample')
            write_json(parent/'sampled-ledger.json',end)
            print('PASS: actual native sampled deltas match persisted ledger (zero deltas allowed while idle)',flush=True)
            print('Prepared metadata (NOT published): '+usage.header(end),flush=True)
            print('Next UTC reset: '+time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(usage.next_month(end['last_sample']))),flush=True)
            no_enforcement(p)
            require(set(x.name for x in DATA.iterdir())=={'lock','usage.json','port-meter.json'},'unexpected meter state files')
            require(run('getenforce').strip()==b'Enforcing','SELinux not enforcing')
            for path in (DATA,DATA/'lock',DATA/'usage.json',DATA/'port-meter.json'):
                run('matchpathcon','-V',str(path))
            print('PASS: Oracle SELinux contexts and root-only ledger state',flush=True)
            final=protected(p,backup)
            compare(initial,final)
            write_json(parent/'after.json',final)
            print('PASS: existing firewall tables, services/PIDs, protected runtime files and certificate unchanged',flush=True)
            print('PASS: subscription configuration unchanged; no traffic timers, quota policy or engine gates',flush=True)
    except BaseException:
        print('REVIEW: accounting initialization may have partially completed. Retain recovery/evidence; do NOT rerun init or delete tables blindly.',file=sys.stderr,flush=True)
        raise
    print('CD4.5.5B ORACLE ACCOUNTING-ONLY PILOT: PASS',flush=True)
    print('Recovery archive remains private on the VPS; no archive uploaded to the client.',flush=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive',type=Path,required=True);parser.add_argument('--preflight',type=Path,required=True)
    parser.add_argument('--interface',required=True);parser.add_argument('--quota-bytes',type=int,required=True)
    parser.add_argument('--apply-accounting-only',action='store_true')
    args=parser.parse_args()
    os.umask(0o077);os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin',LC_ALL='C',TZ='UTC')
    try:
        require(args.apply_accounting_only and os.geteuid()==0 and sys.platform=='linux','Linux root and explicit accounting-only approval required')
        with tempfile.TemporaryDirectory(prefix='cd455b-pilot-',dir='/var/tmp') as tmp:
            p,u,m,h,b=extract(args.archive,args.preflight,Path(tmp))
            pilot(p,u,m,h,b,args.interface,args.quota_bytes)
        return 0
    except Check as e:
        print('STOP: '+str(e),file=sys.stderr,flush=True)
    except (OSError,ValueError,KeyError,RuntimeError,subprocess.SubprocessError,zipfile.BadZipFile) as e:
        # Never print underlying config data, paths with credentials or private subprocess output.
        print('STOP: pilot incomplete ('+type(e).__name__+'); inspect privately before any retry.',file=sys.stderr,flush=True)
    return 1
if __name__=='__main__':sys.exit(main())
