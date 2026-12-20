#!/usr/bin/env python3
"""Debian 12 AMD64 accounting-only pilot, based on the exact CD4.5.5B adapter."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import stat
import sys
import tempfile
import time

PILOT_SHA='33d933821d3858823ca8a52135e7f4c178177961ce143d66eeda79300a97449d'
class Check(ValueError):pass
def require(ok,message):
    if not ok:raise Check(message)

def load_pilot(path,expected=PILOT_SHA):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid()
                and not st.st_mode&0o077 and 0<st.st_size<1024*1024,'unsafe previous pilot harness')
        require(hashlib.sha256(f.read(1024*1024)).hexdigest()==expected,'previous pilot digest mismatch')
    spec=importlib.util.spec_from_file_location('debian_meter_adapter',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

def gate(u,amount):
    u.platform_gate()
    # The released platform gate accepts only Oracle ARM64 or Debian 12 AMD64.
    # Explicitly narrow this adapter to Debian, not the already-accepted Oracle.
    require(platform.machine()=='x86_64','Debian 12 AMD64 pilot only')
    require(type(amount)==int and 0<amount<=2**63-1,'invalid display quota')

def check_private(p,u):
    u.safe_dir(p.DATA)
    require(set(x.name for x in p.DATA.iterdir())=={'lock','usage.json','port-meter.json'},'unexpected ledger inventory')
    for name in ('lock','usage.json','port-meter.json'):
        raw,st=u.regular(p.DATA/name,True)
        require(st.st_gid==0 and stat.S_IMODE(st.st_mode)==0o600,'unexpected root-only mode: '+name)
    print('PASS: root-only ledger directory and files',flush=True)

def rollout(p,pre,u,m,health,b,interface,amount):
    gate(u,amount)
    # Re-run native prerequisites today; do not rely on yesterday's preflight.
    pre.preflight(interface,u,m,health)
    p.renewal_window(pre,900)
    require(u.next_month(int(time.time()))-int(time.time())>900,'too close to UTC month reset')
    initial=p.protected(pre,b)
    pre.occupied();p.no_enforcement(pre)
    parent=Path(tempfile.mkdtemp(prefix='vpn-cd457a-',dir='/root'))
    b.private_dir(parent)
    print('Private Debian pilot evidence/recovery parent:',parent,flush=True)
    p.write_json(parent/'before.json',initial)
    b.create(parent)
    dirs=[x for x in parent.iterdir() if x.is_dir() and x.name.startswith('vpn-recovery-')]
    require(len(dirs)==1,'unexpected recovery archive inventory')
    b.verify(dirs[0])
    p.compare(initial,p.protected(pre,b))
    print('PASS: fresh private recovery archive verified; prior production state unchanged',flush=True)
    p.renewal_window(pre,120)
    require(u.next_month(int(time.time()))-int(time.time())>120,'too close to UTC rollover')
    try:
        with u.certificate_guard():
            pre.occupied();p.no_enforcement(pre);p.compare(initial,p.protected(pre,b))
            print('========== INITIALIZE DEBIAN ACCOUNTING ONLY ==========',flush=True)
            p.cli(u,'init','--source','vpn-ports','--interface',interface,'--quota-bytes',str(amount),'--period','monthly','--apply')
            start=u.read_state();p.ledger_shape(start,interface,amount)
            require(start['upload']==start['download']==0,'initial usage ledger was not zero')
            record=p.owned_meter(u,m,interface)
            require(start['boot']==record['generation'],'ledger generation mismatch')
            p.write_json(parent/'initial-ledger.json',start)
            print('PASS: owned native nftables counter table, zero-usage baseline, monthly display allowance',flush=True)
            time.sleep(3)
            require(p.owned_meter(u,m,interface)==record,'meter changed before sample')
            p.cli(u,'sample')
            end=u.read_state();p.ledger_shape(end,interface,amount);p.exact_delta(start,end)
            require(p.owned_meter(u,m,interface)==record,'meter identity changed during sample')
            rx,tx=m.parse_counters(m.nft('-j','list','table',*p.TABLE))
            require(rx>=end['rx'] and tx>=end['tx'],'native counters below recorded sample')
            p.write_json(parent/'sampled-ledger.json',end)
            print('PASS: exact native counter deltas and persistence (idle zero deltas allowed)',flush=True)
            print('Prepared metadata (NOT published): '+u.header(end),flush=True)
            print('Next UTC reset: '+time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(u.next_month(end['last_sample']))),flush=True)
            p.no_enforcement(pre);check_private(p,u)
            final=p.protected(pre,b);p.compare(initial,final)
            p.write_json(parent/'after.json',final)
            print('PASS: existing firewall tables, service PIDs, protected runtime, certificate and manual DNS unchanged',flush=True)
            print('PASS: subscription configuration unchanged; no timer, quota policy or engine gate',flush=True)
    except BaseException:
        print('REVIEW: initialization may be partial. Retain all evidence; do NOT rerun init or delete a table blindly.',file=sys.stderr,flush=True)
        raise
    print('CD4.5.7A DEBIAN ACCOUNTING-ONLY PILOT: PASS',flush=True)
    print('Recovery archive remains private on the VPS; no archive downloaded.',flush=True)

def main():
    a=argparse.ArgumentParser(description=__doc__)
    for name in ('archive','preflight','pilot'):
        a.add_argument('--'+name,type=Path,required=True)
    a.add_argument('--interface',required=True);a.add_argument('--quota-bytes',type=int,required=True)
    a.add_argument('--apply-accounting-only',action='store_true',required=True)
    args=a.parse_args()
    os.umask(0o077);os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin',LC_ALL='C',TZ='UTC')
    try:
        require(os.geteuid()==0 and sys.platform=='linux','Linux root required')
        p=load_pilot(args.pilot)
        with tempfile.TemporaryDirectory(prefix='cd457a-src-',dir='/var/tmp') as d:
            pre,u,m,health,b=p.extract(args.archive,args.preflight,Path(d))
            rollout(p,pre,u,m,health,b,args.interface,args.quota_bytes)
        return 0
    except Check as e:print('STOP: '+str(e),file=sys.stderr,flush=True)
    except Exception as e:print('REVIEW: Debian pilot incomplete ('+type(e).__name__+'); inspect privately.',file=sys.stderr,flush=True)
    return 1
if __name__=='__main__':sys.exit(main())
