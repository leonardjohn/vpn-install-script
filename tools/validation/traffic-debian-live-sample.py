#!/usr/bin/env python3
"""Debian 12 pilot live accounting acceptance; sample an existing owned table only.

No nft transactions, header publication, timer, quota, or service actions.
The released ledger advance/store functions are used with a strictly
read-only native counter acquisition, so a vanished table is never recreated.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import stat
import sys
import tempfile
import time

PILOT_SHA='33d933821d3858823ca8a52135e7f4c178177961ce143d66eeda79300a97449d'

def load_pilot(path):
    import hashlib, stat
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode&0o077 or not 0<st.st_size<1024*1024:
            raise ValueError('unsafe pilot input')
        raw=f.read(1024*1024)
    if hashlib.sha256(raw).hexdigest()!=PILOT_SHA:
        raise ValueError('pilot digest mismatch')
    spec=importlib.util.spec_from_file_location('meter_pilot',path)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

class Check(ValueError):pass

def require(ok,message):
    if not ok:raise Check(message)

def secure_evidence(path,pattern,backup):
    require(re.fullmatch(pattern,str(path)) is not None,'invalid private evidence path')
    backup.private_dir(path)
    return path

def read_json(usage,path):
    return json.loads(usage.regular(path,True)[0])

def check_pilot_baseline(pilot,original,current):
    # Scheduled successful renewal *checks* may have run since the pilot.
    # The actual certificate generation, files, services and firewall may not
    # silently change; a legitimate rotation still needs a fresh review.
    pilot.compare({k:v for k,v in original.items() if k!='renewal'},
                  {k:v for k,v in current.items() if k!='renewal'})

def existing_sample(pilot,usage,meter,interface,quota,expected):
    with usage.locked():
        old=usage.read_state()
        require(old==expected,'ledger changed before sample; review')
        pilot.ledger_shape(old,interface,quota)
        record=pilot.owned_meter(usage,meter,interface)
        idx=int((Path('/sys/class/net')/interface/'ifindex').read_text())
        require(old['boot']==record['generation'] and old['ifindex']==idx,'owned generation or interface changed')
        rx,tx=meter.parse_counters(meter.nft('-j','list','table',*pilot.TABLE))
        require(rx>=old['rx'] and tx>=old['tx'],'native counters decreased; review without reinitializing')
        require(pilot.owned_meter(usage,meter,interface)==record
                and int((Path('/sys/class/net')/interface/'ifindex').read_text())==idx,
                'native meter changed during read')
        now=int(time.time())
        require(usage.month(now)==old['month'],'UTC month changed; separate rollover review')
        new=usage.advance(old,(record['generation'],idx,rx,tx),now)
        pilot.exact_delta(old,new)
        usage.store(new)
        require(usage.read_state()==new,'ledger persistence failed')
        return old,new,record

def positive_delta(pilot,start,end):
    pilot.exact_delta(start,end)
    up=end['upload']-start['upload'];down=end['download']-start['download']
    require(up>0 and down>0,'both client-facing counter directions must advance')
    return up,down

def check_private(pilot,usage):
    usage.safe_dir(pilot.DATA)
    require(set(x.name for x in pilot.DATA.iterdir())=={'lock','usage.json','port-meter.json'},
            'unexpected private ledger inventory')
    for name in ('lock','usage.json','port-meter.json'):
        _,st=usage.regular(pilot.DATA/name,True)
        require(st.st_uid==st.st_gid==0 and stat.S_IMODE(st.st_mode)==0o600,
                'unexpected root-only ledger metadata')
    require(stat.S_IMODE(pilot.DATA.stat().st_mode)==0o700,'unexpected private ledger directory mode')

def run_stage(pilot,p,usage,meter,backup,a):
    usage.platform_gate()
    require(platform.machine()=='x86_64' and a.interface!='lo','Debian 12 AMD64-only live pilot')
    pilot.quota_bytes(a.quota_bytes)
    previous=secure_evidence(a.pilot_dir,r'/root/vpn-cd457a-[A-Za-z0-9_]+',backup)
    old_pilot=read_json(usage,previous/'sampled-ledger.json')
    original=read_json(usage,previous/'after.json')
    pilot.ledger_shape(old_pilot,a.interface,a.quota_bytes)
    pilot.renewal_window(p,900 if a.phase=='before' else 120)
    require(usage.next_month(int(time.time()))-int(time.time())>900,'too close to UTC reset')
    with usage.certificate_guard():
        pilot.no_enforcement(p)
        check_private(pilot,usage)
        current=json.loads(json.dumps(pilot.protected(p,backup)))
        check_pilot_baseline(pilot,original,current)
        cfg=p.parse_env(usage.regular(usage.STATE/'server.env',True)[0])
        p.validate_ports(cfg)
        require(cfg['SUBSCRIPTION_HOST']==a.subscription_host and cfg['SERVER_ADDRESS']==a.server
                and cfg['SUBSCRIPTION_PORT']=='8448','client endpoint does not match configured deployment')
        idx=p.check_routes(a.interface,json.loads(p.run('ip','-j','-4','route','show','default')),
                          json.loads(p.run('ip','-j','link','show')))
        p.listeners(p.run('ss','-H','-lntup'),cfg)
        raw=usage.regular(usage.NGINX)[0]
        p.check_headers(p.run('nginx','-T'),raw)
        pre=usage.read_state()
        pilot.exact_delta(old_pilot,pre)
        require(pre['ifindex']==idx,'interface index differs')
        if a.phase=='before':
            require(a.session is None,'before stage must create fresh evidence')
            session=Path(tempfile.mkdtemp(prefix='vpn-cd457b-',dir='/root'))
            backup.private_dir(session)
            print('Private live sample session:',session,flush=True)
        else:
            require(a.session is not None,'after requires before session')
            session=secure_evidence(a.session,r'/root/vpn-cd457b-[A-Za-z0-9_]+',backup)
            require(not os.path.lexists(session/'after.json'),'session after sample already exists')
            start=read_json(usage,session/'before.json')
            pilot.compare(start['protected'],current)
            require(start['pilot']==str(previous) and start['subscription_host']==a.subscription_host
                    and start['server']==a.server,'session parameter mismatch')
            require(start['ledger']==pre,'unexpected ledger change between samples')
            require(start['record']==pilot.owned_meter(usage,meter,a.interface),'meter generation changed')
            require(0<=int(time.time())-start['ledger']['last_sample']<=720,'live window expired; obtain fresh baseline')
        old,new,record=existing_sample(pilot,usage,meter,a.interface,a.quota_bytes,pre)
        require(old==pre,'ledger changed before sample; review')
        pilot.no_enforcement(p)
        check_private(pilot,usage)
        final=json.loads(json.dumps(pilot.protected(p,backup)))
        pilot.compare(current,final)
        result=dict(pilot=str(previous),subscription_host=a.subscription_host,server=a.server,
                    ledger=new,record=record,protected=final)
        pilot.write_json(session/(a.phase+'.json'),result)
        if a.phase=='after':
            require(record==start['record'],'meter generation changed')
            up,down=positive_delta(pilot,start['ledger'],new)
            print(f'PASS: upload delta={up} bytes; download delta={down} bytes; total delta={up+down} bytes')
            print('PASS: exact native counter deltas persisted; same month/generation; no discontinuity')
        else:
            print('PASS: fresh persisted pre-client ledger baseline; original pilot history preserved')
        print('Prepared metadata (NOT published): '+usage.header(new))
        print('PASS: services/PIDs, protected files, certificate, existing firewall tables and header state unchanged')
        print('PASS: no quota policy, gates or traffic timers; private ledger modes verified')
        print('CD4.5.7B '+a.phase.upper()+' SAMPLE: PASS',flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('phase',choices=('before','after'))
    for k in ('archive','preflight','pilot','pilot-dir','session'):
        p.add_argument('--'+k,type=Path,required=k!='session')
    p.add_argument('--interface',required=True);p.add_argument('--quota-bytes',type=int,required=True)
    p.add_argument('--subscription-host',required=True);p.add_argument('--server',required=True)
    a=p.parse_args()
    os.umask(0o077)
    os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin',LC_ALL='C',TZ='UTC')
    try:
        require(os.geteuid()==0 and sys.platform=='linux','Linux root required')
        pilot=load_pilot(a.pilot)
        with tempfile.TemporaryDirectory(prefix='cd457b-source-',dir='/var/tmp') as tmp:
            pf,u,m,h,b=pilot.extract(a.archive,a.preflight,Path(tmp))
            run_stage(pilot,pf,u,m,b,a)
        return 0
    except Check as e:
        print('STOP: '+str(e),file=sys.stderr)
        return 1
    except Exception as e:
        # Only explicitly constructed validation messages; never print raw
        # exception text or subprocess output that could contain secrets.
        print('STOP: live sample incomplete ('+type(e).__name__+'); inspect private evidence. Do not reinitialize meter.',file=sys.stderr)
        return 1
if __name__=='__main__':sys.exit(main())
