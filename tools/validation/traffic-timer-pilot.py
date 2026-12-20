#!/usr/bin/env python3
"""Install exact released display-only traffic timers after Oracle header acceptance."""
import argparse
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
import importlib.util

HEADER_SHA='9e62449b7894d329aa4d0129e3e86b762e8ded98c56babfac076ac48d944533a'
LIVE_SHA='d5f5fd6ae8303e3c40247e5d7e5d1fa36dd0414192e9b93a8e5977010321fcd3'
UNITS=('vpn-traffic-meter.service','vpn-traffic-sample.service','vpn-traffic-sample.timer',
       'vpn-traffic-publish.service','vpn-traffic-publish.timer')
MODULES=('usage.py','port_meter.py','quota.py')
FILES=MODULES+UNITS+('enable-timers.sh','disable-timers.sh')
TARGET=Path('/opt/vpn-toolkit-traffic')
UNIT_ROOT=Path('/etc/systemd/system')
class Check(ValueError):pass
def require(ok,message):
    if not ok:raise Check(message)

def load_header(path):
    import hashlib
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and 0<st.st_size<1024*1024,'unsafe header harness')
        raw=f.read(1024*1024)
    require(hashlib.sha256(raw).hexdigest()==HEADER_SHA,'header harness checksum mismatch')
    spec=importlib.util.spec_from_file_location('timer_header',path)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod

def extract_units(pilot,archive,dest):
    raw=pilot.read_pinned(archive,pilot.ARCHIVE_SHA)
    dest.mkdir(mode=0o700)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        roots={Path(n).parts[0] for n in z.namelist()}
        require(len(roots)==1,'invalid ZIP root')
        for name in FILES:
            pilot.write(dest/name,z.read(next(iter(roots))+'/tools/traffic/'+name))
    return dest

def header_value(usage,raw,original,token,ledger,minimum):
    """Only canonical per-alias usage headers; no unrelated Nginx changes."""
    values=re.findall(rb' add_header Subscription-Userinfo "(upload=[0-9]+; download=[0-9]+; total=[0-9]+)";',raw)
    require(len(values)==3 and len(set(values))==1,'three equal numeric usage headers required')
    value=values[0].decode('ascii')
    up,down,total=map(int,re.findall(r'[0-9]+',value))
    require(total==ledger['quota'] and minimum['upload']<=up<=ledger['upload']
            and minimum['download']<=down<=ledger['download'],'published bytes outside sampled ledger range')
    require(usage.render(original.decode(),token,value).encode()==raw
            and usage.render(raw.decode(),token,None).encode()==original,'unexpected Nginx mutation')
    return value

def enforcement_absent(pilot):
    for name in ('quota-policy.json','quota-journal.json','quota.blocked','meter.retired'):
        require(not os.path.lexists(pilot.DATA/name),'unexpected quota or retirement state')
    for unit in ('xray.service','sing-box.service'):
        require(not os.path.lexists(UNIT_ROOT/(unit+'.d')/'90-vpn-toolkit-traffic-quota.conf'),'unexpected quota gate')

def verify_installed(p,usage,src):
    usage.safe_dir(TARGET)
    require(set(x.name for x in TARGET.iterdir())==set(MODULES),'unexpected installed traffic module')
    for name in MODULES:
        raw,st=usage.regular(TARGET/name,True)
        require(raw==(src/name).read_bytes() and st.st_gid==0 and stat.S_IMODE(st.st_mode)==0o700,'installed module mismatch: '+name)
        p.run('matchpathcon','-V',str(TARGET/name))
    for name in UNITS:
        raw,st=usage.regular(UNIT_ROOT/name)
        require(raw==(src/name).read_bytes() and st.st_gid==0 and stat.S_IMODE(st.st_mode)==0o644,'unit bytes or permissions differ: '+name)
        props=p.show(name,'LoadState','FragmentPath','DropInPaths','ActiveState','UnitFileState')
        require(props['LoadState']=='loaded' and props['FragmentPath']==str(UNIT_ROOT/name) and not props['DropInPaths'],'foreign unit/drop-in: '+name)
        if name.endswith('.timer'):
            require(props['ActiveState']=='active' and props['UnitFileState']=='enabled','timer not active and enabled: '+name)
            next_time=p.show(name,'NextElapseUSecRealtime')['NextElapseUSecRealtime']
            require(next_time and next_time!='n/a','missing next timer trigger')
            print(name+': '+next_time,flush=True)
        elif name=='vpn-traffic-meter.service':
            require(props['ActiveState']=='inactive' and props['UnitFileState']=='static','unexpected meter startup unit state')
        p.run('matchpathcon','-V',str(UNIT_ROOT/name))
    p.run('matchpathcon','-V',str(TARGET))

def completed(p,unit,started):
    # Explicit start can coincide with a scheduled invocation. Wait only for
    # the exact oneshot, never stop an executing publication.
    timeout=time.monotonic()+45
    while True:
        props=p.show(unit,'ActiveState','Result','ExecMainStatus','ExecMainStartTimestamp','ExecMainExitTimestamp')
        if props['ActiveState'] not in ('activating','deactivating'):break
        require(time.monotonic()<timeout,'traffic oneshot still executing; review')
        time.sleep(1)
    require(props['ActiveState']=='inactive' and props['Result']=='success' and props['ExecMainStatus']=='0','traffic oneshot failed: '+unit)
    for key in ('ExecMainStartTimestamp','ExecMainExitTimestamp'):
        epoch=int(p.run('date','-d',props[key],'+%s').strip())
        require(epoch>=started,'oneshot did not execute during this acceptance: '+unit)
    print('PASS: actual '+unit+' completed successfully',flush=True)
    return props

def stage(h,live,pilot,p,u,m,b,src,a):
    u.platform_gate()
    require(platform.machine()=='aarch64','Oracle ARM64 only')
    require(p.run('getenforce').strip()==b'Enforcing','SELinux must remain Enforcing')
    pilot.quota_bytes(a.quota_bytes)
    session=live.secure_evidence(a.header_session,r'/root/vpn-cd455c2-[A-Za-z0-9_]+',b)
    accepted=live.read_json(u,session/'after.json')
    original=u.regular(session/'nginx-before.conf',True)[0]
    expected=u.regular(session/'nginx-expected.conf',True)[0]
    require(u.regular(pilot.DATA/'nginx-original.conf',True)[0]==original,'original private header backup changed')
    parent=Path(tempfile.mkdtemp(prefix='vpn-cd456a-',dir='/root'))
    b.private_dir(parent)
    print('Private timer rollout evidence:',parent,flush=True)
    pilot.renewal_window(p,900)
    require(u.next_month(int(time.time()))-int(time.time())>900,'too close to UTC reset')
    with u.locked(),u.certificate_guard():
        h.check_meter_files(pilot,p,True)
        enforcement_absent(pilot)
        initial=h.capture(pilot,p,b)
        live.check_pilot_baseline(pilot,accepted['protected'],initial)
        cfg=p.parse_env(u.regular(u.STATE/'server.env',True)[0]);p.validate_ports(cfg)
        require(cfg['SUBSCRIPTION_HOST']==a.subscription_host and cfg['SERVER_ADDRESS']==a.server and cfg['SUBSCRIPTION_PORT']=='8448','endpoint mismatch')
        idx=p.check_routes(a.interface,json.loads(p.run('ip','-j','-4','route','show','default')),json.loads(p.run('ip','-j','link','show')))
        p.listeners(p.run('ss','-H','-lntup'),cfg)
        state=u.read_state();pilot.ledger_shape(state,a.interface,a.quota_bytes)
        require(state==accepted['ledger'] and state['month']==u.month(int(time.time())) and state['ifindex']==idx,'accepted ledger changed; do not reset or resample before install')
        record=pilot.owned_meter(u,m,a.interface)
        require(record==accepted['record'] and state['boot']==record['generation'],'meter identity changed')
        before=u.regular(u.NGINX)[0]
        token=json.loads(u.regular(u.STATE/'secrets/credentials.json',True)[0])['subscription_token']
        require(before==expected and header_value(u,before,original,token,state,state)==accepted['header']==u.header(state),'accepted header mismatch')
        meta=h.dac_xattrs(u.NGINX)
        dump=p.run('nginx','-T')
        require(dump.count(before)==1,'expected header config not loaded exactly once')
        # Check full effective includes for unrelated metadata directives.
        p.check_headers(dump.replace(before,original,1),original)
        hashes={n:initial['host']['protected']['/etc/vpn-deploy/subscriptions/'+n] for n in h.PROFILES}
        with tempfile.TemporaryDirectory(prefix='http-',dir=parent) as d:
            h.verify_https(a.subscription_host,'127.0.0.1',token,hashes,accepted['header'],Path(d))
        pilot.write_json(parent/'before.json',dict(protected=initial,ledger=state,record=record,metadata=meta))
        pilot.write(parent/'nginx-before.conf',before)
        p.run('openssl','x509','-in','/etc/ssl/vpn/shared/fullchain.pem','-noout','-checkend','86400')
    # Do not retain usage/certificate locks across service activation: the
    # released oneshots acquire these locks themselves.
    print('========== INSTALL EXACT CD4.5 DISPLAY TIMERS ==========',flush=True)
    start=int(time.time())
    # A scheduled job may fire immediately (Persistent=true). Capture output
    # privately; never leak Nginx configuration or subscription credentials.
    r=subprocess.run(['bash',str(src/'enable-timers.sh'),'--apply'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=150)
    pilot.write(parent/'installer.log',r.stdout)
    require(r.returncode==0,'released timer installer did not finish successfully; inspect private installer log')
    enforcement_absent(pilot)
    verify_installed(p,u,src)
    print('PASS: exact units, modules, contexts; quota remains disabled',flush=True)
    # Exercise the exact installed systemd oneshots; they are the only manual
    # service starts authorized here. A timer-triggered run is a later gate.
    for unit in ('vpn-traffic-sample.service','vpn-traffic-publish.service'):
        enforcement_absent(pilot)
        p.run('systemctl','start',unit)
        completed(p,unit,start)
    with u.locked(),u.certificate_guard():
        enforcement_absent(pilot)
        verify_installed(p,u,src)
        after=u.read_state();pilot.ledger_shape(after,a.interface,a.quota_bytes)
        pilot.exact_delta(state,after)
        require(after['last_sample']>=start and pilot.owned_meter(u,m,a.interface)==record,'fresh ledger or meter identity not verified')
        current=u.regular(u.NGINX)[0]
        value=header_value(u,current,original,token,after,state)
        require(h.dac_xattrs(u.NGINX)==meta,'Nginx metadata changed')
        require(u.regular(pilot.DATA/'nginx-original.conf',True)[0]==original,'original private Nginx backup changed')
        h.verify_dump(dump,p.run('nginx','-T'),before,current)
        time.sleep(2)
        with tempfile.TemporaryDirectory(prefix='http-',dir=parent) as d:
            h.verify_https(a.subscription_host,'127.0.0.1',token,hashes,value,Path(d))
        p.listeners(p.run('ss','-H','-lntup'),cfg)
        final=h.capture(pilot,p,b)
        pilot.compare(h.expected_snapshot(initial,before,current),final)
        require(set(x.name for x in pilot.DATA.iterdir())=={'lock','usage.json','port-meter.json','nginx-original.conf'},'unexpected state path')
        for name in ('lock','usage.json','port-meter.json','nginx-original.conf'):
            p.run('matchpathcon','-V',str(pilot.DATA/name))
        require(p.run('getenforce').strip()==b'Enforcing','SELinux changed')
        pilot.write_json(parent/'after.json',dict(protected=final,ledger=after,record=record,header=value,installed_at=start))
    print('PASS: exact counter delta, Nginx-only metadata change, all production PIDs and protected files unchanged',flush=True)
    print('Published metadata: '+value,flush=True)
    print('PASS: no quota policy or engine gate; no engine restart or firewall change',flush=True)
    print('Scheduled timer execution remains a separate follow-up (not proved by explicit starts).',flush=True)
    print('CD4.5.6A ORACLE AUTOMATIC DISPLAY SETUP: PASS',flush=True)

def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('archive','preflight','pilot','live','header','header-session'):
        parser.add_argument('--'+key,type=Path,required=True)
    parser.add_argument('--interface',required=True);parser.add_argument('--quota-bytes',type=int,required=True)
    parser.add_argument('--subscription-host',required=True);parser.add_argument('--server',required=True)
    parser.add_argument('--apply',action='store_true',required=True)
    a=parser.parse_args()
    try:
        require(os.geteuid()==0 and sys.platform=='linux','Linux root required')
        os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin',LC_ALL='C',TZ='UTC')
        h=load_header(a.header);live=h.load_pinned(a.live,LIVE_SHA);pilot=live.load_pilot(a.pilot)
        with tempfile.TemporaryDirectory(prefix='cd456a-src-',dir='/var/tmp') as d:
            dest=Path(d);p,u,m,health,b=pilot.extract(a.archive,a.preflight,dest)
            src=extract_units(pilot,a.archive,dest/'released-traffic')
            stage(h,live,pilot,p,u,m,b,src,a)
        return 0
    except Check as e:print('STOP: '+str(e),file=sys.stderr,flush=True)
    except Exception as e:print('STOP: timer rollout incomplete ('+type(e).__name__+'); inspect privately.',file=sys.stderr,flush=True)
    print('REVIEW REQUIRED: timers may already be enabled; do not rerun installation blindly.',file=sys.stderr)
    return 1
if __name__=='__main__':sys.exit(main())
