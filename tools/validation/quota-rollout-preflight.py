#!/usr/bin/env python3
"""CD4.5.8A2 read-only live quota readiness. No service or ledger operations."""
import argparse
import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import zipfile

ARCHIVE_SHA='4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b'
PILOT_SHA='33d933821d3858823ca8a52135e7f4c178177961ce143d66eeda79300a97449d'
ENGINES=('xray.service','sing-box.service')
UNITS=('vpn-traffic-meter.service','vpn-traffic-sample.service','vpn-traffic-sample.timer','vpn-traffic-publish.service','vpn-traffic-publish.timer')
MODULES=('usage.py','port_meter.py','quota.py')
ROOT=Path('/etc/systemd/system')
TARGET=Path('/opt/vpn-toolkit-traffic')
DATA=Path('/var/lib/vpn-deploy-traffic')
NAMES={'lock','usage.json','port-meter.json','nginx-original.conf'}
GATE='90-vpn-toolkit-traffic-quota.conf'
UNIT_RISK=('RequiredBy','RequisiteOf','BoundBy','ConsistsOf','PropagatesStopTo','OnFailure','OnSuccess')
STOP_HOOKS=('ExecStop','ExecStopPost')
RISK=UNIT_RISK+STOP_HOOKS
BUS='org.freedesktop.systemd1'
BUS_PATHS={'xray.service':'/org/freedesktop/systemd1/unit/xray_2eservice',
           'sing-box.service':'/org/freedesktop/systemd1/unit/sing_2dbox_2eservice'}
class Check(RuntimeError):pass
class Pending(RuntimeError):pass
def require(ok,msg):
    if not ok:raise Check(msg)

def file_meta(u,path,mode):
    raw,st=u.regular(path,mode==0o600 or mode==0o700)
    require(st.st_uid==st.st_gid==0 and stat.S_IMODE(st.st_mode)==mode,'unexpected ownership/mode: '+path.name)
    return raw

def engine_file_meta(u,path):
    # The legacy installer uses umask 077 and writes the two service fragments
    # with shell redirection. New files may legitimately be 0600, not 0644.
    # This exception is ONLY for engine fragments; all other modes stay exact.
    require(path in tuple(ROOT/unit for unit in ENGINES),'unexpected engine fragment path')
    raw,st=u.regular(path)
    mode=stat.S_IMODE(st.st_mode)
    require(stat.S_ISREG(st.st_mode) and st.st_uid==st.st_gid==0 and st.st_nlink==1
            and mode in (0o600,0o644),
            'unexpected engine ownership/mode: '+path.name+
            ' uid='+str(st.st_uid)+' gid='+str(st.st_gid)+' mode='+format(mode,'04o'))
    return raw,(st.st_uid,st.st_gid,mode,st.st_dev,st.st_ino,st.st_mtime_ns,st.st_ctime_ns)

@contextlib.contextmanager
def existing_lock():
    fd=os.open(DATA/'lock',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==st.st_gid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600,'unsafe existing lock')
        try:fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
        except BlockingIOError:raise Pending('traffic sample/publication in progress; retry read-only readiness')
        yield
    finally:os.close(fd)

def unit_properties(p,unit,keys):
    raw=p.run('systemctl','show','--all',unit,*['--property='+k for k in keys])
    rows=[row.split('=',1) for row in raw.decode().splitlines() if '=' in row]
    d=dict(rows)
    require(len(rows)==len(d),'duplicate systemd property: '+unit)
    missing=sorted(set(keys)-set(d))
    require(not missing,'missing systemd properties: '+unit+' ('+', '.join(missing)+')')
    return {k:d[k] for k in keys}

def stop_hook_properties(p,unit):
    # systemctl show omits unset execution-command arrays on both observed
    # systemd 252 hosts. Never treat absent output as an empty command list.
    # Resolve and verify the loaded service object, then read its exact typed
    # arrays directly, without any service-management operation.
    require(unit in BUS_PATHS,'unsupported engine D-Bus object')
    path=BUS_PATHS[unit]
    try:
        obj=p.run('busctl','--system','--no-pager','call',BUS,
                  '/org/freedesktop/systemd1',BUS+'.Manager','GetUnit','s',unit)
        require(obj.strip()==('o "'+path+'"').encode('ascii'),'unexpected loaded engine D-Bus object: '+unit)
        result={}
        for key in STOP_HOOKS:
            raw=p.run('busctl','--system','--no-pager','get-property',BUS,path,BUS+'.Service',key)
            # A typed zero-element array is affirmative evidence. Refuse a
            # configured hook, an empty response, wrong signature, or any
            # future/unrecognized response format. Never print hook contents.
            require(raw.strip()==b'a(sasbttttuii) 0','D-Bus stop hook is nonempty or unverified: '+unit+' '+key)
            result[key]=''
        return result
    except (OSError,subprocess.SubprocessError) as exc:
        raise Check('read-only D-Bus stop-hook query failed: '+unit) from exc

def idle_engine(d,unit):
    require(d['LoadState']=='loaded' and d['ActiveState']=='active' and d['SubState']=='running'
            and d['UnitFileState']=='enabled' and d['NeedDaemonReload']=='no'
            and d['FragmentPath']==str(ROOT/unit) and not d['DropInPaths'],
            'engine not in reviewed active/enabled unit state: '+unit)
    require(d['MainPID'].isdigit() and int(d['MainPID'])>0 and d['NRestarts']=='0','engine PID/restart state requires review: '+unit)
    require(all(not d[k] for k in RISK),'engine stop propagation or stop hooks require review: '+unit)
    require(d['User']==unit.removesuffix('.service'),'unexpected engine service account: '+unit)
    require('path=/usr/local/bin/'+unit.removesuffix('.service')+' ' in d['ExecStart'],'unexpected engine executable: '+unit)

def assess(s,rx,tx,now):
    require(s['discontinuities']==0 and 0<=now-s['last_sample']<=360,'stale or discontinuous sampled ledger')
    require(rx>=s['rx'] and tx>=s['tx'],'native counters decreased since sample')
    projected=s['upload']+s['download']+rx-s['rx']+tx-s['tx']
    # Conservative first-activation gate, not a different configured allowance.
    reserve=max(1024**3,(s['quota']+9)//10)
    require(projected>=0 and s['quota']-projected>=reserve,'insufficient first-activation headroom (minimum 10% and 1 GiB)')
    return projected,reserve

def scheduled(p,kind,now):
    timer='vpn-traffic-'+kind+'.timer';service='vpn-traffic-'+kind+'.service'
    t=unit_properties(p,timer,('LastTriggerUSec','NextElapseUSecRealtime','Triggers'))
    q=unit_properties(p,service,('ActiveState','Result','ExecMainStatus','ExecMainStartTimestamp','ExecMainExitTimestamp','TriggeredBy'))
    require(t['Triggers'].split()==[service] and q['TriggeredBy'].split()==[timer],'unexpected timer relationship')
    if q['ActiveState'] in ('activating','deactivating'):raise Pending('traffic oneshot currently executing')
    require(q['ActiveState']=='inactive' and q['Result']=='success' and q['ExecMainStatus']=='0','traffic oneshot not successful: '+kind)
    def epoch(v):
        require(v not in ('','n/a','0'),'missing timer/service timestamp')
        return int(p.run('date','-d',v,'+%s').strip())
    trigger,start,end,nxt=map(epoch,(t['LastTriggerUSec'],q['ExecMainStartTimestamp'],q['ExecMainExitTimestamp'],t['NextElapseUSecRealtime']))
    period=300 if kind=='sample' else 3600
    require(0<=now-trigger<=period+120 and trigger<=start<=trigger+120 and start<=end<=now
            and now-5<=nxt<=now+period+120,'timer timestamps require review: '+kind)
    if nxt-now<30:raise Pending('next '+kind+' timer imminent; retry after natural execution')
    return trigger,start,end

def verify_units(p,u,z,root,oracle):
    u.safe_dir(TARGET)
    require(stat.S_IMODE(TARGET.lstat().st_mode)==0o700 and TARGET.lstat().st_gid==0,'unexpected traffic program directory metadata')
    require(set(x.name for x in TARGET.iterdir())==set(MODULES),'unexpected installed traffic files')
    def match(path,name,mode):
        require(file_meta(u,path,mode)==z.read(root+'/tools/traffic/'+name),'installed release mismatch: '+name)
        if oracle:p.run('matchpathcon','-V',str(path))
    if oracle:p.run('matchpathcon','-V',str(TARGET))
    for name in MODULES:match(TARGET/name,name,0o700)
    for name in UNITS:
        match(ROOT/name,name,0o644)
        d=unit_properties(p,name,('LoadState','ActiveState','UnitFileState','FragmentPath','DropInPaths','NeedDaemonReload'))
        require(d['LoadState']=='loaded' and d['FragmentPath']==str(ROOT/name) and not d['DropInPaths'] and d['NeedDaemonReload']=='no','unexpected traffic unit or pending daemon reload: '+name)
        if name.endswith('.timer'):
            require(d['UnitFileState']=='enabled' and d['ActiveState']=='active','timer disabled/inactive: '+name)
        elif name=='vpn-traffic-meter.service':
            require(d['UnitFileState']=='static' and d['ActiveState']=='inactive','meter startup unit not in display-only state')
        else:
            if d['ActiveState'] in ('activating','deactivating'):raise Pending('traffic service in progress')
            require(d['UnitFileState']=='static' and d['ActiveState']=='inactive','unexpected traffic oneshot state')
    print('PASS: three exact installed modules, five exact loaded units, no unreviewed drop-ins or pending daemon reload',flush=True)

def engine_snapshot(p,u,oracle):
    keys=('LoadState','ActiveState','SubState','UnitFileState','NeedDaemonReload','FragmentPath','DropInPaths','MainPID','NRestarts','User','ExecStart')+UNIT_RISK
    result={}
    for unit in ENGINES:
        d=unit_properties(p,unit,keys)
        d.update(stop_hook_properties(p,unit))
        idle_engine(d,unit)
        raw,meta=engine_file_meta(u,ROOT/unit)
        parent=ROOT/(unit+'.d')
        if os.path.lexists(parent):
            st=parent.lstat()
            require(stat.S_ISDIR(st.st_mode) and st.st_uid==st.st_gid==0 and not st.st_mode&0o022,'unsafe engine drop-in parent')
            require(not any(parent.iterdir()),'unexpected existing engine drop-in files')
        require(not os.path.lexists(parent/GATE),'quota gate exists')
        if oracle:p.run('matchpathcon','-V',str(ROOT/unit))
        result[unit]=(d,p.sha(raw),meta)
    return result

def header_check(u,s,token):
    raw=u.regular(u.NGINX)[0]
    original=file_meta(u,DATA/'nginx-original.conf',0o600)
    matches=re.findall(rb' add_header Subscription-Userinfo "(upload=[0-9]+; download=[0-9]+; total=[0-9]+)";',raw)
    require(len(matches)==3 and len(set(matches))==1,'missing or conflicting usage headers')
    value=matches[0].decode('ascii')
    up,down,total=map(int,re.findall('[0-9]+',value))
    require(total==s['quota'] and up<=s['upload'] and down<=s['download'],'published usage outside current ledger')
    require(u.render(original.decode(),token,value).encode()==raw and u.render(raw.decode(),token,None).encode()==original,'noncanonical usage header config')
    return original,raw

def preflight(p,u,m,health,b,pilot,a,blob):
    u.platform_gate()
    oracle=platform.machine()=='aarch64'
    require((oracle and a.platform=='oracle') or (platform.machine()=='x86_64' and a.platform=='debian'),'unexpected target architecture')
    if oracle:require(p.run('getenforce').strip()==b'Enforcing','SELinux not Enforcing')
    pilot.quota_bytes(a.quota_bytes)
    require(shutil.disk_usage('/root').free>=256*1024**2,'insufficient room for private recovery archive')
    # Admission only. No backup is created by this read-only preflight.
    pilot.renewal_window(p,900)
    now=int(time.time())
    require(u.next_month(now)-now>900,'too close to UTC reset')
    u.safe_dir(DATA)
    with existing_lock(),u.certificate_guard(),zipfile.ZipFile(io.BytesIO(blob)) as z:
        require(stat.S_IMODE(DATA.lstat().st_mode)==0o700 and DATA.lstat().st_gid==0 and set(x.name for x in DATA.iterdir())==NAMES,'unexpected ledger or quota state inventory')
        for name in NAMES:
            file_meta(u,DATA/name,0o600)
            if oracle:p.run('matchpathcon','-V',str(DATA/name))
        roots={Path(n).parts[0] for n in z.namelist()}
        require(len(roots)==1,'invalid archive root')
        verify_units(p,u,z,roots.pop(),oracle)
        before=pilot.protected(p,b)
        engines=engine_snapshot(p,u,oracle)
        for unit,(_properties,_digest,meta) in engines.items():
            print('PASS: '+unit+' root:root mode '+format(meta[2],'04o')+'; loaded fragment and empty stop hooks verified',flush=True)
        metadata=json.loads(u.regular(u.STATE/'component-state.json',True)[0])
        state=json.loads(u.regular(u.STATE/'state.json',True)[0])
        require(metadata['version']=='0.1.0-pre10-phase-cd3.3.8' and metadata['deployment_version']==state['version'] and state['version'] in ('0.1.0-pre9','0.1.0-pre9.3') and metadata['components']==health.RELEASE_HASHES,'unexpected management identity')
        for name,digest in health.RELEASE_HASHES.items():
            require(p.sha(u.regular(u.STATE/'scripts'/name,True)[0])==digest,'management component mismatch')
        cfg=p.parse_env(u.regular(u.STATE/'server.env',True)[0]);p.validate_ports(cfg)
        idx=p.check_routes(a.interface,json.loads(p.run('ip','-j','-4','route','show','default')),json.loads(p.run('ip','-j','link','show')))
        p.listeners(p.run('ss','-H','-lntup'),cfg)
        s=u.read_state();pilot.ledger_shape(s,a.interface,a.quota_bytes)
        require(s['month']==u.month(now) and s['ifindex']==idx,'ledger month or interface changed')
        rec=pilot.owned_meter(u,m,a.interface)
        require(rec['generation']==s['boot'],'meter generation differs from sampled state')
        rx,tx=m.parse_counters(m.nft('-j','list','table',*pilot.TABLE))
        projected,reserve=assess(s,rx,tx,int(time.time()))
        token=json.loads(u.regular(u.STATE/'secrets/credentials.json',True)[0])['subscription_token']
        original,raw=header_check(u,s,token)
        dump=p.run('nginx','-T')
        require(dump.count(raw)==1,'effective Nginx configuration mismatch')
        p.check_headers(dump.replace(raw,original,1),original)
        p.run('openssl','x509','-in','/etc/ssl/vpn/shared/fullchain.pem','-noout','-checkend','86400')
        events={k:scheduled(p,k,int(time.time())) for k in ('sample','publish')}
        require(s['last_sample']>=max(x[0] for x in events.values()),'ledger predates scheduled execution')
        pilot.compare(before,pilot.protected(p,b))
        require(engine_snapshot(p,u,oracle)==engines and u.read_state()==s and pilot.owned_meter(u,m,a.interface)==rec,'baseline changed during readiness check')
        require(set(x.name for x in DATA.iterdir())==NAMES,'quota state appeared during readiness')
        require({k:scheduled(p,k,int(time.time())) for k in events}==events,'timer advanced during readiness; retry')
        if oracle:require(p.run('getenforce').strip()==b'Enforcing','SELinux changed')
        print('PASS: clean engine units, no reverse stop propagation, D-Bus confirms four empty stop-hook arrays, active/enabled VPNs, certificate lock and renewal window',flush=True)
        print('PASS: owned counter table, fresh current UTC ledger, expected allowance and valid canonical subscription headers',flush=True)
        print('Persisted bytes:',s['upload']+s['download'],'/ ',s['quota'],flush=True)
        print('Projected bytes at read-only native counter snapshot:',projected,'; required headroom:',reserve,flush=True)
        print('PASS: both naturally scheduled timers, production PIDs, protected files and existing firewall unchanged',flush=True)
    print('CD4.5.8A2 LIVE QUOTA READINESS: PASS (NOT ENABLED)',flush=True)

def main():
    os.umask(0o077)
    ap=argparse.ArgumentParser(description=__doc__)
    for key in ('archive','preflight','pilot'):ap.add_argument('--'+key,type=Path,required=True)
    ap.add_argument('--platform',choices=('oracle','debian'),required=True)
    ap.add_argument('--interface',required=True);ap.add_argument('--quota-bytes',type=int,required=True)
    a=ap.parse_args()
    try:
        require(os.geteuid()==0 and sys.platform=='linux','Linux root required')
        os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin',TZ='UTC',LC_ALL='C')
        import hashlib,importlib.util
        def pinned(path,expected,limit):
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,'rb') as f:
                st=os.fstat(f.fileno())
                require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and 0<st.st_size<limit,'unsafe staged input')
                raw=f.read(limit)
            require(hashlib.sha256(raw).hexdigest()==expected,'pinned staged input mismatch')
            return raw
        blob=pinned(a.archive,ARCHIVE_SHA,32*1024*1024)
        pinned(a.pilot,PILOT_SHA,1024*1024)
        spec=importlib.util.spec_from_file_location('quota_readiness_pilot',a.pilot)
        pilot=importlib.util.module_from_spec(spec);spec.loader.exec_module(pilot)
        with tempfile.TemporaryDirectory(prefix='cd458a2-src-',dir='/var/tmp') as d:
            p,u,m,health,b=pilot.extract(a.archive,a.preflight,Path(d))
            preflight(p,u,m,health,b,pilot,a,blob)
        return 0
    except Pending as e:
        print('PENDING: '+str(e),flush=True);return 2
    except Check as e:print('REVIEW: '+str(e),file=sys.stderr,flush=True)
    except Exception as e:print('REVIEW: readiness incomplete ('+type(e).__name__+'); inspect privately.',file=sys.stderr,flush=True)
    return 1
if __name__=='__main__':sys.exit(main())
