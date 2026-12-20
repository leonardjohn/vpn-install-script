#!/usr/bin/env python3
"""CD4.5.8C: explicitly arm Debian monthly VPN quota; do not force a block."""
import argparse
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import stat
import subprocess
import sys
import tempfile
import time
import zipfile

ARCHIVE_SHA='4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b'
PILOT_SHA='33d933821d3858823ca8a52135e7f4c178177961ce143d66eeda79300a97449d'
READY_SHA='1faec1422d849f6eabc34a0a308c2a869ce0a622235f7a9dfd2df6a8c59037b6'
AMOUNT=7000000000000
DATA=Path('/var/lib/vpn-deploy-traffic')
ROOT=Path('/etc/systemd/system')
TARGET=Path('/opt/vpn-toolkit-traffic')
METER='vpn-traffic-meter.service'
ENGINES=('xray.service','sing-box.service')
GATE='90-vpn-toolkit-traffic-quota.conf'
DROP=b'[Unit]\nRequires=vpn-traffic-meter.service\nAfter=vpn-traffic-meter.service\nConditionPathExists=!/var/lib/vpn-deploy-traffic/quota.blocked\n'
POLICY={'schema':1,'auto_resume':'next-utc-month','source':'vpn-ports'}
class Check(RuntimeError):pass
class Pending(RuntimeError):pass
def require(ok,message):
    if not ok:raise Check(message)

def pinned(path,digest,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o077 and 0<st.st_size<limit,'unsafe root staged input')
        raw=f.read(limit)
    require(hashlib.sha256(raw).hexdigest()==digest,'pinned input checksum mismatch')
    return raw

def debian_platform():
    release=platform.freedesktop_os_release()
    require(platform.machine()=='x86_64' and release.get('ID')=='debian' and release.get('VERSION_ID')=='12',
            'Debian 12 amd64 only')
    # This adapter is for the previously reviewed Debian DAC-only host.
    # An SELinux-enabled Debian deployment requires independent review.
    require(not Path('/sys/fs/selinux/enforce').exists(),'unexpected active SELinux filesystem on Debian')
def check_scope(a):
    require(a.platform=='debian' and a.quota_bytes==AMOUNT and a.apply,'Debian-only 7 TB explicit activation required')
    debian_platform()
def check_legacy_deployment(u):
    state=json.loads(u.regular(u.STATE/'state.json',True)[0])
    require(state['version']=='0.1.0-pre9','unexpected original Debian deployment')
    require(not os.path.lexists('/etc/vpn-dns/registration.json'),'unexpected managed DNS registration on manual-DNS target')

def unit_files(p,u,ready,z,root,armed=False):
    # Revalidate the entire installed traffic program and unit inventory.
    u.safe_dir(TARGET)
    st=TARGET.lstat()
    require(st.st_gid==0 and stat.S_IMODE(st.st_mode)==0o700 and set(x.name for x in TARGET.iterdir())==set(ready.MODULES),'unexpected traffic program inventory')
    for name in ready.MODULES+ready.UNITS:
        path=TARGET/name if name in ready.MODULES else ROOT/name
        mode=0o700 if name in ready.MODULES else 0o644
        require(ready.file_meta(u,path,mode)==z.read(root+'/tools/traffic/'+name),'released traffic file differs: '+name)
        if name not in ready.UNITS:continue
        d=ready.unit_properties(p,name,('LoadState','ActiveState','SubState','UnitFileState','FragmentPath','DropInPaths','NeedDaemonReload'))
        require(d['LoadState']=='loaded' and d['FragmentPath']==str(path) and not d['DropInPaths'] and d['NeedDaemonReload']=='no','unreviewed traffic unit: '+name)
        if name.endswith('.timer'):
            require(d['ActiveState']=='active' and d['UnitFileState']=='enabled','traffic timer not active/enabled')
        elif name==METER and armed:
            require(d['ActiveState']=='active' and d['SubState']=='exited' and d['UnitFileState']=='static','meter dependency did not remain active/exited')
        else:
            require(d['ActiveState']=='inactive' and d['UnitFileState']=='static','unexpected traffic oneshot state: '+name)

def timer_margin(p,ready,now):
    for kind in ('sample','publish'):
        ready.scheduled(p,kind,now)
        d=ready.unit_properties(p,'vpn-traffic-'+kind+'.timer',('NextElapseUSecRealtime',))
        nxt=int(p.run('date','-d',d['NextElapseUSecRealtime'],'+%s').strip())
        if nxt-now<90:raise Pending('next '+kind+' event too close to activation; wait for automatic execution')

def capture(p,u,m,b,pilot,ready,a,z,root):
    # Call with the existing ledger and certificate locks held. No service action.
    debian_platform();check_legacy_deployment(u)
    pilot.renewal_window(p,900)
    now=int(time.time())
    require(u.next_month(now)-now>900,'UTC reset too close')
    require(set(x.name for x in DATA.iterdir())==ready.NAMES,'unexpected existing policy/marker or ledger files')
    unit_files(p,u,ready,z,root)
    engines=ready.engine_snapshot(p,u,False)
    state=u.read_state();pilot.ledger_shape(state,a.interface,a.quota_bytes)
    require(state['month']==u.month(now),'ledger month changed')
    record=pilot.owned_meter(u,m,a.interface)
    require(state['boot']==record['generation'],'ledger and meter identity differ')
    rx,tx=m.parse_counters(m.nft('-j','list','table',*pilot.TABLE))
    ready.assess(state,rx,tx,int(time.time()))
    token=json.loads(u.regular(u.STATE/'secrets/credentials.json',True)[0])['subscription_token']
    original,raw=ready.header_check(u,state,token)
    # Keep a private fingerprint of header backup and meter record as well.
    return dict(protected=pilot.protected(p,b),engines=engines,ledger=state,record=record,
                original_sha=p.sha(original),header_sha=p.sha(raw),
                counter_floor=(rx,tx))

def verify_backup_continuity(pilot,old,new):
    pilot.compare(old['protected'],new['protected'])
    require(old['engines']==new['engines'] and old['record']==new['record'],'engine or meter changed since recovery backup')
    require(old['original_sha']==new['original_sha'] and old['header_sha']==new['header_sha'],'header changed since recovery backup')
    pilot.exact_delta(old['ledger'],new['ledger'])
    require(all(b>=a for a,b in zip(old['counter_floor'],new['counter_floor'])),'native counters decreased since recovery backup')

def gate_path(unit):
    require(unit in ENGINES,'unexpected engine')
    return ROOT/(unit+'.d')/GATE

def expected_protected(before):
    result=copy.deepcopy(before)
    for unit in ENGINES:
        require(result['host']['services'][unit]['DropInPaths']=='','pre-activation drop-in present')
        result['host']['services'][unit]['DropInPaths']=str(gate_path(unit))
    return result

def verify_engine(p,u,ready,unit,baseline):
    d_before,digest,meta=baseline
    path=gate_path(unit)
    parent=path.parent
    st=parent.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid==st.st_gid==0 and not st.st_mode&0o022 and set(x.name for x in parent.iterdir())=={GATE},'unexpected engine drop-in directory')
    raw,st=u.regular(path)
    require(raw==DROP and st.st_uid==st.st_gid==0 and stat.S_IMODE(st.st_mode) in (0o600,0o644),'unexpected quota drop-in bytes or metadata')
    d=ready.unit_properties(p,unit,tuple(k for k in d_before if k not in ready.STOP_HOOKS)+('Requires','After'))
    for k in ('Requires','After'):
        require(METER in d.pop(k).split(),'missing loaded meter dependency: '+unit+' '+k)
    d.update(ready.stop_hook_properties(p,unit))
    expected=dict(d_before,DropInPaths=str(path))
    require(d==expected,'engine loaded properties changed beyond quota drop-in: '+unit)
    raw,after_meta=ready.engine_file_meta(u,ROOT/unit)
    require(p.sha(raw)==digest and after_meta==meta,'original engine fragment changed')

def verify_armed(p,u,m,b,pilot,ready,a,z,root,before,started):
    # No service operations in this post-transaction check.
    debian_platform();check_legacy_deployment(u)
    u.safe_dir(DATA)
    require(stat.S_IMODE(DATA.lstat().st_mode)==0o700 and DATA.lstat().st_gid==0,'ledger directory metadata changed')
    require(set(x.name for x in DATA.iterdir())==ready.NAMES|{'quota-policy.json'},'unexpected quota marker/journal or ledger inventory')
    require(json.loads(ready.file_meta(u,DATA/'quota-policy.json',0o600))==POLICY,'unexpected or absent quota policy')
    for name in ready.NAMES|{'quota-policy.json'}:
        ready.file_meta(u,DATA/name,0o600)
    unit_files(p,u,ready,z,root,True)
    d=ready.unit_properties(p,METER,('Result','ExecMainStatus','ExecMainStartTimestamp','ExecMainExitTimestamp'))
    t=[int(p.run('date','-d',d[k],'+%s').strip()) for k in ('ExecMainStartTimestamp','ExecMainExitTimestamp')]
    require(d['Result']=='success' and d['ExecMainStatus']=='0' and started<=t[0]<=t[1]<=int(time.time()),'meter oneshot success not confirmed during activation')
    for unit in ENGINES:verify_engine(p,u,ready,unit,before['engines'][unit])
    s=u.read_state();pilot.ledger_shape(s,a.interface,a.quota_bytes)
    pilot.exact_delta(before['ledger'],s)
    record=pilot.owned_meter(u,m,a.interface)
    require(record==before['record'] and s['boot']==record['generation'],'meter identity changed during activation')
    rx,tx=m.parse_counters(m.nft('-j','list','table',*pilot.TABLE))
    require(rx>=before['counter_floor'][0] and tx>=before['counter_floor'][1],'native counters decreased')
    projected,reserve=ready.assess(s,rx,tx,int(time.time()))
    token=json.loads(u.regular(u.STATE/'secrets/credentials.json',True)[0])['subscription_token']
    original,raw=ready.header_check(u,s,token)
    require(p.sha(original)==before['original_sha'] and p.sha(raw)==before['header_sha'],'header or private original changed during activation')
    cfg=p.parse_env(u.regular(u.STATE/'server.env',True)[0]);p.validate_ports(cfg);p.listeners(p.run('ss','-H','-lntup'),cfg)
    final=pilot.protected(p,b)
    pilot.compare(expected_protected(before['protected']),final)
    print('PASS: exact policy, owned drop-ins, loaded meter dependency and successful meter oneshot',flush=True)
    print('PASS: both engines, Nginx, SSH, certificate timer, original unit fragments and protected runtime unchanged',flush=True)
    print('PASS: exact ledger deltas, same counter generation and existing firewall/HTTPS header unchanged',flush=True)
    print('Used bytes:',s['upload']+s['download'],'/ ',s['quota'],'; projected:',projected,flush=True)
    print('PASS: no quota block or resume journal; original pre9 and manual DNS preserved',flush=True)
    return dict(protected=final,ledger=s,record=record,armed_at=started,accepted_at=int(time.time()),header_sha=p.sha(raw),original_sha=p.sha(original))

def invoke_enable(pilot,parent):
    # Exact released installed CLI; no usage/certificate lock is held here.
    # The meter service acquires the usage lock itself.
    result=subprocess.run(['/usr/bin/python3','-B',str(TARGET/'quota.py'),'enable','--apply'],
                          cwd=str(TARGET),env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','TZ':'UTC','LC_ALL':'C'},
                          stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=180)
    pilot.write(parent/'enable.log',result.stdout)
    require(result.returncode==0 and b'PASS: monthly VPN quota policy armed; next fresh sample enforces the allowance.' in result.stdout.splitlines(),
            'release quota enable not confirmed; inspect private enable.log')
    print('PASS: exact released quota enable completed; no forced exhaustion',flush=True)

def activate(p,u,m,health,b,pilot,ready,a,blob,progress):
    check_scope(a)
    ready.preflight(p,u,m,health,b,pilot,a,blob)
    parent=Path(tempfile.mkdtemp(prefix='vpn-cd458c-',dir='/root'))
    b.private_dir(parent)
    print('Private activation evidence/recovery parent:',parent,flush=True)
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        roots={Path(n).parts[0] for n in z.namelist()};require(len(roots)==1,'invalid archive root');root=roots.pop()
        # Prevent accounting/publication and certificate rotation while creating
        # the backup. These locks are released before any systemd operation.
        with ready.existing_lock(),u.certificate_guard():
            timer_margin(p,ready,int(time.time()))
            old=capture(p,u,m,b,pilot,ready,a,z,root)
            pilot.write_json(parent/'backup-before.json',old)
            b.create(parent)
            dirs=[x for x in parent.iterdir() if x.is_dir() and x.name.startswith('vpn-recovery-')]
            require(len(dirs)==1,'unexpected recovery archive inventory')
            b.verify(dirs[0])
            current=capture(p,u,m,b,pilot,ready,a,z,root)
            verify_backup_continuity(pilot,old,current)
            require(old['ledger']==current['ledger'],'ledger moved during locked backup')
        print('PASS: fresh root-only recovery archive and locked ledger baseline verified',flush=True)
        # Re-run all native readiness checks after backup. A natural timer may
        # have advanced while locks were released; require exact accounting delta.
        ready.preflight(p,u,m,health,b,pilot,a,blob)
        with ready.existing_lock(),u.certificate_guard():
            before=capture(p,u,m,b,pilot,ready,a,z,root)
            verify_backup_continuity(pilot,old,before)
            timer_margin(p,ready,int(time.time()))
            pilot.write_json(parent/'before.json',before)
        # This is the sole mutation boundary (outside both locks).
        started=int(time.time())
        progress['attempted']=True
        print('========== ARM RACKNERD QUOTA (7 TB; NO FORCED BLOCK) ==========',flush=True)
        invoke_enable(pilot,parent)
        with ready.existing_lock(),u.certificate_guard():
            after=verify_armed(p,u,m,b,pilot,ready,a,z,root,before,started)
            pilot.write_json(parent/'after.json',after)
    print('PASS: recovery archive retained privately; no archive transferred',flush=True)
    print('Natural post-activation sample, public client acceptance, actual threshold and UTC rollover remain separate checks.',flush=True)
    print('CD4.5.8C RACKNERD QUOTA ACTIVATION: PASS (ARMED, NOT BLOCKED)',flush=True)

def main():
    os.umask(0o077);os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin',TZ='UTC',LC_ALL='C')
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('archive','preflight','pilot','readiness'):ap.add_argument('--'+name,type=Path,required=True)
    ap.add_argument('--platform',choices=('debian',),default='debian')
    ap.add_argument('--interface',required=True);ap.add_argument('--quota-bytes',type=int,required=True);ap.add_argument('--apply',action='store_true',required=True)
    a=ap.parse_args();progress={'attempted':False}
    try:
        require(os.geteuid()==0 and sys.platform=='linux','Linux root required')
        check_scope(a)
        blob=pinned(a.archive,ARCHIVE_SHA,32*1024*1024)
        pinned(a.pilot,PILOT_SHA,1024*1024);pinned(a.readiness,READY_SHA,1024*1024)
        import importlib.util
        def load(name,path):
            spec=importlib.util.spec_from_file_location(name,path)
            mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
        pilot=load('activation_pilot',a.pilot);ready=load('activation_readiness',a.readiness)
        require(ready.ARCHIVE_SHA==ARCHIVE_SHA and ready.PILOT_SHA==PILOT_SHA,'readiness identity mismatch')
        with tempfile.TemporaryDirectory(prefix='cd458c-src-',dir='/var/tmp') as d:
            p,u,m,h,b=pilot.extract(a.archive,a.preflight,Path(d))
            activate(p,u,m,h,b,pilot,ready,a,blob,progress)
        return 0
    except Exception as e:
        # Only controlled messages from this harness are emitted; commands and
        # private module exception text may contain sensitive configuration.
        print('REVIEW: '+(str(e) if isinstance(e,(Check,Pending)) else type(e).__name__),file=sys.stderr,flush=True)
        if progress['attempted']:
            print('ACTIVATION MAY HAVE COMPLETED: do not rerun or restore blindly; retain private evidence and inspect.',file=sys.stderr,flush=True)
        else:
            print('NO ACTIVATION ATTEMPTED: review readiness/backup output before retrying.',file=sys.stderr,flush=True)
        return 1

if __name__=='__main__':sys.exit(main())
