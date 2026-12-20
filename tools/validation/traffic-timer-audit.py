#!/usr/bin/env python3
"""Read-only Oracle CD4.5.6B scheduled traffic accounting audit."""
import argparse
import contextlib
import fcntl
import json
import os
from pathlib import Path
import platform
import stat
import sys
import tempfile
import time

TIMER_SHA='3dd9ccb00243fa9cd2b31b02d4448bb66bee274def63cdbdcffa240dac908a30'
class Check(ValueError):pass
class Pending(RuntimeError):pass
def require(ok,message):
    if not ok:raise Check(message)

def epoch(p,value):
    if value in ('','n/a','0'):return None
    return int(p.run('date','-d',value,'+%s').strip())

def evaluate(timer,service,cutoff,now,trigger,start,end,next_run,period):
    """Return evidence only when a new trigger aligns with a successful oneshot."""
    require(timer['ActiveState']=='active' and timer['UnitFileState']=='enabled','timer not enabled/active')
    require(service['ActiveState'] in ('inactive','activating','deactivating','failed'),'unexpected oneshot state')
    require(service['ActiveState']!='failed','scheduled service failed')
    if service['ActiveState'] in ('activating','deactivating'):raise Pending('oneshot is still executing')
    require(service['Result']=='success' and service['ExecMainStatus']=='0','oneshot did not complete successfully')
    if trigger is None or trigger<=cutoff:raise Pending('no timer trigger strictly after rollout acceptance')
    require(next_run is not None and next_run>=now-5,'next scheduled event missing or overdue')
    require(next_run<=now+period+120,'next event exceeds expected cadence')
    require(0<=now-trigger<=period+120,'scheduled trigger is stale or future dated')
    require(start is not None and end is not None and trigger<=start<=trigger+120 and start<=end<=now,
            'latest service timestamps do not match the latest automatic trigger')
    return trigger,start,end

def inspect(p,kind,cutoff):
    timer='vpn-traffic-'+kind+'.timer';service='vpn-traffic-'+kind+'.service'
    t=p.show(timer,'ActiveState','UnitFileState','LastTriggerUSec','NextElapseUSecRealtime','Triggers')
    s=p.show(service,'ActiveState','Result','ExecMainStatus','ExecMainStartTimestamp','ExecMainExitTimestamp','TriggeredBy')
    require(t['Triggers'].split()==[service] and s['TriggeredBy'].split()==[timer],'unexpected timer/service relationship')
    result=evaluate(t,s,cutoff,int(time.time()),epoch(p,t['LastTriggerUSec']),
          epoch(p,s['ExecMainStartTimestamp']),epoch(p,s['ExecMainExitTimestamp']),
          epoch(p,t['NextElapseUSecRealtime']),300 if kind=='sample' else 3600)
    print('PASS: '+kind+' timer trigger '+t['LastTriggerUSec']+'; matching successful service exit '+s['ExecMainExitTimestamp'],flush=True)
    return result

@contextlib.contextmanager
def existing_lock(path):
    # Never create, truncate or persist anything in the live traffic ledger.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and st.st_mode&0o077==0,'unsafe existing accounting lock')
        try:fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
        except BlockingIOError:raise Pending('scheduled accounting owns the lock; retry read-only audit shortly')
        yield
    finally:os.close(fd)

def audit(adapter,h,live,pilot,p,u,m,b,src,a):
    u.platform_gate()
    require(platform.machine()=='aarch64' and p.run('getenforce').strip()==b'Enforcing','Oracle ARM64 SELinux gate failed')
    pilot.quota_bytes(a.quota_bytes)
    session=live.secure_evidence(a.timer_session,r'/root/vpn-cd456a-[A-Za-z0-9_]+',b)
    raw,st=u.regular(session/'after.json',True)
    accepted=json.loads(raw);cutoff=int(st.st_mtime)
    previous=live.read_json(u,session/'before.json')
    require(accepted['installed_at']<=accepted['ledger']['last_sample']<=cutoff<=int(time.time()),'invalid rollout evidence chronology')
    original=u.regular(pilot.DATA/'nginx-original.conf',True)[0]
    with existing_lock(pilot.DATA/'lock'),u.certificate_guard():
        adapter.enforcement_absent(pilot);adapter.verify_installed(p,u,src)
        reports={};pending=[]
        for kind in ('sample','publish'):
            try:reports[kind]=inspect(p,kind,cutoff)
            except Pending as e:
                pending.append(kind);print('PENDING: '+kind+': '+str(e),flush=True)
        current=u.read_state();pilot.ledger_shape(current,a.interface,a.quota_bytes)
        require(current['month']==u.month(int(time.time())),'UTC month changed; separate rollover review required')
        pilot.exact_delta(accepted['ledger'],current)
        record=pilot.owned_meter(u,m,a.interface)
        require(record==accepted['record'] and record['generation']==current['boot'],'meter identity changed')
        rx,tx=m.parse_counters(m.nft('-j','list','table',*pilot.TABLE))
        require(rx>=current['rx'] and tx>=current['tx'],'live counters decreased relative to ledger')
        cfg=p.parse_env(u.regular(u.STATE/'server.env',True)[0]);p.validate_ports(cfg)
        require(cfg['SUBSCRIPTION_HOST']==a.subscription_host and cfg['SERVER_ADDRESS']==a.server and cfg['SUBSCRIPTION_PORT']=='8448','endpoint mismatch')
        idx=p.check_routes(a.interface,json.loads(p.run('ip','-j','-4','route','show','default')),json.loads(p.run('ip','-j','link','show')))
        require(idx==current['ifindex'],'interface identity changed')
        p.listeners(p.run('ss','-H','-lntup'),cfg)
        token=json.loads(u.regular(u.STATE/'secrets/credentials.json',True)[0])['subscription_token']
        before=u.render(original.decode(),token,accepted['header']).encode()
        require(u.render(original.decode(),token,u.header(previous['ledger'])).encode()==u.regular(session/'nginx-before.conf',True)[0],'saved original header evidence mismatch')
        conf=u.regular(u.NGINX)[0]
        # The last published snapshot may precede the newest sample.
        # Its upload/download must never be less than the accepted snapshot.
        match=h.HEADER.fullmatch(accepted['header'])
        require(match is not None,'invalid accepted header')
        old_up,old_down,old_total=map(int,match.groups())
        require(old_total==a.quota_bytes,'accepted allowance changed')
        value=adapter.header_value(u,conf,original,token,current,dict(upload=old_up,download=old_down))
        require(h.dac_xattrs(u.NGINX)==tuple(previous['metadata']),'Nginx metadata changed')
        dump=p.run('nginx','-T')
        require(dump.count(conf)==1,'deployed Nginx config absent from effective dump')
        p.check_headers(dump.replace(conf,original,1),original)
        hashes={name:accepted['protected']['host']['protected']['/etc/vpn-deploy/subscriptions/'+name] for name in h.PROFILES}
        with tempfile.TemporaryDirectory(prefix='cd456b-http-',dir='/var/tmp') as d:
            h.verify_https(a.subscription_host,'127.0.0.1',token,hashes,value,Path(d))
        actual=h.capture(pilot,p,b)
        live.check_pilot_baseline(pilot,h.expected_snapshot(accepted['protected'],before,conf),actual)
        require(set(x.name for x in pilot.DATA.iterdir())=={'lock','usage.json','port-meter.json','nginx-original.conf'},'unexpected accounting state path')
        for name in ('lock','usage.json','port-meter.json','nginx-original.conf'):
            p.run('matchpathcon','-V',str(pilot.DATA/name))
        require(p.run('getenforce').strip()==b'Enforcing','SELinux changed')
        require(u.read_state()==current and pilot.owned_meter(u,m,a.interface)==record,'ledger or meter changed during read-only audit')
        adapter.enforcement_absent(pilot)
        print('PASS: exact ledger delta; live counter continuity; three HTTPS bodies unchanged',flush=True)
        print('PASS: protected runtime, production PIDs, SELinux and existing firewall unchanged; quota disabled',flush=True)
        print('Persisted sample: '+u.header(current),flush=True)
        print('Published metadata: '+value,flush=True)
        print('Last sample UTC: '+time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(current['last_sample'])),flush=True)
        if pending:raise Pending('wait for '+', '.join(pending)+' schedule(s); no manual start needed')
        # Recheck timestamps to exclude a concurrent scheduled invocation
        # waiting on the audit's shared lock; never wait for it while locked.
        for kind in reports:
            require(inspect(p,kind,cutoff)==reports[kind],'timer advanced during audit; repeat read-only check')
        require(current['last_sample']>=max(x[0] for x in reports.values()) and 0<=int(time.time())-current['last_sample']<=420,'persisted ledger is stale relative to scheduled runs')
    print('CD4.5.6B ORACLE SCHEDULED DISPLAY AUDIT: PASS',flush=True)

def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('archive','preflight','pilot','live','header','timer','timer-session'):
        parser.add_argument('--'+key,type=Path,required=True)
    parser.add_argument('--interface',required=True);parser.add_argument('--quota-bytes',type=int,required=True)
    parser.add_argument('--subscription-host',required=True);parser.add_argument('--server',required=True)
    a=parser.parse_args()
    try:
        require(os.geteuid()==0 and sys.platform=='linux','Linux root required')
        os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin',TZ='UTC',LC_ALL='C')
        # Pin and load the previous harness using its secure loader contract.
        import hashlib,importlib.util
        fd=os.open(a.timer,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno())
            require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and 0<st.st_size<1024*1024,'unsafe timer harness')
            require(hashlib.sha256(f.read(1024*1024)).hexdigest()==TIMER_SHA,'timer harness digest mismatch')
        spec=importlib.util.spec_from_file_location('timer_adapter',a.timer)
        adapter=importlib.util.module_from_spec(spec);spec.loader.exec_module(adapter)
        h=adapter.load_header(a.header);live=h.load_pinned(a.live,adapter.LIVE_SHA)
        pilot=live.load_pilot(a.pilot)
        with tempfile.TemporaryDirectory(prefix='cd456b-src-',dir='/var/tmp') as d:
            dest=Path(d);p,u,m,health,b=pilot.extract(a.archive,a.preflight,dest)
            src=adapter.extract_units(pilot,a.archive,dest/'released-traffic')
            audit(adapter,h,live,pilot,p,u,m,b,src,a)
        return 0
    except Pending as e:
        print('PENDING: '+str(e),flush=True);print('CD4.5.6B ORACLE SCHEDULED DISPLAY AUDIT: PENDING',flush=True);return 2
    except Check as e:print('REVIEW: '+str(e),file=sys.stderr,flush=True)
    except Exception as e:print('REVIEW: audit incomplete ('+type(e).__name__+'); inspect privately.',file=sys.stderr,flush=True)
    print('CD4.5.6B ORACLE SCHEDULED DISPLAY AUDIT: REVIEW REQUIRED',file=sys.stderr);return 1
if __name__=='__main__':sys.exit(main())
