#!/usr/bin/env python3
"""CD4.5.8B1 read-only post-arm Oracle natural reconciliation audit."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import stat
import sys
import tarfile
import tempfile
import time
import zipfile

ARCHIVE_SHA='4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b'
PILOT_SHA='33d933821d3858823ca8a52135e7f4c178177961ce143d66eeda79300a97449d'
READY_SHA='1faec1422d849f6eabc34a0a308c2a869ce0a622235f7a9dfd2df6a8c59037b6'
ACT_SHA='1fa424608b391084a47d507c686bf77e31d176621e46d7b28de57e9ac7e04304'
HEADER_SHA='9e62449b7894d329aa4d0129e3e86b762e8ded98c56babfac076ac48d944533a'
AMOUNT=10000000000000
UNIT='vpn-traffic-sample.service'
MESSAGE='Quota below allowance; no engine changes.'
NGINX='etc/nginx/conf.d/vpn-deploy.conf'
DATA=Path('/var/lib/vpn-deploy-traffic')
class Check(RuntimeError):pass
class Pending(RuntimeError):pass
def require(ok,msg):
    if not ok:raise Check(msg)

def pinned(path,digest,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o077 and 0<st.st_size<limit,'unsafe staged input')
        raw=f.read(limit)
    require(hashlib.sha256(raw).hexdigest()==digest,'pinned input mismatch')
    return raw

def recovery_header(b,parent,expected_sha):
    # Read just the one expected regular archive member in memory. Never
    # extract the sensitive archive or display any configuration.
    dirs=[x for x in parent.iterdir() if x.name.startswith('vpn-recovery-')]
    require(len(dirs)==1,'unexpected recovery inventory')
    b.verify(dirs[0])
    with tarfile.open(dirs[0]/'vpn-recovery.tar.gz','r:gz') as tf:
        members=[x for x in tf if x.name==NGINX]
        require(len(members)==1 and members[0].isreg() and 0<members[0].size<=2*1024*1024,'unexpected recovery Nginx member')
        with tf.extractfile(members[0]) as f:raw=f.read(2*1024*1024+1)
    require(hashlib.sha256(raw).hexdigest()==expected_sha,'recovery header does not match activation baseline')
    return raw

def evidence(u,b,act,parent,now):
    require(re.fullmatch(r'/root/vpn-cd458b-[A-Za-z0-9_]+',str(parent)) is not None,'invalid activation evidence directory')
    b.private_dir(parent)
    records=[]
    for name in ('before.json','after.json'):
        raw,st=u.regular(parent/name,True)
        require(st.st_gid==0 and stat.S_IMODE(st.st_mode)==0o600,'unsafe activation evidence metadata')
        records.append(json.loads(raw))
    before,after=records
    require(before['ledger']['last_sample']<=after['armed_at']<=after['accepted_at']<=now and
            after['ledger']['last_sample']<=after['accepted_at'],'activation evidence chronology invalid')
    require(after['protected']==act.expected_protected(before['protected']) and after['record']==before['record']
            and after['header_sha']==before['header_sha'] and after['original_sha']==before['original_sha'],'activation evidence mismatch')
    return before,after

def matching_journal(raw,start,end,boot):
    boot=boot.replace('-','')
    require(re.fullmatch('[a-f0-9]{32}',boot) is not None,'invalid baseline boot identity')
    entries=[]
    for line in raw.splitlines():
        row=json.loads(line)
        if row.get('_SYSTEMD_UNIT')!=UNIT or row.get('_UID')!='0' or row.get('_BOOT_ID')!=boot:continue
        if row.get('MESSAGE')!=MESSAGE:continue
        ts=row.get('__REALTIME_TIMESTAMP')
        inv=row.get('_SYSTEMD_INVOCATION_ID')
        require(isinstance(ts,str) and ts.isdigit() and isinstance(inv,str) and re.fullmatch('[a-f0-9]{32}',inv),'invalid journal identity/timestamp')
        if start*1000000<=int(ts)<(end+2)*1000000:entries.append(inv)
    require(len(entries)==1,'latest scheduled below-allowance reconciliation journal entry not verified')
    return entries[0]

def require_post_arm(event,cutoff):
    if event[0]<=cutoff:raise Pending('no natural sample strictly after activation acceptance; wait for the next five-minute event')

def check_journal(p,event,boot):
    trigger,start,end=event
    raw=p.run('journalctl','--boot=0','--no-pager','--output=json',
              '--output-fields=MESSAGE,_SYSTEMD_UNIT,_UID,_SYSTEMD_INVOCATION_ID',
              '--since=@'+str(start),'--until=@'+str(end+2),'_SYSTEMD_UNIT='+UNIT,'_UID=0')
    matching_journal(raw,start,end,boot)

def header_value(h,u,original,old,raw,token,s):
    def value(data):
        hits=re.findall(rb' add_header Subscription-Userinfo "(upload=[0-9]+; download=[0-9]+; total=[0-9]+)";',data)
        require(len(hits)==3 and len(set(hits))==1,'invalid usage-header inventory')
        text=hits[0].decode('ascii')
        up,down,total=map(int,h.HEADER.fullmatch(text).groups())
        require(total==s['quota'] and u.render(original.decode(),token,text).encode()==data and
                u.render(data.decode(),token,None).encode()==original,'unexpected header formatting or allowance')
        return text,up,down
    _,before_up,before_down=value(old)
    text,up,down=value(raw)
    require(before_up<=up<=s['upload'] and before_down<=down<=s['download'],'published usage outside accepted and persisted counter range')
    return text

def verify_renewal(p,actual):
    d=actual['renewal']
    require(d['ActiveState']=='inactive' and d['Result']=='success','certificate check not idle/successful')
    p.run('openssl','x509','-in','/etc/ssl/vpn/shared/fullchain.pem','-noout','-checkend','86400')

def inspect(p,u,m,b,pilot,ready,act,h,a,z,root,before,accepted,old_header):
    cutoff=accepted['accepted_at']
    if p.run('getenforce').strip()!=b'Enforcing':raise Check('SELinux not Enforcing')
    with ready.existing_lock(),u.certificate_guard():
        now=int(time.time())
        events={kind:ready.scheduled(p,kind,now) for kind in ('sample','publish')}
        require_post_arm(events['sample'],cutoff)
        check_journal(p,events['sample'],accepted['protected']['runtime']['boot'])
        print('PASS: natural sample after arming; successful service exit and exact below-allowance reconciliation journal message',flush=True)
        require(set(x.name for x in DATA.iterdir())==ready.NAMES|{'quota-policy.json'},'unexpected policy/marker/journal inventory')
        u.safe_dir(DATA)
        require(stat.S_IMODE(DATA.lstat().st_mode)==0o700 and DATA.lstat().st_gid==0,'unsafe ledger directory')
        require(json.loads(ready.file_meta(u,DATA/'quota-policy.json',0o600))==act.POLICY,'quota policy changed')
        for name in ready.NAMES|{'quota-policy.json'}:
            ready.file_meta(u,DATA/name,0o600);p.run('matchpathcon','-V',str(DATA/name))
        act.unit_files(p,u,ready,z,root,True)
        d=ready.unit_properties(p,act.METER,('Result','ExecMainStatus','ExecMainStartTimestamp','ExecMainExitTimestamp'))
        t=[int(p.run('date','-d',d[k],'+%s').strip()) for k in ('ExecMainStartTimestamp','ExecMainExitTimestamp')]
        require(d['Result']=='success' and d['ExecMainStatus']=='0' and accepted['armed_at']<=t[0]<=t[1]<=cutoff,'meter service invocation changed after arming')
        for unit in act.ENGINES:
            props,digest,meta=before['engines'][unit]
            act.verify_engine(p,u,ready,unit,(props,digest,tuple(meta)))
        s=u.read_state();pilot.ledger_shape(s,a.interface,a.quota_bytes)
        require(s['month']==u.month(now) and s['last_sample']>=max(x[0] for x in events.values()),'ledger not fresh for this UTC month and scheduled events')
        pilot.exact_delta(accepted['ledger'],s)
        record=pilot.owned_meter(u,m,a.interface)
        require(record==accepted['record'] and s['boot']==record['generation'],'native meter identity changed')
        rx,tx=m.parse_counters(m.nft('-j','list','table',*pilot.TABLE))
        projected,_=ready.assess(s,rx,tx,int(time.time()))
        cfg=p.parse_env(u.regular(u.STATE/'server.env',True)[0]);p.validate_ports(cfg)
        require(cfg['SUBSCRIPTION_HOST']==a.subscription_host and cfg['SERVER_ADDRESS']==a.server and cfg['SUBSCRIPTION_PORT']=='8448','endpoint mismatch')
        idx=p.check_routes(a.interface,json.loads(p.run('ip','-j','-4','route','show','default')),json.loads(p.run('ip','-j','link','show')))
        require(idx==s['ifindex'],'interface identity changed')
        p.listeners(p.run('ss','-H','-lntup'),cfg)
        token=json.loads(u.regular(u.STATE/'secrets/credentials.json',True)[0])['subscription_token']
        original,raw=ready.header_check(u,s,token)
        require(p.sha(original)==accepted['original_sha'],'private original Nginx backup changed')
        value=header_value(h,u,original,old_header,raw,token,s)
        require(raw==old_header or events['publish'][0]>cutoff,'header changed without post-arm natural publish')
        dump=p.run('nginx','-T')
        require(dump.count(raw)==1,'effective Nginx configuration mismatch')
        p.check_headers(dump.replace(raw,original,1),original)
        hashes={n:accepted['protected']['host']['protected']['/etc/vpn-deploy/subscriptions/'+n] for n in h.PROFILES}
        with tempfile.TemporaryDirectory(prefix='cd458b1-http-',dir='/var/tmp') as temp:
            h.verify_https(a.subscription_host,'127.0.0.1',token,hashes,value,Path(temp))
        actual=json.loads(json.dumps(pilot.protected(p,b)));verify_renewal(p,actual)
        expected=h.expected_snapshot(accepted['protected'],old_header,raw)
        # An idle successful scheduled certificate check may update its own
        # timestamps. Still compare certificate pointer/content and all other
        # protected service/PID/firewall/metadata fingerprints.
        pilot.compare({k:v for k,v in expected.items() if k!='renewal'},
                      {k:v for k,v in actual.items() if k!='renewal'})
        require({kind:ready.scheduled(p,kind,int(time.time())) for kind in events}==events,'timer advanced during audit; retry read-only')
        require(u.read_state()==s and pilot.owned_meter(u,m,a.interface)==record,'ledger/meter changed during audit')
        require(set(x.name for x in DATA.iterdir())==ready.NAMES|{'quota-policy.json'} and p.run('getenforce').strip()==b'Enforcing','policy state or SELinux changed')
        print('PASS: exact policy and loaded meter gates; unchanged engine/SSH/Nginx PIDs; no block or resume journal',flush=True)
        print('PASS: exact ledger delta, same native counter generation, protected runtime and existing firewall unchanged',flush=True)
        print('Persisted sample: '+u.header(s),flush=True)
        print('Published metadata: '+value,flush=True)
        print('Projected native bytes:',projected,flush=True)
        print('Last natural reconciliation UTC:',time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(events['sample'][0])),flush=True)
    print('CD4.5.8B1 ORACLE SCHEDULED QUOTA AUDIT: PASS (ARMED, NOT BLOCKED)',flush=True)

def main():
    os.umask(0o077);os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin',TZ='UTC',LC_ALL='C')
    ap=argparse.ArgumentParser(description=__doc__)
    for n in ('archive','preflight','pilot','readiness','activation','header','activation-dir'):ap.add_argument('--'+n,type=Path,required=True)
    for n in ('interface','subscription-host','server'):ap.add_argument('--'+n,required=True)
    ap.add_argument('--quota-bytes',type=int,required=True);a=ap.parse_args()
    ready=None
    try:
        require(os.geteuid()==0 and sys.platform=='linux' and platform.machine()=='aarch64' and a.quota_bytes==AMOUNT,'Oracle root, ARM64, exact 10 TB required')
        blob=pinned(a.archive,ARCHIVE_SHA,32*1024*1024)
        import importlib.util
        def load(name,path,digest):
            pinned(path,digest,1024*1024)
            spec=importlib.util.spec_from_file_location(name,path)
            mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
        pilot=load('scheduled_pilot',a.pilot,PILOT_SHA)
        ready=load('scheduled_ready',a.readiness,READY_SHA)
        act=load('scheduled_activation',a.activation,ACT_SHA)
        h=load('scheduled_header',a.header,HEADER_SHA)
        with tempfile.TemporaryDirectory(prefix='cd458b1-src-',dir='/var/tmp') as d:
            p,u,m,health,b=pilot.extract(a.archive,a.preflight,Path(d))
            u.platform_gate()
            before,accepted=evidence(u,b,act,a.activation_dir,int(time.time()))
            old=recovery_header(b,a.activation_dir,accepted['header_sha'])
            with zipfile.ZipFile(io.BytesIO(blob)) as z:
                roots={Path(n).parts[0] for n in z.namelist()};require(len(roots)==1,'invalid ZIP root')
                inspect(p,u,m,b,pilot,ready,act,h,a,z,roots.pop(),before,accepted,old)
        return 0
    except Exception as e:
        if isinstance(e,Pending) or ready is not None and isinstance(e,ready.Pending):
            print('PENDING: '+str(e),flush=True);return 2
        print('REVIEW: '+(str(e) if isinstance(e,Check) else type(e).__name__),file=sys.stderr,flush=True)
        print('Read-only audit incomplete. Do not rerun activation, restart meter, or alter policy.',file=sys.stderr,flush=True)
        return 1
if __name__=='__main__':sys.exit(main())
