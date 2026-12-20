#!/usr/bin/env python3
"""CD4.7D: scoped subscription traffic header, authenticated HTTPS acceptance."""
import argparse
import contextlib
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import sys
import time
import uuid

ROOT=Path('/opt/vpn-toolkit-traffic')
DATA=Path('/var/lib/vpn-deploy-traffic')
PUB=DATA/'subscription-publisher'
SNIP=PUB/'usage-header.conf'
UNITDIR=Path('/etc/systemd/system')
SERVICE='vpn-traffic-publish.service'
TIMER='vpn-traffic-publish.timer'
SCHEMA='cd4.7d-subscription-v1'
UNITS={
SERVICE:b'''[Unit]
Description=VPN toolkit subscription traffic header publisher
After=nginx.service vpn-traffic-sample.service

[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/bin/python3 -I -B /opt/vpn-toolkit-traffic/subscription_publisher.py refresh
TimeoutStartSec=240s
''',
TIMER:b'''[Unit]
Description=Publish VPN subscription traffic approximately every five minutes

[Timer]
OnCalendar=*-*-* *:0/5:00 UTC
AccuracySec=5s
Persistent=true
Unit=vpn-traffic-publish.service

[Install]
WantedBy=timers.target
'''
}
if __name__=='__main__':sys.path.insert(0,str(ROOT))
import traffic_runtime as rt
import usage
import billing_cycle as billing
import subscription_layout as layout

Gate=layout.Gate
require=layout.require
sha=layout.sha
PROFILES=layout.PROFILES

def encode(v):return rt.encode(v)
def persist(path,v):rt.persist(path,v)

def exclusive(path,data,mode=0o600):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'wb') as f:
        f.write(data);f.flush();os.fsync(f.fileno())
    usage.sync_dir(path.parent)

def trusted_parents(p):
    for d in p.parents:
        s=d.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'unsafe configuration parent')

def read_file(p):
    p=Path(p)
    trusted_parents(p)
    real=p.resolve(strict=True)
    trusted_parents(real)
    return usage.regular(real)[0]

def target_path(source):
    p=Path(source)
    require(p.is_absolute() and p.is_relative_to('/etc/nginx'),'outside nginx configuration tree')
    trusted_parents(p)
    real=p.resolve(strict=True)
    require(real.is_relative_to('/etc/nginx'),'target symlink leaves nginx configuration tree')
    trusted_parents(real);usage.regular(real)
    return real

def dump():
    raw=rt.command(['nginx','-T'],timeout=30)
    root,files=layout.split_dump(raw,read_file)
    return root,files

def digests(files):return {path:sha(text.encode()) for path,text in files.items()}

def master_pids():
    out={}
    for unit in ('nginx.service','xray.service','sing-box.service'):
        require(rt.command(['systemctl','is-active',unit]).strip()==b'active','core service not active')
        pid=rt.command(['systemctl','show','--property=MainPID','--value',unit]).strip()
        require(pid.isdigit() and int(pid)>0,'core service PID unavailable')
        out[unit]=int(pid)
    return out

def renewal_active():
    # No raw argv goes to output. Existing legacy acme.sh does not share a
    # toolkit lock; this check is best-effort and config/response verification
    # remains mandatory. Ignore zombie/exited processes.
    for p in Path('/proc').iterdir():
        if not p.name.isdigit() or int(p.name)==os.getpid():continue
        try:raw=(p/'cmdline').read_bytes()[:16384]
        except (OSError,PermissionError):continue
        if any(b'acme.sh' in x or b'certificates.py' in x for x in raw.split(b'\0') if len(x)<1024):
            return True
    return False

@contextlib.contextmanager
def renewal_guard(c):
    path=Path('/etc/vpn-deploy/certificate.lock')
    if c['adapter'].startswith('managed') and os.path.lexists(path):
        with usage.certificate_guard():
            require(not renewal_active(),'certificate process active; retry later')
            yield 'managed-certificate-lock'
    else:
        require(not renewal_active(),'certificate process active; retry later')
        yield 'active-process-check-only'

@contextlib.contextmanager
def publication_lock():
    rt.secure_dir(DATA)
    fd=os.open(DATA/'subscription-publication.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    with os.fdopen(fd,'rb+') as f:
        s=os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o077,'unsafe publication lock')
        fcntl.flock(f,fcntl.LOCK_EX)
        yield

def meter_gate(expected_hashes=None,policy=None):
    c=rt.config()
    state=rt.load(DATA/'installed.json')
    require(state.get('schema')=='cd4.7c-install-v1','existing CD4.7C meter required')
    hashes=state.get('source_hashes')
    require(isinstance(hashes,dict) and set(hashes)=={'deployment','billing_cycle','port_meter','usage','traffic_runtime'},'unexpected meter source inventory')
    if expected_hashes is not None:require(hashes==expected_hashes,'installed CD4.7C identity differs')
    for name,digest in hashes.items():
        require(re.fullmatch(r'[0-9a-f]{64}',digest) and sha(usage.regular(ROOT/(name+'.py'),True)[0])==digest,'installed meter file changed')
    if policy is not None:require(c['policy']==policy,'fleet policy mismatch')
    require(rt.command(['systemctl','is-active','vpn-traffic-sample.timer']).strip()==b'active','meter timer not active')
    for n in ('quota-policy.json','quota.blocked','quota-journal.json'):
        require(not os.path.lexists(DATA/n),'unexpected quota enforcement state')
    return c

def header(s):
    return billing.header(s)

def recent_ledger(c):
    s=rt.read_ledger(c)
    require(0<=int(time.time())-s['last_sample']<=180,'traffic ledger sample stale; inspect CD4.7C sampler')
    return s

def reset_archives(c):
    # Report verified history without disclosing filename, previous counters
    # or credential/configuration bytes. Do not require a prior reset.
    directory=DATA/'manual-resets'
    rt.secure_dir(directory)
    verified=0
    for p in sorted(directory.iterdir()):
        if not re.fullmatch(r'[0-9]+-[0-9a-f-]{36}\.json',p.name):continue
        a=rt.load(p)
        require(a.get('schema')==rt.SCHEMA,'unexpected archive schema')
        previous=billing.validate(a['previous']);replacement=billing.validate(a['replacement'])
        require(previous['policy']==replacement['policy']==c['policy'] and previous['period_end']==replacement['period_end']
                and replacement['upload']==replacement['download']==0 and replacement['started']==a['reset_at']
                and replacement['last_sample']==a['reset_at'],'invalid reset archive')
        verified+=1
    return verified

def snippet(value):
    require(re.fullmatch(r'upload=[0-9]+; download=[0-9]+; total=[0-9]+',value),'invalid usage header')
    return ('add_header Subscription-Userinfo "'+value+'";\n').encode()

class LocalTLS(http.client.HTTPSConnection):
    def connect(self):
        self.sock=socket.create_connection(('127.0.0.1',self.port),self.timeout)
        try:self.sock=self._context.wrap_socket(self.sock,server_hostname=self.host)
        except BaseException:
            self.sock.close();raise

def request(host,port,path,method='GET'):
    require(layout.DNS.fullmatch(host) and type(port) is int and 1<=port<=65535,'invalid probe endpoint')
    require(method in ('GET','HEAD') and (path=='/' or layout.LOCATION.fullmatch(path)),'invalid probe path')
    # No DNS connection, proxy, credential output, redirects, or TLS bypass.
    con=LocalTLS(host,port,timeout=5,context=ssl.create_default_context(cafile='/etc/ssl/certs/ca-certificates.crt'))
    try:
        con.request(method,path,headers={'User-Agent':'vpn-toolkit-subscription-check/1','Accept-Encoding':'identity','Connection':'close'})
        resp=con.getresponse()
        fields=resp.getheaders()
        body=resp.read(2*1024*1024+1)
        require(len(body)<=2*1024*1024,'subscription probe body too large')
        usage_values=[];other=[]
        for key,value in fields:
            key=key.lower()
            if key=='subscription-userinfo':usage_values.append(value)
            elif key in ('date','age','expires'):other.append((key,'<volatile>'))
            else:other.append((key,value))
        return {'status':resp.status,'header':usage_values,'others':sorted(other),'body_sha':sha(body)}
    finally:con.close()

def denied_request(host,port,path):
    try:return request(host,port,path)
    except http.client.RemoteDisconnected:
        # Nginx return 444 closes an already TLS-verified connection without
        # an HTTP response. Only allow this for unauthenticated paths.
        return {'status':444,'header':[],'others':[],'body_sha':sha(b'')}

def probe(plan,port,expected=None):
    result={}
    token=plan['token'];wrong='0'*len(token) if token!='0'*len(token) else '1'*len(token)
    for host in plan['hosts']:
        for name in PROFILES:
            for method in ('GET','HEAD'):
                r=request(host,port,f'/{token}/{name}',method)
                require(r['status']==200 and len(r['header'])<=1,'authorized subscription response failed')
                if expected is not None:require(r['header']==[expected],'expected subscription header not present exactly once')
                require(method!='GET' or r['body_sha']!=sha(b''),'empty authorized profile')
                result[(host,name,method)]=r
            r=denied_request(host,port,f'/{wrong}/{name}')
            require(r['status'] in (403,404,444) and not r['header'],'wrong-token response not protected')
            result[(host,name,'wrong')]=r
        r=denied_request(host,port,'/')
        require(not r['header'],'usage header returned outside authorized profiles')
        result[(host,'/','GET')]=r
    return result

def compare(before,after):
    require(before.keys()==after.keys(),'probe endpoints changed')
    for key,a in before.items():
        b=after[key]
        require({k:v for k,v in a.items() if k!='header'}=={k:v for k,v in b.items() if k!='header'},'subscription body/status or unrelated response headers changed')
        if key[1]=='/' or key[2]=='wrong':require(a['header']==b['header']==[],'unauthorized response changed')

def verify_old_headers(before,plan):
    if plan.get('existing_usage_headers_replaced',0)==0:
        require(all(not x['header'] for x in before.values()),'unexpected existing runtime usage header')

def reload_nginx(pids):
    require(master_pids()==pids,'service master changed before reload')
    require(not renewal_active(),'certificate process active before reload')
    rt.command(['nginx','-t'])
    rt.command(['systemctl','reload','nginx.service'],timeout=30)
    require(master_pids()==pids,'core master PID changed after reload')

def post_probe(plan,port,expected,before):
    # systemctl reload can return before new workers accept requests
    for i in range(5):
        try:
            post=probe(plan,port,expected)
            compare(before,post)
            return post
        except (Gate,OSError,http.client.HTTPException,ssl.SSLError):
            if i==4:raise Gate('post-reload HTTPS verification failed')
            time.sleep(1)

def state_load():
    rt.secure_dir(PUB)
    s=rt.load(PUB/'state.json')
    require(s.get('schema')==SCHEMA and s.get('committed') is True,'publisher not committed')
    require(target_path(s['source'])==Path(s['edit_path']),'nginx target symlink changed')
    return s

def check_state(s):
    root,files=dump()
    require(root==s['nginx_root'] and digests(files)==s['config_hashes'],'nginx loaded configuration drift; review required')
    require(usage.regular(SNIP,True)[0]==snippet(s['published_header']),'publisher snippet drift')
    require(usage.regular(Path(s['edit_path']))[0]==files[s['source']].encode(),'nginx target file drift')
    return files

def state_summary(s,c,ledger,action,changed,timer):
    current=header(ledger)
    return {'schema':SCHEMA,'complete':True,'action':action,'subscription_header_published':True,
            'publication_verified_loopback_tls':True,'profile_bodies_unchanged':True if changed else None,'wrong_token_protected':True,
            'existing_headers_preserved':True if changed else None,'profiles_verified':len(PROFILES),'hostname_count':len(s['hosts']),
            'published_header':s['published_header'],'published_epoch':s['published_epoch'],
            'current_ledger_header':current,'publication_current':current==s['published_header'],
            'ledger_sample_epoch':ledger['last_sample'],
            'next_reset_local':billing.overview(c['policy'],ledger['last_sample'])['period_end_local'],
            'nginx_reloaded':changed,'publisher_timer_active':timer,
            'renewal_coordination':s['renewal_coordination'],'inherited_headers_copied':s['inherited_headers_copied'],
            'existing_usage_headers_replaced':s['existing_usage_headers_replaced'],
            'quota_enforcement_authorized':False,'provider_usage_imported':False}

def update(c,action):
    s=state_load()
    require(s['port']==c['ports']['SUBSCRIPTION'] and s['policy']==c['policy'],'publisher policy drift')
    with renewal_guard(c) as coordination,rt.locked():
        ledger=recent_ledger(c)
        check_state(s)
        value=header(ledger);old=s['published_header']
        before=probe(s,s['port'],old)
        changed=False
        if action=='refresh' and value!=old:
            pids=master_pids()
            old_bytes,prior=usage.regular(SNIP,True)
            new=snippet(value)
            old_state=s.copy()
            try:
                # Snippet is the only recurring configuration change.
                require(usage.regular(SNIP,True)[0]==old_bytes==snippet(old),'snippet changed before refresh')
                persist(PUB/'refresh-transaction.json',{'schema':SCHEMA,'phase':'updating','previous_header':old,'replacement_header':value})
                usage.atomic(SNIP,new,prior)
                root,files=dump()
                hashes=s['config_hashes'].copy();hashes[str(SNIP)]=sha(new)
                require(root==s['nginx_root'] and digests(files)==hashes,'unrelated nginx config drift')
                reload_nginx(pids)
                post_probe(s,s['port'],value,before)
                _,files=dump()
                require(digests(files)==hashes,'nginx configuration drift after reload')
                s=dict(s,published_header=value,published_epoch=int(time.time()),config_hashes=hashes,renewal_coordination=coordination)
                persist(PUB/'state.json',s);changed=True
                persist(PUB/'refresh-transaction.json',{'schema':SCHEMA,'phase':'committed'})
            except (Exception,KeyboardInterrupt):
                # Do not overwrite someone else's concurrent snippet edit.
                if usage.regular(SNIP,True)[0]==new:
                    usage.atomic(SNIP,old_bytes,prior)
                    rt.command(['nginx','-t']);rt.command(['systemctl','reload','nginx.service'])
                    post_probe(old_state,old_state['port'],old,before)
                    persist(PUB/'state.json',old_state)
                    persist(PUB/'refresh-transaction.json',{'schema':SCHEMA,'phase':'rolled-back'})
                raise
        timer=rt.command(['systemctl','is-active',TIMER]).strip()==b'active'
        return state_summary(s,c,ledger,action,changed,timer)

def install(c):
    # Caller holds publisher lock, no CD4.7C file changes.
    if os.path.lexists(PUB):
        for name,data in UNITS.items():require(usage.regular(UNITDIR/name)[0]==data,'existing publisher unit changed')
        return dict(update(c,'status'),action='already-installed')
    trusted_parents(UNITDIR/SERVICE)
    for name in (SERVICE,TIMER):
        require(not os.path.lexists(UNITDIR/name),'existing publisher unit path')
        require(not os.path.lexists(UNITDIR/(name+'.d')),'existing publisher unit drop-in')
        status=rt.audit.unit(rt.audit.Probe(),name)
        require(status['load']=='not-found','existing publisher unit registration')
    with renewal_guard(c) as coordination,rt.locked():
        ledger=recent_ledger(c);archives=reset_archives(c);value=header(ledger);port=c['ports']['SUBSCRIPTION']
        root,files=dump()
        plan=layout.leaf_plan(root,files,port,str(SNIP))
        edit=target_path(plan['source'])
        prior_bytes,prior=usage.regular(edit)
        require(prior_bytes==plan['original'],'nginx target content drift')
        # Local TLS and header inheritance acceptance prior to any modification.
        before=probe(plan,port);verify_old_headers(before,plan)
        pids=master_pids()
        PUB.mkdir(mode=0o700)
        exclusive(PUB/'nginx-original.conf',prior_bytes)
        persist(PUB/'transaction.json',{'schema':SCHEMA,'phase':'backup','source':plan['source'],'original_sha256':sha(prior_bytes),'replacement_sha256':sha(plan['replacement'])})
        created=[];edited=False;attempted=False
        phase='stage'
        result={'schema':SCHEMA,'complete':False,'action':'install','subscription_header_published':False}
        try:
            exclusive(SNIP,snippet(value))
            # Repeat all loaded config hashes immediately before replacing.
            require(target_path(plan['source'])==edit and digests(dump()[1])==digests(files) and usage.regular(edit)[0]==prior_bytes,'nginx changed before edit')
            phase='scoped-config'
            persist(PUB/'transaction.json',{'schema':SCHEMA,'phase':phase,'source':plan['source'],'original_sha256':sha(prior_bytes),'replacement_sha256':sha(plan['replacement'])})
            edited=True
            usage.atomic(edit,plan['replacement'],prior)
            root2,files2=dump()
            want=digests(files);want[plan['source']]=sha(plan['replacement']);want[str(SNIP)]=sha(snippet(value))
            require(root==root2 and digests(files2)==want,'unexpected effective nginx configuration changes')
            phase='reload-and-https'
            attempted=True
            reload_nginx(pids)
            post_probe(plan,port,value,before)
            require(digests(dump()[1])==want,'nginx changed after reload')
            phase='timer'
            for name,data in UNITS.items():
                exclusive(UNITDIR/name,data,0o644);created.append(name)
            rt.command(['systemctl','daemon-reload'])
            # Enable only our newly created units. Timer may wait on this
            # publisher lock; it will see the committed state after release.
            rt.command(['systemctl','enable','--now',TIMER])
            require(rt.command(['systemctl','is-active',TIMER]).strip()==b'active','publisher timer not active')
            require(master_pids()==pids,'core master changed during installation')
            s={'schema':SCHEMA,'committed':True,'nginx_root':root,'source':plan['source'],'edit_path':str(edit),
               'token':plan['token'],'hosts':plan['hosts'],'port':port,'policy':c['policy'],'published_header':value,
               'published_epoch':int(time.time()),'config_hashes':want,'renewal_coordination':coordination,
               'inherited_headers_copied':plan['inherited_headers_copied'],'existing_usage_headers_replaced':plan['existing_usage_headers_replaced']}
            persist(PUB/'state.json',s)
            persist(PUB/'transaction.json',{'schema':SCHEMA,'phase':'committed'})
            return dict(state_summary(s,c,ledger,'install',True,True),manual_reset_archives_verified=archives)
        except (Exception,KeyboardInterrupt) as e:
            result.update(failed_phase=phase,error='publisher installation stopped')
            if isinstance(e,Gate):result['gate']=str(e)
            # Restore only exact changes from this transaction.
            rollback=True
            try:
                for name in created:require(usage.regular(UNITDIR/name)[0]==UNITS[name],'publisher unit drift')
                if TIMER in created:rt.command(['systemctl','disable','--now',TIMER])
                # Do not stop a waiting publisher service while holding lock;
                # systemctl stop terminates it without affecting other units.
                if SERVICE in created:rt.command(['systemctl','stop',SERVICE])
                for name in reversed(created):(UNITDIR/name).unlink()
                if created:rt.command(['systemctl','daemon-reload'])
                if edited:
                    observed=usage.regular(edit)[0]
                    require(target_path(plan['source'])==edit and observed in (plan['replacement'],prior_bytes),'nginx target changed; cannot restore safely')
                    if observed==plan['replacement']:usage.atomic(edit,prior_bytes,prior)
                    rt.command(['nginx','-t'])
                    if attempted:rt.command(['systemctl','reload','nginx.service']);time.sleep(0.5)
                    original=probe(plan,port)
                    compare(before,original)
                    require(all(before[k]['header']==original[k]['header'] for k in before),'old usage headers not restored')
                recovery=DATA/('subscription-recovery-'+str(uuid.uuid4()))
                persist(PUB/'transaction.json',{'schema':SCHEMA,'phase':'rolled-back'})
                PUB.rename(recovery);usage.sync_dir(DATA)
                result['backup_directory']=str(recovery)
            except (Exception,KeyboardInterrupt):
                rollback=False
                result['backup_directory']=str(PUB)
            result['rollback_complete']=rollback
            return result

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('action',choices=('refresh','status'))
    args=ap.parse_args()
    if os.geteuid()!=0:return 2
    try:
        with publication_lock():
            c=meter_gate();r=update(c,args.action)
    except (Exception,KeyboardInterrupt) as e:
        r={'schema':SCHEMA,'complete':False,'action':args.action,'error':'publisher stopped; existing meter untouched'}
        if isinstance(e,Gate):r['gate']=str(e)
    print(json.dumps(r,sort_keys=True));return 0 if r['complete'] else 1
if __name__=='__main__':sys.exit(main())
