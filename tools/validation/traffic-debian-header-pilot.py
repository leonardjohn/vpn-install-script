#!/usr/bin/env python3
"""Publish first Debian subscription usage header; validate exact scoped change.

Only the existing ledger and three token-protected Nginx aliases may change.
Uses exact released usage.publish(), no meter recreation, timers or enforcement.
Client mode verifies actual direct public HTTPS, body digests and all eight nodes.
"""
import argparse
import copy
import hashlib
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
LIVE_SHA='090aa999edec5dbd2fef9ccd69bf5b551250bbfa796d81a7658e377fd5af4d9b'
CLIENT_SHA='58987b53e603f321664adbe6e91b14978a8705d56d0098312a4c12c472f726f8'
PROFILES=('mihomo.yaml','shadowrocket.txt','v2rayng.txt')
NGINX='/etc/nginx/conf.d/vpn-deploy.conf'
HEADER=re.compile(r'upload=([0-9]+); download=([0-9]+); total=([0-9]+)')
class Check(ValueError):pass
def require(ok,msg):
    if not ok:raise Check(msg)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def load_pinned(path,digest):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and 0<st.st_size<1024*1024,'unsafe validation module')
        raw=f.read(1024*1024)
    require(sha(raw)==digest,'validation module digest mismatch')
    spec=importlib.util.spec_from_file_location('header_accept_'+path.stem,path)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod

def validated_header(value,quota):
    m=HEADER.fullmatch(value)
    require(m is not None,'invalid expected header')
    up,down,total=map(int,m.groups())
    require(0<total<=2**63-1 and total==quota and 0<=up+down<total,'unexpected allowance, overflow or exhausted quota')
    return value

def dac_xattrs(path):
    st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1,'unsafe Nginx file')
    return (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode),
            {k:os.getxattr(path,k,follow_symlinks=False).hex() for k in os.listxattr(path,follow_symlinks=False)})

def expected_snapshot(initial,raw,new):
    # Only the Nginx SHA may change. Service masters/PIDs, policy, interfaces,
    # certificate, DNS, management metadata, all other files must match.
    result=copy.deepcopy(initial)
    require(result['host']['protected'][NGINX]==sha(raw),'before config hash mismatch')
    require(result['runtime']['protected'][NGINX]['sha256']==sha(raw),'before runtime hash mismatch')
    result['host']['protected'][NGINX]=sha(new)
    result['runtime']['protected'][NGINX]['sha256']=sha(new)
    return result

def verify_dump(before,after,old,new):
    require(before.count(old)==1 and after.count(new)==1 and after.replace(new,old,1)==before,
            'effective Nginx configuration changed beyond the three expected headers')

def check_meter_files(pilot,p,after=False):
    if not after:
        pilot.no_enforcement(p)
    else:
        require(not os.path.lexists('/opt/vpn-toolkit-traffic'),'unexpected installed timer program')
        for unit in p.ADDED_UNITS:
            require(p.load_state(unit)=='not-found' and not os.path.lexists('/etc/systemd/system/'+unit)
                    and not os.path.lexists('/etc/systemd/system/'+unit+'.d'),'unexpected traffic unit')
        for unit in ('xray.service','sing-box.service'):
            require(not os.path.lexists('/etc/systemd/system/'+unit+'.d/90-vpn-toolkit-traffic-quota.conf'),'unexpected quota gate')
    expected={'lock','usage.json','port-meter.json'}
    if after:expected.add('nginx-original.conf')
    require(set(x.name for x in pilot.DATA.iterdir())==expected,'unexpected meter directory contents')

def check_private(pilot,usage,after=False):
    usage.safe_dir(pilot.DATA)
    require(stat.S_IMODE(pilot.DATA.lstat().st_mode)==0o700,'unexpected private ledger directory mode')
    names={'lock','usage.json','port-meter.json'}
    if after:names.add('nginx-original.conf')
    require(set(x.name for x in pilot.DATA.iterdir())==names,'unexpected private ledger inventory')
    for name in names:
        _,st=usage.regular(pilot.DATA/name,True)
        require(st.st_uid==st.st_gid==0 and stat.S_IMODE(st.st_mode)==0o600,
                'unexpected root-only ledger metadata')

def request(host,address,path,method,work):
    # Token stays in the HTTPS URL on stdin, not command arguments or logs.
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]+[A-Za-z0-9]',host) is not None,'invalid subscription host')
    require(re.fullmatch(r'/(?:[a-f0-9]{64}/(?:mihomo\.yaml|shadowrocket\.txt|v2rayng\.txt))?',path) is not None,'invalid subscription path')
    require(method in ('GET','HEAD'),'unexpected HTTP method')
    url=f'https://{host}:8448{path}'
    h=work/'headers'; b=work/'body'
    for x in (h,b):x.unlink(missing_ok=True)
    cmd=['curl','-q','--silent','--show-error','--proto','=https','--noproxy','*','--ipv4','--http1.1',
         '--connect-timeout','8','--max-time','15','--max-filesize','2097152',
         '--dump-header',str(h),'--output',str(b),'--write-out','%{http_code} %{remote_ip}']
    if address=='127.0.0.1':cmd+=['--resolve',f'{host}:8448:127.0.0.1']
    if method=='HEAD':cmd+=['--head']
    cmd+=['--config','-']
    r=subprocess.run(cmd,input=('url = "'+url+'"\n').encode(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
    require(r.returncode==0,'verified HTTPS request failed')
    fields=r.stdout.decode('ascii').split()
    require(len(fields)==2 and fields[1]==address and re.fullmatch('[0-9]{3}',fields[0]),'unexpected HTTPS status or endpoint IP')
    headers=h.read_bytes()
    blocks=[block for block in re.split(rb'\r?\n\r?\n',headers) if block.startswith(b'HTTP/')]
    require(len(blocks)==1,'unexpected multiple HTTP responses')
    lines=blocks[0].decode('iso-8859-1').splitlines()
    require(lines[0].split()[1]==fields[0],'HTTP status mismatch')
    values=[line.split(':',1)[1].strip() for line in lines[1:] if line.lower().startswith('subscription-userinfo:')]
    body=b.read_bytes() if b.exists() else b''
    require(len(body)<=2097152,'HTTP response too large')
    return int(fields[0]),values,body

def verify_response(result,wanted_status,wanted_header,digest=None):
    status,values,body=result
    require(status==wanted_status,'unexpected subscription status')
    require(values==([] if wanted_header is None else [wanted_header]),'missing, duplicated or mismatched usage header')
    if digest is not None:require(sha(body)==digest,'subscription body checksum mismatch')

def verify_https(host,address,token,hashes,header,work):
    require(re.fullmatch('[0-9a-f]{64}',token) is not None,'invalid subscription credential')
    require(set(hashes)==set(PROFILES),'unexpected profile checksum inventory')
    wrong='0'*64 if token!='0'*64 else '1'*64
    for name in PROFILES:
        path=f'/{token}/{name}'
        verify_response(request(host,address,path,'GET',work),200,header,hashes[name])
        verify_response(request(host,address,path,'HEAD',work),200,header)
        verify_response(request(host,address,f'/{wrong}/{name}','GET',work),404,None)
        print(f'PASS: {name} exact GET/HEAD usage header, unchanged body and wrong-token 404',flush=True)
    verify_response(request(host,address,'/','GET',work),404,None)
    print('PASS: unauthenticated root 404; no usage header',flush=True)

def capture(pilot,p,b):
    return json.loads(json.dumps(pilot.protected(p,b)))

def publish(pilot,live,p,usage,meter,backup,a):
    usage.platform_gate()
    require(platform.machine()=='x86_64','Debian 12 AMD64 only')
    pilot.quota_bytes(a.quota_bytes)
    session=live.secure_evidence(a.live_session,r'/root/vpn-cd457b-[A-Za-z0-9_]+',backup)
    start=live.read_json(usage,session/'before.json')
    end=live.read_json(usage,session/'after.json')
    require(start['pilot']==end['pilot'] and start['record']==end['record']
            and start['subscription_host']==end['subscription_host']==a.subscription_host
            and start['server']==end['server']==a.server,'live acceptance identity mismatch')
    live.positive_delta(pilot,start['ledger'],end['ledger'])
    pilot.compare(start['protected'],end['protected'])
    pilot.renewal_window(p,900)
    require(usage.next_month(int(time.time()))-int(time.time())>900,'too close to UTC month reset')
    with usage.certificate_guard():
        check_meter_files(pilot,p)
        check_private(pilot,usage)
        initial=capture(pilot,p,backup)
        live.check_pilot_baseline(pilot,end['protected'],initial)
        cfg=p.parse_env(usage.regular(usage.STATE/'server.env',True)[0]);p.validate_ports(cfg)
        require(cfg['SUBSCRIPTION_HOST']==a.subscription_host and cfg['SERVER_ADDRESS']==a.server
                and cfg['SUBSCRIPTION_PORT']=='8448','unexpected deployed endpoint')
        idx=p.check_routes(a.interface,json.loads(p.run('ip','-j','-4','route','show','default')),
                          json.loads(p.run('ip','-j','link','show')))
        p.listeners(p.run('ss','-H','-lntup'),cfg)
        current=usage.read_state()
        pilot.ledger_shape(current,a.interface,a.quota_bytes)
        require(current==end['ledger'] and current['ifindex']==idx,'ledger changed since accepted live sample')
        require(pilot.owned_meter(usage,meter,a.interface)==end['record'],'meter ownership changed')
        raw,_=usage.regular(usage.NGINX)
        token=json.loads(usage.regular(usage.STATE/'secrets/credentials.json',True)[0])['subscription_token']
        rendered=usage.render(raw.decode(),token,'upload=0; download=0; total=1')
        require(rendered!=raw.decode() and usage.render(rendered,token,None).encode()==raw,'unexpected header state')
        dump=p.run('nginx','-T');p.check_headers(dump,raw)
        require(dump.count(raw)==1,'cannot establish exact effective config bytes')
        meta=dac_xattrs(usage.NGINX)
        p.run('openssl','x509','-in','/etc/ssl/vpn/shared/fullchain.pem','-noout','-checkend','86400')
        hashes={n:initial['host']['protected']['/etc/vpn-deploy/subscriptions/'+n] for n in PROFILES}
        parent=Path(tempfile.mkdtemp(prefix='vpn-cd457c-',dir='/root'))
        backup.private_dir(parent)
        print('Private header publication evidence:',parent,flush=True)
        pilot.write(parent/'nginx-before.conf',raw)
        pilot.write_json(parent/'before.json',dict(protected=initial,ledger=current,record=end['record'],metadata=meta))
        # Verify local HTTPS before mutation, with Nginx's configured domain/SNI.
        with tempfile.TemporaryDirectory(prefix='header-http-',dir=parent) as d:
            verify_https(a.subscription_host,'127.0.0.1',token,hashes,None,Path(d))
        print('PASS: exact live acceptance baseline and pre-publication HTTPS',flush=True)
        old,sampled,record=live.existing_sample(pilot,usage,meter,a.interface,a.quota_bytes,current)
        require(old==current and record==end['record'],'sample identity mismatch')
        value=validated_header(usage.header(sampled),a.quota_bytes)
        new=usage.render(raw.decode(),token,value).encode()
        require(usage.render(new.decode(),token,None).encode()==raw,'header roundtrip mismatch')
        target=expected_snapshot(initial,raw,new)
        pilot.write_json(parent/'sampled-ledger.json',sampled)
        pilot.write(parent/'nginx-expected.conf',new)
        with usage.locked():
            require(usage.read_state()==sampled,'concurrent ledger modification')
            check_meter_files(pilot,p)
            check_private(pilot,usage)
            require(pilot.owned_meter(usage,meter,a.interface)==record,'meter changed before publication')
            pilot.compare(initial,capture(pilot,p,backup))
            require(usage.regular(usage.NGINX)[0]==raw and dac_xattrs(usage.NGINX)==meta,'Nginx baseline changed')
            try:
                print('========== PUBLISH HEADER AND GRACEFULLY RELOAD NGINX ==========',flush=True)
                usage.publish(sampled)
                require(usage.regular(usage.NGINX)[0]==new,'on-disk config differs from exact render')
                require(usage.regular(pilot.DATA/'nginx-original.conf',True)[0]==raw,'initial backup bytes mismatch')
                require(dac_xattrs(usage.NGINX)==meta,'Nginx ownership, mode or xattrs changed')
                verify_dump(dump,p.run('nginx','-T'),raw,new)
                check_meter_files(pilot,p,True)
                check_private(pilot,usage,True)
                # Reload may be asynchronous: give workers a short time to read
                # the config, then use a fresh TLS connection for every request.
                time.sleep(2)
                with tempfile.TemporaryDirectory(prefix='header-http-',dir=parent) as d:
                    verify_https(a.subscription_host,'127.0.0.1',token,hashes,value,Path(d))
                require(usage.read_state()==sampled and pilot.owned_meter(usage,meter,a.interface)==record,'ledger or meter changed')
                p.listeners(p.run('ss','-H','-lntup'),cfg)
                final=capture(pilot,p,backup)
                pilot.compare(target,final)
                pilot.write_json(parent/'after.json',dict(protected=final,ledger=sampled,record=record,header=value))
            except BaseException:
                # Only revert our exact expected config, not a foreign edit.
                # A release-level publication failure already attempts its own
                # rollback; do not automatically overwrite an unknown config.
                try:
                    actual=usage.regular(usage.NGINX)[0]
                    if actual==new and dac_xattrs(usage.NGINX)==meta and usage.regular(pilot.DATA/'nginx-original.conf',True)[0]==raw:
                        usage.publish(sampled,remove=True)
                        require(usage.regular(usage.NGINX)[0]==raw and dac_xattrs(usage.NGINX)==meta,'rollback bytes or metadata mismatch')
                        p.check_headers(p.run('nginx','-T'),raw)
                        with tempfile.TemporaryDirectory(prefix='header-http-',dir=parent) as d:
                            verify_https(a.subscription_host,'127.0.0.1',token,hashes,None,Path(d))
                        print('ROLLBACK VERIFIED: original headerless config and local HTTPS; ledger and private backup retained',flush=True)
                    elif actual==raw:
                        print('REVIEW: original on-disk config present; reload/runtime requires inspection',flush=True)
                    else:print('REVIEW: unexpected Nginx file; refusing to overwrite',flush=True)
                except Exception:print('REVIEW: rollback verification incomplete; retain evidence',flush=True)
                raise
        print('PASS: only three header directives added; Nginx master and engine PIDs, all other files and firewall unchanged')
        print('PASS: headerless private backup, ownership/modes/xattrs and exact effective config; no quota or traffic timers')
        print('Published metadata: '+value,flush=True)
        print('CD4.5.7C DEBIAN HEADER PUBLICATION: PASS',flush=True)

def client_module(archive,dest):
    raw=archive.read_bytes();require(sha(raw)==ARCHIVE_SHA,'archive digest mismatch')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries=[n for n in z.namelist() if n.endswith('/tools/validation/client-acceptance.py')]
        require(len(entries)==1,'unexpected released client member')
        data=z.read(entries[0])
    require(sha(data)==CLIENT_SHA,'client module digest mismatch')
    target=dest/'client.py'
    with target.open('xb') as f:f.write(data)
    return load_pinned(target,CLIENT_SHA)

def client(a):
    import ipaddress
    require(sys.platform=='darwin' and os.geteuid()!=0,'ordinary Mac account required')
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}',a.host) is not None,'invalid SSH alias')
    require(str(ipaddress.IPv4Address(a.egress_ip))==a.egress_ip and a.egress_ip!='127.0.0.1','invalid external IPv4')
    value=validated_header(a.expected_header,a.quota_bytes)
    work=Path(tempfile.mkdtemp(prefix='vpn-header-acceptance-',dir=Path.home()))
    print('Private client acceptance directory:',work,flush=True)
    m=client_module(a.archive,work)
    m.HOST,m.SERVER,m.IP,m.SSH_HOST,m.SUB_PORT,m.USE_SUDO,m.EXPECTED_USAGE_TOTAL=(
        a.subscription_host,a.server,a.egress_ip,a.host,8448,False,a.quota_bytes)
    urls,hashes=m.get_ssh_metadata()
    token=next(iter(urls.values())).split('/')[-2]
    with tempfile.TemporaryDirectory(prefix='http-',dir=work) as d:
        verify_https(a.subscription_host,a.egress_ip,token,hashes,value,Path(d))
    profile=m.check_exports(work,urls,hashes)
    core=m.select_core(a.mihomo)
    require(core is not None,'existing Mihomo binary unavailable')
    require(m.test_core(work,profile,core),'isolated VPN client acceptance failed')
    print('PASS: exact public usage metadata; three profile bodies; all eight nodes and SS UDP relay',flush=True)
    print('CD4.5.7C EXTERNAL HTTPS AND VPN ACCEPTANCE: PASS',flush=True)

def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='phase',required=True)
    for name in ('publish','client'):
        p=sub.add_parser(name)
        p.add_argument('--archive',type=Path,required=True)
        p.add_argument('--quota-bytes',type=int,required=True)
        p.add_argument('--subscription-host',required=True);p.add_argument('--server',required=True)
        if name=='publish':
            for key in ('preflight','pilot','live','live-session'):p.add_argument('--'+key,type=Path,required=True)
            p.add_argument('--interface',required=True);p.add_argument('--apply',action='store_true',required=True)
        else:
            p.add_argument('--host',required=True);p.add_argument('--egress-ip',required=True)
            p.add_argument('--expected-header',required=True);p.add_argument('--mihomo',required=True)
    a=parser.parse_args()
    try:
        if a.phase=='client':client(a)
        else:
            require(os.geteuid()==0 and sys.platform=='linux','Linux root required')
            os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin',LC_ALL='C',TZ='UTC')
            live=load_pinned(a.live,LIVE_SHA);pilot=live.load_pilot(a.pilot)
            with tempfile.TemporaryDirectory(prefix='cd457c-src-',dir='/var/tmp') as d:
                p,u,m,h,b=pilot.extract(a.archive,a.preflight,Path(d))
                publish(pilot,live,p,u,m,b,a)
        return 0
    except Check as e:print('STOP: '+str(e),file=sys.stderr,flush=True)
    except Exception as e:print('STOP: header acceptance incomplete ('+type(e).__name__+'); inspect privately, do not rerun publication blindly.',file=sys.stderr,flush=True)
    return 1
if __name__=='__main__':sys.exit(main())
