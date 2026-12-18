#!/usr/bin/env python3
"""Safe Cloudflare wildcard-DNS registration for VPN Deployment Toolkit."""
from __future__ import annotations
import argparse, errno, fcntl, ipaddress, json, os, re, secrets, stat, sys, tempfile, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

API = 'https://api.cloudflare.com/client/v4'
OWNER = 'vpn-deployment-toolkit:v1'
PROTOCOLS = ('reality','xhttp','anytls','hy2','tuic','ss','trojan','vmess','sub','web')
DEFAULT_STATE = Path('/etc/vpn-dns')

class DNSError(RuntimeError): pass

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect so bearer credentials stay on the fixed API origin."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def slug(value: str, field: str) -> str:
    value = value.strip().lower().replace('_','-')
    if not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?', value):
        raise DNSError(f'Invalid {field} slug: {value!r}')
    return value

def read_token(path: Path) -> str:
    """Read a root-owned token through a validated, non-following descriptor."""
    nofollow = getattr(os, 'O_NOFOLLOW', None)
    if nofollow is None:
        raise DNSError('This platform lacks O_NOFOLLOW; refusing an unsafe token file.')
    flags = os.O_RDONLY | nofollow | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_NONBLOCK', 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise DNSError('Token file must be a regular non-symlink file.') from None
        raise DNSError(f'Cannot securely open token file: {exc.strerror or type(exc).__name__}') from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077 or st.st_nlink != 1:
            raise DNSError('Token file must be root-owned, regular, mode 0600 or stricter, and have one hard link.')
        with os.fdopen(os.dup(fd), 'r', encoding='utf-8') as stream:
            data = stream.read(65537)
        if len(data) > 65536:
            raise DNSError('Token file exceeds the 64 KiB size limit.')
    finally:
        os.close(fd)
    token = ''
    for line in data.splitlines():
        line=line.strip()
        if line.startswith('CF_Token=') or line.startswith('CLOUDFLARE_API_TOKEN='):
            token=line.split('=',1)[1].strip().strip('"\'')
    if not token: raise DNSError('Token file must define CF_Token=...')
    return token

class Cloudflare:
    def __init__(self, token):
        self.token = token
        # Production API destination is fixed. Never route a privileged token
        # to an environment-controlled endpoint.
        self.base = API
    def request(self, method, path, payload=None):
        data=None if payload is None else json.dumps(payload).encode()
        req=urllib.request.Request(self.base+path,data=data,method=method,headers={'Authorization':'Bearer '+self.token,'Content-Type':'application/json','User-Agent':'vpn-deployment-toolkit/vpn-dns'})
        try:
            # Do not use urlopen's default redirect-following opener for a request
            # carrying a privileged bearer token. A 3xx response must fail closed.
            opener = urllib.request.build_opener(_NoRedirectHandler())
            with opener.open(req,timeout=12) as resp: obj=json.loads(resp.read())
        except urllib.error.HTTPError as e:
            # HTTPError normally carries a response stream, but test doubles and
            # some transport failures may not. Error reporting must never mask
            # the original HTTP status (especially a refused 3xx redirect).
            try:
                raw_body = e.read(2048)
                body = raw_body.decode('utf-8', 'replace') if isinstance(raw_body, bytes) else ''
            except Exception:
                body = ''
            raise DNSError(f'Cloudflare API HTTP {e.code}: {body[:300]}') from None
        except Exception as e: raise DNSError(f'Cloudflare API request failed: {type(e).__name__}') from None
        if not obj.get('success'): raise DNSError('Cloudflare API rejected request: '+ '; '.join(x.get('message','error') for x in obj.get('errors',[])[:3]))
        return obj.get('result')
    def zone(self, name):
        rows=self.request('GET','/zones?name='+urllib.parse.quote(name)+'&status=active')
        exact=[z for z in rows if z.get('name','').lower()==name.lower()]
        if len(exact)!=1: raise DNSError('Expected exactly one active Cloudflare zone matching the domain.')
        return exact[0]
    def records(self, zone_id, name):
        return self.request('GET',f'/zones/{zone_id}/dns_records?type=A&name='+urllib.parse.quote(name))
    def create(self, zone_id, body): return self.request('POST',f'/zones/{zone_id}/dns_records',body)
    def update(self, zone_id, record_id, body): return self.request('PUT',f'/zones/{zone_id}/dns_records/{record_id}',body)
    def delete(self, zone_id, record_id): return self.request('DELETE',f'/zones/{zone_id}/dns_records/{record_id}')

def atomic_json(path: Path, obj):
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True); os.chmod(path.parent,0o700)
    fd,tmp=tempfile.mkstemp(prefix='.registration.',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f: json.dump(obj,f,indent=2,sort_keys=True); f.write('\n'); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp,0o600); os.replace(tmp,path)
        d=os.open(path.parent,os.O_DIRECTORY); os.fsync(d); os.close(d)
    finally:
        try: os.unlink(tmp)
        except FileNotFoundError: pass

def read_manifest(path):
    if path.is_symlink() or not path.exists(): raise DNSError('No local DNS registration manifest found.')
    st=path.stat()
    if st.st_uid != 0 or st.st_mode & 0o077: raise DNSError('Manifest must be root-owned and mode 0600.')
    try: return json.loads(path.read_text())
    except Exception: raise DNSError('Manifest is invalid JSON.') from None

def discover_oci_region(opener=None):
    # IMDSv2 only. No redirects, short timeouts, and never print metadata payloads.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*a,**k): return None
    op=opener or urllib.request.build_opener(NoRedirect())
    req=urllib.request.Request('http://169.254.169.254/opc/v2/instance/',headers={'Authorization':'Bearer Oracle'})
    try:
        with op.open(req,timeout=2) as r: data=json.loads(r.read(65536))
    except Exception: raise DNSError('OCI IMDSv2 region discovery failed; specify --region explicitly.') from None
    region=data.get('canonicalRegionName') or data.get('region')
    if not isinstance(region,str) or not region.strip(): raise DNSError('OCI metadata did not contain a valid region; specify --region.')
    return region.strip().lower()

def verify_dns(name, expected, attempts=5, opener=None):
    op=opener or urllib.request.build_opener()
    endpoints=('https://cloudflare-dns.com/dns-query','https://dns.google/resolve')
    last=[]
    for attempt in range(attempts):
        ok=[]; last=[]
        for endpoint in endpoints:
            try:
                url=endpoint+'?'+urllib.parse.urlencode({'name':name,'type':'A'})
                req=urllib.request.Request(url,headers={'Accept':'application/dns-json','User-Agent':'vpn-dns/1'})
                with op.open(req,timeout=5) as resp: obj=json.loads(resp.read(32768))
                answers={x.get('data') for x in obj.get('Answer',[]) if x.get('type')==1}
                if expected in answers: ok.append(endpoint)
                else: last.append(endpoint+' did not return expected A record')
            except Exception: last.append(endpoint+' query failed')
        if len(ok)==2: return True
        if attempt+1<attempts: time.sleep(min(2**attempt,8))
    raise DNSError('DNS propagation not verified by both independent recursive resolvers: '+'; '.join(last))

def discover_public_ip():
    values=[]
    for url in ('https://api.ipify.org','https://checkip.amazonaws.com'):
        try:
            req=urllib.request.Request(url,headers={'User-Agent':'vpn-dns/1'})
            with urllib.request.urlopen(req,timeout=5) as r: values.append(str(ipaddress.ip_address(r.read(128).decode().strip())))
        except Exception: continue
    if len(values)<2 or values[0]!=values[1]: raise DNSError('Could not independently confirm public IPv4; provide --public-ip explicitly.')
    if ipaddress.ip_address(values[0]).version != 4: raise DNSError('Only public IPv4 registration is supported in this release.')
    return values[0]

def open_operation_lock(path: Path):
    """Open and exclusively lock a root-owned regular file without following symlinks."""
    nofollow = getattr(os, 'O_NOFOLLOW', None)
    if nofollow is None:
        raise DNSError('This platform lacks O_NOFOLLOW; refusing an unsafe DNS operation lock.')
    flags = os.O_CREAT | os.O_RDWR | nofollow | getattr(os, 'O_CLOEXEC', 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise DNSError('Unsafe DNS operation lock path (symlink refused).') from None
        raise DNSError(f'Cannot securely open DNS operation lock: {exc.strerror or type(exc).__name__}') from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DNSError('DNS operation lock must be a regular file.')
        if st.st_uid != 0:
            raise DNSError('DNS operation lock must be owned by root.')
        if st.st_mode & 0o077:
            raise DNSError('DNS operation lock permissions must be 0600 or stricter.')
        if st.st_nlink != 1:
            raise DNSError('DNS operation lock must not have additional hard links.')
        lock_file = os.fdopen(fd, 'a+')
        fd = -1
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            lock_file.close()
            raise DNSError('Another DNS operation is in progress.') from None
        return lock_file
    finally:
        if fd >= 0:
            os.close(fd)


def make_parser():
    p=argparse.ArgumentParser(description='Manage toolkit-owned per-instance Cloudflare wildcard DNS.')
    p.add_argument('--state-dir',type=Path,default=Path(os.environ.get('VPN_DNS_STATE_DIR',str(DEFAULT_STATE))))
    sub=p.add_subparsers(dest='command',required=True)
    r=sub.add_parser('register'); r.add_argument('--provider',default='auto'); r.add_argument('--region',default='auto'); r.add_argument('--domain',required=True); r.add_argument('--public-ip'); r.add_argument('--token-file',type=Path,required=True); r.add_argument('--instance-id'); r.add_argument('--dry-run',action='store_true')
    u=sub.add_parser('update'); u.add_argument('--public-ip'); u.add_argument('--token-file',type=Path,required=True); u.add_argument('--dry-run',action='store_true')
    for name in ('status','verify'): sub.add_parser(name)
    c=sub.add_parser('configure', help='Apply registered instance hostnames to a deployment config')
    c.add_argument('--config', type=Path, required=True)
    c.add_argument('--dry-run', action='store_true')
    sub.choices['verify'].add_argument('--token-file',type=Path)
    d=sub.add_parser('unregister'); d.add_argument('--token-file',type=Path,required=True); d.add_argument('--confirm',action='store_true'); d.add_argument('--dry-run',action='store_true')
    return p

def main(argv=None):
    a=make_parser().parse_args(argv); manifest_path=a.state_dir/'registration.json'
    try:
        if a.command in ('register','update','unregister'):
            if os.geteuid()!=0: raise DNSError('DNS mutations require root (sudo).')
            a.state_dir.mkdir(mode=0o700,parents=True,exist_ok=True); os.chmod(a.state_dir,0o700)
            lock_path=a.state_dir/'operation.lock'
            lock_file=open_operation_lock(lock_path)
        if a.command=='status':
            m=read_manifest(manifest_path); print(json.dumps({k:v for k,v in m.items() if k not in ('token','secret')},indent=2)); return 0
        if a.command=='configure':
            m=read_manifest(manifest_path)
            if m.get('state') != 'registered': raise DNSError('DNS registration is not in registered state.')
            namespace=m.get('namespace','')
            if not namespace or namespace != f"{m.get('instance_id')}.{m.get('region')}.{m.get('provider')}.{m.get('zone_name')}":
                raise DNSError('Registration manifest namespace is inconsistent; refusing configuration.')
            config=a.config
            if config.is_symlink() or not config.is_file(): raise DNSError('Config must be an existing regular non-symlink file.')
            values={'SERVER_ADDRESS':f'reality.{namespace}','REALITY_SNI':f'web.{namespace}',
                    'TLS_CERT_HOST':f'web.{namespace}','SUBSCRIPTION_HOST':f'sub.{namespace}',
                    'BASE_DOMAIN':m['zone_name']}
            lines=config.read_text().splitlines()
            found=set(); out=[]
            for line in lines:
                stripped=line.strip()
                if stripped and not stripped.startswith('#') and '=' in stripped:
                    key=stripped.split('=',1)[0].strip()
                    if key in values:
                        out.append(f'{key}={values[key]}'); found.add(key); continue
                out.append(line)
            for key,value in values.items():
                if key not in found: out.append(f'{key}={value}')
            print('Proposed managed hostnames:')
            for key,value in values.items(): print(f'{key}={value}')
            if a.dry_run: print('DRY RUN: config not changed.'); return 0
            if os.geteuid()!=0: raise DNSError('Applying managed hostnames requires root (sudo).')
            backup=config.with_name(config.name+'.pre-vpn-dns.bak')
            if backup.exists() or backup.is_symlink(): raise DNSError(f'Backup already exists: {backup}; refusing overwrite.')
            import shutil as _shutil
            _shutil.copy2(config,backup)
            fd,tmp=tempfile.mkstemp(prefix='.vpn-dns-config.',dir=config.parent)
            try:
                with os.fdopen(fd,'w') as stream:
                    stream.write('\n'.join(out)+'\n'); stream.flush(); os.fsync(stream.fileno())
                os.chmod(tmp,stat.S_IMODE(config.stat().st_mode)); os.replace(tmp,config)
            finally:
                try: os.unlink(tmp)
                except FileNotFoundError: pass
            print(f'PASS: Updated {config}; original preserved at {backup}')
            return 0
        if a.command=='verify':
            m=read_manifest(manifest_path)
            if a.token_file:
                cf=Cloudflare(read_token(a.token_file))
                rows=cf.records(m['zone_id'],m['record_name'])
                if not any(x.get('id')==m['record_id'] and x.get('comment')==m['owner_marker'] and x.get('proxied') is False and x.get('content')==m['content'] for x in rows): raise DNSError('Cloudflare ownership/value verification failed.')
            verify_dns(m['record_name'].replace('*','probe'),m['content'])
            print(f"Manifest: PASS\nCloudflare ownership: {'PASS' if a.token_file else 'not checked (no --token-file)'}\nDNS recursive resolvers: PASS (Cloudflare DNS and Google Public DNS)\nNamespace: {m['namespace']}\nWildcard: {m['record_name']}\nExpected IPv4: {m['content']}\nCloudflare record ID: {m['record_id']}"); return 0
        if os.geteuid()!=0: raise DNSError('DNS mutations require root (sudo).')
        token=read_token(a.token_file); cf=Cloudflare(token)
        if a.command=='register':
            domain=a.domain.lower().rstrip('.')
            if not re.fullmatch(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',domain): raise DNSError('Invalid domain name.')
            provider=('oracle' if a.provider=='auto' and Path('/etc/oracle-release').exists() else a.provider)
            if provider=='auto': raise DNSError('Provider auto-detection is currently supported only for OCI; specify --provider.')
            provider=slug(provider,'provider')
            region_raw=discover_oci_region() if a.region=='auto' and provider=='oracle' else a.region
            if region_raw=='auto': raise DNSError('Specify --region; this provider has no implemented metadata adapter.')
            region=slug(region_raw.replace('_','-'),'region')
            iid=slug(a.instance_id,'instance-id') if a.instance_id else f"{provider[:2]}-{secrets.token_hex(4)}"
            ip=str(ipaddress.ip_address(a.public_ip)) if a.public_ip else discover_public_ip()
            if ipaddress.ip_address(ip).version!=4 or not ipaddress.ip_address(ip).is_global: raise DNSError('Public IPv4 address required; private/loopback addresses are refused.')
            namespace=f'{iid}.{region}.{provider}.{domain}'; name='*.'+namespace
            if manifest_path.exists():
                old=read_manifest(manifest_path)
                if old.get('zone_name')==domain and old.get('provider')==provider and old.get('region')==region and old.get('state')=='registered':
                    existing=cf.records(old['zone_id'],old['record_name'])
                    if any(x.get('id')==old.get('record_id') and x.get('comment')==old.get('owner_marker') and x.get('content')==old.get('content') and x.get('proxied') is False for x in existing):
                        print(f"PASS: Already registered {old['record_name']} -> {old['content']} (idempotent)."); return 0
                    raise DNSError('Existing local registration no longer matches the Cloudflare record; refusing to recreate or adopt.')
                raise DNSError('A different local registration already exists; unregister or migrate it explicitly.')
            zone=cf.zone(domain); rows=cf.records(zone['id'],name)
            if rows: raise DNSError('DNS record already exists. Registration will not adopt or overwrite an existing record.')
            reg=secrets.token_hex(16); body={'type':'A','name':name,'content':ip,'ttl':1,'proxied':False,'comment':f'{OWNER}:{reg}'}
            plan={'provider':provider,'region':region,'region_raw':region_raw,'instance_id':iid,'namespace':namespace,'record_name':name,'content':ip,'proxied':False,'zone_name':domain,'registration_id':reg}
            print(json.dumps(plan,indent=2))
            if a.dry_run: print('DRY RUN: no Cloudflare mutation or manifest write.'); return 0
            answer=input('Create this DNS-only wildcard record? Type CREATE to continue: ')
            if answer!='CREATE': raise DNSError('Confirmation not received; no DNS changes made.')
            rec=cf.create(zone['id'],body)
            if rec.get('proxied') is not False or rec.get('content')!=ip or rec.get('name')!=name: raise DNSError('Cloudflare response did not match requested record; inspect zone manually.')
            try: verify_dns(name.replace('*','probe'),ip)
            except DNSError:
                # Delete only the exact just-created record with our marker.
                current=cf.records(zone['id'],name)
                if any(x.get('id')==rec.get('id') and x.get('comment')==body['comment'] and x.get('proxied') is False for x in current): cf.delete(zone['id'],rec['id'])
                raise
            manifest={**plan,'zone_id':zone['id'],'record_id':rec['id'],'record_type':'A','owner_marker':f'{OWNER}:{reg}','created_at':int(time.time()),'state':'registered'}
            atomic_json(manifest_path,manifest); print(f"PASS: Created {name} -> {ip} (DNS-only). Manifest: {manifest_path}"); return 0
        m=read_manifest(manifest_path); zone_id=m['zone_id']; name=m['record_name']; rows=cf.records(zone_id,name)
        owned=[x for x in rows if x.get('id')==m['record_id'] and x.get('comment')==m['owner_marker'] and x.get('proxied') is False]
        if len(owned)!=1: raise DNSError('Ownership conflict: exact record ID/comment/proxy state no longer matches; refusing mutation.')
        rec=owned[0]
        if a.command=='update':
            ip=str(ipaddress.ip_address(a.public_ip)) if a.public_ip else discover_public_ip()
            if ipaddress.ip_address(ip).version!=4 or not ipaddress.ip_address(ip).is_global: raise DNSError('A globally routable IPv4 address is required.')
            print(f"Update owned record {name}: {rec['content']} -> {ip}")
            if a.dry_run: print('DRY RUN: no mutation.'); return 0
            answer=input('Type UPDATE to change this owned record: ')
            if answer!='UPDATE': raise DNSError('Confirmation not received.')
            new={k:rec[k] for k in ('type','name','content','ttl','proxied','comment') if k in rec}; new['content']=ip
            updated=cf.update(zone_id,rec['id'],new)
            if updated.get('content')!=ip or updated.get('proxied') is not False: raise DNSError('Update response mismatch; manual review required.')
            try: verify_dns(name.replace('*','probe'),ip)
            except DNSError:
                current=cf.records(zone_id,name)
                if any(x.get('id')==rec['id'] and x.get('comment')==m['owner_marker'] and x.get('proxied') is False and x.get('content')==ip for x in current):
                    restore={k:rec[k] for k in ('type','name','content','ttl','proxied','comment') if k in rec}; cf.update(zone_id,rec['id'],restore)
                raise
            m['content']=ip; m['updated_at']=int(time.time()); atomic_json(manifest_path,m); print('PASS: Updated owned DNS record.'); return 0
        if a.command=='unregister':
            if not a.confirm: raise DNSError('Use --confirm and type DELETE to unregister.')
            print(f"Delete only toolkit-owned record {name} ({rec['id']})")
            if a.dry_run: print('DRY RUN: no mutation.'); return 0
            answer=input('Type DELETE to continue: ')
            if answer!='DELETE': raise DNSError('Confirmation not received.')
            cf.delete(zone_id,rec['id']); manifest_path.unlink(); print('PASS: Deleted owned DNS record and local manifest. Certificate files were not removed.'); return 0
    except (DNSError,KeyError,ValueError) as e:
        print('vpn-dns: ERROR: '+str(e),file=sys.stderr); return 2
    finally:
        if 'lock_file' in locals(): lock_file.close()
    return 2

if __name__=='__main__': raise SystemExit(main())
