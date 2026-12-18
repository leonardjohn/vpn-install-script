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

class APIHTTPError(DNSError):
    def __init__(self, status, message):
        self.status = status
        super().__init__(message)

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
            raise APIHTTPError(e.code, f'Cloudflare API HTTP {e.code}: {body[:300]}') from None
        except Exception as e: raise DNSError(f'Cloudflare API request failed: {type(e).__name__}') from None
        if not obj.get('success'): raise DNSError('Cloudflare API rejected request: '+ '; '.join(x.get('message','error') for x in obj.get('errors',[])[:3]))
        return obj.get('result')
    def zone(self, name):
        rows=self.request('GET','/zones?name='+urllib.parse.quote(name)+'&status=active')
        exact=[z for z in rows if z.get('name','').lower()==name.lower()]
        if len(exact)!=1: raise DNSError('Expected exactly one active Cloudflare zone matching the domain.')
        return exact[0]
    def records(self, zone_id, name):
        rows = self.request('GET',f'/zones/{zone_id}/dns_records?name='+urllib.parse.quote(name))
        return checked_rows(rows)
    def record(self, zone_id, record_id):
        try:
            result=self.request('GET', f'/zones/{zone_id}/dns_records/{record_id}')
            if not isinstance(result,dict) or result.get('id')!=record_id:
                raise DNSError('Unexpected DNS record lookup response; absence not established.')
            return result
        except APIHTTPError as exc:
            if exc.status == 404:
                return None
            raise
    def create(self, zone_id, body): return self.request('POST',f'/zones/{zone_id}/dns_records',body)
    def update(self, zone_id, record_id, body): return self.request('PUT',f'/zones/{zone_id}/dns_records/{record_id}',body)
    def delete(self, zone_id, record_id): return self.request('DELETE',f'/zones/{zone_id}/dns_records/{record_id}')

def atomic_json(path: Path, obj):
    ensure_state_dir(path.parent)
    if os.path.lexists(path):
        read_secure_json(path, 'existing DNS state file')
    fd,tmp=tempfile.mkstemp(prefix='.registration.',dir=path.parent)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,'w') as f: json.dump(obj,f,indent=2,sort_keys=True); f.write('\n'); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path)
        fsync_directory(path.parent)
    finally:
        try: os.unlink(tmp)
        except FileNotFoundError: pass

def unique_json_object(pairs):
    obj={}
    for key,value in pairs:
        if key in obj: raise ValueError('duplicate JSON key')
        obj[key]=value
    return obj


def read_secure_json(path: Path, label: str):
    """Read a root-owned private JSON file without following links or races."""
    nofollow = getattr(os, 'O_NOFOLLOW', None)
    if nofollow is None:
        raise DNSError(f'This platform lacks O_NOFOLLOW; refusing unsafe {label}.')
    try:
        fd = os.open(path, os.O_RDONLY | nofollow | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_NONBLOCK', 0))
    except FileNotFoundError:
        raise DNSError(f'No local DNS {label} found.') from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise DNSError(f'{label.capitalize()} must be a regular non-symlink file.') from None
        raise DNSError(f'Cannot securely open {label}: {exc.strerror or type(exc).__name__}') from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077 or st.st_nlink != 1:
            raise DNSError(f'{label.capitalize()} must be root-owned, regular, mode 0600 or stricter, and have one hard link.')
        if st.st_size > 1024 * 1024:
            raise DNSError(f'{label.capitalize()} exceeds the 1 MiB size limit.')
        with os.fdopen(os.dup(fd), 'r', encoding='utf-8') as stream:
            raw = stream.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise DNSError(f'{label.capitalize()} exceeds the 1 MiB size limit.')
        try:
            obj = json.loads(raw, object_pairs_hook=unique_json_object)
        except Exception:
            raise DNSError(f'{label.capitalize()} is invalid JSON.') from None
        if not isinstance(obj, dict):
            raise DNSError(f'{label.capitalize()} must contain a JSON object.')
        return obj
    finally:
        os.close(fd)

def read_manifest(path):
    validate_state_dir(path.parent)
    return validate_manifest(read_secure_json(path, 'registration manifest'))

def fsync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def unlink_durable(path: Path):
    validate_state_dir(path.parent)
    if os.path.lexists(path):
        read_secure_json(path, 'DNS state file')
        path.unlink()
        fsync_directory(path.parent)


def validate_state_dir(path: Path):
    """Reject unsafe existing directories; never change their permissions."""
    if path.resolve() != path.absolute():
        raise DNSError('DNS state directory must not traverse a symlink or noncanonical path.')
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o700:
            raise DNSError('DNS state directory must be root-owned and mode 0700.')
    finally: os.close(fd)


def ensure_state_dir(path: Path):
    """Create only the final component and durably commit its directory entry."""
    if path.parent.resolve() != path.parent.absolute():
        raise DNSError('DNS state directory parent must not traverse symlinks.')
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    else:
        fsync_directory(path.parent)
    validate_state_dir(path)


def safe_id(value, label):
    if not isinstance(value, str) or not re.fullmatch(r'[a-zA-Z0-9_-]{1,128}', value):
        raise DNSError(f'Invalid {label}.')
    return value


def valid_ip(value):
    if not isinstance(value, str):
        raise DNSError('Expected a public IPv4 string.')
    addr = ipaddress.ip_address(value)
    if addr.version != 4 or not addr.is_global or addr.is_multicast or addr.is_reserved or str(addr) != value:
        raise DNSError('Expected a canonical, globally routable IPv4 address.')
    return value


def valid_domain(value):
    if not isinstance(value, str) or not re.fullmatch(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',value):
        raise DNSError('Invalid domain name.')
    return value


def timestamp(value):
    if type(value) is not int or value < 0:
        raise DNSError('Invalid DNS transaction timestamp.')
    return value


def validate_plan(m):
    if not isinstance(m, dict):
        raise DNSError('Invalid DNS registration plan.')
    for key in ('provider','region','instance_id'):
        if not isinstance(m.get(key), str) or slug(m[key],key) != m[key]:
            raise DNSError('Invalid registration namespace component.')
    domain = valid_domain(m.get('zone_name'))
    namespace = f"{m['instance_id']}.{m['region']}.{m['provider']}.{domain}"
    if m.get('namespace') != namespace or m.get('record_name') != '*.' + namespace or len(namespace) + 8 > 253:
        raise DNSError('Registration namespace/name mismatch.')
    if not isinstance(m.get('region_raw'), str) or slug(m['region_raw'],'region') != m['region']:
        raise DNSError('Registration region mismatch.')
    valid_ip(m.get('content'))
    safe_id(m.get('registration_id'),'registration ID')
    if m.get('proxied') is not False:
        raise DNSError('Registration must be DNS-only.')
    return m


def validate_manifest(m):
    validate_plan(m)
    safe_id(m.get('zone_id'),'zone ID')
    safe_id(m.get('record_id'),'record ID')
    if m.get('owner_marker') != f"{OWNER}:{m['registration_id']}" or m.get('record_type') != 'A' or m.get('state') != 'registered':
        raise DNSError('Registration manifest ownership or record type is missing/inconsistent; manual review required.')
    timestamp(m.get('created_at'))
    if 'updated_at' in m: timestamp(m['updated_at'])
    return m


def checked_rows(rows):
    if not isinstance(rows, list) or any(not isinstance(r, dict) for r in rows):
        raise DNSError('Invalid DNS record list response.')
    return rows


def exact_owned_record(rows, record_id, owner_marker):
    rows=checked_rows(rows)
    matches = [x for x in rows if x.get('id') == record_id]
    marker_matches = [x for x in rows if x.get('comment') == owner_marker]
    if marker_matches and (len(marker_matches) != 1 or marker_matches[0].get('id') != record_id):
        raise DNSError('DNS owner marker is attached to an unexpected record; refusing mutation.')
    if not matches:
        return None
    if len(matches) != 1 or matches[0].get('comment') != owner_marker or matches[0].get('proxied') is not False:
        raise DNSError('DNS ownership conflict during transaction recovery; refusing mutation.')
    return matches[0]


def require_record(rec, m, contents=None, record_id=None):
    """Match all ownership and record identity fields, not merely the marker."""
    if not isinstance(rec, dict):
        raise DNSError('Expected DNS record is absent or invalid.')
    rid = safe_id(rec.get('id'),'record ID')
    if (rid != (record_id or m.get('record_id') or rid)
            or rec.get('comment') != m['owner_marker']
            or rec.get('name') != m['record_name']
            or rec.get('type') != 'A' or rec.get('proxied') is not False
            or rec.get('content') not in (contents if contents is not None else (m['content'],))):
        raise DNSError('DNS record identity, ownership or expected content conflict; refusing mutation.')
    return rec


def lookup_owned(cf, m, contents=None):
    """If name lookup misses a known ID, also query that ID to detect renames."""
    rows = checked_rows(cf.records(m['zone_id'],m['record_name']))
    rec = exact_owned_record(rows,m['record_id'],m['owner_marker'])
    if rec is None:
        if rows or cf.record(m['zone_id'],m['record_id']) is not None:
            raise DNSError('DNS record absence is ambiguous or name changed; journal retained.')
        return None
    if len(rows) != 1:
        raise DNSError('Unexpected additional records at the managed name; refusing mutation.')
    return require_record(rec,m,contents)


def current_manifest(path):
    return read_manifest(path) if os.path.lexists(path) else None


def require_local(path, *allowed):
    current = current_manifest(path)
    if current not in allowed:
        raise DNSError('Local registration manifest changed; journal retained for manual review.')
    return current


def registration_intent(tx):
    plan=validate_plan(tx.get('plan'))
    zone_id=safe_id(tx.get('zone_id'),'zone ID')
    marker=f"{OWNER}:{plan['registration_id']}"
    if tx.get('owner_marker') != marker:
        raise DNSError('Registration journal ownership marker mismatch.')
    body=tx.get('body')
    if not isinstance(body,dict) or any(body.get(k)!=v for k,v in {
        'type':'A','name':plan['record_name'],'content':plan['content'],'comment':marker,'proxied':False,'ttl':1}.items()) or body.get('proxied') is not False:
        raise DNSError('Registration journal intent is inconsistent.')
    created_at=timestamp(tx.get('created_at'))
    rid=tx.get('record_id')
    if rid is not None: safe_id(rid,'record ID')
    return {**plan,'zone_id':zone_id,'owner_marker':marker,'record_id':rid,
            'record_type':'A','created_at':created_at,'state':'registered'}


def pending_registration_record(cf,m):
    if m['record_id'] is not None:
        return lookup_owned(cf,m)
    rows=checked_rows(cf.records(m['zone_id'],m['record_name']))
    if not rows: return None
    if len(rows)!=1:
        raise DNSError('Ambiguous pending registration; journal retained.')
    return require_record(rows[0],m)


def delete_owned(cf,m):
    rec=lookup_owned(cf,m)
    if rec is None: return
    result=cf.delete(m['zone_id'],m['record_id'])
    if not isinstance(result,dict) or result.get('id')!=m['record_id']:
        raise DNSError('Delete response mismatch; journal retained.')
    if lookup_owned(cf,m) is not None:
        raise DNSError('Owned DNS record remains after delete; journal retained.')


def record_body(rec):
    if type(rec.get('ttl')) is not int or rec['ttl'] < 1:
        raise DNSError('Invalid DNS record TTL; refusing mutation.')
    return {k:rec[k] for k in ('type','name','content','ttl','proxied','comment')}


def recover_pending(state_dir: Path, manifest_path: Path, cf: Cloudflare):
    """Reconcile only explicitly authorized, validated journal intent."""
    pending_path=state_dir/'pending.json'
    if not os.path.lexists(pending_path): return False
    tx=read_secure_json(pending_path,'DNS transaction journal')
    action=tx.get('action')
    if action in ('register','register_rollback'):
        m=registration_intent(tx)
        # A rollback journal from before CD3.3.5 may lack a full intent or ID.
        # Refuse malformed legacy journals rather than infer destructive intent.
        if action=='register_rollback':
            if m['record_id'] is None:
                raise DNSError('Registration rollback lacks a durable record ID; manual review required.')
            require_local(manifest_path,None)
            delete_owned(cf,m)
        else:
            local=current_manifest(manifest_path)
            if local is not None:
                if m['record_id'] is None or local != m:
                    raise DNSError('Local registration conflicts with pending registration.')
            rec=pending_registration_record(cf,m)
            if rec is None:
                if local is not None:
                    raise DNSError('Committed manifest exists but remote record is absent; journal retained.')
            else:
                m['record_id']=rec['id']
                if tx.get('record_id') is None:
                    tx['record_id']=rec['id']; atomic_json(pending_path,tx)
                verify_dns(m['record_name'].replace('*','probe'),m['content'])
                require_local(manifest_path,None,m)
                if lookup_owned(cf,m) is None:
                    raise DNSError('Record disappeared during propagation verification.')
                if local != m: atomic_json(manifest_path,m)
        unlink_durable(pending_path)
        print('PASS: Reconciled interrupted registration transaction.')
        return True
    if action not in ('unregister','update','update_rollback'):
        raise DNSError('Unknown DNS transaction type; journal retained for manual review.')
    old=validate_manifest(tx.get('manifest'))
    if action=='unregister':
        timestamp(tx.get('requested_at'))
        local=require_local(manifest_path,old,None)
        if local is None:
            if lookup_owned(cf,old) is not None:
                raise DNSError('Local manifest absent but remote record remains; journal retained.')
        else:
            delete_owned(cf,old)
            require_local(manifest_path,old)
            unlink_durable(manifest_path)
    elif action=='update':
        desired=valid_ip(tx.get('desired_content'))
        updated={**old,'content':desired,'updated_at':timestamp(tx.get('updated_at'))}
        local=require_local(manifest_path,old,updated)
        rec=lookup_owned(cf,old,(old['content'],desired))
        if rec is None: raise DNSError('Owned record disappeared during update recovery.')
        if rec['content']==desired:
            verify_dns(old['record_name'].replace('*','probe'),desired)
            require_local(manifest_path,old,updated)
            if lookup_owned(cf,updated) is None:
                raise DNSError('Record disappeared during propagation verification.')
            if local != updated: atomic_json(manifest_path,updated)
        elif local != old:
            raise DNSError('Remote record and committed manifest disagree; journal retained.')
    else:
        target=valid_ip(tx.get('target_content'))
        old_record=require_record(tx.get('old_record'),old)
        restore=record_body(old_record)
        require_local(manifest_path,old)
        rec=lookup_owned(cf,old,(old['content'],target))
        if rec is None: raise DNSError('Owned record disappeared during update rollback.')
        if rec['content']==target and target!=old['content']:
            require_record(cf.update(old['zone_id'],old['record_id'],restore),old)
            if lookup_owned(cf,old) is None:
                raise DNSError('Update rollback could not be verified; journal retained.')
        require_local(manifest_path,old)
    unlink_durable(pending_path)
    print(f'PASS: Reconciled interrupted {action} transaction.')
    return True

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
    rec=sub.add_parser('recover', help='Recover an interrupted toolkit-owned DNS transaction')
    rec.add_argument('--token-file', type=Path, required=True)
    c=sub.add_parser('configure', help='Apply registered instance hostnames to a deployment config')
    c.add_argument('--config', type=Path, required=True)
    c.add_argument('--dry-run', action='store_true')
    sub.choices['verify'].add_argument('--token-file',type=Path)
    d=sub.add_parser('unregister'); d.add_argument('--token-file',type=Path,required=True); d.add_argument('--confirm',action='store_true'); d.add_argument('--dry-run',action='store_true')
    return p

def main(argv=None):
    a=make_parser().parse_args(argv); manifest_path=a.state_dir/'registration.json'
    try:
        dry_run=getattr(a,'dry_run',False)
        pending_path=a.state_dir/'pending.json'
        if os.path.lexists(a.state_dir):
            validate_state_dir(a.state_dir)
        if a.command != 'recover' and os.path.lexists(pending_path):
            raise DNSError('Pending DNS transaction: run explicit recover after reviewing the journal. No changes made.')
        if a.command=='unregister' and not dry_run and not a.confirm:
            raise DNSError('Use --confirm and type DELETE to unregister.')
        mutating=a.command in ('register','update','unregister','recover','configure') and not dry_run
        if mutating:
            if os.geteuid()!=0: raise DNSError('DNS mutations require root (sudo).')
            if a.command=='recover' and not os.path.lexists(pending_path):
                print('PASS: No pending DNS transaction.'); return 0
            if a.command != 'register' and not os.path.lexists(a.state_dir):
                raise DNSError('No local DNS state directory found.')
            ensure_state_dir(a.state_dir)
            lock_file=open_operation_lock(a.state_dir/'operation.lock')
            if a.command != 'recover' and os.path.lexists(pending_path):
                raise DNSError('Pending DNS transaction: explicit recovery required.')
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
                if lookup_owned(cf,m) is None: raise DNSError('Cloudflare ownership/value verification failed.')
            verify_dns(m['record_name'].replace('*','probe'),m['content'])
            print(f"Manifest: PASS\nCloudflare ownership: {'PASS' if a.token_file else 'not checked (no --token-file)'}\nDNS recursive resolvers: PASS (Cloudflare DNS and Google Public DNS)\nNamespace: {m['namespace']}\nWildcard: {m['record_name']}\nExpected IPv4: {m['content']}\nCloudflare record ID: {m['record_id']}"); return 0
        if os.geteuid()!=0: raise DNSError('DNS mutations require root (sudo).')
        token=read_token(a.token_file); cf=Cloudflare(token)
        if a.command=='recover':
            if not recover_pending(a.state_dir,manifest_path,cf): print('PASS: No pending DNS transaction.')
            return 0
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
            valid_ip(ip)
            namespace=f'{iid}.{region}.{provider}.{domain}'; name='*.'+namespace
            if manifest_path.exists() or manifest_path.is_symlink():
                old=read_manifest(manifest_path)
                if old.get('zone_name')==domain and old.get('provider')==provider and old.get('region')==region and old.get('state')=='registered':
                    if lookup_owned(cf,old) is not None:
                        print(f"PASS: Already registered {old['record_name']} -> {old['content']} (idempotent)."); return 0
                    raise DNSError('Existing local registration no longer matches the Cloudflare record; refusing to recreate or adopt.')
                raise DNSError('A different local registration already exists; unregister or migrate it explicitly.')
            zone=cf.zone(domain); safe_id(zone['id'],'zone ID'); rows=checked_rows(cf.records(zone['id'],name))
            if rows: raise DNSError('DNS record already exists. Registration will not adopt or overwrite an existing record.')
            reg=secrets.token_hex(16); body={'type':'A','name':name,'content':ip,'ttl':1,'proxied':False,'comment':f'{OWNER}:{reg}'}
            plan={'provider':provider,'region':region,'region_raw':region_raw,'instance_id':iid,'namespace':namespace,'record_name':name,'content':ip,'proxied':False,'zone_name':domain,'registration_id':reg}
            validate_plan(plan)
            print(json.dumps(plan,indent=2))
            if a.dry_run: print('DRY RUN: no Cloudflare mutation or local state write.'); return 0
            answer=input('Create this DNS-only wildcard record? Type CREATE to continue: ')
            if answer!='CREATE': raise DNSError('Confirmation not received; no DNS changes made.')
            require_local(manifest_path,None)
            if checked_rows(cf.records(zone['id'],name)):
                raise DNSError('Record appeared during confirmation; refusing create.')
            tx={'action':'register','zone_id':zone['id'],'plan':plan,'body':body,
                'owner_marker':body['comment'],'created_at':int(time.time())}
            atomic_json(pending_path,tx)
            rec=cf.create(zone['id'],body)
            if isinstance(rec,dict) and rec.get('id') is not None:
                tx['record_id']=safe_id(rec['id'],'record ID')
                atomic_json(pending_path,tx)
            require_record(rec,registration_intent(tx))
            manifest=registration_intent(tx)
            if lookup_owned(cf,manifest) is None:
                raise DNSError('Create could not be reconciled; journal retained.')
            try:
                verify_dns(name.replace('*','probe'),ip)
            except DNSError:
                tx['action']='register_rollback'; atomic_json(pending_path,tx)
                recover_pending(a.state_dir,manifest_path,cf)
                raise
            require_local(manifest_path,None)
            if lookup_owned(cf,manifest) is None:
                raise DNSError('Record disappeared during propagation verification.')
            atomic_json(manifest_path,manifest)
            unlink_durable(pending_path)
            print(f"PASS: Created {name} -> {ip} (DNS-only). Manifest: {manifest_path}"); return 0
        m=read_manifest(manifest_path); zone_id=m['zone_id']; name=m['record_name']
        rec=lookup_owned(cf,m)
        if rec is None: raise DNSError('Owned DNS record absent; refusing mutation.')
        if a.command=='update':
            ip=str(ipaddress.ip_address(a.public_ip)) if a.public_ip else discover_public_ip()
            valid_ip(ip)
            print(f"Update owned record {name}: {rec['content']} -> {ip}")
            if a.dry_run: print('DRY RUN: no mutation.'); return 0
            answer=input('Type UPDATE to change this owned record: ')
            if answer!='UPDATE': raise DNSError('Confirmation not received.')
            require_local(manifest_path,m)
            rec=lookup_owned(cf,m)
            if rec is None: raise DNSError('Record disappeared during confirmation.')
            new=record_body(rec); new['content']=ip
            updated_at=int(time.time())
            tx={'action':'update','manifest':m,'desired_content':ip,'updated_at':updated_at}
            atomic_json(pending_path,tx)
            desired={**m,'content':ip,'updated_at':updated_at}
            require_record(cf.update(zone_id,rec['id'],new),desired)
            if lookup_owned(cf,desired) is None:
                raise DNSError('Update could not be reconciled; journal retained.')
            try:
                verify_dns(name.replace('*','probe'),ip)
            except DNSError:
                atomic_json(pending_path, {'action':'update_rollback','manifest':m,
                    'target_content':ip,'old_record':rec})
                recover_pending(a.state_dir,manifest_path,cf)
                raise
            require_local(manifest_path,m)
            if lookup_owned(cf,desired) is None:
                raise DNSError('Record disappeared during propagation verification.')
            atomic_json(manifest_path,desired)
            unlink_durable(pending_path)
            print('PASS: Updated owned DNS record.'); return 0
        if a.command=='unregister':
            print(f"Delete only toolkit-owned record {name} ({rec['id']})")
            if a.dry_run: print('DRY RUN: no mutation.'); return 0
            answer=input('Type DELETE to continue: ')
            if answer!='DELETE': raise DNSError('Confirmation not received.')
            require_local(manifest_path,m)
            if lookup_owned(cf,m) is None: raise DNSError('Record disappeared during confirmation.')
            atomic_json(pending_path, {'action':'unregister','manifest':m,'requested_at':int(time.time())})
            recover_pending(a.state_dir,manifest_path,cf)
            print('PASS: Deleted owned DNS record and local manifest. Certificate files were not removed.'); return 0
    except (DNSError,KeyError,ValueError,OSError,EOFError) as e:
        print('vpn-dns: ERROR: '+str(e),file=sys.stderr); return 2
    finally:
        if 'lock_file' in locals(): lock_file.close()
    return 2

if __name__=='__main__': raise SystemExit(main())
