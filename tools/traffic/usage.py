#!/usr/bin/env python3
"""Opt-in subscription usage meter: client-facing VPN ports or aggregate NIC."""
import argparse
import calendar
import contextlib
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

DATA=Path('/var/lib/vpn-deploy-traffic')
NGINX=Path('/etc/nginx/conf.d/vpn-deploy.conf')
STATE=Path('/etc/vpn-deploy')
MAX=2**63-1
PROFILES=('mihomo.yaml','shadowrocket.txt','v2rayng.txt')
FIELDS=('source','interface','quota','period','expiry','started','month','boot','ifindex',
        'rx','tx','upload','download','last_sample','discontinuities','schema')
HEADER_RE=r'upload=[0-9]+; download=[0-9]+; total=[0-9]+(?:; expire=[0-9]+)?'
class UsageError(ValueError): pass

def integer(n, minimum=0, maximum=MAX):
    if type(n) is not int or not minimum<=n<=maximum: raise UsageError('invalid bounded integer')
    return n

def interface_name(name):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}',name) or name=='lo':
        raise UsageError('select a non-loopback network interface by exact name')
    return name

def month(now):
    return dt.datetime.fromtimestamp(now,dt.timezone.utc).strftime('%Y-%m')

def next_month(now):
    d=dt.datetime.fromtimestamp(now,dt.timezone.utc)
    return calendar.timegm((d.year+(d.month==12),d.month%12+1,1,0,0,0))

def interface_counters(interface):
    path=Path('/sys/class/net')/interface_name(interface)
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    index=integer(int((path/'ifindex').read_text()),1)
    rx=integer(int((path/'statistics/rx_bytes').read_text()))
    tx=integer(int((path/'statistics/tx_bytes').read_text()))
    if int((path/'ifindex').read_text())!=index:raise UsageError('interface changed while sampling')
    return boot,index,rx,tx

def new_state(interface,quota,period,expiry,reading,now,source="interface"):
    boot,index,rx,tx=reading
    s=dict(schema=2,source=source,interface=interface_name(interface),quota=integer(quota,1),
           period=period,expiry=integer(expiry),started=now,month=month(now),
           boot=boot,ifindex=index,rx=rx,tx=tx,upload=0,download=0,last_sample=now,discontinuities=0)
    return validate(s)

def validate(s):
    if not isinstance(s,dict) or set(s)!=set(FIELDS) or s['schema']!=2:
        raise UsageError('invalid usage ledger schema')
    interface_name(s['interface'])
    if s['source'] not in ('vpn-ports','interface'):raise UsageError('invalid meter source')
    if s['period'] not in ('monthly','lifetime') or not re.fullmatch(r'[0-9]{4}-[0-9]{2}',s['month']):
        raise UsageError('invalid period')
    if not re.fullmatch(r'[0-9a-f-]{36}',s['boot']): raise UsageError('invalid boot ID')
    for n in ('expiry','started','rx','tx','upload','download','last_sample','discontinuities'): integer(s[n])
    integer(s['ifindex'],1);integer(s['quota'],1);integer(s['upload']+s['download'])
    if s['started']>s['last_sample'] or s['month']!=month(s['last_sample']):
        raise UsageError('invalid ledger chronology')
    return s

def advance(old,reading,now,paused=False):
    s=validate(old).copy()
    if now<s['last_sample']: raise UsageError('system clock moved backwards; no accounting change')
    boot,index,rx,tx=reading
    integer(rx);integer(tx);integer(index,1)
    if s['period']=='monthly' and month(now)!=s['month']:
        s['upload']=s['download']=0
        s['discontinuities']=0
    # Reboot/new NIC: account bytes since new counters began, not negative delta.
    # A reset on the same identity is also detected by a decreasing counter.
    identity_changed=(boot,index)!=(s['boot'],s['ifindex'])
    lost=identity_changed or rx<s['rx'] or tx<s['tx']
    if lost:s['discontinuities']+=1
    delta_rx=rx if identity_changed or rx<s['rx'] else rx-s['rx']
    delta_tx=tx if identity_changed or tx<s['tx'] else tx-s['tx']
    if paused:delta_rx=delta_tx=0
    # Client-facing receive/send map to subscription upload/download.
    # The alternate interface source includes all NIC traffic.
    s.update(upload=integer(s['upload']+delta_rx),download=integer(s['download']+delta_tx),
             boot=boot,ifindex=index,rx=rx,tx=tx,last_sample=now,month=month(now))
    return validate(s)

def change_quota(s,quota,expiry=None):
    updated=validate(s).copy()
    updated['quota']=integer(quota,1)
    if expiry is not None:updated['expiry']=integer(expiry)
    return validate(updated)

def header(s):
    validate(s)
    h=f"upload={s['upload']}; download={s['download']}; total={s['quota']}"
    return h+(f"; expire={s['expiry']}" if s['expiry'] else '')

def regular(path, private=False):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode&0o022 or (private and st.st_mode&0o077):
            raise UsageError('unsafe file metadata')
        data=f.read(2*1024*1024+1)
        if len(data)>2*1024*1024: raise UsageError('file exceeds size bound')
    return data,st

def safe_dir(path):
    st=path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode&0o077:
        raise UsageError('usage directory must be root-only and not a symlink')

def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def atomic(path,data,prior=None):
    fd,tmp=tempfile.mkstemp(prefix='.'+path.name+'.',dir=path.parent)
    temporary=Path(tmp)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(data)
            if prior is not None:
                # Preserve DAC ownership/mode and existing extended labels.
                os.fchown(f.fileno(),prior.st_uid,prior.st_gid)
                os.fchmod(f.fileno(),stat.S_IMODE(prior.st_mode))
                for attr in os.listxattr(path,follow_symlinks=False):
                    os.setxattr(temporary,attr,os.getxattr(path,attr,follow_symlinks=False),follow_symlinks=False)
            f.flush();os.fsync(f.fileno())
        temporary.replace(path);sync_dir(path.parent)
    finally:
        temporary.unlink(missing_ok=True)

@contextlib.contextmanager
def locked():
    safe_dir(DATA)
    fd=os.open(DATA/'lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    with os.fdopen(fd,'rb+') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_nlink!=1 or st.st_mode&0o077:
            raise UsageError('unsafe lock')
        fcntl.flock(f,fcntl.LOCK_EX)
        yield

@contextlib.contextmanager
def certificate_guard():
    # The deployed certificate helper uses flock on this existing lock. Refuse
    # to change Nginx while issuance/rotation is running; never create the lock.
    fd=os.open(STATE/'certificate.lock',os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb+') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_nlink!=1 or st.st_mode&0o077:
            raise UsageError('unsafe existing certificate lock')
        try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError as exc:raise UsageError('certificate operation in progress; retry later') from exc
        yield

def counters(interface,source,initialize=False):
    if source=='interface':return interface_counters(interface)
    if os.path.lexists(DATA/'meter.retired'):raise UsageError('VPN-port meter retired; review before any reactivation')
    import port_meter
    cfg=regular(STATE/'server.env',True)[0].decode()
    return port_meter.read(interface,cfg,DATA,regular,atomic,initialize)

def quota_paused():
    if not (DATA/'quota.blocked').is_file():return False
    for unit in ('xray.service','sing-box.service'):
        result=subprocess.run(['systemctl','show','-p','ActiveState','--value',unit],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,check=True)
        if result.stdout.strip()!=b'inactive':return False
    return True

def read_state():
    return validate(json.loads(regular(DATA/'usage.json',True)[0]))

def store(s):
    atomic(DATA/'usage.json',(json.dumps(validate(s),sort_keys=True,indent=2)+'\n').encode())

def render(config,token,value):
    """Only modify exact generated token-protected aliases; fail closed otherwise."""
    if not re.fullmatch(r'[0-9a-f]{64}',token): raise UsageError('invalid subscription token')
    if value is not None and not re.fullmatch(HEADER_RE,value): raise UsageError('invalid generated header')
    result=config
    for file in PROFILES:
        prefix=f'    location = /{token}/{file} {{ alias /etc/vpn-deploy/subscriptions/{file}; default_type text/plain;'
        # A single canonical owned directive (or none), no arbitrary nginx rewriting.
        rule=re.compile(r'^'+re.escape(prefix)+r'(?: add_header Subscription-Userinfo "'+HEADER_RE+r'";)? \}$',re.M)
        matches=list(rule.finditer(result))
        if len(matches)!=1: raise UsageError('unexpected subscription location structure (no changes made)')
        replacement=prefix+(f' add_header Subscription-Userinfo "{value}";' if value is not None else '')+' }'
        result=rule.sub(lambda _:replacement,result,count=1)
    # Refuse conflicting directives; adding a location-level add_header can
    # suppress inherited headers. Customized layouts require separate review.
    wanted=0 if value is None else len(PROFILES)
    if (len(re.findall(r'\bsubscription-userinfo\b',result,re.I))!=wanted
        or len(re.findall(r'\badd_header\b',result,re.I))!=wanted):
        raise UsageError('conflicting subscription header directive')
    return result

def command(*args):
    try: subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=30)
    except (OSError,subprocess.SubprocessError) as e:raise UsageError('Nginx validation/reload failed; inspect private local diagnostics') from e

def publish(s,remove=False):
    raw,prior=regular(NGINX)
    token=json.loads(regular(STATE/'secrets/credentials.json',True)[0])['subscription_token']
    new=render(raw.decode(),token,None if remove else header(s)).encode()
    if new==raw:
        print('No subscription header change; Nginx not reloaded.');return
    # No change to an inactive instance, no firewall edits or engine restart.
    command('systemctl','is-active','--quiet','nginx.service')
    backup=DATA/'nginx-original.conf'
    if not backup.exists():
        if remove: raise UsageError('missing initial backup; refusing unmanaged removal')
        fd=os.open(backup,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
        sync_dir(DATA)
    else:regular(backup,True)
    # Recheck that concurrent edits did not occur before replacing.
    if regular(NGINX)[0]!=raw: raise UsageError('concurrent Nginx change')
    try:
        atomic(NGINX,new,prior)
        command('nginx','-t')
        command('systemctl','reload','nginx.service')
        command('systemctl','is-active','--quiet','nginx.service')
    except BaseException:
        # Only roll back our own exact replacement, never an unrelated concurrent edit.
        if regular(NGINX)[0]==new:
            atomic(NGINX,raw,prior)
            try:
                command('nginx','-t');command('systemctl','reload','nginx.service')
            except UsageError:
                print('REVIEW: Nginx rollback reload not confirmed; private backup retained.',file=sys.stderr)
        raise
    print('PASS: subscription-only header updated; Nginx reloaded, engines not restarted.')

def platform_gate():
    import platform
    release=dict(x.split('=',1) for x in Path('/etc/os-release').read_text().splitlines() if '=' in x)
    platform_id=release.get('ID','').strip('"')
    version=release.get('VERSION_ID','').strip('"')
    if not ((platform_id=='ol' and version.split('.')[0]=='9' and platform.machine()=='aarch64') or (platform_id=='debian' and version=='12' and platform.machine()=='x86_64')):
        raise UsageError('unsupported platform')

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='action',required=True)
    init=sub.add_parser('init',help='start a new zero-usage ledger (no retroactive accounting)')
    init.add_argument('--interface',required=True)
    quota=init.add_mutually_exclusive_group(required=True)
    quota.add_argument('--quota-bytes',type=int)
    quota.add_argument('--quota-gib',type=int)
    init.add_argument('--period',choices=('monthly','lifetime'),default='monthly')
    init.add_argument('--source',choices=('vpn-ports','interface'),default='vpn-ports')
    init.add_argument('--apply',action='store_true',help='explicitly authorize VPN-port nftables counter table creation')
    init.add_argument('--expiry-epoch',type=int,default=0,help='actual subscription expiry, not reset date')
    config=sub.add_parser('configure',help='change displayed allowance, preserve meter history')
    config.add_argument('--apply',action='store_true',required=True)
    allowance=config.add_mutually_exclusive_group(required=True)
    allowance.add_argument('--quota-bytes',type=int);allowance.add_argument('--quota-gib',type=int)
    config.add_argument('--expiry-epoch',type=int,help='omit to preserve; 0 removes expiration metadata')
    sub.add_parser('sample');sub.add_parser('status');sub.add_parser('header');sub.add_parser('verify-header');sub.add_parser('ensure-meter')
    pub=sub.add_parser('publish',help='sample, update subscription headers and gracefully reload nginx')
    pub.add_argument('--apply',action='store_true',required=True)
    meter_remove=sub.add_parser('remove-meter',help='remove only the owned nft table after disabling enforcement and timers')
    meter_remove.add_argument('--apply',action='store_true',required=True)
    remove=sub.add_parser('remove-header',help='remove tool-owned header; retain meter and private backup')
    remove.add_argument('--apply',action='store_true',required=True)
    a=p.parse_args()
    if os.geteuid()!=0 or sys.platform!='linux':p.error('run on a supported Linux VPS as root')
    os.environ['PATH']='/usr/sbin:/usr/bin:/sbin:/bin'
    try:
        platform_gate()
        if a.action=='init':
            quota=a.quota_bytes if a.quota_bytes is not None else a.quota_gib*1024**3
            if a.source=='vpn-ports' and not a.apply:raise UsageError('VPN-port meter requires --apply to create a dedicated counter-only nftables table')
            interface_name(a.interface);integer(quota,1);integer(a.expiry_epoch)
            DATA.mkdir(mode=0o700,exist_ok=True)
            with locked():
                if os.path.lexists(DATA/'usage.json'):raise UsageError('existing ledger; refusing to reset accounting')
                s=new_state(a.interface,quota,a.period,a.expiry_epoch,counters(a.interface,a.source,True),int(dt.datetime.now().timestamp()),a.source)
                store(s)
            print('PASS: zero baseline created; no historical usage reconstructed. Header not enabled.')
            return 0
        with locked():
            s=read_state()
            if a.action=='configure':
                quota=a.quota_bytes if a.quota_bytes is not None else a.quota_gib*1024**3
                s=change_quota(s,quota,a.expiry_epoch);store(s)
                print('PASS: allowance changed without resetting counts; publish separately.')
            if a.action=='remove-meter':
                if s['source']!='vpn-ports':raise UsageError('no VPN-port meter to remove')
                if any(os.path.lexists(DATA/n) for n in ('quota-policy.json','quota-journal.json','quota.blocked')):
                    raise UsageError('disable quota enforcement before meter removal')
                for unit in ('vpn-traffic-sample.timer','vpn-traffic-publish.timer','vpn-traffic-sample.service','vpn-traffic-publish.service','vpn-traffic-meter.service'):
                    result=subprocess.run(['systemctl','show','-p','ActiveState','--value',unit],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,check=True)
                    if result.stdout.strip() not in (b'inactive',b'failed'):raise UsageError('stop optional timers and let jobs finish first')
                import port_meter
                # Retire first so an interrupted removal cannot silently restart the meter.
                atomic(DATA/'meter.retired',b'retired\n')
                port_meter.remove(DATA,regular)
                print('PASS: only owned nft meter table removed; ledger retained.')
                return 0
            if a.action=='ensure-meter':
                counters(s['interface'],s['source'])
                print('PASS: configured meter accessible')
                return 0
            if a.action in ('sample','publish'):
                reading=counters(s['interface'],s['source'])
                s=advance(s,reading,int(dt.datetime.now().timestamp()),paused=quota_paused());store(s)
            if a.action in ('publish','remove-header'):
                with certificate_guard():
                    publish(s,remove=a.action=='remove-header')
            if a.action=='verify-header':
                raw,_=regular(NGINX)
                token=json.loads(regular(STATE/'secrets/credentials.json',True)[0])['subscription_token']
                if render(raw.decode(),token,header(s)).encode()!=raw:
                    raise UsageError('on-disk header differs from current sampled state; publish first')
                print('PASS: on-disk header matches current ledger; live HTTPS remains to be verified')
            if a.action=='header':print(header(s))
            else:
                print(f"Scope: {s['source']} on {s['interface']}; subscription usage (not provider billing)")
                print(f"Used bytes: {s['upload']+s['download']} / {s['quota']}; period: {s['period']}; last sample UTC: {dt.datetime.fromtimestamp(s['last_sample'],dt.timezone.utc).isoformat()}")
                if s['period']=='monthly':print('Next UTC reset:',dt.datetime.fromtimestamp(next_month(s['last_sample']),dt.timezone.utc).isoformat())
                print('Counter discontinuities:',s['discontinuities'])
        return 0
    except (OSError,ValueError,KeyError,OverflowError,subprocess.SubprocessError) as e:
        print('STOP: usage operation failed. '+(str(e) if isinstance(e,UsageError) else type(e).__name__),file=sys.stderr);return 1
if __name__=='__main__':sys.exit(main())
