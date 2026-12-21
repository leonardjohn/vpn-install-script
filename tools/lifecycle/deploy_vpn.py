#!/usr/bin/env python3
"""CD4.9D provider-neutral fresh deployment front end (Debian 12/13 and Oracle 9 candidates)."""
import argparse
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

# Reuse the previously reviewed local coordinator and native transaction code.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import fresh_install as fresh
import billing_cycle as billing
import ipv4_fresh as ipv4

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = 'cd4.9d-deploy-v1'
PATH = fresh.PATH
LOCK = Path('/run/vpn-toolkit-fresh.lock')
MAX_FILE = 65536
FIXED = {
    'ADDRESS_MODE': 'domain', 'TLS_CERT_MODE': 'acme',
    'REALITY_TARGET': '127.0.0.1:9443', 'FALLBACK_PORT': '9443',
    'REALITY_FLOW': 'xtls-rprx-vision', 'REALITY_MIN_CLIENT_VER': '1.8.2',
    'REALITY_PORT': '443', 'XHTTP_PORT': '8443', 'ANYTLS_PORT': '2053',
    'HY2_PORT': '8444', 'TUIC_PORT': '8445', 'SS_PORT': '8388',
    'TROJAN_PORT': '8446', 'VMESS_PORT': '8447', 'SUBSCRIPTION_PORT': '8448',
    'TLS_CERT_FILE': '/etc/ssl/vpn/shared/fullchain.pem',
    'TLS_KEY_FILE': '/etc/ssl/vpn/shared/private.key',
}
VARIABLE = {'BASE_DOMAIN', 'SERVER_ADDRESS', 'TLS_CERT_HOST', 'REALITY_SNI',
            'SUBSCRIPTION_HOST', 'ACME_EMAIL', 'CF_TOKEN_FILE', 'TCP_CONGESTION_CONTROL'}
REQUIRED = (set(FIXED) | VARIABLE) - {'ACME_EMAIL', 'TCP_CONGESTION_CONTROL'}
LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,42}[a-z0-9])?\Z')
TOKEN = re.compile(r'[A-Za-z0-9_-]{20,200}\Z')
# All errors from the new front end carry fixed descriptions, not secrets.
class Gate(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Gate(message)


def platform_info():
    if sys.platform != 'linux':
        return {'id': 'non-linux', 'version': '', 'architecture': fresh.platform.machine(),
                'candidate': False}
    release = fresh.os_release()
    system, version, arch = release.get('ID', ''), release.get('VERSION_ID', ''), fresh.platform.machine()
    return {'id': system, 'version': version, 'architecture': arch,
            'candidate': (system == 'debian' and version in ('12','13') and arch == 'x86_64')
                         or fresh.oracle_platform(release,arch)}


def require_target():
    require(platform_info()['candidate'], 'CD4.9 combined install requires Debian 12/13 amd64 or Oracle Linux 9 ARM64')
    require(os.geteuid() == 0, 'run on the unused VPS as root (sudo)')


def trusted_parents(path, owner):
    require(path.is_absolute(), 'use an absolute path for private inputs')
    for parent in path.parents:
        st = parent.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == owner and not st.st_mode & 0o022,
                'private input has an unsafe parent directory')


def read_private(path, owner=0):
    # Nonblocking and no-follow reject special files, symlinks, hard links.
    trusted_parents(path, owner)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        st = os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid == owner and st.st_nlink == 1
                and stat.S_IMODE(st.st_mode) == 0o600 and 0 < st.st_size <= MAX_FILE,
                'private input must be a single-link root-owned mode 0600 regular file')
        raw = stream.read(MAX_FILE + 1)
        require(len(raw) <= MAX_FILE, 'private input is too large')
    return raw


def env_values(raw):
    out = {}
    for line in raw.decode('utf-8').splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        key, sep, value = line.partition('=')
        key, value = key.strip(), value.strip()
        require(sep and re.fullmatch(r'[A-Z][A-Za-z0-9_]*', key)
                and key not in out and all(ch.isprintable() for ch in value),
                'invalid or duplicate configuration field')
        # This entry point deliberately uses literal KEY=value, not shell syntax.
        require(not any(ch in value for ch in ('"', "'", '`', '$', '\\')),
                'use literal, unquoted KEY=value entries')
        out[key] = value
    return out


def platform_fixed(oracle=False):
    return dict(FIXED, REALITY_TARGET='127.0.0.1:9000', FALLBACK_PORT='9000') if oracle else FIXED

def checked_config(raw, *, oracle=False):
    values = env_values(raw)
    require(REQUIRED <= values.keys() <= set(FIXED) | VARIABLE,
            'missing or unknown combined configuration field')
    fixed=platform_fixed(oracle)
    if values.get('ADDRESS_MODE')=='ipv4':
        require(all(values.get(k)==v for k,v in fixed.items() if k not in ('ADDRESS_MODE','TLS_CERT_MODE','REALITY_TARGET')),
                'IPv4 requires standard protocol ports and paths')
        try:ipv4.validate(values,oracle)
        except ValueError as e:raise Gate(str(e)) from e
        values.setdefault('ACME_EMAIL','')
        values.setdefault('TCP_CONGESTION_CONTROL','default')
        return values
    require(all(values.get(k) == v for k, v in fixed.items()),
            'CD4.9 requires standard domain/ACME/local-fallback configuration')
    values.setdefault('ACME_EMAIL', '')
    values.setdefault('TCP_CONGESTION_CONTROL', 'default')
    require(Path(values['CF_TOKEN_FILE']).is_absolute(), 'Cloudflare token path must be absolute')
    require(values['SERVER_ADDRESS'].lower() != values['SUBSCRIPTION_HOST'].lower(),
            'VPN and subscription hostnames must be distinct')
    # The native ACME path issues only the zone apex and its single-label
    # wildcard. Reject deeper names before issuance or package installation.
    zone = values['BASE_DOMAIN'].lower()
    for key in ('SERVER_ADDRESS', 'TLS_CERT_HOST', 'REALITY_SNI', 'SUBSCRIPTION_HOST'):
        host = values[key].lower()
        require(host == zone or (host.endswith('.'+zone) and '.' not in host[:-(len(zone)+1)]),
                'hostnames must be covered by the zone apex or single-label wildcard')
    # Core syntax rules remain authoritative and are run against the snapshot.
    return values


def serialize(values):
    return ''.join(f'{key}={value}\n' for key, value in sorted(values.items())).encode()


def validate_token(path):
    values = env_values(read_private(path))
    require(bool(TOKEN.fullmatch(values.get('CF_Token', ''))),
            'Cloudflare token file must contain a valid CF_Token field')
    # No remote write or network call here. Core validates scope and issuance.


def ask(label, default=None):
    raw = input(label + (f' [{default}]' if default is not None else '') + ': ').strip()
    require(all(ch.isprintable() for ch in raw), 'enter a single printable value')
    if not raw and default is not None:
        return default
    require(bool(raw), 'a required answer is empty')
    return raw


def decimal_quota(value):
    require(bool(re.fullmatch(r'[0-9]{1,10}(?:\.[0-9]{1,9})?', value)),
            'enter decimal GB (up to nine fractional digits)')
    whole, _, frac = value.partition('.')
    return int(whole)*10**9 + int((frac+'000000000')[:9])


def wizard():
    # No legacy provider preset or environment-selected hostnames.
    oracle = platform_info()["id"] == "ol"
    mode=ask('Deployment mode (domain/ipv4)','domain')
    require(mode in ('domain','ipv4'),'choose domain or ipv4')
    if mode=='ipv4':
        address=ask('Public IPv4 address')
        sni=ask('External REALITY TLS SNI hostname')
        target=ask('External REALITY target hostname:443',sni+':443')
        values=dict(platform_fixed(oracle), ADDRESS_MODE='ipv4',TLS_CERT_MODE='private_ca',
                    SERVER_ADDRESS=address,BASE_DOMAIN='',SUBSCRIPTION_HOST='',CF_TOKEN_FILE='',ACME_EMAIL='',
                    REALITY_SNI=sni,REALITY_TARGET=target,
                    TLS_CERT_HOST=ask('Optional VPN TLS DNS identity (blank uses IPv4)',''),
                    TCP_CONGESTION_CONTROL=ask('TCP congestion control (default/auto/bbr/cubic)','default'))
    else:
        zone = ask('Owned Cloudflare DNS zone').lower()
        label = ask('Unique VPS label (letters, digits, hyphens)').lower()
        require(bool(LABEL.fullmatch(label)), 'invalid VPS label')
        server = ask('VPN hostname', f'vpn-{label}.{zone}')
        web = ask('TLS and REALITY SNI hostname', f'web-{label}.{zone}')
        sub = ask('Subscription hostname', f'sub-{label}.{zone}')
        values = dict(platform_fixed(oracle), BASE_DOMAIN=zone, SERVER_ADDRESS=server, TLS_CERT_HOST=web,
                      REALITY_SNI=web, SUBSCRIPTION_HOST=sub,
                      CF_TOKEN_FILE=ask('Existing protected Cloudflare token file',
                                        '/root/.secrets/cloudflare/acme.env'),
                      ACME_EMAIL=ask('ACME email (optional)', ''),
                      TCP_CONGESTION_CONTROL=ask('TCP congestion control (default/auto/bbr/cubic)', 'default'))
    quota = decimal_quota(ask('Monthly allowance in decimal GB'))
    day = int(ask('Reset day (1-28)'))
    zone_name = ask('Billing timezone (UTC or IANA name, e.g. Etc/GMT-8)')
    return checked_config(serialize(values),oracle=oracle), billing.policy(quota, day, zone_name)


def report(action, **fields):
    print(json.dumps({'schema': SCHEMA, 'action': action, **fields}, sort_keys=True), flush=True)


@contextlib.contextmanager
def install_lock():
    # Serializes this entry point only; existing standalone installer has its own lock.
    trusted_parents(LOCK, 0)
    fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'rb+') as stream:
        st = os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
                and stat.S_IMODE(st.st_mode) == 0o600, 'unsafe installer lock')
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Gate('another CD4.9 installation is running') from exc
        yield


def extra_preflight(values):
    # A provider-specific pre-existing DNS registration or abandoned ACME client
    # could change certificate issuance. Never adopt either in this fresh path.
    for name in ('/etc/vpn-dns/registration.json', '/root/.acme.sh',
                 '/var/lib/vpn-deploy-nginx-baseline', '/etc/xray', '/etc/sing-box',
                 '/usr/local/etc/xray', '/etc/nginx'):
        require(not os.path.lexists(name), 'existing VPN, DNS, ACME or web state; fresh install refused')
    require(not any(shutil.which(n) for n in ('apache2', 'httpd')), 'existing Apache installation')
    if values['ADDRESS_MODE']=='domain':validate_token(Path(values['CF_TOKEN_FILE']))


def verify_final(policy, *, ipv4_mode=False):
    # Verify the actual installed entry point, not merely the source-side caller.
    results = {}
    runtime = json.loads(read_private(Path('/var/lib/vpn-deploy-traffic/config.json')))
    require(runtime.get('policy') == policy, 'installed billing policy does not match requested policy')
    expected = {'/usr/local/bin/vpnctl': '/etc/vpn-deploy/scripts/vpnctl',
                '/usr/local/bin/vpn-sub': '/etc/vpn-deploy/scripts/vpn-sub',
                '/usr/local/bin/vpn-dns': '/etc/vpn-deploy/scripts/vpn-dns'}
    for path, target in expected.items():
        require(os.path.islink(path) and os.readlink(path) == target,
                'installed management entry point not verified')
    health = subprocess.run(['/usr/local/bin/vpnctl', 'health'],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            timeout=180, env={'PATH': PATH, 'LC_ALL': 'C', 'TZ': 'UTC'})
    require(health.returncode == 0, 'installed core health check failed')
    for action in ('status', 'publication-status'):
        proc = subprocess.run(['/usr/local/bin/vpnctl', 'traffic', action],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=180, env={'PATH': PATH, 'LC_ALL': 'C', 'TZ': 'UTC'})
        require(proc.returncode == 0 and len(proc.stdout) <= 262144, 'installed traffic controller verification failed')
        r = json.loads(proc.stdout)
        require(r.get('schema') == 'cd4.8b-control-v1' and r.get('action') == action
                and r.get('complete') is True and r.get('backend') == 'cd4.7'
                and r.get('sampler_timer_active') is True and r.get('publisher_timer_active') is True
                and r.get('provider_usage_imported') is False, 'traffic or publisher timer not verified')
        results[action] = r
    t = results['status']['traffic']
    p = results['publication-status']['publication']
    require(t.get('meter_active') is True and t.get('quota_bytes') == policy['quota_bytes']
            and t.get('quota_enforcement_authorized') is False
            and p.get('quota_enforcement_authorized') is False
            and p.get('subscription_header_published') is True
            and p.get('publication_verified_loopback_tls') is True
            and p.get('wrong_token_protected') is True and p.get('profiles_verified') == 3,
            'meter or subscription HTTPS verification failed')
    now = int(time.time())
    overview = billing.overview(policy, now)
    require(t.get('next_reset_utc') == overview['period_end_utc']
            and p.get('next_reset_local') == overview['period_end_local'],
            'billing boundary changed; inspect installed policy')
    extra={}
    if ipv4_mode:
        require('ipv4_identity' in runtime,'missing pinned IPv4 identity')
        extra={'address_mode':'ipv4','private_ca_sha256':runtime['ipv4_identity']['ca_sha256'],'client_ca_import_required':True}
    return {**extra,'installed_management_verified': True, 'core_health_verified': True, 'meter_active': True,
            'sampler_timer_active': True, 'publisher_timer_active': True,
            'loopback_tls_verified': True, 'wrong_token_protected': True,
            'profiles_verified': 3, 'policy': policy,
            'next_reset_local': overview['period_end_local'],
            'client_acceptance_required': True, 'quota_enforcement_authorized': False,
            'provider_usage_imported': False}


def run(values, policy, action, interactive=False):
    require_target()
    info=platform_info()
    oracle=info['id']=='ol'
    opts = {'allow_oracle9':True} if oracle else ({'allow_debian13': True} if info['version'] == '13' else {})
    values = checked_config(serialize(values),oracle=oracle)
    is_ipv4=values['ADDRESS_MODE']=='ipv4'
    if is_ipv4:opts['allow_ipv4']=True
    billing.validate_policy(policy)
    # Use a private immutable-to-other-users snapshot for both checks and apply.
    with tempfile.TemporaryDirectory(prefix='vpn-cd49d-') as directory:
        config = Path(directory) / 'server.env'
        fd = os.open(config, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(serialize(values))
        extra_preflight(values)
        fresh.precheck(config, policy, **opts)
        overview = billing.overview(policy, int(time.time()))
        report('check', complete=True, write_authorized=False, platform=platform_info(),
               policy=policy, next_reset_local=overview['period_end_local'],
               quota_enforcement_authorized=False, provider_usage_imported=False,
               address_mode=values['ADDRESS_MODE'],
               cloudflare_token_syntax_verified=not is_ipv4, dns_and_issuance_not_verified=not is_ipv4,
               private_ca_client_import_required=is_ipv4,
               private_ca_issuance_not_verified=is_ipv4, reality_target_tls_preflight_verified=is_ipv4,
               native_acceptance_required=True)
        if action == 'check':
            return 0
        if interactive:
            if is_ipv4:
                print('Confirm the public IP belongs to this VPS and the external REALITY target is authorized.')
                print('Clients must explicitly trust the exported private CA; certificate verification remains enabled.')
                keys=('SERVER_ADDRESS','REALITY_TARGET','REALITY_SNI','TLS_CERT_HOST')
            else:
                print('Confirm these DNS-only records point to this VPS before installation:')
                keys=('SERVER_ADDRESS','TLS_CERT_HOST','REALITY_SNI','SUBSCRIPTION_HOST')
            for key in keys:print(f'  {key}: {values[key]}')
            print('Keep independent SSH/console access; provider and host firewall policy is not changed.')
            if input('Type INSTALL to authorize core + counter + subscription deployment: ').strip() != 'INSTALL':
                report('install', complete=False, cancelled=True, deployment_attempted=False)
                return 1
        with install_lock():
            # Revalidate after the prompt and lock acquisition.
            extra_preflight(values)
            fresh.precheck(config, policy, **opts)
            rc = fresh.run(config, policy, **opts)
            if rc != 0:
                report('install', complete=False, deployment_attempted=True,
                       inspect_before_retry=True, note='native transaction failed; do not rerun fresh installation')
                return 1
            try:
                final = verify_final(policy,**({"ipv4_mode":True} if is_ipv4 else {}))
            except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
                report('install', complete=False, deployment_attempted=True,
                       native_phases_reported_success=True, inspect_before_retry=True,
                       note='post-install verification incomplete; retain installed state')
                return 1
            report('install', complete=True, deployment_attempted=True, **final)
            return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path)
    parser.add_argument('--quota-bytes', type=int)
    parser.add_argument('--reset-day', type=int)
    parser.add_argument('--timezone')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--platform-check', action='store_true')
    mode.add_argument('--check', action='store_true')
    mode.add_argument('--confirm-install', action='store_true')
    args = parser.parse_args(argv)
    os.umask(0o077)
    os.environ['PATH'] = PATH
    inputs = (args.quota_bytes, args.reset_day, args.timezone)
    try:
        if args.platform_check:
            require(args.config is None and all(x is None for x in inputs), 'platform-check takes no configuration')
            info = platform_info()
            report('platform-check', complete=True, write_authorized=False, platform=info)
            return 0 if info['candidate'] else 2
        require_target()
        if args.config is None:
            require(all(x is None for x in inputs) and not args.confirm_install
                    and sys.stdin.isatty() and sys.stdout.isatty(),
                    'interactive mode needs a terminal; unattended mode requires config, billing and explicit action')
            values, policy = wizard()
            return run(values, policy, 'check' if args.check else 'install', interactive=True)
        require(all(x is not None for x in inputs) and (args.check or args.confirm_install),
                'unattended mode requires all billing options and --check or --confirm-install')
        values = checked_config(read_private(args.config),oracle=platform_info()["id"]=="ol")
        return run(values, billing.policy(*inputs), 'check' if args.check else 'install')
    except (Gate, fresh.Gate) as exc:
        print('STOP: ' + str(exc), file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError, EOFError, KeyboardInterrupt, subprocess.SubprocessError):
        print('STOP: preparation or transaction incomplete; inspect private local state before retrying', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
