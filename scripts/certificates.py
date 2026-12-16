#!/usr/bin/env python3
"""Issue, verify and rotate toolkit certificates under the deployment lock."""
import argparse
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

from config_reader import parse_env

STATE = Path('/etc/vpn-deploy')
DNS_REGISTRATION = Path('/etc/vpn-dns/registration.json')
SHARED = Path('/etc/ssl/vpn/shared')
PEM = re.compile(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', re.S)
ACME_VERSION = '3.1.7'
# SHA-256 published by the Fossies source mirror for the upstream 3.1.7 tag archive.
# Upstream 3.1.7 is also published as a maintainer-signed Git tag.
ACME_SHA256 = '1b674f31aab8844e0ed770d4a5907a777d259f58b476c5f9334cc846832081e7'
SERVICES = ('xray', 'sing-box', 'nginx')


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def capture(*args, **kwargs):
    return run(*args, stdout=subprocess.PIPE, **kwargs).stdout


def dns_registration():
    path = DNS_REGISTRATION
    if not path.exists():
        return None
    if path.is_symlink() or not path.is_file():
        raise ValueError('Unsafe DNS registration manifest path')
    info = path.stat()
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
        raise ValueError('DNS registration manifest must be root-owned mode 0600')
    manifest = json.loads(path.read_text())
    namespace = manifest.get('namespace', '')
    expected = f"{manifest.get('instance_id')}.{manifest.get('region')}.{manifest.get('provider')}.{manifest.get('zone_name')}"
    if manifest.get('state') != 'registered' or namespace != expected:
        raise ValueError('DNS registration manifest is incomplete or inconsistent')
    return manifest


def verify(candidate, cfg, ca):
    chain = (candidate / 'fullchain.pem').read_bytes()
    certs = PEM.findall(chain)
    if not certs or PEM.sub(b'', chain).strip():
        raise ValueError('Invalid certificate chain PEM')
    leaf = candidate / '.leaf.pem'
    intermediates = candidate / '.intermediates.pem'
    leaf.write_bytes(certs[0] + b'\n')
    intermediates.write_bytes(b'\n'.join(certs[1:]) + b'\n')
    try:
        public = capture('openssl', 'x509', '-in', leaf, '-noout', '-pubkey')
        key_public = capture('openssl', 'pkey', '-in', candidate / 'private.key', '-pubout')
        if public != key_public:
            raise ValueError('Certificate and private key do not match')
        run('openssl', 'x509', '-in', leaf, '-noout', '-checkend', '604800',
            stdout=subprocess.DEVNULL)
        san = capture('openssl', 'x509', '-in', leaf, '-noout', '-ext', 'subjectAltName')
        san = {item.strip() for item in san.decode().partition('\n')[2].split(',')}
        if cfg['ADDRESS_MODE'] == 'domain':
            registration = dns_registration()
            if registration:
                wildcard = '*.' + registration['namespace']
                required = {'DNS:' + wildcard}
                identities = [('hostname', cfg[k]) for k in
                              ('SERVER_ADDRESS', 'TLS_CERT_HOST', 'SUBSCRIPTION_HOST') if cfg.get(k)]
                if cfg['REALITY_TARGET'].startswith('127.0.0.1:'):
                    identities.append(('hostname', cfg['REALITY_SNI']))
            else:
                base = cfg['BASE_DOMAIN']
                required = {f'DNS:{base}', f'DNS:*.{base}'}
                identities = [('hostname', cfg[k]) for k in
                              ('BASE_DOMAIN', 'SERVER_ADDRESS', 'TLS_CERT_HOST', 'SUBSCRIPTION_HOST')]
                if cfg['REALITY_TARGET'].startswith('127.0.0.1:'):
                    identities.append(('hostname', cfg['REALITY_SNI']))
        else:
            ip = cfg['SERVER_ADDRESS']
            required = {f'IP Address:{ip}'}
            identities = [('ip', ip)]
            if cfg.get('TLS_CERT_HOST'):
                required.add('DNS:' + cfg['TLS_CERT_HOST'])
                identities.append(('hostname', cfg['TLS_CERT_HOST']))
        if not required <= san:
            raise ValueError('Missing required certificate SAN')
        args = ['openssl', 'verify', '-purpose', 'sslserver',
                '-CAfile', ca, '-no-CApath', '-no-CAstore']
        if len(certs) > 1:
            args += ['-untrusted', intermediates]
        for kind, identity in identities:
            run(*args, '-verify_' + kind, identity, leaf, stdout=subprocess.DEVNULL)
    finally:
        leaf.unlink()
        intermediates.unlink()


def activate(source, cfg, ca):
    with tempfile.TemporaryDirectory(prefix='.candidate-', dir=SHARED) as directory:
        candidate = Path(directory)
        for name in ('fullchain.pem', 'private.key'):
            shutil.copyfile(source / name, candidate / name)
        verify(candidate, cfg, ca)
        current = SHARED / 'current'
        old = os.readlink(current) if current.is_symlink() else None
        if old and all((current / n).read_bytes() == (candidate / n).read_bytes()
                       for n in ('fullchain.pem', 'private.key')):
            return
        active = [s for s in SERVICES if subprocess.run(
            ['systemctl', 'is-active', '--quiet', s]).returncode == 0]
        gid = grp.getgrnam('vpncert').gr_gid
        for path in [candidate, *candidate.iterdir()]:
            os.chown(path, 0, gid)
            path.chmod(0o750 if path == candidate else 0o640)
        generation = candidate.with_name(candidate.name.replace('.candidate-', 'cert-', 1))
        candidate.rename(generation)
        pending = SHARED / '.next'

        def switch(name):
            pending.unlink(missing_ok=True)
            pending.symlink_to(name)
            pending.replace(current)

        try:
            switch(generation.name)
            if 'nginx' in active:
                run('nginx', '-t')
            for service in active:
                run('systemctl', 'reload' if service == 'nginx' else 'restart', service)
                run('systemctl', 'is-active', '--quiet', service)
        except BaseException:
            pending.unlink(missing_ok=True)
            if old:
                switch(old)
                for service in active:
                    if subprocess.run(['systemctl', 'restart', service]).returncode:
                        print(f'Rollback service recovery failed: {service}', file=sys.stderr)
            else:
                current.unlink(missing_ok=True)
            shutil.rmtree(generation)
            raise
        if old:
            shutil.rmtree(SHARED / old)
        print('Verified and deployed certificate pair.')


def cloudflare(cfg):
    path = Path(cfg.get('CF_TOKEN_FILE') or '/root/.secrets/cloudflare/acme.env')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise ValueError('Cloudflare token file must be a readable regular non-symlink file') from error
    with os.fdopen(fd, 'r', encoding='utf-8') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError('Cloudflare token file must be a root-owned regular file with mode 0600')
        secrets = {}
        for no, raw in enumerate(stream, 1):
            line = raw.strip()
            if not line or line.startswith('#'):
                continue
            if '=' not in line:
                raise ValueError(f'Invalid Cloudflare token file line {no}')
            key, value = line.split('=', 1)
            key, value = key.strip(), value.strip().strip('"').strip("'")
            if key in secrets:
                raise ValueError(f'Duplicate Cloudflare token file key: {key}')
            secrets[key] = value
    token = secrets.get('CF_Token', '')
    if not re.fullmatch(r'[A-Za-z0-9_-]{20,200}', token):
        raise ValueError('Set CF_Token in the Cloudflare token file')

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    opener = urllib.request.build_opener(NoRedirect())

    def api(endpoint):
        req = urllib.request.Request('https://api.cloudflare.com/client/v4' + endpoint,
                                     headers={'Authorization': 'Bearer ' + token})
        with opener.open(req, timeout=20) as response:
            body = json.load(response)
        if not body.get('success'):
            raise ValueError('Cloudflare API denied token validation or zone access')
        return body['result']

    if api('/user/tokens/verify').get('status') != 'active':
        raise ValueError('Cloudflare API token is inactive')
    zone = cfg['BASE_DOMAIN']
    zones = api('/zones?' + urllib.parse.urlencode({'name': zone, 'status': 'active'}))
    ids = [z['id'] for z in zones if z['name'] == zone]
    if len(ids) != 1 or not re.fullmatch(r'[a-f0-9]{32}', ids[0]):
        raise ValueError('Cloudflare token must have access to the active BASE_DOMAIN zone')
    env = {k: v for k, v in os.environ.items() if not k.startswith('CF_')}
    return {**env, 'CF_Token': token, 'CF_Zone_ID': ids[0]}


def install_acme(cfg, home):
    digest = ACME_SHA256
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        archive = root / 'acme.tar.gz'
        run('curl', '-qfsSL', '--proto', '=https', '--proto-redir', '=https',
            '--retry', '2', '--max-time', '120', '-o', archive,
            f'https://github.com/acmesh-official/acme.sh/archive/refs/tags/{ACME_VERSION}.tar.gz')
        if hashlib.sha256(archive.read_bytes()).hexdigest() != digest.lower():
            raise ValueError('acme.sh archive SHA-256 mismatch')
        run('tar', '-xzf', archive, '-C', root)
        source = root / f'acme.sh-{ACME_VERSION}'
        install_args = ['sh', './acme.sh', '--install', '--home', home, '--config-home', home,
                        '--nocron', '--noprofile']
        if cfg.get('ACME_EMAIL'):
            install_args += ['--accountemail', cfg['ACME_EMAIL']]
        run(*install_args, cwd=source)
    run('sh', home / 'acme.sh', '--home', home, '--config-home', home, '--upgrade',
        '--auto-upgrade', '0')


def domain_cert(cfg, source, initial):
    home = STATE / 'acme'
    registration = dns_registration()
    if registration:
        # A per-instance wildcard covers each one-label protocol endpoint only.
        domains = ('*.' + registration['namespace'],)
    else:
        base = cfg['BASE_DOMAIN']
        domains = (base, '*.' + base)
    env = cloudflare(cfg)
    if initial:
        install_acme(cfg, home)
    acme = ['sh', home / 'acme.sh', '--home', home, '--config-home', home,
            '--server', 'letsencrypt']
    if initial:
        issue = [*acme, '--issue', '--dns', 'dns_cf', '--keylength', 'ec-256']
        for domain in domains: issue += ['-d', domain]
        run(*issue, env=env)
        run(*acme, '--install-cert', '--ecc', '-d', domains[0],
            '--key-file', source / 'private.key',
            '--fullchain-file', source / 'fullchain.pem')
    else:
        run(*acme, '--cron', env=env)
    return system_ca_bundle()


def ipv4_cert(cfg, source, initial):
    ca = STATE / 'ipv4-ca.pem'
    key = STATE / 'ipv4-ca.key'
    if initial:
        run('openssl', 'req', '-new', '-x509', '-newkey', 'ec',
            '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-sha256', '-days', '3650',
            '-subj', '/CN=VPN Toolkit IPv4 Root CA',
            '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', key, '-out', ca)
    cert = source / 'fullchain.pem'
    if not initial and cert.is_file() and (source / 'private.key').is_file() and subprocess.run(
            ['openssl', 'x509', '-in', cert, '-checkend', '2592000', '-noout'],
            stdout=subprocess.DEVNULL).returncode == 0:
        try:
            verify(source, cfg, ca)
        except (ValueError, subprocess.CalledProcessError):
            print('Rebuilding invalid staged IPv4 leaf.', file=sys.stderr)
        else:
            return ca
    with tempfile.TemporaryDirectory(dir=STATE) as directory:
        temp = Path(directory)
        req, ext = temp / 'leaf.csr', temp / 'leaf.ext'
        san = 'IP:' + cfg['SERVER_ADDRESS']
        if cfg.get('TLS_CERT_HOST'):
            san += ',DNS:' + cfg['TLS_CERT_HOST']
        ext.write_text('basicConstraints=critical,CA:FALSE\n'
                       'keyUsage=critical,digitalSignature\n'
                       'extendedKeyUsage=serverAuth\n'
                       'subjectKeyIdentifier=hash\n'
                       'authorityKeyIdentifier=keyid,issuer\n'
                       'subjectAltName=' + san + '\n')
        run('openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
            '-noenc', '-subj', '/CN=VPN Toolkit IPv4', '-keyout', temp / 'private.key', '-out', req)
        run('openssl', 'x509', '-req', '-in', req, '-CA', ca, '-CAkey', key,
            '-days', '90', '-sha256', '-extfile', ext, '-out', temp / 'fullchain.pem')
        verify(temp, cfg, ca)
        for name in ('private.key', 'fullchain.pem'):
            (temp / name).replace(source / name)
    return ca


def system_ca_bundle():
    """Return the platform CA bundle path without weakening TLS verification."""
    try:
        release = {}
        for raw in Path('/etc/os-release').read_text().splitlines():
            if '=' in raw:
                key, value = raw.split('=', 1)
                release[key] = value.strip().strip('"').strip("'")
    except OSError as exc:
        raise ValueError('Cannot identify operating system CA bundle') from exc
    if release.get('ID') == 'debian' and release.get('VERSION_ID') == '12':
        candidate = Path('/etc/ssl/certs/ca-certificates.crt')
    elif release.get('ID') == 'ol' and release.get('VERSION_ID', '').startswith('9'):
        candidate = Path('/etc/pki/tls/certs/ca-bundle.crt')
    else:
        raise ValueError('Unsupported operating system for certificate verification')
    if not candidate.is_file():
        raise ValueError(f'Platform CA bundle is missing: {candidate}')
    return candidate


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('initial', 'renew'))
    args = parser.parse_args()
    os.umask(0o077)
    with (STATE / 'certificate.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        config = STATE / 'server.env'
        run(sys.executable, Path(__file__).with_name('validate-server-config.py'), config)
        cfg = parse_env(config)
        source = STATE / 'certificate-inbox'
        source.mkdir(exist_ok=True)
        issue = domain_cert if cfg['ADDRESS_MODE'] == 'domain' else ipv4_cert
        ca = issue(cfg, source, args.action == 'initial')
        activate(source, cfg, ca)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f'Certificate operation failed: {exc}', file=sys.stderr)
        sys.exit(1)
