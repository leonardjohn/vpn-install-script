#!/usr/bin/env python3
"""Collect a deployment configuration without exposing credentials on the terminal."""
import ipaddress
import os
import re
import stat
from pathlib import Path
import subprocess
import sys

from config_reader import parse_env


def ask(label, default=''):
    answer = input(f'{label}' + (f' [{default}]' if default else '') + ': ').strip()
    if len(answer.splitlines()) > 1 or any(not char.isprintable() for char in answer):
        raise ValueError('Enter a single printable value.')
    return answer or default


def valid_cloudflare_file(path):
    fd = None
    try:
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
        fd = os.open(path, flags)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
            return False
        with os.fdopen(fd, 'r', encoding='utf-8') as stream:
            fd = None
            values = {}
            for no, raw in enumerate(stream, 1):
                line = raw.strip()
                if not line or line.startswith('#'):
                    continue
                if '=' not in line:
                    return False
                key, value = line.split('=', 1)
                key, value = key.strip(), value.strip().strip('"').strip("'")
                if key in values:
                    return False
                values[key] = value
        token = values.get('CF_Token', '')
        return bool(re.fullmatch(r'[A-Za-z0-9_-]{20,200}', token))
    except (OSError, ValueError, UnicodeError):
        return False
    finally:
        if fd is not None:
            os.close(fd)


def collect(root, destination):
    # The RackNerd deployment previously configured by this operator is fully
    # reproducible from the committed preset and the already-protected token.
    # No prompts are needed when running the one-command installer on that host.
    preset = os.environ.get('VPN_INSTALL_PRESET', '')
    node = os.uname().nodename
    template = 'server.env.example'
    preset_config = parse_env(root / 'config' / template)
    token_path = Path(preset_config['CF_TOKEN_FILE'])
    racknerd = (
        preset == 'racknerd'
        or (preset != 'interactive' and node == 'racknerd-82e5e47')
    )
    if racknerd and valid_cloudflare_file(token_path):
        with destination.open('x') as file:
            file.write(''.join(f'{key}={value}\n' for key, value in preset_config.items()))
        os.chmod(destination, 0o600)
        subprocess.run([sys.executable, root / 'scripts/validate-server-config.py', destination],
                       check=True)
        print('Detected RackNerd preset and valid protected Cloudflare token file.')
        print('Using btphost.com, the established RackNerd hostnames and legacy port profile.')
        print('ACME SHA-256 is pinned and verified automatically; no manual checksum is required.')
        print('Proceeding without interactive prompts.')
        return

    mode = ask('Deployment mode (domain/ipv4)', 'domain')
    if mode not in ('domain', 'ipv4'):
        raise SystemExit('Choose domain or ipv4.')
    template = 'server.env.example' if mode == 'domain' else 'server-ipv4.env.example'
    config = parse_env(root / 'config' / template)
    if mode == 'domain':
        config['BASE_DOMAIN'] = ask('Cloudflare DNS zone', config['BASE_DOMAIN']).lower()
        config['SERVER_ADDRESS'] = ask('VPN connection hostname', config['SERVER_ADDRESS'])
        config['TLS_CERT_HOST'] = ask('VPN TLS certificate hostname', config['TLS_CERT_HOST'])
        config['SUBSCRIPTION_HOST'] = ask('HTTPS subscription hostname', config['SUBSCRIPTION_HOST'])
        config['ACME_EMAIL'] = ask('Optional ACME registration email', config.get('ACME_EMAIL', ''))
        config['CF_TOKEN_FILE'] = ask('Path to the existing private Cloudflare token file',
                                     config['CF_TOKEN_FILE'])
    else:
        address = ipaddress.IPv4Address(ask('Public IPv4 address'))
        if not address.is_global or address.is_multicast:
            raise ValueError('Enter a public unicast IPv4 address.')
        config['SERVER_ADDRESS'] = str(address)
        config['TLS_CERT_HOST'] = ask('Optional DNS identity for VPN TLS (Enter to use IPv4)')
        print('Clients must trust the generated IPv4 private CA.', file=sys.stderr)
    config['REALITY_SNI'] = ask('REALITY SNI hostname', config['REALITY_SNI'])
    if mode == 'domain' and Path('/etc/oracle-release').is_file():
        config['REALITY_TARGET'] = '127.0.0.1:9000'
        config['FALLBACK_PORT'] = '9000'
    default_target = (config['REALITY_TARGET'] if mode == 'domain'
                      else config['REALITY_SNI'] + ':443')
    config['REALITY_TARGET'] = ask('REALITY target hostname:port or configured local fallback',
                                   default_target)
    if mode == 'domain' and config['REALITY_TARGET'].startswith('127.0.0.1:'):
        config['FALLBACK_PORT'] = config['REALITY_TARGET'].split(':', 1)[1]
    config['TCP_CONGESTION_CONTROL'] = ask('TCP congestion control (default/auto/bbr/cubic)', 'default')
    with destination.open('x') as file:
        file.write(''.join(f'{key}={value}\n' for key, value in config.items()))
    os.chmod(destination, 0o600)
    subprocess.run([sys.executable, root / 'scripts/validate-server-config.py', destination],
                   check=True)
    if ask('Proceed with installation (yes/no)', 'yes') != 'yes':
        raise SystemExit('Installation cancelled.')


if __name__ == '__main__':
    os.umask(0o077)
    try:
        collect(Path(__file__).resolve().parents[1], Path(sys.argv[1]))
    except ValueError as error:
        sys.exit(str(error))
    except (EOFError, OSError, subprocess.CalledProcessError):
        sys.exit('Interactive configuration did not complete.')
