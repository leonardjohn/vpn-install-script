#!/usr/bin/env python3
"""Collect a deployment configuration without exposing credentials on the terminal."""
import ipaddress
import os
from pathlib import Path
import subprocess
import sys

from config_reader import parse_env


def ask(label, default=''):
    answer = input(f'{label}' + (f' [{default}]' if default else '') + ': ').strip()
    if len(answer.splitlines()) > 1 or any(not char.isprintable() for char in answer):
        raise ValueError('Enter a single printable value.')
    return answer or default


def collect(root, destination):
    mode = ask('Deployment mode (domain/ipv4)')
    if mode not in ('domain', 'ipv4'):
        raise SystemExit('Choose domain or ipv4.')
    template = 'server.env.example' if mode == 'domain' else 'server-ipv4.env.example'
    config = parse_env(root / 'config' / template)
    if mode == 'domain':
        config['BASE_DOMAIN'] = ask('Cloudflare DNS zone').lower()
        config['SERVER_ADDRESS'] = ask('VPN connection hostname')
        config['TLS_CERT_HOST'] = ask('VPN TLS certificate hostname', config['SERVER_ADDRESS'])
        config['SUBSCRIPTION_HOST'] = ask('HTTPS subscription hostname', config['SERVER_ADDRESS'])
        config['ACME_EMAIL'] = ask('ACME registration email')
        config['ACME_SHA256'] = ask('Independently verified SHA-256 of the pinned acme.sh archive')
        config['CF_TOKEN_FILE'] = ask('Path to the existing private Cloudflare token file',
                                     config['CF_TOKEN_FILE'])
    else:
        address = ipaddress.IPv4Address(ask('Public IPv4 address'))
        if not address.is_global or address.is_multicast:
            raise ValueError('Enter a public unicast IPv4 address.')
        config['SERVER_ADDRESS'] = str(address)
        config['TLS_CERT_HOST'] = ask('Optional DNS identity for VPN TLS (Enter to use IPv4)')
        print('Clients must trust the generated IPv4 private CA.', file=sys.stderr)
    config['REALITY_SNI'] = ask('REALITY SNI hostname')
    default_target = (config['REALITY_TARGET'] if mode == 'domain'
                      else config['REALITY_SNI'] + ':443')
    config['REALITY_TARGET'] = ask('REALITY target hostname:port or configured local fallback',
                                   default_target)
    config['TCP_CONGESTION_CONTROL'] = ask('TCP congestion control (auto/bbr/cubic)', 'auto')
    with destination.open('x') as file:
        file.write(''.join(f'{key}={value}\n' for key, value in config.items()))
    subprocess.run([sys.executable, root / 'scripts/validate-server-config.py', destination],
                   check=True)
    if ask('Proceed with installation (yes/no)', 'no') != 'yes':
        raise SystemExit('Installation cancelled.')


if __name__ == '__main__':
    os.umask(0o077)
    try:
        collect(Path(__file__).resolve().parents[1], Path(sys.argv[1]))
    except ValueError as error:
        sys.exit(str(error))
    except (EOFError, OSError, subprocess.CalledProcessError):
        sys.exit('Interactive configuration did not complete.')
