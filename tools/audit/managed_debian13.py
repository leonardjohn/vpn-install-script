#!/usr/bin/env python3
"""Explicit fresh Debian 13 audit extension; installed CD4.7 audit unchanged."""
import copy
import hashlib

VERSION = '0.1.0-pre10-phase-cd4.9.2'
IDENTITY = 'cd4.9.2-debian13-hashes-match'
CERT_HASH = '18fafd227a8e5e1e6610c5aa6ef4b17e4ca47a2171aabe594bfedd5c9949fce7'
CANONICAL = (
    '/etc/vpn-deploy/server.env', '/etc/vpn-deploy/state.json',
    '/etc/vpn-deploy/component-state.json',
    '/etc/vpn-deploy/engine/xray/config.json', '/etc/vpn-deploy/engine/sing-box/config.json',
    '/etc/vpn-deploy/secrets/credentials.json', '/etc/vpn-deploy/subscriptions/mihomo.yaml',
    '/etc/vpn-deploy/subscriptions/shadowrocket.txt', '/etc/vpn-deploy/subscriptions/v2rayng.txt',
    '/etc/nginx/conf.d/vpn-deploy.conf', '/usr/local/bin/xray', '/usr/local/bin/sing-box',
)


def hashes(audit):
    return dict(audit.HASHES, **{'certificates.py': CERT_HASH})


def verified_report(audit, probe, *, allow_ipv4=False):
    """Only replace the one known legacy identity finding after strict proof.

    Retain all other findings, errors, paths, listeners and platform checks.
    Never alter installed runtime code or the CD4.5 support classification.
    """
    r = copy.deepcopy(audit.audit(probe))
    try:
        p = r['platform']
        if (p['id'], p['version'], p['machine']) != ('debian', '13', 'x86_64'):
            raise ValueError()
        if not r['complete'] or r['pending_upgrade'] or r['classification'] != 'toolkit-compatibility-review':
            raise ValueError()
        meta = r['metadata']
        if (meta['deployment_version'] != '0.1.0-pre9.3' or meta['management_version'] != VERSION
                or meta['management_identity'] != 'unverified' or meta['address_mode'] != ('ipv4' if allow_ipv4 else 'domain')
                or meta['port_plan'] != 'standard'):
            raise ValueError()
        component = audit.json_object(probe.read('/etc/vpn-deploy/component-state.json'))
        expected = hashes(audit)
        if (component.get('version') != VERSION or component.get('deployment_version') != '0.1.0-pre9.3'
                or component.get('components') != expected):
            raise ValueError()
        # Verify all four exact files, not only declared hashes.
        if any(hashlib.sha256(probe.read('/etc/vpn-deploy/scripts/'+n)).hexdigest() != h
               for n, h in expected.items()):
            raise ValueError()
        paths = r['paths']
        if not all(paths.get(n) == 'file' for n in CANONICAL):
            raise ValueError()
        if paths.get('/etc/ssl/vpn/shared/current') != 'symlink' or any(
            paths.get('/etc/ssl/vpn/shared/'+n) not in ('file', 'symlink')
            for n in ('fullchain.pem', 'private.key')):
            raise ValueError()
        if 'management_identity_not_verified' not in r['findings']:
            raise ValueError()
        meta['management_identity'] = IDENTITY
        r['findings'].remove('management_identity_not_verified')
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        # Leave original report blocked. Do not claim acceptance for unknown state.
        pass
    return r
