#!/usr/bin/env python3
"""Render one endpoint per protocol for the selected address mode."""
import base64
import json
from pathlib import Path
import sys
from urllib.parse import quote, urlencode

from config_reader import parse_env


PROTOCOLS = ('reality', 'xhttp', 'anytls', 'hysteria2', 'tuic', 'shadowsocks', 'trojan', 'vmess')
PROFILES = {'mihomo': 'mihomo.yaml', 'shadowrocket': 'shadowrocket.txt', 'v2rayng': 'v2rayng.txt'}


def b64(value):
    return base64.b64encode(value.encode()).decode()


def render(cfg, sec, out):
    server = cfg['SERVER_ADDRESS']
    tls_name = cfg['TLS_CERT_HOST'] or server
    labels = ['REALITY', 'XHTTP', 'AnyTLS', 'Hysteria2', 'TUIC', 'Shadowsocks', 'Trojan', 'VMess']
    keys = ['REALITY', 'XHTTP', 'ANYTLS', 'HY2', 'TUIC', 'SS', 'TROJAN', 'VMESS']
    ports = dict(zip(labels, (int(cfg[k + '_PORT']) for k in keys)))
    reality = sec['vless_reality_uuid']
    xhttp = sec['vless_xhttp_uuid']
    sni = cfg['REALITY_SNI']
    flow = cfg['REALITY_FLOW']
    public = sec['reality_public_key']
    short = sec['reality_short_id']
    ss = sec['shadowsocks_password']
    method = 'chacha20-ietf-poly1305'
    ws = {'path': '/vmess', 'headers': {'Host': server}}
    tls = {'tls': True, 'skip-cert-verify': False, 'servername': tls_name}
    options = [
        dict(type='vless', uuid=reality, network='tcp', flow=flow, tls=True,
             servername=sni, **{'client-fingerprint': 'chrome',
                                'reality-opts': {'public-key': public, 'short-id': short,
                                                'support-x25519mlkem768': True}}),
        dict(type='vless', uuid=xhttp, network='xhttp', **tls, **{'xhttp-opts': {'path': '/xhttp'}}),
        dict(type='anytls', password=sec['anytls_password'], sni=tls_name, **{'skip-cert-verify': False}),
        dict(type='hysteria2', password=sec['hysteria2_password'], sni=tls_name, **{'skip-cert-verify': False}),
        dict(type='tuic', uuid=sec['tuic_uuid'], password=sec['tuic_password'],
             sni=tls_name, alpn=['h3'], **{'skip-cert-verify': False, 'congestion-controller': 'bbr'}),
        dict(type='ss', cipher=method, password=ss, udp=True),
        dict(type='trojan', password=sec['trojan_password'], sni=tls_name, **{'skip-cert-verify': False}),
        dict(type='vmess', uuid=sec['vmess_uuid'], alterId=0, cipher='auto', network='ws',
             **tls, **{'ws-opts': ws}),
    ]
    proxies = [dict(name=label, server=server, port=ports[label], **config)
               for label, config in zip(labels, options)]
    profile = {'proxies': proxies,
               'proxy-groups': [{'name': 'VPN', 'type': 'select', 'proxies': labels}],
               'rules': ['MATCH,VPN']}
    (out / 'mihomo.yaml').write_text(json.dumps(profile, indent=2) + '\n')

    def uri(label, scheme, credential, params):
        return f'{scheme}://{credential}@{server}:{ports[label]}?{urlencode(params)}#{label}'

    verified = {'sni': tls_name, 'allowInsecure': '0', 'insecure': '0'}
    links = [
        uri('REALITY', 'vless', reality, {'type': 'tcp', 'security': 'reality',
            'encryption': 'none', 'flow': flow, 'sni': sni, 'fp': 'chrome', 'pbk': public, 'sid': short}),
        uri('XHTTP', 'vless', xhttp, {**verified, 'type': 'xhttp', 'security': 'tls',
            'encryption': 'none', 'path': '/xhttp', 'mode': 'auto'}),
        uri('AnyTLS', 'anytls', quote(sec['anytls_password'], safe=''), verified),
        uri('Hysteria2', 'hysteria2', quote(sec['hysteria2_password'], safe=''), verified),
        uri('TUIC', 'tuic', quote(sec['tuic_uuid'], safe='') + ':' + quote(sec['tuic_password'], safe=''),
            {**verified, 'alpn': 'h3', 'congestion_control': 'bbr'}),
        f'ss://{base64.urlsafe_b64encode(f"{method}:{ss}".encode()).decode().rstrip("=")}@{server}:{ports["Shadowsocks"]}#Shadowsocks',
        uri('Trojan', 'trojan', quote(sec['trojan_password'], safe=''), verified),
        'vmess://' + b64(json.dumps({'v': '2', 'ps': 'VMess', 'add': server,
            'port': str(ports['VMess']), 'id': sec['vmess_uuid'], 'aid': '0',
            'net': 'ws', 'type': 'none', 'host': server, 'path': '/vmess', 'tls': 'tls',
            'sni': tls_name, 'allowInsecure': False}, separators=(',', ':'))),
    ]
    (out / 'shadowrocket.txt').write_text('\n'.join(links) + '\n')
    (out / 'v2rayng.txt').write_text('\n'.join(links[i] for i in (0, 1, 5, 6, 7)) + '\n')


def main():
    config, credentials, output = map(Path, sys.argv[1:])
    render(parse_env(config), json.loads(credentials.read_text()), output)
