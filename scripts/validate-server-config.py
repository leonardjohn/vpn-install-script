#!/usr/bin/env python3
import ipaddress, re, sys
from pathlib import Path

cfg_path = Path(sys.argv[1] if len(sys.argv) > 1 else 'config/server.env')
if not cfg_path.is_file():
    raise SystemExit(f'ERROR: config file not found: {cfg_path}')
values = {}
for no, raw in enumerate(cfg_path.read_text().splitlines(), 1):
    line = raw.strip()
    if not line or line.startswith('#'):
        continue
    if '=' not in line:
        raise SystemExit(f'ERROR: invalid config line {no}')
    k, v = line.split('=', 1)
    k, v = k.strip(), v.strip().strip('"').strip("'")
    if not re.fullmatch(r'[A-Z][A-Z0-9_]*', k):
        raise SystemExit(f'ERROR: invalid key on line {no}')
    if k in values:
        raise SystemExit(f'ERROR: duplicate key {k} on line {no}')
    values[k] = v

def get(k, default=''):
    return values.get(k, default)
def need(k):
    if not get(k): raise SystemExit(f'ERROR: {k} must be set')
def hostname(s):
    if len(s) > 253 or not s or s.endswith('.'):
        return False
    labels = s.split('.')
    return len(labels) >= 2 and not labels[-1].isdigit() and all(len(x) <= 63 and re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?', x) for x in labels)

def within_zone(name, zone):
    """Accept the zone apex or any true descendant, at any label depth."""
    name, zone = name.lower(), zone.lower()
    return name == zone or name.endswith('.' + zone)
def port(k):
    need(k)
    if not re.fullmatch(r'[1-9][0-9]{0,4}', get(k)): raise SystemExit(f'ERROR: {k} must be a decimal port')
    n = int(get(k))
    if not 1 <= n <= 65535: raise SystemExit(f'ERROR: {k} out of range')
    return n
network_mode = get('TCP_CONGESTION_CONTROL', 'default')
if network_mode not in ('default', 'auto', 'bbr', 'cubic'): raise SystemExit('ERROR: TCP_CONGESTION_CONTROL must be default, auto, bbr or cubic')
mode = get('ADDRESS_MODE')
if mode not in ('domain', 'ipv4'): raise SystemExit('ERROR: ADDRESS_MODE must be domain or ipv4')
for k in ('SERVER_ADDRESS','REALITY_TARGET','REALITY_SNI','REALITY_FLOW','REALITY_MIN_CLIENT_VER','TLS_CERT_MODE'):
    need(k)
try: ipaddress.ip_address(get('SERVER_ADDRESS'))
except ValueError: server_is_ip = False
else: server_is_ip = True
if mode == 'domain':
    if server_is_ip or not hostname(get('SERVER_ADDRESS')): raise SystemExit('ERROR: domain mode requires SERVER_ADDRESS to be a hostname')
    need('BASE_DOMAIN'); need('TLS_CERT_HOST'); need('SUBSCRIPTION_HOST')
    if not hostname(get('TLS_CERT_HOST')) or not hostname(get('SUBSCRIPTION_HOST')): raise SystemExit('ERROR: TLS_CERT_HOST and SUBSCRIPTION_HOST must be hostnames')
    if get('TLS_CERT_MODE') != 'acme': raise SystemExit('ERROR: domain mode requires TLS_CERT_MODE=acme')
    if get('ACME_EMAIL') and not re.fullmatch(r'[A-Za-z0-9.!_+%-]+@[A-Za-z0-9.-]+', get('ACME_EMAIL')): raise SystemExit('ERROR: ACME_EMAIL does not look like an email address')
    base = get('BASE_DOMAIN')
    if not hostname(base) or base != base.lower(): raise SystemExit('ERROR: BASE_DOMAIN must be a lowercase DNS zone')
    for k in ('SERVER_ADDRESS', 'TLS_CERT_HOST', 'SUBSCRIPTION_HOST'):
        name = get(k).lower()
        if not within_zone(name, base):
            raise SystemExit(f'ERROR: {k} must be the apex or a subdomain of BASE_DOMAIN')
else:
    try: ipaddress.IPv4Address(get('SERVER_ADDRESS'))
    except ValueError: raise SystemExit('ERROR: ipv4 mode requires a valid IPv4 SERVER_ADDRESS')
    if get('BASE_DOMAIN') or get('SUBSCRIPTION_HOST') or get('ACME_EMAIL'):
        raise SystemExit('ERROR: in ipv4 mode BASE_DOMAIN, SUBSCRIPTION_HOST and ACME_EMAIL must be empty')
    if get('TLS_CERT_HOST') and not hostname(get('TLS_CERT_HOST')):
        raise SystemExit('ERROR: optional IPv4-mode TLS_CERT_HOST must be a DNS hostname')
    if get('TLS_CERT_MODE') != 'private_ca': raise SystemExit('ERROR: ipv4 mode requires TLS_CERT_MODE=private_ca')
if not hostname(get('REALITY_SNI')): raise SystemExit('ERROR: REALITY_SNI must be a hostname, never an IP or URL')
host, sep, number = get('REALITY_TARGET').rpartition(':')
if not sep or not re.fullmatch(r'[1-9][0-9]{0,4}', number) or int(number) > 65535:
    raise SystemExit('ERROR: REALITY_TARGET must be hostname:port or 127.0.0.1:port')
target_port = int(number)
if host == '127.0.0.1':
    base = get('BASE_DOMAIN')
    sni = get('REALITY_SNI').lower()
    if mode != 'domain' or not within_zone(sni, base):
        raise SystemExit('ERROR: local REALITY target requires domain mode and an SNI within BASE_DOMAIN')
elif not hostname(host) or host.lower() in (get('SERVER_ADDRESS').lower(), 'localhost'):
    raise SystemExit('ERROR: external REALITY target must be a separate DNS hostname')
for field, path in (('TLS_CERT_FILE', '/etc/ssl/vpn/shared/fullchain.pem'),
                    ('TLS_KEY_FILE', '/etc/ssl/vpn/shared/private.key')):
    if get(field, path) != path:
        raise SystemExit(f'ERROR: {field} must be {path}')
ports = {k: port(k) for k in ('REALITY_PORT','XHTTP_PORT','ANYTLS_PORT','HY2_PORT','TUIC_PORT','SS_PORT','TROJAN_PORT','VMESS_PORT','SUBSCRIPTION_PORT','FALLBACK_PORT')}
if len(set(ports.values())) != len(ports): raise SystemExit('ERROR: configured ports must be unique')
if host == '127.0.0.1' and ports['FALLBACK_PORT'] != target_port: raise SystemExit('ERROR: FALLBACK_PORT must match REALITY_TARGET port')
if {22, 80} & set(ports.values()): raise SystemExit('ERROR: ports 22 and 80 are reserved')
print('Configuration syntax: PASS')
print(f'Address mode: {mode}')
print(f'Client connection address: {get("SERVER_ADDRESS")}')
print(f'REALITY SNI: {get("REALITY_SNI")}')
print(f'REALITY target: {get("REALITY_TARGET")}')
print(f'TLS certificate mode: {get("TLS_CERT_MODE")}')
print('Port plan: PASS (all configured ports are unique)')
print('NOTE: DNS ownership, SNI/target compatibility, certificate issuance and live port availability are not proven by this syntax check.')
