#!/usr/bin/env python3
"""CD4.7A: read-only preliminary classification, independent of deployed layout.

No package, credential, configuration, service, firewall, or traffic changes.
No remote file staging: the operator's verified source is sent via SSH stdin.
This report never authorizes an upgrade or activation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys

SCHEMA = 'cd4.7a-v1'
PATH = '/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin'
META = '/etc/vpn-deploy/'
TRAFFIC = '/var/lib/vpn-deploy-traffic/'
CURRENT = '0.1.0-pre10-phase-cd3.3.8'
BASELINES = {'0.1.0-pre9', '0.1.0-pre9.3'}
HASHES = {
    'certificates.py': '1ad190e8fad4de2483a352c5da25218e60c12ec7f9705258f696cc83dfe38333',
    'vpn_dns.py': '479f3210a6dc60c83d119821419253fb45b85328d5928324b447917da07e4ce6',
    'vpn-dns': 'aec806111aea9ffd69af21a1e08618e50806edd24c1c773f25f3ea8cfc904780',
    'vpnctl-info.py': '8f033092c72a44eb3c4d2eb3e5cec3e8b70747bc08f6f1a297b5959220506de6',
}
PORTS = {'REALITY': (443, 'tcp', 'xray'), 'XHTTP': (8443, 'tcp', 'xray'),
         'ANYTLS': (2053, 'tcp', 'sing-box'), 'SS': (8388, 'tcp+udp', 'sing-box'),
         'HY2': (8444, 'udp', 'sing-box'), 'TUIC': (8445, 'udp', 'sing-box'),
         'TROJAN': (8446, 'tcp', 'xray'), 'VMESS': (8447, 'tcp', 'xray'),
         'SUBSCRIPTION': (8448, 'tcp', 'nginx')}
CORE = ('xray.service', 'sing-box.service', 'nginx.service',
        'vpn-cert-renew.timer', 'vpn-cert-renew.service', 'ssh.service', 'sshd.service')
TRAFFIC_UNITS = ('vpn-traffic-meter.service', 'vpn-traffic-sample.service',
                 'vpn-traffic-sample.timer', 'vpn-traffic-publish.service',
                 'vpn-traffic-publish.timer')
TOOLS = ('systemctl', 'ip', 'ss', 'nft', 'nginx', 'xray', 'sing-box',
         'openssl', 'vpnctl', 'vpn-sub', 'vpn-dns', 'acme.sh')
PATHS = (
    META.rstrip('/'), META+'state.json', META+'component-state.json', META+'server.env',
    META+'scripts', META+'engine/xray/config.json', META+'engine/sing-box/config.json',
    META+'secrets/credentials.json', META+'credentials.json', META+'subscriptions/mihomo.yaml',
    META+'subscriptions/shadowrocket.txt', META+'subscriptions/v2rayng.txt',
    META+'upgrade-transactions', META+'certificate.lock',
    '/usr/local/etc/xray/config.json', '/etc/xray/config.json', '/etc/sing-box/config.json',
    '/usr/local/bin/xray', '/usr/bin/xray', '/usr/local/bin/sing-box', '/usr/bin/sing-box',
    '/usr/local/bin/vpnctl', '/usr/local/bin/vpn-sub', '/usr/local/bin/vpn-dns',
    '/etc/systemd/system/xray.service', '/etc/systemd/system/sing-box.service',
    '/etc/nginx/nginx.conf', '/etc/nginx/conf.d/vpn-deploy.conf',
    '/etc/ssl/vpn', '/etc/ssl/vpn/shared/current', '/etc/ssl/vpn/shared/fullchain.pem',
    '/etc/ssl/vpn/shared/private.key', '/root/.acme.sh/acme.sh',
    '/opt/vpn-toolkit-traffic', TRAFFIC.rstrip('/'), TRAFFIC+'usage.json', TRAFFIC+'meter.retired', TRAFFIC+'nginx-original.conf',
    TRAFFIC+'quota-policy.json', TRAFFIC+'quota.blocked', TRAFFIC+'quota-journal.json',
    '/etc/systemd/system/xray.service.d/90-vpn-toolkit-traffic-quota.conf',
    '/etc/systemd/system/sing-box.service.d/90-vpn-toolkit-traffic-quota.conf',
) + tuple('/etc/systemd/system/'+u for u in TRAFFIC_UNITS)
UNIT_FIELDS = ('LoadState', 'ActiveState', 'UnitFileState', 'MainPID')
ALIAS = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
IFACE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}\Z')
VERSION = re.compile(r'0\.1\.0-pre[0-9]{1,2}(?:\.[0-9]{1,3})?(?:-phase-cd[0-9]{1,2}(?:\.[0-9]{1,3}){0,4})?\Z')
TOKEN = re.compile(r'[A-Za-z0-9._+-]{1,80}\Z')


def safe(value, pattern=TOKEN):
    return value if isinstance(value, str) and pattern.fullmatch(value) else 'unrecognized'


def unique_object(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError('duplicate key')
        out[k] = v
    return out


def json_object(raw):
    v = json.loads(raw, object_pairs_hook=unique_object)
    if not isinstance(v, dict):
        raise ValueError('not an object')
    return v


class Probe:
    """Filesystem and command seam for offline tests; CLI never accepts an alternate root."""
    def __init__(self, root=Path('/'), owner=0):
        self.root, self.owner = root, owner

    def path(self, name):
        return self.root / name.lstrip('/')

    def kind(self, name):
        try:
            mode = self.path(name).lstat().st_mode
        except FileNotFoundError:
            return 'absent'
        except OSError:
            return 'unreadable'
        return ('symlink' if stat.S_ISLNK(mode) else 'file' if stat.S_ISREG(mode)
                else 'directory' if stat.S_ISDIR(mode) else 'other')

    def read(self, name, limit=1048576):
        path = self.path(name)
        # Only read fixed metadata/component paths beneath nonsymlink parents.
        for parent in path.parents:
            if parent == self.root:
                break
            info = parent.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != self.owner
                    or info.st_mode & 0o022):
                raise ValueError('untrusted parent')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as f:
            info = os.fstat(f.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != self.owner
                    or info.st_mode & 0o022 or info.st_size > limit):
                raise ValueError('unsafe metadata')
            raw = f.read(limit + 1)
            if len(raw) > limit:
                raise ValueError('oversized metadata')
            return raw

    def os_release(self):
        # /etc/os-release may legitimately be a vendor symlink.
        path = self.path('/etc/os-release')
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != self.owner or info.st_mode & 0o022:
                raise ValueError('unsafe OS metadata')
            raw = stream.read(16385)
        if len(raw) > 16384:
            raise ValueError('oversized OS metadata')
        data = dict(line.split('=', 1) for line in raw.decode().splitlines()
                    if '=' in line and not line.startswith('#'))
        return safe(data.get('ID', '').strip('"')), safe(data.get('VERSION_ID', '').strip('"'))

    def machine(self):
        return platform.machine()

    def which(self, name):
        return shutil.which(name, path=PATH) is not None

    def run(self, *cmd):
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                stdin=subprocess.DEVNULL, timeout=8,
                                env={'PATH': PATH, 'LC_ALL': 'C', 'TZ': 'UTC'})
        if len(result.stdout) > 4*1024*1024:
            raise ValueError('excessive output')
        return result.returncode, result.stdout

    def journal(self):
        name = META+'upgrade-transactions'
        kind = self.kind(name)
        if kind == 'absent':
            return False
        if kind != 'directory':
            return None
        try:
            return any(p.name.endswith('.pending.json') for p in self.path(name).iterdir())
        except OSError:
            return None


def checked(p, *cmd):
    rc, data = p.run(*cmd)
    if rc:
        raise ValueError('probe failed')
    return data


def unit(p, name):
    rc, raw = p.run('systemctl', 'show', '--no-pager', name,
                    *('--property='+f for f in UNIT_FIELDS))
    props = dict(line.split('=', 1) for line in raw.decode().splitlines() if '=' in line)
    load = props.get('LoadState')
    if load == 'not-found' and rc in (0, 1, 4):
        return {'load': 'not-found', 'active': 'inactive', 'enabled': 'not-found', 'pid': 0}
    if rc or not {'LoadState', 'ActiveState'} <= props.keys():
        raise ValueError('unit probe failed')
    pid = props.get('MainPID', '0')
    return {'load': safe(load), 'active': safe(props['ActiveState']),
            'enabled': safe(props.get('UnitFileState') or 'unknown'),
            'pid': int(pid) if pid.isascii() and pid.isdigit() and len(pid) <= 10 else None}


def metadata(p, paths, issues):
    report = {'deployment_version': None, 'management_version': None,
              'management_identity': 'absent', 'address_mode': None,
              'port_plan': 'unknown'}
    state = component = None
    for name in ('state.json', 'component-state.json'):
        if paths[META+name] != 'absent':
            try:
                data = json_object(p.read(META+name))
                if name == 'state.json':
                    state = data
                    report['deployment_version'] = safe(data.get('version'), VERSION)
                    mode = data.get('address_mode')
                    report['address_mode'] = mode if mode in ('domain', 'ipv4') else None
                else:
                    component = data
                    report['management_version'] = safe(data.get('version'), VERSION)
            except (ValueError, OSError):
                issues.append('invalid_'+name.replace('.', '_').replace('-', '_'))
    if paths[META+'component-state.json'] != 'absent':
        report['management_identity'] = 'unverified'
        try:
            if (not state or not component or component.get('deployment_version') != state.get('version')
                    or component.get('components') != HASHES or component.get('version') != CURRENT):
                raise ValueError('unknown release')
            if any(hashlib.sha256(p.read(META+'scripts/'+n)).hexdigest() != h for n, h in HASHES.items()):
                raise ValueError('component mismatch')
            report['management_identity'] = 'cd3.3.8-hashes-match'
        except (ValueError, OSError):
            issues.append('management_identity_not_verified')
    planned = {k: v[0] for k, v in PORTS.items()}
    if paths[META+'server.env'] != 'absent':
        try:
            values = {}
            for line in p.read(META+'server.env').decode().splitlines():
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                key, sep, value = line.partition('=')
                key = key.strip()
                if not sep or not re.fullmatch(r'[A-Z][A-Z0-9_]*', key) or key in values:
                    raise ValueError('noncanonical env')
                values[key] = value.strip().strip('"').strip("'")
            if values.get('ADDRESS_MODE') in ('domain', 'ipv4'):
                if report['address_mode'] and values['ADDRESS_MODE'] != report['address_mode']:
                    issues.append('address_mode_mismatch')
                report['address_mode'] = values['ADDRESS_MODE']
            for k in PORTS:
                v = values.get(k+'_PORT', '')
                if not re.fullmatch(r'[0-9]{1,5}', v) or not 1 <= int(v) <= 65535:
                    raise ValueError('unexpected port')
            planned = {k:int(values[k+'_PORT']) for k in PORTS}
            report['port_plan'] = 'standard' if all(planned[k] == PORTS[k][0] for k in PORTS) else 'custom'
        except (ValueError, OSError):
            issues.append('server_env_port_plan_unverified')
    return report, planned


def route(p):
    routes = json.loads(checked(p, 'ip', '-j', '-4', 'route', 'show', 'default'))
    links = json.loads(checked(p, 'ip', '-j', 'link', 'show'))
    if not isinstance(routes, list) or not routes or not isinstance(links, list):
        return None
    if not all(isinstance(r, dict) and r.get('dst') == 'default' and not r.get('nexthops')
               and isinstance(r.get('dev'), str) for r in routes):
        return None
    names = {r['dev'] for r in routes}
    if len(names) != 1:
        return None
    name = next(iter(names))
    if name == 'lo' or not IFACE.fullmatch(name):
        return None
    rows = [r for r in links if isinstance(r, dict) and r.get('ifname') == name]
    if len(rows) != 1 or 'UP' not in rows[0].get('flags', []) or 'LOOPBACK' in rows[0].get('flags', []):
        return None
    idx = rows[0].get('ifindex')
    if type(idx) is not int or idx <= 0:
        return None
    return {'name': name, 'ifindex': idx}


def listeners(p, planned):
    rows = []
    for line in checked(p, 'ss', '-H', '-lntup').decode().splitlines():
        cols = line.split(None, 6)
        if len(cols) < 6 or cols[0] not in ('tcp', 'udp'):
            raise ValueError('unexpected listener output')
        address, sep, port = cols[4].rpartition(':')
        if not sep or not re.fullmatch(r'[0-9]{1,5}', port) or not 1 <= int(port) <= 65535:
            raise ValueError('unexpected listener port')
        owner = cols[6] if len(cols) > 6 else ''
        scope = 'wildcard' if address in ('*', '0.0.0.0', '[::]', '::') else 'specific'
        rows.append((cols[0], int(port), scope, owner))
    out = {}
    for key, (_, transports, expected) in PORTS.items():
        out[key] = {}
        for transport in transports.split('+'):
            port = planned[key]
            found = [r for r in rows if r[:2] == (transport, port)]
            out[key][transport] = {
                'port': port, 'listening': bool(found),
                'expected_owner': any('"'+expected+'"' in r[3] for r in found),
                'wildcard_expected_owner': any(r[2] == 'wildcard' and '"'+expected+'"' in r[3] for r in found),
            }
    occupied = sorted({r[1] for r in rows if r[1] in {80, 9000, 9443, *planned.values(), *(x[0] for x in PORTS.values())}})
    return out, occupied


def meter_table(p):
    data = json_object(checked(p, 'nft', '-j', 'list', 'tables'))
    rows = data['nftables']
    if not isinstance(rows, list) or any(not isinstance(r, dict) for r in rows):
        raise ValueError('invalid table listing')
    found = False
    for row in rows:
        if 'metainfo' in row and isinstance(row['metainfo'], dict):
            continue
        table = row.get('table')
        if not isinstance(table, dict) or not isinstance(table.get('family'), str) or not isinstance(table.get('name'), str):
            raise ValueError('invalid table entry')
        found |= table['family'] == 'inet' and table['name'] == 'vpn_toolkit_usage'
    return found


def classify(system, version, machine, paths, tools, units, meta, occupied, pending, traffic, issues):
    native = ((system, version, machine) == ('debian', '12', 'x86_64')
              or (system == 'ol' and (version == '9' or version.startswith('9.')) and machine == 'aarch64'))
    platform_gate = ('cd4.5-supported' if native else 'extension-needed')
    if traffic == 'present-or-partial':
        return platform_gate, 'existing-traffic-review'
    if pending is not False or any(v == 'unreadable' for v in paths.values()):
        return platform_gate, 'incomplete-or-conflicting-state'
    if meta['deployment_version'] is not None:
        if paths[META+'state.json'] != 'file' or meta['deployment_version'] == 'unrecognized':
            return platform_gate, 'incomplete-or-conflicting-state'
        if (traffic == 'absent' and native and meta['deployment_version'] in BASELINES and meta['management_identity'] == 'cd3.3.8-hashes-match'
                and meta['address_mode'] == 'domain' and meta['port_plan'] == 'standard'
                and all(units.get(u, {}).get('active') == 'active'
                        and units.get(u, {}).get('enabled') == 'enabled' for u in CORE[:4])
                and not issues):
            return platform_gate, 'cd4.5-preflight-candidate'
        return platform_gate, 'toolkit-compatibility-review'
    if paths[META.rstrip('/')] != 'absent' or paths[META+'component-state.json'] != 'absent':
        return platform_gate, 'incomplete-or-conflicting-state'
    engine = (any(tools.get(n) for n in ('xray', 'sing-box', 'vpnctl', 'vpn-sub', 'vpn-dns'))
              or any(paths[n] != 'absent' for n in (
                  '/usr/local/etc/xray/config.json', '/etc/xray/config.json', '/etc/sing-box/config.json',
                  '/usr/local/bin/xray', '/usr/bin/xray', '/usr/local/bin/sing-box', '/usr/bin/sing-box',
                  '/usr/local/bin/vpnctl', '/usr/local/bin/vpn-sub', '/usr/local/bin/vpn-dns',
                  '/etc/systemd/system/xray.service', '/etc/systemd/system/sing-box.service'))
              or any(units.get(n, {}).get('load') == 'loaded' for n in CORE[:2]))
    if engine:
        return platform_gate, 'legacy-adoption-review'
    if (traffic != 'absent' or occupied is None or occupied or tools.get('nginx') or paths['/etc/nginx/nginx.conf'] != 'absent'
            or paths['/etc/ssl/vpn'] != 'absent' or issues or not native
            or any(units.get(n, {}).get('load') != 'not-found' for n in CORE[:5])):
        return platform_gate, 'incomplete-or-conflicting-state'
    return platform_gate, 'fresh-install-review'


def audit(p):
    issues, errors = [], []
    def probe(label, action, default=None):
        try:
            return action()
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            errors.append(label)
            return default

    system, version = probe('os_release', p.os_release, ('unrecognized', 'unrecognized'))
    machine = safe(p.machine())
    paths = {name: p.kind(name) for name in PATHS}
    tools = {name: p.which(name) for name in TOOLS}
    units = {name: probe('unit:'+name, lambda n=name:unit(p,n), {'load':'unknown'})
             for name in CORE+TRAFFIC_UNITS}
    meta, planned = metadata(p, paths, issues)
    pending = probe('upgrade_journal', p.journal)
    if pending is None:
        errors.append('upgrade_journal_unverified')
    external = probe('default_route', lambda:route(p))
    if external is None:
        issues.append('default_interface_unverified')
    socket_info = probe('listeners', lambda:listeners(p,planned))
    sockets, occupied = socket_info if socket_info is not None else (None, None)
    existing_engine = (meta['deployment_version'] is not None or tools['xray'] or tools['sing-box']
                       or any(units[n].get('load') == 'loaded' for n in CORE[:2]))
    if existing_engine and sockets is not None and not all(
            v['wildcard_expected_owner'] for k in sockets.values() for v in k.values()):
        issues.append('standard_public_listener_set_not_verified')
    if meta['management_identity'] == 'cd3.3.8-hashes-match':
        canonical = (META+'server.env', META+'engine/xray/config.json', META+'engine/sing-box/config.json',
                     META+'secrets/credentials.json', META+'subscriptions/mihomo.yaml',
                     META+'subscriptions/shadowrocket.txt', META+'subscriptions/v2rayng.txt',
                     '/etc/nginx/conf.d/vpn-deploy.conf', '/usr/local/bin/xray', '/usr/local/bin/sing-box')
        if not all(paths[n] == 'file' for n in canonical) or paths['/etc/ssl/vpn/shared/current'] != 'symlink':
            issues.append('canonical_layout_not_verified')
        if any(paths[n] not in ('file','symlink') for n in (
                '/etc/ssl/vpn/shared/fullchain.pem', '/etc/ssl/vpn/shared/private.key')):
            issues.append('certificate_files_not_verified')
    table = probe('nft_tables', lambda:meter_table(p)) if tools['nft'] else None
    if not tools['nft']:
        issues.append('nft_missing')
    presence = [paths[n] != 'absent' for n in PATHS if n.startswith(TRAFFIC) or n in (
        TRAFFIC.rstrip('/'), '/opt/vpn-toolkit-traffic',
        '/etc/systemd/system/xray.service.d/90-vpn-toolkit-traffic-quota.conf',
        '/etc/systemd/system/sing-box.service.d/90-vpn-toolkit-traffic-quota.conf')
        or n in tuple('/etc/systemd/system/'+u for u in TRAFFIC_UNITS)]
    presence += [units[n].get('load') not in ('not-found','unknown') for n in TRAFFIC_UNITS]
    traffic = ('present-or-partial' if any(presence) or table is True else
               'unknown' if table is None or any(units[n].get('load') == 'unknown' for n in TRAFFIC_UNITS)
               else 'absent')
    gate, classification = classify(system,version,machine,paths,tools,units,meta,occupied,pending,traffic,issues+errors)
    complete = not errors and all(v != 'unreadable' for v in paths.values())
    return {'schema':SCHEMA, 'complete':complete, 'write_authorized':False,
            'platform':{'id':system,'version':version,'machine':machine,'cd45_gate':gate},
            'classification':classification, 'metadata':meta, 'tools':tools, 'paths':paths,
            'units':units, 'pending_upgrade':pending, 'default_interface':external,
            'expected_listeners':sockets, 'occupied_review_ports':occupied,
            'traffic':{'presence':traffic,'owned_table_present':table,
                       'quota_policy_file_present':paths[TRAFFIC+'quota-policy.json']!='absent',
                       'quota_block_marker_present':paths[TRAFFIC+'quota.blocked']!='absent'},
            'findings':sorted(set(issues)), 'probe_errors':sorted(set(errors))}


def parse_target(value):
    alias, sep, mode = value.rpartition(':')
    if not sep or not ALIAS.fullmatch(alias) or mode not in ('root','sudo'):
        raise argparse.ArgumentTypeError('target must be SSH_ALIAS:root or SSH_ALIAS:sudo')
    return alias, mode


def remote(alias, mode, source):
    argv = ['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
            '-o','ConnectTimeout=10','-o','ClearAllForwardings=yes',
            '-o','PermitLocalCommand=no','-o','ControlMaster=no','--',alias]
    argv += (['/usr/bin/sudo','-n'] if mode == 'sudo' else [])
    argv += ['/usr/bin/python3','-I','-B','-']
    try:
        result = subprocess.run(argv,input=source,stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL,timeout=150)
        if result.returncode not in (0,1) or len(result.stdout)>262144:
            raise ValueError('SSH or audit failed')
        data = json_object(result.stdout)
        required = {'schema','complete','write_authorized','platform','classification','metadata',
                    'tools','paths','units','pending_upgrade','default_interface',
                    'expected_listeners','occupied_review_ports','traffic','findings','probe_errors'}
        if (set(data) != required or data.get('schema') != SCHEMA or type(data.get('complete')) is not bool
                or (result.returncode == 0) != data['complete'] or data.get('write_authorized') is not False):
            raise ValueError('invalid audit response')
        return {'target':alias,'mode':mode,'report':data}
    except (OSError, ValueError, subprocess.SubprocessError):
        return {'target':alias,'mode':mode,'report':None,
                'error':'SSH/audit failed; check trusted host key, key authentication, root/sudo -n and Python 3. Raw remote output suppressed.'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target',action='append',type=parse_target,
                        help='existing SSH alias plus :root or :sudo; repeat for multiple hosts')
    args = parser.parse_args(argv)
    if args.target:
        if len(args.target)>16 or len({a for a,_ in args.target}) != len(args.target):
            parser.error('use 1–16 distinct SSH aliases')
        try:
            source = Path(__file__).read_bytes()
        except OSError:
            parser.error('cannot read verified local audit source')
        rows = []
        for alias, mode in args.target:
            print('Auditing '+alias+' ('+mode+')...', file=sys.stderr, flush=True)
            rows.append(remote(alias,mode,source))
        complete = all(r.get('report') and r['report']['complete'] for r in rows)
        print(json.dumps({'schema':SCHEMA,'complete':complete,'write_authorized':False,'targets':rows},
                         indent=2,sort_keys=True))
        return 0 if complete else 1
    if platform.system() != 'Linux' or os.geteuid() != 0:
        print('STOP: local audit requires Linux root; use --target from the Mac.',file=sys.stderr)
        return 2
    report = audit(Probe())
    print(json.dumps(report,indent=2,sort_keys=True))
    return 0 if report['complete'] else 1


if __name__ == '__main__':
    sys.exit(main())
