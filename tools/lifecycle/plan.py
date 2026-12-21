#!/usr/bin/env python3
"""CD4.7B1 offline migration planner. Never executes or authorizes changes."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import sys
import os

SCHEMA = 'cd4.7b1-plan-v1'
SOURCE_SCHEMA = 'cd4.7a-v1'
ALIAS = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
IFACE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}\Z')
PORTS = {'REALITY': ('tcp',), 'XHTTP': ('tcp',), 'ANYTLS': ('tcp',),
         'SS': ('tcp','udp'), 'HY2': ('udp',), 'TUIC': ('udp',),
         'TROJAN': ('tcp',), 'VMESS': ('tcp',), 'SUBSCRIPTION': ('tcp',)}
MAX_BYTES = 2*1024*1024
STEPS = [
    'revalidate-live-identity-and-protected-files',
    'review-nftables-userspace-package-and-existing-firewall',
    'review-effective-engine-bindings-subscription-nginx-and-certificate-renewal',
    'confirm-private-backup-and-tested-rollback',
    'confirm-quota-and-accounting-policy',
    'candidate-counter-only-native-dry-run',
    'separately-authorize-meter-activation-and-validate-live-client-traffic',
    'separately-authorize-header-publication-and-validate-unchanged-subscription-bodies',
    'separately-authorize-scheduled-sampling',
    'separately-authorize-quota-enforcement-after-acceptance',
]
PROTECT = [
    'xray-and-sing-box-binaries-and-engine-configs',
    'all-protocol-addresses-ports-credentials-and-keys',
    'existing-certificate-issuance-renewal-and-keypaths',
    'nginx-nonsubscription-config-and-subscription-urls-bodies',
    'ssh-firewall-routing-bbr-and-existing-management-state',
]


def require(value):
    if not value:
        raise ValueError('invalid or incomplete audit format')


def unique(pairs):
    out = {}
    for k,v in pairs:
        require(k not in out)
        out[k] = v
    return out


def load(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_BYTES)
        raw = stream.read(MAX_BYTES+1)
    require(len(raw) <= MAX_BYTES)
    return json.loads(raw,object_pairs_hook=unique), hashlib.sha256(raw).hexdigest()


def pending_or_traffic(r):
    traffic=r['traffic']
    return (r['pending_upgrade'] or traffic['presence'] not in ('absent','unknown')
            or traffic['owned_table_present'] is True or traffic['quota_policy_file_present']
            or traffic['quota_block_marker_present'])


def target_plan(record, *, allow_fresh_managed=False, allow_debian13_fresh=False, allow_oracle9_fresh=False, allow_ipv4_fresh=False):
    require(isinstance(record,dict))
    alias,mode = record.get('target'),record.get('mode')
    require(isinstance(alias,str) and ALIAS.fullmatch(alias) and mode in ('root','sudo'))
    base={'target':alias,'ssh_mode':mode,'write_authorized':False,'apply_ready':False,
          'protect':PROTECT,'requested_quota_bytes':None,'quota_enforcement':'not-authorized'}
    r = record.get('report')
    if r is None:
        return dict(base,adapter='unclassified',status='blocked',blockers=['target-audit-failed'])
    require(isinstance(r,dict) and r.get('schema')==SOURCE_SCHEMA and r.get('write_authorized') is False
            and type(r.get('complete')) is bool)
    if not r['complete']:
        return dict(base,adapter='unclassified',status='blocked',blockers=['target-audit-incomplete'])
    require(all(isinstance(r.get(k),dict) for k in ('metadata','platform','paths','tools','units','traffic')))
    require(isinstance(r.get('findings'),list) and isinstance(r.get('probe_errors'),list))
    metadata,platform,paths,tools,units,traffic=(r[k] for k in ('metadata','platform','paths','tools','units','traffic'))
    require(type(tools.get('nft')) is bool and type(r.get('pending_upgrade')) is bool)
    require(traffic.get('presence') in ('absent','unknown','present-or-partial'))
    require(traffic.get('owned_table_present') is None or type(traffic['owned_table_present']) is bool)
    require(type(traffic.get('quota_policy_file_present')) is bool and type(traffic.get('quota_block_marker_present')) is bool)
    os_id,version,machine = platform.get('id'),platform.get('version'),platform.get('machine')
    classification=r.get('classification')
    known_platform=(os_id,machine)==('debian','x86_64') and version in ('12','13')
    oracle=(os_id=='ol' and machine=='aarch64' and isinstance(version,str) and bool(re.fullmatch(r'9(?:\.[0-9]+)+',version)))
    adapter='unclassified'
    blockers=[]
    if (not allow_ipv4_fresh and known_platform and version=='12' and classification=='toolkit-compatibility-review'
            and metadata.get('deployment_version')=='0.1.0-pre6'
            and metadata.get('address_mode')=='domain'
            and metadata.get('management_identity')=='absent'
            and all(paths.get(p)=='file' for p in ('/etc/vpn-deploy/server.env','/etc/vpn-deploy/state.json',
                '/etc/vpn-deploy/engine/xray/config.json','/etc/vpn-deploy/engine/sing-box/config.json',
                '/etc/vpn-deploy/secrets/credentials.json','/etc/nginx/conf.d/vpn-deploy.conf'))):
        adapter='managed-pre6-canonical-layout-candidate'
        blockers+=['pre6-add-on-compatibility-validation','verify-canonical-token-protected-subscription-layout',
                   'validate-existing-certificate-lock-and-renewal']
    elif (allow_fresh_managed and not (allow_debian13_fresh and allow_oracle9_fresh) and
            ((known_platform and not allow_oracle9_fresh and ((version=='12' and not allow_debian13_fresh and
              metadata.get('management_identity')=='cd3.3.8-hashes-match' and
              metadata.get('management_version')=='0.1.0-pre10-phase-cd3.3.8')
             or (version=='13' and allow_debian13_fresh and
                 metadata.get('management_identity')=='cd4.9.2-debian13-hashes-match' and
                 metadata.get('management_version')=='0.1.0-pre10-phase-cd4.9.2')))
             or (oracle and allow_oracle9_fresh and not allow_debian13_fresh
                 and classification==('toolkit-compatibility-review' if allow_ipv4_fresh else 'cd4.5-preflight-candidate') and tools['nft']
                 and traffic['presence']=='absent' and traffic['owned_table_present'] is False
                 and not r['findings']
                 and metadata.get('management_identity')=='cd3.3.8-hashes-match'
                 and metadata.get('management_version')=='0.1.0-pre10-phase-cd3.3.8'))
            and classification in ('toolkit-compatibility-review','cd4.5-preflight-candidate')
            and metadata.get('deployment_version')=='0.1.0-pre9.3'
            and metadata.get('address_mode')==('ipv4' if allow_ipv4_fresh else 'domain') and metadata.get('port_plan')=='standard'
            and not set(r['findings'])-{'nft_missing'}
            and not pending_or_traffic(r)
            and all(paths.get(p)=='file' for p in ('/etc/vpn-deploy/server.env','/etc/vpn-deploy/state.json',
                '/etc/vpn-deploy/component-state.json','/etc/vpn-deploy/engine/xray/config.json',
                '/etc/vpn-deploy/engine/sing-box/config.json','/etc/vpn-deploy/secrets/credentials.json',
                '/etc/nginx/conf.d/vpn-deploy.conf'))
            and all(units.get(n,{}).get('active')=='active' and units.get(n,{}).get('enabled')=='enabled'
                    for n in ('xray.service','sing-box.service','nginx.service','vpn-cert-renew.timer'))):
        adapter=('managed-cd49c-oracle9-fresh-canonical-layout-candidate' if oracle else
                 'managed-cd49b-fresh-canonical-layout-candidate' if version=='13'
                 else 'managed-cd48-fresh-canonical-layout-candidate')
        if allow_ipv4_fresh:
            adapter='managed-cd49d-'+('oracle9' if oracle else 'debian'+version)+'-ipv4-fresh-canonical-layout-candidate'
        blockers+=['cd49d-native-ipv4-fresh-install-acceptance-pending' if allow_ipv4_fresh else
                   'cd49c-native-fresh-install-acceptance-pending' if oracle else
                   'cd49b-native-fresh-install-acceptance-pending' if version=='13'
                   else 'cd48-native-fresh-install-acceptance-pending']
    elif (not allow_fresh_managed and not allow_debian13_fresh and not allow_oracle9_fresh and not allow_ipv4_fresh and known_platform and version=='13' and classification=='legacy-adoption-review'
            and paths.get('/etc/vpn-deploy')=='absent'
            and paths.get('/usr/local/etc/xray/config.json')=='file'
            and paths.get('/etc/sing-box/config.json')=='file'):
        adapter='legacy-debian13-path-adapter-candidate'
        blockers+=['debian13-native-validation','legacy-config-and-subscription-adapter-required',
                   'identify-effective-nginx-subscription-config','establish-safe-renewal-coordination-without-migrating-acme']
    else:
        blockers.append('unsupported-or-unverified-deployment-adapter')
    if r['probe_errors']:
        blockers.append('audit-probe-errors')
    if r['pending_upgrade']:
        blockers.append('pending-upgrade-transaction')
    if traffic['presence']!='absent':
        blockers.append('traffic-ownership-not-proven-absent')
    if traffic['presence']=='present-or-partial' or traffic['owned_table_present'] is True             or traffic['quota_policy_file_present'] or traffic['quota_block_marker_present']:
        blockers.append('existing-traffic-state-do-not-initialize')
    if not tools['nft']:
        blockers.append('nft-userspace-missing-package-and-firewall-review-required')
    for name in ('xray.service','sing-box.service','nginx.service'):
        u=units.get(name)
        if not isinstance(u,dict) or u.get('active')!='active' or u.get('enabled')!='enabled':
            blockers.append('engine-or-nginx-unit-not-active-enabled')
    ext=r.get('default_interface')
    if not isinstance(ext,dict) or not isinstance(ext.get('name'),str) or not IFACE.fullmatch(ext['name'])             or ext['name']=='lo' or type(ext.get('ifindex')) is not int or ext['ifindex']<=0:
        iface=None
        blockers.append('default-interface-not-verified')
    else:
        iface={'name':ext['name'],'ifindex':ext['ifindex']}
    exposed=r.get('expected_listeners')
    ports={}
    listening_ok=True
    if not isinstance(exposed,dict) or set(exposed)!=set(PORTS):
        listening_ok=False
    else:
        for protocol,transports in PORTS.items():
            info=exposed[protocol]
            if not isinstance(info,dict) or set(info)!=set(transports):
                listening_ok=False
                continue
            group=set()
            for transport in transports:
                entry=info[transport]
                if not isinstance(entry,dict):
                    listening_ok=False
                    continue
                port=entry.get('port')
                if type(port) is not int or not 1<=port<=65535 or port in (22,80):
                    listening_ok=False
                    continue
                group.add(port)
                if any(entry.get(k) is not True for k in ('listening','expected_owner','wildcard_expected_owner')):
                    listening_ok=False
            if len(group)==1:
                ports[protocol]=next(iter(group))
            else:
                listening_ok=False
    if len(ports)!=len(PORTS) or len(set(ports.values()))!=len(PORTS):
        listening_ok=False
    if not listening_ok:
        blockers.append('listener-ownership-or-port-plan-not-verified')
    candidate=None
    if listening_ok and iface and adapter!='unclassified':
        candidate={'interface':iface,'protocol_ports':ports,
                   'count_tcp_ports':sorted(ports[k] for k,ts in PORTS.items() if k!='SUBSCRIPTION' and 'tcp' in ts),
                   'count_udp_ports':sorted(ports[k] for k,ts in PORTS.items() if 'udp' in ts),
                   'exclude_subscription_port':ports['SUBSCRIPTION'],
                   'ssh_and_local_fallback_exclusion_required':True,
                   'ssh_port_verified':False,'fallback_port_verified':False,
                   'source':'audited-configured-ports-and-listeners' if adapter.startswith('managed') else 'standard-port-listener-candidates-only'}
    blockers+=['renewal-and-effective-nginx-inheritance-not-verified',
               'live-native-meter-dry-run-not-performed',
               'recovery-and-rollback-not-verified',
               'monthly-quota-not-confirmed',
               'write-capable-transaction-not-implemented']
    return dict(base,status='review-only',adapter=adapter,blockers=sorted(set(blockers)),
                meter_candidate=candidate,steps=STEPS,
                accounting='client-facing VPN transport packet bytes; not provider billing or per-user payload',
                core_upgrade_required_for_traffic='not-established; prefer separately validated non-destructive add-on')


def plan(audit):
    require(isinstance(audit,dict) and audit.get('schema')==SOURCE_SCHEMA
            and audit.get('write_authorized') is False and type(audit.get('complete')) is bool)
    targets=audit.get('targets')
    require(isinstance(targets,list) and 1<=len(targets)<=16)
    plans=[target_plan(r) for r in targets]
    require(len({r['target'] for r in plans})==len(plans))
    return {'schema':SCHEMA,'source_audit_complete':audit['complete'],'write_authorized':False,
            'apply_ready':False,'target_plans':plans}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit-file',required=True,type=Path)
    args=parser.parse_args(argv)
    try:
        audit,sha=load(args.audit_file)
        result=plan(audit)
        result['source_audit_sha256']=sha
    except (OSError,ValueError,TypeError,KeyError,RecursionError):
        print('STOP: invalid/unreadable audit JSON. No plan or changes.',file=sys.stderr)
        return 2
    print(json.dumps(result,indent=2,sort_keys=True))
    return 0

if __name__=='__main__':
    sys.exit(main())
