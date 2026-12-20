"""Dedicated nftables counter-only client-facing VPN transport meter.

No accept/drop/reject/mark/NAT rule, firewall service change, or ruleset flush.
A separate table with base-chain accept policy does not bypass other chains.
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import uuid

TABLE='vpn_toolkit_usage'
TCP=('REALITY_PORT','XHTTP_PORT','ANYTLS_PORT','SS_PORT','TROJAN_PORT','VMESS_PORT')
UDP=('HY2_PORT','TUIC_PORT','SS_PORT')

def plan_text(config,interface):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}',interface) or interface=='lo':
        raise ValueError('invalid external interface')
    values={}
    for line in config.splitlines():
        if line.strip() and not line.lstrip().startswith('#'):
            key,val=line.split('=',1);key=key.strip()
            if key in values:raise ValueError('duplicate configuration key')
            values[key]=val.strip().strip('"').strip("'")
    keys=set(TCP+UDP+('SUBSCRIPTION_PORT','FALLBACK_PORT'))
    ports={k:int(values[k]) for k in keys}
    if any(not 1<=v<=65535 for v in ports.values()) or len(set(ports.values()))!=len(ports) or 22 in ports.values():
        raise ValueError('conflicting or unsafe VPN port plan')
    tcp=', '.join(str(ports[k]) for k in TCP);udp=', '.join(str(ports[k]) for k in UDP)
    return f'''create table inet {TABLE}
add counter inet {TABLE} client_upload
add counter inet {TABLE} client_download
add chain inet {TABLE} upload {{ type filter hook input priority 10; policy accept; }}
add chain inet {TABLE} download {{ type filter hook output priority 10; policy accept; }}
add rule inet {TABLE} upload iifname "{interface}" tcp dport {{ {tcp} }} counter name client_upload
add rule inet {TABLE} upload iifname "{interface}" udp dport {{ {udp} }} counter name client_upload
add rule inet {TABLE} download oifname "{interface}" tcp sport {{ {tcp} }} counter name client_download
add rule inet {TABLE} download oifname "{interface}" udp sport {{ {udp} }} counter name client_download
'''

def nft(*args,data=None):
    try: return subprocess.run(['nft',*args],input=data,check=True,stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,timeout=15).stdout
    except (OSError,subprocess.SubprocessError) as exc:
        raise ValueError('nftables meter unavailable; review locally') from exc

def exists():
    entries=json.loads(nft('-j','list','tables'))['nftables']
    return any(x.get('table',{}).get('family')=='inet' and x.get('table',{}).get('name')==TABLE for x in entries)

def signature():
    return hashlib.sha256(nft('-s','list','table','inet',TABLE)).hexdigest()

def parse_counters(raw):
    counters={}
    for item in json.loads(raw)['nftables']:
        c=item.get('counter')
        if c and c.get('family')=='inet' and c.get('table')==TABLE:
            name=c['name'];value=c['bytes']
            if name in counters or type(value) is not int or not 0<=value<=2**63-1:
                raise ValueError('invalid or duplicate nft counter')
            counters[name]=value
    if set(counters)!={'client_upload','client_download'}:raise ValueError('unexpected named counters')
    return counters['client_upload'],counters['client_download']

def read(interface,config,data,regular,atomic,initialize=False):
    path=data/'port-meter.json'
    plan=plan_text(config,interface).encode()
    plan_sha=hashlib.sha256(plan).hexdigest()
    record=None
    if path.exists():
        record=json.loads(regular(path,True)[0])
        if (set(record)!={'schema','plan','signature','generation'} or record['schema']!=1 or record['plan']!=plan_sha
            or not re.fullmatch(r'[0-9a-f]{64}',record['signature']) or not re.fullmatch(r'[0-9a-f-]{36}',record['generation'])):
            raise ValueError('port meter ownership/plan mismatch')
    elif not initialize:
        raise ValueError('missing owned port-meter state')
    present=exists()
    if present and (record is None or signature()!=record['signature']):
        raise ValueError('existing nft table not recognized as toolkit-owned')
    index=int((Path('/sys/class/net')/interface/'ifindex').read_text())
    if index<=0:raise ValueError('invalid selected interface index')
    if present:
        # Never adopt an unrelated pre-existing table.
        if record is None or signature()!=record['signature']:
            raise ValueError('existing nft table not recognized as toolkit-owned')
    else:
        # Precheck, then single atomic nft transaction. Use add table via
        # new table declaration only after confirming no table existed.
        nft('-c','-f','-',data=plan)
        nft('-f','-',data=plan)
        sig=signature()
        if record and sig!=record['signature']:
            raise ValueError('recreated table shape differs; inspect before proceeding')
        record=dict(schema=1,plan=plan_sha,signature=sig,generation=str(uuid.uuid4()))
        atomic(path,(json.dumps(record,sort_keys=True)+'\n').encode())
    # Confirm no counter/shape changes by an unrelated ruleset editor.
    if signature()!=record['signature']:raise ValueError('nft table changed during sampling')
    rx,tx=parse_counters(nft('-j','list','table','inet',TABLE))
    if int((Path('/sys/class/net')/interface/'ifindex').read_text())!=index:
        raise ValueError('interface changed while sampling')
    return record['generation'],index,rx,tx

def remove(data,regular):
    record=json.loads(regular(data/'port-meter.json',True)[0])
    if exists():
        if signature()!=record.get('signature'):raise ValueError('meter table ownership mismatch')
        nft('delete','table','inet',TABLE)
