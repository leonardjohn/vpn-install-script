#!/usr/bin/env python3
"""Read-only CD4.5 production accounting gate; one exact pinned archive.

No add-on installation, usage init/sample, header publication, nft commit,
systemd reload, service action, or quota enable. Commands collect private
diagnostics in memory; no token, secret, Nginx dump, or raw rule output.
"""
import argparse
import hashlib
import importlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

ZIP_SHA='4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b'
FILES={'usage.py':'tools/traffic/usage.py','port_meter.py':'tools/traffic/port_meter.py',
       'health.py':'tools/audit/health.py'}
BASE=Path('/etc/vpn-deploy')
NGINX=Path('/etc/nginx/conf.d/vpn-deploy.conf')
ADDED_UNITS=('vpn-traffic-meter.service','vpn-traffic-sample.service','vpn-traffic-sample.timer',
             'vpn-traffic-publish.service','vpn-traffic-publish.timer')
ACTIVE=('nginx.service','xray.service','sing-box.service','vpn-cert-renew.timer')
ADDON_PATHS=('/var/lib/vpn-deploy-traffic','/opt/vpn-toolkit-traffic')
PORTS={'REALITY_PORT':443,'XHTTP_PORT':8443,'ANYTLS_PORT':2053,'SS_PORT':8388,
       'TROJAN_PORT':8446,'VMESS_PORT':8447,'HY2_PORT':8444,'TUIC_PORT':8445,
       'SUBSCRIPTION_PORT':8448}
class Check(RuntimeError): pass

def require(value,message):
    if not value:raise Check(message)

def run(*args,data=None,timeout=30):
    return subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          check=True,timeout=timeout).stdout

def sha(data):return hashlib.sha256(data).hexdigest()

def extract(archive,dest):
    fd=os.open(archive,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and 0<st.st_size<32*1024*1024,'invalid archive')
        blob=f.read(32*1024*1024)
    require(sha(blob)==ZIP_SHA,'independent archive checksum mismatch')
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        entries={};roots=set();total=0
        for item in z.infolist():
            p=PurePosixPath(item.filename)
            require(not p.is_absolute() and '..' not in p.parts and '.git' not in p.parts
                    and '\\' not in item.filename and len(p.parts)>=2
                    and str(p)==item.filename and not item.is_dir()
                    and stat.S_IFMT(item.external_attr>>16) in (0,stat.S_IFREG),
                    'unexpected ZIP entry')
            name='/'.join(p.parts[1:])
            require(name not in entries,'duplicate archive path')
            total+=item.file_size
            require(item.file_size<=16*1024*1024 and total<=64*1024*1024,'oversized archive')
            entries[name]=item;roots.add(p.parts[0])
        require(len(roots)==1 and 'SOURCE-MANIFEST.sha256' in entries,'invalid archive ledger')
        ledger={}
        for line in z.read(entries['SOURCE-MANIFEST.sha256']).decode().splitlines():
            m=re.fullmatch(r'([a-f0-9]{64})  (?:\./)?(.+)',line)
            require(m and m[2] not in ledger,'invalid manifest row')
            ledger[m[2]]=m[1]
        require(set(ledger)==set(entries)-{'SOURCE-MANIFEST.sha256'},'manifest coverage mismatch')
        for name,digest in ledger.items():require(sha(z.read(entries[name]))==digest,'manifest digest mismatch')
        for target,source in FILES.items():
            with (dest/target).open('xb') as f:f.write(z.read(entries[source]))
    print(f'PASS: pinned archive, {len(ledger)} source entries and exact preflight modules',flush=True)

def load_state(unit):
    p=subprocess.run(['systemctl','show','-p','LoadState','--value',unit],stdout=subprocess.PIPE,
                     stderr=subprocess.PIPE,timeout=30)
    value=p.stdout.decode().strip()
    if value=='not-found' and p.returncode in (0,1,4):return value
    p.check_returncode()
    return value

def show(unit,*keys):
    d=dict(row.split('=',1) for row in run('systemctl','show',unit,
                        *['--property='+key for key in keys]).decode().splitlines() if '=' in row)
    require(set(keys)<=set(d),'incomplete service properties')
    return {k:d[k] for k in keys}

def parse_env(raw):
    result={}
    for line in raw.decode().splitlines():
        if not line.strip() or line.lstrip().startswith('#'):continue
        k,sep,v=line.partition('=')
        k=k.strip()
        require(sep and re.fullmatch('[A-Z][A-Z0-9_]*',k) and k not in result,'unexpected environment syntax')
        result[k]=v.strip().strip('"').strip("'")
    return result

def validate_ports(cfg):
    require(all(cfg.get(k)==str(v) for k,v in PORTS.items()),'nonstandard VPN port plan; separate review')
    require(cfg.get('FALLBACK_PORT') in ('9000','9443'),'unexpected local fallback port')
    require(cfg.get('ADDRESS_MODE')=='domain','domain-mode pilot only')
    for key in ('SUBSCRIPTION_HOST','SERVER_ADDRESS'):
        require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{1,252}[A-Za-z0-9]',cfg.get(key,'')),'invalid domain field')

def check_routes(interface,routes,links):
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}',interface) and interface!='lo','unsafe interface')
    require(routes and all(row.get('dev')==interface and row.get('dst')=='default'
                           and not row.get('nexthops') for row in routes),'unexpected IPv4 default-route interface')
    found=[row for row in links if row.get('ifname')==interface]
    require(len(found)==1 and 'UP' in found[0].get('flags',[]) and 'LOOPBACK' not in found[0].get('flags',[]),
            'selected interface is not up/non-loopback')
    return found[0]['ifindex']

def check_headers(dump,raw):
    # Deliberately conservative: reject any existing add_header or headers-more
    # directive anywhere, including included files, rather than attempting to
    # reason about inheritance across custom third-party configuration.
    marker=b'# configuration file /etc/nginx/conf.d/vpn-deploy.conf:'
    require(dump.count(marker)==1,'expected deployed Nginx config not included exactly once')
    section=dump.split(marker+b'\n',1)[1].split(b'\n# configuration file ',1)[0]
    require(section.rstrip(b'\n')==raw.rstrip(b'\n'),'effective Nginx include bytes differ')
    require(not re.search(rb'\b(?:add_header(?:_inherit)?|more_set_headers|more_clear_headers|subscription-userinfo)\b',
                          dump,re.I),'existing header directives require separate inheritance review')

def listeners(raw,cfg):
    # ss -H -lntup: token 4 is the local address; with -p the comm is in the tail.
    rows=[]
    for row in raw.decode().splitlines():
        cols=row.split(None,6)
        if len(cols)<6:continue
        addr,sep,p=cols[4].rpartition(':')
        if sep and p.isdigit():rows.append((cols[0],addr.strip('[]'),int(p),cols[6] if len(cols)>6 else ''))
    for proto,keys in [('tcp',('REALITY_PORT','XHTTP_PORT','ANYTLS_PORT','SS_PORT','TROJAN_PORT','VMESS_PORT','SUBSCRIPTION_PORT')),
                       ('udp',('HY2_PORT','TUIC_PORT','SS_PORT'))]:
        for key in keys:
            who='nginx' if key=='SUBSCRIPTION_PORT' else ('xray' if key in ('REALITY_PORT','XHTTP_PORT','TROJAN_PORT','VMESS_PORT') else 'sing-box')
            require(any(t==proto and p==int(cfg[key]) and a in ('*','0.0.0.0','::') and ('"'+who+'"') in owner
                        for t,a,p,owner in rows),'missing expected listening VPN/subscription socket: '+key+'/'+proto)
    fallback=[(a,owner) for t,a,p,owner in rows if t=='tcp' and p==int(cfg['FALLBACK_PORT'])]
    require(fallback and all(a in ('127.0.0.1','::1') and '"nginx"' in owner for a,owner in fallback),
            'fallback listener missing or not local')

def occupied():
    require(not any(os.path.lexists(p) for p in ADDON_PATHS),'existing traffic add-on path; do not initialize')
    for name in ADDED_UNITS:
        require(load_state(name)=='not-found' and not os.path.lexists('/etc/systemd/system/'+name)
                and not os.path.lexists('/etc/systemd/system/'+name+'.d'),'existing traffic unit; review')
    for name in ('xray.service','sing-box.service'):
        require(not os.path.lexists('/etc/systemd/system/'+name+'.d/90-vpn-toolkit-traffic-quota.conf'),
                'existing quota gate')
    entries=json.loads(run('nft','-j','list','tables'))['nftables']
    require(not any(x.get('table',{}).get('family')=='inet' and x.get('table',{}).get('name')=='vpn_toolkit_usage'
                    for x in entries),'meter table already exists; do not adopt')

def snapshot():
    units=list(ACTIVE)
    for name in ('ssh.service','sshd.service'):
        if load_state(name)=='loaded':units.append(name)
    require(len(units)>len(ACTIVE),'SSH unit not found')
    services={u:show(u,*(['ActiveState','SubState','UnitFileState','DropInPaths']+
                          ([] if u.endswith('.timer') else ['MainPID','NRestarts']))) for u in units}
    require(all(v['ActiveState']=='active' for v in services.values()),'inactive production unit')
    require(all(services[u]['UnitFileState']=='enabled' for u in ACTIVE),'unexpected production enablement state')
    files=[BASE/'state.json',BASE/'component-state.json',BASE/'server.env',BASE/'secrets/credentials.json',
           *[BASE/'engine'/u/'config.json' for u in ('xray','sing-box')],
           *[BASE/'subscriptions'/n for n in ('mihomo.yaml','shadowrocket.txt','v2rayng.txt')],
           NGINX,Path('/etc/ssl/vpn/shared/fullchain.pem'),Path('/etc/ssl/vpn/shared/private.key'),
           Path('/usr/local/bin/xray'),Path('/usr/local/bin/sing-box')]
    digests={str(p):sha(p.read_bytes()) for p in files}
    interfaces=sorted((x['ifname'],x['ifindex']) for x in json.loads(run('ip','-j','link','show')))
    return dict(services=services,protected=digests,interfaces=interfaces,
                certificate=os.readlink('/etc/ssl/vpn/shared/current'),
                firewall=sha(run('nft','-s','list','ruleset')))

def preflight(interface,usage,meter,health):
    usage.platform_gate()
    print('Platform:',platform.machine(),platform.freedesktop_os_release().get('PRETTY_NAME','Linux')
          if hasattr(platform,'freedesktop_os_release') else Path('/etc/os-release').read_text().splitlines()[0],flush=True)
    for cmd in ('ip','ss','nft','nginx','systemctl','openssl'):
        require(shutil.which(cmd) is not None,'missing required command: '+cmd)
    occupied()
    before=snapshot()
    try:
        # Read the health release identity; never display metadata contents.
        meta=json.loads(usage.regular(BASE/'component-state.json',True)[0])
        st=json.loads(usage.regular(BASE/'state.json',True)[0])
        require(meta['version']=='0.1.0-pre10-phase-cd3.3.8' and meta['deployment_version']==st['version']
                and st['version'] in ('0.1.0-pre9','0.1.0-pre9.3') and meta['components']==health.RELEASE_HASHES,
                'unsupported installed management/deployment identity')
        for name,want in health.RELEASE_HASHES.items():
            require(sha(usage.regular(BASE/'scripts'/name,True)[0])==want,'installed management component mismatch')
        print('PASS: reviewed CD3.3.8 management payloads and original deployment identity',flush=True)
        cfgraw=usage.regular(BASE/'server.env',True)[0]
        cfg=parse_env(cfgraw);validate_ports(cfg)
        idx=check_routes(interface,json.loads(run('ip','-j','-4','route','show','default')),
                          json.loads(run('ip','-j','link','show')))
        require(idx==int((Path('/sys/class/net')/interface/'ifindex').read_text()),'interface identity mismatch')
        listeners(run('ss','-H','-lntup'),cfg)
        print('PASS: expected external interface '+interface+', eight VPN protocols, subscription and local fallback',flush=True)
        plan=meter.plan_text(cfgraw.decode(),interface).encode()
        # Only check the actual released counter-only transaction, NEVER commit.
        run('nft','-c','-f','-',data=plan)
        print('PASS: exact native nftables counter-only transaction dry-run; no rule installed',flush=True)
        raw,prior=usage.regular(NGINX)
        token=json.loads(usage.regular(BASE/'secrets/credentials.json',True)[0])['subscription_token']
        rendered=usage.render(raw.decode(),token,'upload=0; download=0; total=1')
        require(rendered!=raw.decode() and usage.render(rendered,token,None).encode()==raw,
                'Nginx header roundtrip mismatch')
        cmd=show('nginx.service','ExecStart')['ExecStart']
        require(not re.search(r'(?:\s|[;=])-(?:c|p)(?:\s|/|[A-Za-z0-9_.])',cmd),'custom Nginx config path; review')
        check_headers(run('nginx','-T'),raw)
        # Read xattrs only, not print; no test write to live Nginx.
        for name in os.listxattr(NGINX,follow_symlinks=False):os.getxattr(NGINX,name,follow_symlinks=False)
        print('PASS: canonical token-protected aliases, in-memory header roundtrip, effective Nginx config and inheritance review',flush=True)
        require(show('vpn-cert-renew.service','ActiveState')['ActiveState']=='inactive','renewal service not idle')
        with usage.certificate_guard():pass
        run('openssl','x509','-in','/etc/ssl/vpn/shared/fullchain.pem','-noout','-checkend','86400')
        if platform.machine()=='aarch64':
            require(run('getenforce').strip()==b'Enforcing','Oracle SELinux not enforcing')
            run('matchpathcon','-V',str(NGINX))
            for binary in ('xray','sing-box'):run('matchpathcon','-V','/usr/local/bin/'+binary)
            print('PASS: Oracle SELinux Enforcing and expected Nginx/binary contexts',flush=True)
        root=Path('/root').lstat()
        require(stat.S_ISDIR(root.st_mode) and root.st_uid==0 and not root.st_mode&0o022
                and shutil.disk_usage('/root').free>=256*1024*1024,'safe root recovery parent or disk space insufficient')
        print('PASS: certificate lock available; existing certificate valid at least 24h; space for a new root-only recovery directory',flush=True)
        print('PASS: no meter, timers, quota policy, or quota gate present',flush=True)
    finally:
        occupied()
        require(before==snapshot(),'production state changed during preflight; review (possibly concurrent renewal)')
        print('PASS: production services/PIDs, protected files, certificate pointer, firewall and interfaces unchanged',flush=True)
    print('CD4.5.5A PRODUCTION ACCOUNTING PREFLIGHT: PASS',flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--archive',type=Path,required=True)
    p.add_argument('--interface',required=True)
    args=p.parse_args()
    os.umask(0o077);os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin',LC_ALL='C')
    try:
        require(os.geteuid()==0 and sys.platform=='linux','Linux root required')
        with tempfile.TemporaryDirectory(prefix='cd45-preflight-',dir='/var/tmp') as tmp:
            extract(args.archive,Path(tmp));sys.path.insert(0,tmp)
            modules=[importlib.import_module(name) for name in ('usage','port_meter','health')]
            preflight(args.interface,*modules)
        return 0
    except Check as e:
        print('STOP: '+str(e),file=sys.stderr,flush=True)
    except (OSError,ValueError,KeyError,IndexError,subprocess.SubprocessError,zipfile.BadZipFile) as e:
        print('STOP: preflight incomplete ('+type(e).__name__+'). Inspect privately; no installation requested.',file=sys.stderr,flush=True)
    return 1

if __name__=='__main__':sys.exit(main())
