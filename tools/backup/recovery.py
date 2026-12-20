#!/usr/bin/env python3
"""Create/verify a private recovery archive; never restore or alter services."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

STATE=Path('/etc/vpn-deploy')
PATHS=('/etc/vpn-deploy','/etc/ssl/vpn','/etc/vpn-dns','/etc/nginx',
       '/etc/systemd/system/xray.service','/etc/systemd/system/sing-box.service',
       '/etc/systemd/system/vpn-cert-renew.service','/etc/systemd/system/vpn-cert-renew.timer',
       '/usr/local/bin/xray','/usr/local/bin/sing-box','/usr/local/bin/vpnctl',
       '/usr/local/bin/vpn-sub','/usr/local/bin/vpn-dns','/etc/sysctl.conf',
       '/etc/sysctl.d','/etc/firewalld','/etc/selinux','/etc/ssh/sshd_config','/etc/ssh/sshd_config.d',
       '/var/lib/vpn-deploy-traffic','/etc/systemd/system/vpn-traffic-sample.service',
       '/etc/systemd/system/vpn-traffic-sample.timer','/etc/systemd/system/vpn-traffic-publish.service',
       '/etc/systemd/system/vpn-traffic-publish.timer','/etc/systemd/system/vpn-traffic-meter.service',
       '/etc/systemd/system/xray.service.d','/etc/systemd/system/sing-box.service.d','/opt/vpn-toolkit-traffic')
SERVICES=('nginx.service','xray.service','sing-box.service','vpn-cert-renew.timer','vpn-cert-renew.service')
def run(*args,timeout=180):
    return subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=timeout).stdout

def digest(p):
    with p.open('rb') as f:
        h=hashlib.sha256()
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
        return h.hexdigest()

def private_dir(p):
    st=p.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)&0o077:
        raise ValueError('destination must be a private real directory owned by caller')
def write(p,data):
    with p.open('xb') as f: f.write(data)
def snapshot():
    data={}
    for unit in SERVICES:
        values=run('systemctl','show',unit,'-p','ActiveState','-p','MainPID',
                   '-p','NRestarts','-p','ExecMainStartTimestamp','-p','Result').decode()
        data[unit]=dict(l.split('=',1) for l in values.splitlines() if '=' in l)
    if data[SERVICES[-1]].get('ActiveState')!='inactive' or any(data[s].get('ActiveState')!='active' for s in SERVICES[:-1]):
        raise ValueError('services or renewal are not in expected stable state')
    return data

def select_paths():
    # The existing parser format is KEY=value; never execute server.env.
    cfg={}
    for line in (STATE/'server.env').read_text().splitlines():
        if line.strip() and not line.lstrip().startswith('#'):
            k,v=line.split('=',1);cfg[k.strip()]=v.strip().strip('"').strip("'")
    token=Path(cfg.get('CF_TOKEN_FILE') or '/root/.secrets/cloudflare/acme.env')
    if not token.is_absolute() or '..' in token.parts: raise ValueError('unsafe token path')
    if cfg.get('ADDRESS_MODE')=='domain':
        st=token.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid or stat.S_IMODE(st.st_mode)!=0o600: raise ValueError('unsafe token file')
    paths=[p for p in PATHS if os.path.lexists(p)]
    if cfg.get('ADDRESS_MODE')=='domain': paths.append(str(token))
    for p in (str(STATE),'/etc/ssl/vpn','/etc/nginx','/usr/local/bin/xray','/usr/local/bin/sing-box'):
        if p not in paths: raise ValueError('required recovery path missing')
    return list(dict.fromkeys(paths))

def verify(directory):
    private_dir(directory)
    archive=directory/'vpn-recovery.tar.gz'
    st=archive.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:
        raise ValueError('unsafe archive metadata')
    ledger=directory/'SHA256SUMS.txt'
    lst=ledger.lstat()
    if not stat.S_ISREG(lst.st_mode) or lst.st_uid!=os.geteuid() or lst.st_mode&0o077: raise ValueError('unsafe checksum ledger')
    expected=ledger.read_text().strip()
    if not re.fullmatch(r'[0-9a-f]{64}  vpn-recovery.tar.gz',expected) or expected[:64]!=digest(archive):
        raise ValueError('archive checksum mismatch')
    run('tar','-tzf',str(archive))
    print('PASS: archive bytes and compressed tar structure; restoration not rehearsed')

def protected_snapshot():
    sys.dont_write_bytecode=True
    path=Path(__file__).resolve().parents[1]/'validation/snapshot.py'
    spec=importlib.util.spec_from_file_location('vpn_snapshot',path)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod.capture()

def create(parent):
    if os.geteuid()!=0 or sys.platform!='linux':raise ValueError('run on the VPS as root')
    private_dir(parent)
    before=snapshot()
    protected=protected_snapshot()
    paths=select_paths()
    directory=Path(tempfile.mkdtemp(prefix='vpn-recovery-',dir=parent))
    print('Private recovery directory:',directory,flush=True)
    archive=directory/'vpn-recovery.tar.gz'
    # Archive symlinks themselves, preserve security metadata, never extract.
    run('tar','--acls','--xattrs','--selinux','--numeric-owner','-czf',str(archive),
        '-C','/', '--',*[p.lstrip('/') for p in paths],timeout=600)
    archive.chmod(0o600)
    write(directory/'SHA256SUMS.txt',(digest(archive)+'  vpn-recovery.tar.gz\n').encode())
    verify(directory)
    after=snapshot()
    if before!=after or protected!=protected_snapshot(): raise ValueError('service/protected snapshot changed; incomplete consistency evidence')
    write(directory/'protected-baseline.json',(json.dumps(protected,sort_keys=True,indent=2)+'\n').encode())
    write(directory/'service-baseline.json',(json.dumps(before,sort_keys=True,indent=2)+'\n').encode())
    print('PASS: service snapshot unchanged; recovery archive is sensitive and root-only')
    print('No service or renewal operation invoked. File-level point-in-time atomicity is not guaranteed.')
def main():
    os.umask(0o077);os.environ['PATH']='/usr/sbin:/usr/bin:/sbin:/bin'
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('create','verify'))
    p.add_argument('directory',type=Path,help='private existing parent (create) or recovery directory (verify)')
    a=p.parse_args()
    try: (create if a.action=='create' else verify)(a.directory.absolute());return 0
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as e:
        print('STOP: recovery operation incomplete ('+type(e).__name__+'); inspect privately.',file=sys.stderr);return 1
if __name__=='__main__':sys.exit(main())
