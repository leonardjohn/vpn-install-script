#!/usr/bin/env python3
"""Transactional, non-destructive pre9.3 -> pre10 DNS/certificate component upgrade.

This updates only the DNS/certificate management helpers and their CLI link.
It deliberately does not regenerate VPN credentials/configs, renew certificates,
change firewall/qdisc/MTU/SSH settings, replace VPN binaries, or restart services.
"""
from __future__ import annotations
import argparse, base64, fcntl, hashlib, json, os, platform, shlex, signal, stat, sys, tempfile
from pathlib import Path

RELEASE = "0.1.0-pre10-phase-cd3.3.8"
BASELINE = "0.1.0-pre9.3"
SUPPORTED_BASELINES = {"0.1.0-pre9", "0.1.0-pre9.3"}
FILES = {"certificates.py": 0o600, "vpn_dns.py": 0o600, "vpn-dns": 0o700, "vpnctl-info.py": 0o600}
SOURCE_MODES = {"certificates.py": {0o600, 0o644}, "vpn_dns.py": {0o600, 0o644}, "vpn-dns": {0o700, 0o755}, "vpnctl-info.py": {0o600, 0o755}}
LINK = Path("usr/local/bin/vpn-dns")
LINK_TARGET = "/etc/vpn-deploy/scripts/vpn-dns"
MAX_FILE = 2 * 1024 * 1024
EXPECTED_PAYLOAD_HASHES = {'certificates.py': '1ad190e8fad4de2483a352c5da25218e60c12ec7f9705258f696cc83dfe38333', 'vpn_dns.py': '479f3210a6dc60c83d119821419253fb45b85328d5928324b447917da07e4ce6', 'vpn-dns': 'aec806111aea9ffd69af21a1e08618e50806edd24c1c773f25f3ea8cfc904780', 'vpnctl-info.py': '8f033092c72a44eb3c4d2eb3e5cec3e8b70747bc08f6f1a297b5959220506de6'}
PREVIOUS_RELEASE = "0.1.0-pre10-phase-cd2"
PREVIOUS_RELEASE_21 = "0.1.0-pre10-phase-cd2.1"
PREVIOUS_RELEASE_22 = "0.1.0-pre10-phase-cd2.2"
PREVIOUS_COMPONENT_HASH_SETS = (
    {**{
        'certificates.py': '5e634db0c66f0bfb2745da7dcc2c9e397f6f819e2d2dc29fdab0a40942917015',
        'vpn_dns.py': '96e7a891f3c08112800c20b1625a9cc39980da7f85de0791c3f12746cb2cd3c7',
        'vpnctl-info.py': '8f033092c72a44eb3c4d2eb3e5cec3e8b70747bc08f6f1a297b5959220506de6',
    }, 'vpn-dns': '68a1c6faa26f64bb0ef4e5c83999ac7f454da47f9b5057492cb5e87738cc411e'},
    {**{
        'certificates.py': '5e634db0c66f0bfb2745da7dcc2c9e397f6f819e2d2dc29fdab0a40942917015',
        'vpn_dns.py': '96e7a891f3c08112800c20b1625a9cc39980da7f85de0791c3f12746cb2cd3c7',
        'vpnctl-info.py': '8f033092c72a44eb3c4d2eb3e5cec3e8b70747bc08f6f1a297b5959220506de6',
    }, 'vpn-dns': 'aec806111aea9ffd69af21a1e08618e50806edd24c1c773f25f3ea8cfc904780'},
    # CD2.1 fresh-installer metadata used the actual module bytes from that source
    # tree; retain this exact state as a supported direct-upgrade baseline.
    {**{
        'certificates.py': '5e634db0c66f0bfb2745da7dcc2c9e397f6f819e2d2dc29fdab0a40942917015',
        'vpn_dns.py': 'd4ee752ce81052c4222f5cff927c16fb594190343b167cd0c3d91961f55ee271',
        'vpnctl-info.py': '8f033092c72a44eb3c4d2eb3e5cec3e8b70747bc08f6f1a297b5959220506de6',
    }, 'vpn-dns': 'aec806111aea9ffd69af21a1e08618e50806edd24c1c773f25f3ea8cfc904780'},
    # CD2.2 package/source pair that this CD3 release supersedes.
    {**{
        'certificates.py': '5e634db0c66f0bfb2745da7dcc2c9e397f6f819e2d2dc29fdab0a40942917015',
        'vpn_dns.py': '2d0cf11e4f75135ecd8ef32c688d138d1a5f7fd763ec9d785ca885f9568fd071',
        'vpnctl-info.py': '8f033092c72a44eb3c4d2eb3e5cec3e8b70747bc08f6f1a297b5959220506de6',
    }, 'vpn-dns': 'aec806111aea9ffd69af21a1e08618e50806edd24c1c773f25f3ea8cfc904780'},
)
# CD3 through CD3.3.3 carried the same four management payloads.
# CD3.3.4 changed the DNS module only. Match each release to its exact set.
CD3_COMPONENT_HASHES = {**EXPECTED_PAYLOAD_HASHES,
    'vpn_dns.py': '2d0cf11e4f75135ecd8ef32c688d138d1a5f7fd763ec9d785ca885f9568fd071'}
CD334_COMPONENT_HASHES = {**CD3_COMPONENT_HASHES,
    'vpn_dns.py': 'a4b96c0f7c1326ab6337b0be7c0598bd0613a2359d0811d3c29127462ea0b2fe'}
# CD3.3.5 exact published payload; CD3.3.6 retains these bytes.
CD335_COMPONENT_HASHES = {
    'certificates.py': '1ad190e8fad4de2483a352c5da25218e60c12ec7f9705258f696cc83dfe38333',
    'vpn_dns.py': '479f3210a6dc60c83d119821419253fb45b85328d5928324b447917da07e4ce6',
    'vpn-dns': 'aec806111aea9ffd69af21a1e08618e50806edd24c1c773f25f3ea8cfc904780',
    'vpnctl-info.py': '8f033092c72a44eb3c4d2eb3e5cec3e8b70747bc08f6f1a297b5959220506de6',
}
CD3_PREDECESSORS = {
    '0.1.0-pre10-phase-cd3.3.7': (CD335_COMPONENT_HASHES,),
    '0.1.0-pre10-phase-cd3.3.6': (CD335_COMPONENT_HASHES,),
    '0.1.0-pre10-phase-cd3.3.5': (CD335_COMPONENT_HASHES,),
    '0.1.0-pre10-phase-cd3': (CD3_COMPONENT_HASHES,),
    '0.1.0-pre10-phase-cd3.3.2': (CD3_COMPONENT_HASHES,),
    '0.1.0-pre10-phase-cd3.3.3': (CD3_COMPONENT_HASHES,),
    '0.1.0-pre10-phase-cd3.3.4': (CD334_COMPONENT_HASHES,),
}
PREVIOUS_COMPONENT_HASH_SETS_BY_RELEASE = {
    PREVIOUS_RELEASE: PREVIOUS_COMPONENT_HASH_SETS[:2],
    PREVIOUS_RELEASE_21: PREVIOUS_COMPONENT_HASH_SETS[1:3],
    PREVIOUS_RELEASE_22: PREVIOUS_COMPONENT_HASH_SETS[3:],
    **CD3_PREDECESSORS,
}
SUPPORTED_INFO_BASELINES = {
    'acccc3c8826f48638dcda69685e26ada63efcf496ca1144e7ea813de5468561d': {'0.1.0-pre9.3'},
    '13ee09141c7d86ee8b38995454ce1b5f6ca2b94646759aeab80b4300d32dc2a4': {'0.1.0-pre9'},
}

class UpgradeError(RuntimeError): pass

def sha(data): return hashlib.sha256(data).hexdigest() if data is not None else None

def fsync_dir(path):
    fd=os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try: os.fsync(fd)
    finally: os.close(fd)

def check_dir(path, *, mode_mask=0o022):
    st=path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) & mode_mask:
        raise UpgradeError(f"unsafe directory: {path}")

def read_regular(path, expected_mode=None, *, optional=False):
    try: fd=os.open(path, os.O_RDONLY | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_NONBLOCK",0))
    except FileNotFoundError:
        if optional: return None, None
        raise UpgradeError(f"required file is missing: {path}")
    except OSError as exc:
        raise UpgradeError(f"cannot safely open {path}: {exc.strerror}") from exc
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1 or st.st_size > MAX_FILE:
            raise UpgradeError(f"unsafe file: {path}")
        mode=stat.S_IMODE(st.st_mode)
        if expected_mode is not None and mode != expected_mode:
            raise UpgradeError(f"unexpected mode on {path}: {mode:o}")
        with os.fdopen(os.dup(fd), 'rb') as f: data=f.read(MAX_FILE+1)
        if len(data)>MAX_FILE: raise UpgradeError(f"file too large: {path}")
        return data, mode
    finally: os.close(fd)

def atomic_file(path, data, mode, *, exclusive=False):
    if exclusive and os.path.lexists(path): raise UpgradeError(f"path appeared during upgrade: {path}")
    fd,tmp=tempfile.mkstemp(prefix='.pre10-upgrade-', dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd,'wb',closefd=True) as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        if exclusive and os.path.lexists(path): raise UpgradeError(f"path appeared during upgrade: {path}")
        os.replace(tmp,path); fsync_dir(path.parent)
    finally:
        try: os.unlink(tmp)
        except FileNotFoundError: pass

def atomic_symlink(path, target):
    if os.path.lexists(path):
        if path.is_symlink() and os.readlink(path)==target: return
        raise UpgradeError(f"CLI path conflicts with existing object: {path}")
    tmp=path.parent / ('.pre10-link-'+str(os.getpid()))
    if os.path.lexists(tmp): raise UpgradeError(f"temporary link conflict: {tmp}")
    os.symlink(target,tmp)
    try:
        if os.path.lexists(path): raise UpgradeError(f"CLI path appeared during upgrade: {path}")
        os.replace(tmp,path); fsync_dir(path.parent)
    finally:
        try: tmp.unlink()
        except FileNotFoundError: pass

class Transaction:
    def __init__(self, root: Path, source: Path):
        self.root=root
        self.source=source
        self.state=root/'etc/vpn-deploy'
        self.scripts=self.state/'scripts'
        self.txdir=self.state/'upgrade-transactions'
        self.backup=self.state/'upgrade-backups'/RELEASE
        self.pending=self.txdir/(RELEASE+'.pending.json')
        self.component_state=self.state/'component-state.json'
        self.baseline=None
        self.link=root/LINK
        self.paths={name:self.scripts/name for name in FILES}
        self.paths['component-state.json']=self.component_state

    def preflight(self):
        for rel in ('etc','etc/vpn-deploy','etc/vpn-deploy/scripts','usr','usr/local','usr/local/bin'):
            check_dir(self.root/rel, mode_mask=0o022 if rel!='etc/vpn-deploy/scripts' else 0o077)
        state_data,_=read_regular(self.state/'state.json',0o600)
        try: state=json.loads(state_data)
        except Exception as e: raise UpgradeError('deployment state metadata is invalid') from e
        recorded_version = state.get('version') if isinstance(state,dict) else None
        if recorded_version not in SUPPORTED_BASELINES:
            raise UpgradeError(f"unsupported recorded deployment version: {recorded_version!r}; supported: {', '.join(sorted(SUPPORTED_BASELINES))}")
        self.baseline = recorded_version
        # The original deployment's essential data must exist and remain regular files.
        for rel,mode in [('server.env',0o600),('secrets/credentials.json',0o600),
                         ('engine/xray/config.json',0o640),('engine/sing-box/config.json',0o640)]:
            read_regular(self.state/rel,mode)
        # Require the known companion parser; certificate helper imports it.
        read_regular(self.scripts/'config_reader.py',0o600)
        # Validate TLS pointers without following arbitrary paths into writes.
        shared=self.root/'etc/ssl/vpn/shared'
        check_dir(shared,mode_mask=0o027)
        for name in ('fullchain.pem','private.key'):
            p=shared/name
            if not p.is_symlink() or os.readlink(p) != 'current/'+name:
                raise UpgradeError(f"unexpected shared TLS pointer: {p}")
        # Only expected public CLI symlink is accepted; unrelated objects are conflicts.
        if os.path.lexists(self.link) and not (self.link.is_symlink() and os.readlink(self.link)==LINK_TARGET):
            raise UpgradeError(f"CLI path conflicts with existing object: {self.link}")
        payload={}
        for name,installed_mode in FILES.items():
            src=self.source/'scripts'/name
            data,srcmode=read_regular(src)
            if srcmode not in SOURCE_MODES[name]:
                raise UpgradeError(f"release payload has an unsafe or unsupported source mode: {src} ({srcmode:o})")
            payload[name]=data
        payload_hashes={name:sha(data) for name,data in payload.items()}
        if payload_hashes != EXPECTED_PAYLOAD_HASHES:
            raise UpgradeError('release payload hash mismatch; refusing an unverified source tree')
        component_data,_=read_regular(self.component_state,0o600,optional=True)
        if component_data is not None:
            try: component=json.loads(component_data)
            except Exception as exc: raise UpgradeError('management component metadata is invalid') from exc
            current_component = (
                isinstance(component,dict) and component.get('version')==RELEASE and
                component.get('deployment_version')==self.baseline and component.get('components')==payload_hashes
            )
            previous_version = component.get('version') if isinstance(component,dict) else None
            previous_component = (
                isinstance(component,dict) and
                component.get('deployment_version')==self.baseline and
                component.get('components') in PREVIOUS_COMPONENT_HASH_SETS_BY_RELEASE.get(previous_version, ())
            )
            if not (current_component or previous_component):
                raise UpgradeError('conflict: existing management component metadata belongs to another release or state')
            # CD3 transitions require actual installed bytes to match metadata,
            # except while recovering this release's own validated journal.
            if (current_component or previous_version in CD3_PREDECESSORS) and not os.path.lexists(self.pending):
                installed_hashes={n:sha(read_regular(self.paths[n],FILES[n])[0]) for n in FILES}
                if installed_hashes != component['components']:
                    raise UpgradeError('conflict: installed management component bytes do not match metadata')
        # Basic cross-file guard: certificate helper must use the DNS registration manifest,
        # wrapper must invoke the adjacent module, and DNS helper must be Python source.
        installed_info,_=read_regular(self.scripts/'vpnctl-info.py',0o600)
        installed_info_hash = sha(installed_info)
        if installed_info_hash != sha(payload['vpnctl-info.py']):
            allowed_versions = SUPPORTED_INFO_BASELINES.get(installed_info_hash, set())
            if self.baseline not in allowed_versions:
                raise UpgradeError('conflict: installed vpnctl-info.py does not match the recorded deployment baseline')
        if b"/etc/vpn-dns/registration.json" not in payload['certificates.py']:
            raise UpgradeError('certificate helper does not contain the expected DNS manifest integration')
        if (b'readlink -f' not in payload['vpn-dns'] or b'BASH_SOURCE[0]' not in payload['vpn-dns'] or b'vpn_dns.py' not in payload['vpn-dns'] or not payload['vpn_dns.py'].startswith(b'#!/usr/bin/env python3')):
            raise UpgradeError('DNS CLI payload is inconsistent')
        return state,payload

    def snapshots(self, payload):
        originals={}
        for name,path in self.paths.items():
            if name=='component-state.json':
                data,mode=read_regular(path,0o600,optional=True)
            else:
                data,mode=read_regular(path,FILES[name],optional=True)
            originals[name]={'data':base64.b64encode(data).decode() if data is not None else None,
                             'mode':mode}
        link_state={'exists':os.path.lexists(self.link),
                    'target':os.readlink(self.link) if self.link.is_symlink() else None}
        return {'release':RELEASE,'baseline_version':self.baseline,
                'payload_hashes':{n:sha(v) for n,v in payload.items()},
                'original':originals,'link':link_state}

    def ensure_backup(self, journal):
        self.backup.parent.mkdir(mode=0o700,exist_ok=True)
        check_dir(self.backup.parent,mode_mask=0o077)
        if not os.path.lexists(self.backup): self.backup.mkdir(mode=0o700)
        check_dir(self.backup,mode_mask=0o077)
        manifest=self.backup/'backup.json'
        encoded=json.dumps(journal,sort_keys=True,separators=(',',':')).encode()
        if os.path.lexists(manifest):
            old,_=read_regular(manifest,0o600)
            if old != encoded: raise UpgradeError('retained pre10 backup conflicts with current deployment state')
        else: atomic_file(manifest,encoded,0o600,exclusive=True)

    def restore(self, journal):
        allowed=journal.get('payload_hashes',{})
        for name,entry in reversed(list(journal['original'].items())):
            path=self.paths[name]
            data=base64.b64decode(entry['data'],validate=True) if entry['data'] is not None else None
            current,current_mode=read_regular(path,optional=True)
            if sha(current) not in (sha(data), allowed.get(name)):
                raise UpgradeError(f"rollback conflict: {path} changed outside the upgrade transaction")
            if data is None:
                if current is not None: path.unlink(); fsync_dir(path.parent)
            elif current != data or current_mode != entry['mode']:
                atomic_file(path,data,entry['mode'])
        link=journal['link']
        if link['exists']:
            if os.path.lexists(self.link) and (not self.link.is_symlink() or os.readlink(self.link)!=link['target']):
                raise UpgradeError('rollback conflict at public DNS CLI link')
            if not os.path.lexists(self.link): atomic_symlink(self.link,link['target'])
        elif os.path.lexists(self.link):
            if not self.link.is_symlink() or os.readlink(self.link)!=LINK_TARGET:
                raise UpgradeError('rollback conflict at public DNS CLI link')
            self.link.unlink(); fsync_dir(self.link.parent)

    def recover(self, payload):
        if not os.path.lexists(self.pending): return False
        data,_=read_regular(self.pending,0o600)
        journal=json.loads(data)
        if (journal.get('release')!=RELEASE or journal.get('baseline_version')!=self.baseline or
                any(journal.get('payload_hashes',{}).get(n)!=sha(v) for n,v in payload.items()) or not journal.get('payload_hashes',{}).get('component-state.json') or
                set(journal.get('original',{}))!=set(self.paths)):
            raise UpgradeError('pending upgrade journal does not match this release')
        self.restore(journal)
        self.pending.unlink(); fsync_dir(self.txdir)
        print('Recovered interrupted pre10 upgrade by restoring original management files.')
        return True

    def reject_other_pending(self):
        if os.path.lexists(self.txdir):
            check_dir(self.txdir,mode_mask=0o077)
            if any(p != self.pending for p in self.txdir.glob('*.pending.json')):
                raise UpgradeError('another release has a pending upgrade transaction; recover it with its original release first')

    def run(self):
        self.reject_other_pending()
        state,payload=self.preflight()
        self.txdir.mkdir(mode=0o700,exist_ok=True)
        check_dir(self.txdir,mode_mask=0o077)
        lockpath=self.txdir/'lock'
        fd=os.open(lockpath,os.O_CREAT|os.O_RDWR|getattr(os,'O_NOFOLLOW',0),0o600)
        with os.fdopen(fd,'rb+') as lock:
            st=os.fstat(lock.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or stat.S_IMODE(st.st_mode)!=0o600:
                raise UpgradeError('unsafe upgrade lock')
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.reject_other_pending()
            self.recover(payload)
            state,payload=self.preflight()
            desired={'version':RELEASE,'deployment_version':self.baseline,
                     'components':{n:sha(v) for n,v in payload.items()}}
            desired_bytes=(json.dumps(desired,sort_keys=True,indent=2)+'\n').encode()
            already=True
            for n,v in payload.items():
                installed,_=read_regular(self.paths[n],FILES[n],optional=True)
                if installed != v: already=False
            installed_meta,_=read_regular(self.component_state,0o600,optional=True)
            already=already and installed_meta==desired_bytes
            already=already and self.link.is_symlink() and os.readlink(self.link)==LINK_TARGET
            if already:
                print(f'{RELEASE} already installed; no changes made.')
                return 0
            journal=self.snapshots(payload)
            journal['payload_hashes']['component-state.json']=sha(desired_bytes)
            journal['desired_component_state']=base64.b64encode(desired_bytes).decode()
            self.ensure_backup(journal)
            atomic_file(self.pending,json.dumps(journal,sort_keys=True,separators=(',',':')).encode(),0o600,exclusive=True)
            try:
                for name,data in payload.items(): atomic_file(self.paths[name],data,FILES[name])
                atomic_file(self.component_state,desired_bytes,0o600)
                atomic_symlink(self.link,LINK_TARGET)
                self.pending.unlink(); fsync_dir(self.txdir)
            except BaseException:
                self.restore(journal)
                self.pending.unlink(missing_ok=True); fsync_dir(self.txdir)
                raise
            print(f'Installed management component release: {RELEASE}')
            print(f'Preserved original deployment version: {self.baseline}')
            print(f'Retained rollback backup: {self.backup}/backup.json')
            print('VPN engines, credentials, certificates, configs, firewall, qdisc, MTU, SSH and services were not changed or restarted.')
        return 0

def validate_platform(release_text, machine):
    fields={}
    for line in release_text.splitlines():
        if '=' in line:
            key,value=line.split('=',1)
            parsed=shlex.split(value,comments=True)
            fields[key]=parsed[0] if parsed else ''
    version=fields.get('VERSION_ID','')
    major=version.split('.',1)[0]
    if fields.get('ID')=='debian' and major=='12':
        if machine!='x86_64': raise UpgradeError('Debian 12 edition requires amd64')
    elif fields.get('ID')=='ol' and major=='9':
        if machine!='aarch64': raise UpgradeError('Oracle Linux 9 edition requires ARM64')
    else: raise UpgradeError('unsupported OS/version for this platform package')

def signal_handler(signum, frame): raise SystemExit(128+signum)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-root',type=Path,default=Path(__file__).resolve().parent.parent)
    p.add_argument('--test-root',type=Path,help=argparse.SUPPRESS)
    a=p.parse_args()
    if os.geteuid()!=0: p.exit(1,'Run as root.\n')
    root=a.test_root
    if root is not None and os.environ.get('VPN_UPGRADE_TESTING')!='1': p.error('--test-root is restricted to the regression harness')
    if root is None:
        if sys.platform!='linux': p.exit(1,'Upgrade is supported only on the target Linux platform.\n')
        os.environ['PATH']='/usr/sbin:/usr/bin:/sbin:/bin'
        # OS/architecture validation is performed before any filesystem mutation.
        try:
            validate_platform(Path('/etc/os-release').read_text(),platform.machine())
        except OSError as exc: raise UpgradeError('cannot identify operating system') from exc
        root=Path('/')
    for sig in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP): signal.signal(sig,signal_handler)
    try: return Transaction(root.resolve(),a.source_root.resolve()).run()
    except (OSError,ValueError,UpgradeError,BlockingIOError) as exc: p.exit(1,f'pre10 upgrade: {exc}\n')

if __name__=='__main__': sys.exit(main())
