"""Fresh Oracle Linux 9 ARM64 native dependency gate; no package or firewall writes."""
import hashlib
from pathlib import Path
import re
import stat

ADAPTER = 'managed-cd49c-oracle9-fresh-canonical-layout-candidate'
NFT = '/usr/sbin/nft'
SNIPPET = '/etc/nginx/conf.d/vpn-toolkit-usage.inc'
UNITS = ('nftables.service', 'firewalld.service', 'iptables.service',
         'ip6tables.service', 'netfilter-persistent.service', 'ufw.service')

def matches(system, version, arch):
    return system == 'ol' and bool(re.fullmatch(r'9(?:\.[0-9]+)+', version or '')) and arch == 'aarch64'

def require(ok, message):
    if not ok:
        raise ValueError(message)

def native(p, audit, *, table_present=False):
    """Read-only gate. Require stock RPM-owned executable and no active/boot-enabled
    host firewall manager. Never disable a manager to pass this check."""
    system, version = p.os_release()
    require(matches(system, version, p.machine()), 'Oracle 9 ARM64 identity required')
    path=p.path(NFT)
    for d in path.parents:
        if d == p.root:break
        s=d.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid==p.owner and not s.st_mode&0o022,
                'unsafe native nft parent')
    s=path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid==p.owner and not s.st_mode&0o022
            and s.st_mode&0o111 and s.st_nlink==1, 'unsafe native nft executable')
    raw=p.read(NFT,16*1024*1024)
    require(len(raw)>=20 and raw[:5]==b'\x7fELF\x02' and raw[5]==1
            and int.from_bytes(raw[18:20],'little')==183, 'native nft is not AArch64 ELF')
    owner=audit.checked(p,'/usr/bin/rpm','-qf','--qf','%{NAME}|%{ARCH}|%{VERSION}-%{RELEASE}\n',NFT).decode().strip()
    require(bool(re.fullmatch(r'nftables\|aarch64\|[A-Za-z0-9_.+~^:-]+',owner)), 'unrecognized nft RPM owner')
    rc,out=p.run('/usr/bin/rpm','-V','--noscripts','nftables')
    require(rc==0 and not out.strip(), 'nftables RPM verification failed')
    for unit in UNITS:
        u=audit.unit(p,unit)
        require(u['load']=='not-found' or (u['load']=='loaded' and u['active']=='inactive'
                and u['enabled'] in ('disabled','masked') and u['pid']==0)
                or (u['load']=='masked' and u['active']=='inactive' and u['enabled']=='masked' and u['pid']==0),
                'active, enabled or unverified host firewall manager; fresh candidate refused')
    # Reject legacy/mixed iptables; absent frontends are supported because
    # nft JSON captures the native ruleset. Observe save tools when present.
    frontends={}
    for name in ('iptables','ip6tables'):
        if p.which(name):
            require('(nf_tables)' in audit.checked(p,name,'--version').decode() and p.which(name+'-save'),
                    'legacy or unverified iptables frontend')
            frontends[name]='nf_tables'
        else:
            require(not p.which(name+'-save'), 'partial iptables tools')
            frontends[name]='absent'
    require(len(set(frontends.values()))==1,'mixed iptables frontends')
    require(audit.meter_table(p) is table_present, 'unexpected or unverified meter table')
    require(p.kind(SNIPPET)=='absent','existing Oracle publisher snippet')
    # Exact verified binary, not a PATH-selected executable.
    audit.checked(p,NFT,'--version')
    return {'path':NFT,'rpm':owner,'sha256':hashlib.sha256(raw).hexdigest(),'iptables':frontends}

def snapshot(rt):
    # Stable RPM inventory; no package transaction. Include all architectures.
    return b'\n'.join(sorted(rt.command(['/usr/bin/rpm','-qa','--qf',
                           '%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}\n']).splitlines()))+b'\n'
