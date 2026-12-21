"""Derive exact Oracle-only publisher variants without changing accepted CD4.7D sources."""
import hashlib

BASE = {
 'subscription_layout':'1395ae32781157ffb89057eeaecf3564a1717e93cf945a0f36d7679fb941c6d8',
 'subscription_publisher':'568c127c343b76dca9d502d0fb6134aa579cd8e81cb54d5f2b8e9f2f8d508847',
}

def replace_once(s, old, new):
    if s.count(old)!=1:raise ValueError('unexpected Oracle publisher source layout')
    return s.replace(old,new,1)

def variants(sources):
    if set(sources)!=set(BASE) or any(hashlib.sha256(sources[n].encode()).hexdigest()!=v for n,v in BASE.items()):
        raise ValueError('unexpected Oracle publisher source digest')
    layout=sources['subscription_layout']
    layout=replace_once(layout,'from dataclasses import dataclass','from dataclasses import dataclass\nfrom typing import Optional')
    layout=replace_once(layout,'close:int|None','close:Optional[int]')
    layout=replace_once(layout,'children:list|None','children:Optional[list]')
    layout=replace_once(layout,r'/var/lib/vpn-deploy-traffic/subscription-publisher/usage-header\.conf',r'/etc/nginx/conf.d/vpn-toolkit-usage\.inc')
    pub=sources['subscription_publisher']
    pub=replace_once(pub,"SNIP=PUB/'usage-header.conf'","SNIP=Path('/etc/nginx/conf.d/vpn-toolkit-usage.inc')")
    pub=replace_once(pub,"cafile='/etc/ssl/certs/ca-certificates.crt'","cafile='/etc/pki/tls/certs/ca-bundle.crt'")
    pub=replace_once(pub,"    c=rt.config()\n    state=", """    c=rt.config()
    require(c['adapter']=='managed-cd49c-oracle9-fresh-canonical-layout-candidate' and c['nft']=='/usr/sbin/nft' and c['fallback']==9000,'Oracle fresh publisher identity required')
    platform=rt.audit.Probe()
    system,version=platform.os_release()
    require(system=='ol' and re.fullmatch(r'9(?:\\.[0-9]+)+',version) and platform.machine()=='aarch64','Oracle publisher platform mismatch')
    state=""")
    pub=replace_once(pub,"    trusted_parents(UNITDIR/SERVICE)","""    trusted_parents(UNITDIR/SERVICE)
    trusted_parents(SNIP)
    require(not os.path.lexists(SNIP),'existing Oracle snippet path')""")
    pub=replace_once(pub,"created=[];edited=False;attempted=False","created=[];edited=False;attempted=False;snippet_created=False")
    pub=replace_once(pub,"            exclusive(SNIP,snippet(value))","""            exclusive(SNIP,snippet(value))
            snippet_created=True
            mode=rt.command(['/usr/sbin/getenforce']).strip()
            require(mode in (b'Enforcing',b'Permissive',b'Disabled'),'unknown SELinux mode')
            if mode!=b'Disabled':
                rt.command(['/usr/sbin/restorecon',str(SNIP)])
                rt.command(['/usr/sbin/matchpathcon','-V',str(SNIP)])
            # File lives outside the *.conf auto-load glob. The three explicit
            # token locations remain the only consumers; labels are preserved on refresh.""")
    pub=replace_once(pub,"                recovery=DATA/('subscription-recovery-'+str(uuid.uuid4()))","""                if snippet_created:
                    require(usage.regular(SNIP,True)[0]==snippet(value),'Oracle snippet changed; inspect manually')
                    SNIP.unlink();usage.sync_dir(SNIP.parent)
                require(not os.path.lexists(SNIP),'unexpected Oracle snippet remains; inspect manually')
                recovery=DATA/('subscription-recovery-'+str(uuid.uuid4()))""")
    return {'subscription_layout':layout,'subscription_publisher':pub}
