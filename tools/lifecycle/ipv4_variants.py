"""Build narrowly scoped fresh IPv4 runtime and publisher from exact historical sources."""
import hashlib

BASE_RUNTIME='944c6aae41ae3ca4709573dc118ba82bdd5ee153963869179bbf5efa269894a2'
BASE_PUB={
 'subscription_layout':'1395ae32781157ffb89057eeaecf3564a1717e93cf945a0f36d7679fb941c6d8',
 'subscription_publisher':'568c127c343b76dca9d502d0fb6134aa579cd8e81cb54d5f2b8e9f2f8d508847'}
ORACLE_PUB={
 'subscription_layout':'7099b1886e8fc346ad4d3534ab0ac0e6d6c77fb54705aa837e4763386b7a9e3c',
 'subscription_publisher':'d444436c1933a12f76c8a2f3b2f3c4f6c5c7ea548dff30b82dafeb420e363184'}
def digest(s):return hashlib.sha256(s.encode()).hexdigest()
def one(s,old,new):
    if s.count(old)!=1:raise ValueError('unexpected IPv4 source layout')
    return s.replace(old,new,1)
def runtime(s):
    if digest(s)!=BASE_RUNTIME:raise ValueError('unexpected original runtime hash')
    s=one(s,'import hashlib\n','import hashlib\nimport ipaddress\nimport re\n')
    s=one(s,"'policy','nft','adapter'}","'policy','nft','adapter','ipv4_identity'}")
    s=one(s,"    billing.validate_policy(c['policy'])", """    ip=c['ipv4_identity']
    require(isinstance(ip,dict) and set(ip)=={'server_address','ca_sha256'} and isinstance(ip['server_address'],str) and
            re.fullmatch(r'[0-9a-f]{64}',ip['ca_sha256']),'invalid IPv4 identity')
    address=ipaddress.IPv4Address(ip['server_address'])
    require(str(address)==ip['server_address'] and address.is_global and not address.is_multicast and not address.is_reserved,'invalid public IPv4 identity')
    p=audit.Probe();system,version=p.os_release();arch=p.machine()
    oracle=system=='ol' and re.fullmatch(r'9(?:\\.[0-9]+)+',version) and arch=='aarch64'
    debian=system=='debian' and version in ('12','13') and arch=='x86_64'
    require(oracle or debian,'IPv4 runtime platform mismatch')
    expected='managed-cd49d-'+('oracle9' if oracle else 'debian'+version)+'-ipv4-fresh-canonical-layout-candidate'
    require(c['adapter']==expected and c['fallback']==(9000 if oracle else 9443),'IPv4 adapter or reserved port mismatch')
    require((c['nft']=='/usr/sbin/nft') if oracle else c['nft'] in (str(ROOT/'deps/usr/sbin/nft'),str(ROOT/'deps/sbin/nft')),'IPv4 native dependency mismatch')
    billing.validate_policy(c['policy'])""")
    s=one(s,'ssh_seen=False;fallback_seen=False','ssh_seen=False')
    s=one(s,"        if fields[0]=='tcp' and len(fields)>6 and port==c['fallback'] and fields[4].rsplit(':',1)[0] in ('127.0.0.1','[::1]','::1') and '\"nginx\"' in fields[6]:\n            fallback_seen=True\n    require(ssh_seen and fallback_seen and c['fallback'] not in counted,'SSH/fallback exclusion no longer verified')", """        require(port!=c['fallback'],'reserved unused fallback port acquired a listener')
        require(not (fields[0]=='tcp' and len(fields)>6 and fields[4].rsplit(':',1)[0] in ('127.0.0.1','[::1]','::1') and '"nginx"' in fields[6] and port!=c['ports']['SUBSCRIPTION']),'unexpected local Nginx fallback')
    require(ssh_seen and c['fallback'] not in counted,'SSH/unused reservation exclusion no longer verified')""")
    return s
def publisher(sources,oracle=False):
    expected=ORACLE_PUB if oracle else BASE_PUB
    if set(sources)!=set(expected) or any(digest(sources[n])!=v for n,v in expected.items()):
        raise ValueError('unexpected publisher source hash')
    l=sources['subscription_layout'];p=sources['subscription_publisher']
    l=one(l,'import hashlib\n','import hashlib\nimport ipaddress\n')
    l=one(l,'def leaf_plan(','''def ip_host(value):
    try:
        addr=ipaddress.IPv4Address(value)
        return str(addr)==value and addr.is_global and not addr.is_multicast and not addr.is_reserved
    except (ValueError,TypeError):return False

def leaf_plan(''')
    l=one(l,"                try:host=literal(w)\n                except Gate:continue","                host=literal(w)")
    l=one(l,"                if DNS.fullmatch(host):names.append(host.lower())", "                require(ip_host(host),'IPv4 publisher requires an explicit public IP server name')\n                names.append(host)")
    l=one(l,"require(1<=len(names)<=8,'no bounded explicit subscription hostname')","require(len(names)==1,'exactly one IPv4 subscription address required')")
    # The Oracle variant already has Python 3.9 annotations and targeted SELinux include handling.
    if oracle:
        p=one(p,"c['adapter']=='managed-cd49c-oracle9-fresh-canonical-layout-candidate'","c['adapter']=='managed-cd49d-oracle9-ipv4-fresh-canonical-layout-candidate'")
    else:
        l=one(l,'from dataclasses import dataclass','from dataclasses import dataclass\nfrom typing import Optional')
        l=one(l,'close:int|None','close:Optional[int]')
        l=one(l,'children:list|None','children:Optional[list]')
    p=one(p,"def request(host,port,path,method='GET'):", """def private_context(host):
    c=rt.config()
    identity=c['ipv4_identity']
    require(layout.ip_host(host) and host==identity['server_address'],'subscription IP differs from pinned identity')
    anchor=Path('/etc/vpn-deploy/ipv4-ca.pem')
    trusted_parents(anchor)
    pem=usage.regular(anchor,True)[0]
    require(sha(pem)==identity['ca_sha256'],'private CA fingerprint changed')
    require(pem.count(b'-----BEGIN CERTIFICATE-----')==1 and pem.count(b'-----END CERTIFICATE-----')==1,'one private CA required')
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=pem.decode('ascii'))
    require(context.check_hostname and context.verify_mode==ssl.CERT_REQUIRED
            and context.cert_store_stats()['x509_ca']==1 and context.cert_store_stats()['x509']==1,'private trust anchor verification failed')
    return context

def request(host,port,path,method='GET'):""")
    p=one(p,'layout.DNS.fullmatch(host)','layout.ip_host(host)')
    p=one(p,"ssl.create_default_context(cafile="+repr('/etc/pki/tls/certs/ca-bundle.crt' if oracle else '/etc/ssl/certs/ca-certificates.crt')+")","private_context(host)")
    # Must verify the configured IP before any token-bearing loopback request.
    p=one(p,"    result={}\n    token=plan['token'];", """    require(plan['hosts']==[rt.config()['ipv4_identity']['server_address']],'IPv4 subscription host mismatch')
    result={}
    token=plan['token'];""")
    return {'subscription_layout':l,'subscription_publisher':p}
