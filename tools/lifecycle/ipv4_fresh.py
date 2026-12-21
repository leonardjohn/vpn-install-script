"""Fresh IPv4 policy and native identity checks (no global trust modifications)."""
import hashlib
import ipaddress
import re
import ssl
import stat

DNS = re.compile(r'(?=.{1,253}\Z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z')
CA='/etc/vpn-deploy/ipv4-ca.pem'
KEY='/etc/vpn-deploy/ipv4-ca.key'
ENV='/etc/vpn-deploy/server.env'
ADAPTERS={p:'managed-cd49d-'+p+'-ipv4-fresh-canonical-layout-candidate' for p in ('debian12','debian13','oracle9')}
def require(ok,msg):
    if not ok:raise ValueError(msg)
def public_ip(value):
    try:
        ip=ipaddress.IPv4Address(value)
        return str(ip)==value and ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local)
    except (ValueError,TypeError):return False
def validate(values,oracle=False):
    require(values.get('ADDRESS_MODE')=='ipv4' and values.get('TLS_CERT_MODE')=='private_ca'
            and all(not values.get(k) for k in ('BASE_DOMAIN','CF_TOKEN_FILE','SUBSCRIPTION_HOST','ACME_EMAIL')),
            'IPv4 requires private CA and no domain/Cloudflare inputs')
    require(public_ip(values.get('SERVER_ADDRESS')), 'enter a canonical public IPv4 address')
    host,sep,port=values.get('REALITY_TARGET','').rpartition(':')
    require(sep and port=='443' and DNS.fullmatch(host) and DNS.fullmatch(values.get('REALITY_SNI','')),
            'IPv4 requires an external DNS REALITY target on 443 and DNS SNI')
    require(not values.get('TLS_CERT_HOST') or DNS.fullmatch(values['TLS_CERT_HOST']),
            'optional VPN TLS identity must be a DNS hostname')
    require(values.get('FALLBACK_PORT')==('9000' if oracle else '9443'),'invalid unused fallback reservation')
def private(p,name):
    s=p.path(name).lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid==p.owner and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,
            'IPv4 deployment file must be private regular file')
def identity(p,oracle=False):
    private(p,ENV);private(p,CA);private(p,KEY)
    values={}
    for line in p.read(ENV,65536).decode().splitlines():
        line=line.strip()
        if not line or line.startswith('#'):continue
        k,sep,v=line.partition('=')
        require(sep and k not in values,'invalid installed IPv4 config')
        values[k]=v
    validate(values,oracle)
    pem=p.read(CA,65536)
    require(pem.count(b'-----BEGIN CERTIFICATE-----')==1 and pem.count(b'-----END CERTIFICATE-----')==1,
            'one private CA certificate required')
    # Verify the PEM is parseable; actual IP/chain validation occurs in HTTPS.
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=pem.decode('ascii'))
    require(ctx.cert_store_stats()['x509_ca']==1 and ctx.cert_store_stats()['x509']==1,'single CA trust anchor required')
    return {'server_address':values['SERVER_ADDRESS'],'ca_sha256':hashlib.sha256(pem).hexdigest()}

def socket_exclusions(p,audit,ports,oracle=False):
    reserved=9000 if oracle else 9443
    counted=set(ports.values())-{ports['SUBSCRIPTION']}
    ssh=set()
    for line in audit.checked(p,'ss','-H','-lntup').decode().splitlines():
        cols=line.split(None,6)
        require(len(cols)>=6 and cols[0] in ('tcp','udp'),'invalid socket inventory')
        addr,sep,number=cols[4].rpartition(':')
        require(sep and number.isdigit(),'invalid socket inventory')
        port=int(number);owner=cols[6] if len(cols)>6 else ''
        require(port!=reserved,'unused fallback reservation has a listener')
        require(not (cols[0]=='tcp' and '"nginx"' in owner and addr in ('127.0.0.1','[::1]','::1')
                    and port!=ports['SUBSCRIPTION']),'unexpected local nginx fallback')
        if cols[0]=='tcp' and ('"sshd"' in owner or '"sshd-session"' in owner):ssh.add(port)
    require(ssh and not ssh&counted,'SSH exclusion failed')
    return {'ssh_ports':sorted(ssh),'loopback_nginx_ports':[],'ssh_exclusion_verified':True,
            'fallback_candidate':reserved,'fallback_unused_verified':True}
