#!/usr/bin/env python3
"""CD4.5.3B native traffic-meter acceptance in disposable network/mount namespaces.

Run as root from a private staging directory with a verified release ZIP.
No production meter, quota gate, service stop/start/reload, or config mutation.
Only the approved archive's usage/port_meter/quota modules are imported.
"""
import argparse
import datetime as dt
import hashlib
import http.client
import json
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import zipfile

# These addresses are used ONLY inside disconnected veth test namespaces.
SERVER = '198.18.0.1'
PEER = '198.18.0.2'
LOCAL_IF = 'vpnlab0'
PEER_IF = 'vpnpeer0'
PYTHON = '/usr/bin/python3'
MODULES = ('usage.py', 'port_meter.py', 'quota.py')
CONFIG = """REALITY_PORT=443
XHTTP_PORT=8443
ANYTLS_PORT=2053
HY2_PORT=8444
TUIC_PORT=8445
SS_PORT=8388
TROJAN_PORT=8446
VMESS_PORT=8447
SUBSCRIPTION_PORT=8448
FALLBACK_PORT=9443
"""
UNITS = ('nginx.service', 'xray.service', 'sing-box.service', 'vpn-cert-renew.timer')
PATH = '/usr/sbin:/usr/bin:/sbin:/bin'
TCP_PORTS = (443, 8443, 2053, 8388, 8446, 8447)
UDP_PORTS = (8444, 8445, 8388)
TOKEN = 'a' * 64  # Synthetic, never read any deployed secret
PAYLOAD = b'vpn-native-acceptance-' * 32
class Stop(RuntimeError): pass

def require(condition, message):
    if not condition:
        raise Stop(message)

def run(*args, data=None, timeout=20):
    p = subprocess.run(args, input=data, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=timeout)
    if p.returncode:
        # Commands in this harness only contain synthetic paths/arguments.
        error = p.stderr.decode(errors='replace').strip()[-1200:]
        raise Stop('{} failed ({}): {}'.format(args[0], p.returncode, error))
    return p.stdout

def ns(pid='self', kind='net'):
    st = os.stat('/proc/{}/ns/{}'.format(pid, kind))
    return '{}:{}'.format(st.st_dev, st.st_ino)

def assert_isolated(host_net, host_mnt):
    require(ns() != host_net and ns(kind='mnt') != host_mnt,
            'not in BOTH fresh network and mount namespaces')
    require(ns(1)!=ns() and ns(1,'mnt')!=ns(kind='mnt'),
            'test network or mount namespace is initial host namespace')

def names():
    return {v['ifname'] for v in json.loads(run('ip', '-j', 'link', 'show'))}

def snapshot_host():
    # Read-only, fingerprints never print config contents or actual firewall rules.
    services = run('systemctl', 'show', *UNITS, '-p', 'Id', '-p', 'MainPID',
                   '-p', 'NRestarts', '-p', 'ActiveState', '-p', 'SubState',
                   '-p', 'UnitFileState')
    rules = run('nft', '-s', 'list', 'ruleset')
    links = sorted((x['ifindex'], x['ifname']) for x in json.loads(run('ip', '-j', 'link', 'show')))
    addon = tuple(os.path.lexists(p) for p in
                  ('/var/lib/vpn-deploy-traffic', '/opt/vpn-toolkit-traffic'))
    conf = Path('/etc/nginx/conf.d/vpn-deploy.conf')
    nginx = hashlib.sha256(conf.read_bytes()).digest() if conf.is_file() else None
    return dict(services=services, firewall=hashlib.sha256(rules).digest(),
                interfaces=links, addon=addon, nginx=nginx)

def prepare_modules(zip_path, expected, directory):
    require(re.fullmatch('[0-9a-f]{64}', expected), 'invalid expected archive SHA-256')
    fd = os.open(zip_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_size < 32*1024*1024,
                'unsafe or oversized release archive')
        raw = f.read(32*1024*1024)
    require(hashlib.sha256(raw).hexdigest() == expected, 'release SHA-256 mismatch')
    import io
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries = z.infolist()
        roots = set()
        by_name = {}
        for item in entries:
            p = PurePosixPath(item.filename)
            require(not p.is_absolute() and '..' not in p.parts and len(p.parts) >= 2
                    and str(p) == item.filename and item.filename not in by_name
                    and not item.is_dir() and stat.S_IFMT(item.external_attr >> 16)
                    in (0, stat.S_IFREG), 'unexpected ZIP entry')
            roots.add(p.parts[0])
            by_name[item.filename] = item
        require(len(roots) == 1, 'archive must contain exactly one source root')
        prefix = roots.pop() + '/'
        ledger = {}
        for line in z.read(prefix + 'SOURCE-MANIFEST.sha256').decode().splitlines():
            m = re.fullmatch(r'([0-9a-f]{64})  (?:\./)?(.+)', line)
            require(m and m[2] not in ledger, 'invalid manifest row')
            ledger[m[2]] = m[1]
        require(set(ledger) == {n[len(prefix):] for n in by_name}
                - {'SOURCE-MANIFEST.sha256'}, 'manifest coverage mismatch')
        for name in MODULES:
            rel = 'tools/traffic/' + name
            data = z.read(prefix + rel)
            require(hashlib.sha256(data).hexdigest() == ledger[rel], 'module hash mismatch: '+name)
            target = directory/name
            with target.open('xb') as f:
                f.write(data)
    print('PASS: independently pinned ZIP and three exact source module digests', flush=True)

def ready(proc, marker=b'READY', timeout=10):
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ)
        require(bool(sel.select(timeout)), 'test child readiness timeout')
        line = proc.stdout.readline().strip()
        if line != marker:
            raise Stop('test child failed readiness (exit: {})'.format(proc.poll()))

def cleanup_child(proc):
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try: proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill();proc.wait(timeout=4)
    for pipe in (proc.stdin, proc.stdout, proc.stderr):
        if pipe is not None: pipe.close()

# A short helper stays in a second, disconnected namespace until stopped.
ANCHOR = "import sys; print('READY',flush=True); sys.stdin.buffer.read()"
SOCKET_HELPER = r"""
import socket,sys
op,proto,host,port,bind=sys.argv[1:]
port=int(port);bind=int(bind)
data=b'vpn-native-acceptance-'*32
sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM if proto=='tcp' else socket.SOCK_DGRAM)
sock.settimeout(4)
def exact(s,n):
    out=b''
    while len(out)<n:
        block=s.recv(n-len(out))
        if not block:raise RuntimeError('short receive')
        out+=block
    return out
with sock:
    if op=='server':
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        sock.bind((host,port))
        if proto=='tcp':sock.listen(1)
        print('READY',flush=True)
        if proto=='tcp':
            peer,_=sock.accept()
            with peer:
                peer.settimeout(4)
                got=exact(peer,len(data))
                if got!=data:raise RuntimeError('wrong payload')
                peer.sendall(got)
        else:
            got,peer=sock.recvfrom(65535)
            if got!=data:raise RuntimeError('wrong payload')
            sock.sendto(got,peer)
    else:
        if bind:sock.bind(('',bind))
        sock.connect((host,port))
        if proto=='tcp':
            sock.sendall(data);got=exact(sock,len(data))
        else:sock.send(data);got=sock.recv(65535)
        if got!=data:raise RuntimeError('wrong echo')
"""
HTTPS_HELPER = r"""
import http.client,ssl,sys
address,port,cafile,path=sys.argv[1:]
conn=http.client.HTTPSConnection(address,int(port),context=ssl.create_default_context(cafile=cafile),timeout=5)
try:
    conn.request('GET',path)
    r=conn.getresponse()
    raw=r.read()
    print(__import__('json').dumps({'status':r.status,'headers':r.headers.get_all('Subscription-Userinfo',[]),'body':raw.decode()}))
finally:
    conn.close()
"""

def helper_args(op, protocol, address, port, source=0):
    return [PYTHON,'-I','-B','-c',SOCKET_HELPER,op,protocol,address,str(port),str(source)]

def exchange(peer, protocol, address, port, upstream=False, local=False):
    prefix = ['nsenter','--target',str(peer.pid),'--net','--']
    server_prefix = prefix if upstream else []
    client_prefix = [] if upstream or local else prefix
    server = subprocess.Popen(server_prefix + helper_args('server',protocol,address,port),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        ready(server)
        source = (49151 if protocol=='tcp' else 49152) if upstream else 0
        run(*(client_prefix+helper_args('client',protocol,address,port,source)),timeout=10)
        _,err=server.communicate(timeout=10)
        require(server.returncode==0, 'test echo server failed: '+err.decode(errors='replace')[-500:])
    finally:
        cleanup_child(server)

def spawn_peer():
    child = subprocess.Popen(['unshare','--net','--',PYTHON,'-I','-B','-c',ANCHOR],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        ready(child)
        require(ns(child.pid)!=ns(), 'peer is not in a distinct namespace')
        return child
    except BaseException:
        cleanup_child(child)
        raise

def setup_net(peer, host_net, host_mnt):
    assert_isolated(host_net, host_mnt)
    require(ns(peer.pid) not in (host_net, ns()) and names()=={'lo'}, 'unexpected initial namespace devices')
    tables=json.loads(run('nft','-j','list','tables'))['nftables']
    require(not any('table' in t for t in tables),'expected an empty test firewall')
    # Mount propagation is private before mounting a namespace-aware sysfs.
    run('mount','--make-rprivate','/')
    run('mount','-t','sysfs','-o','nosuid,nodev,noexec','sysfs','/sys')
    assert_isolated(host_net,host_mnt)
    run('ip','link','set','lo','up')
    run('ip','link','add',LOCAL_IF,'type','veth','peer','name',PEER_IF)
    run('ip','link','set',PEER_IF,'netns',str(peer.pid))
    run('ip','address','add',SERVER+'/30','dev',LOCAL_IF)
    run('ip','link','set',LOCAL_IF,'up')
    p=['nsenter','--target',str(peer.pid),'--net','--','ip']
    run(*p,'link','set','lo','up')
    run(*p,'address','add',PEER+'/30','dev',PEER_IF)
    run(*p,'link','set',PEER_IF,'up')
    require(names()=={'lo',LOCAL_IF}, 'unexpected server interfaces')
    require({x['ifname'] for x in json.loads(run(*p,'-j','link','show'))}=={'lo',PEER_IF},
            'unexpected peer interfaces')
    require(not run('ip','route','show','default').strip()
            and not run(*p,'route','show','default').strip(), 'test namespace has default route')
    require(int((Path('/sys/class/net')/LOCAL_IF/'ifindex').read_text())>0,
            'isolated sysfs does not expose test interface')
    print('PASS: verified distinct network/mount namespaces, private sysfs, disconnected veth; no default routes',flush=True)

def https_acceptance(peer, work, usage, state, read):
    # Never import deployed nginx config or use its paths. Render the real
    # subscription locations, then replace only the synthetic fixture alias.
    files=work/'profiles';files.mkdir(mode=0o700)
    for f in usage.PROFILES:(files/f).write_text('fixture-'+f+'\n')
    for name in ('body','proxy','fastcgi','uwsgi','scgi'):(work/name).mkdir(mode=0o700)
    cert=work/'lab-cert.pem';key=work/'lab-key.pem'
    cert_config=work/'lab-openssl.cnf'
    cert_config.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\n'
                           '[dn]\n[ext]\nbasicConstraints=critical,CA:TRUE\n'
                           'keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign\n'
                           'subjectAltName=IP:'+SERVER+'\n')
    run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
        '-config',str(cert_config),'-subj','/CN=isolated-vpn-lab',
        '-keyout',str(key),'-out',str(cert),timeout=30)
    # All nginx paths are explicit and private; no system config includes.
    locations=''.join('    location = /{}/{} {{ alias /etc/vpn-deploy/subscriptions/{}; default_type text/plain; }}\n'.format(TOKEN,f,f)
                      for f in usage.PROFILES)
    rendered=usage.render(locations,TOKEN,usage.header(state))
    require(usage.render(rendered,TOKEN,None)==locations, 'header removal not reversible')
    rendered=rendered.replace('/etc/vpn-deploy/subscriptions/',str(files)+'/')
    conf=work/'nginx-lab.conf'
    conf.write_text('''error_log "{w}/nginx-error.log";
pid "{w}/nginx.pid";
events {{ worker_connections 32; }}
http {{
  access_log off;
  client_body_temp_path "{w}/body";
  proxy_temp_path "{w}/proxy";
  fastcgi_temp_path "{w}/fastcgi";
  uwsgi_temp_path "{w}/uwsgi";
  scgi_temp_path "{w}/scgi";
  server {{
    listen {address}:8448 ssl;
    ssl_certificate "{cert}";
    ssl_certificate_key "{key}";
    ssl_protocols TLSv1.2 TLSv1.3;
    location / {{ return 404; }}
{locations}
  }}
}}
'''.format(w=work,address=SERVER,cert=cert,key=key,locations=rendered))
    args=['nginx','-p',str(work)+'/', '-c',str(conf),'-e',str(work/'nginx-startup.log'),
          '-g','daemon off; master_process off;']
    run(*args,'-t')
    before=read()
    nginx=subprocess.Popen(args,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    p=['nsenter','--target',str(peer.pid),'--net','--',PYTHON,'-I','-B','-c',HTTPS_HELPER,SERVER,'8448',str(cert)]
    try:
        deadline=time.monotonic()+8
        while True:
            require(nginx.poll() is None,'isolated nginx exited before accepting connections')
            try:
                with socket.create_connection((SERVER,8448),timeout=.3):pass
                break
            except OSError:
                require(time.monotonic()<deadline,'isolated nginx readiness timeout')
                time.sleep(.1)
        for file in usage.PROFILES:
            result=json.loads(run(*p,'/'+TOKEN+'/'+file))
            require(result==dict(status=200,headers=[usage.header(state)],body='fixture-'+file+'\n'),
                    'TLS subscription header/body mismatch: '+file)
        for path in ('/','/'+'b'*64+'/mihomo.yaml'):
            result=json.loads(run(*p,path))
            require(result['status']==404 and not result['headers'],'unexpected unprotected subscription response')
        after=read()
        require(before==after,'subscription HTTPS counted as VPN transport')
        print('PASS: isolated TLS certificate/hostname verification, three exact headers and unchanged bodies, 404 without header, HTTPS excluded',flush=True)
    finally:
        cleanup_child(nginx)

def inside(args):
    assert_isolated(args.host_net,args.host_mnt)
    work=Path(args.work)
    st=work.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o077,
            'invalid root-only fixture directory')
    sys.path.insert(0,str(work))
    import usage,port_meter,quota
    data=work/'ledger';data.mkdir(mode=0o700)
    peer=None
    try:
        peer=spawn_peer()
        setup_net(peer,args.host_net,args.host_mnt)
        assert_isolated(args.host_net,args.host_mnt)
        def read(init=False):
            assert_isolated(args.host_net,args.host_mnt)
            return port_meter.read(LOCAL_IF, CONFIG, data, usage.regular, usage.atomic, init)
        def stable():
            previous=read()
            # Let TCP close/ACK packets drain before testing excluded flows.
            for _ in range(12):
                time.sleep(.12)
                current=read()
                if current==previous:return current
                previous=current
            raise Stop('isolated counter did not settle')
        first=read(True)
        require(first[2:]==(0,0),'nonzero fresh meter')
        print('PASS: actual nft check/create, signature and initial counters',flush=True)
        def counted(protocol,port):
            before=stable()
            exchange(peer,protocol,SERVER,port)
            after=stable()
            delta=(after[2]-before[2],after[3]-before[3])
            require(after[:2]==before[:2] and min(delta)>=len(PAYLOAD),'expected bidirectional VPN bytes')
            print('PASS: {} {} upload={} download={} transport bytes'.format(protocol.upper(),port,*delta),flush=True)
        for port in TCP_PORTS:counted('tcp',port)
        for port in UDP_PORTS:counted('udp',port)
        for protocol,port in [('tcp',22),('tcp',8448),('tcp',9443),('tcp',9000),('tcp',18080),('udp',18080)]:
            before=stable()
            exchange(peer,protocol,SERVER,port)
            require(stable()==before,'excluded destination was metered')
            print('PASS: excluded {} {}'.format(protocol.upper(),port),flush=True)
        for protocol,port in [('tcp',443),('udp',8444)]:
            before=stable()
            exchange(peer,protocol,PEER,port,upstream=True)
            require(stable()==before,'ordinary upstream flow was metered')
            print('PASS: upstream {} {} excluded'.format(protocol.upper(),port),flush=True)
        before=stable()
        exchange(peer,'tcp','127.0.0.1',443,local=True)
        require(stable()==before,'loopback flow was metered')
        print('PASS: loopback VPN-port traffic excluded',flush=True)
        # Verify own accept policy does not bypass a separate, earlier drop.
        # This synthetic nft table exists ONLY inside the test namespace.
        run('nft','-f','-',data=b'add table inet vpn_lab_drop\nadd chain inet vpn_lab_drop inbound { type filter hook input priority 0; policy accept; }\nadd rule inet vpn_lab_drop inbound tcp dport 443 drop\n')
        try:
            before=stable()
            cmd=['nsenter','--target',str(peer.pid),'--net','--',PYTHON,'-I','-B','-c',
                 "import socket; s=socket.socket(); s.settimeout(1); print(s.connect_ex(('198.18.0.1',443)))"]
            # A listening socket makes this a meaningful drop test instead of
            # just testing connection refused on a closed port.
            with socket.socket() as listener:
                listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                listener.bind((SERVER,443));listener.listen(1)
                rc=int(run(*cmd).strip())
                require(rc!=0,'meter bypassed separate firewall drop')
            require(stable()==before,'earlier firewall-dropped packets metered unexpectedly')
            print('PASS: earlier synthetic firewall drop still enforced',flush=True)
        finally:
            run('nft','delete','table','inet','vpn_lab_drop')
        now=int(dt.datetime(2026,12,31,23,40,tzinfo=dt.timezone.utc).timestamp())
        state=usage.new_state(LOCAL_IF,10**9,'monthly',0,first,now,'vpn-ports')
        reading=stable()
        state=usage.advance(state,reading,now+60)
        require((state['upload'],state['download'])==reading[2:],'ledger did not track actual counters')
        require(usage.advance(state,reading,now+61)['upload']==state['upload'],'duplicate sample added bytes')
        usage.atomic(data/'usage.json',(json.dumps(state)+'\n').encode())
        require(usage.validate(json.loads(usage.regular(data/'usage.json',True)[0]))==state,'persisted ledger mismatch')
        print('PASS: ledger persisted exact native counter deltas without double counting',flush=True)
        https_acceptance(peer,work,usage,state,stable)
        prior=state.copy()
        port_meter.remove(data,usage.regular)
        require(not port_meter.exists(),'owned meter not removed')
        recreated=read()
        require(recreated[0]!=reading[0] and recreated[2:]==(0,0),'missing new counter generation')
        counted('udp',8388)
        after=stable()
        state=usage.advance(state,after,now+120)
        require(state['upload']==prior['upload']+after[2] and state['download']==prior['download']+after[3]
                and state['discontinuities']==prior['discontinuities']+1,'generation recovery incorrect')
        print('PASS: owned table removal/recreation and counter discontinuity recovery',flush=True)
        # Verify the actual pure quota decisions without calling reconcile(),
        # writing drop-ins, or interacting with the host systemd manager.
        total=state['upload']+state['download']
        state=usage.change_quota(state,total)
        require(quota.should_block(state),'quota equality did not block')
        require(not quota.should_block(usage.change_quota(state,total+1)),'below-limit decision incorrect')
        journal={'month':state['month']}
        require(not quota.should_resume(state,journal),'same-month resume allowed')
        nxt=usage.next_month(state['last_sample'])
        reset=usage.advance(state,after,nxt,paused=True)
        require((reset['upload'],reset['download'])==(0,0) and quota.should_resume(reset,journal),
                'UTC rollover/eligible decision incorrect')
        print('PASS: quota equality, below-limit, simulated UTC month reset and resume decisions (no service action)',flush=True)
        # Foreign table of the same name must not be adopted or removed.
        port_meter.remove(data,usage.regular)
        run('nft','add','table','inet',port_meter.TABLE)
        try:
            for fn in (read,lambda:port_meter.remove(data,usage.regular)):
                refused=False
                try:fn()
                except ValueError:refused=True
                require(refused,'foreign table ownership check failed')
            print('PASS: foreign same-name table refused for sampling and removal',flush=True)
        finally:
            run('nft','delete','table','inet',port_meter.TABLE)
        require(not port_meter.exists(),'test meter table remained')
        print('PASS: all isolated traffic tests completed',flush=True)
    finally:
        cleanup_child(peer)

def outer(args):
    require(os.geteuid()==0 and sys.platform=='linux','root Linux required')
    require(args.apply_isolated and args.archive and args.sha256,'--apply-isolated, --archive and --sha256 required')
    require(not any(os.path.lexists(p) for p in ('/var/lib/vpn-deploy-traffic','/opt/vpn-toolkit-traffic')),
            'existing production traffic add-on; stop and review')
    for unit in UNITS:
        require(run('systemctl','is-active',unit).strip()==b'active','production service is not active: '+unit)
    before=snapshot_host()
    print('PASS: captured host services, stateless firewall, interfaces, add-on paths and nginx config digest',flush=True)
    host_net=ns();host_mnt=ns(kind='mnt')
    rc=1
    try:
        with tempfile.TemporaryDirectory(prefix='vpn-native-lab-',dir='/var/tmp') as tmp:
            work=Path(tmp)
            prepare_modules(args.archive,args.sha256,work)
            # Private copy prevents an upload-directory race during child execution.
            script=work/'traffic-native.py'
            with script.open('xb') as f:f.write(Path(__file__).read_bytes())
            cmd=['unshare','--mount','--net','--propagation','private','--',
                 PYTHON,'-I','-B',str(script),'--inside','--work',str(work),
                 '--host-net',host_net,'--host-mnt',host_mnt]
            child=subprocess.Popen(cmd,start_new_session=True)
            try:
                rc=child.wait(timeout=240)
            finally:
                # Kill only the dedicated process group created for this lab.
                try:os.killpg(child.pid,signal.SIGTERM)
                except ProcessLookupError:pass
                try:child.wait(timeout=4)
                except subprocess.TimeoutExpired:pass
                # Also reap/terminate any surviving helper in the lab group.
                time.sleep(.2)
                try:os.killpg(child.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                child.wait(timeout=4)
    finally:
        require(ns()==host_net and ns(kind='mnt')==host_mnt,'parent namespace changed')
        after=snapshot_host()
        changed=[k for k in before if before[k]!=after[k]]
        if changed: print('REVIEW: host baseline changed: '+', '.join(changed),flush=True)
        else:print('PASS: production service state/PIDs, firewall rules, network devices, nginx config and add-on paths unchanged',flush=True)
        require(not changed,'host baseline differs; inspect separately')
    require(rc==0,'isolated worker returned '+str(rc))
    print('CD4.5.3B ISOLATED NATIVE TRAFFIC ACCEPTANCE: PASS',flush=True)

def main():
    os.umask(0o077)
    os.environ['PATH']=PATH
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--archive',type=Path)
    p.add_argument('--sha256')
    p.add_argument('--apply-isolated',action='store_true')
    p.add_argument('--inside',action='store_true',help=argparse.SUPPRESS)
    p.add_argument('--work',help=argparse.SUPPRESS)
    p.add_argument('--host-net',help=argparse.SUPPRESS)
    p.add_argument('--host-mnt',help=argparse.SUPPRESS)
    args=p.parse_args()
    try:
        if args.inside:
            require(os.geteuid()==0 and args.work and args.host_net and args.host_mnt,'invalid isolated worker invocation')
            inside(args)
        else:outer(args)
        return 0
    except (Stop,OSError,ValueError,KeyError,subprocess.SubprocessError,zipfile.BadZipFile) as e:
        print('STOP: '+str(e),file=sys.stderr,flush=True)
        return 1

if __name__=='__main__':sys.exit(main())
