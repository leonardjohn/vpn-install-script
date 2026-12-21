#!/usr/bin/env python3
"""Isolated IPv4 combined fixtures; actual loopback TLS, mocked native writes."""
import contextlib
import hashlib
import http.server
import importlib.util
import io
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest.mock import Mock,patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m
def compiled(name,source):
    m=types.ModuleType(name);sys.modules[name]=m;exec(compile(source,name,'exec'),m.__dict__);return m
af=load('ipv4_audit_fixture','tests/test-cd47a-audit.py')
a=af.a
v=load('cd49dvariants','tools/lifecycle/ipv4_variants.py')
ip=load('cd49dipv4','tools/lifecycle/ipv4_fresh.py')
o=load('cd49cvariants','tools/lifecycle/oracle_publisher.py')
deploy=load('cd49ddeploy','tools/lifecycle/deploy_vpn.py');fresh=deploy.fresh
meter=load('cd49dmeter','tools/lifecycle/install_traffic.py')
pub=load('cd49dpub','tools/lifecycle/install_subscription.py')
ctl=load('cd49dctl','tools/lifecycle/traffic_control.py')
plan=load('cd47plan','tools/lifecycle/plan.py')
prep=load('cd47prepare','tools/lifecycle/prepare.py')
old_runtime=(ROOT/'tools/lifecycle/traffic_runtime.py').read_text()
old_pub={n:(ROOT/p).read_text() for n,p in pub.NEW.items()}
runtime=v.runtime(old_runtime);debian=v.publisher(old_pub);oracle=v.publisher(o.variants(old_pub),True)
IP='8.8.4.4' # Test identity only; all TLS test connections use loopback.
EXAMPLE=(ROOT/'config/server-cd49d-ipv4.env.example').read_bytes().replace(b'198.51.100.10',IP.encode())
P={'quota_bytes':1500000000000,'reset_day':20,'timezone':'Etc/GMT-8'}
T={'alias':'fresh-local','ssh_mode':'root','billing':P,'cd48_fresh':True,'cd49d_ipv4':True}
ID={'server_address':IP,'ca_sha256':'a'*64}
PORTS={k:t[0] for k,t in a.PORTS.items()}
def cfg(**changes):return dict(deploy.checked_config(EXAMPLE),**changes)
def token_config():return dict(schema='cd4.7c-runtime-v1',interface='eth0',ports=PORTS,fallback=9443,policy=P,
                                nft=str(ctl.ROOT/'deps/usr/sbin/nft'),adapter=ip.ADAPTERS['debian12'],ipv4_identity=ID)

class Inputs(unittest.TestCase):
    def test_ipv4_example(self):
        self.assertEqual(cfg()['TLS_CERT_MODE'],'private_ca');self.assertEqual(cfg()['CF_TOKEN_FILE'],'')
    def test_invalid_addresses(self):
        for address in ('127.0.0.1','10.0.0.1','192.168.1.3','100.64.0.1','224.1.2.3','198.51.100.10','2001:db8::1','8.8.04.4','example.org'):
            with self.subTest(address=address),self.assertRaises(deploy.Gate):
                deploy.checked_config(EXAMPLE.replace(IP.encode(),address.encode()))
    def test_forbid_domain_inputs(self):
        for key,value in [('CF_TOKEN_FILE','/root/token'),('BASE_DOMAIN','example.com'),('SUBSCRIPTION_HOST','sub.example.com'),('ACME_EMAIL','me@example.com'),('TLS_CERT_MODE','acme')]:
            with self.subTest(key=key),self.assertRaises(deploy.Gate):deploy.checked_config(deploy.serialize(cfg(**{key:value})))
    def test_configurable_sni_and_tls_identity(self):
        c=deploy.checked_config(deploy.serialize(cfg(REALITY_SNI='different.example.net',TLS_CERT_HOST='tls.example.net')))
        self.assertEqual(c['TLS_CERT_HOST'],'tls.example.net')
    def test_refuse_local_or_ip_target(self):
        for target in ('127.0.0.1:9443','8.8.8.8:443','external.example.com:444','http://example.com:443','example.com:443/path'):
            with self.subTest(target=target),self.assertRaises(deploy.Gate):deploy.checked_config(deploy.serialize(cfg(REALITY_TARGET=target)))
    def test_refuse_ip_sni(self):
        with self.assertRaises(deploy.Gate):deploy.checked_config(deploy.serialize(cfg(REALITY_SNI=IP)))
    def test_oracle_port(self):
        c=deploy.checked_config(deploy.serialize(cfg(FALLBACK_PORT='9000')),oracle=True)
        self.assertEqual(c['FALLBACK_PORT'],'9000')
        with self.assertRaises(deploy.Gate):deploy.checked_config(EXAMPLE,oracle=True)
    def test_wizard_no_cloudflare(self):
        with patch.object(deploy,'platform_info',return_value={'id':'debian'}),patch('builtins.input',side_effect=['ipv4',IP,'www.example.com','','','','1500','20','Etc/GMT-8']):
            values,policy=deploy.wizard()
        self.assertEqual(policy,P);self.assertEqual(values['CF_TOKEN_FILE'],'');self.assertEqual(values['REALITY_TARGET'],'www.example.com:443')
    def test_no_token_read(self):
        with patch.object(deploy.os.path,'lexists',return_value=False),patch.object(deploy.shutil,'which',return_value=None),patch.object(deploy,'validate_token') as token:
            deploy.extra_preflight(cfg())
        token.assert_not_called()
    def test_core_syntax(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'env';p.write_bytes(EXAMPLE)
            self.assertEqual(subprocess.run([sys.executable,str(ROOT/'scripts/validate-server-config.py'),str(p)],capture_output=True).returncode,0)
    def test_external_tls_failure_stops_before_native_audit(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'server.env';path.write_bytes(EXAMPLE);path.chmod(0o600)
            meta=Mock(st_mode=0o100600,st_uid=0,st_nlink=1)
            with patch.object(fresh.os,'geteuid',return_value=0),patch.object(fresh,'os_release',return_value={'ID':'debian','VERSION_ID':'12'}),patch.object(fresh.platform,'machine',return_value='x86_64'),patch.object(fresh.os.path,'lexists',return_value=False),patch.object(Path,'lstat',return_value=meta),patch.object(fresh.subprocess,'run',side_effect=[Mock(returncode=0),Mock(returncode=1)]) as run:
                with self.assertRaisesRegex(ValueError,'external REALITY target failed'):fresh.precheck(path,P,allow_ipv4=True)
            self.assertEqual(run.call_count,2)
            self.assertEqual(run.call_args.args[0][-2:],['www.example.com:443','www.example.com'])
    def test_policy_rejects_internal_flag(self):
        with self.assertRaises(ValueError):prep.load_policy(json.dumps({'schema':prep.POLICY_SCHEMA,'targets':[T]}).encode())

class Plans(unittest.TestCase):
    def fixture(self,version='12',system='debian',arch='x86_64'):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        p=af.Fake(Path(tmp.name),version=version,system=system,machine=arch)
        p.managed('0.1.0-pre9.3')
        p.put(a.META+'state.json',json.dumps({'version':'0.1.0-pre9.3','address_mode':'ipv4'}))
        p.put(a.META+'server.env',deploy.serialize(cfg(FALLBACK_PORT='9000' if system=='ol' else '9443')))
        if system=='debian':p.commands.remove('nft')
        return p
    def select(self,r,**kwargs):
        return plan.target_plan({'target':'fixture','mode':'root','report':r},**kwargs)
    def test_debian12_fresh_only(self):
        r=a.audit(self.fixture())
        self.assertEqual(self.select(r,allow_fresh_managed=True)['adapter'],'unclassified')
        self.assertEqual(self.select(r,allow_ipv4_fresh=True)['adapter'],'unclassified')
        self.assertEqual(self.select(r,allow_fresh_managed=True,allow_ipv4_fresh=True)['adapter'],ip.ADAPTERS['debian12'])
    def test_debian13_exact_extension(self):
        p=self.fixture('13');ext=load('cd49bmanaged','tools/audit/managed_debian13.py')
        stage=load('cd49b_stage','scripts/stage-debian13-cert.py')
        p.put(a.META+'scripts/certificates.py',stage.variant((ROOT/'scripts/certificates.py').read_bytes()))
        p.put(a.META+'component-state.json',json.dumps({'version':ext.VERSION,'deployment_version':'0.1.0-pre9.3','components':ext.hashes(a)}))
        r=ext.verified_report(a,p,allow_ipv4=True)
        self.assertEqual(r['metadata']['management_identity'],ext.IDENTITY)
        self.assertEqual(self.select(r,allow_fresh_managed=True,allow_debian13_fresh=True,allow_ipv4_fresh=True)['adapter'],ip.ADAPTERS['debian13'])
        self.assertEqual(ext.verified_report(a,p)['metadata']['management_identity'],'unverified')
    def test_oracle_fresh_only(self):
        r=a.audit(self.fixture('9.8','ol','aarch64'))
        self.assertEqual(r['classification'],'toolkit-compatibility-review')
        self.assertEqual(self.select(r,allow_fresh_managed=True,allow_oracle9_fresh=True,allow_ipv4_fresh=True)['adapter'],ip.ADAPTERS['oracle9'])
    def test_existing_ledger_refused(self):
        p=self.fixture();p.put(a.TRAFFIC+'usage.json','{}')
        self.assertEqual(self.select(a.audit(p),allow_fresh_managed=True,allow_ipv4_fresh=True)['adapter'],'unclassified')
    def test_socket_no_fallback(self):
        p=self.fixture();p.ss+='\ntcp LISTEN 0 10 *:22 *:* users:(("sshd",pid=1,fd=1))'
        r=ip.socket_exclusions(p,a,PORTS)
        self.assertTrue(r['fallback_unused_verified']);self.assertEqual(r['fallback_candidate'],9443)
    def test_refuse_reserved_listener(self):
        p=self.fixture();p.ss+='\ntcp LISTEN 0 10 *:22 *:* users:(("sshd",pid=1,fd=1))\ntcp LISTEN 0 10 127.0.0.1:9443 *:* users:(("nginx",pid=2,fd=1))'
        with self.assertRaises(ValueError):ip.socket_exclusions(p,a,PORTS)
    def test_refuse_missing_ssh(self):
        with self.assertRaises(ValueError):ip.socket_exclusions(self.fixture(),a,PORTS)
    def test_prepare_handoff(self):
        live=self.fixture();r=a.audit(live)
        fixture=load('ipv4_prepare_fixture','tests/test-cd47b3-prepare.py')
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);p=fixture.Fake(Path(temp.name))
        p.fallback=9443;p.ports=PORTS.copy()
        p.data[p.xray]=json.dumps({'inbounds':[{'port':PORTS[k],'protocol':x} for k,x in prep.XRAY_TYPES.items()]}).encode()
        p.data[p.sing]=json.dumps({'inbounds':[{'listen_port':PORTS[k],'type':x} for k,x in prep.SING_TYPES.items()]}).encode()
        p.package=b'0 upgraded, 3 newly installed, 0 to remove and 0 not upgraded.\nInst libjansson4 (2 Debian [amd64])\nInst libnftables1 (1 Debian [amd64])\nInst nftables (1 Debian [amd64])\n'
        sockets={'fallback_candidate':9443,'fallback_unused_verified':True,'ssh_exclusion_verified':True}
        rt=Mock(SCHEMA='cd4.7c-runtime-v1')
        with patch.dict(sys.modules,{'cd47audit':a,'cd47plan':plan,'cd47prepare':prep,'cd49dipv4':ip,'deployment':a,'traffic_runtime':rt}),patch.object(a,'audit',return_value=r),patch.object(ip,'identity',return_value=ID),patch.object(ip,'socket_exclusions',return_value=sockets),patch.object(prep,'native_probe',return_value=p):
            ready=prep.preparation(p,T)
            self.assertTrue(ready['complete'],ready)
            c=meter.preflight(T)
            self.assertEqual(c['ipv4_identity'],ID);self.assertEqual(c['adapter'],ip.ADAPTERS['debian12'])
            sockets['fallback_unused_verified']=False
            with self.assertRaises(meter.GateError):meter.preflight(T)

class Flow(unittest.TestCase):
    def test_payload_exact_variants(self):
        for flags in ({},{'cd49b_fresh':True},{'cd49c_fresh':True}):
            t=dict(T,**flags)
            for code in (meter.payload(t),pub.payload(t)):compile(code,'<payload>','exec')
        self.assertIn(b"m=types.ModuleType('cd49dipv4')",meter.payload(T))
        self.assertNotIn(b"m=types.ModuleType('cd49dipv4')",meter.payload({'alias':'x','ssh_mode':'root','billing':P}))
    def test_runtime_and_publisher_hashes(self):
        self.assertEqual(v.digest(runtime),ctl.IPV4_RUNTIME_HASH)
        self.assertEqual({k:v.digest(s) for k,s in debian.items()},ctl.IPV4_DEBIAN_PUB_HASHES)
        self.assertEqual({k:v.digest(s) for k,s in oracle.items()},ctl.IPV4_ORACLE_PUB_HASHES)
        with self.assertRaises(ValueError):v.runtime(old_runtime+'\n')
    def test_coordinator_explicit_ipv4(self):
        m=Mock(payload=Mock(return_value=b'payload'))
        with patch.object(fresh,'precheck') as check,patch.object(fresh.subprocess,'run',return_value=Mock(returncode=0)),patch.object(fresh,'load_module',return_value=m),patch.object(fresh,'payload_run',return_value=True),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(fresh.run(Path('/fixture'),P,allow_ipv4=True),0)
        check.assert_called_once_with(Path('/fixture'),P,allow_ipv4=True)
        self.assertEqual([c.args[0] for c in m.payload.call_args_list],[T,T])
    def test_frontend_explicit_ipv4(self):
        with patch.object(deploy,'require_target'),patch.object(deploy,'platform_info',return_value={'id':'debian','version':'13'}),patch.object(deploy,'extra_preflight'),patch.object(fresh,'precheck'),patch.object(fresh,'run',return_value=0) as core,patch.object(deploy,'install_lock',side_effect=contextlib.nullcontext),patch.object(deploy,'verify_final',return_value={'meter_active':True}) as final,contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(deploy.run(cfg(),P,'install'),0)
        self.assertEqual(core.call_args.kwargs,{'allow_debian13':True,'allow_ipv4':True})
        final.assert_called_once_with(P,ipv4_mode=True)
    def test_controller_rejects_mismatched_variant(self):
        data={n+'.py':s.encode() for n,s in oracle.items()}
        with patch.object(ctl,'read',side_effect=lambda p:data[p.name]),patch.object(ctl,'ipv4_adapter',return_value=False):
            with self.assertRaises(ctl.Gate):ctl.verify_publisher(True)
    def test_controller_accepts_platform_variant(self):
        for is_oracle,sources in ((False,debian),(True,oracle)):
            with patch.object(ctl,'read',side_effect=lambda p:sources[p.stem].encode()),patch.object(ctl,'ipv4_adapter',return_value=is_oracle):
                ctl.verify_publisher(True)
    def test_controller_refuses_ipv4_variant_for_legacy_runtime(self):
        with patch.object(ctl,'read',side_effect=lambda p:debian[p.stem].encode()):
            with self.assertRaises(ctl.Gate):ctl.verify_publisher()

class Runtime(unittest.TestCase):
    def setUp(self):
        self.f=load('ipv4_meter_fixture','tests/test-cd47c-traffic.py')
        self.r=compiled('traffic_runtime',runtime)
        self.c=token_config()
        self.ssh=b'tcp LISTEN 0 10 *:22 *:* users:(("sshd",pid=1,fd=1))\n'
    def test_no_local_fallback_live(self):
        p=Mock(os_release=Mock(return_value=('debian','12')),machine=Mock(return_value='x86_64'))
        rows={k:{t:{'port':PORTS[k],'wildcard_expected_owner':True} for t in a.PORTS[k][1].split('+')} for k in PORTS}
        with patch.object(self.r.audit,'Probe',return_value=p),patch.object(self.r.audit,'route',return_value={'name':'eth0'}),patch.object(self.r.audit,'listeners',return_value=(rows,[])),patch.object(self.r,'command',return_value=self.ssh) as command:
            self.r.live_bindings(self.c)
            command.return_value+=b'tcp LISTEN 0 10 127.0.0.1:9443 *:* users:(("nginx",pid=2,fd=1))\n'
            with self.assertRaises(ValueError):self.r.live_bindings(self.c)
    def test_config_identity_and_platform(self):
        p=Mock(os_release=Mock(return_value=('debian','12')),machine=Mock(return_value='x86_64'))
        with patch.object(self.r,'secure_dir'),patch.object(self.r,'load',return_value=self.c),patch.object(self.r.audit,'Probe',return_value=p):
            self.assertEqual(self.r.config(),self.c)
            self.c['adapter']=ip.ADAPTERS['debian13']
            with self.assertRaises(ValueError):self.r.config()
    def test_unchanged_counter_plan(self):
        text=self.r.meter.plan_text(self.r.make_plan(self.c),'eth0')
        self.assertNotIn('9443',text);self.assertNotIn('8448',text);self.assertNotIn('drop',text)
        self.assertEqual(text,self.f.m.plan_text(self.f.r.make_plan(self.c),'eth0'))

class TLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.addClassCleanup(cls.tmp.cleanup)
        cls.state=Path(cls.tmp.name)
        sys.path.insert(0,str(ROOT/'scripts'))
        cert=load('ipv4cert','scripts/certificates.py')
        cls.pems={}
        for label,addr in (('good',IP),('wrong','8.8.8.8'),('unrelated',IP)):
            directory=cls.state/label;directory.mkdir();inbox=directory/'inbox';inbox.mkdir()
            with patch.object(cert,'STATE',directory),contextlib.redirect_stdout(io.StringIO()):
                ca=cert.ipv4_cert(cfg(SERVER_ADDRESS=addr),inbox,True)
            cls.pems[label]=(ca.read_bytes(),inbox/'fullchain.pem',inbox/'private.key')
        # Wrong-IP leaf signed by the good CA, not by the unrelated CA.
        directory=cls.state/'good';bad=directory/'wrong-leaf';bad.mkdir()
        with patch.object(cert,'STATE',directory):
            cert.ipv4_cert(cfg(SERVER_ADDRESS='8.8.8.8'),bad,False)
        cls.pems['wrong_ip']=(cls.pems['good'][0],bad/'fullchain.pem',bad/'private.key')
    def setUp(self):
        fixture=load('ipv4_pub_fixture','tests/test-cd47d-subscription.py')
        self.layout=compiled('subscription_layout',debian['subscription_layout'])
        self.pub=compiled('subscription_publisher',debian['subscription_publisher'])
        self.pem=self.pems['good'][0]
        self.c=token_config();self.c['ipv4_identity']={'server_address':IP,'ca_sha256':hashlib.sha256(self.pem).hexdigest()}
        self.stack=contextlib.ExitStack();self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(self.pub.rt,'config',return_value=self.c))
        self.stack.enter_context(patch.object(self.pub,'trusted_parents'))
        self.read=self.stack.enter_context(patch.object(self.pub.usage,'regular',return_value=(self.pem,None)))
    def server(self,label):
        pem,cert,key=self.pems[label]
        token='a'*64
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def reply(self):
                allowed=self.path.startswith('/'+token+'/')
                self.send_response(200 if allowed else 404)
                if allowed:self.send_header('Subscription-Userinfo','upload=1; download=2; total=3')
                self.send_header('Content-Length','4')
                self.end_headers()
                if self.command=='GET':self.wfile.write(b'test')
            do_GET=reply;do_HEAD=reply
        h=http.server.HTTPServer(('127.0.0.1',0),Handler)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
        h.socket=ctx.wrap_socket(h.socket,server_side=True)
        thread=threading.Thread(target=h.serve_forever,daemon=True);thread.start()
        self.addCleanup(h.server_close);self.addCleanup(h.shutdown)
        return h.server_port
    def test_real_pinned_ip_tls_and_token(self):
        port=self.server('good')
        result=self.pub.probe({'hosts':[IP],'token':'a'*64},port,'upload=1; download=2; total=3')
        self.assertEqual(len(result),10)
    def test_oracle_publisher_real_ip_tls(self):
        compiled('subscription_layout',oracle['subscription_layout'])
        p=compiled('subscription_publisher',oracle['subscription_publisher'])
        with patch.object(p.rt,'config',return_value=self.c),patch.object(p,'trusted_parents'),patch.object(p.usage,'regular',return_value=(self.pem,None)):
            result=p.probe({'hosts':[IP],'token':'a'*64},self.server('good'),'upload=1; download=2; total=3')
            self.assertEqual(len(result),10)
    def test_extra_trust_anchor_rejected(self):
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cadata=self.pems['unrelated'][0].decode())
        with patch.object(self.pub.ssl,'SSLContext',return_value=ctx):
            with self.assertRaises(self.layout.Gate):self.pub.private_context(IP)
    def test_wrong_ip_san_rejected(self):
        port=self.server('wrong_ip')
        with self.assertRaises(ssl.SSLCertVerificationError):self.pub.request(IP,port,'/')
    def test_unrelated_ca_rejected(self):
        port=self.server('unrelated')
        with self.assertRaises(ssl.SSLCertVerificationError):self.pub.request(IP,port,'/')
    def test_ca_fingerprint_drift_refused_before_connection(self):
        self.read.return_value=(self.pems['unrelated'][0],None)
        with self.assertRaises(self.layout.Gate):self.pub.private_context(IP)
    def test_wrong_configured_ip_refused(self):
        with self.assertRaises(self.layout.Gate):self.pub.private_context('8.8.8.8')
    def test_private_context_does_not_add_system_roots(self):
        ctx=self.pub.private_context(IP)
        self.assertTrue(ctx.check_hostname);self.assertEqual(ctx.verify_mode,ssl.CERT_REQUIRED);self.assertEqual(ctx.cert_store_stats()['x509_ca'],1)
    def test_identity_file_gate(self):
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup);p=af.Fake(Path(td.name))
        for name,data in ((ip.ENV,EXAMPLE),(ip.CA,self.pem),(ip.KEY,b'key fixture not read')):
            p.put(name,data).chmod(0o600)
        r=ip.identity(p);self.assertEqual(r,self.c['ipv4_identity'])
        p.path(ip.CA).chmod(0o644)
        with self.assertRaises(ValueError):ip.identity(p)
    def test_exact_ip_nginx_plan(self):
        main='/etc/nginx/nginx.conf';path='/etc/nginx/conf.d/vpn-deploy.conf'
        files={main:'events {}\nhttp { include '+path+'; }',path:'server { listen 8448 ssl; server_name '+IP+';\n'+
               ''.join('location = /'+'a'*64+'/'+name+' { alias /safe/'+name+'; }\n' for name in self.layout.PROFILES)+'}'}
        result=self.layout.leaf_plan(main,files,8448,str(self.pub.SNIP),match=lambda pattern:[pattern] if pattern in files else [])
        self.assertEqual(result['hosts'],[IP]);self.assertEqual(result['replacement'].count(str(self.pub.SNIP).encode()),3)
        original=files[path]
        for name in (IP+' $host',IP+' sub.example.com'):
            files[path]=original.replace(IP,name)
            with self.assertRaises(self.layout.Gate):self.layout.leaf_plan(main,files,8448,str(self.pub.SNIP),match=lambda pattern:[pattern] if pattern in files else [])
        files[path]=original.replace(IP,'sub.example.com')
        with self.assertRaises(self.layout.Gate):self.layout.leaf_plan(main,files,8448,str(self.pub.SNIP),match=lambda pattern:[pattern] if pattern in files else [])

if __name__=='__main__':unittest.main(verbosity=2)
