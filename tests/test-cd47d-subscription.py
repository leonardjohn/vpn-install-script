#!/usr/bin/env python3
import contextlib
import http.server
import importlib.util
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,rel):
    spec=importlib.util.spec_from_file_location(name,ROOT/rel)
    m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m
a=load('deployment','tools/audit/deployment.py')
b=load('billing_cycle','tools/lifecycle/billing_cycle.py')
m=load('port_meter','tools/traffic/port_meter.py')
u=load('usage','tools/traffic/usage.py')
r=load('traffic_runtime','tools/lifecycle/traffic_runtime.py')
l=load('subscription_layout','tools/lifecycle/subscription_layout.py')
p=load('subscription_publisher','tools/lifecycle/subscription_publisher.py')
d=load('install_subscription','tools/lifecycle/install_subscription.py')
TOKEN='a'*64
MAIN='/etc/nginx/nginx.conf'
SITE='/etc/nginx/sites-enabled/subscription'
INC='/etc/nginx/snippets/common.conf'
SNIP='/var/lib/vpn-deploy-traffic/subscription-publisher/usage-header.conf'
H='upload=10; download=20; total=1500000000000'
POLICY={'quota_bytes':1500000000000,'reset_day':20,'timezone':'Etc/GMT-8'}
C={'adapter':'legacy-debian13-path-adapter-candidate','policy':POLICY,'ports':{'SUBSCRIPTION':8448}}
def setup_file(local='',server='',http='',extra='',include=False):
    body='\n'.join(f'location = /{TOKEN}/{name} {{ alias /var/lib/profiles/{name}; {local} }}' for name in l.PROFILES)
    srv='server { listen 8448 ssl; server_name sub.example.test; '+server+'\n'+body+'\n'+extra+'\n}'
    files={MAIN:'events {}\nhttp { '+http+'\ninclude '+SITE+';\n}',SITE:srv}
    if include:files[INC]='add_header Cache-Control private;'
    return files
def match(files):
    return lambda v:[v] if v in files else []
def plan(files):
    return l.leaf_plan(MAIN,files,8448,SNIP,match(files))

class LayoutTests(unittest.TestCase):
    def test_managed_three_includes(self):
        v=plan(setup_file())
        self.assertEqual(v['replacement'].count(SNIP.encode()),3)
        self.assertEqual(v['hosts'],['sub.example.test'])
        self.assertEqual(v['inherited_headers_copied'],0)
        self.assertEqual(v['original'],setup_file()[SITE].encode())
    def test_legacy_local_headers_unchanged(self):
        local='add_header Cache-Control "no-store" always;'
        v=plan(setup_file(local=local,server='add_header X-Server secret;'))
        self.assertEqual(v['replacement'].count(local.encode()),3)
        self.assertEqual(v['inherited_headers_copied'],0)
    def test_server_headers_copied(self):
        h='add_header Strict-Transport-Security "max-age=12345" always;'
        v=plan(setup_file(server=h,http='add_header X-Unused unused;'))
        self.assertEqual(v['inherited_headers_copied'],3)
        self.assertEqual(v['replacement'].count(h.encode()),4)
        self.assertNotIn(b'X-Unused',v['replacement'])
    def test_http_headers_copied(self):
        h='add_header X-Preserve "value; with spaces";'
        v=plan(setup_file(http=h))
        self.assertEqual(v['inherited_headers_copied'],3)
        self.assertEqual(v['replacement'].count(h.encode()),3)
    def test_include_inheritance(self):
        v=plan(setup_file(server='include '+INC+';',include=True))
        self.assertEqual(v['inherited_headers_copied'],3)
        self.assertEqual(v['replacement'].count(b'add_header Cache-Control private;'),3)
    def test_local_include_prevents_inheritance(self):
        v=plan(setup_file(local='include '+INC+';',server='add_header X-Server secret;',include=True))
        self.assertEqual(v['inherited_headers_copied'],0)
        self.assertEqual(v['replacement'].count(INC.encode()),3)
    def test_replace_static_usage(self):
        old='add_header Subscription-Userinfo "upload=1; download=2; total=3";'
        v=plan(setup_file(local=old+' add_header Cache-Control private;'))
        self.assertEqual(v['existing_usage_headers_replaced'],3)
        self.assertNotIn(old.encode(),v['replacement'])
        self.assertEqual(v['replacement'].count(b'add_header Cache-Control private;'),3)
    def test_broad_usage_rejected(self):
        with self.assertRaises(l.Gate):plan(setup_file(server='add_header Subscription-Userinfo "upload=1; download=2; total=3";'))
    def test_always_usage_requires_review(self):
        with self.assertRaises(l.Gate):plan(setup_file(local='add_header Subscription-Userinfo "upload=1; download=2; total=3" always;'))
    def test_duplicate_and_nested_rejected(self):
        with self.assertRaises(l.Gate):plan(setup_file(extra=f'location = /{TOKEN}/mihomo.yaml {{ root /tmp; }}'))
        with self.assertRaises(l.Gate):plan(setup_file(local='if ($foo) { add_header X-Thing x; }'))
    def test_nonstatic_rejected(self):
        with self.assertRaises(l.Gate):plan(setup_file(local='proxy_pass https://example.test;'))
    def test_altered_inheritance_rejected(self):
        with self.assertRaises(l.Gate):plan(setup_file(server='add_header_inherit merge;'))
        with self.assertRaises(l.Gate):plan(setup_file(http='more_set_headers "X-A: b";'))
    def test_braced_variable_and_comments(self):
        v=plan(setup_file(server='add_header X-Var "${host}"; # { } ;\n'))
        self.assertEqual(v['inherited_headers_copied'],3)
        self.assertEqual(v['replacement'].count(b'add_header X-Var "${host}";'),4)
    def test_dump_byte_identity(self):
        files=setup_file()
        raw=''.join(f'# configuration file {k}:\n{v}\n\n' for k,v in files.items()).encode()
        self.assertEqual(l.split_dump(raw,lambda k:files[k].encode()),(MAIN,files))
        with self.assertRaises(l.Gate):l.split_dump(raw,lambda k:b'changed')
    def test_unexpanded_file_rejected(self):
        files=setup_file();files[INC]='add_header Cache-Control private;'
        with self.assertRaises(l.Gate):plan(files)
    def test_wrong_port_rejected(self):
        files=setup_file()
        with self.assertRaises(l.Gate):l.leaf_plan(MAIN,files,9446,SNIP,match(files))
    def test_wrong_hostname_rejected(self):
        files=setup_file();files[SITE]=files[SITE].replace('sub.example.test','_')
        with self.assertRaises(l.Gate):plan(files)
    def test_glob_includes(self):
        files=setup_file();files[MAIN]=files[MAIN].replace(SITE,'/etc/nginx/sites-enabled/*')
        v=l.leaf_plan(MAIN,files,8448,SNIP,lambda pat:[SITE] if pat.endswith('*') else [])
        self.assertEqual(v['source'],SITE)

class ResponseTests(unittest.TestCase):
    def view(self,header=None,body=b'abc'):
        return {('sub.example.test','mihomo.yaml','GET'):{'status':200,'body_sha':l.sha(body),'others':[('cache-control','private')],'header':[] if header is None else [header]}}
    def test_compare_only_usage(self):
        p.compare(self.view(),self.view(H))
        with self.assertRaises(l.Gate):p.compare(self.view(),self.view(H,b'new'))
        after=self.view(H);next(iter(after.values()))['others']=[('cache-control','public')]
        with self.assertRaises(l.Gate):p.compare(self.view(),after)
    def test_verify_no_invented_expiry(self):
        old=b.new_ledger('eth0',POLICY,('00000000-0000-4000-8000-000000000001',2,0,0),int(time.time()))
        self.assertEqual(p.snippet(p.header(old)),b'add_header Subscription-Userinfo "upload=0; download=0; total=1500000000000";\n')
        with self.assertRaises(l.Gate):p.snippet(H+'; expire=42')
    def test_denied_444_connection_close(self):
        import http.client
        with patch.object(p,'request',side_effect=http.client.RemoteDisconnected()):
            self.assertEqual(p.denied_request('sub.example.test',8448,'/')['status'],444)
    def test_wrong_token_response_no_usage(self):
        def request(host,port,path,method='GET'):
            good=TOKEN in path
            return {'status':200 if good else 404,'header':[H],'others':[],'body_sha':l.sha(b'profile')}
        with patch.object(p,'request',side_effect=request):
            with self.assertRaises(l.Gate):p.probe({'token':TOKEN,'hosts':['sub.example.test']},8448,H)

@unittest.skipUnless(shutil.which('openssl'),'OpenSSL unavailable')
class RealTLSTests(unittest.TestCase):
    def test_real_tls_verified_and_wrong_hostname_refused(self):
        with tempfile.TemporaryDirectory() as td:
            cert=Path(td)/'cert.pem';key=Path(td)/'key.pem'
            conf=Path(td)/'openssl.cnf'
            conf.write_text('[req]\nprompt = no\ndistinguished_name = dn\nx509_extensions = ext\n[dn]\nCN = sub.example.test\n[ext]\nsubjectAltName = DNS:sub.example.test\n')
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-config',str(conf),
                            '-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
            class Handler(http.server.BaseHTTPRequestHandler):
                def log_message(self,*args):pass
                def do_GET(self):
                    self.send_response(200 if TOKEN in self.path else 404)
                    if TOKEN in self.path:self.send_header('Subscription-Userinfo',H)
                    self.send_header('Content-Length','4');self.end_headers();self.wfile.write(b'test')
            server=http.server.HTTPServer(('127.0.0.1',0),Handler)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
            server.socket=ctx.wrap_socket(server.socket,server_side=True)
            th=threading.Thread(target=server.serve_forever,daemon=True);th.start()
            native=ssl.create_default_context
            try:
                with patch.object(p.ssl,'create_default_context',side_effect=lambda **kw:native(cafile=str(cert))):
                    v=p.request('sub.example.test',server.server_port,f'/{TOKEN}/mihomo.yaml')
                    self.assertEqual(v['header'],[H]);self.assertEqual(v['body_sha'],l.sha(b'test'))
                    with self.assertRaises(ssl.SSLCertVerificationError):p.request('wrong.example.test',server.server_port,f'/{TOKEN}/mihomo.yaml')
                with self.assertRaises(ssl.SSLCertVerificationError):p.request('sub.example.test',server.server_port,f'/{TOKEN}/mihomo.yaml')
            finally:server.shutdown();server.server_close();th.join(timeout=2)

class TransactionTests(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup);self.addCleanup(patch.stopall)
        self.base=Path(td.name);self.pub=self.base/'subscription-publisher';self.snip=self.pub/'usage-header.conf'
        self.units=self.base/'units';self.units.mkdir()
        self.edit=self.base/'nginx.conf';self.original=b'original config\n';self.replacement=b'new config with three includes\n'
        self.edit.write_bytes(self.original)
        self.ledger=b.new_ledger('eth0',POLICY,('00000000-0000-4000-8000-000000000001',2,0,0),int(time.time()))
        for name,value in {'DATA':self.base,'PUB':self.pub,'SNIP':self.snip,'UNITDIR':self.units}.items():patch.object(p,name,value).start()
        patch.object(p,'renewal_guard',side_effect=lambda c:contextlib.nullcontext('fixture')).start()
        patch.object(r,'locked',side_effect=lambda:contextlib.nullcontext()).start()
        patch.object(p,'recent_ledger',side_effect=lambda c:self.ledger).start()
        patch.object(p,'reset_archives',return_value=1).start()
        patch.object(a,'unit',return_value={'load':'not-found'}).start()
        patch.object(p,'target_path',return_value=self.edit).start()
        patch.object(p,'trusted_parents').start()
        patch.object(u,'regular',side_effect=lambda path,private=False:(path.read_bytes(),path.stat())).start()
        patch.object(r,'secure_dir').start()
        patch.object(p,'dump',side_effect=self.dump).start()
        self.plan={'source':SITE,'token':TOKEN,'hosts':['sub.example.test'],'original':self.original,'replacement':self.replacement,'inherited_headers_copied':3,'existing_usage_headers_replaced':0}
        patch.object(l,'leaf_plan',return_value=self.plan).start()
        patch.object(p,'probe',return_value={}).start()
        patch.object(p,'master_pids',return_value={'nginx.service':1,'xray.service':2,'sing-box.service':3}).start()
        patch.object(p,'reload_nginx').start()
        patch.object(p,'post_probe',return_value={}).start()
        self.calls=[]
        patch.object(r,'command',side_effect=self.command).start()
    def dump(self):
        f={SITE:self.edit.read_text()}
        if self.edit.read_bytes()==self.replacement and self.snip.exists():f[str(self.snip)]=self.snip.read_text()
        return MAIN,f
    def command(self,args,*rest,**kw):
        self.calls.append(tuple(args));return b'active\n' if 'is-active' in args else b''
    def test_install_success(self):
        out=p.install(C)
        self.assertTrue(out['complete']);self.assertTrue(out['subscription_header_published'])
        self.assertEqual(out['manual_reset_archives_verified'],1)
        self.assertEqual(self.edit.read_bytes(),self.replacement)
        self.assertTrue((self.pub/'state.json').is_file())
        self.assertIn(('systemctl','enable','--now',p.TIMER),self.calls)
        self.assertEqual((self.pub/'nginx-original.conf').read_bytes(),self.original)
    def test_install_response_failure_rolls_back(self):
        p.post_probe.side_effect=l.Gate('fixture mismatch')
        out=p.install(C)
        self.assertFalse(out['complete']);self.assertTrue(out['rollback_complete'])
        self.assertEqual(self.edit.read_bytes(),self.original)
        self.assertFalse(self.pub.exists())
        self.assertTrue(Path(out['backup_directory']).exists())
        self.assertIn(('systemctl','reload','nginx.service'),self.calls)
    def test_unrelated_config_drift_rolls_back_without_reload(self):
        def changed():
            root,files=self.dump()
            if self.edit.read_bytes()==self.replacement:files['/etc/nginx/other.conf']='changed'
            return root,files
        p.dump.side_effect=changed
        out=p.install(C)
        self.assertFalse(out['complete']);self.assertTrue(out['rollback_complete'])
        self.assertEqual(self.edit.read_bytes(),self.original)
        p.reload_nginx.assert_not_called()
    def test_refresh_changed_and_idempotent(self):
        self.assertTrue(p.install(C)['complete'])
        p.reload_nginx.reset_mock()
        old=self.ledger;self.ledger=b.advance(old,(old['generation'],old['ifindex'],20,30),old['last_sample'])
        out=p.update(C,'refresh')
        self.assertTrue(out['nginx_reloaded']);self.assertTrue(out['publication_current'])
        self.assertIn(b'upload=20; download=30;',self.snip.read_bytes())
        out=p.update(C,'refresh')
        self.assertFalse(out['nginx_reloaded']);self.assertEqual(p.reload_nginx.call_count,1)
    def test_refresh_failure_restores_snippet(self):
        self.assertTrue(p.install(C)['complete']);orig=self.snip.read_bytes()
        old=self.ledger;self.ledger=b.advance(old,(old['generation'],old['ifindex'],20,30),old['last_sample'])
        p.post_probe.side_effect=[l.Gate('fixture mismatch'),{}]
        with self.assertRaises(l.Gate):p.update(C,'refresh')
        self.assertEqual(self.snip.read_bytes(),orig)
    def test_drift_refused(self):
        self.assertTrue(p.install(C)['complete'])
        self.edit.write_bytes(b'changed config')
        with self.assertRaises(l.Gate):p.update(C,'refresh')
    def test_status_does_not_reload(self):
        self.assertTrue(p.install(C)['complete']);p.reload_nginx.reset_mock()
        out=p.update(C,'status')
        self.assertTrue(out['complete']);self.assertFalse(out['nginx_reloaded'])
        p.reload_nginx.assert_not_called()

class DispatchTests(unittest.TestCase):
    def test_payload_compile(self):
        compile(d.payload({'alias':'legacy-vps','ssh_mode':'root','billing':POLICY}),'payload','exec')
    def test_confirm_before_ssh(self):
        result=subprocess.run(['bash',str(ROOT/'vpn-toolkit.sh'),'--install-subscription-traffic','--fleet-policy','none'],capture_output=True,timeout=5)
        self.assertEqual(result.returncode,2)
    def test_refresh_confirm_before_ssh(self):
        result=subprocess.run(['bash',str(ROOT/'vpn-toolkit.sh'),'--publish-subscription-traffic','--fleet-policy','none'],capture_output=True,timeout=5)
        self.assertEqual(result.returncode,2)
if __name__=='__main__':unittest.main()
