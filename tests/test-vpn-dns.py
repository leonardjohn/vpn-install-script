#!/usr/bin/env python3
import importlib.util, json, os, tempfile, unittest, stat, subprocess
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch
P=Path(__file__).resolve().parents[1]/'scripts'/'vpn_dns.py'
spec=importlib.util.spec_from_file_location('vpn_dns',P); mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
REAL_CLOUDFLARE = mod.Cloudflare
sys_path=str(P.parent)
import sys
if sys_path not in sys.path: sys.path.insert(0,sys_path)
import render_subscriptions

class FakeCF:
    def __init__(self,*a): self.records_db={}; self.calls=[]
    def zone(self,name): return {'id':'zone-test','name':name}
    def records(self,z,n): return [r for r in self.records_db.values() if r['name']==n]
    def create(self,z,b):
        r={**b,'id':'record-1'}; self.records_db[r['id']]=r; self.calls.append(('create',r.copy())); return r
    def update(self,z,i,b):
        r={**b,'id':i}; self.records_db[i]=r; self.calls.append(('update',r.copy())); return r
    def delete(self,z,i): self.calls.append(('delete',i)); self.records_db.pop(i,None); return {'id':i}

class DNSCoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name); self.state=self.root/'state'; self.token=self.root/'token.env'; self.token.write_text('CF_Token=unit-test-token\n'); self.token.chmod(0o600)
        self.cf=FakeCF(); self.input=patch('builtins.input',return_value='CREATE'); self.input.start()
        self.cfpatch=patch.object(mod,'Cloudflare',return_value=self.cf); self.cfpatch.start()
        self.dnspatch=patch.object(mod,'verify_dns',return_value=True); self.dnspatch.start()
        self.rootpatch=patch.object(mod.os,'geteuid',return_value=0); self.rootpatch.start()
        # Older pathlib accessors can retain the original os.stat callable.
        # Patch the concrete Path class, and simulate ownership only for the
        # isolated registration manifest while retaining its real mode bits.
        manifest_path = self.state / 'registration.json'
        path_type = type(manifest_path)
        real_stat = path_type.stat

        def fixture_stat(path, *args, **kwargs):
            result = real_stat(path, *args, **kwargs)
            if path != manifest_path:
                return result
            fields = list(result)
            fields[4] = 0
            return os.stat_result(fields)

        self.statpatch = patch.object(path_type, 'stat', fixture_stat)
        self.statpatch.start()
        # fstat is the security boundary used by open_operation_lock. Simulate
        # root ownership on descriptors opened by these isolated fixture tests;
        # do not weaken the production ownership check.
        real_fstat = os.fstat
        def fixture_fstat(fd):
            result = real_fstat(fd)
            class FixtureFStat:
                def __init__(self, original):
                    self._original = original
                    self.st_uid = 0
                def __getattr__(self, name): return getattr(self._original, name)
            return FixtureFStat(result)
        self.fstatpatch = patch.object(os, 'fstat', side_effect=fixture_fstat)
        self.fstatpatch.start()
    def tearDown(self): self.input.stop(); self.cfpatch.stop(); self.rootpatch.stop(); self.dnspatch.stop(); self.statpatch.stop(); self.fstatpatch.stop(); self.tmp.cleanup()
    def run_cli(self,*args): return mod.main(['--state-dir',str(self.state),*args])
    def test_registration_uses_one_wildcard_dns_only_record(self):
        self.assertEqual(self.run_cli('register','--provider','oracle','--region','us-west','--domain','btphost.com','--public-ip','8.8.8.8','--token-file',str(self.token)),0)
        m=json.loads((self.state/'registration.json').read_text())
        self.assertEqual(m['record_name'],f"*.{m['instance_id']}.us-west.oracle.btphost.com")
        self.assertFalse(m['proxied']); self.assertEqual(len(self.cf.calls),1)
        self.assertEqual(m['region_raw'],'us-west'); self.assertNotIn('unit-test-token',(self.state/'registration.json').read_text())
    def test_configure_applies_all_managed_hostnames_and_preserves_backup(self):
        self.assertEqual(self.run_cli('register','--provider','oracle','--region','us-west','--domain','btphost.com','--public-ip','8.8.8.8','--token-file',str(self.token)),0)
        cfg=self.root/'server.env'; cfg.write_text('ADDRESS_MODE=domain\nSERVER_ADDRESS=old.example\nBASE_DOMAIN=btphost.com\nREALITY_SNI=old.example\nTLS_CERT_HOST=old.example\nSUBSCRIPTION_HOST=old.example\n')
        self.assertEqual(self.run_cli('configure','--config',str(cfg)),0)
        data=cfg.read_text(); backup=Path(str(cfg)+'.pre-vpn-dns.bak')
        self.assertTrue(backup.exists()); self.assertIn('SERVER_ADDRESS=reality.',data)
        self.assertIn('REALITY_SNI=web.',data); self.assertIn('TLS_CERT_HOST=web.',data)
        self.assertIn('SUBSCRIPTION_HOST=sub.',data); self.assertEqual(data.count('BASE_DOMAIN='),1)
        self.assertIn('SERVER_ADDRESS=old.example',backup.read_text())

    def test_registered_nested_namespace_passes_config_validation(self):
        self.assertEqual(self.run_cli('register','--provider','oracle','--region','us-phoenix-1','--domain','btphost.com','--public-ip','8.8.8.8','--token-file',str(self.token)),0)
        cfgpath=self.root/'server.env'
        template=Path(__file__).resolve().parents[1]/'config'/'server.env.example'
        cfgpath.write_text(template.read_text())
        self.assertEqual(self.run_cli('configure','--config',str(cfgpath)),0)
        values={}
        for line in cfgpath.read_text().splitlines():
            if line.strip() and not line.lstrip().startswith('#') and '=' in line:
                k,v=line.split('=',1); values[k]=v
        namespace=json.loads((self.state/'registration.json').read_text())['namespace']
        self.assertEqual(values['BASE_DOMAIN'],'btphost.com')
        self.assertEqual(values['SERVER_ADDRESS'],f'reality.{namespace}')
        validator=Path(__file__).resolve().parents[1]/'scripts'/'validate-server-config.py'
        good=subprocess.run([sys.executable,str(validator),str(cfgpath)],capture_output=True,text=True)
        self.assertEqual(good.returncode,0,good.stderr+good.stdout)
        cfgpath.write_text(cfgpath.read_text().replace(
            f'reality.{namespace}',f'reality.{namespace}.evil-example.net'))
        bad=subprocess.run([sys.executable,str(validator),str(cfgpath)],capture_output=True,text=True)
        self.assertNotEqual(bad.returncode,0)
        self.assertIn('subdomain of BASE_DOMAIN',bad.stderr+bad.stdout)

    def test_configured_instance_hostnames_flow_into_eight_protocol_profiles(self):
        self.assertEqual(self.run_cli('register','--provider','oracle','--region','us-east','--domain','btphost.com','--public-ip','8.8.4.4','--token-file',str(self.token)),0)
        cfgpath=self.root/'server.env'; cfgpath.write_text('ADDRESS_MODE=domain\nSERVER_ADDRESS=old\nBASE_DOMAIN=btphost.com\nREALITY_TARGET=127.0.0.1:9443\nREALITY_SNI=old\nREALITY_FLOW=xtls-rprx-vision\nTLS_CERT_HOST=old\nSUBSCRIPTION_HOST=old\nREALITY_PORT=443\nXHTTP_PORT=8443\nANYTLS_PORT=2053\nHY2_PORT=8444\nTUIC_PORT=8445\nSS_PORT=8388\nTROJAN_PORT=8446\nVMESS_PORT=8447\n')
        self.assertEqual(self.run_cli('configure','--config',str(cfgpath)),0)
        cfg=render_subscriptions.parse_env(cfgpath)
        namespace=json.loads((self.state/'registration.json').read_text())['namespace']
        self.assertEqual(cfg['SERVER_ADDRESS'],f'reality.{namespace}')
        sec={'vless_reality_uuid':'a','vless_xhttp_uuid':'b','reality_public_key':'c'*43,'reality_short_id':'12345678','shadowsocks_password':'ss','anytls_password':'at','hysteria2_password':'hy','tuic_uuid':'tu','tuic_password':'tp','trojan_password':'tr','vmess_uuid':'vm'}
        out=self.root/'profiles'; out.mkdir()
        render_subscriptions.render(cfg,sec,out)
        profile=json.loads((out/'mihomo.yaml').read_text())
        self.assertEqual(len(profile['proxies']),8)
        self.assertEqual({x['server'] for x in profile['proxies']},{f'reality.{namespace}'})
        links=(out/'shadowrocket.txt').read_text()
        self.assertEqual(len(links.splitlines()),8); self.assertGreaterEqual(links.count(namespace),8)
        self.assertIn(f'sub.{namespace}',cfg['SUBSCRIPTION_HOST'])

    def test_configure_refuses_to_overwrite_existing_backup(self):
        self.assertEqual(self.run_cli('register','--provider','oracle','--region','us-west','--domain','btphost.com','--public-ip','8.8.8.8','--token-file',str(self.token)),0)
        cfg=self.root/'server.env'; cfg.write_text('SERVER_ADDRESS=old.example\n')
        Path(str(cfg)+'.pre-vpn-dns.bak').write_text('operator backup')
        self.assertEqual(self.run_cli('configure','--config',str(cfg)),2)
        self.assertEqual(cfg.read_text(),'SERVER_ADDRESS=old.example\n')

    def test_private_ip_rejected(self):
        self.assertEqual(self.run_cli('register','--provider','oracle','--region','us-west','--domain','btphost.com','--public-ip','10.0.0.1','--token-file',str(self.token)),2)
        self.assertEqual(self.cf.calls,[])
    def test_existing_record_is_not_adopted(self):
        self.cf.records_db['foreign']={'id':'foreign','name':'*.oc1.us-west.oracle.btphost.com','content':'9.9.9.9','proxied':False,'comment':'operator'}
        self.assertEqual(self.run_cli('register','--provider','oracle','--region','us-west','--domain','btphost.com','--instance-id','oc1','--public-ip','8.8.8.8','--token-file',str(self.token)),2)
        self.assertEqual(self.cf.calls,[])
    def test_repeat_registration_is_idempotent(self):
        self.assertEqual(self.run_cli('register','--provider','oracle','--region','us-west','--domain','btphost.com','--public-ip','8.8.8.8','--token-file',str(self.token)),0)
        self.input.stop(); self.input=patch('builtins.input',return_value='CREATE'); self.input.start()
        self.assertEqual(self.run_cli('register','--provider','oracle','--region','us-west','--domain','btphost.com','--public-ip','8.8.8.8','--token-file',str(self.token)),0)
        self.assertEqual(len(self.cf.calls),1)
    def test_update_refuses_unowned_or_changed_record(self):
        self.run_cli('register','--provider','oracle','--region','us-west','--domain','btphost.com','--public-ip','8.8.8.8','--token-file',str(self.token))
        m=json.loads((self.state/'registration.json').read_text()); self.cf.records_db[m['record_id']]['comment']='changed'
        self.assertEqual(self.run_cli('update','--public-ip','1.1.1.1','--token-file',str(self.token)),2)
        self.assertEqual([x[0] for x in self.cf.calls],['create'])
    def test_manifest_permissions_and_status(self):
        self.run_cli('register','--provider','oracle','--region','us-west','--domain','btphost.com','--public-ip','8.8.8.8','--token-file',str(self.token))
        self.assertEqual((self.state/'registration.json').stat().st_mode & 0o777,0o600)
        self.assertEqual(self.run_cli('status'),0)
    def test_repeat_registration_detects_deleted_or_changed_remote_record(self):
        self.run_cli('register','--provider','oracle','--region','us-west','--domain','btphost.com','--public-ip','8.8.8.8','--token-file',str(self.token))
        self.cf.records_db['record-1']['content']='1.1.1.1'
        self.assertEqual(self.run_cli('register','--provider','oracle','--region','us-west','--domain','btphost.com','--public-ip','8.8.8.8','--token-file',str(self.token)),2)
    def test_token_permissions_are_enforced(self):
        self.token.chmod(0o644)
        self.assertEqual(self.run_cli('register','--provider','oracle','--region','us-west','--domain','btphost.com','--public-ip','8.8.8.8','--token-file',str(self.token)),2)
    def test_two_instances_in_same_region_get_distinct_namespaces(self):
        self.assertEqual(self.run_cli('register','--provider','oracle','--region','us-west','--domain','btphost.com','--public-ip','8.8.8.8','--token-file',str(self.token)),0)
        first=json.loads((self.state/'registration.json').read_text())['namespace']
        (self.state/'registration.json').unlink()
        self.assertEqual(self.run_cli('register','--provider','oracle','--region','us-west','--domain','btphost.com','--public-ip','1.1.1.1','--token-file',str(self.token)),0)
        second=json.loads((self.state/'registration.json').read_text())['namespace']
        self.assertNotEqual(first,second)
    def test_dry_run_does_not_mutate_dns_or_manifest(self):
        self.assertEqual(self.run_cli('register','--provider','oracle','--region','us-west','--domain','btphost.com','--public-ip','8.8.8.8','--token-file',str(self.token),'--dry-run'),0)
        self.assertEqual(self.cf.calls,[]); self.assertFalse((self.state/'registration.json').exists())
    def test_update_and_unregister_only_touch_owned_record(self):
        self.assertEqual(self.run_cli('register','--provider','oracle','--region','us-west','--domain','btphost.com','--public-ip','8.8.8.8','--token-file',str(self.token)),0)
        self.input.stop(); self.input=patch('builtins.input',return_value='UPDATE'); self.input.start()
        self.assertEqual(self.run_cli('update','--public-ip','1.1.1.1','--token-file',str(self.token)),0)
        self.assertEqual(json.loads((self.state/'registration.json').read_text())['content'],'1.1.1.1')
        self.input.stop(); self.input=patch('builtins.input',return_value='DELETE'); self.input.start()
        self.assertEqual(self.run_cli('unregister','--token-file',str(self.token),'--confirm'),0)
        self.assertFalse((self.state/'registration.json').exists())
        self.assertNotIn('record-1',self.cf.records_db)
    def test_failed_dns_propagation_removes_only_new_owned_record(self):
        self.dnspatch.stop(); self.dnspatch=patch.object(mod,'verify_dns',side_effect=mod.DNSError('not propagated')); self.dnspatch.start()
        self.assertEqual(self.run_cli('register','--provider','oracle','--region','us-west','--domain','btphost.com','--public-ip','8.8.8.8','--token-file',str(self.token)),2)
        self.assertEqual([x[0] for x in self.cf.calls],['create','delete'])
        self.assertFalse((self.state/'registration.json').exists())
    def test_failed_update_propagation_rolls_back_owned_record(self):
        self.run_cli('register','--provider','oracle','--region','us-west','--domain','btphost.com','--public-ip','8.8.8.8','--token-file',str(self.token))
        self.dnspatch.stop(); self.dnspatch=patch.object(mod,'verify_dns',side_effect=mod.DNSError('not propagated')); self.dnspatch.start()
        self.input.stop(); self.input=patch('builtins.input',return_value='UPDATE'); self.input.start()
        self.assertEqual(self.run_cli('update','--public-ip','1.1.1.1','--token-file',str(self.token)),2)
        m=json.loads((self.state/'registration.json').read_text())
        self.assertEqual(m['content'],'8.8.8.8')
        self.assertEqual(self.cf.records_db['record-1']['content'],'8.8.8.8')
    def test_oci_region_prefers_canonical_region(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self,*a): pass
            def read(self,n): return b'{"region":"phx","canonicalRegionName":"us-phoenix-1","availabilityDomain":"PHX-AD-1"}'
        class Opener:
            def open(self,req,timeout):
                self.req=req; self.timeout=timeout; return Response()
        op=Opener(); self.assertEqual(mod.discover_oci_region(op),'us-phoenix-1')
        self.assertEqual(op.req.get_header('Authorization'),'Bearer Oracle'); self.assertEqual(op.timeout,2)
    def test_region_slug_prevents_dns_injection(self):
        with self.assertRaises(mod.DNSError): mod.slug('us-west.example.com','region')


    def test_cloudflare_api_destination_cannot_be_overridden_by_environment(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def read(self): return b'{"success":true,"result":[]}'
        captured = {}
        class Opener:
            def open(self, req, timeout):
                captured['url'] = req.full_url
                captured['authorization'] = req.get_header('Authorization')
                captured['timeout'] = timeout
                return Response()
        with patch.dict(os.environ, {'VPN_DNS_CF_API_BASE': 'https://attacker.invalid/api'}):
            with patch.object(mod, 'Cloudflare', REAL_CLOUDFLARE):
                client = mod.Cloudflare('unit-test-token')
                with patch.object(mod.urllib.request, 'build_opener', return_value=Opener()):
                    client.request('GET', '/zones')
        self.assertEqual(captured['url'], mod.API + '/zones')
        self.assertEqual(captured['authorization'], 'Bearer unit-test-token')
        self.assertEqual(captured['timeout'], 12)

    def test_cloudflare_api_redirect_is_not_followed(self):
        import urllib.error
        observed = []
        class Opener:
            def __init__(self, handlers): self.handlers = handlers
            def open(self, req, timeout):
                observed.append((req.full_url, req.get_header('Authorization')))
                handler = next(h for h in self.handlers if isinstance(h, mod._NoRedirectHandler))
                self.assert_redirect = handler.redirect_request(
                    req, None, 302, 'Found', {}, 'https://attacker.invalid/steal'
                )
                raise urllib.error.HTTPError(req.full_url, 302, 'Found', {}, None)
        def build(*handlers): return Opener(handlers)
        with patch.object(mod, 'Cloudflare', REAL_CLOUDFLARE):
            client = mod.Cloudflare('unit-test-token')
            with patch.object(mod.urllib.request, 'build_opener', side_effect=build):
                with self.assertRaisesRegex(mod.DNSError, 'HTTP 302'):
                    client.request('GET', '/zones')
        self.assertEqual(observed, [(mod.API + '/zones', 'Bearer unit-test-token')])

    def test_cloudflare_constructor_does_not_accept_custom_base_url(self):
        with patch.object(mod, 'Cloudflare', REAL_CLOUDFLARE):
            with self.assertRaises(TypeError):
                mod.Cloudflare('unit-test-token', 'https://attacker.invalid')

    def test_operation_lock_refuses_symlink(self):
        target = self.root / 'target-lock'
        target.write_text('not a lock')
        link = self.root / 'operation.lock'
        link.symlink_to(target)
        with self.assertRaises(mod.DNSError):
            mod.open_operation_lock(link)
        self.assertEqual(target.read_text(), 'not a lock')

    def test_operation_lock_requires_root_owned_private_regular_file(self):
        lock = self.root / 'operation.lock'
        lock.write_text('')
        lock.chmod(0o600)
        real_fstat = os.fstat
        def fake_fstat(fd):
            result = real_fstat(fd)
            class StatProxy:
                def __init__(self, original):
                    self._original = original
                    self.st_uid = 0
                def __getattr__(self, name):
                    return getattr(self._original, name)
            return StatProxy(result)
        with patch.object(mod.os, 'fstat', side_effect=fake_fstat):
            handle = mod.open_operation_lock(lock)
            try:
                self.assertTrue(stat.S_ISREG(real_fstat(handle.fileno()).st_mode))
            finally:
                handle.close()

    def test_operation_lock_rejects_group_or_world_permissions(self):
        lock = self.root / 'operation.lock'
        lock.write_text('')
        lock.chmod(0o644)
        real_fstat = os.fstat
        def fake_fstat(fd):
            result = real_fstat(fd)
            class StatProxy:
                def __init__(self, original):
                    self._original = original
                    self.st_uid = 0
                def __getattr__(self, name):
                    return getattr(self._original, name)
            return StatProxy(result)
        with patch.object(mod.os, 'fstat', side_effect=fake_fstat):
            with self.assertRaises(mod.DNSError):
                mod.open_operation_lock(lock)


if __name__=='__main__': unittest.main(verbosity=2)
