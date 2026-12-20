#!/usr/bin/env python3
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('cd47prepare',ROOT/'tools/lifecycle/prepare.py')
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)
spec=importlib.util.spec_from_file_location('fixtures',ROOT/'tests/test-cd47b1-plan.py')
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
SECRET='a'*64
MANAGED={'alias':'managed-test','ssh_mode':'sudo','billing':{'quota_bytes':200000000000,'reset_day':1,'timezone':'UTC'}}
LEGACY={'alias':'legacy-test','ssh_mode':'root','billing':{'quota_bytes':1500000000000,'reset_day':20,'timezone':'Etc/GMT-8'}}
PORTS={**fixture.STANDARD,'REALITY':9444,'XHTTP':9445,'SUBSCRIPTION':9446}

class Fake:
    def __init__(self,root,legacy=False):
        self.root=root;self.owner=os.getuid();self.calls=[]
        self.legacy=legacy;self.nft=False
        self.ports=fixture.STANDARD.copy() if legacy else PORTS.copy()
        self.package=b'0 upgraded, 2 newly installed, 0 to remove and 1 not upgraded.\nInst libnftables1 (1.0 Debian [amd64])\nInst nftables (1.0 Debian [amd64])\n'
        self.apt_rc=0
        self.firewall_load='not-found'
        self.ssh_port=22
        self.fallback=9443
        self.xray,self.sing=p.ENGINE_LAYOUTS['legacy-debian13-path-adapter-candidate' if legacy else 'managed-pre6-canonical-layout-candidate']
        profiles=['mihomo.yaml','shadowrocket.txt','v2rayng.txt']
        self.conf='server {\n'+''.join(f'    location = /{SECRET}/{f} {{ alias /etc/vpn-deploy/subscriptions/{f}; default_type text/plain; }}\n' for f in profiles)+'}\n'
        self.dump='# configuration file /etc/nginx/conf.d/vpn-deploy.conf:\n'+self.conf
        self.data={self.xray:json.dumps({'inbounds':[{'port':self.ports[k],'protocol':v,'private_key':SECRET} for k,v in p.XRAY_TYPES.items()]}).encode(),
                   self.sing:json.dumps({'inbounds':[{'listen_port':self.ports[k],'type':v,'password':SECRET} for k,v in p.SING_TYPES.items()]}).encode(),
                   '/etc/nginx/conf.d/vpn-deploy.conf':self.conf.encode(),
                   '/etc/vpn-deploy/secrets/credentials.json':json.dumps({'subscription_token':SECRET}).encode()}
        self.path('/etc/vpn-deploy/secrets/credentials.json').parent.mkdir(parents=True)
        self.path('/etc/vpn-deploy/secrets/credentials.json').write_text(SECRET)
        self.path('/etc/vpn-deploy/secrets/credentials.json').chmod(0o600)
    def path(self,name):return self.root/name.lstrip('/')
    def kind(self,name):return 'absent'
    def which(self,name):return self.nft if name=='nft' else name in ('apt-get','iptables','ip6tables')
    def read(self,name,*args):return self.data[name]
    def run(self,*cmd):
        self.calls.append(cmd)
        if cmd[0]=='apt-get':
            assert '--simulate' in cmd and 'install' in cmd and '--no-install-recommends' in cmd
            return self.apt_rc,self.package
        if cmd[:2]==('systemctl','show'):
            if '--property=ExecStart' in cmd:
                conf=self.xray if 'xray.service' in cmd else self.sing
                return 0,('argv[]=engine run -c '+conf+' ;').encode()
            return 1,b'LoadState=not-found\nActiveState=inactive\n'
        if cmd[0] in ('iptables','ip6tables'):
            return 0,b'iptables v1.8.9 (nf_tables)\n'
        if cmd==('ss','-H','-lntup'):
            return 0,(f'tcp LISTEN 0 10 *:{self.ssh_port} *:* users:(("sshd",pid=12,fd=3))\n'
                      f'tcp LISTEN 0 10 127.0.0.1:{self.fallback} *:* users:(("nginx",pid=13,fd=3))\n').encode()
        if cmd==('nginx','-T'):return 0,self.dump.encode()
        raise AssertionError('Unexpected command '+repr(cmd))
    def check_nft(self,plan):
        self.calls.append(('nft','-c','-f','-'))
        assert b'flush ruleset' not in plan and b'create table inet vpn_toolkit_usage' in plan
        return True

class Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.f=Fake(Path(self.temp.name))
        self.audit=p.module('cd47audit')
    def policy(self,*targets):
        return json.dumps({'schema':p.POLICY_SCHEMA,'targets':list(targets)}).encode()
    def prep(self,legacy=False):
        row=fixture.target(legacy)
        if self.f.nft:
            row['report']['tools']['nft']=True
            row['report']['traffic']['presence']='absent'
            row['report']['traffic']['owned_table_present']=False
        with patch.object(self.audit,'audit',return_value=row['report']):
            d=p.preparation(self.f,LEGACY if legacy else MANAGED)
        self.assertFalse(d['apply_ready'])
        self.assertFalse(d['write_authorized'])
        self.assertNotIn(SECRET,json.dumps(d))
        return d
    def test_exact_policies(self):
        rows=p.load_policy(self.policy(MANAGED,LEGACY))
        self.assertEqual(rows,[MANAGED,LEGACY])
        b=p.module('cd47billing')
        r=b.overview(rows[1]['billing'],1797768000)
        self.assertIn('2026-12-20T00:00:00+08:00',r['period_start_local'])
        self.assertIn('2026-12-19T16:00:00+00:00',r['period_start_utc'])
    def test_policy_bad_alias_and_duplicate(self):
        with self.assertRaises(ValueError):p.load_policy(self.policy(MANAGED,MANAGED))
        with self.assertRaises(ValueError):p.load_policy(self.policy(dict(MANAGED,alias='-unsafe')))
    def test_policy_requires_valid_timezone(self):
        bad=dict(LEGACY,billing=dict(LEGACY['billing'],timezone='UNKNOWN'))
        with self.assertRaises(ValueError):p.load_policy(self.policy(bad))
    def test_apt_simulation_no_writes(self):
        d=p.package_simulation(self.f)
        self.assertTrue(d['apt_simulation']['no_upgrade_or_removal'])
        self.assertEqual(d['apt_simulation']['new_packages'],['libnftables1','nftables'])
        self.assertEqual(d['iptables_backend']['iptables'],'nf_tables')
    def test_apt_upgrade_and_removal(self):
        self.f.package=b'1 upgraded, 1 newly installed, 1 to remove and 0 not upgraded.\nInst libnftables1 [0.9] (1.0 Debian [amd64])\nInst nftables (1.0 Debian [amd64])\nRemv package\n'
        d=p.package_simulation(self.f)['apt_simulation']
        self.assertFalse(d['no_upgrade_or_removal'])
        self.assertEqual(d['removals'],['package'])
    def test_bad_apt_output(self):
        self.f.package=b'garbage\n'
        self.assertEqual(p.package_simulation(self.f)['apt_simulation']['status'],'unverified-output')
    def test_apt_failed(self):
        self.f.apt_rc=100
        self.assertEqual(p.package_simulation(self.f)['apt_simulation']['status'],'failed')
    def test_native_missing_gcp(self):
        d=self.prep()
        self.assertTrue(d['complete'])
        self.assertTrue(d['nginx']['canonical_roundtrip'])
        self.assertTrue(d['engine_config']['xray']['exact_inbound_match'])
        self.assertTrue(d['socket_exclusions']['ssh_exclusion_verified'])
        self.assertIsNone(d['meter_dry_run']['native_check'])
        self.assertIn('nft-userspace-not-installed',d['blockers'])
        self.assertFalse(any(c[0]=='nft' for c in self.f.calls))
    def test_native_check_only_when_absent(self):
        self.f.nft=True
        d=self.prep()
        self.assertTrue(d['meter_dry_run']['native_check'])
        self.assertIn(('nft','-c','-f','-'),self.f.calls)
        self.assertFalse(any(c[0]=='apt-get' for c in self.f.calls))
    def test_wrong_engine_port(self):
        data=json.loads(self.f.data[self.f.xray]);data['inbounds'][0]['port']=10001
        self.f.data[self.f.xray]=json.dumps(data).encode()
        d=self.prep()
        self.assertFalse(d['engine_config']['xray']['exact_inbound_match'])
        self.assertIsNone(d['meter_dry_run'])
    def test_ssh_collision(self):
        self.f.ssh_port=9444
        d=self.prep()
        self.assertFalse(d['socket_exclusions']['ssh_exclusion_verified'])
        self.assertIsNone(d['meter_dry_run'])
    def test_nginx_conflicting_header(self):
        self.f.dump+='\nadd_header X-Test example;\n'
        d=self.prep()
        self.assertTrue(d['nginx']['existing_header_directives'])
        self.assertFalse(d['nginx']['canonical_roundtrip'])
    def test_nginx_credential_unsafe(self):
        self.f.path('/etc/vpn-deploy/secrets/credentials.json').chmod(0o644)
        d=self.prep()
        self.assertIsNone(d['nginx'])
        self.assertIn('nginx_config_test',d['probe_errors'])
        self.assertFalse(d['complete'])
    def test_legacy_requires_adapter(self):
        td=tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.f=Fake(Path(td.name),legacy=True)
        d=self.prep(True)
        self.assertTrue(d['complete'])
        self.assertIsNone(d['nginx']['canonical_roundtrip'])
        self.assertIn('legacy-renewal-coordination-pending',d['blockers'])
    def test_remote_payload_compiles_and_privilege_gate(self):
        payload=p.remote_payload(MANAGED)
        compile(payload,'remote.py','exec')
        if os.geteuid()!=0:
            r=subprocess.run([sys.executable,'-I','-B','-'],input=payload,capture_output=True,timeout=10)
            self.assertEqual(r.returncode,2,r.stderr.decode())
    def test_remote_mock_call(self):
        fake={'schema':p.SCHEMA,'complete':True,'write_authorized':False,'apply_ready':False}
        with patch.object(p.subprocess,'run',return_value=subprocess.CompletedProcess([],0,json.dumps(fake).encode(),b'')) as run:
            d=p.remote(MANAGED)
        self.assertEqual(d['report'],fake)
        argv=run.call_args.args[0]
        self.assertIn('StrictHostKeyChecking=yes',argv)
        self.assertEqual(argv[-6:],['/usr/bin/sudo','-n','/usr/bin/python3','-I','-B','-'])
    def test_remote_failure_no_raw_output(self):
        with patch.object(p.subprocess,'run',return_value=subprocess.CompletedProcess([],255,SECRET.encode(),b'')):
            d=p.remote(LEGACY)
        self.assertIsNone(d['report'])
        self.assertNotIn(SECRET,json.dumps(d))
    def test_invalid_policy_no_remote(self):
        f=self.f.root/'bad.json';f.write_text('{}')
        with patch.object(p,'remote') as remote,contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(p.main(['--fleet-policy',str(f)]),2)
        remote.assert_not_called()
    def test_no_write_action(self):
        self.assertEqual(subprocess.run(['bash',str(ROOT/'vpn-toolkit.sh'),'--enable-traffic'],capture_output=True,timeout=5).returncode,2)
if __name__=='__main__':unittest.main(verbosity=2)
