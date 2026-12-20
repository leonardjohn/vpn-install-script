#!/usr/bin/env python3
"""Offline synthetic-host and mocked SSH tests. Never requires sudo/network."""
import argparse
import contextlib
import hashlib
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

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('cd47a_audit', ROOT/'tools/audit/deployment.py')
a = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(a)
SECRET = 'PRIVATE_DO_NOT_PRINT_ABC1234'


class Fake(a.Probe):
    def __init__(self, root, version='12', system='debian', machine='x86_64'):
        super().__init__(root, os.getuid())
        self.put('/etc/os-release', 'ID='+system+'\nVERSION_ID="'+version+'"\n')
        self.arch = machine
        self.commands = {'systemctl','ip','ss','nft','openssl'}
        self.loaded = {'ssh.service'}
        self.inactive = set()
        self.calls = []
        self.reads = []
        self.routes = [{'dst':'default','dev':'ens4','gateway':'192.0.2.1'}]
        self.links = [{'ifname':'ens4','ifindex':3,'flags':['UP']}]
        self.ss = ''
        self.tables = [{'metainfo':{'json_schema_version':1}}]
        self.fail = None

    def put(self,name,value=''):
        p = self.path(name)
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(value if isinstance(value,bytes) else value.encode())
        return p

    def machine(self):
        return self.arch

    def which(self,name):
        return name in self.commands

    def read(self,name,*args):
        self.reads.append(name)
        if 'credentials' in name or 'private.key' in name or 'subscriptions' in name:
            raise AssertionError('must never read secrets, certificate key or profile body')
        return super().read(name,*args)

    def run(self,*cmd):
        self.calls.append(cmd)
        if self.fail and self.fail(cmd):
            raise subprocess.TimeoutExpired(cmd,1)
        if cmd[:3] == ('systemctl','show','--no-pager'):
            name = cmd[3]
            if name not in self.loaded:
                return 1,b'LoadState=not-found\nActiveState=inactive\n'
            active = 'inactive' if name in self.inactive else 'active'
            return 0, ('LoadState=loaded\nActiveState='+active+'\nUnitFileState=enabled\nMainPID=123\n').encode()
        if cmd == ('ip','-j','-4','route','show','default'):
            return 0,json.dumps(self.routes).encode()
        if cmd == ('ip','-j','link','show'):
            return 0,json.dumps(self.links).encode()
        if cmd == ('ss','-H','-lntup'):
            return 0,self.ss.encode()
        if cmd == ('nft','-j','list','tables'):
            return 0,json.dumps({'nftables':self.tables}).encode()
        raise AssertionError('unexpected command: '+repr(cmd))

    def engines(self):
        self.commands.update(('xray','sing-box','nginx'))
        self.loaded.update(a.CORE[:5])
        self.inactive.add('vpn-cert-renew.service')
        self.ss = '\n'.join(
            f'{t} LISTEN 0 10 *:{port} *:* users:(("{owner}",pid=42,fd=7))'
            for port,transports,owner in a.PORTS.values() for t in transports.split('+'))

    def managed(self,version='0.1.0-pre9'):
        self.engines()
        self.put(a.META+'state.json',json.dumps({'version':version,'address_mode':'domain','secret':SECRET}))
        self.put(a.META+'server.env','ADDRESS_MODE=domain\n'+
                 '\n'.join(k+'_PORT='+str(v[0]) for k,v in a.PORTS.items())+'\nCF_TOKEN='+SECRET+'\n')
        self.put(a.META+'component-state.json',json.dumps({'version':a.CURRENT,
                 'deployment_version':version,'components':a.HASHES,'secret':SECRET}))
        for n in a.HASHES:
            self.put(a.META+'scripts/'+n,(ROOT/'scripts'/n).read_bytes())
        for n in (a.META+'engine/xray/config.json',a.META+'engine/sing-box/config.json',
                  a.META+'secrets/credentials.json',a.META+'subscriptions/mihomo.yaml',
                  a.META+'subscriptions/shadowrocket.txt',a.META+'subscriptions/v2rayng.txt',
                  '/etc/nginx/conf.d/vpn-deploy.conf','/usr/local/bin/xray','/usr/local/bin/sing-box',
                  '/etc/ssl/vpn/shared/fullchain.pem','/etc/ssl/vpn/shared/private.key'):
            self.put(n,SECRET)
        self.path('/etc/ssl/vpn/shared/current').symlink_to('cert-fixture')

    def snapshot(self):
        result = {}
        for p in self.root.rglob('*'):
            rel = str(p.relative_to(self.root))
            if p.is_symlink():
                result[rel] = ('symlink',os.readlink(p))
            elif p.is_file():
                result[rel] = ('file',hashlib.sha256(p.read_bytes()).hexdigest(),p.stat().st_mode,p.stat().st_mtime_ns)
            elif p.is_dir():
                result[rel] = ('dir',p.stat().st_mode,p.stat().st_mtime_ns)
        return result


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.p = Fake(Path(self.tmp.name))

    def audit(self,classification=None):
        before=self.p.snapshot()
        result=a.audit(self.p)
        self.assertEqual(before,self.p.snapshot())
        self.assertFalse(result['write_authorized'])
        self.assertNotIn(SECRET,json.dumps(result))
        if classification:
            self.assertEqual(result['classification'],classification)
        return result

    def test_fresh_candidate_is_review_only(self):
        r=self.audit('fresh-install-review')
        self.assertTrue(r['complete'])
        self.assertEqual(r['platform']['cd45_gate'],'cd4.5-supported')
        self.assertEqual(r['traffic']['presence'],'absent')

    def test_debian13_legacy(self):
        self.p.put('/etc/os-release','ID=debian\nVERSION_ID=13\n')
        self.p.engines()
        self.p.put('/usr/local/etc/xray/config.json',SECRET)
        self.p.put('/etc/sing-box/config.json',SECRET)
        r=self.audit('legacy-adoption-review')
        self.assertEqual(r['platform']['cd45_gate'],'extension-needed')

    def test_older_gcp_pre6(self):
        self.p.engines()
        self.p.put(a.META+'state.json','{"version":"0.1.0-pre6","address_mode":"domain"}')
        r=self.audit('toolkit-compatibility-review')
        self.assertEqual(r['metadata']['deployment_version'],'0.1.0-pre6')
        self.assertEqual(r['metadata']['management_identity'],'absent')

    def test_managed_debian_pre9_candidate(self):
        self.p.managed()
        r=self.audit('cd4.5-preflight-candidate')
        self.assertEqual(r['metadata']['management_identity'],'cd3.3.8-hashes-match')
        self.assertTrue(r['expected_listeners']['SS']['udp']['wildcard_expected_owner'])

    def test_managed_oracle_candidate(self):
        self.p.put('/etc/os-release','ID=ol\nVERSION_ID="9.8"\n')
        self.p.arch='aarch64'
        self.p.managed('0.1.0-pre9.3')
        self.audit('cd4.5-preflight-candidate')

    def test_managed_unsupported_os(self):
        self.p.managed()
        self.p.put('/etc/os-release','ID=debian\nVERSION_ID=13\n')
        self.audit('toolkit-compatibility-review')

    def test_unknown_component_or_mismatch(self):
        self.p.managed()
        self.p.put(a.META+'scripts/vpn_dns.py','altered')
        r=self.audit('toolkit-compatibility-review')
        self.assertEqual(r['metadata']['management_identity'],'unverified')

    def test_missing_canonical_layout(self):
        self.p.managed()
        self.p.path(a.META+'secrets/credentials.json').unlink()
        r=self.audit('toolkit-compatibility-review')
        self.assertIn('canonical_layout_not_verified',r['findings'])

    def test_wrong_owner_or_inactive(self):
        self.p.managed()
        self.p.ss=self.p.ss.replace('"xray"','"other"')
        self.p.inactive.add('xray.service')
        self.audit('toolkit-compatibility-review')

    def test_custom_ports(self):
        self.p.managed()
        path=self.p.path(a.META+'server.env')
        path.write_text(path.read_text().replace('REALITY_PORT=443','REALITY_PORT=4443'))
        self.assertEqual(self.audit('toolkit-compatibility-review')['metadata']['port_plan'],'custom')

    def test_existing_traffic_never_reinitialize(self):
        self.p.managed()
        self.p.put(a.TRAFFIC+'usage.json',SECRET)
        self.p.put(a.TRAFFIC+'quota-policy.json',SECRET)
        r=self.audit('existing-traffic-review')
        self.assertTrue(r['traffic']['quota_policy_file_present'])

    def test_nft_table_only_counts_as_existing_traffic(self):
        self.p.tables.append({'table':{'family':'inet','name':'vpn_toolkit_usage'}})
        self.assertTrue(self.audit('existing-traffic-review')['traffic']['owned_table_present'])

    def test_unit_only_counts_as_existing_traffic(self):
        self.p.loaded.add(a.TRAFFIC_UNITS[2])
        self.audit('existing-traffic-review')

    def test_pending_upgrade_refuses(self):
        self.p.managed()
        self.p.put(a.META+'upgrade-transactions/release.pending.json',SECRET)
        self.assertTrue(self.audit('incomplete-or-conflicting-state')['pending_upgrade'])

    def test_broken_symlink_state(self):
        p=self.p.path(a.META+'state.json')
        p.parent.mkdir()
        p.symlink_to('/nonexistent')
        self.audit('incomplete-or-conflicting-state')

    def test_fifo_metadata_never_blocks(self):
        p=self.p.path(a.META+'state.json')
        p.parent.mkdir()
        os.mkfifo(p)
        r=a.audit(self.p)
        self.assertIn('invalid_state_json',r['findings'])
        self.assertEqual(r['classification'],'incomplete-or-conflicting-state')

    def test_duplicate_metadata(self):
        self.p.put(a.META+'state.json','{"version":"0.1.0-pre6","version":"0.1.0-pre9"}')
        self.audit('incomplete-or-conflicting-state')

    def test_metadata_not_sourced_and_redacts_unknown(self):
        self.p.put(a.META+'state.json',json.dumps({'version':SECRET}))
        self.p.put(a.META+'server.env','CF_TOKEN=$(touch /tmp/should-not-execute)\n')
        r=self.audit('incomplete-or-conflicting-state')
        self.assertEqual(r['metadata']['deployment_version'],'unrecognized')

    def test_unsafe_permissions(self):
        self.p.put(a.META+'state.json','{"version":"0.1.0-pre6"}').chmod(0o666)
        self.audit('incomplete-or-conflicting-state')

    def test_multiple_default_routes(self):
        self.p.managed()
        self.p.routes.append({'dst':'default','dev':'eth1'})
        self.assertIsNone(self.audit('toolkit-compatibility-review')['default_interface'])

    def test_nonstandard_nft_output_not_absence(self):
        self.p.tables=[{'unknown':{}}]
        r=self.audit('incomplete-or-conflicting-state')
        self.assertFalse(r['complete'])
        self.assertEqual(r['traffic']['presence'],'unknown')

    def test_failed_probe_not_fresh(self):
        self.p.fail=lambda cmd: cmd[0]=='systemctl'
        self.assertFalse(self.audit('incomplete-or-conflicting-state')['complete'])

    def test_nft_missing_legacy_remains_review(self):
        self.p.engines()
        self.p.commands.remove('nft')
        r=self.audit('legacy-adoption-review')
        self.assertEqual(r['traffic']['presence'],'unknown')

    def test_existing_nginx_not_fresh(self):
        self.p.commands.add('nginx')
        self.audit('incomplete-or-conflicting-state')

    def test_other_listener_not_fresh(self):
        self.p.ss='tcp LISTEN 0 10 0.0.0.0:443 0.0.0.0:* users:(("other",pid=1,fd=1))'
        self.audit('incomplete-or-conflicting-state')

    def test_remote_accepts_valid_result_and_safe_argv(self):
        report=self.audit()
        result=subprocess.CompletedProcess([],0,json.dumps(report).encode(),b'')
        with patch.object(a.subprocess,'run',return_value=result) as run:
            out=a.remote('gcp','sudo',b'source')
        self.assertEqual(out['report'],report)
        argv=run.call_args.args[0]
        self.assertIn('StrictHostKeyChecking=yes',argv)
        self.assertIn('BatchMode=yes',argv)
        self.assertEqual(argv[-6:],['/usr/bin/sudo','-n','/usr/bin/python3','-I','-B','-'])
        self.assertEqual(run.call_args.kwargs['input'],b'source')

    def test_remote_failure_output_is_suppressed(self):
        for result in (subprocess.CompletedProcess([],255,SECRET.encode(),b''),
                       subprocess.CompletedProcess([],0,SECRET.encode(),b''),
                       subprocess.CompletedProcess([],0,b'{"schema":"cd4.7a-v1"}',b'')):
            with patch.object(a.subprocess,'run',return_value=result):
                out=a.remote('x','root',b'source')
            self.assertIsNone(out['report'])
            self.assertNotIn(SECRET,json.dumps(out))

    def test_remote_timeout(self):
        with patch.object(a.subprocess,'run',side_effect=subprocess.TimeoutExpired('ssh',1)):
            self.assertIsNone(a.remote('x','root',b'source')['report'])

    def test_multiple_remote_targets_one_failure(self):
        good={'target':'good','mode':'root','report':self.audit()}
        bad={'target':'bad','mode':'sudo','report':None,'error':'fixture'}
        with patch.object(a,'remote',side_effect=[good,bad]) as run, contextlib.redirect_stdout(io.StringIO()) as out:
            rc=a.main(['--target','good:root','--target','bad:sudo'])
        self.assertEqual(rc,1)
        self.assertEqual(run.call_count,2)
        self.assertFalse(json.loads(out.getvalue())['complete'])

    def test_alias_validation(self):
        for bad in ('-bad:root','good:password','a;touch:sudo','a b:root','good','a\n:root'):
            with self.assertRaises(argparse.ArgumentTypeError):
                a.parse_target(bad)
        self.assertEqual(a.parse_target('gcp-01:sudo'),('gcp-01','sudo'))

    def test_no_write_action(self):
        result=subprocess.run(['bash',str(ROOT/'vpn-toolkit.sh'),'--enable-traffic'],
                              capture_output=True,text=True,timeout=5)
        self.assertEqual(result.returncode,2)
        self.assertIn('STOP',result.stderr)

    def test_nonroot_local_gate(self):
        with patch.object(a.os,'geteuid',return_value=1000), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(a.main([]),2)

if __name__=='__main__':
    unittest.main(verbosity=2)
