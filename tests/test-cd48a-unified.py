#!/usr/bin/env python3
"""Offline fixture coverage only; never invokes production SSH, nft or services."""
import contextlib
import copy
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
from unittest.mock import Mock, patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/file)
    m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m
c=load('control','tools/lifecycle/traffic_control.py')
f=load('fleet','tools/lifecycle/traffic_fleet.py')
fresh=load('fresh','tools/lifecycle/fresh_install.py')
plan_fixture=load('plan_fixture','tests/test-cd47b1-plan.py')
p=plan_fixture.p
u=load('fixture_usage','tools/traffic/usage.py')
b=load('fixture_billing','tools/lifecycle/billing_cycle.py')
install=load('fixture_install','tools/lifecycle/install_traffic.py')
G='00000000-0000-4000-8000-000000000001'
NOW=1797696100
POLICY={'quota_bytes':200000000000,'reset_day':1,'timezone':'UTC'}

class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.d=tempfile.TemporaryDirectory();self.addCleanup(self.d.cleanup)
        self.root=Path(self.d.name)/'root';self.data=Path(self.d.name)/'data'
        self.root.mkdir();self.data.mkdir()
        self.addCleanup(patch.stopall)
        patch.object(c,'ROOT',self.root).start();patch.object(c,'DATA',self.data).start()
        patch.object(c,'private_dir').start();patch.object(c,'read',lambda p:p.read_bytes()).start()
    def fixture(self,new,pub=False):
        files={n:'tools/traffic/'+n+'.py' for n in c.OLD}
        if new:
            files={'deployment':'tools/audit/deployment.py','billing_cycle':'tools/lifecycle/billing_cycle.py',
                'port_meter':'tools/traffic/port_meter.py','usage':'tools/traffic/usage.py',
                'traffic_runtime':'tools/lifecycle/traffic_runtime.py'}
            (self.data/'installed.json').write_text(json.dumps({'schema':'cd4.7c-install-v1','source_hashes':{n:c.HASHES[n] for n in c.NEW}}))
            if pub:files.update({n:'tools/lifecycle/'+n+'.py' for n in c.PUB})
        for n,path in files.items():(self.root/(n+'.py')).write_bytes((ROOT/path).read_bytes())
        (self.data/'usage.json').write_text(json.dumps({'schema':3 if new else 2}))
    def test_old(self):
        self.fixture(False);self.assertEqual(c.identify(),('cd4.5',True))
    def test_new(self):
        self.fixture(True,True);self.assertEqual(c.identify(),('cd4.7',True))
    def test_new_meter_only(self):
        self.fixture(True);self.assertEqual(c.identify(),('cd4.7',False))
    def test_partial_publisher(self):
        self.fixture(True,True);(self.root/'subscription_layout.py').unlink()
        with self.assertRaises(c.Gate):c.identify()
    def test_modified_module(self):
        self.fixture(False);(self.root/'quota.py').write_text('other')
        with self.assertRaises(c.Gate):c.identify()
    def test_new_quota_gate(self):
        self.fixture(True);(self.data/'quota.blocked').touch()
        with self.assertRaises(c.Gate):c.identify()
    def test_mixed(self):
        self.fixture(False);(self.root/'traffic_runtime.py').touch()
        with self.assertRaises(c.Gate):c.identify()
    def test_marker_mismatch(self):
        self.fixture(True);(self.data/'installed.json').write_text('{}')
        with self.assertRaises(c.Gate):c.identify()
    def test_schema_mismatch(self):
        self.fixture(False);(self.data/'usage.json').write_text('{"schema":3}')
        with self.assertRaises(c.Gate):c.identify()

class ResetTests(unittest.TestCase):
    def setUp(self):
        self.d=tempfile.TemporaryDirectory();self.addCleanup(self.d.cleanup)
        self.data=Path(self.d.name)
        self.old=u.new_state('eth0',200000000000,'monthly',0,(G,2,100,200),NOW,'vpn-ports')
        self.mock=Mock(wraps=u)
        self.mock.locked.return_value=contextlib.nullcontext()
        self.mock.read_state.return_value=self.old
        self.mock.counters.return_value=(G,2,1000,2000)
        self.mock.store=Mock()
        self.addCleanup(patch.stopall)
        patch.object(c,'DATA',self.data).start();patch.object(c,'private_dir').start()
        patch.object(c,'read',lambda p:p.read_bytes()).start()
        patch.object(c,'GATE_DROPS',(self.data/'gate-drop-in',)).start()
        patch.object(c.time,'time',return_value=NOW+30).start()
    def test_reset_pending_delta_archive_and_baseline(self):
        r=c.reset_old(self.mock)
        a=json.loads((self.data/'manual-resets'/r['manual_reset_archive']).read_text())
        self.assertEqual((a['previous']['upload'],a['previous']['download']),(900,1800))
        s=self.mock.store.call_args.args[0]
        self.assertEqual((s['upload'],s['download'],s['rx'],s['tx']),(0,0,1000,2000))
        self.assertEqual(s['quota'],self.old['quota']);self.assertEqual(s['month'],self.old['month'])
        after=u.advance(s,(G,2,1010,2020),NOW+40)
        self.assertEqual((after['upload'],after['download']),(10,20))
    def test_orphan_gate_or_journal_refuses_without_sampling(self):
        for n in c.GATES[1:]:
            with self.subTest(n=n):
                gate=self.data/n;gate.touch()
                with self.assertRaises(c.Gate):c.reset_old(self.mock)
                gate.unlink()
        self.mock.counters.assert_not_called();self.mock.store.assert_not_called()
    def test_orphan_gate_dropin_refuses(self):
        (self.data/'gate-drop-in').touch()
        with self.assertRaises(c.Gate):c.reset_old(self.mock)
        self.mock.counters.assert_not_called();self.mock.store.assert_not_called()
    def test_archive_failure_no_commit(self):
        self.mock.atomic.side_effect=OSError()
        with self.assertRaises(OSError):c.reset_old(self.mock)
        self.mock.store.assert_not_called()
    def test_interface_meter_refused(self):
        self.mock.read_state.return_value=dict(self.old,source='interface')
        with self.assertRaises(c.Gate):c.reset_old(self.mock)
        self.mock.store.assert_not_called()

class DispatchTests(unittest.TestCase):
    def test_new_reset_exact_native_action(self):
        with patch.object(c,'identify',return_value=('cd4.7',True)),patch.object(c,'run_script',return_value=b'{"schema":"cd4.7c-runtime-v1","complete":true}') as native,patch.object(c,'system_active',return_value=True):
            self.assertTrue(c.operation('reset')['complete'])
            native.assert_called_once_with('traffic_runtime','reset','--confirm-reset')
    def test_new_publication(self):
        with patch.object(c,'identify',return_value=('cd4.7',True)),patch.object(c,'run_script',return_value=b'{"schema":"cd4.7d-subscription-v1","complete":true}') as native,patch.object(c,'system_active',return_value=True):
            c.operation('publish')
            native.assert_called_once_with('subscription_publisher','refresh')
    def test_missing_publisher(self):
        with patch.object(c,'identify',return_value=('cd4.7',False)),patch.object(c,'run_script') as native:
            with self.assertRaises(c.Gate):c.operation('publish')
            native.assert_not_called()
    def test_fleet_reset_requires_single_confirmed_target(self):
        for args in (['reset','--target','a:root'],['reset','--target','a:root','--target','b:sudo','--confirm-reset'],
                     ['status','--target','a:root','--confirm-reset'],['status','--target','a:root','--target','a:sudo']):
            with patch.object(f,'dispatch') as send,contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):f.main(args)
                send.assert_not_called()
    def test_fleet_ssh_fixed_argv(self):
        result={'schema':c.SCHEMA,'action':'reset','complete':True}
        with patch.object(f.subprocess,'run',return_value=Mock(returncode=0,stdout=json.dumps(result).encode())) as send:
            self.assertEqual(f.dispatch(('example-vps','sudo'),'reset',['--confirm-reset'])['report'],result)
            self.assertEqual(send.call_args.args[0][-9:],['example-vps','/usr/bin/sudo','-n','/usr/bin/python3','-I','-B','-','reset','--confirm-reset'])
    def test_invalid_aliases(self):
        for value in ('-o:root','x;cmd:root','x:other','x y:sudo'):
            with self.assertRaises(Exception):f.target(value)

class FreshTests(unittest.TestCase):
    def candidate(self):
        t=plan_fixture.target()
        r=t['report']
        r['metadata'].update(deployment_version='0.1.0-pre9.3',management_identity='cd3.3.8-hashes-match',management_version='0.1.0-pre10-phase-cd3.3.8',port_plan='standard')
        r['paths']['/etc/vpn-deploy/component-state.json']='file'
        r['findings']=['nft_missing'];r['units']['vpn-cert-renew.timer']={'active':'active','enabled':'enabled'}
        return t
    def test_adapter_requires_explicit_opt_in(self):
        t=self.candidate()
        self.assertEqual(p.target_plan(t)['adapter'],'unclassified')
        self.assertEqual(p.target_plan(t,allow_fresh_managed=True)['adapter'],'managed-cd48-fresh-canonical-layout-candidate')
    def test_fresh_identity_drift(self):
        t=self.candidate();t['report']['metadata']['management_identity']='unverified'
        self.assertEqual(p.target_plan(t,allow_fresh_managed=True)['adapter'],'unclassified')
    def test_fresh_quota_state(self):
        t=self.candidate();t['report']['traffic']['quota_policy_file_present']=True
        self.assertEqual(p.target_plan(t,allow_fresh_managed=True)['adapter'],'unclassified')
    def test_failed_core_skips_meter(self):
        with patch.object(fresh,'precheck'),patch.object(fresh.subprocess,'run',return_value=Mock(returncode=1)),patch.object(fresh,'payload_run') as meter:
            self.assertEqual(fresh.run(Path('/fictional'),POLICY),1);meter.assert_not_called()
    def test_meter_failure_skips_publisher(self):
        with patch.object(fresh,'precheck'),patch.object(fresh.subprocess,'run',return_value=Mock(returncode=0)),patch.object(fresh,'load_module',return_value=Mock(payload=Mock(return_value=b'payload'))) as module,patch.object(fresh,'payload_run',return_value=False) as meter:
            self.assertEqual(fresh.run(Path('/fictional'),POLICY),1);meter.assert_called_once();module.assert_called_once()
    def test_success_order(self):
        with patch.object(fresh,'precheck'),patch.object(fresh.subprocess,'run',return_value=Mock(returncode=0)),patch.object(fresh,'load_module',return_value=Mock(payload=Mock(return_value=b'payload'))),patch.object(fresh,'payload_run',side_effect=[True,True]) as tx:
            self.assertEqual(fresh.run(Path('/fictional'),POLICY),0);self.assertEqual(tx.call_count,2)
    def test_check_never_runs_core(self):
        with patch.object(fresh,'precheck'),patch.object(fresh.subprocess,'run') as run,patch.object(fresh,'payload_run') as tx:
            self.assertEqual(fresh.run(Path('/fictional'),POLICY,True),0);run.assert_not_called();tx.assert_not_called()
    def test_precheck_rejects_wrong_platform_before_config(self):
        with patch.object(fresh.os,'geteuid',return_value=0),patch.object(fresh.platform,'freedesktop_os_release',return_value={'ID':'debian','VERSION_ID':'13'}),patch.object(fresh.platform,'machine',return_value='x86_64'):
            with self.assertRaises(fresh.Gate):fresh.precheck(Path('/fictional'),POLICY)
    def test_precheck_validates_initial_baseline(self):
        # Simulate a clean Debian host with SSH installed and the exact private
        # dependency simulation; no access to the actual host.
        audit=Mock()
        audit.PORTS={'REALITY':(443,'tcp','xray')}
        audit.CORE=('xray.service','sing-box.service','nginx.service','vpn-cert-renew.timer','vpn-cert-renew.service','ssh.service','sshd.service')
        audit.TRAFFIC_UNITS=('vpn-traffic-sample.timer',)
        report={'complete':True,'pending_upgrade':False,'classification':'incomplete-or-conflicting-state',
                'findings':['nft_missing'],'traffic':{'presence':'unknown'},
                'units':{n:{'load':'not-found'} for n in audit.CORE+audit.TRAFFIC_UNITS},
                'tools':{},'paths':{'/etc/nginx/nginx.conf':'absent','/etc/ssl/vpn':'absent'},
                'occupied_review_ports':[]}
        report['units']['ssh.service']={'load':'loaded'}
        audit.audit.return_value=report
        prep=Mock()
        dep={'iptables_backend':{'iptables':'nf_tables','ip6tables':'nf_tables'},'firewall_units':{'nftables.service':{'load':'not-found'}},
             'nft_executable':False,'nftables_config_kind':'absent','apt_simulation':{'status':'parsed-review-required','nftables_in_plan':True,
             'no_upgrade_or_removal':True,'new_packages':['nftables','libnftables1','libjansson4']}}
        prep.package_simulation.return_value=dep
        cfg=Mock()
        cfg.lstat.return_value=Mock(st_mode=0o100600,st_uid=0,st_nlink=1)
        values={'ADDRESS_MODE':'domain','REALITY_TARGET':'127.0.0.1:9443','FALLBACK_PORT':'9443','REALITY_PORT':'443'}
        reader=Mock(parse_env=Mock(return_value=values))
        def mod(n,path):
            return {'cd48audit':audit,'cd48billing':b,'cd47prepare':prep}[n]
        with patch.object(fresh.os,'geteuid',return_value=0),patch.object(fresh.platform,'freedesktop_os_release',return_value={'ID':'debian','VERSION_ID':'12'}),patch.object(fresh.platform,'machine',return_value='x86_64'),patch.object(fresh.os.path,'lexists',return_value=False),patch.object(fresh.subprocess,'run',return_value=Mock(returncode=0)),patch.dict(sys.modules,{'config_reader':reader}),patch.object(fresh,'load_module',side_effect=mod):
            fresh.precheck(cfg,POLICY)
            report['units']['xray.service']['load']='loaded'
            with self.assertRaises(fresh.Gate):fresh.precheck(cfg,POLICY)
            report['units']['xray.service']['load']='not-found'
            dep['apt_simulation']['new_packages'].append('unreviewed')
            with self.assertRaises(fresh.Gate):fresh.precheck(cfg,POLICY)
    def test_payload_compiles(self):
        t=dict(alias='fresh-local',ssh_mode='root',billing=POLICY,cd48_fresh=True)
        compile(install.payload(t),'<payload>','exec')
        pub=load('fixture_pub','tools/lifecycle/install_subscription.py')
        compile(pub.payload(t),'<publisher>','exec')

if __name__=='__main__':unittest.main(verbosity=2)
