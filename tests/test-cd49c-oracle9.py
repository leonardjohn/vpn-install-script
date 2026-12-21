#!/usr/bin/env python3
"""Unprivileged Oracle ARM64 fixtures; no native system mutations."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock,patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m
af=load('oracle_audit_fixture','tests/test-cd47a-audit.py')
a=af.a
ol=load('cd49coracle','tools/lifecycle/oracle9.py')
plan=load('cd47plan','tools/lifecycle/plan.py')
prep=load('cd47prepare','tools/lifecycle/prepare.py')
meter=load('oracle_install','tools/lifecycle/install_traffic.py')
pub=load('oracle_install_pub','tools/lifecycle/install_subscription.py')
variant=load('oracle_variant','tools/lifecycle/oracle_publisher.py')
ctl=load('oracle_ctl','tools/lifecycle/traffic_control.py')
deploy=load('oracle_deploy','tools/lifecycle/deploy_vpn.py')
fresh=deploy.fresh
P={'quota_bytes':10000000000000,'reset_day':1,'timezone':'UTC'}
T={'alias':'fresh-local','ssh_mode':'root','billing':P,'cd48_fresh':True,'cd49c_fresh':True}
EXAMPLE=(ROOT/'config/server-cd49c-oracle.env.example').read_bytes()

class Native(af.Fake):
    def __init__(self,root):
        super().__init__(root,system='ol',version='9.8',machine='aarch64')
        self.owner=os.getuid()
        self.rpm=b'nftables|aarch64|1.0.9-1.el9\n';self.verify=(0,b'')
        self.backends={};self.unit_overrides={}
        elf=bytearray(64);elf[:6]=b'\x7fELF\x02\x01';elf[18:20]=(183).to_bytes(2,'little')
        self.binary=self.put(ol.NFT,bytes(elf));self.binary.chmod(0o755)
    def run(self,*cmd):
        if cmd[:2]==('/usr/bin/rpm','-qf'):return 0,self.rpm
        if cmd==('/usr/bin/rpm','-V','--noscripts','nftables'):return self.verify
        if cmd==(ol.NFT,'--version'):return 0,b'nftables v1.0.9\n'
        if cmd[:3]==('systemctl','show','--no-pager') and cmd[3] in self.unit_overrides:
            return 0,self.unit_overrides[cmd[3]]
        if len(cmd)==2 and cmd[0] in self.backends:return 0,self.backends[cmd[0]]
        return super().run(*cmd)

class GateTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.p=Native(Path(t.name))
    def test_native_absent_iptables(self):
        before=self.p.snapshot();r=ol.native(self.p,a)
        self.assertEqual(r['path'],ol.NFT);self.assertEqual(r['iptables'],{'iptables':'absent','ip6tables':'absent'})
        self.assertEqual(before,self.p.snapshot())
    def test_native_nft_frontends(self):
        for n in ('iptables','ip6tables'):
            self.p.commands.update((n,n+'-save'));self.p.backends[n]=b'iptables v1.8 (nf_tables)'
        self.assertEqual(set(ol.native(self.p,a)['iptables'].values()),{'nf_tables'})
    def test_mixed_frontends_refused(self):
        self.p.commands.update(('iptables','iptables-save'));self.p.backends['iptables']=b'iptables (nf_tables)'
        with self.assertRaises(ValueError):ol.native(self.p,a)
    def test_legacy_refused(self):
        self.p.commands.update(('iptables','iptables-save'));self.p.backends['iptables']=b'iptables (legacy)'
        with self.assertRaises(ValueError):ol.native(self.p,a)
    def test_wrong_rpm_owner(self):
        self.p.rpm=b'other|aarch64|1.2\n'
        with self.assertRaises(ValueError):ol.native(self.p,a)
    def test_rpm_drift(self):
        self.p.verify=(1,b'S.5...... /usr/sbin/nft')
        with self.assertRaises(ValueError):ol.native(self.p,a)
    def test_wrong_arch(self):
        self.p.arch='x86_64'
        with self.assertRaises(ValueError):ol.native(self.p,a)
    def test_nft_symlink_refused(self):
        self.p.binary.unlink();self.p.binary.symlink_to('/bin/true')
        with self.assertRaises(ValueError):ol.native(self.p,a)
    def test_writable_nft_refused(self):
        self.p.binary.chmod(0o777)
        with self.assertRaises(ValueError):ol.native(self.p,a)
    def test_existing_table_refused(self):
        self.p.tables.append({'table':{'family':'inet','name':'vpn_toolkit_usage'}})
        with self.assertRaises(ValueError):ol.native(self.p,a)
    def test_existing_snippet_refused(self):
        self.p.put(ol.SNIPPET,'foreign')
        with self.assertRaises(ValueError):ol.native(self.p,a)
    def test_running_firewalld_refused(self):
        self.p.loaded.add('firewalld.service')
        with self.assertRaises(ValueError):ol.native(self.p,a)
    def test_enabled_inactive_firewalld_refused(self):
        self.p.loaded.add('firewalld.service');self.p.inactive.add('firewalld.service')
        with self.assertRaises(ValueError):ol.native(self.p,a)
    def test_disabled_inactive_firewalld(self):
        self.p.unit_overrides['firewalld.service']=b'LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\nMainPID=0\n'
        self.assertEqual(ol.native(self.p,a)['path'],ol.NFT)
    def test_masked_inactive_nftables(self):
        self.p.unit_overrides['nftables.service']=b'LoadState=masked\nActiveState=inactive\nUnitFileState=masked\nMainPID=0\n'
        self.assertEqual(ol.native(self.p,a)['path'],ol.NFT)
    def test_plan_requires_internal_opt_in(self):
        self.p.managed('0.1.0-pre9.3');r=a.audit(self.p)
        self.assertEqual(r['classification'],'cd4.5-preflight-candidate')
        rec={'target':'fixture','mode':'root','report':r}
        self.assertEqual(plan.target_plan(rec)['adapter'],'unclassified')
        self.assertEqual(plan.target_plan(rec,allow_fresh_managed=True)['adapter'],'unclassified')
        self.assertEqual(plan.target_plan(rec,allow_fresh_managed=True,allow_oracle9_fresh=True)['adapter'],ol.ADAPTER)
    def test_preparation_and_meter_handoff(self):
        self.p.managed('0.1.0-pre9.3');r=a.audit(self.p)
        fixture=load('oracle_prep_fixture','tests/test-cd47b3-prepare.py')
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        p=fixture.Fake(Path(temp.name));p.nft=True;p.fallback=9000
        p.ports={k:v[0] for k,v in a.PORTS.items()}
        p.data[p.xray]=json.dumps({'inbounds':[{'port':p.ports[k],'protocol':v} for k,v in prep.XRAY_TYPES.items()]}).encode()
        p.data[p.sing]=json.dumps({'inbounds':[{'listen_port':p.ports[k],'type':v} for k,v in prep.SING_TYPES.items()]}).encode()
        dep={'path':ol.NFT,'rpm':'nftables|aarch64|1.0','sha256':'a'*64,'iptables':{'iptables':'absent','ip6tables':'absent'}}
        runtime=Mock(SCHEMA='cd4.7c-runtime-v1')
        with patch.dict(sys.modules,{'cd47audit':a,'cd47plan':plan,'cd47prepare':prep,'cd49coracle':ol,'deployment':a,'traffic_runtime':runtime}),patch.object(a,'audit',return_value=r),patch.object(ol,'native',return_value=dep),patch.object(prep,'native_probe',return_value=p):
            ready=prep.preparation(p,T)
            self.assertTrue(ready['complete'],ready)
            self.assertTrue(ready['meter_dry_run']['native_check'])
            c=meter.preflight(T)
            self.assertEqual(c['adapter'],ol.ADAPTER)
            self.assertEqual(c['nft'],ol.NFT)
            self.assertEqual(c['fallback'],9000)
            p.fallback=9443
            with self.assertRaises(meter.GateError):meter.preflight(T)
    def test_plan_refuses_existing_state(self):
        self.p.managed('0.1.0-pre9.3');self.p.put(a.TRAFFIC+'usage.json','{}')
        r=a.audit(self.p)
        self.assertEqual(plan.target_plan({'target':'fixture','mode':'root','report':r},allow_fresh_managed=True,allow_oracle9_fresh=True)['adapter'],'unclassified')

class FlowTests(unittest.TestCase):
    def test_platform_and_config(self):
        with patch.object(fresh,'os_release',return_value={'ID':'ol','VERSION_ID':'9.8'}),patch.object(fresh.platform,'machine',return_value='aarch64'):
            self.assertTrue(deploy.platform_info()['candidate'])
        self.assertEqual(deploy.checked_config(EXAMPLE,oracle=True)['FALLBACK_PORT'],'9000')
        with self.assertRaises(deploy.Gate):deploy.checked_config(EXAMPLE)
        with self.assertRaises(deploy.Gate):deploy.checked_config(EXAMPLE.replace(b'9000',b'9443'),oracle=True)
    def test_python39_release_fallback(self):
        with patch.object(fresh,'platform',Mock(spec=['machine'])),patch.object(fresh,'load_module',return_value=Mock(Probe=Mock(return_value=Mock(os_release=Mock(return_value=('ol','9.8')))))):
            self.assertEqual(fresh.os_release(),{'ID':'ol','VERSION_ID':'9.8'})
    def test_coordinator_oracle_flags(self):
        m=Mock(payload=Mock(return_value=b'payload'))
        with patch.object(fresh,'precheck') as check,patch.object(fresh.subprocess,'run',return_value=Mock(returncode=0)),patch.object(fresh,'load_module',return_value=m),patch.object(fresh,'payload_run',return_value=True),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(fresh.run(Path('/fixture'),P,allow_oracle9=True),0)
        check.assert_called_once_with(Path('/fixture'),P,allow_oracle9=True)
        self.assertEqual([c.args[0] for c in m.payload.call_args_list],[T,T])
    def test_payloads(self):
        for payload in (meter.payload(T),pub.payload(T)):compile(payload,'<payload>','exec')
        self.assertIn(b"m=types.ModuleType('cd49coracle')",meter.payload(T))
        self.assertNotIn(b"m=types.ModuleType('cd49coracle')",meter.payload({'alias':'x','ssh_mode':'root','billing':P}))
        self.assertIn(b'vpn-toolkit-usage.inc',pub.payload(T))
    def test_policy_refuses_internal_opt_in(self):
        with self.assertRaises(ValueError):prep.load_policy(json.dumps({'schema':prep.POLICY_SCHEMA,'targets':[T]}).encode())

class PublisherTests(unittest.TestCase):
    def setUp(self):
        self.src={n:(ROOT/p).read_text() for n,p in pub.NEW.items()}
        self.v=variant.variants(self.src)
    def test_exact_hashes_and_originals(self):
        self.assertEqual({n:hashlib.sha256(s.encode()).hexdigest() for n,s in self.v.items()},ctl.ORACLE_PUB_HASHES)
        self.assertEqual({n:hashlib.sha256(s.encode()).hexdigest() for n,s in self.src.items()},variant.BASE)
    def test_source_drift_refused(self):
        self.src['subscription_layout']+='\n'
        with self.assertRaises(ValueError):variant.variants(self.src)
    def test_variant_python39_annotations(self):
        import ast,types
        s=self.v['subscription_layout'];ast.parse(s,feature_version=(3,9))
        m=types.ModuleType('oracle_layout_fixture');sys.modules[m.__name__]=m
        exec(compile(s,'<layout>','exec'),m.__dict__)
        self.assertIsNone(m.Node(('x',),'fixture',0,1,None,None).close)
    def test_ca_and_snippet(self):
        s=self.v['subscription_publisher']
        self.assertIn("cafile='/etc/pki/tls/certs/ca-bundle.crt'",s)
        self.assertNotIn('CERT_NONE',s)
        self.assertIn("SNIP=Path('/etc/nginx/conf.d/vpn-toolkit-usage.inc')",s)
        self.assertIn("rt.command(['/usr/sbin/restorecon',str(SNIP)])",s)
        self.assertIn('SNIP.unlink();usage.sync_dir(SNIP.parent)',s)
    def test_controller_rejects_wrong_adapter(self):
        data={n+'.py':s.encode() for n,s in self.v.items()}
        data['config.json']=b'{}'
        with patch.object(ctl,'read',side_effect=lambda p:data[p.name]):
            with self.assertRaises(ctl.Gate):ctl.verify_publisher()
    def test_controller_oracle_variant_on_wrong_os(self):
        data={n+'.py':s.encode() for n,s in self.v.items()}
        data['config.json']=json.dumps({'adapter':ol.ADAPTER,'nft':ol.NFT,'fallback':9000}).encode()
        with patch.object(ctl,'read',side_effect=lambda p:data[p.name]),patch.object(Path,'read_text',return_value='ID=debian\nVERSION_ID=12\n'):
            with self.assertRaises(ctl.Gate):ctl.verify_publisher()
    def test_controller_accepts_exact_variant(self):
        data={n+'.py':s.encode() for n,s in self.v.items()}
        data['config.json']=json.dumps({'adapter':ol.ADAPTER,'nft':ol.NFT,'fallback':9000}).encode()
        with patch.object(ctl,'read',side_effect=lambda p:data[p.name]),patch.object(Path,'read_text',return_value='ID=ol\nVERSION_ID="9.8"\n'),patch.object(ctl.platform,'machine',return_value='aarch64'):
            ctl.verify_publisher()
    def test_controller_rejects_mixed_variant(self):
        data={n+'.py':s.encode() for n,s in self.v.items()}
        data['subscription_layout.py']=self.src['subscription_layout'].encode()
        with patch.object(ctl,'read',side_effect=lambda p:data[p.name]):
            with self.assertRaises(ctl.Gate):ctl.verify_publisher()

class TransactionTests(unittest.TestCase):
    def setUp(self):
        # Reuse the CD4.7C test transaction harness with actual Oracle branch.
        self.f=load('oracle_meter_fixture','tests/test-cd47c-traffic.py')
        self.h=self.f.InstallTests('test_success')
        self.addCleanup(self.h.doCleanups)
        self.h.setUp()
        self.i=self.f.i
        self.native={'path':ol.NFT,'rpm':'nftables|aarch64|1.0-1.el9','sha256':'a'*64,
                     'iptables':{'iptables':'absent','ip6tables':'absent'}}
        self.i.preflight.return_value=dict(self.f.CFG,nft=ol.NFT,adapter=ol.ADAPTER,fallback=9000,policy=P)
        self.stack=contextlib.ExitStack();self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.dict(sys.modules,{'cd49coracle':ol,'cd47prepare':prep}))
        self.native_check=self.stack.enter_context(patch.object(ol,'native',return_value=self.native))
        self.snapshot=self.stack.enter_context(patch.object(ol,'snapshot',return_value=b'unchanged RPM list'))
        self.stack.enter_context(patch.object(prep,'native_probe',return_value=Mock()))
    def test_native_transaction(self):
        r=self.i.install(T,self.f.SRC)
        self.assertTrue(r['complete'],r)
        self.assertEqual(r['native_dependency'],self.native)
        self.assertEqual(r['private_dependencies'],{})
        self.i.fetch_private.assert_not_called()
        self.assertFalse(any('dpkg' in ' '.join(c) or 'apt-get' in c for c in self.h.calls))
        self.assertTrue(Path(r['backup_directory'],'rpm-before.txt').exists())
        self.assertTrue(self.native_check.call_args.kwargs['table_present'])
    def test_rpm_drift_rolls_back(self):
        self.snapshot.side_effect=[b'baseline',b'drift']
        r=self.i.install(T,self.f.SRC)
        self.assertFalse(r['complete']);self.assertTrue(r['rollback_complete'])
        self.assertTrue(self.h.removed)
    def test_native_dry_run_failure_never_creates_table(self):
        self.h.fail=('nft','-c')
        r=self.i.install(T,self.f.SRC)
        self.assertFalse(r['complete']);self.assertTrue(r['rollback_complete']);self.assertFalse(self.h.table)
    def test_native_final_drift_rolls_back(self):
        self.native_check.side_effect=[self.native,dict(self.native,sha256='b'*64)]
        r=self.i.install(T,self.f.SRC)
        self.assertFalse(r['complete']);self.assertTrue(r['rollback_complete']);self.assertTrue(self.h.removed)

class PublisherTransactionTests(unittest.TestCase):
    def setUp(self):
        import types
        self.f=load('oracle_pub_fixture','tests/test-cd47d-subscription.py')
        src=variant.variants({n:(ROOT/p).read_text() for n,p in pub.NEW.items()})
        for n,s in src.items():
            m=types.ModuleType(n);sys.modules[n]=m;exec(compile(s,n,'exec'),m.__dict__)
        self.f.l=sys.modules['subscription_layout'];self.f.p=sys.modules['subscription_publisher']
        self.h=self.f.TransactionTests('test_install_success')
        self.addCleanup(self.h.doCleanups);self.h.setUp()
        self.h.snip=self.h.base/'vpn-toolkit-usage.inc'
        self.f.p.SNIP=self.h.snip
        self.f.C=dict(self.f.C,adapter=ol.ADAPTER)
        original=self.h.command
        def command(argv,*args,**kw):
            if argv==['/usr/sbin/getenforce']:return b'Enforcing\n'
            return original(argv,*args,**kw)
        self.f.r.command.side_effect=command
    def test_install_labels_and_exact_include(self):
        r=self.f.p.install(self.f.C)
        self.assertTrue(r['complete'],r)
        self.assertTrue(self.h.snip.exists())
        self.assertIn(('/usr/sbin/restorecon',str(self.h.snip)),self.h.calls)
        self.assertIn(('/usr/sbin/matchpathcon','-V',str(self.h.snip)),self.h.calls)
    def test_rollback_removes_separate_snippet(self):
        self.f.p.post_probe.side_effect=self.f.l.Gate('fixture mismatch')
        r=self.f.p.install(self.f.C)
        self.assertFalse(r['complete']);self.assertTrue(r['rollback_complete'],r)
        self.assertFalse(self.h.snip.exists());self.assertEqual(self.h.edit.read_bytes(),self.h.original)
    def test_conflicting_snippet_refused_before_edit(self):
        self.h.snip.write_bytes(b'foreign')
        with self.assertRaises(self.f.l.Gate):self.f.p.install(self.f.C)
        self.assertEqual(self.h.snip.read_bytes(),b'foreign');self.assertEqual(self.h.edit.read_bytes(),self.h.original)

if __name__=='__main__':unittest.main(verbosity=2)
