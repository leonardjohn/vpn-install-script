#!/usr/bin/env python3
"""Offline Debian 13 candidate tests; no actual root commands or service writes."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m

audit_fixture=load('audit_fixture49b','tests/test-cd47a-audit.py')
a=audit_fixture.a
extension=load('cd49bmanaged','tools/audit/managed_debian13.py')
stage=load('stage49b','scripts/stage-debian13-cert.py')
platform_fixture=load('platform49b','tests/test-platform-support.py')
plan=load('cd47plan','tools/lifecycle/plan.py')
prepare_fixture=load('prepare49b','tests/test-cd47b3-prepare.py')
prepare=prepare_fixture.p
fresh=load('fresh49b','tools/lifecycle/fresh_install.py')
meter=load('meter49b','tools/lifecycle/install_traffic.py')
publisher=load('publisher49b','tools/lifecycle/install_subscription.py')
deploy_fixture=load('deploy_fixture49b','tests/test-cd49a-deploy.py')
deploy=deploy_fixture.m
POLICY=deploy_fixture.POLICY
T={'alias':'fresh-local','ssh_mode':'root','billing':POLICY,'cd48_fresh':True,'cd49b_fresh':True}
ORIGINAL=(ROOT/'scripts/certificates.py').read_bytes()
ADAPTER='managed-cd49b-fresh-canonical-layout-candidate'


class StageTests(unittest.TestCase):
    def test_variant_exact_unchanged_old_hash(self):
        self.assertEqual(hashlib.sha256(ORIGINAL).hexdigest(),stage.BASE)
        generated=stage.variant(ORIGINAL)
        self.assertEqual(hashlib.sha256(generated).hexdigest(),extension.CERT_HASH)
        self.assertEqual(generated.replace(stage.NEW,stage.OLD),ORIGINAL)
        self.assertEqual(generated.count(stage.NEW),1)
    def test_modified_input_refused(self):
        with self.assertRaises(ValueError):stage.variant(ORIGINAL+b'\n')
    def test_variant_not_reapplied(self):
        with self.assertRaises(ValueError):stage.variant(stage.variant(ORIGINAL))
    def test_generated_helper_uses_expected_ca(self):
        sys.path.insert(0,str(ROOT/'scripts'))
        try:
            module=types.ModuleType('cert49b')
            module.__file__=str(ROOT/'scripts/certificates.py')
            exec(compile(stage.variant(ORIGINAL),module.__file__,'exec'),module.__dict__)
            original_read=Path.read_text
            def read(path,*args,**kwargs):
                return 'ID=debian\nVERSION_ID=13\n' if path==Path('/etc/os-release') else original_read(path,*args,**kwargs)
            with patch.object(Path,'read_text',read),patch.object(Path,'is_file',return_value=True):
                self.assertEqual(module.system_ca_bundle(),Path('/etc/ssl/certs/ca-certificates.crt'))
            with patch.object(Path,'read_text',return_value='ID=debian\nVERSION_ID=12\n'),patch.object(Path,'is_file',return_value=True):
                with self.assertRaises(ValueError):module.system_ca_bundle()
            with patch.object(Path,'read_text',read),patch.object(Path,'is_file',return_value=False):
                with self.assertRaises(ValueError):module.system_ca_bundle()
        finally:
            sys.path.remove(str(ROOT/'scripts'))
    def test_variant_component_metadata(self):
        # Execute only the existing metadata heredoc against a temporary directory.
        script=(ROOT/'install.sh').read_text()
        body=re.search(r'python3 - "\$STATE" <<\'PYTHON\'\n(.*?)\nPYTHON',script,re.S).group(1)
        with tempfile.TemporaryDirectory() as td:
            state=Path(td);(state/'scripts').mkdir()
            for n in a.HASHES:
                (state/'scripts'/n).write_bytes(stage.variant(ORIGINAL) if n=='certificates.py' else (ROOT/'scripts'/n).read_bytes())
            proc=subprocess.run([sys.executable,'-',str(state)],input=body,text=True,capture_output=True)
            self.assertEqual(proc.returncode,0,proc.stderr)
            result=json.loads((state/'component-state.json').read_text())
            self.assertEqual(result['version'],extension.VERSION)
            self.assertEqual(result['components'],extension.hashes(a))
    def test_stage_before_initial_certificate(self):
        script=(ROOT/'install.sh').read_text()
        self.assertLess(script.index('stage-debian13-cert.py'),script.index('python3 "$STATE/scripts/certificates.py" initial'))
        self.assertLess(script.index('VPN_CD49B_FRESH'),script.index('platform_install_packages'))
    def test_platform_shell_13(self):
        r=platform_fixture.simulated_detect('ID=debian\nVERSION_ID="13"\n','x86_64')
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertIn('debian|Debian 13 amd64|www-data|www-data|/etc/ssl/certs/ca-certificates.crt',r.stdout)


class AuditTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.p=audit_fixture.Fake(Path(temp.name),version='13')
        self.p.managed('0.1.0-pre9.3')
        self.p.commands.remove('nft')
        self.p.put(a.META+'scripts/certificates.py',stage.variant(ORIGINAL))
        self.p.put(a.META+'component-state.json',json.dumps({'version':extension.VERSION,
            'deployment_version':'0.1.0-pre9.3','components':extension.hashes(a)}))
    def report(self):
        before=self.p.snapshot()
        d=extension.verified_report(a,self.p)
        self.assertEqual(before,self.p.snapshot())
        self.assertNotIn(audit_fixture.SECRET,json.dumps(d))
        return d
    def candidate(self,r=None,**opts):
        return plan.target_plan({'target':'fresh-local','mode':'root','report':r if r is not None else self.report()},**opts)
    def test_exact_identity(self):
        old=a.audit(self.p)
        self.assertIn('management_identity_not_verified',old['findings'])
        self.assertEqual(old['metadata']['management_identity'],'unverified')
        r=self.report()
        self.assertEqual(r['metadata']['management_identity'],extension.IDENTITY)
        self.assertEqual(r['findings'],['nft_missing'])
        self.assertEqual(r['platform']['cd45_gate'],'extension-needed')
        self.assertFalse(r['write_authorized'])
    def test_explicit_local_flags_required(self):
        r=self.report()
        self.assertEqual(self.candidate(r)['adapter'],'unclassified')
        self.assertEqual(self.candidate(r,allow_fresh_managed=True)['adapter'],'unclassified')
        self.assertEqual(self.candidate(r,allow_debian13_fresh=True)['adapter'],'unclassified')
        p=self.candidate(r,allow_fresh_managed=True,allow_debian13_fresh=True)
        self.assertEqual(p['adapter'],ADAPTER)
        self.assertFalse(p['apply_ready'])
    def test_wrong_component_bytes(self):
        self.p.put(a.META+'scripts/certificates.py',ORIGINAL)
        self.assertEqual(self.report()['metadata']['management_identity'],'unverified')
    def test_wrong_declared_hash(self):
        self.p.put(a.META+'component-state.json',json.dumps({'version':extension.VERSION,
            'deployment_version':'0.1.0-pre9.3','components':a.HASHES}))
        self.assertEqual(self.report()['metadata']['management_identity'],'unverified')
    def test_other_component_drift(self):
        self.p.put(a.META+'scripts/vpn_dns.py',b'wrong')
        self.assertEqual(self.report()['metadata']['management_identity'],'unverified')
    def test_wrong_management_version(self):
        self.p.put(a.META+'component-state.json',json.dumps({'version':a.CURRENT,
            'deployment_version':'0.1.0-pre9.3','components':extension.hashes(a)}))
        self.assertEqual(self.report()['metadata']['management_identity'],'unverified')
    def test_missing_canonical_file(self):
        self.p.path('/etc/nginx/conf.d/vpn-deploy.conf').unlink()
        self.assertEqual(self.report()['metadata']['management_identity'],'unverified')
    def test_certificate_pointer_missing(self):
        self.p.path('/etc/ssl/vpn/shared/current').unlink()
        self.assertEqual(self.report()['metadata']['management_identity'],'unverified')
    def test_other_findings_not_removed(self):
        self.p.routes=[]
        r=self.report()
        self.assertIn('default_interface_unverified',r['findings'])
        self.assertEqual(self.candidate(r,allow_fresh_managed=True,allow_debian13_fresh=True)['adapter'],'unclassified')
    def test_existing_ledger_never_candidate(self):
        self.p.put(a.TRAFFIC+'usage.json','{}')
        self.assertEqual(self.candidate(allow_fresh_managed=True,allow_debian13_fresh=True)['adapter'],'unclassified')
    def test_wrong_platform(self):
        self.p.put('/etc/os-release','ID=debian\nVERSION_ID=12\n')
        self.assertEqual(self.report()['metadata']['management_identity'],'unverified')
    def test_read_error_never_candidate(self):
        self.p.fail=lambda cmd:cmd[0]=='ss'
        self.assertEqual(self.candidate(allow_fresh_managed=True,allow_debian13_fresh=True)['adapter'],'unclassified')
    def test_legacy_layout_not_a_fresh_candidate(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        p=audit_fixture.Fake(Path(temp.name),version='13');p.engines()
        p.put('/usr/local/etc/xray/config.json','{}');p.put('/etc/sing-box/config.json','{}')
        r=extension.verified_report(a,p)
        self.assertEqual(self.candidate(r)['adapter'],'legacy-debian13-path-adapter-candidate')
        self.assertEqual(self.candidate(r,allow_fresh_managed=True,allow_debian13_fresh=True)['adapter'],'unclassified')
    def prepare_probe(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        p=prepare_fixture.Fake(Path(temp.name))
        # Prepare's fixture provides real parsing inputs, not a mock plan.
        p.ports={k:v[0] for k,v in a.PORTS.items()}
        p.data[p.xray]=json.dumps({'inbounds':[{'port':p.ports[k],'protocol':v} for k,v in prepare.XRAY_TYPES.items()]}).encode()
        p.data[p.sing]=json.dumps({'inbounds':[{'listen_port':p.ports[k],'type':v} for k,v in prepare.SING_TYPES.items()]}).encode()
        p.package=b'0 upgraded, 3 newly installed, 0 to remove and 0 not upgraded.\nInst libjansson4 (2.14 Debian [amd64])\nInst libnftables1 (1.1 Debian [amd64])\nInst nftables (1.1 Debian [amd64])\n'
        return p
    def test_real_preparation_selects_new_layout(self):
        r=self.report();p=self.prepare_probe()
        with patch.object(extension,'verified_report',return_value=r):
            result=prepare.preparation(p,T)
        self.assertTrue(result['complete'],result)
        self.assertEqual(result['adapter'],ADAPTER)
        self.assertTrue(result['nginx']['canonical_roundtrip'])
        self.assertTrue(result['engine_config']['sing_box']['exact_inbound_match'])
        self.assertEqual(set(result['dependency']['apt_simulation']['new_packages']),meter.EXPECTED_PKGS)
        self.assertFalse(result['apply_ready'])
    def test_actual_meter_preflight_handoff(self):
        r=self.report();p=self.prepare_probe()
        runtime=Mock(SCHEMA='cd4.7c-runtime-v1')
        with patch.dict(sys.modules,{'cd47prepare':prepare,'deployment':a,'cd47plan':plan,'traffic_runtime':runtime,'cd49bmanaged':extension}),patch.object(prepare,'native_probe',return_value=p),patch.object(extension,'verified_report',return_value=r):
            result=meter.preflight(T)
        self.assertEqual(result['adapter'],ADAPTER)
        self.assertEqual(result['policy'],POLICY)
        runtime.live_bindings.assert_called_once_with(result)
    def test_meter_preflight_refuses_package_drift(self):
        r=self.report();p=self.prepare_probe()
        p.package=b'0 upgraded, 2 newly installed, 0 to remove and 0 not upgraded.\nInst libnftables1 (1.1 Debian [amd64])\nInst nftables (1.1 Debian [amd64])\n'
        runtime=Mock(SCHEMA='cd4.7c-runtime-v1')
        with patch.dict(sys.modules,{'cd47prepare':prepare,'deployment':a,'cd47plan':plan,'traffic_runtime':runtime,'cd49bmanaged':extension}),patch.object(prepare,'native_probe',return_value=p),patch.object(extension,'verified_report',return_value=r):
            with self.assertRaises(meter.GateError):meter.preflight(T)
        runtime.live_bindings.assert_not_called()
    def test_meter_preflight_refuses_inbound_drift(self):
        r=self.report();p=self.prepare_probe()
        p.data[p.sing]=b'{"inbounds":[{"listen_port":8888,"type":"shadowsocks"}]}'
        runtime=Mock(SCHEMA='cd4.7c-runtime-v1')
        with patch.dict(sys.modules,{'cd47prepare':prepare,'deployment':a,'cd47plan':plan,'traffic_runtime':runtime,'cd49bmanaged':extension}),patch.object(prepare,'native_probe',return_value=p),patch.object(extension,'verified_report',return_value=r):
            with self.assertRaises(meter.GateError):meter.preflight(T)
        runtime.live_bindings.assert_not_called()


class FlowTests(unittest.TestCase):
    def test_platform_detection(self):
        with patch.object(deploy.fresh.platform,'freedesktop_os_release',return_value={'ID':'debian','VERSION_ID':'13'}),patch.object(deploy.fresh.platform,'machine',return_value='x86_64'):
            self.assertTrue(deploy.platform_info()['candidate'])
    def test_old_wrapper_still_refuses_13_without_flag(self):
        with patch.object(fresh.os,'geteuid',return_value=0),patch.object(fresh.platform,'freedesktop_os_release',return_value={'ID':'debian','VERSION_ID':'13'}),patch.object(fresh.platform,'machine',return_value='x86_64'):
            with self.assertRaises(fresh.Gate):fresh.precheck(Path('/nonexistent'),POLICY)
    def test_new_flag_does_not_allow_12(self):
        with patch.object(fresh.os,'geteuid',return_value=0),patch.object(fresh.platform,'freedesktop_os_release',return_value={'ID':'debian','VERSION_ID':'12'}),patch.object(fresh.platform,'machine',return_value='x86_64'):
            with self.assertRaises(fresh.Gate):fresh.precheck(Path('/nonexistent'),POLICY,allow_debian13=True)
    def test_explicit_debian13_initial_precheck_and_firewall_gate(self):
        # Exercise the real check with a clean fixture and no actual root actions.
        audit=Mock()
        audit.PORTS={'REALITY':(443,'tcp','xray')}
        audit.CORE=a.CORE;audit.TRAFFIC_UNITS=a.TRAFFIC_UNITS
        raw={'complete':True,'pending_upgrade':False,'classification':'incomplete-or-conflicting-state',
             'findings':['nft_missing'],'traffic':{'presence':'unknown'},
             'units':{n:{'load':'not-found'} for n in a.CORE+a.TRAFFIC_UNITS},
             'tools':{},'paths':{'/etc/nginx/nginx.conf':'absent','/etc/ssl/vpn':'absent'},
             'occupied_review_ports':[]}
        audit.audit.return_value=raw
        prep=Mock()
        dep={'iptables_backend':{'iptables':'nf_tables','ip6tables':'nf_tables'},
             'firewall_units':{'nftables.service':{'load':'not-found'}},'nft_executable':False,
             'nftables_config_kind':'absent','apt_simulation':{'status':'parsed-review-required','nftables_in_plan':True,
             'no_upgrade_or_removal':True,'new_packages':list(meter.EXPECTED_PKGS)}}
        prep.package_simulation.return_value=dep
        cfg=Mock();cfg.lstat.return_value=Mock(st_mode=0o100600,st_uid=0,st_nlink=1)
        values={'ADDRESS_MODE':'domain','REALITY_TARGET':'127.0.0.1:9443','FALLBACK_PORT':'9443','REALITY_PORT':'443'}
        modules={'cd48audit':audit,'cd48billing':deploy.billing,'cd47prepare':prep}
        with patch.object(fresh.os,'geteuid',return_value=0),patch.object(fresh.platform,'freedesktop_os_release',return_value={'ID':'debian','VERSION_ID':'13'}),patch.object(fresh.platform,'machine',return_value='x86_64'),patch.object(fresh.os.path,'lexists',return_value=False),patch.object(fresh.subprocess,'run',return_value=Mock(returncode=0)),patch.dict(sys.modules,{'config_reader':Mock(parse_env=Mock(return_value=values))}),patch.object(fresh,'load_module',side_effect=lambda name,path:modules[name]):
            fresh.precheck(cfg,POLICY,allow_debian13=True)
            dep['firewall_units']['nftables.service']['load']='loaded'
            with self.assertRaises(fresh.Gate):fresh.precheck(cfg,POLICY,allow_debian13=True)
    def test_coordinator_new_flag_passed_to_both_payloads(self):
        module=Mock(payload=Mock(return_value=b'payload'))
        with patch.object(fresh,'precheck') as check,patch.object(fresh.subprocess,'run',return_value=Mock(returncode=0)) as core,patch.object(fresh,'load_module',return_value=module),patch.object(fresh,'payload_run',return_value=True),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(fresh.run(Path('/fixture'),POLICY,allow_debian13=True),0)
        check.assert_called_once_with(Path('/fixture'),POLICY,allow_debian13=True)
        self.assertEqual(core.call_args.kwargs['env']['VPN_CD49B_FRESH'],'1')
        self.assertEqual(module.payload.call_count,2)
        for call in module.payload.call_args_list:
            self.assertEqual(call.args[0],T)
    def test_coordinator_failure_stops_before_meter(self):
        with patch.object(fresh,'precheck'),patch.object(fresh.subprocess,'run',return_value=Mock(returncode=1)),patch.object(fresh,'payload_run') as run,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(fresh.run(Path('/fixture'),POLICY,allow_debian13=True),1)
        run.assert_not_called()
    def test_payload_compatibility(self):
        old=dict(T);old.pop('cd49b_fresh')
        old_payload=meter.payload(old);new_payload=meter.payload(T)
        compile(old_payload,'<old>','exec');compile(new_payload,'<new>','exec')
        self.assertNotIn(b"m=types.ModuleType('cd49bmanaged')",old_payload)
        self.assertIn(b"m=types.ModuleType('cd49bmanaged')",new_payload)
        # Native runtime and publisher bytes still match the accepted controller.
        control=load('control49b','tools/lifecycle/traffic_control.py')
        for n,source in publisher.BASE.items():
            self.assertEqual(hashlib.sha256((ROOT/source).read_bytes()).hexdigest(),control.HASHES[n])
        for n,source in publisher.NEW.items():
            self.assertEqual(hashlib.sha256((ROOT/source).read_bytes()).hexdigest(),control.HASHES[n])
        compile(publisher.payload(T),'<publisher>','exec')
    def test_fleet_policy_rejects_internal_override(self):
        for flag in ('cd48_fresh','cd49b_fresh'):
            row={'alias':'example','ssh_mode':'root','billing':POLICY,flag:True}
            with self.assertRaises(ValueError):
                prepare.load_policy(json.dumps({'schema':prepare.POLICY_SCHEMA,'targets':[row]}).encode())
    def test_frontend_dispatches_explicit_platform_option(self):
        info=dict(deploy_fixture.PLATFORM,version='13')
        with patch.object(deploy,'require_target'),patch.object(deploy,'platform_info',return_value=info),patch.object(deploy,'extra_preflight'),patch.object(deploy.fresh,'precheck') as check,patch.object(deploy.fresh,'run',return_value=0) as core,patch.object(deploy,'install_lock',side_effect=contextlib.nullcontext),patch.object(deploy,'verify_final',return_value={'meter_active':True}),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(deploy.run(deploy.checked_config(deploy_fixture.EXAMPLE),POLICY,'install'),0)
        self.assertEqual(core.call_args.kwargs,{'allow_debian13':True})
        self.assertTrue(all(c.kwargs=={'allow_debian13':True} for c in check.call_args_list))


if __name__=='__main__':unittest.main(verbosity=2)
