#!/usr/bin/env python3
"""Isolated CD4.9A tests. Root commands and native transactions are mocked."""
import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('cd49deploy', ROOT/'tools/lifecycle/deploy_vpn.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
POLICY = {'quota_bytes': 1500000000000, 'reset_day': 20, 'timezone': 'Etc/GMT-8'}
EXAMPLE = (ROOT/'config/server-cd49a.env.example').read_bytes()
NOW = 1797841349
PLATFORM = {'id': 'debian', 'version': '12', 'architecture': 'x86_64', 'candidate': True}


class ConfigTests(unittest.TestCase):
    def test_provider_neutral_example(self):
        cfg = m.checked_config(EXAMPLE)
        self.assertEqual(cfg['BASE_DOMAIN'], 'example.com')
        self.assertEqual(cfg['REALITY_PORT'], '443')
        self.assertNotIn('racknerd', str(cfg).lower())

    def test_core_validates_example(self):
        r = subprocess.run([sys.executable, '-B', str(ROOT/'scripts/validate-server-config.py'),
                            str(ROOT/'config/server-cd49a.env.example')], capture_output=True)
        self.assertEqual(r.returncode, 0)

    def test_duplicate(self):
        with self.assertRaises(m.Gate):
            m.checked_config(EXAMPLE+b'REALITY_PORT=443\n')

    def test_unknown_field(self):
        with self.assertRaises(m.Gate):
            m.checked_config(EXAMPLE+b'CF_Token=secret\n')

    def test_missing_field(self):
        with self.assertRaises(m.Gate):
            m.checked_config(EXAMPLE.replace(b'REALITY_PORT=443\n', b''))

    def test_refuse_other_layouts(self):
        for before, after in ((b'ADDRESS_MODE=domain', b'ADDRESS_MODE=ipv4'),
                              (b'FALLBACK_PORT=9443', b'FALLBACK_PORT=9000'),
                              (b'SS_PORT=8388', b'SS_PORT=1234'),
                              (b'TLS_CERT_MODE=acme', b'TLS_CERT_MODE=private_ca')):
            with self.subTest(after=after), self.assertRaises(m.Gate):
                m.checked_config(EXAMPLE.replace(before, after))

    def test_wildcard_identity_scope(self):
        for host in (b'vpn-new.other.example.com', b'vpn-new.example.net'):
            with self.subTest(host=host), self.assertRaises(m.Gate):
                m.checked_config(EXAMPLE.replace(b'vpn-new.example.com', host))

    def test_distinct_subscription_hostname(self):
        with self.assertRaises(m.Gate):
            m.checked_config(EXAMPLE.replace(b'sub-new.example.com', b'vpn-new.example.com'))

    def test_no_shell_substitution(self):
        with self.assertRaises(m.Gate):
            m.checked_config(EXAMPLE.replace(b'ACME_EMAIL=', b'ACME_EMAIL=$(id)'))

    def test_token_path_must_be_absolute(self):
        with self.assertRaises(m.Gate):
            m.checked_config(EXAMPLE.replace(b'/root/.secrets/cloudflare/acme.env', b'token.env'))

    def test_decimal_quota_exact(self):
        self.assertEqual(m.decimal_quota('1500'), 1500000000000)
        self.assertEqual(m.decimal_quota('0.000000001'), 1)
        self.assertEqual(m.decimal_quota('1.125'), 1125000000)

    def test_quota_bad_format(self):
        for value in ('-1', '1e6', '0.0000000001', '1,500', 'abc'):
            with self.subTest(value=value), self.assertRaises(m.Gate):
                m.decimal_quota(value)

    def test_policy_rejects_zero_days_and_bad_timezone(self):
        for args in ((0,20,'UTC'), (1,29,'UTC'), (1,20,'not-a-zone')):
            with self.subTest(args=args), self.assertRaises(ValueError):
                m.billing.policy(*args)

    def test_wizard_ignores_legacy_environment(self):
        # All domain-specific values originate from operator prompts.
        answers = ['', 'my-example.net', 'future-1', '', '', '', '', '', '', '1500', '20', 'Etc/GMT-8']
        with patch.dict(os.environ, {'VPN_INSTALL_PRESET': 'racknerd'}), patch('builtins.input', side_effect=answers):
            cfg, policy = m.wizard()
        self.assertEqual(cfg['SERVER_ADDRESS'], 'vpn-future-1.my-example.net')
        self.assertEqual(cfg['SUBSCRIPTION_HOST'], 'sub-future-1.my-example.net')
        self.assertEqual(policy, POLICY)


class PrivateInputTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)/'private.env'
        self.path.write_bytes(EXAMPLE)
        self.path.chmod(0o600)
        # Test the actual fd-level checks using the ordinary fixture user.
        patcher = patch.object(m, 'trusted_parents')
        patcher.start()
        self.addCleanup(patcher.stop)
    def read(self):
        return m.read_private(self.path, owner=os.getuid())
    def test_private(self):
        self.assertEqual(self.read(), EXAMPLE)
    def test_public_permissions(self):
        self.path.chmod(0o644)
        with self.assertRaises(m.Gate): self.read()
    def test_symlink(self):
        dest=self.path.with_name('real.env'); self.path.rename(dest); self.path.symlink_to(dest)
        with self.assertRaises(OSError): self.read()
    def test_hard_link(self):
        os.link(self.path, self.path.with_name('link'))
        with self.assertRaises(m.Gate): self.read()
    def test_fifo(self):
        self.path.unlink(); os.mkfifo(self.path,0o600)
        with self.assertRaises(m.Gate): self.read()
    def test_oversize(self):
        self.path.write_bytes(b'x'*(m.MAX_FILE+1))
        with self.assertRaises(m.Gate): self.read()
    def test_wrong_owner(self):
        with self.assertRaises(m.Gate): m.read_private(self.path, owner=os.getuid()+1)


class GateTests(unittest.TestCase):
    def test_supported_platform(self):
        with patch.object(m.fresh.platform,'freedesktop_os_release',return_value={'ID':'debian','VERSION_ID':'12'}),patch.object(m.fresh.platform,'machine',return_value='x86_64'):
            self.assertTrue(m.platform_info()['candidate'])
    def test_unsupported_platforms(self):
        for system,version,arch in [('debian','14','x86_64'),('ol','9.8','x86_64'),('debian','12','aarch64')]:
            with patch.object(m.fresh.platform,'freedesktop_os_release',return_value={'ID':system,'VERSION_ID':version}),patch.object(m.fresh.platform,'machine',return_value=arch):
                self.assertFalse(m.platform_info()['candidate'])
    def test_wrong_platform_does_not_dispatch(self):
        with patch.object(m,'platform_info',return_value=dict(PLATFORM,candidate=False)),patch.object(m,'run') as run,contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(m.main(['--config','/root/server.env','--check']),1)
        run.assert_not_called()
    def test_platform_report_without_root(self):
        with patch.object(m,'platform_info',return_value=PLATFORM),patch.object(m,'require_target') as root,contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(m.main(['--platform-check']),0)
        root.assert_not_called()
    def test_unattended_requires_confirmation_and_policy(self):
        for args in (['--config','/root/server.env'],['--config','/root/server.env','--quota-bytes','1','--check'],
                     ['--confirm-install']):
            with patch.object(m,'require_target'),patch.object(m,'read_private') as read,patch.object(m,'run') as run,contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(m.main(args),1)
            read.assert_not_called(); run.assert_not_called()
    def test_unattended_dispatch(self):
        with patch.object(m,'require_target'),patch.object(m,'read_private',return_value=EXAMPLE),patch.object(m,'run',return_value=0) as run:
            self.assertEqual(m.main(['--config','/root/server.env','--quota-bytes','1500000000000','--reset-day','20','--timezone','Etc/GMT-8','--check']),0)
        self.assertEqual(run.call_args.args[1:],(POLICY,'check'))
    def test_existing_state_refuses_before_token_read(self):
        with patch.object(m.os.path,'lexists',return_value=True),patch.object(m,'validate_token') as token:
            with self.assertRaises(m.Gate): m.extra_preflight(m.checked_config(EXAMPLE))
        token.assert_not_called()
    def test_token_never_printed(self):
        with patch.object(m,'read_private',return_value=b'CF_Token=fixture_ABCDEFGHIJKLMNOPQRSTUVWXYZ\n'), contextlib.redirect_stdout(io.StringIO()) as out:
            m.validate_token(Path('/root/token.env'))
        self.assertEqual(out.getvalue(),'')
    def test_short_token_refused(self):
        with patch.object(m,'read_private',return_value=b'CF_Token=bad\n'):
            with self.assertRaises(m.Gate): m.validate_token(Path('/root/token.env'))


class FlowTests(unittest.TestCase):
    def setUp(self):
        self.values=m.checked_config(EXAMPLE)
        for obj,name,kwargs in [(m,'require_target',{}),(m,'platform_info',{'return_value':PLATFORM}),
                                (m,'extra_preflight',{}),(m.fresh,'precheck',{}),
                                (m.fresh,'run',{'return_value':0}),(m,'verify_final',{'return_value':{'meter_active':True}}),
                                (m,'install_lock',{'side_effect':contextlib.nullcontext})]:
            p=patch.object(obj,name,**kwargs);p.start();self.addCleanup(p.stop)
    def invoke(self,action='install',interactive=False):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            result=m.run(self.values,POLICY,action,interactive)
        return result,[json.loads(x) for x in out.getvalue().splitlines() if x.startswith('{')]
    def test_check_no_install(self):
        rc, reports=self.invoke('check')
        self.assertEqual(rc,0); self.assertFalse(reports[-1]['write_authorized'])
        m.fresh.run.assert_not_called();m.install_lock.assert_not_called();m.verify_final.assert_not_called()
    def test_cancel_no_mutation(self):
        with patch('builtins.input',return_value='no'): rc,reports=self.invoke(interactive=True)
        self.assertEqual(rc,1); self.assertTrue(reports[-1]['cancelled']);m.fresh.run.assert_not_called()
    def test_confirm_snapshot_and_recheck(self):
        def core(path,policy):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
            self.assertEqual(m.checked_config(path.read_bytes()),self.values)
            self.assertEqual(policy,POLICY)
            return 0
        m.fresh.run.side_effect=core
        with patch('builtins.input',return_value='INSTALL'): rc,reports=self.invoke(interactive=True)
        self.assertEqual(rc,0);self.assertTrue(reports[-1]['complete'])
        self.assertEqual(m.fresh.precheck.call_count,2)
        m.verify_final.assert_called_once_with(POLICY)
        self.assertFalse(m.fresh.run.call_args.args[0].exists())
    def test_initial_failed_check_never_installs(self):
        m.fresh.precheck.side_effect=m.Gate('fixture')
        with self.assertRaises(m.Gate): self.invoke()
        m.fresh.run.assert_not_called()
    def test_recheck_failure_never_installs(self):
        m.fresh.precheck.side_effect=[None,m.Gate('fixture')]
        with self.assertRaises(m.Gate): self.invoke()
        m.fresh.run.assert_not_called()
    def test_native_failure_no_postcheck(self):
        m.fresh.run.return_value=1
        rc,reports=self.invoke()
        self.assertEqual(rc,1);self.assertTrue(reports[-1]['inspect_before_retry'])
        m.verify_final.assert_not_called()
    def test_postcheck_failure_not_success_or_retry(self):
        m.verify_final.side_effect=m.Gate('fixture')
        rc,reports=self.invoke()
        self.assertEqual(rc,1);self.assertFalse(reports[-1]['complete'])
        self.assertTrue(reports[-1]['native_phases_reported_success'])
        m.fresh.run.assert_called_once()


class VerifyTests(unittest.TestCase):
    def setUp(self):
        d=m.billing.overview(POLICY,NOW)
        common={'schema':'cd4.8b-control-v1','backend':'cd4.7','complete':True,
                'sampler_timer_active':True,'publisher_timer_active':True,'provider_usage_imported':False}
        self.traffic=dict(common,action='status',traffic={'meter_active':True,'quota_bytes':POLICY['quota_bytes'],
            'quota_enforcement_authorized':False,'next_reset_utc':d['period_end_utc']})
        self.publication=dict(common,action='publication-status',publication={'quota_enforcement_authorized':False,
            'subscription_header_published':True,'publication_verified_loopback_tls':True,'wrong_token_protected':True,
            'profiles_verified':3,'next_reset_local':d['period_end_local'],'publication_current':False})
        self.responses=[Mock(returncode=0),Mock(returncode=0,stdout=json.dumps(self.traffic).encode()),
                        Mock(returncode=0,stdout=json.dumps(self.publication).encode())]
        for obj,name,kwargs in [(m,'read_private',{'return_value':json.dumps({'policy':POLICY}).encode()}),
                                (m.os.path,'islink',{'return_value':True}),
                                (m.os,'readlink',{'side_effect':lambda p:'/etc/vpn-deploy/scripts/'+Path(p).name}),
                                (m.time,'time',{'return_value':NOW}),
                                (m.subprocess,'run',{'side_effect':lambda *a,**k:self.responses.pop(0)})]:
            p=patch.object(obj,name,**kwargs);p.start();self.addCleanup(p.stop)
    def test_final_verifies_install_even_if_timer_header_lags(self):
        self.assertTrue(m.verify_final(POLICY)['loopback_tls_verified'])
        self.assertEqual(m.subprocess.run.call_count,3)
    def test_wrong_policy(self):
        m.read_private.return_value=json.dumps({'policy':dict(POLICY,reset_day=1)}).encode()
        with self.assertRaises(m.Gate): m.verify_final(POLICY)
        m.subprocess.run.assert_not_called()
    def test_health_failure(self):
        self.responses[0].returncode=1
        with self.assertRaises(m.Gate): m.verify_final(POLICY)
    def test_inactive_publisher(self):
        self.traffic['publisher_timer_active']=False
        self.responses[1].stdout=json.dumps(self.traffic).encode()
        with self.assertRaises(m.Gate): m.verify_final(POLICY)
    def test_wrong_token_failure(self):
        self.publication['publication']['wrong_token_protected']=False
        self.responses[2].stdout=json.dumps(self.publication).encode()
        with self.assertRaises(m.Gate): m.verify_final(POLICY)
    def test_wrong_period(self):
        self.traffic['traffic']['next_reset_utc']='wrong'
        self.responses[1].stdout=json.dumps(self.traffic).encode()
        with self.assertRaises(m.Gate): m.verify_final(POLICY)


if __name__=='__main__': unittest.main(verbosity=2)
