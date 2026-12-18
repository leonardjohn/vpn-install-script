#!/usr/bin/env python3
import contextlib, importlib.util, io, json, os, shutil, stat, tempfile, unittest
from unittest.mock import patch
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
SPEC=importlib.util.spec_from_file_location('pre10_upgrade',ROOT/'scripts/pre10-upgrade.py')
mod=importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(mod)

class UpgradeFixture(unittest.TestCase):
    def setUp(self):
        self.tmp=Path(tempfile.mkdtemp(prefix='pre10-upgrade-test-'))
        self.root=self.tmp/'root'; self.source=self.tmp/'source'
        real_lstat=Path.lstat; real_fstat=os.fstat
        def fixture_stat(st):
            fields=list(st); fields[4]=0
            return os.stat_result(fields)
        def fixture_lstat(path,*args,**kwargs): return fixture_stat(real_lstat(path,*args,**kwargs))
        def fixture_fstat(fd): return fixture_stat(real_fstat(fd))
        self._patches=[patch.object(Path,'lstat',fixture_lstat),patch.object(mod.os,'fstat',fixture_fstat),
                       patch.object(mod,'fsync_dir',lambda _path: None)]
        for item in self._patches: item.start(); self.addCleanup(item.stop)
        for rel,mode in [('etc',0o755),('etc/vpn-deploy',0o711),('etc/vpn-deploy/scripts',0o700),
                         ('etc/vpn-deploy/secrets',0o700),('etc/vpn-deploy/engine',0o711),
                         ('etc/vpn-deploy/engine/xray',0o750),('etc/vpn-deploy/engine/sing-box',0o750),
                         ('etc/ssl',0o755),('etc/ssl/vpn',0o750),('etc/ssl/vpn/shared',0o750),
                         ('usr',0o755),('usr/local',0o755),('usr/local/bin',0o755)]:
            p=self.root/rel; p.mkdir(parents=True,exist_ok=True); p.chmod(mode)
        self.state=self.root/'etc/vpn-deploy'; self.scripts=self.state/'scripts'
        self.write(self.state/'state.json',json.dumps({'version':mod.BASELINE}).encode(),0o600)
        self.write(self.state/'server.env',b'ADDRESS_MODE=domain\n',0o600)
        self.write(self.state/'secrets/credentials.json',b'{"fixture":"secret"}\n',0o600)
        self.write(self.state/'engine/xray/config.json',b'{"inbounds":[]}\n',0o640)
        self.write(self.state/'engine/sing-box/config.json',b'{"inbounds":[]}\n',0o640)
        self.write(self.scripts/'config_reader.py',b'# retained parser\n',0o600)
        shutil.copyfile(ROOT/'tests/fixtures/pre10-upgrade/vpnctl-info.py.baseline',self.scripts/'vpnctl-info.py'); (self.scripts/'vpnctl-info.py').chmod(0o600)
        self.write(self.scripts/'certificates.py',b'# old certificate helper\n',0o600)
        shared=self.root/'etc/ssl/vpn/shared'; (shared/'current').mkdir(mode=0o750)
        (shared/'fullchain.pem').symlink_to('current/fullchain.pem')
        (shared/'private.key').symlink_to('current/private.key')
        (self.source/'scripts').mkdir(parents=True)
        for name,mode in mod.FILES.items():
            src=ROOT/'scripts'/name
            shutil.copyfile(src,self.source/'scripts'/name); (self.source/'scripts'/name).chmod(mode)

    def tearDown(self): shutil.rmtree(self.tmp,ignore_errors=True)
    def write(self,path,data,mode):
        path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(data); path.chmod(mode)
    def tx(self): return mod.Transaction(self.root,self.source)


    def _install_previous_cd2_state(self, wrapper_hash, version=None, vpn_dns_hash="96e7a891f3c08112800c20b1625a9cc39980da7f85de0791c3f12746cb2cd3c7"):
        hashes = {
            'certificates.py': '5e634db0c66f0bfb2745da7dcc2c9e397f6f819e2d2dc29fdab0a40942917015',
            'vpn_dns.py': vpn_dns_hash,
            'vpn-dns': wrapper_hash,
            'vpnctl-info.py': '8f033092c72a44eb3c4d2eb3e5cec3e8b70747bc08f6f1a297b5959220506de6',
        }
        for name in mod.FILES:
            data = (ROOT/'scripts'/name).read_bytes()
            if name == 'vpn-dns' and wrapper_hash == '68a1c6faa26f64bb0ef4e5c83999ac7f454da47f9b5057492cb5e87738cc411e':
                data = (b'#!/usr/bin/env bash\nset -Eeuo pipefail\nHERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"\nexec python3 "$HERE/vpn_dns.py" "$@"\n')
            self.write(self.scripts/name, data, mod.FILES[name])
        component = {'version':version or mod.PREVIOUS_RELEASE,'deployment_version':mod.BASELINE,'components':hashes}
        self.write(self.state/'component-state.json',(json.dumps(component,sort_keys=True,indent=2)+'\n').encode(),0o600)

    def test_cd22_previous_component_hash_set_is_preserved(self):
        expected = {
            'certificates.py': '5e634db0c66f0bfb2745da7dcc2c9e397f6f819e2d2dc29fdab0a40942917015',
            'vpn_dns.py': '2d0cf11e4f75135ecd8ef32c688d138d1a5f7fd763ec9d785ca885f9568fd071',
            'vpn-dns': 'aec806111aea9ffd69af21a1e08618e50806edd24c1c773f25f3ea8cfc904780',
            'vpnctl-info.py': '8f033092c72a44eb3c4d2eb3e5cec3e8b70747bc08f6f1a297b5959220506de6',
        }
        self.assertEqual(mod.PREVIOUS_COMPONENT_HASH_SETS_BY_RELEASE[mod.PREVIOUS_RELEASE_22], (expected,))

    def test_upgrade_accepts_previous_cd2_metadata_with_original_wrapper(self):
        self._install_previous_cd2_state('68a1c6faa26f64bb0ef4e5c83999ac7f454da47f9b5057492cb5e87738cc411e')
        self.assertEqual(self.tx().run(),0)
        component=json.loads((self.state/'component-state.json').read_text())
        self.assertEqual(component['version'],mod.RELEASE)
        self.assertEqual(component['components']['vpn-dns'],mod.EXPECTED_PAYLOAD_HASHES['vpn-dns'])

    def test_upgrade_accepts_previous_cd2_metadata_with_production_hotfix_wrapper(self):
        self._install_previous_cd2_state('aec806111aea9ffd69af21a1e08618e50806edd24c1c773f25f3ea8cfc904780')
        self.assertEqual(self.tx().run(),0)
        component=json.loads((self.state/'component-state.json').read_text())
        self.assertEqual(component['version'],mod.RELEASE)
        self.assertEqual(component['components']['vpn-dns'],mod.EXPECTED_PAYLOAD_HASHES['vpn-dns'])

    def test_upgrade_accepts_previous_cd21_metadata_without_losing_deployment_baseline(self):
        self._install_previous_cd2_state(
            'aec806111aea9ffd69af21a1e08618e50806edd24c1c773f25f3ea8cfc904780',
            version=mod.PREVIOUS_RELEASE_21,
            vpn_dns_hash='d4ee752ce81052c4222f5cff927c16fb594190343b167cd0c3d91961f55ee271',
        )
        self.assertEqual(self.tx().run(), 0)
        component=json.loads((self.state/'component-state.json').read_text())
        self.assertEqual(component['version'], mod.RELEASE)
        self.assertEqual(component['deployment_version'], mod.BASELINE)
        self.assertEqual(component['components'], mod.EXPECTED_PAYLOAD_HASHES)

    def test_upgrade_accepts_previous_cd21_manager_pinned_hash_set(self):
        self._install_previous_cd2_state(
            'aec806111aea9ffd69af21a1e08618e50806edd24c1c773f25f3ea8cfc904780',
            version=mod.PREVIOUS_RELEASE_21,
            vpn_dns_hash='96e7a891f3c08112800c20b1625a9cc39980da7f85de0791c3f12746cb2cd3c7',
        )
        self.assertEqual(self.tx().run(), 0)
        component=json.loads((self.state/'component-state.json').read_text())
        self.assertEqual(component['version'], mod.RELEASE)
        self.assertEqual(component['deployment_version'], mod.BASELINE)

    def install_cd3_predecessor(self, release, fixture):
        hashes={}
        for name,mode in mod.FILES.items():
            src=(ROOT/'tests/fixtures/pre10-upgrade'/fixture if name=='vpn_dns.py' else ROOT/'scripts'/name)
            data=src.read_bytes(); self.write(self.scripts/name,data,mode)
            hashes[name]=mod.sha(data)
        metadata={'version':release,'deployment_version':mod.BASELINE,'components':hashes}
        self.write(self.state/'component-state.json',json.dumps(metadata).encode(),0o600)
        return metadata

    def test_cd333_exact_payload_upgrade(self):
        release='0.1.0-pre10-phase-cd3.3.3'
        m=self.install_cd3_predecessor(release,'vpn_dns.py.cd333.baseline')
        self.assertEqual((m['components'],),mod.CD3_PREDECESSORS[release])
        self.assertEqual(self.tx().run(),0)
        self.assertEqual(json.loads((self.state/'component-state.json').read_text())['version'],mod.RELEASE)
        self.assertEqual(json.loads((self.state/'state.json').read_text())['version'],mod.BASELINE)

    def test_cd334_exact_payload_upgrade(self):
        release='0.1.0-pre10-phase-cd3.3.4'
        m=self.install_cd3_predecessor(release,'vpn_dns.py.cd334.baseline')
        self.assertEqual((m['components'],),mod.CD3_PREDECESSORS[release])
        self.assertEqual(self.tx().run(),0)
        self.assertEqual(json.loads((self.state/'component-state.json').read_text())['components'],mod.EXPECTED_PAYLOAD_HASHES)

    def test_cd335_exact_payload_upgrade(self):
        release='0.1.0-pre10-phase-cd3.3.5'
        m=self.install_cd3_predecessor(release,'vpn_dns.py.cd335.baseline')
        self.assertEqual((m['components'],),mod.CD3_PREDECESSORS[release])
        self.assertEqual(self.tx().run(),0)
        state=json.loads((self.state/'component-state.json').read_text())
        self.assertEqual(state['version'],mod.RELEASE)
        self.assertEqual(state['components'],mod.EXPECTED_PAYLOAD_HASHES)
        self.assertEqual(state['deployment_version'],mod.BASELINE)
        self.assertEqual(json.loads((self.state/'state.json').read_text())['version'],mod.BASELINE)

    def test_cd335_rejects_wrong_release_payload(self):
        self.install_cd3_predecessor('0.1.0-pre10-phase-cd3.3.5','vpn_dns.py.cd334.baseline')
        with self.assertRaisesRegex(mod.UpgradeError,'component metadata'): self.tx().run()
        self.assertFalse((self.state/'upgrade-transactions').exists())

    def test_cd336_exact_payload_upgrade(self):
        release='0.1.0-pre10-phase-cd3.3.6'
        m=self.install_cd3_predecessor(release,'vpn_dns.py.cd335.baseline')
        self.assertEqual((m['components'],),mod.CD3_PREDECESSORS[release])
        self.assertEqual(self.tx().run(),0)
        state=json.loads((self.state/'component-state.json').read_text())
        self.assertEqual(state['version'],mod.RELEASE)
        self.assertEqual(state['components'],mod.EXPECTED_PAYLOAD_HASHES)
        self.assertEqual(state['deployment_version'],mod.BASELINE)
        self.assertEqual(json.loads((self.state/'state.json').read_text())['version'],mod.BASELINE)

    def test_cd336_rejects_wrong_release_payload(self):
        self.install_cd3_predecessor('0.1.0-pre10-phase-cd3.3.6','vpn_dns.py.cd334.baseline')
        with self.assertRaisesRegex(mod.UpgradeError,'component metadata'): self.tx().run()
        self.assertFalse((self.state/'upgrade-transactions').exists())

    def test_cd337_exact_payload_upgrade(self):
        release='0.1.0-pre10-phase-cd3.3.7'
        m=self.install_cd3_predecessor(release,'vpn_dns.py.cd335.baseline')
        self.assertEqual((m['components'],),mod.CD3_PREDECESSORS[release])
        self.assertEqual(self.tx().run(),0)
        state=json.loads((self.state/'component-state.json').read_text())
        self.assertEqual(state['version'],mod.RELEASE)
        self.assertEqual(state['components'],mod.EXPECTED_PAYLOAD_HASHES)
        self.assertEqual(state['deployment_version'],mod.BASELINE)
        self.assertEqual(json.loads((self.state/'state.json').read_text())['version'],mod.BASELINE)

    def test_cd337_rejects_wrong_release_payload(self):
        self.install_cd3_predecessor('0.1.0-pre10-phase-cd3.3.7','vpn_dns.py.cd334.baseline')
        with self.assertRaisesRegex(mod.UpgradeError,'component metadata'): self.tx().run()
        self.assertFalse((self.state/'upgrade-transactions').exists())

    def test_cd334_rejects_wrong_release_payload(self):
        self.install_cd3_predecessor('0.1.0-pre10-phase-cd3.3.4','vpn_dns.py.cd333.baseline')
        with self.assertRaisesRegex(mod.UpgradeError,'component metadata'): self.tx().run()
        self.assertFalse((self.state/'upgrade-transactions').exists())

    def test_cd334_rejects_edited_installed_bytes(self):
        self.install_cd3_predecessor('0.1.0-pre10-phase-cd3.3.4','vpn_dns.py.cd334.baseline')
        path=self.scripts/'vpn_dns.py'
        self.write(path,path.read_bytes()+b'\n# changed',0o600)
        before=path.read_bytes()
        with self.assertRaisesRegex(mod.UpgradeError,'bytes do not match'): self.tx().run()
        self.assertEqual(path.read_bytes(),before)
        self.assertFalse((self.state/'upgrade-transactions').exists())

    def test_older_pending_upgrade_is_not_ignored(self):
        self.install_cd3_predecessor('0.1.0-pre10-phase-cd3.3.4','vpn_dns.py.cd334.baseline')
        txdir=self.state/'upgrade-transactions'; txdir.mkdir(mode=0o700)
        pending=txdir/'0.1.0-pre10-phase-cd3.3.4.pending.json'
        self.write(pending,b'{}',0o600)
        with self.assertRaisesRegex(mod.UpgradeError,'another release'): self.tx().run()
        self.assertEqual(pending.read_bytes(),b'{}')
        self.assertFalse((txdir/'lock').exists())

    def test_upgrade_adds_cli_and_component_metadata_without_touching_runtime_state(self):
        protected={rel:(self.state/rel).read_bytes() for rel in ['state.json','server.env','secrets/credentials.json','engine/xray/config.json','engine/sing-box/config.json']}
        cert=(self.root/'etc/ssl/vpn/shared/fullchain.pem').readlink()
        self.assertEqual(self.tx().run(),0)
        for name in mod.FILES: self.assertEqual((self.scripts/name).read_bytes(),(self.source/'scripts'/name).read_bytes())
        link=self.root/mod.LINK; self.assertTrue(link.is_symlink()); self.assertEqual(os.readlink(link),mod.LINK_TARGET)
        component=json.loads((self.state/'component-state.json').read_text())
        self.assertEqual(component['version'],mod.RELEASE); self.assertEqual(component['deployment_version'],mod.BASELINE)
        self.assertEqual(json.loads((self.state/'state.json').read_text())['version'],mod.BASELINE)
        for rel,data in protected.items(): self.assertEqual((self.state/rel).read_bytes(),data)
        self.assertEqual((self.root/'etc/ssl/vpn/shared/fullchain.pem').readlink(),cert)
        self.assertTrue((self.state/'upgrade-backups'/mod.RELEASE/'backup.json').exists())

    def test_repeated_upgrade_is_idempotent(self):
        self.tx().run(); before=(self.state/'component-state.json').stat().st_mtime_ns
        out=io.StringIO()
        with contextlib.redirect_stdout(out): self.tx().run()
        self.assertIn('already installed',out.getvalue())
        self.assertEqual((self.state/'component-state.json').stat().st_mtime_ns,before)

    def test_unsupported_deployment_version_refuses_without_mutation(self):
        self.write(self.state/'state.json',b'{"version":"0.1.0-pre8.2"}',0o600)
        with self.assertRaises(mod.UpgradeError): self.tx().preflight()
        self.assertFalse((self.root/mod.LINK).exists())
        self.assertFalse((self.state/'upgrade-transactions').exists())

    def test_unknown_component_metadata_is_a_conflict(self):
        self.write(self.state/'component-state.json',b'{"version":"0.1.0-pre9.3"}',0o600)
        with self.assertRaisesRegex(mod.UpgradeError,'component metadata'):
            self.tx().preflight()

    def test_symlinked_sensitive_config_is_rejected(self):
        p=self.state/'server.env'; p.unlink(); p.symlink_to('/tmp/untrusted')
        with self.assertRaises(mod.UpgradeError): self.tx().preflight()
        self.assertFalse((self.root/mod.LINK).exists())

    def test_repository_source_modes_are_accepted_and_installed_modes_are_normalized(self):
        source_modes = {'certificates.py': 0o644, 'vpn_dns.py': 0o644,
                        'vpn-dns': 0o700, 'vpnctl-info.py': 0o755}
        for name, mode in source_modes.items():
            (self.source/'scripts'/name).chmod(mode)
        self.tx().run()
        for name, installed_mode in mod.FILES.items():
            self.assertEqual(stat.S_IMODE((self.scripts/name).stat().st_mode), installed_mode)

    def test_group_writable_source_payload_is_rejected(self):
        (self.source/'scripts/vpn_dns.py').chmod(0o664)
        with self.assertRaisesRegex(mod.UpgradeError, 'unsafe or unsupported source mode'):
            self.tx().preflight()

    def test_modified_release_payload_is_rejected(self):
        path=self.source/'scripts/vpn_dns.py'
        path.write_bytes(path.read_bytes()+b'\n# modified after release\n'); path.chmod(0o600)
        with self.assertRaisesRegex(mod.UpgradeError,'payload hash mismatch'):
            self.tx().preflight()

    def test_unrelated_existing_cli_path_is_conflict(self):
        link=self.root/mod.LINK; link.write_text('not a link'); link.chmod(0o755)
        with self.assertRaises(mod.UpgradeError): self.tx().preflight()

    def test_partial_write_failure_rolls_back_all_modified_files(self):
        tx=self.tx(); original=mod.atomic_file; calls={'n':0}
        def fail_once(path,data,mode,**kw):
            calls['n']+=1
            if calls['n']==4: raise OSError('simulated partial write failure')
            return original(path,data,mode,**kw)
        mod.atomic_file=fail_once
        try:
            with self.assertRaises(OSError): tx.run()
        finally: mod.atomic_file=original
        self.assertEqual((self.scripts/'certificates.py').read_bytes(),b'# old certificate helper\n')
        self.assertFalse((self.scripts/'vpn_dns.py').exists())
        self.assertFalse((self.root/mod.LINK).exists())
        self.assertFalse(tx.pending.exists())

    def test_interrupted_transaction_recovery_restores_original_before_retry(self):
        tx=self.tx(); _,payload=tx.preflight(); journal=tx.snapshots(payload)
        desired={'version':mod.RELEASE,'deployment_version':mod.BASELINE,
                 'components':{n:mod.sha(v) for n,v in payload.items()}}
        desired_bytes=(json.dumps(desired,sort_keys=True,indent=2)+'\n').encode()
        journal['payload_hashes']['component-state.json']=mod.sha(desired_bytes)
        journal['desired_component_state']=__import__('base64').b64encode(desired_bytes).decode()
        tx.txdir.mkdir(mode=0o700); tx.ensure_backup(journal)
        mod.atomic_file(tx.pending,json.dumps(journal).encode(),0o600,exclusive=True)
        mod.atomic_file(self.scripts/'certificates.py',payload['certificates.py'],0o600)
        self.assertTrue(tx.recover(payload))
        self.assertEqual((self.scripts/'certificates.py').read_bytes(),b'# old certificate helper\n')
        self.assertFalse((self.scripts/'vpn_dns.py').exists())
        self.assertFalse(tx.pending.exists())
        self.assertEqual(tx.run(),0)
        self.assertEqual((self.scripts/'certificates.py').read_bytes(),payload['certificates.py'])

    def test_recovery_after_component_metadata_write_restores_all_originals(self):
        tx=self.tx(); _,payload=tx.preflight(); journal=tx.snapshots(payload)
        desired={'version':mod.RELEASE,'deployment_version':mod.BASELINE,
                 'components':{n:mod.sha(v) for n,v in payload.items()}}
        desired_bytes=(json.dumps(desired,sort_keys=True,indent=2)+'\n').encode()
        journal['payload_hashes']['component-state.json']=mod.sha(desired_bytes)
        journal['desired_component_state']=__import__('base64').b64encode(desired_bytes).decode()
        tx.txdir.mkdir(mode=0o700); tx.ensure_backup(journal)
        mod.atomic_file(tx.pending,json.dumps(journal).encode(),0o600,exclusive=True)
        for name,data in payload.items(): mod.atomic_file(tx.paths[name],data,mod.FILES[name])
        mod.atomic_file(tx.component_state,desired_bytes,0o600)
        self.assertTrue(tx.recover(payload))
        self.assertEqual((self.scripts/'certificates.py').read_bytes(),b'# old certificate helper\n')
        self.assertFalse((self.state/'component-state.json').exists())
        self.assertFalse((self.scripts/'vpn_dns.py').exists())
        self.assertFalse((self.root/mod.LINK).exists())

    def test_vpnctl_version_reports_management_and_original_deployment_versions(self):
        self.tx().run()
        result=__import__('subprocess').run([__import__('sys').executable,
            str(ROOT/'scripts/vpnctl-info.py'),'--state',str(self.state),'version'],
            text=True,capture_output=True,check=True)
        self.assertIn('Management version: '+mod.RELEASE,result.stdout)
        self.assertIn('Original deployment version (recorded): '+mod.BASELINE,result.stdout)

    def test_platform_eligibility_matches_each_release(self):
        mod.validate_platform('ID=debian\nVERSION_ID="12"\n','x86_64')
        mod.validate_platform('ID=debian\nVERSION_ID="12.12"\n','x86_64')
        mod.validate_platform('ID=ol\nVERSION_ID="9.6"\n','aarch64')
        for release,machine in [
            ('ID=debian\nVERSION_ID="13"\n','x86_64'),
            ('ID=debian\nVERSION_ID="12"\n','aarch64'),
            ('ID=ol\nVERSION_ID="9.6"\n','x86_64'),
            ('ID=ubuntu\nVERSION_ID="24.04"\n','x86_64')]:
            with self.assertRaises(mod.UpgradeError): mod.validate_platform(release,machine)

    def test_protected_component_files_and_runtime_services_are_not_part_of_payload(self):
        self.assertEqual(set(mod.FILES),{'certificates.py','vpn_dns.py','vpn-dns','vpnctl-info.py'})
        self.assertNotIn('vpnctl',mod.FILES); self.assertNotIn('bbr.py',mod.FILES)
        self.assertNotIn('config.json',mod.FILES); self.assertNotIn('credentials.json',mod.FILES)


    def test_upgrade_accepts_pre9_with_exact_pre93_management_helper(self):
        original_state = b'{"version":"0.1.0-pre9","address_mode":"domain","tcp_congestion_control":"auto"}\n'
        (self.state/'state.json').write_bytes(original_state)
        (self.state/'state.json').chmod(0o600)
        legacy = ROOT/'tests/fixtures/pre10-upgrade/vpnctl-info.py.pre9-legacy'
        shutil.copyfile(legacy, self.scripts/'vpnctl-info.py')
        (self.scripts/'vpnctl-info.py').chmod(0o600)
        self.assertEqual(mod.sha((self.scripts/'vpnctl-info.py').read_bytes()),
                         '13ee09141c7d86ee8b38995454ce1b5f6ca2b94646759aeab80b4300d32dc2a4')
        protected = {
            rel: (self.state/rel).read_bytes()
            for rel in ['state.json','server.env','secrets/credentials.json',
                        'engine/xray/config.json','engine/sing-box/config.json']
        }
        cert_links = {
            name: (self.root/'etc/ssl/vpn/shared'/name).readlink()
            for name in ('fullchain.pem','private.key')
        }
        self.assertEqual(self.tx().run(), 0)
        component = json.loads((self.state/'component-state.json').read_text())
        self.assertEqual(component['version'], mod.RELEASE)
        self.assertEqual(component['deployment_version'], '0.1.0-pre9')
        self.assertEqual((self.state/'state.json').read_bytes(), original_state)
        for rel, data in protected.items():
            self.assertEqual((self.state/rel).read_bytes(), data)
        for name, target in cert_links.items():
            self.assertEqual((self.root/'etc/ssl/vpn/shared'/name).readlink(), target)
        self.assertEqual((self.scripts/'vpnctl-info.py').read_bytes(),
                         (ROOT/'scripts/vpnctl-info.py').read_bytes())
        self.assertTrue((self.state/'upgrade-backups'/mod.RELEASE/'backup.json').exists())

    def test_pre9_with_pre93_fixture_helper_is_rejected_as_mismatched_pair(self):
        state = b'{"version":"0.1.0-pre9"}'
        (self.state/'state.json').write_bytes(state)
        (self.state/'state.json').chmod(0o600)
        shutil.copyfile(ROOT/'tests/fixtures/pre10-upgrade/vpnctl-info.py.baseline',
                        self.scripts/'vpnctl-info.py')
        (self.scripts/'vpnctl-info.py').chmod(0o600)
        with self.assertRaisesRegex(mod.UpgradeError, 'does not match the recorded deployment baseline'):
            self.tx().preflight()
        self.assertFalse((self.root/mod.LINK).exists())
        self.assertFalse((self.state/'component-state.json').exists())

    def test_pre93_with_pre9_legacy_fixture_helper_is_rejected_as_mismatched_pair(self):
        shutil.copyfile(ROOT/'tests/fixtures/pre10-upgrade/vpnctl-info.py.pre9-legacy',
                        self.scripts/'vpnctl-info.py')
        (self.scripts/'vpnctl-info.py').chmod(0o600)
        with self.assertRaisesRegex(mod.UpgradeError, 'does not match the recorded deployment baseline'):
            self.tx().preflight()
        self.assertFalse((self.root/mod.LINK).exists())
        self.assertFalse((self.state/'component-state.json').exists())

if __name__=='__main__': unittest.main(verbosity=2)
