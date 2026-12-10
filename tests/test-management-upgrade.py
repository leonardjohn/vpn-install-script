#!/usr/bin/env python3
import ast
import base64
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
UPGRADE = runpy.run_path(str(ROOT / 'scripts/bbr-upgrade.py'))
Upgrade = UPGRADE['Upgrade']
MODES = UPGRADE['MODES']
PAYLOAD = {name: (ROOT / 'scripts' / name).read_bytes() for name in MODES}


class ManagementUpgradeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.upgrade = Upgrade(self.root, PAYLOAD)
        self.upgrade.scripts.mkdir(parents=True)
        self.link = self.root / 'usr/local/bin/vpnctl'
        self.link.parent.mkdir(parents=True)
        self.link.symlink_to('/etc/vpn-deploy/scripts/vpnctl')
        self.metadata = self.upgrade.state / 'state.json'
        self.file(self.metadata, b'{"version":"0.1.0-pre9","address_mode":"domain"}\n')
        fixtures = ROOT / 'tests/fixtures/pre92'
        for name in ('vpnctl', 'vpnctl-info.py', 'config_reader.py'):
            self.file(self.upgrade.scripts / name, (fixtures / name).read_bytes(),
                      MODES.get(name, 0o600))
        self.original = self.upgrade.components()
        self.protected = [self.metadata, *(self.root / path for path in (
            'etc/vpn-deploy/server.env', 'etc/vpn-deploy/secrets/credentials.json',
            'etc/vpn-deploy/subscriptions/mihomo.yaml', 'etc/vpn-deploy/engine/xray/config.json',
            'etc/vpn-deploy/engine/sing-box/config.json', 'etc/ssl/vpn/shared/fullchain.pem',
            'etc/ssh/sshd_config', 'etc/nftables.conf', 'etc/sysctl.d/unrelated.conf',
        ))]
        for path in self.protected[1:]:
            path.parent.mkdir(parents=True, exist_ok=True)
            self.file(path, b'fixture only\n')

    @staticmethod
    def file(path, data, mode=0o600):
        path.write_bytes(data)
        path.chmod(mode)

    def test_upgrade_and_protected_component_preservation(self):
        before = [(p.read_bytes(), p.stat().st_ino, p.stat().st_mode) for p in self.protected]
        self.upgrade.execute()
        self.assertEqual(self.upgrade.components(), PAYLOAD)
        self.assertEqual(self.link.readlink(), Path('/etc/vpn-deploy/scripts/vpnctl'))
        self.assertEqual(before, [(p.read_bytes(), p.stat().st_ino, p.stat().st_mode)
                                 for p in self.protected])
        self.assertFalse(self.upgrade.pending.exists())
        self.assertEqual(stat.S_IMODE(self.upgrade.backup.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.upgrade.previous.stat().st_mode), 0o600)
        backup = json.loads(self.upgrade.previous.read_bytes())
        self.assertEqual({name: base64.b64decode(data) if data is not None else None
                          for name, data in backup['original'].items()}, self.original)

    def test_upgraded_cli_uses_installed_helpers(self):
        self.upgrade.execute()
        cli = self.upgrade.scripts / 'vpnctl'
        fixture_cli = self.root / 'fixture-vpnctl'
        bin_dir = self.root / 'bin'
        bin_dir.mkdir()
        for name in ('systemctl', 'xray', 'sing-box', 'ss', 'nginx'):
            self.file(bin_dir / name, b'#!/bin/sh\nexit 0\n', 0o700)
        fixture_cli.write_text(cli.read_text()
                               .replace('STATE=/etc/vpn-deploy', f'STATE="{self.upgrade.state}"')
                               .replace('[[ $(id -u) == 0 ]]', 'true')
                               .replace('/usr/local/bin/xray', str(bin_dir / 'xray'))
                               .replace('/usr/local/bin/sing-box', str(bin_dir / 'sing-box')))
        # Supply an isolated root and fake kernel commands while keeping the actual
        # installed BBR command parser, persistence and recovery logic in use.
        for folder in ('etc/sysctl.d', 'etc/modules-load.d'):
            (self.root / folder).mkdir(exist_ok=True)
        kernel = self.root / 'kernel'
        kernel.write_text('reno')
        manager = self.upgrade.scripts / 'bbr.py'
        manager.write_text(manager.read_text()
            .replace("if sys.platform != 'linux' or os.geteuid() != 0:", 'if False:')
            .replace('    manager = Manager()', f"""
    def fixture_kernel(*args):
        path = Path({str(kernel)!r})
        if args[-1] == AVAILABLE:
            return 'bbr reno cubic'
        if args[-1] == KEY:
            return path.read_text()
        if args[:2] == ('sysctl', '-w'):
            path.write_text(args[-1].split('=', 1)[1])
            return ''
        raise AssertionError(args)
    manager = Manager(Path({str(self.root)!r}), fixture_kernel)
"""))
        env = {**os.environ, 'PATH': str(bin_dir) + os.pathsep + os.environ['PATH']}
        for args, expected in (
            (['bbr', 'enable'], 'bbr (persistent)'),
            (['status'], 'TCP congestion control: bbr'),
            (['health'], 'TCP congestion control: bbr'),
            (['bbr', 'status'], 'Toolkit persistent policy: bbr'),
            (['bbr', 'disable'], 'cubic (persistent)'),
            (['bbr', 'restore'], 'reno (restored)'),
            (['version'], 'Original deployment version (recorded): 0.1.0-pre9'),
        ):
            result = subprocess.run(['bash', fixture_cli, *args], env=env,
                                    timeout=10, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn(expected, result.stdout)
            if args[0] in ('status', 'health', 'version'):
                self.assertIn('Management version: 0.1.0-pre9.3', result.stdout)
        self.assertEqual(kernel.read_text(), 'reno')
        self.assertEqual(self.metadata.read_bytes(),
                         b'{"version":"0.1.0-pre9","address_mode":"domain"}\n')

    def test_explicit_pre92_and_repeat_are_supported(self):
        self.file(self.metadata, b'{"version":"0.1.0-pre9.2"}')
        self.upgrade.execute()
        paths = [self.upgrade.previous, *(self.upgrade.scripts / name for name in MODES)]
        before = [p.stat().st_ino for p in paths]
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.upgrade.execute()
        self.assertIn('already at 0.1.0-pre9.3', output.getvalue())
        self.assertEqual(before, [p.stat().st_ino for p in paths])

    def test_unsupported_versions_precede_writes(self):
        for version in ('0.1.0-pre8', '0.1.0-pre9.1', '0.1.0-pre9.4'):
            with self.subTest(version=version):
                self.file(self.metadata, json.dumps({'version': version}).encode())
                with self.assertRaisesRegex(ValueError, 'unsupported'):
                    self.upgrade.execute()
                self.assertFalse(self.upgrade.backup.exists())

    def test_unsafe_paths_and_edited_components(self):
        self.link.unlink()
        self.link.symlink_to('/tmp/foreign')
        with self.assertRaisesRegex(ValueError, 'link'):
            self.upgrade.execute()
        self.link.unlink()
        self.link.symlink_to('/etc/vpn-deploy/scripts/vpnctl')
        self.upgrade.backup.symlink_to(self.root / 'foreign')
        with self.assertRaisesRegex(ValueError, 'unsafe directory'):
            self.upgrade.execute()
        self.upgrade.backup.unlink()
        path = self.upgrade.scripts / 'vpnctl'
        path.unlink()
        path.symlink_to(self.metadata)
        with self.assertRaises(OSError):
            self.upgrade.execute()
        self.assertTrue(path.is_symlink())
        path.unlink()
        os.link(self.metadata, path)
        with self.assertRaisesRegex(ValueError, 'unsafe file'):
            self.upgrade.execute()
        path.unlink()
        self.file(path, b'edited by administrator', MODES['vpnctl'])
        with self.assertRaisesRegex(ValueError, 'conflict'):
            self.upgrade.execute()
        self.assertEqual(path.read_bytes(), b'edited by administrator')

    def replacement_failure(self, path, data, mode, **kwargs):
        if path.name == 'vpnctl-info.py' and data == PAYLOAD[path.name]:
            raise OSError('simulated write failure')
        return UPGRADE['replace_file'](path, data, mode, **kwargs)

    def test_partial_write_is_rolled_back(self):
        with patch.dict(Upgrade.apply_locked.__globals__, replace_file=self.replacement_failure):
            with self.assertRaisesRegex(OSError, 'simulated'):
                self.upgrade.execute()
        self.assertEqual(self.upgrade.components(), self.original)
        self.assertFalse(self.upgrade.pending.exists())

        rename = os.replace
        def fail_commit(old, new):
            if new == self.upgrade.previous:
                raise OSError('simulated journal commit failure')
            return rename(old, new)
        with patch('os.replace', side_effect=fail_commit):
            with self.assertRaisesRegex(OSError, 'journal commit'):
                self.upgrade.execute()
        self.assertEqual(self.upgrade.components(), self.original)
        self.assertFalse(self.upgrade.pending.exists())
        self.assertFalse(self.upgrade.previous.exists())

    def interruption(self):
        # The child exits after publishing the first component, without unwinding.
        code = """
from pathlib import Path
import os, runpy, sys
source, root = map(Path, sys.argv[1:])
module = runpy.run_path(str(source / 'scripts/bbr-upgrade.py'))
Upgrade = module['Upgrade']
replace = module['replace_file']
def crash(path, *args, **kwargs):
    replace(path, *args, **kwargs)
    if path.name == 'bbr.py':
        os._exit(79)
Upgrade.apply_locked.__globals__['replace_file'] = crash
Upgrade(root, {name: (source / 'scripts' / name).read_bytes()
               for name in module['MODES']}).execute()
"""
        result = subprocess.run(['python3', '-c', code, ROOT, self.root], timeout=10)
        self.assertEqual(result.returncode, 79)
        self.assertTrue(self.upgrade.pending.exists())
        self.assertEqual(self.upgrade.components()['bbr.py'], PAYLOAD['bbr.py'])

    def test_interrupted_upgrade_recovers_and_retries(self):
        self.interruption()
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.upgrade.execute()
        self.assertIn('Restored the original', output.getvalue())
        self.assertFalse(self.upgrade.pending.exists())
        self.assertEqual(self.upgrade.components(), PAYLOAD)

    def test_interrupted_upgrade_refuses_external_edits(self):
        self.interruption()
        path = self.upgrade.scripts / 'vpnctl'
        self.file(path, b'new external content', MODES['vpnctl'])
        with self.assertRaisesRegex(ValueError, 'conflict during recovery'):
            self.upgrade.execute()
        self.assertTrue(self.upgrade.pending.exists())
        self.assertEqual(path.read_bytes(), b'new external content')

    def test_standalone_contains_exact_upgrade_and_payload(self):
        script = (ROOT / 'vpn-bbr-update.sh').read_text()
        python = script.split("<<'UPGRADE_PYTHON'\n", 1)[1].split('\nUPGRADE_PYTHON\n', 1)[0]
        source, encoded = python.rsplit('\nupgrade_main(', 1)
        self.assertEqual(source, (ROOT / 'scripts/bbr-upgrade.py').read_text())
        payload = ast.literal_eval(encoded.removesuffix(')'))
        self.assertEqual({name: base64.b64decode(data) for name, data in payload.items()}, PAYLOAD)
        result = subprocess.run(['bash', ROOT / 'vpn-bbr-update.sh', 'upgrade', '--help'],
                                timeout=10, check=True, capture_output=True)
        self.assertIn(b'vpn-bbr-update.sh upgrade', result.stdout)


if __name__ == '__main__':
    unittest.main(verbosity=2)
