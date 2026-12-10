#!/usr/bin/env python3
import contextlib
import io
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import bbr


class Kernel:
    def __init__(self):
        self.current = 'reno'
        self.available = {'reno', 'cubic'}
        self.commands = []
        self.can_load = True
        self.fail_write = False

    def __call__(self, *command):
        self.commands.append(command)
        if command == ('sysctl', '-n', bbr.KEY):
            return self.current
        if command == ('sysctl', '-n', bbr.AVAILABLE):
            return ' '.join(sorted(self.available))
        if command[0] == 'modprobe':
            if not self.can_load:
                raise RuntimeError('module unavailable')
            if '-n' not in command:
                self.available.add(command[-1].removeprefix('tcp_'))
            return ''
        if command[:2] == ('sysctl', '-w') and command[2].startswith(bbr.KEY + '='):
            self.current = command[2].partition('=')[2]
            if self.fail_write:
                self.fail_write = False
                raise RuntimeError('simulated failure after runtime write')
            return ''
        raise AssertionError(f'unexpected command: {command}')


class BBRTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for directory in ('etc/vpn-deploy', 'etc/sysctl.d', 'etc/modules-load.d', 'usr/lib/sysctl.d'):
            (self.root / directory).mkdir(parents=True)
        self.kernel = Kernel()
        self.mgr = bbr.Manager(self.root, self.kernel)
        self.unrelated = self.root / 'etc/sysctl.d/20-unrelated.conf'
        self.unrelated.write_text('net.core.default_qdisc = fq_codel\n')

    def test_default_and_explicit_preserve_mode(self):
        self.mgr.execute('auto')
        self.assertFalse(self.kernel.commands)
        self.assertFalse(self.mgr.backup.exists())
        self.mgr.check('default')
        self.assertIn(('modprobe', '-n', 'tcp_bbr'), self.kernel.commands)
        self.assertNotIn('bbr', self.kernel.available)
        self.mgr.execute('default')
        self.assertEqual(self.kernel.current, 'bbr')
        self.assertEqual(self.unrelated.read_text(), 'net.core.default_qdisc = fq_codel\n')

    def test_enable_disable_and_restore(self):
        self.mgr.execute('enable')
        self.assertEqual(self.kernel.current, 'bbr')
        self.assertIn(b'tcp_bbr', self.mgr.module.read_bytes())
        self.assertIn(b' = bbr', self.mgr.sys.read_bytes())
        self.assertEqual(stat.S_IMODE(self.mgr.backup.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.mgr.record.stat().st_mode), 0o600)
        self.assertEqual(json.loads(self.mgr.record.read_bytes()), {'original': 'reno', 'mode': 'bbr'})
        self.mgr.execute('disable')
        self.assertEqual(self.kernel.current, 'cubic')
        self.assertFalse(self.mgr.module.exists())
        self.assertIn(b' = cubic', self.mgr.sys.read_bytes())
        self.mgr.execute('restore')
        self.assertEqual(self.kernel.current, 'reno')
        self.assertFalse(self.mgr.sys.exists())
        self.assertFalse(self.mgr.record.exists())
        self.mgr.execute('restore')

    def test_retains_preexisting_bbr_and_reports_drift(self):
        self.kernel.current = 'bbr'
        self.kernel.available.add('bbr')
        self.mgr.execute('disable')
        self.kernel.current = 'reno'
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(self.mgr.execute('status'), 1)
        self.assertIn('differs', output.getvalue())
        self.mgr.execute('restore')
        self.assertEqual(self.kernel.current, 'bbr')

    def test_repeated_actions_are_idempotent(self):
        for action in ('enable', 'disable'):
            self.mgr.execute(action)
            info = self.mgr.sys.stat()
            record = self.mgr.record.stat()
            self.kernel.commands.clear()
            self.mgr.execute(action)
            self.assertEqual(self.mgr.sys.stat().st_ino, info.st_ino)
            self.assertEqual(self.mgr.record.stat().st_ino, record.st_ino)
            self.assertFalse(any('-w' in cmd or cmd[0] == 'modprobe' for cmd in self.kernel.commands))

    def test_unsupported_warns_for_default_and_explicit_fails(self):
        self.kernel.can_load = False
        with contextlib.redirect_stderr(io.StringIO()) as output:
            self.mgr.check('default')
            self.mgr.execute('default')
        self.assertIn('preserving', output.getvalue())
        with self.assertRaises(bbr.Unsupported):
            self.mgr.execute('enable')
        self.assertEqual(self.kernel.current, 'reno')
        self.assertFalse(self.mgr.record.exists())
        self.assertFalse(self.mgr.module.exists())

    def test_conflicts_are_non_destructive(self):
        for path in (self.root / 'etc/sysctl.conf', self.root / 'usr/lib/sysctl.d/45-other.conf'):
            path.write_text('-net/ipv4/tcp_congestion_control=cubic\n')
            with self.assertRaises(bbr.Conflict):
                self.mgr.execute('enable')
            with contextlib.redirect_stderr(io.StringIO()) as output:
                self.assertEqual(self.mgr.execute('default'), 0)
            self.assertIn('preserving existing TCP settings', output.getvalue())
            self.assertEqual(self.kernel.current, 'reno')
            self.assertIn('cubic', path.read_text())
            path.unlink()
        self.mgr.sys.symlink_to(self.unrelated)
        with self.assertRaises(bbr.Conflict):
            self.mgr.execute('enable')
        self.assertTrue(self.mgr.sys.is_symlink())
        self.mgr.sys.unlink()
        self.mgr.execute('enable')
        self.mgr.sys.write_text('administrator edit\n')
        with self.assertRaises(bbr.Conflict):
            self.mgr.execute('restore')
        self.assertEqual(self.mgr.sys.read_text(), 'administrator edit\n')

    def test_unsafe_backup_is_refused(self):
        foreign = self.root / 'elsewhere'
        foreign.mkdir()
        self.mgr.backup.symlink_to(foreign)
        with self.assertRaises(bbr.Conflict):
            self.mgr.execute('enable')
        self.assertEqual(list(foreign.iterdir()), [])

    def test_rollback_on_runtime_failure(self):
        self.kernel.fail_write = True
        with self.assertRaisesRegex(RuntimeError, 'simulated'):
            self.mgr.execute('enable')
        self.assertEqual(self.kernel.current, 'reno')
        self.assertFalse(self.mgr.sys.exists())
        self.assertFalse(self.mgr.module.exists())
        self.assertFalse(self.mgr.record.exists())
        self.mgr.execute('enable')
        backup = self.mgr.record.read_bytes()
        self.kernel.fail_write = True
        with self.assertRaisesRegex(RuntimeError, 'simulated'):
            self.mgr.execute('disable')
        self.assertEqual(self.kernel.current, 'bbr')
        self.assertEqual(self.mgr.record.read_bytes(), backup)
        self.assertIn(b' = bbr', self.mgr.sys.read_bytes())
        self.assertTrue(self.mgr.module.exists())

    def test_default_keeps_running_after_a_clean_rollback(self):
        self.kernel.fail_write = True
        with contextlib.redirect_stderr(io.StringIO()) as output:
            self.assertEqual(self.mgr.execute('default'), 0)
        self.assertIn('preserving existing TCP settings', output.getvalue())
        self.assertEqual(self.kernel.current, 'reno')
        self.assertFalse(self.mgr.sys.exists())

    def test_rollback_on_persistence_failure(self):
        write = bbr.atomic_write
        def fail_sys(path, *args, **kwargs):
            if path == self.mgr.sys:
                raise OSError('simulated write failure')
            return write(path, *args, **kwargs)
        with patch('bbr.atomic_write', side_effect=fail_sys), self.assertRaises(bbr.RolledBack):
            self.mgr.execute('enable')
        self.assertEqual(self.kernel.current, 'reno')
        self.assertFalse(self.mgr.module.exists())
        self.assertFalse(self.mgr.record.exists())

    def test_standalone_embeds_identical_manager(self):
        path = ROOT / 'vpn-bbr-update.sh'
        self.assertEqual(path.read_text().split("<<'PYTHON'\n", 1)[1].removesuffix('PYTHON\n'),
                         (ROOT / 'scripts/bbr.py').read_text())
        result = subprocess.run(['bash', path, '--help'], capture_output=True, check=True)
        self.assertIn(b'enable,disable,status,restore', result.stdout)


if __name__ == '__main__':
    unittest.main(verbosity=2)
