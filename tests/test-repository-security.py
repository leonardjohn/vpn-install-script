#!/usr/bin/env python3
"""Offline SEC1 fixtures; mock Gitleaks to test wrapper behavior, not detection."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class RepositorySecurity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.parent = Path(self.tmp.name)
        self.repo = self.parent / 'repo'
        self.repo.mkdir()
        self.bin = self.parent / 'bin'
        self.bin.mkdir()
        self.temp = self.parent / 'temp'
        self.temp.mkdir()
        self.env = {**os.environ, 'PATH': str(self.bin) + os.pathsep + os.environ['PATH'],
                    'TMPDIR': str(self.temp), 'MOCK_RC': '0',
                    'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull}
        self.git('init', '-q')
        self.git('config', 'user.name', 'Fixture')
        self.git('config', 'user.email', 'fixture@example.test')
        self.git('config', 'core.hooksPath', 'unused-hook-dir')
        self.git('config', '--unset', 'core.hooksPath')
        (self.repo / 'file.txt').write_text('fixture\n')
        self.git('add', 'file.txt')
        self.git('commit', '-qm', 'fixture')
        folder = self.repo / 'tools/security'
        folder.mkdir(parents=True)
        for name in ('scan-secrets.sh', 'install-pre-commit.sh'):
            shutil.copy2(ROOT / 'tools/security' / name, folder / name)
        mock = self.bin / 'gitleaks'
        mock.write_text('''#!/usr/bin/env bash
set -eu
printf '%s\n' 'fixture output must not appear'
printf '%s\n' "$@" >"$MOCK_ARGS"
exit "$MOCK_RC"
''')
        mock.chmod(0o700)
        self.env['MOCK_ARGS'] = str(self.parent / 'args')

    def git(self, *args, cwd=None, check=True):
        return subprocess.run(['git', *args], cwd=cwd or self.repo, check=check,
                              text=True, capture_output=True, env=self.env)

    def run_script(self, name, *args, cwd=None, rc=0):
        return subprocess.run(['bash', self.repo / 'tools/security' / name, *args],
                              cwd=cwd or self.repo, text=True, capture_output=True,
                              env={**self.env, 'MOCK_RC': str(rc)}, timeout=15)

    def test_ignore_protects_secret_files_and_keeps_templates(self):
        shutil.copy2(ROOT / '.gitignore', self.repo / '.gitignore')
        ignored = ['server.env', '.env', '.env.production', 'server.env.local',
                   'config/site.env', 'config/private.json', 'credentials.json',
                   'nested/secrets/cloudflare.env', 'key.pem', 'ssh/id_ed25519',
                   'exports/profile.yaml', 'mihomo.yaml', 'shadowrocket.txt',
                   'v2rayng.txt', 'recovery/export.tar.gz', 'private/bundle.zip',
                   'private-acceptance.log', 'FLEET-POLICY.json']
        allowed = ['config/server.env.example', 'config/fleet-policy.example.json',
                   'locks/binaries.env', '.env.example', 'docs/security.md',
                   'tools/security/scan-secrets.sh']
        for name in ignored:
            with self.subTest(name=name):
                self.assertEqual(self.git('check-ignore', '-q', '--', name, check=False).returncode, 0)
        for name in allowed:
            with self.subTest(name=name):
                self.assertEqual(self.git('check-ignore', '-q', '--', name, check=False).returncode, 1)

    def test_history_success_and_redaction(self):
        result = self.run_script('scan-secrets.sh', '--history')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('PASS', result.stdout)
        self.assertNotIn('fixture output', result.stdout + result.stderr)
        args = (self.parent / 'args').read_text()
        for expected in ('--all --full-history -m', '--redact=100', '--exit-code=10',
                         '--ignore-gitleaks-allow', '--config=', '--gitleaks-ignore-path='):
            self.assertIn(expected, args)
        self.assertEqual(list(self.temp.iterdir()), [])

    def test_staged_findings_and_error_are_fail_closed(self):
        for rc, expected in ((10, 10), (1, 2), (126, 2)):
            with self.subTest(rc=rc):
                result = self.run_script('scan-secrets.sh', '--staged', rc=rc)
                self.assertEqual(result.returncode, expected)
                self.assertNotIn('fixture output', result.stdout + result.stderr)
                args = (self.parent / 'args').read_text().splitlines()
                self.assertIn('--staged', args)
                self.assertIn('--pre-commit', args)
                self.assertEqual(list(self.temp.iterdir()), [])

    def test_shallow_history_refused(self):
        clone = self.parent / 'shallow'
        self.git('clone', '--depth=1', self.repo.as_uri(), str(clone))
        result = self.run_script('scan-secrets.sh', '--history', cwd=clone)
        self.assertEqual(result.returncode, 2)
        self.assertIn('shallow', result.stderr)
        self.assertFalse((self.parent / 'args').exists())

    def test_temporary_directory_inside_checkout_refused(self):
        self.env['TMPDIR'] = str(self.repo)
        result = self.run_script('scan-secrets.sh', '--history')
        self.assertEqual(result.returncode, 2)
        self.assertIn('outside the checkout', result.stderr)
        self.assertEqual(list(self.repo.glob('vpn-secret-scan.*')), [])

    def test_invalid_arguments_refused(self):
        for args in ((), ('--other',), ('--history', 'extra')):
            self.assertEqual(self.run_script('scan-secrets.sh', *args).returncode, 2)

    def test_hook_installs_and_refuses_existing(self):
        # Model BSD/macOS chmod's rejection of -- after the mode, even on Linux.
        chmod = self.bin / 'chmod'
        chmod.write_text('''#!/usr/bin/env bash
set -eu
if [[ "$#" != 2 || "$1" != 700 || "$2" == -- ]]; then
    echo 'fixture: nonportable chmod invocation' >&2
    exit 1
fi
exec /bin/chmod "$@"
''')
        chmod.chmod(0o700)
        result = self.run_script('install-pre-commit.sh')
        self.assertEqual(result.returncode, 0, result.stderr)
        hook = self.repo / '.git/hooks/pre-commit'
        before = hook.read_bytes()
        self.assertTrue(os.access(hook, os.X_OK))
        self.assertEqual(hook.stat().st_mode & 0o777, 0o700)
        self.assertIn(b'--staged', before)
        result = self.run_script('install-pre-commit.sh')
        self.assertEqual(result.returncode, 2)
        self.assertEqual(before, hook.read_bytes())
        # Actual Git commit invokes the mocked scanner and is blocked on findings.
        (self.repo / 'file.txt').write_text('changed\n')
        self.git('add', 'file.txt')
        result = subprocess.run(['git', 'commit', '-qm', 'blocked'], cwd=self.repo,
                                env={**self.env, 'MOCK_RC': '10'},
                                text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Potential secrets', result.stderr)
        self.assertNotIn('fixture output', result.stdout + result.stderr)

    def test_custom_hook_path_refused(self):
        self.git('config', 'core.hooksPath', 'custom-hooks')
        result = self.run_script('install-pre-commit.sh')
        self.assertEqual(result.returncode, 2)
        self.assertIn('Custom core.hooksPath', result.stderr)
        self.assertFalse((self.repo / '.git/hooks/pre-commit').exists())

    def test_workflow_guardrails(self):
        workflow = (ROOT / '.github/workflows/secret-scan.yml').read_text()
        for expected in ('contents: read', 'fetch-depth: 0', 'persist-credentials: false',
                         'actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd',
                         'sha256sum --check --status', 'gitleaks_8.30.1_linux_x64.tar.gz',
                         'scan-secrets.sh --history'):
            self.assertIn(expected, workflow)
        for forbidden in ('pull_request_target:', 'upload-artifact', '${{ secrets.', 'contents: write'):
            self.assertNotIn(forbidden, workflow)


if __name__ == '__main__':
    unittest.main(verbosity=2)
