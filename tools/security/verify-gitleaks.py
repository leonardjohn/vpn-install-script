#!/usr/bin/env python3
"""Opt-in offline smoke test of the real scanner, in a disposable repository."""
import os
from pathlib import Path
import secrets
import shutil
import string
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
WRAPPER = ROOT / 'tools/security/scan-secrets.sh'


def main():
    if not shutil.which('gitleaks') or not shutil.which('git'):
        raise SystemExit('ERROR: Git and Gitleaks are required for the native scanner smoke test.')
    os.umask(0o077)
    env = {**os.environ, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull}
    with tempfile.TemporaryDirectory(prefix='vpn-gitleaks-smoke-') as tmp:
        repo = Path(tmp) / 'repo'
        repo.mkdir()

        def run(args, expected=0):
            result = subprocess.run(args, cwd=repo, env=env, capture_output=True, timeout=90)
            if result.returncode != expected:
                raise SystemExit('ERROR: Smoke test command did not return the expected status. '
                                 'Raw output intentionally withheld.')

        run(['git', 'init', '-q'])
        run(['git', 'config', 'user.name', 'Synthetic test'])
        run(['git', 'config', 'user.email', 'fixture@example.test'])
        run(['git', 'config', 'core.hooksPath', str(Path(tmp) / 'no-hooks')])
        fixture = repo / 'fixture.txt'
        fixture.write_text('Clean fixture.\n')
        run(['git', 'add', 'fixture.txt'])
        run(['git', 'commit', '-qm', 'Clean fixture'])
        run(['bash', str(WRAPPER), '--history'])
        print('PASS: Clean disposable Git history accepted.')
        # Generate a random, non-issued string with the shape of a provider
        # token. Never include a hardcoded token or print the generated value.
        synthetic = 'gh' + 'p_' + ''.join(
            secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
        fixture.write_text('fixture_token=' + synthetic + '\n')
        run(['git', 'add', 'fixture.txt'])
        run(['bash', str(WRAPPER), '--staged'], expected=10)
        print('PASS: Staged synthetic credential correctly blocked.')
        run(['git', 'commit', '-qm', 'Synthetic fixture only'])
        fixture.write_text('Clean fixture again.\n')
        run(['git', 'add', 'fixture.txt'])
        run(['git', 'commit', '-qm', 'Remove synthetic fixture'])
        run(['bash', str(WRAPPER), '--history'], expected=10)
        print('PASS: Removed synthetic credential detected in history.')
    print('PASS: Disposable scanner smoke test completed and cleaned up.')


if __name__ == '__main__':
    main()
