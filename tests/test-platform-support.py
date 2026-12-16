#!/usr/bin/env python3
"""Platform adapter and Oracle fresh-install wiring regression tests."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PLATFORM = ROOT / 'lib/platform.sh'


def simulated_detect(os_release: str, arch: str):
    """Run the real detector with only host identity reads replaced in a temp copy."""
    source = PLATFORM.read_text()
    source = source.replace('[[ -r /etc/os-release ]]', '[[ -r "$TEST_RELEASE" ]]', 1)
    source = source.replace('. /etc/os-release', '. "$TEST_RELEASE"', 1)
    source = source.replace('PLATFORM_ARCH=$(uname -m)', 'PLATFORM_ARCH="$TEST_ARCH"', 1)
    with tempfile.TemporaryDirectory(prefix='vpn-platform-test-') as folder:
        folder = Path(folder)
        script = folder / 'platform.sh'
        release = folder / 'os-release'
        script.write_text(source)
        release.write_text(os_release)
        # A tiny systemctl shim makes the test independent of the container init system.
        shim = folder / 'bin'
        shim.mkdir()
        systemctl = shim / 'systemctl'
        systemctl.write_text('#!/bin/sh\nexit 0\n')
        systemctl.chmod(0o755)
        env = dict(os.environ, TEST_RELEASE=str(release), TEST_ARCH=arch,
                   PATH=str(shim) + os.pathsep + os.environ.get('PATH', ''))
        return subprocess.run(
            ['bash', '-c', f'source {script!s}; platform_detect && printf "%s\\n" "$PLATFORM_FAMILY|$PLATFORM_LABEL|$NGINX_USER|$NGINX_GROUP|$CA_BUNDLE"'],
            text=True, capture_output=True, env=env)


class PlatformSupportTests(unittest.TestCase):
    def test_debian_12_amd64_remains_supported(self):
        result = simulated_detect('ID=debian\nVERSION_ID="12"\n', 'x86_64')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('debian|Debian 12 amd64|www-data|www-data|/etc/ssl/certs/ca-certificates.crt', result.stdout)

    def test_oracle_linux_9_arm64_is_supported(self):
        result = simulated_detect('ID=ol\nVERSION_ID="9.8"\n', 'aarch64')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('oracle|Oracle Linux 9 aarch64|nginx|nginx|/etc/pki/tls/certs/ca-bundle.crt', result.stdout)

    def test_unsupported_os_and_architecture_pairs_are_rejected(self):
        cases = (
            ('ID=ol\nVERSION_ID="9.8"\n', 'x86_64'),
            ('ID=debian\nVERSION_ID="13"\n', 'x86_64'),
            ('ID=debian\nVERSION_ID="12"\n', 'aarch64'),
        )
        for release, arch in cases:
            with self.subTest(release=release, arch=arch):
                result = simulated_detect(release, arch)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('Unsupported platform', result.stderr)

    def test_selinux_context_rules_are_removed_on_rollback(self):
        with tempfile.TemporaryDirectory(prefix='vpn-selinux-test-') as folder:
            folder = Path(folder)
            shim = folder / 'bin'
            shim.mkdir()
            log = folder / 'semanage.log'
            semanage = shim / 'semanage'
            semanage.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "' + str(log) + '"\nif [ "$1 $2 $3" = "fcontext -l -C" ]; then exit 0; fi\nexit 0\n')
            semanage.chmod(0o755)
            getenforce = shim / 'getenforce'
            getenforce.write_text('#!/bin/sh\necho Enforcing\n')
            getenforce.chmod(0o755)
            restorecon = shim / 'restorecon'
            restorecon.write_text('#!/bin/sh\nexit 0\n')
            restorecon.chmod(0o755)
            env = dict(os.environ, PATH=str(shim) + os.pathsep + os.environ.get('PATH', ''))
            script = 'source "' + str(PLATFORM) + '"\nPLATFORM_FAMILY=oracle\nplatform_selinux_apply\nprintf "%s|%s|%s\\n" "$SELINUX_ADDED_TLS" "$SELINUX_ADDED_STATE" "$SELINUX_ADDED_SUBS"\nplatform_selinux_rollback\n'
            result = subprocess.run(['bash', '-c', script], text=True, capture_output=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('1|1|1', result.stdout)
            commands = log.read_text().splitlines()
            self.assertEqual(sum(line.startswith('fcontext -a ') for line in commands), 3)
            self.assertEqual(sum(line.startswith('fcontext -d ') for line in commands), 3)

    def test_oracle_package_adapter_does_not_enable_epel_or_change_firewall(self):
        text = PLATFORM.read_text()
        self.assertIn('dnf -y install', text)
        self.assertIn('policycoreutils-python-utils', text)
        self.assertIn('The installer will not enable EPEL', text)
        self.assertIn('platform_package_preflight', text)
        self.assertNotIn('dnf config-manager --set-enabled', text)
        self.assertNotIn('firewall-cmd --add', text)

    def test_selinux_is_not_disabled_and_only_narrow_context_rules_are_added(self):
        text = PLATFORM.read_text()
        self.assertIn("mode=$(getenforce)", text)
        self.assertIn("'/etc/ssl/vpn(/.*)?' cert_t", text)
        self.assertIn("'/etc/vpn-deploy/subscriptions(/.*)?' httpd_sys_content_t", text)
        self.assertIn('restorecon -RF /etc/ssl/vpn /etc/vpn-deploy', text)
        self.assertNotIn('setenforce 0', text)

    def test_binary_installer_selects_pinned_arm64_assets_and_checks_elf(self):
        text = (ROOT / 'scripts/install-pinned-binaries.sh').read_text()
        self.assertIn("oracle:aarch64) XRAY_ASSET='Xray-linux-arm64-v8a.zip'", text)
        self.assertIn('sing-box-${SINGBOX_TAG#v}-linux-arm64.tar.gz', text)
        self.assertIn("ARCH_PATTERN='ELF 64-bit.*(ARM aarch64|aarch64)'", text)
        self.assertIn('GitHub release API did not provide a valid SHA-256 digest', text)

    def test_installer_uses_platform_adapter_without_touching_firewall(self):
        text = (ROOT / 'install.sh').read_text()
        self.assertIn('source "$HERE/lib/platform.sh"', text)
        self.assertIn('platform_install_packages', text)
        self.assertIn('platform_selinux_apply', text)
        self.assertIn('NGINX_GROUP', text)
        self.assertNotIn('firewall-cmd --add', text)
        self.assertNotIn('iptables -A', text)

    def test_preflight_has_debian_and_oracle_package_health_paths(self):
        text = (ROOT / 'scripts/server-preflight.sh').read_text()
        self.assertIn('platform_detect', text)
        self.assertIn('dpkg --audit', text)
        self.assertIn('dnf check', text)


if __name__ == '__main__':
    unittest.main(verbosity=2)
