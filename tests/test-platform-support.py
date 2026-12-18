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
            ['bash', '-c', f'source {script!s}; platform_detect && printf "%s\n" "$PLATFORM_FAMILY|$PLATFORM_LABEL|$NGINX_USER|$NGINX_GROUP|$CA_BUNDLE"'],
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
            semanage.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "' + str(log) + '"\nif [ "$1 $2" = "port -l" ]; then echo "http_port_t tcp 8448"; fi\nexit 0\n')
            semanage.chmod(0o755)
            getenforce = shim / 'getenforce'
            getenforce.write_text('#!/bin/sh\necho Enforcing\n')
            getenforce.chmod(0o755)
            restorecon = shim / 'restorecon'
            restorecon.write_text('#!/bin/sh\nexit 0\n')
            restorecon.chmod(0o755)
            env = dict(os.environ, PATH=str(shim) + os.pathsep + os.environ.get('PATH', ''))
            script = 'source "' + str(PLATFORM) + '"\nPLATFORM_FAMILY=oracle\nplatform_selinux_apply || exit 1\nprintf "%s|%s|%s\n" "$SELINUX_ADDED_TLS" "$SELINUX_ADDED_STATE" "$SELINUX_ADDED_SUBS"\nplatform_selinux_rollback\n'
            result = subprocess.run(['bash', '-c', script], text=True, capture_output=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('1|1|1', result.stdout)
            commands = log.read_text().splitlines()
            self.assertEqual(sum(line.startswith('fcontext -a ') for line in commands), 3)
            self.assertEqual(sum(line.startswith('fcontext -d ') for line in commands), 3)

    def test_approved_binary_pair_uses_absolute_paths_and_checks_elf_architecture(self):
        with tempfile.TemporaryDirectory(prefix='vpn-binary-pair-') as folder:
            folder = Path(folder)
            paths = [folder / 'xray', folder / 'sing-box']
            # Minimal ELF64 little-endian headers: e_machine 183 = AArch64.
            header = bytearray(64)
            header[:6] = b'\x7fELF\x02\x01'
            header[18:20] = (183).to_bytes(2, 'little')
            for path in paths:
                path.write_bytes(header)
                path.chmod(0o755)
            script = ('source "' + str(PLATFORM) + '"\n'
                      'platform_binary_pair_state "$1" "$2" aarch64')
            env = dict(os.environ, PATH='/usr/bin:/bin')  # deliberately excludes /usr/local/bin
            result = subprocess.run(['bash', '-c', script, 'test', *map(str, paths)],
                                    text=True, capture_output=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), 'present')
            x86_header = bytearray(64)
            x86_header[:6] = b'\x7fELF\x02\x01'
            x86_header[18:20] = (62).to_bytes(2, 'little')
            for path in paths:
                path.write_bytes(x86_header)
            x86 = subprocess.run(['bash', '-c', script.replace('aarch64', 'x86_64'), 'test', *map(str, paths)],
                                 text=True, capture_output=True, env=env)
            self.assertEqual(x86.returncode, 0, x86.stderr)
            self.assertEqual(x86.stdout.strip(), 'present')

    def test_approved_binary_pair_rejects_partial_symlink_and_wrong_architecture(self):
        with tempfile.TemporaryDirectory(prefix='vpn-binary-pair-negative-') as folder:
            folder = Path(folder)
            xray, sing = folder / 'xray', folder / 'sing-box'
            header = bytearray(64)
            header[:6] = b'\x7fELF\x02\x01'
            header[18:20] = (183).to_bytes(2, 'little')
            xray.write_bytes(header); xray.chmod(0o755)
            script = 'source "' + str(PLATFORM) + '"; platform_binary_pair_state "$1" "$2" aarch64'
            run = lambda: subprocess.run(['bash', '-c', script, 'test', str(xray), str(sing)],
                                         text=True, capture_output=True)
            self.assertNotEqual(run().returncode, 0)  # partial pair
            sing.write_bytes(header); sing.chmod(0o755)
            sing.unlink(); sing.symlink_to(xray)
            self.assertNotEqual(run().returncode, 0)  # symlink not trusted as approved payload
            sing.unlink(); sing.write_bytes(bytes(header[:18]) + (62).to_bytes(2, 'little') + bytes(44)); sing.chmod(0o755)
            self.assertNotEqual(run().returncode, 0)  # x86_64 payload on ARM64 host

    def test_selinux_http_port_mapping_is_added_and_rolled_back(self):
        with tempfile.TemporaryDirectory(prefix='vpn-selinux-port-') as folder:
            folder = Path(folder); shim = folder / 'bin'; shim.mkdir()
            log, state = folder / 'semanage.log', folder / 'port-added'
            sem = shim / 'semanage'
            sem.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"" + str(log) + "\"\ncase \"$1 $2\" in\n  \"port -l\") echo 'http_port_t tcp 80, 81, 443, 488, 8008, 8009, 8443, 9000'; [ ! -f \"" + str(state) + "\" ] || echo 'http_port_t tcp 8448' ;;\n  \"port -a\") touch \"" + str(state) + "\" ;;\n  \"port -d\") rm -f \"" + str(state) + "\" ;;\n  \"fcontext -l\") ;;\n  \"fcontext -a\"|\"fcontext -d\") ;;\nesac\n")
            sem.chmod(0o755)
            for name, body in [('getenforce', '#!/bin/sh\necho Enforcing\n'),
                               ('restorecon', '#!/bin/sh\nexit 0\n')]:
                tool=shim/name; tool.write_text(body); tool.chmod(0o755)
            env=dict(os.environ, PATH=str(shim)+os.pathsep+os.environ.get('PATH',''))
            script='source "'+str(PLATFORM)+'"; PLATFORM_FAMILY=oracle; platform_selinux_apply && platform_selinux_rollback'
            result=subprocess.run(['bash','-c',script],text=True,capture_output=True,env=env)
            self.assertEqual(result.returncode,0,result.stderr)
            commands=log.read_text().splitlines()
            self.assertIn('port -a -t http_port_t -p tcp 8448',commands)
            self.assertIn('port -d -p tcp 8448',commands)
            self.assertFalse(state.exists())

    def test_selinux_existing_http_port_mapping_is_preserved_on_rollback(self):
        with tempfile.TemporaryDirectory(prefix='vpn-selinux-existing-port-') as folder:
            folder=Path(folder); shim=folder/'bin'; shim.mkdir()
            log, state=folder/'semanage.log', folder/'port-added'
            state.write_text('existing')
            sem=shim/'semanage'
            sem.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"" + str(log) + "\"\ncase \"$1 $2\" in\n  \"port -l\") echo 'http_port_t tcp 80, 81, 443, 488, 8008, 8009, 8443, 8448, 9000' ;;\n  \"fcontext -l\") ;;\n  \"fcontext -a\"|\"fcontext -d\") ;;\nesac\n"); sem.chmod(0o755)
            for name,body in [('getenforce','#!/bin/sh\necho Enforcing\n'),('restorecon','#!/bin/sh\nexit 0\n')]:
                tool=shim/name; tool.write_text(body); tool.chmod(0o755)
            env=dict(os.environ,PATH=str(shim)+os.pathsep+os.environ.get('PATH',''))
            script='source "'+str(PLATFORM)+'"; PLATFORM_FAMILY=oracle; platform_selinux_apply && platform_selinux_rollback'
            result=subprocess.run(['bash','-c',script],text=True,capture_output=True,env=env)
            self.assertEqual(result.returncode,0,result.stderr)
            commands=log.read_text().splitlines()
            self.assertNotIn('port -a -t http_port_t -p tcp 8448',commands)
            self.assertNotIn('port -d -p tcp 8448',commands)

    def test_selinux_conflicting_http_port_mapping_fails_closed(self):
        with tempfile.TemporaryDirectory(prefix='vpn-selinux-conflict-') as folder:
            folder=Path(folder); shim=folder/'bin'; shim.mkdir(); log=folder/'semanage.log'
            sem=shim/'semanage'
            sem.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"" + str(log) + "\"\ncase \"$1 $2\" in\n  \"port -l\") echo 'custom_service_port_t tcp 8448' ;;\n  \"fcontext -l\") ;;\nesac\n"); sem.chmod(0o755)
            for name,body in [('getenforce','#!/bin/sh\necho Enforcing\n'),('restorecon','#!/bin/sh\nexit 0\n')]:
                tool=shim/name; tool.write_text(body); tool.chmod(0o755)
            env=dict(os.environ,PATH=str(shim)+os.pathsep+os.environ.get('PATH',''))
            script='source "'+str(PLATFORM)+'"; PLATFORM_FAMILY=oracle; platform_selinux_apply'
            result=subprocess.run(['bash','-c',script],text=True,capture_output=True,env=env)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('Conflicting SELinux port assignment',result.stderr)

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
        self.assertIn('platform_binary_pair_state /usr/local/bin/xray /usr/local/bin/sing-box', text)
        self.assertNotIn('command -v xray', text)
        self.assertNotIn('command -v sing-box', text)
        self.assertIn('type -P', text)
        self.assertIn('NGINX_GROUP', text)
        self.assertNotIn('firewall-cmd --add', text)
        self.assertNotIn('iptables -A', text)

    def test_preflight_has_debian_and_oracle_package_health_paths(self):
        text = (ROOT / 'scripts/server-preflight.sh').read_text()
        self.assertIn('platform_detect', text)
        self.assertIn('dpkg --audit', text)
        self.assertIn('dnf check', text)



    def test_nginx_service_state_capture_and_restore_all_four_combinations(self):
        cases = (
            ('active', 'enabled', ['enable nginx.service', 'start nginx.service']),
            ('active', 'disabled', ['disable nginx.service', 'start nginx.service']),
            ('inactive', 'enabled', ['enable nginx.service', 'stop nginx.service']),
            ('inactive', 'disabled', ['disable nginx.service', 'stop nginx.service']),
        )
        for active, enabled, expected in cases:
            with self.subTest(active=active, enabled=enabled), tempfile.TemporaryDirectory(prefix='vpn-nginx-state-') as folder:
                folder = Path(folder)
                shim = folder / 'bin'
                shim.mkdir()
                log = folder / 'systemctl.log'
                systemctl = shim / 'systemctl'
                systemctl.write_text("#!/bin/sh\ncase \"$1\" in\n  show) printf '%s\\n' \"$NGINX_LOAD\";;\n  is-enabled) printf '%s\\n' \"$NGINX_ENABLED\";;\n  is-active) printf '%s\\n' \"$NGINX_ACTIVE\";;\n  enable|disable|start|stop) printf '%s\\n' \"$*\" >> \"$SYSTEMCTL_LOG\";;\n  *) echo \"unexpected systemctl call: $*\" >&2; exit 2;;\nesac\n")
                systemctl.chmod(0o755)
                env = dict(os.environ, PATH=str(shim) + os.pathsep + os.environ.get('PATH', ''),
                           NGINX_LOAD='loaded', NGINX_ENABLED=enabled,
                           NGINX_ACTIVE=active, SYSTEMCTL_LOG=str(log))
                script = (
                    f'source "{PLATFORM}"\n'
                    'platform_nginx_capture_service_state\n'
                    'platform_nginx_restore_service_state\n'
                    'printf "%s|%s|%s\\\n" "$NGINX_BASELINE_LOAD_STATE" '
                    '"$NGINX_BASELINE_ACTIVE_STATE" "$NGINX_BASELINE_ENABLED_STATE"\\n'
                )
                result = subprocess.run(['bash', '-c', script], text=True, capture_output=True, env=env)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f'loaded|{active}|{enabled}', result.stdout)
                self.assertEqual(log.read_text().splitlines(), expected)

    def test_nginx_state_restore_disables_new_unit_when_none_existed(self):
        with tempfile.TemporaryDirectory(prefix='vpn-nginx-absent-') as folder:
            folder = Path(folder)
            shim = folder / 'bin'
            shim.mkdir()
            log = folder / 'systemctl.log'
            systemctl = shim / 'systemctl'
            systemctl.write_text("#!/bin/sh\ncase \"$1\" in\n  show) printf '%s\\n' \"$NGINX_LOAD\";;\n  disable) printf '%s\\n' \"$*\" >> \"$SYSTEMCTL_LOG\";;\n  *) echo \"unexpected systemctl call: $*\" >&2; exit 2;;\nesac\n")
            systemctl.chmod(0o755)
            env = dict(os.environ, PATH=str(shim) + os.pathsep + os.environ.get('PATH', ''),
                       NGINX_LOAD='not-found', SYSTEMCTL_LOG=str(log))
            script = (
                f'source "{PLATFORM}"\n'
                'platform_nginx_capture_service_state\n'
                'NGINX_LOAD=loaded\n'
                'platform_nginx_restore_service_state\n'
            )
            result = subprocess.run(['bash', '-c', script], text=True, capture_output=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(log.read_text().splitlines(), ['disable --now nginx.service'])

    def test_nginx_state_capture_rejects_unsupported_enablement(self):
        with tempfile.TemporaryDirectory(prefix='vpn-nginx-unsupported-') as folder:
            folder = Path(folder)
            shim = folder / 'bin'
            shim.mkdir()
            systemctl = shim / 'systemctl'
            systemctl.write_text("#!/bin/sh\ncase \"$1\" in\n  show) echo loaded;;\n  is-enabled) echo static; exit 1;;\n  *) exit 2;;\nesac\n")
            systemctl.chmod(0o755)
            env = dict(os.environ, PATH=str(shim) + os.pathsep + os.environ.get('PATH', ''))
            result = subprocess.run(
                ['bash', '-c', f'source "{PLATFORM}"; platform_nginx_capture_service_state'],
                text=True, capture_output=True, env=env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Unsupported original Nginx enablement state', result.stderr)

    def port_fixture(self, listing, command='platform_selinux_ports_preflight 8448 9000', failure=''):
        script = r'''
source "$1"
PLATFORM_FAMILY=oracle
getenforce() { echo Enforcing; }
restorecon() { :; }
semanage() {
    printf 'semanage %s\n' "$*" >&2
    [[ "$FAIL" != "$1 $2" ]] || return 9
    if [[ "$1 $2" == "port -l" ]]; then printf '%s\n' "$LISTING"; fi
    return 0
}
''' + command
        return subprocess.run(['bash', '-c', script, 'test', str(PLATFORM)], text=True,
                              capture_output=True, env=dict(os.environ, LISTING=listing, FAIL=failure))

    oracle_ports = ("SELinux Port Type   Proto   Port Number\n"
                    "http_port_t tcp 8448, 80, 81, 443, 488, 8008, 8009, 8443, 9000\n"
                    "unreserved_port_t tcp 1024-32767\npki_ca_port_t tcp 9443-9447")

    def test_oracle_overlapping_pool_preserves_both_http_ports(self):
        for listing in (self.oracle_ports, '\n'.join(reversed(self.oracle_ports.splitlines()))):
            result=self.port_fixture(listing + '\nother_port_t udp 8448',
                'set -Eeuo pipefail; platform_selinux_apply 8448 9000; platform_selinux_rollback')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('already has',result.stdout)
            self.assertNotRegex(result.stderr, r'semanage port -[amd]')

    def test_oracle_9443_pki_range_rejected_before_any_write(self):
        result=self.port_fixture(self.oracle_ports,'platform_selinux_apply 8448 9443')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('pki_ca_port_t', result.stderr)
        self.assertNotRegex(result.stderr, r'semanage (port|fcontext) -[amd]')

    def test_oracle_real_conflicts_survive_generic_range_filter(self):
        for extra in ('other_port_t tcp 8448', 'custom_port_t tcp 8447-8450',
                      'unreserved_port_t tcp 8448','unreserved_port_t tcp 8440-8499'):
            with self.subTest(extra=extra):
                r=self.port_fixture(self.oracle_ports+'\n'+extra)
                self.assertNotEqual(r.returncode,0)
                self.assertIn('Conflicting SELinux port assignment',r.stderr)

    def test_oracle_rejects_missing_fallback_label_without_relabel(self):
        r=self.port_fixture(self.oracle_ports,'platform_selinux_apply 8448 9001')
        self.assertNotEqual(r.returncode,0)
        self.assertIn('unlabelled',r.stderr)
        self.assertNotIn('port -a',r.stderr)

    def test_oracle_pool_only_is_available_for_exact_subscription(self):
        r=self.port_fixture(self.oracle_ports,'platform_selinux_port_check 8450 tcp http_port_t yes')
        self.assertEqual((r.returncode,r.stdout.strip()),(0,'available'))

    def test_oracle_listing_missing_or_invalid_fails_closed(self):
        for listing, fail in (('', ''), ('SELinux Port Type Proto Port Number',''),
                              ('http_port_t tcp 80, bad',''),('http_port_t tcp 9999-1',''),
                              (self.oracle_ports,'port -l')):
            r=self.port_fixture(listing,'platform_selinux_apply 8448',fail)
            self.assertNotEqual(r.returncode,0,r.stdout)
            self.assertNotRegex(r.stderr,r'semanage (port|fcontext) -[amd]')

    def test_oracle_failed_port_add_does_not_authorize_deletion(self):
        r=self.port_fixture(self.oracle_ports,
            'platform_selinux_apply 8450 9000 && exit 3; platform_selinux_rollback','port -a')
        self.assertEqual(r.returncode,0)
        self.assertIn('port -a -t http_port_t -p tcp 8450',r.stderr)
        self.assertNotIn('port -d',r.stderr)
        self.assertNotIn('fcontext -a',r.stderr)

    def test_oracle_new_label_requires_readback(self):
        r=self.port_fixture(self.oracle_ports,'platform_selinux_apply 8450 9000')
        self.assertNotEqual(r.returncode,0)
        self.assertIn('port -a',r.stderr)
        self.assertIn('unlabelled',r.stderr)
        self.assertNotIn('fcontext -a',r.stderr)

    def test_oracle_fcontext_failures_do_not_claim_ownership(self):
        for failure in ('fcontext -l','fcontext -a'):
            r=self.port_fixture(self.oracle_ports,
                 'platform_selinux_apply 8448 9000 && exit 3; platform_selinux_rollback', failure)
            self.assertEqual(r.returncode,0)
            self.assertIn(failure,r.stderr)
            self.assertNotIn('fcontext -d',r.stderr)

    def test_nginx_explicit_retry_requires_exact_clean_vendor_baseline(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory)
            nginx=base/'etc/nginx'
            (nginx/'conf.d').mkdir(parents=True)
            (nginx/'default.d').mkdir()
            cfg=nginx/'nginx.conf'
            cfg.write_text('sample vendor config\n')
            baseline=base/'baseline'
            baseline.write_bytes(subprocess.check_output(['sha256sum',str(cfg)]))
            script=PLATFORM.read_text().replace('/var/lib/vpn-deploy-nginx-baseline',str(baseline)).replace('/etc/nginx',str(nginx))
            script+=r'''
PLATFORM_FAMILY="$FAMILY"
stat() { if [[ "$3" == */baseline ]]; then echo 0:0:600:1; else echo 0:0:644:1; fi; }
rpm() { printf '%s %s\n' "$conf" "$RPM_DIGEST"; }
systemctl() {
    case "$3" in
       FragmentPath) echo /usr/lib/systemd/system/nginx.service ;;
       DropInPaths) echo "$DROPINS" ;;
       UnitFileState) echo "$ENABLED" ;;
       ActiveState) echo "$ACTIVE" ;;
       *) return 1 ;;
    esac
}
platform_nginx_retry_check
'''
            env=dict(os.environ, FAMILY='oracle', DROPINS='', ENABLED='disabled',
                     ACTIVE='active',RPM_DIGEST=baseline.read_text().split()[0])
            def check(**kw):
                return subprocess.run(['bash','-c',script],capture_output=True,text=True,env={**env,**kw})
            result=check()
            self.assertEqual(result.returncode,0,result.stderr)
            for change in (dict(FAMILY='debian'),dict(DROPINS='custom.conf'),dict(ENABLED='enabled'),
                           dict(ACTIVE='inactive'),dict(RPM_DIGEST='wrong')):
                self.assertNotEqual(check(**change).returncode,0)
            for path in [nginx/'conf.d/custom.conf',nginx/'default.d/custom.conf']:
                path.touch()
                self.assertNotEqual(check().returncode,0)
                path.unlink()
            cfg.write_text('changed')
            self.assertNotEqual(check().returncode,0)

    def executable_label_fixture(self, **overrides):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory)
            for engine in ('xray','sing-box'):
                p=base/engine
                p.write_bytes(engine.encode())
                p.chmod(0o755)
                (base/(engine+'.label')).write_text('unconfined_u:object_r:user_tmp_t:s0')
            script=r'''
source "$LIB"
PLATFORM_FAMILY="$FAMILY"
getenforce() { printf '%s\n' "$MODE"; }
stat() {
  case "$2" in
    '%u:%g:%a:%h')
      if [[ "$3" == */sing-box && "$BAD_METADATA" == yes ]]; then echo 1000:0:755:1; else echo 0:0:755:1; fi ;;
    '%C') cat "$3.label" ;;
    *) return 1 ;;
  esac
}
matchpathcon() {
  if [[ "$2" == */sing-box && "$BAD_DEFAULT" == yes ]]; then echo system_u:object_r:custom_t:s0; else echo system_u:object_r:bin_t:s0; fi
}
restorecon() {
  printf 'restorecon %s\n' "$2" >&2
  [[ "$FAIL_RESTORE" != yes ]] || return 1
  if [[ "$NO_READBACK" != yes ]]; then printf 'unconfined_u:object_r:bin_t:s0' > "$2.label"; fi
}
if [[ "$CORRECT" == yes ]]; then
  for engine in xray sing-box; do printf 'unconfined_u:object_r:bin_t:s0' > "$BASE/$engine.label"; done
fi
if [[ "$SYMLINK" == yes ]]; then rm "$BASE/sing-box"; ln -s "$BASE/xray" "$BASE/sing-box"; fi
platform_selinux_binary_labels "$BASE/xray" "$BASE/sing-box"
'''
            env=dict(os.environ,LIB=str(PLATFORM),BASE=directory,FAMILY='oracle',MODE='Enforcing',
                     BAD_METADATA='no',BAD_DEFAULT='no',FAIL_RESTORE='no',NO_READBACK='no',CORRECT='no',SYMLINK='no')
            result=subprocess.run(['bash','-c',script],env={**env,**overrides},capture_output=True,text=True)
            self.assertEqual((base/'xray').read_bytes(),b'xray')
            if overrides.get('SYMLINK')!='yes': self.assertEqual((base/'sing-box').read_bytes(),b'sing-box')
            return result,[(base/(engine+'.label')).read_text().split(':')[2] for engine in ('xray','sing-box')]

    def test_oracle_binary_labels_restore_both_executables(self):
        r,labels=self.executable_label_fixture()
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(labels,['bin_t','bin_t'])
        self.assertEqual(r.stderr.count('restorecon '),2)

    def test_oracle_correct_binary_labels_need_no_mutation(self):
        r,labels=self.executable_label_fixture(CORRECT='yes')
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(labels,['bin_t','bin_t'])
        self.assertNotIn('restorecon ',r.stderr)

    def test_oracle_binary_label_preflight_checks_both_before_relabel(self):
        for override in (dict(BAD_METADATA='yes'),dict(BAD_DEFAULT='yes'),dict(SYMLINK='yes'),dict(MODE='unknown')):
            with self.subTest(override=override):
                r,labels=self.executable_label_fixture(**override)
                self.assertNotEqual(r.returncode,0)
                self.assertEqual(labels,['user_tmp_t','user_tmp_t'])
                self.assertNotIn('restorecon ',r.stderr)

    def test_oracle_binary_label_failure_and_readback_fail_closed(self):
        for override in (dict(FAIL_RESTORE='yes'),dict(NO_READBACK='yes')):
            r,labels=self.executable_label_fixture(**override)
            self.assertNotEqual(r.returncode,0)
            self.assertEqual(labels,['user_tmp_t','user_tmp_t'])
            self.assertEqual(r.stderr.count('restorecon '),1)

    def test_disabled_or_debian_does_not_change_binary_labels(self):
        for override in (dict(MODE='Disabled'),dict(FAMILY='debian')):
            r,labels=self.executable_label_fixture(**override)
            self.assertEqual(r.returncode,0,r.stderr)
            self.assertEqual(labels,['user_tmp_t','user_tmp_t'])
            self.assertNotIn('restorecon ',r.stderr)

    def service_readiness_fixture(self, fault='none'):
        with tempfile.TemporaryDirectory() as directory:
            script=r'''
source "$LIB"
sleep() { echo "sleep $*" >> "$BASE/samples"; }
systemctl() {
  local unit="$3" n=0 pid=123 restart=0 entered=100 active=active sub=running result=success status=0
  [[ "$unit" != nginx.service ]] || { pid=125; restart=2; }
  [[ "$unit" != sing-box.service ]] || pid=126
  if [[ -f "$BASE/$unit" ]]; then read -r n < "$BASE/$unit"; fi
  n=$((n+1)); echo "$n" > "$BASE/$unit"
  echo "$unit" >> "$BASE/samples"
  if [[ "$unit" == sing-box.service && "$n" -gt 1 ]]; then
    case "$FAULT" in
      exec) active=failed; sub=failed; result=exit-code; status=203; pid=0 ;;
      restart) restart=1 ;;
      pid) pid=127 ;;
      activated) entered=200 ;;
      missing) entered= ;;
      query) return 1 ;;
      activating) active=activating; sub=auto-restart ;;
    esac
  fi
  printf 'ActiveState=%s\nSubState=%s\nMainPID=%s\nNRestarts=%s\nActiveEnterTimestampMonotonic=%s\nResult=%s\nExecMainStatus=%s\n' "$active" "$sub" "$pid" "$restart" "$entered" "$result" "$status"
}
platform_wait_services_stable nginx.service xray.service sing-box.service
'''
            r=subprocess.run(['bash','-c',script],env={**os.environ,'LIB':str(PLATFORM),'BASE':directory,'FAULT':fault},capture_output=True,text=True)
            return r,(Path(directory)/'samples').read_text().splitlines()

    def test_service_readiness_requires_four_stable_samples(self):
        r,samples=self.service_readiness_fixture()
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(samples.count('sleep 5'),3)
        for unit in ('nginx.service','xray.service','sing-box.service'): self.assertEqual(samples.count(unit),4)

    def test_service_readiness_rejects_delayed_exec_failure(self):
        r,samples=self.service_readiness_fixture('exec')
        self.assertNotEqual(r.returncode,0)
        self.assertIn('status=203',r.stderr)
        self.assertEqual(samples.count('sing-box.service'),2)

    def test_service_readiness_rejects_restart_or_identity_change(self):
        for fault in ('restart','pid','activated','missing','query','activating'):
            with self.subTest(fault=fault):
                r,_=self.service_readiness_fixture(fault)
                self.assertNotEqual(r.returncode,0)

    def test_listener_gate_checks_transport_owner_and_loopback(self):
        lines=['tcp LISTEN 0 4096 *:443 *:* users:(("xray",pid=11,fd=8))',
               'udp UNCONN 0 0 0.0.0.0:8388 0.0.0.0:* users:(("sing-box",pid=12,fd=9))',
               'tcp LISTEN 0 511 127.0.0.1:9000 0.0.0.0:* users:(("nginx",pid=13,fd=8),("nginx",pid=14,fd=8))']
        script=r'''
source "$LIB"
ss() { [[ "$FAIL" != yes ]] || return 1; printf '%s\n' "$LISTING"; }
platform_verify_vpn_listeners tcp/443/xray udp/8388/sing-box tcp/9000/nginx/127.0.0.1:9000
'''
        def check(rows,fail='no'):
            return subprocess.run(['bash','-c',script],env={**os.environ,'LIB':str(PLATFORM),'LISTING':'\n'.join(rows),'FAIL':fail},capture_output=True,text=True)
        self.assertEqual(check(lines).returncode,0)
        for rows in (lines[:1]+lines[2:], [lines[0].replace('xray','unrelated'),*lines[1:]],
                     [*lines[:2],lines[2].replace('127.0.0.1:9000','0.0.0.0:9000')],
                     [*lines,lines[2].replace('127.0.0.1:9000','0.0.0.0:9000')]):
            self.assertNotEqual(check(rows).returncode,0)
        self.assertNotEqual(check(lines,'yes').returncode,0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
