#!/usr/bin/env python3
"""Static checks for pre10 fresh-install wiring and non-destructive upgrade scope."""
from pathlib import Path
import hashlib, json, os, re, shutil, subprocess, sys, tempfile, unittest
ROOT=Path(__file__).resolve().parents[1]
class InstallerIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.install=(ROOT/'install.sh').read_text()
        self.upgrade=(ROOT/'upgrade.sh').read_text()
        self.manager=(ROOT/'scripts/pre10-upgrade.py').read_text()
    def test_fresh_installer_stages_dns_module_and_wrapper(self):
        self.assertRegex(self.install,r'vpn_dns\.py')
        self.assertRegex(self.install,r'vpn-dns')
        self.assertIn('ln -s "$STATE/scripts/vpn-dns" "$DNS_COMMAND"',self.install)
    def test_fresh_installer_records_separate_component_version(self):
        self.assertIn('component-state.json',self.install)
        match=re.search(r'python3 - "\$STATE" <<\'PYTHON\'\n(.*?)\nPYTHON',self.install,re.S)
        self.assertIsNotNone(match,'fresh installer component metadata writer is missing')
        with tempfile.TemporaryDirectory(prefix='pre10-install-meta-') as folder:
            state=Path(folder)/'vpn-deploy'; (state/'scripts').mkdir(parents=True)
            for name in ('certificates.py','vpn_dns.py','vpn-dns','vpnctl-info.py'):
                shutil.copyfile(ROOT/'scripts'/name,state/'scripts'/name)
            result=subprocess.run([sys.executable,'-',str(state)],input=match.group(1),
                                  text=True,capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr)
            path=state/'component-state.json'; self.assertEqual(path.stat().st_mode & 0o777,0o600)
            data=json.loads(path.read_text())
            self.assertEqual(data['version'],'0.1.0-pre10-phase-cd3.3.8')
            self.assertEqual(data['deployment_version'],'0.1.0-pre9.3')
            for name,digest in data['components'].items():
                self.assertEqual(hashlib.sha256((state/'scripts'/name).read_bytes()).hexdigest(),digest)

    def test_fresh_installer_refuses_existing_deployment_and_cli(self):
        self.assertIn('Refusing to replace existing $DNS_COMMAND',self.install)
        self.assertIn('Existing deployment path:',self.install)
    def test_failed_install_rollback_only_removes_owned_cli_link(self):
        self.assertIn('$(readlink "$DNS_COMMAND")" == "$STATE/scripts/vpn-dns"',self.install)
        self.assertIn('rm -rf "$STATE" "$TLS"',self.install)
        self.assertNotRegex(self.install,r'rm\s+-rf\s+[^\n]*vpn-dns')
    def test_upgrade_entrypoint_invokes_transactional_manager(self):
        self.assertIn('scripts/pre10-upgrade.py',self.upgrade)
        self.assertIn('--source-root',self.upgrade)
    def test_upgrade_payload_excludes_runtime_sensitive_state(self):
        block=re.search(r'FILES\s*=\s*\{([^}]+)\}',self.manager,re.S).group(1)
        files=set(re.findall(r'\"([^\"]+)\"\s*:',block))
        for protected in ('credentials.json','config.json','private.key','fullchain.pem','vpnctl','bbr.py'):
            self.assertNotIn(protected,files)
    def test_upgrade_never_restarts_services_or_mutates_dns(self):
        self.assertNotIn('systemctl',self.manager)
        self.assertNotIn('firewall-cmd',self.manager)
        self.assertNotIn('cloudflare',self.manager.lower())
        self.assertNotIn("DNS_REGISTRATION = Path('/etc/vpn-dns/registration.json')",self.manager)
        self.assertNotIn("self.root/'etc/vpn-dns'",self.manager)
    def test_cd338_management_release_identity(self):
        manager = (ROOT / 'scripts' / 'pre10-upgrade.py').read_text()
        self.assertIn('RELEASE = "0.1.0-pre10-phase-cd3.3.8"', manager)
        self.assertNotIn('RELEASE = "0.1.0-pre10-phase-cd3"', manager)

    def test_manifest_and_deployment_versions_remain_separate(self):
        self.assertIn('component-state.json',self.manager)
        self.assertIn('deployment_version',self.manager)
        self.assertIn("BASELINE = \"0.1.0-pre9.3\"",self.manager)

    def test_dns_wrapper_resolves_real_directory_when_invoked_through_symlink(self):
        with tempfile.TemporaryDirectory(prefix='pre10-vpn-dns-link-') as folder:
            public = Path(folder) / 'vpn-dns'
            public.symlink_to(ROOT / 'scripts' / 'vpn-dns')
            result = subprocess.run([str(public), '--help'], text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('usage: vpn_dns.py', result.stdout)
            self.assertIn('recover', result.stdout)

    def test_dns_registration_is_opt_in(self):
        self.assertNotIn('register --provider',self.upgrade)
        self.assertNotIn('CF_TOKEN',self.manager)

    def test_interactive_oracle_installer_offers_dns_onboarding(self):
        self.assertIn('(( $# == 0 ))', self.install)
        self.assertIn('[[ -f /etc/oracle-release ]]', self.install)
        self.assertIn('[[ -t 0 ]]', self.install)
        self.assertIn('Automatically register this Oracle instance wildcard DNS record?', self.install)
        self.assertIn('scripts/vpn_dns.py" register', self.install)
        self.assertIn('--provider auto --region auto', self.install)
        self.assertIn('configure --config "$CONFIG"', self.install)

    def test_dns_onboarding_precedes_certificate_issuance(self):
        register = self.install.index('scripts/vpn_dns.py" register')
        configure = self.install.index('scripts/vpn_dns.py" configure')
        certificate = self.install.index('python3 "$STATE/scripts/certificates.py" initial')
        self.assertLess(register, configure)
        self.assertLess(configure, certificate)

    def test_dns_onboarding_does_not_run_for_config_or_ipv4_installs(self):
        block = self.install[self.install.index('# Optional first-install DNS onboarding.'):]
        self.assertIn('(( $# == 0 ))', block)
        self.assertIn('$(value ADDRESS_MODE)" == domain', block)
        self.assertIn('[[ -f /etc/oracle-release ]]', block)

    def test_nginx_baseline_is_captured_and_rollback_is_installed_before_packages(self):
        capture = self.install.index('platform_nginx_capture_service_state')
        package_install = self.install.index('platform_install_packages')
        trap = self.install.index('trap rollback EXIT')
        self.assertLess(capture, package_install)
        self.assertLess(trap, package_install)
        rollback = self.install[self.install.index('rollback() {'):self.install.index('trap rollback EXIT')]
        self.assertIn('platform_nginx_restore_service_state', rollback)
        self.assertLess(rollback.index('systemctl daemon-reload'),
                        rollback.rindex('platform_nginx_restore_service_state'))

    def test_nginx_baseline_restore_helper_supports_all_four_states(self):
        platform = (ROOT / 'lib' / 'platform.sh').read_text()
        self.assertIn('NGINX_BASELINE_ACTIVE_STATE', platform)
        self.assertIn('NGINX_BASELINE_ENABLED_STATE', platform)
        self.assertIn('systemctl enable nginx.service', platform)
        self.assertIn('systemctl disable nginx.service', platform)
        self.assertIn('systemctl start nginx.service', platform)
        self.assertIn('systemctl stop nginx.service', platform)

    def test_resume_is_explicit_and_port_80_is_checked_after_guarded_stop(self):
        self.assertIn('$1 == --config && -f $2 && $3 == --resume-oracle-nginx',self.install)
        self.assertIn('if (( ! resume_nginx )); then port_free tcp 80; fi',self.install)
        stop=self.install.index('systemctl stop nginx.service')
        self.assertLess(self.install.index('trap rollback EXIT'),stop)
        self.assertLess(self.install.index('platform_nginx_retry_check'),stop)
        self.assertLess(stop,self.install.index('port_free tcp 80',stop))
        self.assertLess(self.install.index('port_free tcp 80',stop),self.install.index('platform_install_packages'))
        self.assertIn('elif command -v nginx >/dev/null; then\n  platform_nginx_existing_is_clean',self.install)

    def test_port_policy_checked_before_acme_and_at_apply(self):
        first=self.install.index('platform_selinux_ports_preflight')
        second=self.install.index('platform_selinux_ports_preflight',first+1)
        self.assertLess(first,self.install.index('scripts/vpn_dns.py" register'))
        self.assertLess(self.install.index('platform_install_packages'),second)
        self.assertLess(second,self.install.index('scripts/certificates.py" initial'))
        self.assertIn('platform_selinux_apply "$(value SUBSCRIPTION_PORT)" "$fallback_port"',self.install)

    def test_interactive_oracle_and_debian_fallback_pair_and_render(self):
        import runpy
        from unittest.mock import patch
        sys.path.insert(0,str(ROOT/'scripts'))
        try:
            ns=runpy.run_path(str(ROOT/'scripts/interactive-install.py'))
        finally:
            sys.path.pop(0)
        for oracle,custom,expected in ((True,'',9000),(False,'',9443),(True,'127.0.0.1:8008',8008)):
            with self.subTest(oracle=oracle,custom=custom), tempfile.TemporaryDirectory() as tmp:
                d=Path(tmp)
                config=d/'server.env'
                answers=['domain','example.org','reality.example.org','web.example.org','sub.example.org',
                         '', '', 'web.example.org',custom,'auto','yes']
                with patch.dict(os.environ,VPN_INSTALL_PRESET='interactive'), \
                     patch.object(Path,'is_file',return_value=oracle), \
                     patch('builtins.input',side_effect=answers):
                    ns['collect'](ROOT,config)
                cfg=ns['parse_env'](config)
                self.assertEqual(cfg['REALITY_TARGET'],'127.0.0.1:'+str(expected))
                self.assertEqual(cfg['FALLBACK_PORT'],str(expected))
                self.assertEqual(cfg['SUBSCRIPTION_PORT'],'8448')
                subprocess.run([sys.executable,ROOT/'scripts/generate-credentials.py','--output',d/'secrets'],
                               check=True,capture_output=True)
                creds=d/'secrets/credentials.json'
                sec=json.loads(creds.read_text())
                sec.update(reality_private_key='fixture',reality_public_key='fixture')
                creds.write_text(json.dumps(sec))
                out=d/'render'
                subprocess.run([sys.executable,ROOT/'scripts/render-configs.py','--config',config,
                                '--credentials',creds,'--output',out],check=True,capture_output=True)
                self.assertIn('listen 127.0.0.1:'+str(expected)+' ssl http2;',
                              (out/'nginx-reality-fallback.conf').read_text())
                xray=json.loads((out/'xray-config.json').read_text())
                self.assertEqual(xray['inbounds'][0]['streamSettings']['realitySettings']['target'],cfg['REALITY_TARGET'])


    def test_failed_retry_after_stop_restores_only_original_nginx(self):
        body=self.install[self.install.index('retry_stop_pending=0'):self.install.index('# Install platform dependencies before')]
        with tempfile.TemporaryDirectory() as tmp:
            script=r'''
set -Eeuo pipefail
source "$1"
tmp="$2"
resume_nginx=1
NGINX_BASELINE_LOAD_STATE=loaded
NGINX_BASELINE_ACTIVE_STATE=active
NGINX_BASELINE_ENABLED_STATE=disabled
systemctl() {
    if [[ "$1" == show ]]; then echo loaded; else echo "mock $*"; fi
}
rm() { echo "mock rm $*"; }
port_free() { echo 'fixture port busy'; return 1; }
''' + body
            r=subprocess.run(['bash','-c',script,'fixture',ROOT/'lib/platform.sh',tmp],
                             text=True,capture_output=True)
            self.assertNotEqual(r.returncode,0)
            self.assertIn('mock stop nginx.service',r.stdout)
            self.assertIn('mock disable nginx.service',r.stdout)
            self.assertIn('mock start nginx.service',r.stdout)
            self.assertIn('Restored original Nginx state: active, disabled',r.stdout)
            self.assertNotIn('vpn-cert-renew',r.stdout)
            self.assertNotIn('/etc/',r.stdout)


    def test_binary_label_correction_precedes_root_service_execution(self):
        helper='platform_selinux_binary_labels /usr/local/bin/xray /usr/local/bin/sing-box'
        self.assertLess(self.install.index('platform_oracle_binary_metadata /usr/local/bin/xray /usr/local/bin/sing-box'),self.install.index('xray_version='))
        self.assertLess(self.install.index('trap rollback EXIT'),self.install.index(helper))
        self.assertLess(self.install.index(helper),self.install.index('certificates.py" initial'))
        binary=(ROOT/'scripts/install-pinned-binaries.sh').read_text()
        self.assertLess(binary.index('SINGBOX_PLACED=1'),binary.index(helper))
        self.assertLess(binary.index(helper),binary.index('INSTALLED BINARY VERSIONS'))
        self.assertNotIn('platform_selinux_binary_labels',self.manager)

    def test_stable_service_and_listener_gate_before_install_success(self):
        self.assertLess(self.install.index('systemctl enable --now xray sing-box'),
                        self.install.index('platform_wait_services_stable nginx.service xray.service sing-box.service'))
        self.assertLess(self.install.index('platform_wait_services_stable nginx.service xray.service sing-box.service'),
                        self.install.index('platform_verify_vpn_listeners "${listeners[@]}"'))
        self.assertLess(self.install.index('platform_verify_vpn_listeners "${listeners[@]}"'),
                        self.install.index('> "$STATE/state.json"') if '> "$STATE/state.json"' in self.install else self.install.index('>"$STATE/state.json"'))
        self.assertIn('systemctl is-active --quiet vpn-cert-renew.timer || die',self.install)
        self.assertNotIn('systemctl is-active --quiet xray && systemctl is-active --quiet sing-box',self.install)

if __name__=='__main__': unittest.main(verbosity=2)
