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
            self.assertEqual(data['version'],'0.1.0-pre10-phase-cd3')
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
if __name__=='__main__': unittest.main(verbosity=2)
