#!/usr/bin/env python3
"""CD4.9 source integration checks. No system or remote host writes."""
from pathlib import Path
import hashlib
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


def run(*argv):
    return subprocess.run(argv, cwd=ROOT, text=True, capture_output=True, check=True).stdout


class TestSSHIntegration(unittest.TestCase):
    def test_accepted_runtime_bytes(self):
        pins = {
            "scripts/vpnctl": "a105db5adf6f0c4d2f40c691ea0a710ec496a2ec139ad257d36fd401b12855aa",
            "scripts/vpnctl.cd338-ssh-pq": "594b6d3ce331be032d83af7f4f1ca142d6c9b982af255e0f7ffebe55624f690e",
            "scripts/ssh_pq.py": "077719511d8bb6c6b74198d8f64187f6c023db99973391161d3f98c6207ba732",
            "tools/lifecycle/ssh_fleet.py": "d92ccc82ea31884a30bb5995c53d777283012e2d9380858689b23fdfa9148d71",
            "tools/lifecycle/install_ssh_cli.py": "2d4f6382466a08b58b1f7af17710a77932a5582632be1e75e446b44bd98bcb52",
        }
        for name, expected in pins.items():
            self.assertEqual(hashlib.sha256((ROOT/name).read_bytes()).hexdigest(), expected, name)

    def test_fleet_dispatcher_help(self):
        self.assertIn("--ssh-check", run("bash","vpn-toolkit.sh","--help"))
        self.assertIn("--traffic", run("bash","vpn-toolkit.sh","--help"))
        self.assertIn("aliases", run("bash","vpn-toolkit.sh","--ssh-check","--help"))
        self.assertIn("aliases", run("bash","scripts/vpn-fleet","ssh-check","--help"))

    def test_current_and_legacy_wrapper_help(self):
        current = run("bash","scripts/vpnctl","--help")
        legacy = run("bash","scripts/vpnctl.cd338-ssh-pq","--help")
        self.assertIn("traffic <action>", current)
        self.assertIn("ssh <action>", current)
        self.assertNotIn("traffic <action>", legacy)
        self.assertIn("ssh <action>", legacy)

    def test_fresh_installer_only_stages_helper(self):
        script = (ROOT/"install.sh").read_text()
        lines = [line for line in script.splitlines() if "ssh_pq" in line]
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith('install -m 0600 '))
        self.assertIn('ssh_pq.py} "$STATE/scripts/"', lines[0])
        self.assertNotIn("ssh_pq", (ROOT/"install-vpn.sh").read_text())
        self.assertNotIn("ssh_pq", (ROOT/"tools/lifecycle/deploy_vpn.py").read_text())

    def test_health_advisory_preserves_core_exit(self):
        current = (ROOT/"scripts/vpnctl").read_text()
        health = current[current.index("  health)\n"):current.index("  logs)\n")]
        self.assertIn('ssh_pq.py" check ||', health)
        # Advisory failure never contributes to rc.
        self.assertIn('printf \'WARN SSH PQ configuration check did not pass;', health)
        self.assertIn('exit "$rc"', health)
        self.assertNotIn('ssh_pq.py" pq ', health)

    def test_cli_installer_has_explicit_write_gate(self):
        usage = run("python3","-I","-B","tools/lifecycle/install_ssh_cli.py","--help")
        self.assertIn("--preflight", usage)
        self.assertIn("--confirm-install", usage)
        self.assertIn("--restore-cli", usage)


if __name__ == "__main__":
    unittest.main(verbosity=2)
