#!/usr/bin/env python3
"""Regression test for Mihomo REALITY ML-KEM compatibility output."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from config_reader import parse_env

class MihomoMLKEMTests(unittest.TestCase):
    def test_domain_and_ipv4_profiles_enable_mlkem_without_disabling_tls_verification(self):
        for sample in ('server.env.example', 'server-ipv4.env.example'):
            with self.subTest(mode=sample), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                cfg_path = ROOT / 'config' / sample
                sec = {
                    'vless_reality_uuid': '11111111-1111-4111-8111-111111111111',
                    'vless_xhttp_uuid': '22222222-2222-4222-8222-222222222222',
                    'reality_public_key': 'A' * 43,
                    'reality_short_id': '0123456789abcdef',
                    'anytls_password': 'a', 'hysteria2_password': 'b',
                    'tuic_uuid': '33333333-3333-4333-8333-333333333333',
                    'tuic_password': 'c', 'shadowsocks_password': 'd',
                    'trojan_password': 'e', 'vmess_uuid': '44444444-4444-4444-8444-444444444444',
                }
                sec_path = work / 'credentials.json'
                sec_path.write_text(json.dumps(sec))
                subprocess.run([sys.executable, ROOT / 'scripts/render-subscriptions.py',
                                cfg_path, sec_path, work], check=True)
                profile = json.loads((work / 'mihomo.yaml').read_text())
                self.assertEqual(len(profile['proxies']), 8)
                reality = profile['proxies'][0]
                self.assertEqual(reality['type'], 'vless')
                self.assertEqual(reality['client-fingerprint'], 'chrome')
                self.assertEqual(reality['reality-opts']['support-x25519mlkem768'], True)
                self.assertEqual(reality['reality-opts']['public-key'], sec['reality_public_key'])
                self.assertEqual(reality['reality-opts']['short-id'], sec['reality_short_id'])
                self.assertFalse(reality.get('skip-cert-verify', False))
                for node in profile['proxies'][1:]:
                    if node['type'] != 'ss':
                        self.assertFalse(node.get('skip-cert-verify', False))
                self.assertEqual(len((work / 'shadowrocket.txt').read_text().splitlines()), 8)
                self.assertEqual(len((work / 'v2rayng.txt').read_text().splitlines()), 5)

if __name__ == '__main__':
    unittest.main(verbosity=2)
