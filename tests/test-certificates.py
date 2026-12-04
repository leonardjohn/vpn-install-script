#!/usr/bin/env python3
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import certificates as cert
from config_reader import parse_env


class CertificateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name)
        self.shared = self.state / 'shared'
        self.shared.mkdir()
        self.inbox = self.state / 'inbox'
        self.inbox.mkdir()
        self.cfg = parse_env(ROOT / 'config/server-ipv4.env.example')
        self.addCleanup(setattr, cert, 'STATE', cert.STATE)
        self.addCleanup(setattr, cert, 'SHARED', cert.SHARED)
        cert.STATE, cert.SHARED = self.state, self.shared
        self.ca = cert.ipv4_cert(self.cfg, self.inbox, True)

    def test_chain_rejects_wrong_ip_key_and_root(self):
        cert.verify(self.inbox, self.cfg, self.ca)
        with self.assertRaises(ValueError):
            cert.verify(self.inbox, {**self.cfg, 'SERVER_ADDRESS': '198.51.100.11'}, self.ca)
        unrelated = self.state / 'other.key'
        cert.run('openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt',
                 'ec_paramgen_curve:P-256', '-out', unrelated)
        unrelated_ca = self.state / 'unrelated-ca.pem'
        cert.run('openssl', 'req', '-new', '-x509', '-newkey', 'ec',
                 '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-sha256',
                 '-days', '10', '-subj', '/CN=Unrelated Test Root',
                 '-keyout', self.state / 'unrelated-ca.key',
                 '-out', unrelated_ca)
        with self.assertRaises(subprocess.CalledProcessError):
            cert.verify(self.inbox, self.cfg, unrelated_ca)
        unrelated.replace(self.inbox / 'private.key')
        with self.assertRaises(ValueError):
            cert.verify(self.inbox, self.cfg, self.ca)
        cert.ipv4_cert(self.cfg, self.inbox, False)
        cert.verify(self.inbox, self.cfg, self.ca)

    def test_domain_apex_and_wildcard(self):
        domain = parse_env(ROOT / 'config/server.env.example')
        base = domain['BASE_DOMAIN']
        req = self.inbox / 'request.csr'
        ext = self.inbox / 'domain.ext'
        cert.run('openssl', 'req', '-new', '-key', self.inbox / 'private.key',
                 '-subj', '/CN=' + base, '-out', req)
        for names, expected in ((f'DNS:{base},DNS:*.{base}', True), (f'DNS:{base}', False)):
            ext.write_text(
                'basicConstraints=critical,CA:FALSE\n'
                'keyUsage=critical,digitalSignature\n'
                'extendedKeyUsage=serverAuth\n'
                'subjectKeyIdentifier=hash\n'
                'authorityKeyIdentifier=keyid,issuer\n'
                'subjectAltName=' + names + '\n'
            )
            cert.run('openssl', 'x509', '-req', '-in', req, '-CA', self.ca,
                     '-CAkey', self.state / 'ipv4-ca.key', '-days', '10',
                     '-extfile', ext, '-out', self.inbox / 'fullchain.pem')
            if expected:
                cert.verify(self.inbox, domain, self.ca)
            else:
                with self.assertRaisesRegex(ValueError, 'SAN'):
                    cert.verify(self.inbox, domain, self.ca)

    def test_real_tls_handshake(self):
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(self.inbox / 'fullchain.pem', self.inbox / 'private.key')
        trusted = ssl.create_default_context(cafile=self.ca)
        for context, identity, valid in (
            (trusted, self.cfg['SERVER_ADDRESS'], True),
            (trusted, '198.51.100.11', False),
            (ssl.create_default_context(), self.cfg['SERVER_ADDRESS'], False),
        ):
            client_sock, server_sock = socket.socketpair()
            client_sock.settimeout(5)
            server_sock.settimeout(5)

            def respond():
                with server_sock:
                    try:
                        with server.wrap_socket(server_sock, server_side=True) as channel:
                            channel.sendall(b'OK')
                    except ssl.SSLError:
                        pass

            thread = threading.Thread(target=respond)
            thread.start()
            try:
                with client_sock:
                    if valid:
                        with context.wrap_socket(client_sock, server_hostname=identity) as tls:
                            self.assertEqual(tls.recv(2), b'OK')
                    else:
                        with self.assertRaises(ssl.SSLCertVerificationError):
                            context.wrap_socket(client_sock, server_hostname=identity)
            finally:
                thread.join(5)

    def test_rotation_and_restart_failure(self):
        calls = []
        fail = False
        real_run = subprocess.run

        def service_runner(args, *rest, **kwargs):
            nonlocal fail
            if args[0] == 'systemctl':
                calls.append(tuple(args[1:]))
                if fail and args[1:3] == ('restart', 'sing-box'):
                    fail = False
                    if kwargs.get('check'):
                        raise subprocess.CalledProcessError(1, args)
                return SimpleNamespace(returncode=0)
            if args[0] == 'nginx':
                return SimpleNamespace(returncode=0)
            return real_run(args, *rest, **kwargs)

        with patch.object(cert.os, 'chown'), patch.object(cert.grp, 'getgrnam',
                return_value=SimpleNamespace(gr_gid=os.getgid())), patch.object(
                    subprocess, 'run', side_effect=service_runner):
            cert.activate(self.inbox, self.cfg, self.ca)
            current = self.shared / 'current'
            original = current.readlink()
            old_key = (current / 'private.key').read_bytes()
            old_chain = (current / 'fullchain.pem').read_bytes()
            calls.clear()
            cert.ipv4_cert(self.cfg, self.inbox, False)
            cert.activate(self.inbox, self.cfg, self.ca)
            self.assertEqual(calls, [])
            # Simulate a due leaf by removing the inbox certificate. The CA stays stable.
            ca_pem = self.ca.read_bytes()
            (self.inbox / 'fullchain.pem').unlink()
            cert.ipv4_cert(self.cfg, self.inbox, False)
            self.assertEqual(self.ca.read_bytes(), ca_pem)
            fail = True
            with self.assertRaises(subprocess.CalledProcessError):
                cert.activate(self.inbox, self.cfg, self.ca)
            self.assertEqual(current.readlink(), original)
            self.assertEqual((current / 'private.key').read_bytes(), old_key)
            self.assertEqual((current / 'fullchain.pem').read_bytes(), old_chain)
            self.assertIn(('restart', 'nginx'), calls)
            cert.activate(self.inbox, self.cfg, self.ca)
            self.assertNotEqual(current.readlink(), original)
            self.assertFalse((self.shared / original).exists())
            self.assertEqual(len(list(self.shared.glob('cert-*'))), 1)


class ConfigurationTests(unittest.TestCase):
    def test_configuration_and_renderer(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for sample in ('server.env.example', 'server-ipv4.env.example'):
                config = ROOT / 'config' / sample
                target = root / sample
                target.mkdir()
                creds = target / 'secrets'
                subprocess.run([sys.executable, ROOT / 'scripts/generate-credentials.py',
                                '--output', creds], check=True, capture_output=True)
                keys = creds / 'credentials.json'
                mock = target / 'xray'
                mock.write_text('#!/bin/sh\nprintf "PrivateKey: %s\\nPassword (PublicKey): %s\\n" '
                                + 'A' * 43 + ' ' + 'B' * 43 + '\n')
                mock.chmod(0o700)
                subprocess.run([sys.executable, ROOT / 'scripts/generate-reality-keys.py',
                                '--credentials', keys, '--xray', mock], check=True, capture_output=True)
                out = target / 'rendered'
                subprocess.run([sys.executable, ROOT / 'scripts/render-configs.py', '--config', config,
                                '--credentials', keys, '--output', out], check=True, capture_output=True)
                subprocess.run([sys.executable, ROOT / 'scripts/render-subscriptions.py', config,
                                keys, out], check=True, capture_output=True)
                cfg = parse_env(config)
                self.assertEqual((out / 'nginx-reality-fallback.conf').exists(), cfg['ADDRESS_MODE'] == 'domain')
                xray = json.loads((out / 'xray-config.json').read_text())
                sing = json.loads((out / 'sing-box-config.json').read_text())
                self.assertEqual(len(xray['inbounds']) + len(sing['inbounds']), 8)
                profile = json.loads((out / 'mihomo.yaml').read_text())
                self.assertEqual(len(profile['proxies']), 8)
                for node in profile['proxies']:
                    self.assertEqual(node['server'], cfg['SERVER_ADDRESS'])
                    self.assertFalse(node.get('skip-cert-verify', False))
                self.assertEqual(profile['proxies'][0]['servername'], cfg['REALITY_SNI'])
                self.assertEqual(profile['proxies'][0]['reality-opts']['support-x25519mlkem768'], True)
                self.assertEqual(profile['proxies'][0]['reality-opts']['public-key'], json.loads(keys.read_text())['reality_public_key'])
                self.assertEqual(profile['proxies'][0]['reality-opts']['short-id'], json.loads(keys.read_text())['reality_short_id'])
                self.assertEqual(len((out / 'shadowrocket.txt').read_text().splitlines()), 8)
                self.assertEqual(len((out / 'v2rayng.txt').read_text().splitlines()), 5)
                for field, invalid in (
                    ('REALITY_SNI', '198.51.100.10'),
                    ('REALITY_SNI', 'foo.example;include'),
                    ('XHTTP_PORT', '22'),
                    ('TLS_CERT_FILE', '/tmp/bad path'),
                ):
                    bad = target / 'bad.env'
                    bad.write_text(re.sub(r'^' + field + r'=.*$', field + '=' + invalid,
                                          config.read_text(), flags=re.M))
                    result = subprocess.run([sys.executable, ROOT / 'scripts/validate-server-config.py',
                                             bad], capture_output=True)
                    self.assertNotEqual(result.returncode, 0, field)


if __name__ == '__main__':
    unittest.main(verbosity=2)
