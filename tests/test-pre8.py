#!/usr/bin/env python3
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'scripts'
sys.path.insert(0, str(SCRIPTS))
import certificates
from config_reader import parse_env

vpn_sub = runpy.run_path(str(SCRIPTS / 'vpn-sub'))
main = vpn_sub['main']
PROTOCOLS = vpn_sub['PROTOCOLS']


class Pre8Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = self.root / 'server.env'
        self.config.write_bytes((ROOT / 'config/server.env.example').read_bytes())
        subprocess.run([sys.executable, SCRIPTS / 'generate-credentials.py',
                        '--output', self.root / 'secrets'], check=True, capture_output=True,
                       timeout=10)
        self.credentials = self.root / 'secrets/credentials.json'
        data = json.loads(self.credentials.read_text())
        data['reality_public_key'] = 'a' * 43
        self.credentials.write_text(json.dumps(data))
        self.original = self.credentials.read_bytes()

    def command(self, *arguments):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            main(arguments, self.root)
        return dict(line.split('\t', 1) for line in output.getvalue().splitlines())

    def test_urls_links_menu_and_credential_preservation(self):
        urls = self.command('urls')
        self.assertEqual(set(urls), {'mihomo', 'shadowrocket', 'v2rayng'})
        token = json.loads(self.original)['subscription_token']
        for key, filename in vpn_sub['PROFILES'].items():
            self.assertEqual(urls[key], f'https://sub-rn.btphost.com:8448/{token}/{filename}')
        links = self.command('links')
        self.assertEqual(tuple(links), PROTOCOLS)
        self.assertEqual(self.command('links', 'reality'), {'reality': links['reality']})
        self.assertIn('sni=web-rn.btphost.com', links['reality'])
        with patch.object(sys.stdin, 'isatty', return_value=True), patch('builtins.input', return_value='1'), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.command(), urls)
        self.config.write_bytes((ROOT / 'config/server-ipv4.env.example').read_bytes())
        self.assertEqual(self.command('urls'), {
            key: f'https://198.51.100.10:8448/{token}/{filename}'
            for key, filename in vpn_sub['PROFILES'].items()
        })
        self.assertIn('allowInsecure=0', self.command('links')['xhttp'])
        self.assertEqual(self.original, self.credentials.read_bytes())

    def test_rejects_an_incorrect_protocol_link_count(self):
        for count in (len(PROTOCOLS) - 1, len(PROTOCOLS) + 1):
            with self.subTest(count=count):
                def malformed_render(cfg, credentials, output):
                    for name in vpn_sub['PROFILES'].values():
                        (output / name).write_text('fixture-link\n' * count)
                with patch.dict(main.__globals__, {'render': malformed_render}):
                    with self.assertRaisesRegex(ValueError, 'protocol link count'):
                        self.command('links')

    def menu(self, *answers):
        output = io.BytesIO()
        with io.TextIOWrapper(output, encoding='utf-8') as stream:
            with patch.object(sys.stdin, 'isatty', return_value=True), \
                    patch('builtins.input', side_effect=answers) as prompt, \
                    contextlib.redirect_stdout(stream), contextlib.redirect_stderr(io.StringIO()):
                main([], self.root)
            self.assertEqual(prompt.call_count, len(answers))
            stream.flush()
            return output.getvalue()

    def test_all_subscription_menu_options(self):
        urls = self.command('urls')
        links = self.command('links')
        for choice, expected in (('1', urls), ('2', links)):
            with self.subTest(choice=choice):
                self.assertEqual(dict(line.split('\t', 1) for line in
                                      self.menu(choice).decode().splitlines()), expected)
        self.assertEqual(self.menu('0'), b'')
        self.assert_terminal_qr(self.menu('3', 'reality'), links['reality'])
        single = self.root / 'menu-png'
        self.menu('4', 'trojan', str(single))
        self.assertEqual(set(file.name for file in single.iterdir()), {'trojan.png'})
        self.assert_private_export(single)
        self.assertEqual(self.decode_qr(single / 'trojan.png'), links['trojan'])
        bundle = self.root / 'menu-export'
        self.menu('5', str(bundle))
        self.assert_qr_export(bundle, urls, links)

    def assert_private_export(self, folder):
        self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
        for file in folder.iterdir():
            self.assertTrue(file.is_file() and not file.is_symlink())
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)

    def assert_qr_export(self, target, urls, links):
        combined = {**urls, **links}
        self.assertEqual(set(file.name for file in target.iterdir()),
                         {*vpn_sub['PROFILES'].values(), 'subscription-urls.txt',
                          *(name + '.png' for name in combined)})
        self.assert_private_export(target)
        self.assertEqual((target / 'subscription-urls.txt').read_text().splitlines(),
                         list(urls.values()))
        self.assertEqual((target / 'shadowrocket.txt').read_text().splitlines(), list(links.values()))
        self.assertEqual((target / 'v2rayng.txt').read_text().splitlines(),
                         [links[key] for key in ('reality', 'xhttp', 'shadowsocks', 'trojan', 'vmess')])
        mihomo = json.loads((target / 'mihomo.yaml').read_text())
        self.assertEqual(len(mihomo['proxies']), len(links))
        for name, payload in combined.items():
            self.assertEqual(self.decode_qr(target / (name + '.png')), payload)

    def test_export_permissions_collision_and_ca_scope(self):
        self.config.write_bytes((ROOT / 'config/server-ipv4.env.example').read_bytes())
        (self.root / 'ipv4-ca.pem').write_text('public CA fixture')
        (self.root / 'ipv4-ca.key').write_text('private CA fixture')
        target = self.root / 'export'
        main(['export', str(target)], self.root)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
        self.assertEqual(set(file.name for file in target.iterdir()),
                         {*vpn_sub['PROFILES'].values(), 'subscription-urls.txt', 'ipv4-ca.pem'})
        for file in target.iterdir():
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            main(['export', str(target)], self.root)
        alias = self.root / 'alias'
        alias.symlink_to(target)
        with self.assertRaises(FileExistsError):
            main(['export', str(alias)], self.root)
        existing = self.root / 'existing-file'
        existing.write_bytes(b'keep this file')
        broken = self.root / 'dangling-symlink'
        broken.symlink_to(self.root / 'missing')
        for path in (existing, broken, alias):
            with self.subTest(path=path.name), self.assertRaises(FileExistsError):
                main(['png', 'reality', str(path)], self.root)
        self.assertEqual(existing.read_bytes(), b'keep this file')
        self.assertTrue(broken.is_symlink())
        self.assertFalse(broken.exists())
        self.assertEqual(alias.readlink(), target)
        self.assertEqual(self.original, self.credentials.read_bytes())

    def test_png_and_terminal_qr_payloads(self):
        urls, links = self.command('urls'), self.command('links')
        target = self.root / 'qrs'
        main(['export', str(target), '--qr'], self.root)
        self.assert_qr_export(target, urls, links)
        single = self.root / 'single'
        main(['png', 'mihomo', str(single)], self.root)
        self.assertEqual(self.decode_qr(single / 'mihomo.png'), urls['mihomo'])
        terminal = io.TextIOWrapper(io.BytesIO(), encoding='utf-8')
        with contextlib.redirect_stdout(terminal):
            main(['qr', 'reality'], self.root)
        self.assert_terminal_qr(terminal.buffer.getvalue(), links['reality'])

    def assert_terminal_qr(self, output, payload):
        rows = output.decode().splitlines()
        upper_lower = {' ': (0, 0), '▀': (255, 0), '▄': (0, 255), '█': (255, 255)}
        grid = []
        for row in rows:
            for half in range(2):
                grid.append(bytes(upper_lower[char][half] for char in row))
        # Expand each terminal module to a 6x6 grayscale block for the scanner.
        pixels = b''.join(bytes(value for value in line for _ in range(6)) * 6 for line in grid)
        pgm = self.root / 'terminal.pgm'
        pgm.write_bytes(f'P5\n{len(grid[0]) * 6} {len(grid) * 6}\n255\n'.encode() + pixels)
        self.assertEqual(self.decode_qr(pgm), payload)

    def decode_qr(self, path):
        result = subprocess.run(['zbarimg', '--quiet', '--raw', path], check=True,
                                capture_output=True, text=True)
        return result.stdout.removesuffix('\n')

    def test_interactive_install_configurations_and_abort(self):
        prompts = {
            'domain': ['domain', 'example.com', 'vpn.example.com', 'tls.example.com',
                       'sub.example.com', 'admin@example.com', '',
                       'web.example.com', '', 'bbr', 'yes'],
            'ipv4': ['ipv4', '8.8.8.8', 'tls.example.com', 'www.example.com', '',
                     '', 'yes'],
        }
        for mode, answers in prompts.items():
            path = self.root / mode
            result = self.interactive(answers, path)
            self.assertEqual(result.returncode, 0, result.stderr)
            cfg = parse_env(path)
            self.assertEqual(cfg['ADDRESS_MODE'], mode)
            self.assertEqual(cfg['TLS_CERT_HOST'], 'tls.example.com')
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(cfg['TCP_CONGESTION_CONTROL'], 'bbr' if mode == 'domain' else 'default')
        bad = ['ipv4', '192.168.1.1']
        self.assertNotEqual(self.interactive(bad, self.root / 'bad').returncode, 0)
        bad = prompts['ipv4'].copy()
        bad[3] = '1.1.1.1'
        self.assertNotEqual(self.interactive(bad, self.root / 'bad-sni').returncode, 0)
        bad = prompts['domain'].copy()
        bad[3] = 'off-zone.example.net'
        self.assertNotEqual(self.interactive(bad, self.root / 'bad-tls').returncode, 0)
        bad = prompts['domain'].copy()
        bad[8] = 'off-zone.example.net'
        self.assertNotEqual(self.interactive(bad, self.root / 'bad-local').returncode, 0)
        answers = prompts['ipv4'][:-1] + ['no']
        self.assertIn('cancelled', self.interactive(answers, self.root / 'cancel').stderr)

    def interactive(self, answers, path):
        try:
            env = os.environ.copy()
            env['VPN_INSTALL_PRESET'] = 'interactive'

            return subprocess.run(
                [sys.executable, SCRIPTS / 'interactive-install.py', path],
                input='\n'.join(answers) + '\n',
                text=True,
                capture_output=True,
                timeout=10,
                env=env,
            )
        except subprocess.TimeoutExpired as error:
            self.fail(
                f'Interactive installer fixture {path.name!r} exceeded 10 seconds. '
                f'Last output: {error.stdout!r} {error.stderr!r}'
            )


    def test_acme_digest_is_pinned_and_not_an_operator_setting(self):
        self.assertEqual(certificates.ACME_SHA256,
                         '1b674f31aab8844e0ed770d4a5907a777d259f58b476c5f9334cc846832081e7')
        config_text = (ROOT / 'config/server.env.example').read_text()
        self.assertNotIn('ACME_SHA256=', config_text)
        validator = (SCRIPTS / 'validate-server-config.py').read_text()
        self.assertNotIn("digest = get('ACME_SHA256')", validator)

    def test_racknerd_token_file_rejects_symlinks_and_broad_permissions(self):
        namespace = runpy.run_path(str(SCRIPTS / 'interactive-install.py'))
        checker = namespace['collect'].__globals__['valid_cloudflare_file']
        target = self.root / 'token.env'
        target.write_text('CF_Token=' + 'a' * 40 + '\n')
        target.chmod(0o644)
        self.assertFalse(checker(target))
        target.chmod(0o600)
        link = self.root / 'token-link.env'
        link.symlink_to(target)
        self.assertFalse(checker(link))

    def test_racknerd_preset_is_noninteractive_when_token_file_is_valid(self):
        namespace = runpy.run_path(str(SCRIPTS / 'interactive-install.py'))
        namespace['collect'].__globals__['valid_cloudflare_file'] = lambda path: True
        destination = self.root / 'auto-server.env'
        with patch.dict(os.environ, {'VPN_INSTALL_PRESET': 'racknerd'}), \
             patch('os.uname', return_value=type('Uname', (), {'nodename': 'racknerd-test'})()):
            namespace['collect'](ROOT, destination)
        cfg = parse_env(destination)
        self.assertEqual(cfg['BASE_DOMAIN'], 'btphost.com')
        self.assertEqual(cfg['SERVER_ADDRESS'], 'reality-rn.btphost.com')
        self.assertEqual(cfg['TLS_CERT_HOST'], 'web-rn.btphost.com')
        self.assertEqual(cfg['SUBSCRIPTION_HOST'], 'sub-rn.btphost.com')
        self.assertEqual(cfg['SUBSCRIPTION_PORT'], '8448')
        self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)

    def test_ipv4_dns_identity_and_reality_target_probe(self):
        cfg = parse_env(ROOT / 'config/server-ipv4.env.example')
        cfg['TLS_CERT_HOST'] = 'verified.example.com'
        with patch.object(certificates, 'STATE', self.root):
            ca = certificates.ipv4_cert(cfg, self.root, True)
            certificates.verify(self.root, cfg, ca)
            with self.assertRaises(ValueError):
                certificates.verify(self.root, {**cfg, 'TLS_CERT_HOST': 'wrong.example.com'}, ca)
        cases = (
            ('valid', 'h2', cfg['TLS_CERT_HOST'], ca, 0, b''),
            ('invalid hostname', 'h2', 'wrong.example.com', ca, 1, b'verified TLS'),
            ('untrusted chain', 'h2', cfg['TLS_CERT_HOST'], None, 1, b'verified TLS'),
            ('unsupported ALPN', 'http/1.1', cfg['TLS_CERT_HOST'], ca, 1, b''),
            ('absent ALPN', None, cfg['TLS_CERT_HOST'], ca, 1, b'HTTP/2'),
            ('TLS 1.2 only', 'h2', cfg['TLS_CERT_HOST'], ca, 1, b'verified TLS'),
        )
        for label, alpn, hostname, trust, code, diagnostic in cases:
            with self.subTest(label=label):
                self.assert_reality_handshake(
                    alpn, hostname, trust, code, diagnostic, tls12_only=label == 'TLS 1.2 only'
                )

    def reality_probe(self, target, hostname, ca, timeout):
        # Use a PATH that deliberately lacks timeout, gtimeout, and other shell tools.
        commands = self.root / 'probe-bin'
        if not commands.exists():
            commands.mkdir()
            (commands / 'python3').symlink_to(sys.executable)
            openssl = shutil.which('openssl')
            self.assertIsNotNone(openssl)
            (commands / 'openssl').symlink_to(openssl)
        env = {**os.environ, 'PATH': str(commands)}
        if ca is not None:
            env['SSL_CERT_FILE'] = str(ca)
        return subprocess.run(['/bin/bash', SCRIPTS / 'check-reality-target.sh',
                               target, hostname], capture_output=True, env=env, timeout=timeout)

    def assert_reality_handshake(self, alpn, hostname, ca, code, diagnostic, *, tls12_only):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        target = f'127.0.0.1:{port}'
        args = ['openssl', 's_server', '-accept', target, '-quiet',
                '-cert', self.root / 'fullchain.pem', '-key', self.root / 'private.key']
        if tls12_only:
            args.append('-tls1_2')
        if alpn is not None:
            args.extend(['-alpn', alpn])
        with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as server:
            try:
                for _ in range(100):
                    try:
                        with socket.create_connection(('127.0.0.1', port), timeout=0.1):
                            break
                    except ConnectionRefusedError:
                        time.sleep(0.02)
                else:
                    self.fail('TLS test server did not listen')
                check = self.reality_probe(target, hostname, ca, timeout=5)
                if code:
                    self.assertNotEqual(check.returncode, 0)
                    self.assertIn(diagnostic, check.stderr)
                else:
                    self.assertEqual(check.returncode, 0, check.stderr)
            finally:
                server.terminate()

    def test_reality_target_enforces_twenty_second_timeout(self):
        print('\n  Waiting for the production 20-second probe deadline.', file=sys.stderr, flush=True)
        # The listening socket accepts a TCP handshake but never responds to TLS.
        with socket.socket() as stalled:
            stalled.bind(('127.0.0.1', 0))
            stalled.listen()
            target = f'127.0.0.1:{stalled.getsockname()[1]}'
            started = time.monotonic()
            result = self.reality_probe(target, 'verified.example.com', None, timeout=27)
            elapsed = time.monotonic() - started
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'timed out after 20 seconds', result.stderr)
        self.assertGreaterEqual(elapsed, 19.5)
        self.assertLess(elapsed, 27)


if __name__ == '__main__':
    unittest.main(verbosity=2)
