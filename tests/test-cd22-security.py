#!/usr/bin/env python3
"""Focused CD2.2 security regression tests for DNS API and operation lock."""
import importlib.util
import os
from pathlib import Path
import stat
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "scripts" / "vpn_dns.py"
SPEC = importlib.util.spec_from_file_location("vpn_dns_cd22", SOURCE)
vpn_dns = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(vpn_dns)

class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.real_fstat = os.fstat

    def tearDown(self):
        self.tmp.cleanup()

    def _root_fstat(self, fd):
        original = self.real_fstat(fd)
        class Proxy:
            def __init__(self, st):
                self._st = st
                self.st_uid = 0
            def __getattr__(self, name):
                return getattr(self._st, name)
        return Proxy(original)

    def test_environment_cannot_redirect_cloudflare_token(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def read(self): return b'{"success":true,"result":[]}'
        seen = {}
        class Opener:
            def open(self, req, timeout):
                seen["url"] = req.full_url
                seen["auth"] = req.get_header("Authorization")
                seen["timeout"] = timeout
                return Response()
        with patch.dict(os.environ, {"VPN_DNS_CF_API_BASE": "https://attacker.invalid"}):
            client = vpn_dns.Cloudflare("secret-token")
            with patch.object(vpn_dns.urllib.request, "build_opener", return_value=Opener()):
                client.request("GET", "/zones")
        self.assertEqual(seen["url"], vpn_dns.API + "/zones")
        self.assertEqual(seen["auth"], "Bearer secret-token")
        self.assertEqual(seen["timeout"], 12)

    def test_cloudflare_redirect_is_refused_without_replaying_bearer_token(self):
        observed = {}
        class Opener:
            def __init__(self, handlers): self.handlers = handlers
            def open(self, req, timeout):
                observed.setdefault("requests", []).append((req.full_url, req.get_header("Authorization")))
                handler = next(h for h in self.handlers if isinstance(h, vpn_dns._NoRedirectHandler))
                redirect = handler.redirect_request(
                    req, None, 302, "Found", {}, "https://attacker.invalid/steal"
                )
                observed['redirect_refused'] = redirect is None
                # Model a redirect response with no readable body. The client
                # must preserve the HTTP 302 failure rather than leaking a
                # secondary exception while trying to format the error.
                raise urllib.error.HTTPError(req.full_url, 302, "Found", {}, None)
        def build(*handlers):
            observed["handler_types"] = [type(h).__name__ for h in handlers]
            return Opener(handlers)
        client = vpn_dns.Cloudflare("secret-token")
        with patch.object(vpn_dns.urllib.request, "build_opener", side_effect=build):
            with self.assertRaisesRegex(vpn_dns.DNSError, "HTTP 302"):
                client.request("GET", "/zones")
        self.assertEqual(observed["requests"], [(vpn_dns.API + "/zones", "Bearer secret-token")])
        self.assertTrue(observed["redirect_refused"])
        self.assertEqual(observed["handler_types"], ["_NoRedirectHandler"])

    def test_constructor_rejects_custom_api_endpoint(self):
        with self.assertRaises(TypeError):
            vpn_dns.Cloudflare("secret-token", "https://attacker.invalid")

    def test_token_file_rejects_symlink(self):
        target = self.root / "real-token"
        target.write_text("CF_Token=do-not-read\n")
        target.chmod(0o600)
        link = self.root / "token.env"
        link.symlink_to(target)
        with self.assertRaises(vpn_dns.DNSError):
            vpn_dns.read_token(link)

    def test_token_file_rejects_hard_link(self):
        token = self.root / "token.env"
        token.write_text("CF_Token=secret\n")
        token.chmod(0o600)
        second = self.root / "second-link"
        os.link(token, second)
        with patch.object(vpn_dns.os, "fstat", side_effect=self._root_fstat):
            with self.assertRaisesRegex(vpn_dns.DNSError, "one hard link"):
                vpn_dns.read_token(token)

    def test_token_file_is_read_from_validated_descriptor(self):
        token = self.root / "token.env"
        token.write_text("CF_Token=descriptor-secret\n")
        token.chmod(0o600)
        with patch.object(vpn_dns.os, "fstat", side_effect=self._root_fstat):
            self.assertEqual(vpn_dns.read_token(token), "descriptor-secret")

    def test_lock_rejects_symlink_without_touching_target(self):
        target = self.root / "real"
        target.write_text("sentinel")
        link = self.root / "operation.lock"
        link.symlink_to(target)
        with self.assertRaises(vpn_dns.DNSError):
            vpn_dns.open_operation_lock(link)
        self.assertEqual(target.read_text(), "sentinel")

    def test_lock_accepts_root_owned_private_regular_file(self):
        lock = self.root / "operation.lock"
        lock.touch(mode=0o600)
        lock.chmod(0o600)
        with patch.object(vpn_dns.os, "fstat", side_effect=self._root_fstat):
            handle = vpn_dns.open_operation_lock(lock)
            try:
                self.assertTrue(stat.S_ISREG(self.real_fstat(handle.fileno()).st_mode))
            finally:
                handle.close()

    def test_lock_rejects_insecure_permissions(self):
        lock = self.root / "operation.lock"
        lock.touch()
        lock.chmod(0o644)
        with patch.object(vpn_dns.os, "fstat", side_effect=self._root_fstat):
            with self.assertRaises(vpn_dns.DNSError):
                vpn_dns.open_operation_lock(lock)

if __name__ == "__main__":
    unittest.main(verbosity=2)
