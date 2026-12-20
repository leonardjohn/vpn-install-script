#!/usr/bin/env python3
"""Nonmutating tests of the Debian accounting-only rollout adapter."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

path=Path(__file__).with_name('traffic-debian-meter-pilot.py')
spec=importlib.util.spec_from_file_location('debian_meter',path)
pilot=importlib.util.module_from_spec(spec);spec.loader.exec_module(pilot)
class TestDebianPilot(unittest.TestCase):
    def test_debian_gate(self):
        with patch.object(pilot.platform,'machine',return_value='x86_64'):
            pilot.gate(SimpleNamespace(platform_gate=lambda:None),7000000000000)
    def test_oracle_refused(self):
        with patch.object(pilot.platform,'machine',return_value='aarch64'):
            with self.assertRaises(pilot.Check):pilot.gate(SimpleNamespace(platform_gate=lambda:None),7000000000000)
    def test_invalid_quota(self):
        with patch.object(pilot.platform,'machine',return_value='x86_64'):
            for amount in (0,-1,True,2**63):
                with self.assertRaises(pilot.Check):pilot.gate(SimpleNamespace(platform_gate=lambda:None),amount)
    def test_pinned_loader(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'pilot.py';raw=b'VALUE=42\n';path.write_bytes(raw);path.chmod(0o600)
            self.assertEqual(pilot.load_pilot(path,hashlib.sha256(raw).hexdigest()).VALUE,42)
    def test_bad_digest(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'pilot.py';path.write_text('raise RuntimeError("must NOT execute")\n');path.chmod(0o600)
            with self.assertRaises(pilot.Check):pilot.load_pilot(path,'0'*64)
    def test_unsafe_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'pilot.py';raw=b'VALUE=42\n';path.write_bytes(raw);path.chmod(0o644)
            with self.assertRaises(pilot.Check):pilot.load_pilot(path,hashlib.sha256(raw).hexdigest())
    def test_symlink_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'pilot.py';target=Path(d)/'target';target.write_text('VALUE=42');path.symlink_to(target)
            with self.assertRaises(OSError):pilot.load_pilot(path)
    def test_unexpected_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            p=SimpleNamespace(DATA=Path(d));u=SimpleNamespace(safe_dir=lambda path:None)
            with self.assertRaises(pilot.Check):pilot.check_private(p,u)
    def test_private_files(self):
        with tempfile.TemporaryDirectory() as d:
            p=SimpleNamespace(DATA=Path(d))
            for name in ('lock','usage.json','port-meter.json'):
                (p.DATA/name).touch()
            u=SimpleNamespace(safe_dir=lambda path:None,regular=lambda path,private:(b'',SimpleNamespace(st_gid=0,st_mode=0o100600)))
            pilot.check_private(p,u)
            u.regular=lambda path,private:(b'',SimpleNamespace(st_gid=0,st_mode=0o100644))
            with self.assertRaises(pilot.Check):pilot.check_private(p,u)
if __name__=='__main__':unittest.main()
