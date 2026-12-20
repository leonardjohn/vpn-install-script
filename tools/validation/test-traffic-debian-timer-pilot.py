#!/usr/bin/env python3
"""Non-mutating regression checks for the CD4.5.7D rollout adapter."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import sys
import stat
import tempfile
import unittest
from unittest.mock import Mock,patch

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod
pilot=module('timer_pilot',HERE/'traffic-debian-timer-pilot.py')
usage=module('test_usage',ROOT/'tools/traffic/usage.py')
TOKEN='ab'*32
ORIGINAL=('\n'.join(f'    location = /{TOKEN}/{name} {{ alias /etc/vpn-deploy/subscriptions/{name}; default_type text/plain; }}' for name in usage.PROFILES)+'\n').encode()
MIN={'upload':10,'download':20}
LEDGER={'upload':30,'download':40,'quota':1000}
class TestTimer(unittest.TestCase):
    def value(self,raw):return pilot.header_value(usage,raw,ORIGINAL,TOKEN,LEDGER,MIN)
    def rendered(self,v):return usage.render(ORIGINAL.decode(),TOKEN,v).encode()
    def test_current(self):
        v='upload=30; download=40; total=1000'
        self.assertEqual(self.value(self.rendered(v)),v)
    def test_prior_snapshot_valid(self):
        v='upload=10; download=20; total=1000'
        self.assertEqual(self.value(self.rendered(v)),v)
    def test_wrong_allowance(self):
        with self.assertRaises(pilot.Check):self.value(self.rendered('upload=30; download=40; total=999'))
    def test_decreasing(self):
        with self.assertRaises(pilot.Check):self.value(self.rendered('upload=9; download=20; total=1000'))
    def test_exceeds_ledger(self):
        with self.assertRaises(pilot.Check):self.value(self.rendered('upload=31; download=40; total=1000'))
    def test_missing(self):
        with self.assertRaises(pilot.Check):self.value(ORIGINAL)
    def test_mismatch(self):
        raw=self.rendered('upload=30; download=40; total=1000')
        with self.assertRaises(pilot.Check):self.value(raw.replace(b'upload=30',b'upload=29',1))
    def test_unrelated_edit(self):
        with self.assertRaises(pilot.Check):self.value(self.rendered('upload=30; download=40; total=1000')+b'# foreign\n')
    def test_policy_and_gate_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);data=base/'data';data.mkdir()
            p=SimpleNamespace(DATA=data)
            with patch.object(pilot,'UNIT_ROOT',base):
                pilot.enforcement_absent(p)
                for n in ('quota-policy.json','quota-journal.json','quota.blocked','meter.retired'):
                    f=data/n;f.symlink_to('/nonexistent')
                    with self.assertRaises(pilot.Check):pilot.enforcement_absent(p)
                    f.unlink()
                gate=base/'xray.service.d';gate.mkdir();(gate/'90-vpn-toolkit-traffic-quota.conf').touch()
                with self.assertRaises(pilot.Check):pilot.enforcement_absent(p)
    def test_completed_current_success_and_stale_refusal(self):
        p=SimpleNamespace(show=lambda *args:dict(ActiveState='inactive',Result='success',ExecMainStatus='0',ExecMainStartTimestamp='mock',ExecMainExitTimestamp='mock'),run=lambda *args:b'100')
        pilot.completed(p,'vpn-traffic-sample.service',100)
        with self.assertRaises(pilot.Check):pilot.completed(p,'vpn-traffic-sample.service',101)
    def test_completed_failed(self):
        p=SimpleNamespace(show=lambda *args:dict(ActiveState='failed',Result='exit-code',ExecMainStatus='1'))
        with self.assertRaises(pilot.Check):pilot.completed(p,'vpn-traffic-publish.service',100)
    def test_platform_refuses_arm(self):
        u=Mock()
        with patch.object(pilot.platform,'machine',return_value='aarch64'),self.assertRaises(pilot.Check):
            pilot.stage(Mock(),Mock(),Mock(),Mock(),u,Mock(),Mock(),Mock(),Mock())
        u.platform_gate.assert_called_once()
    def test_exact_installed_units_and_modules(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);target=base/'target';units=base/'units';src=base/'src'
            for x in (target,units,src):x.mkdir(mode=0o700)
            rootst=SimpleNamespace(st_uid=0,st_gid=0,st_mode=stat.S_IFDIR|0o700)
            for n in pilot.MODULES+pilot.UNITS:
                (src/n).write_bytes(n.encode());((target if n in pilot.MODULES else units)/n).write_bytes(n.encode())
            u=Mock()
            def regular(path,private=False):
                mode=0o700 if path.parent==target else 0o644
                return path.read_bytes(),SimpleNamespace(st_gid=0,st_mode=stat.S_IFREG|mode)
            u.regular.side_effect=regular
            p=Mock()
            def show(name,*props):
                if props==('NextElapseUSecRealtime',):return {'NextElapseUSecRealtime':'future'}
                return dict(LoadState='loaded',FragmentPath=str(units/name),DropInPaths='',ActiveState='active' if name.endswith('.timer') else 'inactive',UnitFileState='enabled' if name.endswith('.timer') else 'static')
            p.show.side_effect=show
            with patch.object(pilot,'TARGET',target),patch.object(pilot,'UNIT_ROOT',units),patch.object(Path,'lstat',return_value=rootst):
                pilot.verify_installed(p,u,src)
                p.run.assert_not_called()
                (target/pilot.MODULES[0]).write_bytes(b'foreign')
                with self.assertRaises(pilot.Check):pilot.verify_installed(p,u,src)
    def test_unsafe_installed_directory_rejected(self):
        u=Mock()
        with patch.object(Path,'lstat',return_value=SimpleNamespace(st_uid=0,st_gid=0,st_mode=stat.S_IFDIR|0o755)),self.assertRaises(pilot.Check):
            pilot.verify_installed(Mock(),u,Path('/unused'))
        u.regular.assert_not_called()
if __name__=='__main__':unittest.main()
