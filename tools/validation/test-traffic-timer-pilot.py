#!/usr/bin/env python3
"""Non-mutating regression checks for the CD4.5.6A rollout adapter."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod
pilot=module('timer_pilot',HERE/'traffic-timer-pilot.py')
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
if __name__=='__main__':unittest.main()
