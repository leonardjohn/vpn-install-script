#!/usr/bin/env python3
"""Local guard/ledger tests only; no host services or firewall accessed."""
import contextlib
import importlib.util
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock,patch

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod

w=load('live',Path(__file__).with_name('traffic-debian-live-sample.py'))
p=load('pilot',Path(__file__).with_name('traffic-meter-pilot.py'))
def ledger():
    return dict(interface='eth0',quota=7*10**12,source='vpn-ports',period='monthly',expiry=0,
                started=1,month='2026-12',boot='uuid',ifindex=2,rx=10,tx=20,
                upload=0,download=0,last_sample=1,discontinuities=0)
class Test(unittest.TestCase):
    def test_exact_positive(self):
        a=ledger();b=dict(a,rx=20,tx=50,upload=10,download=30,last_sample=3)
        self.assertEqual(w.positive_delta(p,a,b),(10,30))
    def test_idle_and_one_direction_rejected(self):
        a=ledger()
        for b in (a,dict(a,rx=20,upload=10,last_sample=2)):
            with self.assertRaises(w.Check):w.positive_delta(p,a,b)
    def test_wrong_delta_and_discontinuity(self):
        a=ledger()
        for b in (dict(a,rx=20,tx=30,upload=8,download=10),
                  dict(a,rx=20,tx=30,upload=10,download=10,discontinuities=1),
                  dict(a,rx=20,tx=30,upload=10,download=10,month='2027-01')):
            with self.assertRaises(p.Check):w.positive_delta(p,a,b)
    def test_only_prior_renewal_check_ignored(self):
        w.check_pilot_baseline(p,{'host':1,'renewal':2},{'host':1,'renewal':3})
        with self.assertRaises(p.Check):
            w.check_pilot_baseline(p,{'host':1,'renewal':2},{'host':2,'renewal':3})
    def test_private_path(self):
        b=Mock()
        self.assertEqual(w.secure_evidence(Path('/root/vpn-cd457b-ab_12'),r'/root/vpn-cd457b-[A-Za-z0-9_]+',b),Path('/root/vpn-cd457b-ab_12'))
        for name in ('/tmp/elsewhere','/root/vpn-cd457b-../x'):
            with self.assertRaises(w.Check):
                w.secure_evidence(Path(name),r'/root/vpn-cd457b-[A-Za-z0-9_]+',b)
        b.private_dir.assert_called_once()
    def mocks(self):
        a=ledger();b=dict(a,rx=20,tx=50,upload=10,download=30,last_sample=2)
        u=Mock();u.locked.return_value=contextlib.nullcontext();u.read_state.side_effect=[a,b]
        u.month.return_value=a['month'];u.advance.return_value=b
        m=Mock();m.parse_counters.return_value=(20,50)
        owner=Mock();owner.ledger_shape.side_effect=p.ledger_shape;owner.exact_delta.side_effect=p.exact_delta
        owner.owned_meter.return_value={'generation':'uuid'}
        owner.TABLE=p.TABLE
        return a,b,u,m,owner
    def test_sample_uses_read_only_native_and_store(self):
        a,b,u,m,o=self.mocks()
        with patch.object(w.Path,'read_text',return_value='2'),patch.object(w.time,'time',return_value=2):
            self.assertEqual(w.existing_sample(o,u,m,'eth0',7*10**12,a),(a,b,{'generation':'uuid'}))
        m.nft.assert_called_once_with('-j','list','table','inet','vpn_toolkit_usage')
        u.store.assert_called_once_with(b);u.advance.assert_called_once_with(a,('uuid',2,20,50),2)
        u.main.assert_not_called();m.read.assert_not_called()
    def test_missing_meter_no_store(self):
        a,b,u,m,o=self.mocks();o.owned_meter.side_effect=p.Check('missing')
        with self.assertRaises(p.Check):w.existing_sample(o,u,m,'eth0',7*10**12,a)
        u.store.assert_not_called();m.nft.assert_not_called()
    def test_decreasing_counter_no_store(self):
        a,b,u,m,o=self.mocks();m.parse_counters.return_value=(9,50)
        with patch.object(w.Path,'read_text',return_value='2'),self.assertRaises(w.Check):
            w.existing_sample(o,u,m,'eth0',7*10**12,a)
        u.store.assert_not_called()
    def test_changed_generation_no_store(self):
        a,b,u,m,o=self.mocks();o.owned_meter.side_effect=[{'generation':'uuid'},{'generation':'other'}]
        with patch.object(w.Path,'read_text',return_value='2'),self.assertRaises(w.Check):
            w.existing_sample(o,u,m,'eth0',7*10**12,a)
        u.store.assert_not_called()
    def test_month_change_no_store(self):
        a,b,u,m,o=self.mocks();u.month.return_value='2027-01'
        with patch.object(w.Path,'read_text',return_value='2'),self.assertRaises(w.Check):
            w.existing_sample(o,u,m,'eth0',7*10**12,a)
        u.store.assert_not_called()
    def test_concurrent_ledger_no_store(self):
        a,b,u,m,o=self.mocks()
        with self.assertRaises(w.Check):
            w.existing_sample(o,u,m,'eth0',7*10**12,b)
        u.store.assert_not_called();m.nft.assert_not_called()
    def test_gate_rejects_arm(self):
        u=Mock()
        with patch.object(w.platform,'machine',return_value='aarch64'),self.assertRaises(w.Check):
            w.run_stage(p,Mock(),u,Mock(),Mock(),Mock(interface='eth0'))
        u.platform_gate.assert_called_once()
    def test_wrong_private_file_mode(self):
        import tempfile
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            dir=Path(tmp)
            for n in ('lock','usage.json','port-meter.json'):(dir/n).touch()
            u=Mock();u.regular.return_value=(b'',SimpleNamespace(st_uid=0,st_gid=0,st_mode=0o100644))
            owner=Mock(DATA=dir)
            with self.assertRaises(w.Check):w.check_private(owner,u)
    def test_extra_private_file_rejected(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            dir=Path(tmp)
            (dir/'quota-policy.json').touch()
            u=Mock()
            with self.assertRaises(w.Check):w.check_private(Mock(DATA=dir),u)
            u.regular.assert_not_called()
if __name__=='__main__':unittest.main(verbosity=2)
