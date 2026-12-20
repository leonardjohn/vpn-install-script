#!/usr/bin/env python3
"""Unprivileged tests of the pilot guards; no native service or nft mutation."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock,patch
spec=importlib.util.spec_from_file_location('pilot',Path(__file__).with_name('traffic-meter-pilot.py'))
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)

def ledger():
    return dict(source='vpn-ports',interface='enp0s6',period='monthly',quota=10**13,expiry=0,
                started=1,month='2026-12',boot='uuid',ifindex=2,rx=10,tx=20,upload=0,download=0,
                last_sample=1,discontinuities=0)

class Test(unittest.TestCase):
    def test_quota(self):
        self.assertEqual(p.quota_bytes(10**13),10**13)
        for value in (0,-1,2**63,True,'100'):
            with self.assertRaises(p.Check):p.quota_bytes(value)
    def test_table_inventory(self):
        raw=json.dumps({'nftables':[{'metainfo':{}},{'table':{'family':'inet','name':'firewalld'}},
                                     {'table':{'family':'inet','name':'vpn_toolkit_usage'}}]}).encode()
        self.assertEqual(p.parse_tables(raw),[('inet','firewalld'),p.TABLE])
        with patch.object(p,'run',side_effect=[raw,b'table inet firewalld {}']) as r:
            self.assertEqual(p.other_tables(),{'inet/firewalld':p.sha(b'table inet firewalld {}')})
            r.assert_called_with('nft','-s','list','table','inet','firewalld')
            self.assertEqual(r.call_count,2)
    def test_foreign_name_rejected(self):
        for name in ('x;flush ruleset','abc def',''):
            with self.assertRaises(p.Check):p.parse_tables(json.dumps({'nftables':[{'table':{'family':'inet','name':name}}]}).encode())
    def test_duplicate_name_rejected(self):
        table={'table':{'family':'inet','name':'firewalld'}}
        with self.assertRaises(p.Check):p.parse_tables(json.dumps({'nftables':[table,table]}).encode())
    def test_non_meter_changes_refused(self):
        p.compare({'firewall':{'ip/filter':'a'}},{'firewall':{'ip/filter':'a'}})
        with self.assertRaises(p.Check):p.compare({'firewall':{'ip/filter':'a'}},{'firewall':{'ip/filter':'b'}})
    def test_delta(self):
        a=ledger();b=dict(a,rx=110,tx=220,upload=100,download=200,last_sample=4)
        p.exact_delta(a,b);p.exact_delta(a,a)
        for changed in (dict(b,upload=99),dict(b,month='2027-01'),dict(b,discontinuities=1),
                        dict(b,rx=9),dict(b,ifindex=3),dict(b,last_sample=0)):
            with self.assertRaises(p.Check):p.exact_delta(a,changed)
    def test_ledger_config(self):
        a=ledger();p.ledger_shape(a,'enp0s6',10**13)
        for changed in (dict(a,source='interface'),dict(a,period='lifetime'),dict(a,quota=1),dict(a,expiry=1),dict(a,discontinuities=1)):
            with self.assertRaises(p.Check):p.ledger_shape(changed,'enp0s6',10**13)
    def test_action_allowlist(self):
        usage=Mock();usage.main.return_value=0
        before=sys.argv[:]
        p.cli(usage,'sample')
        p.cli(usage,'init','--source','vpn-ports','--interface','enp0s6','--quota-bytes','10000000000000','--period','monthly','--apply')
        self.assertEqual(sys.argv,before)
        for args in [('publish','--apply'),('remove-meter','--apply'),('configure','--apply'),('ensure-meter',),
                     ('init','--source','interface','--interface','enp0s6','--quota-bytes','1','--period','monthly','--apply')]:
            with self.assertRaises(p.Check):p.cli(usage,*args)
        self.assertEqual(usage.main.call_count,2)
    def test_cli_failure(self):
        usage=Mock();usage.main.return_value=1;before=sys.argv[:]
        with self.assertRaises(p.Check):p.cli(usage,'sample')
        self.assertEqual(sys.argv,before)
    def test_pinned_file_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'x';path.write_bytes(b'test')
            self.assertEqual(p.read_pinned(path,hashlib.sha256(b'test').hexdigest()),b'test')
            with self.assertRaises(p.Check):p.read_pinned(path,'0'*64)
            link=Path(tmp)/'symlink';link.symlink_to(path)
            with self.assertRaises(OSError):p.read_pinned(link,hashlib.sha256(b'test').hexdigest())
    def test_renewal_window(self):
        health=Mock()
        health.show.side_effect=[{'ActiveState':'inactive'},{'NextElapseUSecRealtime':'future'}]
        with patch.object(p,'run',return_value=b'2000\n'),patch.object(p.time,'time',return_value=1000):
            p.renewal_window(health,900)
        health.show.side_effect=[{'ActiveState':'inactive'},{'NextElapseUSecRealtime':'near'}]
        with patch.object(p,'run',return_value=b'1050\n'),patch.object(p.time,'time',return_value=1000):
            with self.assertRaises(p.Check):p.renewal_window(health,120)
        health.show.side_effect=[{'ActiveState':'active'}]
        with self.assertRaises(p.Check):p.renewal_window(health,120)
if __name__=='__main__':unittest.main(verbosity=2)
