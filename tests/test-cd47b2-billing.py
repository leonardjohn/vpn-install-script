#!/usr/bin/env python3
import datetime as dt
import importlib.util
import json
from pathlib import Path
import subprocess
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('billing',ROOT/'tools/lifecycle/billing_cycle.py')
b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
GEN='11111111-1111-1111-1111-111111111111'
OTHER='22222222-2222-2222-2222-222222222222'
def ts(text):return int(dt.datetime.fromisoformat(text).timestamp())

class Tests(unittest.TestCase):
    def test_december20_exact(self):
        p=b.policy(1500000000000,20,'UTC')
        a,z=b.bounds(p,ts('2026-12-20T00:00:00+00:00'))
        self.assertEqual(a,ts('2026-12-20T00:00:00+00:00'))
        self.assertEqual(z,ts('2027-01-20T00:00:00+00:00'))
    def test_before_reset(self):
        a,z=b.bounds(b.policy(1,20,'UTC'),ts('2026-12-19T23:59:59+00:00'))
        self.assertEqual((a,z),(ts('2026-11-20T00:00:00+00:00'),ts('2026-12-20T00:00:00+00:00')))
    def test_gcp_calendar_month(self):
        p=b.policy(200000000000,1,'UTC')
        self.assertEqual(b.bounds(p,ts('2026-12-20T12:00:00+00:00')),
                         (ts('2026-12-01T00:00:00+00:00'),ts('2027-01-01T00:00:00+00:00')))
    def test_dst_boundary_timezone_not_fixed_offset(self):
        p=b.policy(1,20,'America/New_York')
        a,z=b.bounds(p,ts('2026-02-21T00:00:00+00:00'))
        self.assertEqual(a,ts('2026-02-20T05:00:00+00:00'))
        self.assertEqual(z,ts('2026-03-20T04:00:00+00:00'))
    def test_non_utc_midnight(self):
        a,z=b.bounds(b.policy(1,20,'Asia/Shanghai'),ts('2026-12-19T16:00:00+00:00'))
        self.assertEqual(a,ts('2026-12-19T16:00:00+00:00'))
        self.assertEqual(z,ts('2027-01-19T16:00:00+00:00'))
    def test_february(self):
        self.assertEqual(b.bounds(b.policy(1,20,'UTC'),ts('2028-02-29T12:00:00+00:00'))[1],
                         ts('2028-03-20T00:00:00+00:00'))
    def test_invalid_timezone_and_day(self):
        for zone in ('','PENDING','../UTC','/etc/localtime','America/No_Such_Zone'):
            with self.assertRaises(ValueError):b.policy(1,20,zone)
        for day in (0,29,31,True):
            with self.assertRaises(ValueError):b.policy(1,day,'UTC')
        for quota in (0,-1,True,2**63):
            with self.assertRaises(ValueError):b.policy(quota,20,'UTC')
    def test_nonexistent_midnight_refuses(self):
        with self.assertRaises(ValueError):
            b.bounds(b.policy(1,4,'America/Sao_Paulo'),ts('2018-11-05T00:00:00+00:00'))
    def initial(self):
        return b.new_ledger('eth0',b.policy(1500000000000,20,'UTC'),
            (GEN,2,1000,2000),ts('2026-12-19T23:59:00+00:00'))
    def test_zero_baseline_not_provider_usage(self):
        d=self.initial()
        self.assertEqual((d['upload'],d['download']),(0,0))
        self.assertEqual(b.header(d),'upload=0; download=0; total=1500000000000')
    def test_delta_and_no_double_count(self):
        d=self.initial()
        t=ts('2026-12-19T23:59:30+00:00')
        s=b.advance(d,(GEN,2,1100,2300),t)
        self.assertEqual((s['upload'],s['download']),(100,300))
        self.assertEqual(b.advance(s,(GEN,2,1100,2300),t),s)
        self.assertEqual(d['upload'],0)
    def test_reset_delta_and_new_period(self):
        d=b.advance(self.initial(),(GEN,2,1100,2300),ts('2026-12-19T23:59:30+00:00'))
        s=b.advance(d,(GEN,2,1150,2370),ts('2026-12-20T00:00:00+00:00'))
        self.assertEqual((s['upload'],s['download']),(50,70))
        self.assertEqual(s['period_start'],ts('2026-12-20T00:00:00+00:00'))
    def test_generation_change_and_counter_reset(self):
        d=self.initial()
        s=b.advance(d,(OTHER,2,3,4),d['last_sample']+1)
        self.assertEqual((s['upload'],s['download'],s['discontinuities']),(3,4,1))
        t=b.advance(d,(GEN,2,1,2008),d['last_sample']+1)
        self.assertEqual((t['upload'],t['download'],t['discontinuities']),(1,8,1))
    def test_paused_new_cycle(self):
        d=self.initial()
        s=b.advance(d,(GEN,2,2000,4000),ts('2026-12-20T00:00:00+00:00'),paused=True)
        self.assertEqual((s['upload'],s['download']),(0,0))
    def test_clock_backwards_and_invalid_shape(self):
        d=self.initial()
        with self.assertRaises(ValueError):b.advance(d,(GEN,2,1000,2000),d['last_sample']-1)
        with self.assertRaises(ValueError):b.validate(dict(d,schema=2))
        with self.assertRaises(ValueError):b.validate(dict(d,period_start=0))
    def test_exhaustion_is_calculation_not_service_action(self):
        d=b.new_ledger('ens4',b.policy(100,1,'UTC'),(GEN,2,0,0),ts('2026-12-19T12:00:00+00:00'))
        self.assertFalse(b.exhausted(d))
        self.assertTrue(b.exhausted(b.advance(d,(GEN,2,45,55),d['last_sample']+1)))
    def test_cli_requires_timezone_and_does_not_authorize(self):
        args=['bash',str(ROOT/'vpn-toolkit.sh'),'--billing-cycle','--quota-bytes','1500000000000','--reset-day','20','--at',str(ts('2026-12-20T00:00:00+00:00'))]
        result=subprocess.run(args+['--timezone','UTC'],capture_output=True,timeout=5,check=True)
        d=json.loads(result.stdout)
        self.assertFalse(d['write_authorized'])
        self.assertFalse(d['quota_enforcement_authorized'])
        self.assertEqual(subprocess.run(args,capture_output=True,timeout=5).returncode,2)
    def test_no_enable_action(self):
        self.assertEqual(subprocess.run(['bash',str(ROOT/'vpn-toolkit.sh'),'--enable-traffic'],capture_output=True,timeout=5).returncode,2)

if __name__=='__main__':unittest.main(verbosity=2)
