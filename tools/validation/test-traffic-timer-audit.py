#!/usr/bin/env python3
"""Read-only test cases for CD4.5.6B scheduled-run inference."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
import tempfile
import os

path=Path(__file__).with_name('traffic-timer-audit.py')
spec=importlib.util.spec_from_file_location('timer_audit',path)
audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
class TestSchedule(unittest.TestCase):
    def check(self,**overrides):
        args=dict(timer={'ActiveState':'active','UnitFileState':'enabled'},
                  service={'ActiveState':'inactive','Result':'success','ExecMainStatus':'0'},
                  cutoff=100,now=250,trigger=200,start=200,end=201,next_run=500,period=300)
        args.update(overrides)
        return audit.evaluate(**args)
    def test_success(self):self.assertEqual(self.check(),(200,200,201))
    def test_no_trigger(self):
        with self.assertRaises(audit.Pending):self.check(trigger=None)
    def test_same_second_as_rollout_pending(self):
        with self.assertRaises(audit.Pending):self.check(trigger=100)
    def test_trigger_before_rollout_pending(self):
        with self.assertRaises(audit.Pending):self.check(trigger=90)
    def test_busy(self):
        with self.assertRaises(audit.Pending):self.check(service={'ActiveState':'activating','Result':'success','ExecMainStatus':'0'})
    def test_failed(self):
        with self.assertRaises(audit.Check):self.check(service={'ActiveState':'failed','Result':'exit-code','ExecMainStatus':'1'})
    def test_nonzero_inactive(self):
        with self.assertRaises(audit.Check):self.check(service={'ActiveState':'inactive','Result':'success','ExecMainStatus':'1'})
    def test_timer_disabled(self):
        with self.assertRaises(audit.Check):self.check(timer={'ActiveState':'active','UnitFileState':'disabled'})
    def test_manual_start_too_early(self):
        with self.assertRaises(audit.Check):self.check(start=199)
    def test_manual_start_too_late(self):
        with self.assertRaises(audit.Check):self.check(now=350,start=321,end=322)
    def test_future_service_exit(self):
        with self.assertRaises(audit.Check):self.check(end=251)
    def test_overdue(self):
        with self.assertRaises(audit.Check):self.check(next_run=244)
    def test_wrong_cadence(self):
        with self.assertRaises(audit.Check):self.check(next_run=671)
    def test_stale_trigger(self):
        with self.assertRaises(audit.Check):self.check(now=621,next_run=700)
    def test_hourly(self):
        self.assertEqual(self.check(now=1200,next_run=3800,period=3600),(200,200,201))
    def test_no_create_on_missing_lock(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'lock'
            with self.assertRaises(FileNotFoundError):
                with audit.existing_lock(p):pass
            self.assertFalse(p.exists())
    def test_symlink_lock_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'lock';target=Path(d)/'target';target.touch();p.symlink_to(target)
            with self.assertRaises(OSError):
                with audit.existing_lock(p):pass
if __name__=='__main__':unittest.main()
