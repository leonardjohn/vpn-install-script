#!/usr/bin/env python3
"""Read-only test cases for CD4.5.7E scheduled-run inference."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock,patch
import tempfile
import os
import stat
from types import SimpleNamespace

path=Path(__file__).with_name('traffic-debian-timer-audit.py')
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
    def test_platform_refuses_arm(self):
        u=Mock()
        with patch.object(audit.platform,'machine',return_value='aarch64'),self.assertRaises(audit.Check):
            audit.audit(Mock(),Mock(),Mock(),Mock(),Mock(),u,Mock(),Mock(),Mock(),Mock())
        u.platform_gate.assert_called_once()
    def test_existing_lock_pending_without_write(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'lock';p.write_bytes(b'keep');p.chmod(0o600)
            st=SimpleNamespace(st_uid=0,st_nlink=1,st_mode=stat.S_IFREG|0o600)
            with patch.object(audit.os,'fstat',return_value=st),patch.object(audit.fcntl,'flock',side_effect=BlockingIOError),self.assertRaises(audit.Pending):
                with audit.existing_lock(p):self.fail('busy lock entered')
            self.assertEqual(p.read_bytes(),b'keep')
    def test_existing_lock_shares_without_write(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'lock';p.write_bytes(b'keep');p.chmod(0o600)
            before=p.stat()
            st=SimpleNamespace(st_uid=0,st_nlink=1,st_mode=stat.S_IFREG|0o600)
            with patch.object(audit.os,'fstat',return_value=st),patch.object(audit.os,'open',wraps=os.open) as op:
                with audit.existing_lock(p):pass
                self.assertEqual(op.call_args.args[1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            self.assertEqual(p.read_bytes(),b'keep')
            self.assertEqual(p.stat().st_mtime_ns,before.st_mtime_ns)
    def test_wrong_timer_relationship(self):
        p=Mock()
        p.show.side_effect=[{'Triggers':'other.service'},{'TriggeredBy':'vpn-traffic-sample.timer'}]
        with self.assertRaises(audit.Check):audit.inspect(p,'sample',100)
        p.run.assert_not_called()
if __name__=='__main__':unittest.main()
