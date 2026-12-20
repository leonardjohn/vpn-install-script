#!/usr/bin/env python3
"""Unprivileged fixture checks only; no real systemd, nftables, or service actions."""
import contextlib
import copy
import importlib.util
import io
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import Mock,patch
import zipfile

spec=importlib.util.spec_from_file_location('activation',Path(__file__).with_name('quota-debian-activation.py'))
q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)

class Test(unittest.TestCase):
    def scope(self,**kw):
        d=dict(platform='debian',quota_bytes=q.AMOUNT,apply=True,interface='eth0');d.update(kw)
        return type('Args',(),d)()
    def baseline(self):
        return dict(protected={'host':{'services':{u:{'DropInPaths':'','MainPID':'123'} for u in q.ENGINES}},'firewall':{'inet/other':'hash'}},
                    engines={'xray.service':('properties','digest','metadata')},
                    ledger={'upload':1,'download':2},record={'generation':'id'},
                    original_sha='original',header_sha='header',counter_floor=(3,4))
    def test_scope(self):
        # Oracle's Python 3.9 does not expose this Debian-only platform API.
        # Create the mock even on that interpreter; production scope checks are unchanged.
        with patch.object(q.platform,'machine',return_value='x86_64'),patch.object(q.platform,'freedesktop_os_release',create=True,return_value={'ID':'debian','VERSION_ID':'12'}),patch.object(Path,'exists',return_value=False):
            q.check_scope(self.scope())
            for changes in (dict(platform='oracle'),dict(quota_bytes=10*10**12),dict(apply=False),dict(quota_bytes=1)):
                with self.subTest(changes=changes),self.assertRaises(q.Check):q.check_scope(self.scope(**changes))
            with patch.object(q.platform,'machine',return_value='aarch64'),self.assertRaises(q.Check):q.check_scope(self.scope())
            for release in ({'ID':'ol','VERSION_ID':'9.8'},{'ID':'debian','VERSION_ID':'13'},{'ID':'ubuntu','VERSION_ID':'12'},{}):
                with self.subTest(release=release),patch.object(q.platform,'freedesktop_os_release',return_value=release),self.assertRaises(q.Check):q.check_scope(self.scope())
            with patch.object(Path,'exists',return_value=True),self.assertRaises(q.Check):q.check_scope(self.scope())
    def test_original_deployment_and_manual_dns(self):
        u=Mock();u.STATE=Path('/etc/vpn-deploy')
        u.regular.return_value=(b'{"version":"0.1.0-pre9"}',None)
        with patch.object(q.os.path,'lexists',return_value=False):
            q.check_legacy_deployment(u)
        with patch.object(q.os.path,'lexists',return_value=True),self.assertRaises(q.Check):
            q.check_legacy_deployment(u)
        u.regular.return_value=(b'{"version":"0.1.0-pre9.3"}',None)
        with patch.object(q.os.path,'lexists',return_value=False),self.assertRaises(q.Check):
            q.check_legacy_deployment(u)
    def test_only_engine_dropin_changes_allowed(self):
        old=self.baseline()['protected'];snapshot=copy.deepcopy(old)
        new=q.expected_protected(old)
        self.assertEqual(old,snapshot)
        self.assertEqual(new['firewall'],old['firewall'])
        for u in q.ENGINES:
            self.assertEqual(new['host']['services'][u],{'DropInPaths':str(q.gate_path(u)),'MainPID':'123'})
        with self.assertRaises(q.Check):q.gate_path('ssh.service')
    def test_refuse_preexisting_dropin(self):
        b=self.baseline()['protected'];b['host']['services']['xray.service']['DropInPaths']='/tmp/other'
        with self.assertRaises(q.Check):q.expected_protected(b)
    def test_backup_continuity(self):
        old=self.baseline();new=copy.deepcopy(old);new['counter_floor']=(4,5)
        pilot=Mock()
        q.verify_backup_continuity(pilot,old,new)
        pilot.exact_delta.assert_called_once_with(old['ledger'],new['ledger'])
    def test_backup_continuity_refuses_change(self):
        for k,v in [('engines',{}),('record',{}),('header_sha','other'),('original_sha','other'),('counter_floor',(1,4)),('counter_floor',(3,1))]:
            old=self.baseline();new=dict(old,**{k:v})
            with self.subTest(k=k),self.assertRaises(q.Check):q.verify_backup_continuity(Mock(),old,new)
    def test_timer_margin(self):
        p=Mock();ready=Mock();ready.unit_properties.return_value={'NextElapseUSecRealtime':'fake'}
        p.run.return_value=b'1090'
        q.timer_margin(p,ready,1000);self.assertEqual(ready.scheduled.call_count,2)
        p.run.return_value=b'1089'
        with self.assertRaises(q.Pending):q.timer_margin(p,ready,1000)
    def test_exact_enable_action_and_private_capture(self):
        pilot=Mock()
        stdout=b'PASS: monthly VPN quota policy armed; next fresh sample enforces the allowance.\n'
        with patch.object(q.subprocess,'run',return_value=Mock(returncode=0,stdout=stdout)) as run:
            q.invoke_enable(pilot,Path('/private'))
            self.assertEqual(run.call_args.args[0],['/usr/bin/python3','-B',str(q.TARGET/'quota.py'),'enable','--apply'])
            self.assertEqual(run.call_args.kwargs['cwd'],str(q.TARGET))
        pilot.write.assert_called_once_with(Path('/private/enable.log'),stdout)
    def test_enable_refuses_missing_success_or_failure(self):
        for rc,stdout in [(1,b'PASS: monthly VPN quota policy armed; next fresh sample enforces the allowance.'),(0,b'other')]:
            with patch.object(q.subprocess,'run',return_value=Mock(returncode=rc,stdout=stdout)),self.assertRaises(q.Check):
                q.invoke_enable(Mock(),Path('/private'))
    def test_engine_exact_loaded_state_and_gate(self):
        ready=Mock();ready.STOP_HOOKS=('ExecStop','ExecStopPost')
        p=Mock();p.sha.return_value='digest';u=Mock()
        before={'DropInPaths':'','ActiveState':'active','MainPID':'123','ExecStop':'','ExecStopPost':''}
        ready.stop_hook_properties.return_value={'ExecStop':'','ExecStopPost':''}
        ready.engine_file_meta.return_value=(b'unit','metadata')
        with tempfile.TemporaryDirectory() as tmp,patch.object(q,'ROOT',Path(tmp)):
            path=q.gate_path('xray.service');path.parent.mkdir();path.write_bytes(q.DROP)
            st=Mock(st_uid=0,st_gid=0,st_mode=stat.S_IFREG|0o600)
            u.regular.return_value=(q.DROP,st)
            real_lstat=Path.lstat
            def fake_lstat(self,*a,**kw):
                if self==path.parent:return Mock(st_uid=0,st_gid=0,st_mode=stat.S_IFDIR|0o700)
                return real_lstat(self,*a,**kw)
            props={'DropInPaths':str(path),'ActiveState':'active','MainPID':'123','Requires':'other '+q.METER,'After':q.METER}
            with patch.object(Path,'lstat',fake_lstat):
                ready.unit_properties.side_effect=lambda *_:dict(props)
                q.verify_engine(p,u,ready,'xray.service',(before,'digest','metadata'))
                p.run.assert_not_called()
                for k,v in [('Requires','other'),('After','other'),('MainPID','124'),('DropInPaths','/tmp/other')]:
                    with self.subTest(k=k):
                        prev=props[k];props[k]=v
                        with self.assertRaises(q.Check):q.verify_engine(p,u,ready,'xray.service',(before,'digest','metadata'))
                        props[k]=prev
                ready.stop_hook_properties.return_value={'ExecStop':'configured','ExecStopPost':''}
                with self.assertRaises(q.Check):q.verify_engine(p,u,ready,'xray.service',(before,'digest','metadata'))
    def orchestration(self,failure=None):
        p,u,m,h,b,pilot,ready=(Mock() for _ in range(7))
        progress={'attempted':False};a=self.scope()
        locks=[];events=[]
        @contextlib.contextmanager
        def lock(name):
            locks.append(name)
            try:yield
            finally:locks.remove(name)
        ready.existing_lock.side_effect=lambda:lock('ledger')
        u.certificate_guard.side_effect=lambda:lock('certificate')
        blob=io.BytesIO()
        with zipfile.ZipFile(blob,'w') as z:z.writestr('root/placeholder','')
        def preflight(*args):
            self.assertEqual(locks,[]);events.append('ready')
            if failure=='second preflight' and events.count('ready')==2:raise q.Check('not ready')
        ready.preflight.side_effect=preflight
        with tempfile.TemporaryDirectory() as tmp:
            parent=Path(tmp)
            def backup(*args):
                self.assertEqual(locks,['ledger','certificate'])
                events.append('backup')
                if failure=='backup':raise q.Check('backup failed')
                (parent/'vpn-recovery-fixture').mkdir()
            b.create.side_effect=backup
            state=self.baseline()
            def capture(*args):
                self.assertEqual(locks,['ledger','certificate'])
                events.append('capture');return copy.deepcopy(state)
            def margin(*args):
                events.append('margin')
                if (failure=='margin' and events.count('margin')==2) or failure=='early margin':raise q.Pending('too close')
            def enable(*args):
                self.assertEqual(locks,[]);self.assertTrue(progress['attempted']);events.append('enable')
                if failure=='enable':raise q.Check('enable failed')
            def verify(*args):
                self.assertEqual(locks,['ledger','certificate']);events.append('verify')
                if failure=='verify':raise q.Check('verify failed')
                return {'accepted_at':1}
            with patch.object(q,'check_scope'),patch.object(q.tempfile,'mkdtemp',return_value=tmp),patch.object(q,'capture',side_effect=capture),patch.object(q,'timer_margin',side_effect=margin),patch.object(q,'invoke_enable',side_effect=enable),patch.object(q,'verify_armed',side_effect=verify):
                if failure:
                    with self.assertRaises((q.Check,q.Pending)):q.activate(p,u,m,h,b,pilot,ready,a,blob.getvalue(),progress)
                else:q.activate(p,u,m,h,b,pilot,ready,a,blob.getvalue(),progress)
        self.assertEqual(locks,[])
        return events,progress
    def test_orchestration_backup_preflight_then_enable_outside_locks(self):
        events,progress=self.orchestration()
        self.assertEqual(events,['ready','margin','capture','backup','capture','ready','capture','margin','enable','verify'])
        self.assertTrue(progress['attempted'])
    def test_no_enable_on_pre_mutation_failure(self):
        for failure in ('early margin','backup','second preflight','margin'):
            events,progress=self.orchestration(failure)
            self.assertNotIn('enable',events);self.assertFalse(progress['attempted'])
    def test_post_mutation_failure_never_auto_retries(self):
        for failure in ('enable','verify'):
            events,progress=self.orchestration(failure)
            self.assertEqual(events.count('enable'),1);self.assertTrue(progress['attempted'])

if __name__=='__main__':unittest.main()
