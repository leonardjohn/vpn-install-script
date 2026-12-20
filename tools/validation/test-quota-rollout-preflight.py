#!/usr/bin/env python3
"""Unprivileged fixture checks for quota rollout admission."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch
import os
import stat
import subprocess
import fcntl
spec=importlib.util.spec_from_file_location('readiness',Path(__file__).with_name('quota-rollout-preflight.py'))
q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)

class Test(unittest.TestCase):
    def setUp(self):
        self.s=dict(quota=10_000_000_000_000,upload=100,download=200,rx=500,tx=800,last_sample=1000,discontinuities=0)
        self.d=dict(LoadState='loaded',ActiveState='active',SubState='running',UnitFileState='enabled',NeedDaemonReload='no',
                    FragmentPath='/etc/systemd/system/xray.service',DropInPaths='',MainPID='123',NRestarts='0',User='xray',
                    ExecStart='{ path=/usr/local/bin/xray ; argv[]=... }',**{k:'' for k in q.RISK})
    def test_project_exact(self):
        self.assertEqual(q.assess(self.s,510,820,1001),(330,1_000_000_000_000))
    def test_stale(self):
        with self.assertRaises(q.Check):q.assess(self.s,510,820,1361)
    def test_future(self):
        with self.assertRaises(q.Check):q.assess(self.s,510,820,999)
    def test_decreasing(self):
        for x,y in [(499,820),(510,799)]:
            with self.assertRaises(q.Check):q.assess(self.s,x,y,1000)
    def test_discontinuity(self):
        with self.assertRaises(q.Check):q.assess(dict(self.s,discontinuities=1),510,820,1000)
    def test_no_headroom_including_unsampled(self):
        self.s['quota']=10*1024**3
        self.s['upload']=self.s['quota']-1024**3
        with self.assertRaises(q.Check):q.assess(self.s,510,820,1000)
    def test_small_quota_floor(self):
        with self.assertRaises(q.Check):q.assess(dict(self.s,quota=1000),510,820,1000)
    def test_exact_headroom(self):
        self.s.update(quota=10*1024**3,upload=9*1024**3,download=0)
        self.assertEqual(q.assess(self.s,500,800,1000),(9*1024**3,1024**3))
    def test_engine_valid(self):q.idle_engine(self.d,'xray.service')
    def test_engine_wrong_state(self):
        for k,v in [('ActiveState','inactive'),('SubState','exited'),('UnitFileState','disabled'),('NeedDaemonReload','yes'),('FragmentPath','/tmp/x'),('DropInPaths','/etc/systemd/foo'),('MainPID','0'),('NRestarts','2'),('User','root'),('ExecStart','path=/usr/local/bin/other ')]:
            with self.subTest(k=k),self.assertRaises(q.Check):q.idle_engine(dict(self.d,**{k:v}),'xray.service')
    def test_all_stop_hooks_and_dependencies_rejected(self):
        for key in q.RISK:
            with self.subTest(key=key),self.assertRaises(q.Check):q.idle_engine(dict(self.d,**{key:'nginx.service'}),'xray.service')
    def timer(self,kind='sample',changes=None,service_changes=None):
        timer=dict(LastTriggerUSec='900',NextElapseUSecRealtime='1200',Triggers='vpn-traffic-'+kind+'.service')
        service=dict(ActiveState='inactive',Result='success',ExecMainStatus='0',ExecMainStartTimestamp='900',ExecMainExitTimestamp='901',TriggeredBy='vpn-traffic-'+kind+'.timer')
        timer.update(changes or {});service.update(service_changes or {})
        p=Mock();p.run.side_effect=lambda *args:args[-2].encode()
        return p,timer,service
    def test_timer_success(self):
        p,t,s=self.timer()
        with patch.object(q,'unit_properties',side_effect=[t,s]):self.assertEqual(q.scheduled(p,'sample',1000),(900,900,901))
    def test_imminent_pending(self):
        p,t,s=self.timer(changes={'NextElapseUSecRealtime':'1010'})
        with patch.object(q,'unit_properties',side_effect=[t,s]),self.assertRaises(q.Pending):q.scheduled(p,'sample',1000)
    def test_activating_pending(self):
        p,t,s=self.timer(service_changes={'ActiveState':'activating'})
        with patch.object(q,'unit_properties',side_effect=[t,s]),self.assertRaises(q.Pending):q.scheduled(p,'sample',1000)
    def test_timer_wrong_relation_or_failure(self):
        for a,b in [({'Triggers':'nginx.service'},{}),({}, {'Result':'exit-code'}),({}, {'ExecMainStatus':'1'}),({}, {'TriggeredBy':'other.timer'}),({}, {'ExecMainStartTimestamp':'899'}),({'LastTriggerUSec':'1001'},{}),({'NextElapseUSecRealtime':'3000'},{}),({'LastTriggerUSec':'n/a'}, {})]:
            with self.subTest(a=a,b=b):
                p,t,s=self.timer(changes=a,service_changes=b)
                with patch.object(q,'unit_properties',side_effect=[t,s]),self.assertRaises(q.Check):q.scheduled(p,'sample',1000)
    def test_unit_missing_property(self):
        p=Mock();p.run.return_value=b'ActiveState=active\n'
        with self.assertRaises(q.Check):q.unit_properties(p,'xray.service',('ActiveState','NeedDaemonReload'))
    def test_existing_lock_does_not_create(self):
        with tempfile.TemporaryDirectory() as d,patch.object(q,'DATA',Path(d)):
            with self.assertRaises(FileNotFoundError):
                with q.existing_lock():pass
            self.assertFalse((Path(d)/'lock').exists())
    def test_existing_lock_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as d,patch.object(q,'DATA',Path(d)):
            (Path(d)/'else').touch();(Path(d)/'lock').symlink_to('else')
            with self.assertRaises(OSError):
                with q.existing_lock():pass
    def test_lock_contention_and_readonly(self):
        with tempfile.TemporaryDirectory() as d,patch.object(q,'DATA',Path(d)):
            lock=Path(d)/'lock';lock.write_bytes(b'unchanged');lock.chmod(0o600)
            before=lock.stat()
            # Mock root metadata only, exercise real open/flock operations.
            root_meta=Mock(st_mode=stat.S_IFREG|0o600,st_uid=0,st_gid=0,st_nlink=1)
            with patch.object(q.os,'fstat',return_value=root_meta):
                with q.existing_lock():pass
                with lock.open('rb') as exclusive:
                    fcntl.flock(exclusive,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    with self.assertRaises(q.Pending):
                        with q.existing_lock():pass
            self.assertEqual(lock.read_bytes(),b'unchanged')
            self.assertEqual(lock.stat().st_mtime_ns,before.st_mtime_ns)
    def test_header_wrong_count(self):
        u=Mock();u.regular.return_value=(b'wrong',None)
        with patch.object(q,'file_meta',return_value=b'original'),self.assertRaises(q.Check):
            q.header_check(u,self.s,'unused')
    def test_header_future_usage_refused(self):
        u=Mock();line=b' add_header Subscription-Userinfo "upload=101; download=200; total=10000000000000";'
        u.regular.return_value=(line*3,None)
        with patch.object(q,'file_meta',return_value=b'original'),self.assertRaises(q.Check):
            q.header_check(u,self.s,'unused')


    def dbus_fixture(self,unit='xray.service',first=b'a(sasbttttuii) 0',second=b'a(sasbttttuii) 0'):
        p=Mock()
        result=('o "'+q.BUS_PATHS[unit]+'"\n').encode()
        p.run.side_effect=[result,first,second]
        return p
    def test_dbus_empty_for_both_engines_and_exact_read_only_calls(self):
        for unit in q.ENGINES:
            with self.subTest(unit=unit):
                p=self.dbus_fixture(unit)
                self.assertEqual(q.stop_hook_properties(p,unit),{'ExecStop':'','ExecStopPost':''})
                self.assertEqual(p.run.call_count,3)
                from unittest.mock import call
                self.assertEqual(p.run.call_args_list,[
                    call('busctl','--system','--no-pager','call',q.BUS,'/org/freedesktop/systemd1',q.BUS+'.Manager','GetUnit','s',unit),
                    *[call('busctl','--system','--no-pager','get-property',q.BUS,q.BUS_PATHS[unit],q.BUS+'.Service',key) for key in q.STOP_HOOKS]])
    def test_dbus_rejects_unknown_engine(self):
        p=Mock()
        with self.assertRaises(q.Check):q.stop_hook_properties(p,'nginx.service')
        p.run.assert_not_called()
    def test_dbus_rejects_wrong_object(self):
        p=Mock();p.run.return_value=b'o "/org/freedesktop/systemd1/unit/other_2eservice"'
        with self.assertRaises(q.Check):q.stop_hook_properties(p,'xray.service')
        self.assertEqual(p.run.call_count,1)
    def test_dbus_rejects_real_hook_at_either_position_without_leaking_content(self):
        secret=b'a(sasbttttuii) 1 /private/command'
        for first,second in [(secret,b'a(sasbttttuii) 0'),(b'a(sasbttttuii) 0',secret)]:
            p=self.dbus_fixture(first=first,second=second)
            with self.assertRaises(q.Check) as exc:q.stop_hook_properties(p,'xray.service')
            self.assertNotIn('/private/command',str(exc.exception))
    def test_dbus_rejects_missing_or_malformed_array(self):
        for raw in (b'',b'0',b'as 0',b'a(sasbttttuii) 0 extra',b'a(sasbttttuii) -1'):
            with self.subTest(raw=raw),self.assertRaises(q.Check):
                q.stop_hook_properties(self.dbus_fixture(first=raw),'xray.service')
    def test_dbus_query_failure_is_review(self):
        for exc in (FileNotFoundError(),subprocess.CalledProcessError(1,['busctl'])):
            p=Mock();p.run.side_effect=exc
            with self.assertRaisesRegex(q.Check,'D-Bus stop-hook query failed'):q.stop_hook_properties(p,'xray.service')
    def test_missing_dependency_still_fails_with_name(self):
        p=Mock();p.run.return_value=b'ActiveState=active\n'
        with self.assertRaisesRegex(q.Check,'RequiredBy'):
            q.unit_properties(p,'xray.service',('ActiveState','RequiredBy'))
    def test_duplicate_property_refused(self):
        p=Mock();p.run.return_value=b'RequiredBy=nginx.service\nRequiredBy=\n'
        with self.assertRaisesRegex(q.Check,'duplicate'):
            q.unit_properties(p,'xray.service',('RequiredBy',))
    def fragment(self,mode=0o600,uid=0,gid=0,nlink=1,kind=stat.S_IFREG):
        u=Mock()
        u.regular.return_value=(b'unit',Mock(st_mode=kind|mode,st_uid=uid,st_gid=gid,st_nlink=nlink,
                                            st_dev=1,st_ino=2,st_mtime_ns=3,st_ctime_ns=4))
        return u
    def test_engine_fragments_allow_legacy_private_or_standard_mode(self):
        for unit in q.ENGINES:
            for mode in (0o600,0o644):
                with self.subTest(unit=unit,mode=mode):
                    u=self.fragment(mode)
                    self.assertEqual(q.engine_file_meta(u,q.ROOT/unit),(b'unit',(0,0,mode,1,2,3,4)))
                    u.regular.assert_called_once_with(q.ROOT/unit)
    def test_engine_fragments_reject_unsafe_or_unreviewed_modes(self):
        for mode in (0o000,0o400,0o640,0o660,0o666,0o700,0o755,0o1644,0o4644):
            with self.subTest(mode=mode),self.assertRaisesRegex(q.Check,'mode='):
                q.engine_file_meta(self.fragment(mode),q.ROOT/'xray.service')
    def test_engine_fragments_reject_nonroot_owner_group_links_and_nonregular(self):
        for kw in (dict(uid=1000),dict(gid=1000),dict(nlink=2),dict(kind=stat.S_IFLNK),dict(kind=stat.S_IFDIR)):
            with self.subTest(kw=kw),self.assertRaises(q.Check):
                q.engine_file_meta(self.fragment(**kw),q.ROOT/'sing-box.service')
    def test_engine_file_exception_scoped_to_two_exact_fragments(self):
        for path in (q.ROOT/'nginx.service',q.ROOT/'vpn-traffic-sample.service',Path('/tmp/xray.service')):
            u=self.fragment()
            with self.assertRaises(q.Check):q.engine_file_meta(u,path)
            u.regular.assert_not_called()
    def test_traffic_unit_mode_requirement_unchanged(self):
        path=q.ROOT/'vpn-traffic-sample.service'
        with self.assertRaises(q.Check):q.file_meta(self.fragment(0o600),path,0o644)
        self.assertEqual(q.file_meta(self.fragment(0o644),path,0o644),b'unit')
    def test_private_ledger_mode_requirement_unchanged(self):
        path=q.DATA/'usage.json'
        with self.assertRaises(q.Check):q.file_meta(self.fragment(0o644),path,0o600)
        self.assertEqual(q.file_meta(self.fragment(0o600),path,0o600),b'unit')
    def test_engine_snapshot_preserves_mode_and_file_identity(self):
        with tempfile.TemporaryDirectory() as directory,patch.object(q,'ROOT',Path(directory)):
            p=Mock();p.sha.return_value='fixture-hash'
            def properties(_p,unit,keys):
                name=unit.removesuffix('.service')
                return {k:dict(self.d,FragmentPath=str(q.ROOT/unit),User=name,ExecStart='{ path=/usr/local/bin/'+name+' ; argv[]=... }')[k] for k in keys}
            with patch.object(q,'unit_properties',side_effect=properties),patch.object(q,'stop_hook_properties',return_value={'ExecStop':'','ExecStopPost':''}):
                before=q.engine_snapshot(p,self.fragment(0o600),False)
                after=q.engine_snapshot(p,self.fragment(0o644),False)
            self.assertNotEqual(before,after)
            self.assertEqual(before['xray.service'][2][2],0o600)
    def test_engine_snapshot_combines_strict_properties_with_positive_dbus(self):
        with tempfile.TemporaryDirectory() as directory,patch.object(q,'ROOT',Path(directory)):
            p=Mock();u=Mock()
            def properties(_p,unit,keys):
                self.assertNotIn('ExecStop',keys);self.assertNotIn('ExecStopPost',keys)
                name=unit.removesuffix('.service')
                return {k:dict(self.d,FragmentPath=str(q.ROOT/unit),User=name,ExecStart='{ path=/usr/local/bin/'+name+' ; argv[]=... }')[k] for k in keys}
            with patch.object(q,'unit_properties',side_effect=properties),patch.object(q,'stop_hook_properties',return_value={'ExecStop':'','ExecStopPost':''}) as hooks,patch.object(q,'engine_file_meta',return_value=(b'unit',(0,0,0o600,1,2,3,4))):
                results=q.engine_snapshot(p,u,False)
            self.assertEqual(set(results),set(q.ENGINES))
            self.assertEqual(hooks.call_count,2)
            self.assertTrue(all(v[0]['ExecStop']==v[0]['ExecStopPost']=='' for v in results.values()))

if __name__=='__main__':unittest.main()
