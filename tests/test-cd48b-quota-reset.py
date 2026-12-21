#!/usr/bin/env python3
"""Offline CD4.8B reset/release integration with the unmodified native CD4.5 code.
No actual nftables, SSH, Nginx, or service operations.
"""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m
c=load('control','tools/lifecycle/traffic_control.py')
f=load('fleet','tools/lifecycle/traffic_fleet.py')
u=load('usage','tools/traffic/usage.py')
q=load('quota','tools/traffic/quota.py')
G='00000000-0000-4000-8000-000000000001'
NOW=1797839938

class QuotaFixture(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.data=Path(self.temp.name)/'state';self.data.mkdir()
        self.units=Path(self.temp.name)/'units';self.units.mkdir()
        self.drops=tuple(self.units/(n+'.d')/q.DROP_NAME for n in q.UNITS)
        self.calls=[]; self.states={n:'active' for n in q.UNITS}
        self.enabled={n:'enabled' for n in q.UNITS}
        self.in_lock=False; self.reading=(G,2,110,220)
        self.loaded=True;self.reload_needed=False;self.meter_active=True
        def locked():
            @contextlib.contextmanager
            def guard():
                self.assertFalse(self.in_lock)
                self.in_lock=True
                try:yield
                finally:self.in_lock=False
            return guard()
        def counters(*args):
            self.assertTrue(self.in_lock)
            return self.reading
        def systemctl(*args):
            self.assertTrue(self.in_lock)
            self.assertEqual(args[:2],('systemctl','show'))
            if args[3]=='DropInPaths':
                return str(self.drops[q.UNITS.index(args[-1])]) if self.loaded else ''
            if args[3]=='NeedDaemonReload':return 'yes' if self.reload_needed else 'no'
            raise AssertionError(args)
        def action(verb,unit):
            self.assertTrue(self.in_lock);self.calls.append((verb,unit))
            self.states[unit]='active' if verb=='start' else 'inactive'
        self.addCleanup(patch.stopall)
        patch.multiple(c,DATA=self.data,GATE_DROPS=self.drops,private_dir=lambda p:None,
                       trusted_dropin=lambda p:None,read=lambda p:p.read_bytes(),
                       use_quota=lambda:q,system_active=lambda n:self.meter_active if n=='vpn-traffic-meter.service' else True).start()
        patch.multiple(u,DATA=self.data,locked=locked,regular=lambda p,private=False:(p.read_bytes(),p.stat()),
                       certificate_guard=contextlib.nullcontext,counters=Mock(side_effect=counters)).start()
        patch.multiple(q,DATA=self.data,DROP_ROOT=self.units,call=systemctl,
                       active=lambda n:self.states[n],enabled=lambda n:self.enabled[n],
                       action=Mock(side_effect=action)).start()
        self.clock=patch.object(c.time,'time',return_value=NOW).start()
        self.old=u.new_state('eth0',10000,'monthly',1890000000,(G,2,100,200),NOW-30,'vpn-ports')
        self.old.update(upload=1000,download=2000)
        u.store(self.old)
    def policy(self):
        q.put(self.data/'quota-policy.json',q.POLICY)
        for path in self.drops:
            path.parent.mkdir();path.write_bytes(q.DROP)
    def block(self,*,month=None,phase='blocked',resume=None,overquota=True):
        self.policy()
        if overquota:
            self.old.update(upload=7000,download=4000);u.store(self.old)
        q.put(self.data/'quota-journal.json',{'month':month or self.old['month'],'phase':phase,
                                             'resume':resume if resume is not None else dict.fromkeys(q.UNITS,'enabled')})
        (self.data/'quota.blocked').write_bytes(b'blocked\n')
        self.states.update(dict.fromkeys(q.UNITS,'inactive'))
    def files(self):
        return {n:(self.data/n).read_bytes() if (self.data/n).exists() else None for n in c.GATES}
    def refuse(self,action=c.reset_old):
        before=(self.data/'usage.json').read_bytes();files=self.files()
        with self.assertRaises((ValueError,OSError)):action(u)
        self.assertEqual((self.data/'usage.json').read_bytes(),before)
        self.assertEqual(self.files(),files)
        self.assertEqual(self.calls,[])
        self.assertFalse((self.data/'manual-resets').exists())
    def test_armed_preflight_read_only(self):
        self.policy();before=(self.data/'usage.json').read_bytes();files=self.files()
        r=c.check_old(u)
        self.assertTrue(r['ready_for_reset']);self.assertEqual(r['quota_state'],'armed-unblocked')
        self.assertEqual(r['saved_total_bytes'],3000);self.assertFalse(r['fresh_counter_sample_taken'])
        self.assertEqual(before,(self.data/'usage.json').read_bytes());self.assertEqual(files,self.files())
        u.counters.assert_not_called();self.assertFalse((self.data/'manual-resets').exists());self.assertEqual(self.calls,[])
    def test_armed_unblocked_reset_preserves_exact_policy_and_dates(self):
        self.policy();files=self.files();drops=[p.read_bytes() for p in self.drops]
        r=c.reset_old(u);after=u.read_state()
        a=json.loads((self.data/'manual-resets'/r['manual_reset_archive']).read_text())
        self.assertEqual((a['previous']['upload'],a['previous']['download']),(1010,2020))
        self.assertEqual(a['quota_file_sha256']['quota-policy.json'],hashlib.sha256(files['quota-policy.json']).hexdigest())
        self.assertEqual((after['upload'],after['download'],after['rx'],after['tx']),(0,0,110,220))
        self.assertEqual((after['quota'],after['expiry'],after['month']),(10000,1890000000,self.old['month']))
        self.assertEqual(self.files(),files)
        self.assertEqual([p.read_bytes() for p in self.drops],drops)
        self.assertEqual(self.calls,[]);self.assertFalse(r['engine_service_actions_requested'])
        self.assertEqual(u.advance(after,(G,2,115,231),NOW+10)['upload'],5)
        self.assertEqual(u.advance(after,(G,2,115,231),NOW+10)['download'],11)
    def test_armed_unblocked_reset_followed_by_native_reconcile_no_restart(self):
        self.policy();c.reset_old(u)
        with u.locked(),contextlib.redirect_stdout(io.StringIO()):q.reconcile(u.read_state())
        self.assertEqual(self.calls,[]);self.assertFalse((self.data/'quota.blocked').exists())
    def test_blocked_reset_and_native_same_month_reconcile_keep_block(self):
        self.block();files=self.files();r=c.reset_old(u)
        self.assertEqual(r['quota_state'],'armed-blocked')
        self.assertTrue(r['requires_explicit_release_this_period'])
        self.assertTrue(r['counters_paused_for_block'])
        self.assertEqual(r['previous_total_bytes'],11000)
        self.assertEqual(self.files(),files)
        self.assertEqual(self.calls,[]);self.assertEqual(u.read_state()['upload'],0)
        with u.locked(),contextlib.redirect_stdout(io.StringIO()):q.reconcile(u.read_state())
        self.assertEqual(self.files(),files);self.assertEqual(self.calls,[])
    def test_blocked_reset_then_explicit_release_preserves_policy(self):
        self.block();policy=self.files()['quota-policy.json'];c.reset_old(u)
        r=c.release_old(u)
        self.assertTrue(r['quota_release_committed'])
        self.assertCountEqual(self.calls,[('start',n) for n in q.UNITS])
        self.assertEqual(self.files(),{'quota-policy.json':policy,'quota.blocked':None,'quota-journal.json':None})
    def test_release_never_starts_disabled_or_unrecorded_units(self):
        self.block(resume={'xray.service':'enabled'});c.reset_old(u)
        self.enabled['xray.service']='disabled'
        c.release_old(u)
        self.assertEqual(self.calls,[])
    def test_release_never_starts_masked_unit(self):
        self.block();c.reset_old(u);self.enabled['sing-box.service']='masked';c.release_old(u)
        self.assertEqual(self.calls,[('start','xray.service')])
    def test_native_auto_resume_next_month_unchanged(self):
        self.block();c.reset_old(u)
        end=u.next_month(NOW);self.clock.return_value=end+1
        with u.locked(),contextlib.redirect_stdout(io.StringIO()):
            next_state=u.advance(u.read_state(),self.reading,end+1,paused=True)
            u.store(next_state);q.reconcile(next_state)
        self.assertCountEqual(self.calls,[('start',n) for n in q.UNITS])
        self.assertIsNone(self.files()['quota.blocked'])
    def test_release_before_reset_above_quota_refused(self):
        self.block();self.refuse(c.release_old);u.counters.assert_not_called()
    def test_release_unblocked_refused(self):
        self.policy();self.refuse(c.release_old);u.counters.assert_not_called()
    def test_release_display_only_refused(self):
        self.refuse(c.release_old);u.counters.assert_not_called()
    def test_existing_overquota_unblocked_refused(self):
        self.policy();self.old.update(upload=9000,download=1000);u.store(self.old)
        self.refuse();u.counters.assert_not_called()
    def test_fresh_counter_reaches_quota_refused(self):
        self.policy();self.reading=(G,2,7000,2000);self.refuse()
        u.counters.assert_called_once()
    def test_old_month_refused(self):
        self.policy();self.clock.return_value=u.next_month(NOW)+1
        self.refuse();u.counters.assert_not_called()
    def test_block_old_journal_month_refused(self):
        self.block(month='2026-11');self.refuse();u.counters.assert_not_called()
    def test_crossing_billing_boundary_refused_after_sample(self):
        self.policy();self.clock.side_effect=[NOW,u.next_month(NOW)+1]
        self.refuse();u.counters.assert_called_once()
    def test_backwards_clock_refused(self):
        self.policy();self.clock.return_value=self.old['last_sample']-1
        self.refuse();u.counters.assert_not_called()
    def test_partial_block_marker_without_journal_refused(self):
        self.block();(self.data/'quota-journal.json').unlink();self.refuse()
    def test_partial_journal_without_gate_refused(self):
        self.block();(self.data/'quota.blocked').unlink();self.refuse()
    def test_resuming_journal_refused(self):
        self.block(phase='resuming');self.refuse()
    def test_unexpected_resume_service_refused(self):
        self.block(resume={'nginx.service':'enabled'});self.refuse()
    def test_modified_gate_marker_refused(self):
        self.block();(self.data/'quota.blocked').write_bytes(b'other');self.refuse()
    def test_blocked_engine_active_refused(self):
        self.block();self.states['xray.service']='active';self.refuse()
    def test_unknown_policy_refused(self):
        self.policy();q.put(self.data/'quota-policy.json',{'schema':99});self.refuse()
    def test_modified_gate_dropin_refused(self):
        self.policy();self.drops[0].write_bytes(b'unknown');self.refuse()
    def test_unloaded_gate_refused(self):
        self.policy();self.loaded=False;self.refuse()
    def test_daemon_reload_needed_refused(self):
        self.policy();self.reload_needed=True;self.refuse()
    def test_meter_inactive_refused(self):
        self.policy();self.meter_active=False;self.refuse()
    def test_orphan_dropin_refused(self):
        self.policy();(self.data/'quota-policy.json').unlink();self.refuse()
    def test_archive_failure_prevents_reset(self):
        self.policy();before=(self.data/'usage.json').read_bytes();files=self.files()
        with patch.object(u,'atomic',side_effect=OSError('fixture archive failure')):
            with self.assertRaises(OSError):c.reset_old(u)
        self.assertEqual(before,(self.data/'usage.json').read_bytes());self.assertEqual(files,self.files())
        self.assertEqual(self.calls,[])
    def test_ledger_write_failure_retains_archive(self):
        self.block();before=(self.data/'usage.json').read_bytes();files=self.files()
        with patch.object(u,'store',side_effect=OSError('fixture commit failure')):
            with self.assertRaises(OSError):c.reset_old(u)
        self.assertEqual(before,(self.data/'usage.json').read_bytes());self.assertEqual(files,self.files())
        self.assertEqual(len(list((self.data/'manual-resets').glob('*.json'))),1);self.assertEqual(self.calls,[])
    def test_gate_drift_after_sample_refused(self):
        self.policy();before=(self.data/'usage.json').read_bytes()
        current=self.files();drift=dict(current, **{'quota-policy.json':b'changed'})
        with patch.object(c,'gate_files',side_effect=[current,drift]):
            with self.assertRaises(c.Gate):c.reset_old(u)
        self.assertEqual(before,(self.data/'usage.json').read_bytes())
        self.assertFalse((self.data/'manual-resets').exists())
    def test_release_certificate_lock_failure_keeps_gate(self):
        self.block();c.reset_old(u);files=self.files()
        with patch.object(u,'certificate_guard',side_effect=BlockingIOError()):
            with self.assertRaises(OSError):c.release_old(u)
        self.assertEqual(self.files(),files);self.assertEqual(self.calls,[])
    def test_release_partial_failure_leaves_native_retry_journal(self):
        self.block();c.reset_old(u)
        def fail_second(verb,unit):
            if unit=='xray.service':raise ValueError('fixture start failure')
            self.calls.append((verb,unit));self.states[unit]='active'
        with patch.object(q,'action',side_effect=fail_second):
            with self.assertRaises(ValueError):c.release_old(u)
        j=json.loads((self.data/'quota-journal.json').read_text())
        self.assertEqual(j['phase'],'resuming');self.assertEqual(j['resume'],{'xray.service':'enabled'})
        self.assertEqual(self.calls,[('start','sing-box.service')])
        with self.assertRaises(c.Gate):c.reset_old(u)

class CLITests(unittest.TestCase):
    def test_fleet_confirmation_and_single_target(self):
        for args in (['release','--target','a:root'],['release','--target','a:root','--target','b:sudo','--confirm-release'],
                     ['status','--target','a:root','--confirm-release'],['reset','--target','a:root','--confirm-release'],
                     ['reset-check','--target','a:root','--confirm-reset']):
            with patch.object(f,'dispatch') as send,contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):f.main(args)
                send.assert_not_called()
    def test_fleet_release_exact_action_and_flag(self):
        with patch.object(f,'dispatch',return_value={'target':'a','report':{'complete':True}}) as send,contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(f.main(['release','--target','a:sudo','--confirm-release']),0)
            send.assert_called_once_with(('a','sudo'),'release',['--confirm-release'])
    def test_fleet_check_multiple_targets_without_confirmation(self):
        with patch.object(f,'dispatch',side_effect=lambda t,a,flags:{'target':t[0],'report':{'complete':True}}) as send,contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(f.main(['reset-check','--target','a:root','--target','b:sudo']),0)
            self.assertEqual(send.call_count,2)
            self.assertEqual(send.call_args.args[2],[])
    def test_cd47_release_and_check_refused_without_native_action(self):
        with patch.object(c,'identify',return_value=('cd4.7',True)),patch.object(c,'run_script') as native:
            for action in ('release','reset-check'):
                with self.assertRaises(c.Gate):c.operation(action)
            native.assert_not_called()
    def test_local_release_confirmation(self):
        with patch.object(c.os,'geteuid',return_value=0),patch.object(c,'operation') as run,contextlib.redirect_stderr(io.StringIO()):
            for args in (['release'],['reset','--confirm-reset','--confirm-release'],['status','--confirm-release']):
                with self.assertRaises(SystemExit):c.main(args)
            run.assert_not_called()
    def test_no_reset_when_sampler_inactive(self):
        old=Mock()
        with patch.object(c,'identify',return_value=('cd4.5',True)),patch.object(c,'use_old',return_value=old),patch.object(c,'system_active',return_value=False),patch.object(c,'reset_old') as run:
            with self.assertRaises(c.Gate):c.operation('reset')
            run.assert_not_called()

if __name__=='__main__':unittest.main(verbosity=2)
