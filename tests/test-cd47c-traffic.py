#!/usr/bin/env python3
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,relative):
    spec=importlib.util.spec_from_file_location(name,ROOT/relative)
    m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m
a=load('deployment','tools/audit/deployment.py')
b=load('billing_cycle','tools/lifecycle/billing_cycle.py')
m=load('port_meter','tools/traffic/port_meter.py')
u=load('usage','tools/traffic/usage.py')
r=load('traffic_runtime','tools/lifecycle/traffic_runtime.py')
i=load('install_traffic','tools/lifecycle/install_traffic.py')
p={'quota_bytes':1500000000000,'reset_day':20,'timezone':'Etc/GMT-8'}
target={'alias':'legacy-vps','ssh_mode':'root','billing':p}
G='00000000-0000-4000-8000-000000000001'
NOW=1797696100
PORTS={k:v[0] for k,v in a.PORTS.items()}
CFG={'schema':r.SCHEMA,'interface':'eth0','ports':PORTS,'fallback':9443,'policy':p,'nft':'','adapter':'legacy-debian13-path-adapter-candidate'}
SRC={n:'verified fixture '+n for n in ('billing_cycle','port_meter','usage','deployment','traffic_runtime')}

class BillingTests(unittest.TestCase):
    def test_reset_preserves_cycle_and_baseline(self):
        old=b.new_ledger('eth0',p,(G,2,100,500),NOW)
        before,after=r.reset_state(old,(G,2,1100,2500),NOW+10)
        self.assertEqual((before['upload'],before['download']),(1000,2000))
        self.assertEqual((after['upload'],after['download']),(0,0))
        self.assertEqual(after['period_end'],old['period_end'])
        self.assertEqual(after['policy'],old['policy'])
        self.assertEqual((after['rx'],after['tx']),(1100,2500))
        follow=b.advance(after,(G,2,1120,2540),NOW+20)
        self.assertEqual((follow['upload'],follow['download']),(20,40))
    def test_reset_before_monthly_rollover(self):
        old=b.new_ledger('eth0',p,(G,2,0,0),NOW)
        end=old['period_end']
        _,after=r.reset_state(old,(G,2,100,200),end-10)
        next=b.advance(after,(G,2,120,240),end+1)
        self.assertEqual(next['period_start'],end)
        self.assertEqual((next['upload'],next['download']),(20,40))
    def test_gcp_utc_reset_preserves_first_day(self):
        q={'quota_bytes':200000000000,'reset_day':1,'timezone':'UTC'}
        old=b.new_ledger('ens4',q,(G,2,30,60),NOW)
        before,after=r.reset_state(old,(G,2,100,200),NOW+1)
        self.assertEqual(after['period_end'],1798761600)
        self.assertEqual(before['upload'],70)
        self.assertEqual(after['upload'],0)
    def test_reset_backwards_refused(self):
        old=b.new_ledger('eth0',p,(G,2,0,0),NOW)
        with self.assertRaises(ValueError):r.reset_state(old,(G,2,10,20),NOW-1)
    def test_report_no_provider_import(self):
        old=b.new_ledger('eth0',p,(G,2,0,0),NOW)
        q=r.report(old,'reset','archive.json')
        self.assertFalse(q['subscription_header_published'])
        self.assertFalse(q['provider_usage_imported'])
        self.assertFalse(q['quota_enforcement_authorized'])
        self.assertEqual(q['next_reset_local'],'2027-01-20T00:00:00+08:00')
    def test_plan_no_firewall_policy(self):
        text=m.plan_text(r.make_plan(CFG),'eth0')
        self.assertNotIn('flush',text)
        self.assertNotIn('drop',text)
        self.assertNotIn('reject',text)
        self.assertNotIn('8448',text)
        self.assertNotIn('9443',text)

class InstallTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.opt=self.root/'opt';self.data=self.root/'data';self.units=self.root/'units';self.back=self.root/'back'
        self.units.mkdir();self.back.mkdir()
        self.calls=[];self.table=False;self.removed=False;self.fail=None
        for obj,values in ((r,{'ROOT':self.opt,'DATA':self.data}),(i,{'UNITDIR':self.units,'BACKUP':self.back})):
            self.addCleanup(patch.stopall)
            for key,value in values.items():patch.object(obj,key,value).start()
        patch.object(i,'preflight',return_value=CFG.copy()).start()
        patch.object(i,'checked_parent').start()
        patch.object(i,'fetch_private',side_effect=self.fetch).start()
        patch.object(i,'other_rules',return_value=[{'table':{'family':'ip','name':'filter'}}]).start()
        patch.object(r,'command',side_effect=self.command).start()
        patch.object(r,'nft_command',side_effect=self.nft).start()
        patch.object(r,'live_bindings').start()
        patch.object(r,'locked',side_effect=lambda:contextlib.nullcontext()).start()
        patch.object(r,'sample_read',side_effect=self.read).start()
        patch.object(r,'run_action',return_value={'schema':r.SCHEMA,'complete':True,'meter_active':True}).start()
        patch.object(m,'exists',side_effect=lambda:self.table).start()
        patch.object(m,'remove',side_effect=self.remove).start()
    def fetch(self,c,backup):
        c['nft']='/fake/private/nft'
        return {'nftables':{'version':'fake'}}
    def command(self,args,*rest,**kw):
        self.calls.append(tuple(args))
        if self.fail and tuple(args[:2])==self.fail:raise ValueError('fixture failure')
        if 'is-active' in args:return b'active\n'
        return b'baseline'
    def nft(self,c,*args,**kw):
        self.calls.append(('nft',*args))
        if self.fail==('nft','-c') and args[0]=='-c':raise ValueError('dry run failure')
        return b''
    def read(self,c,initialize=False):
        self.table=True
        (self.data/'port-meter.json').write_text('{}')
        return (G,2,0,0)
    def remove(self,*args):
        self.removed=True;self.table=False
    def test_success(self):
        out=i.install(target,SRC)
        self.assertTrue(out['complete'])
        self.assertTrue(out['timer_active'])
        self.assertTrue(self.table)
        self.assertTrue((self.data/'installed.json').is_file())
        self.assertIn(('nft','-c','-f','-'),self.calls)
        self.assertIn(('systemctl','enable','--now',i.TIMER),self.calls)
        self.assertFalse(any(c[0]=='apt-get' or 'nftables.service' in c for c in self.calls))
    def test_dry_run_failure_does_not_create_table(self):
        self.fail=('nft','-c')
        out=i.install(target,SRC)
        self.assertFalse(out['complete'])
        self.assertTrue(out['rollback_complete'])
        self.assertFalse(self.opt.exists())
        self.assertFalse(self.table)
    def test_foreign_table_never_deleted(self):
        self.table=True
        out=i.install(target,SRC)
        self.assertFalse(out['complete'])
        self.assertTrue(out['rollback_complete'])
        self.assertTrue(self.table);self.assertFalse(self.removed)
    def test_schedule_failure_rolls_back_counter(self):
        self.fail=('systemctl','enable')
        out=i.install(target,SRC)
        self.assertFalse(out['complete'])
        self.assertTrue(out['rollback_complete'])
        self.assertTrue(self.removed)
        self.assertFalse(self.opt.exists())
        self.assertFalse(list(self.units.iterdir()))
    def test_preexisting_unit_refused(self):
        (self.units/i.SERVICE).write_text('foreign')
        with self.assertRaises(ValueError):i.install(target,SRC)
        self.assertEqual((self.units/i.SERVICE).read_text(),'foreign')
    def test_preexisting_state_refused(self):
        self.opt.mkdir()
        with self.assertRaises((ValueError,OSError)):i.install(target,SRC)
    def test_idempotent_complete_install(self):
        self.assertTrue(i.install(target,SRC)['complete'])
        def read(path,private):
            return path.read_bytes(),path.stat()
        with patch.object(r,'secure_dir'),patch.object(r,'load',side_effect=lambda p:json.loads(p.read_bytes())),patch.object(u,'regular',side_effect=read),patch.object(i,'installed_report',return_value={'complete':True}):
            out=i.install(target,SRC)
        self.assertEqual(out['action'],'already-installed')
        self.assertTrue(out['complete'])
    def test_changed_installed_source_refused(self):
        self.assertTrue(i.install(target,SRC)['complete'])
        (self.opt/'usage.py').write_text('different')
        def read(path,private):
            return path.read_bytes(),path.stat()
        with patch.object(r,'secure_dir'),patch.object(r,'load',side_effect=lambda p:json.loads(p.read_bytes())),patch.object(u,'regular',side_effect=read):
            with self.assertRaises(ValueError):i.install(target,SRC)
    def test_ruleset_drift_rolls_back(self):
        i.other_rules.side_effect=[[],[{'table':{'family':'ip','name':'changed'}}]]
        out=i.install(target,SRC)
        self.assertFalse(out['complete'])
        self.assertTrue(self.removed)

class ArchiveTests(unittest.TestCase):
    def test_reset_archives_prior_total_and_rebases(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);(d/'manual-resets').mkdir()
            old=b.new_ledger('eth0',p,(G,2,100,200),NOW)
            with patch.object(r,'DATA',d),patch.object(r,'config',return_value=CFG),patch.object(r,'locked',side_effect=lambda:contextlib.nullcontext()),patch.object(r,'read_ledger',return_value=old),patch.object(r,'load',return_value={'schema':i.SCHEMA}),patch.object(r,'sample_read',return_value=(G,2,125,250)),patch.object(r.time,'time',return_value=NOW+1),patch.object(r,'secure_dir'):
                out=r.run_action('reset')
            file=d/'manual-resets'/out['manual_reset_archive']
            arc=json.loads(file.read_bytes())
            self.assertEqual(arc['previous']['upload'],25)
            self.assertEqual(arc['previous']['download'],50)
            self.assertEqual(json.loads((d/'usage.json').read_bytes())['upload'],0)
            self.assertEqual(file.stat().st_mode&0o777,0o600)
    def test_archive_failure_leaves_ledger(self):
        old=b.new_ledger('eth0',p,(G,2,100,200),NOW)
        with patch.object(r,'config',return_value=CFG),patch.object(r,'locked',side_effect=lambda:contextlib.nullcontext()),patch.object(r,'read_ledger',return_value=old),patch.object(r,'load',return_value={'schema':i.SCHEMA}),patch.object(r,'sample_read',return_value=(G,2,125,250)),patch.object(r.time,'time',return_value=NOW+1),patch.object(r,'secure_dir'),patch.object(r,'persist',side_effect=OSError('archive write failed')) as wr:
            with self.assertRaises(OSError):r.run_action('reset')
            self.assertEqual(wr.call_count,1)

class PackageTests(unittest.TestCase):
    @unittest.skipUnless(Path('/usr/bin/dpkg-deb').is_file(),'dpkg-deb not available')
    def test_real_deb_extraction_never_executes_maintainer_script(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);opt=d/'opt';opt.mkdir();back=d/'backup';back.mkdir();archives=d/'archives';archives.mkdir()
            marker=d/'maintainer-ran'
            for n in i.EXPECTED_PKGS:
                pkg=d/n;(pkg/'DEBIAN').mkdir(parents=True)
                (pkg/'DEBIAN/control').write_text(f'Package: {n}\nVersion: 1.0\nArchitecture: amd64\nMaintainer: Test <test@example.invalid>\nDescription: fixture\n')
                post=pkg/'DEBIAN/postinst';post.write_text(f'#!/bin/sh\ntouch "{marker}"\n');post.chmod(0o755)
                if n=='nftables':
                    (pkg/'usr/sbin').mkdir(parents=True);(pkg/'usr/sbin/nft').write_text('fixture binary')
                subprocess.run(['/usr/bin/dpkg-deb','--build',str(pkg),str(archives/(n+'.deb'))],check=True,capture_output=True)
            actual=r.command;calls=[]
            def cmd(args,*rest,**kw):
                calls.append(args)
                if args[0]=='/usr/bin/apt-cache':return b'  Candidate: 1.0\n'
                if args[0]=='/usr/bin/apt-get':
                    self.assertIn('download',args)
                    self.assertNotIn('install',args)
                    for f in archives.iterdir():shutil.copy2(f,kw['cwd']/f.name)
                    return b''
                return actual(args,*rest,**kw)
            c=CFG.copy()
            with patch.object(r,'ROOT',opt),patch.object(r,'command',side_effect=cmd),patch.object(r,'nft_command',return_value=b'fixture'):
                receipt=i.fetch_private(c,back)
            self.assertEqual(set(receipt),i.EXPECTED_PKGS)
            self.assertFalse(marker.exists())
            self.assertTrue((opt/'deps/usr/sbin/nft').exists())
            self.assertTrue((back/'dependency-manifest.json').exists())
    def test_payload_compiles(self):
        compile(i.payload(target),'payload','exec')
    def test_reset_requires_single_target_and_confirmation(self):
        with tempfile.TemporaryDirectory() as td:
            f=Path(td)/'policy.json';f.write_text(json.dumps({'schema':'cd4.7b3-fleet-policy-v1','targets':[target]}))
            for args in (['--confirm-reset'],['--target','legacy-vps'],['--target','absent','--confirm-reset']):
                result=subprocess.run(['bash',str(ROOT/'vpn-toolkit.sh'),'--reset-traffic','--fleet-policy',str(f),*args],capture_output=True,timeout=5)
                self.assertEqual(result.returncode,2)
    def test_install_requires_confirmation(self):
        result=subprocess.run(['bash',str(ROOT/'vpn-toolkit.sh'),'--install-traffic','--fleet-policy','none'],capture_output=True,timeout=5)
        self.assertEqual(result.returncode,2)
if __name__=='__main__':unittest.main()
