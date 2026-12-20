#!/usr/bin/env python3
import contextlib
import copy
import sys
import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
usage=load('usage','tools/traffic/usage.py')
port_meter=load('port_meter','tools/traffic/port_meter.py')
quota=load('quota','tools/traffic/quota.py')
audit=load('audit','tools/audit/health.py')
snap=load('snapshot','tools/validation/snapshot.py')
verify=load('verify','tools/release/verify.py')
client=load('client','tools/validation/client-acceptance.py')
BOOT='00000000-0000-0000-0000-000000000001'
BOOT2='00000000-0000-0000-0000-000000000002'
TOKEN='d'*64
def ts(s):return int(dt.datetime.fromisoformat(s+'+00:00').timestamp())
NOW=ts('2026-12-18T12:00:00')

def conf():
    return 'server {\n'+''.join(
       f'    location = /{TOKEN}/{f} {{ alias /etc/vpn-deploy/subscriptions/{f}; default_type text/plain; }}\n'
       for f in usage.PROFILES)+'}\nserver {\n    listen 127.0.0.1:9000 ssl;\n}\n'

class UsageTests(unittest.TestCase):
    def state(self,period='monthly',now=NOW,expiry=0):
        return usage.new_state('eth0',50*1024**3,period,expiry,(BOOT,2,500,900),now)
    def test_baseline_zero(self):
        s=self.state()
        self.assertEqual((s['upload'],s['download']),(0,0))
        self.assertEqual(usage.header(s),'upload=0; download=0; total=53687091200')
    def test_delta_and_no_double_sample(self):
        old=self.state();s=usage.advance(old,(BOOT,2,600,1100),NOW+60)
        self.assertEqual((s['upload'],s['download']),(100,200))
        self.assertEqual(usage.advance(s,(BOOT,2,600,1100),NOW+120)['download'],200)
        self.assertEqual(old['download'],0)
    def test_overquota_not_clamped(self):
        s=self.state();s=usage.advance(s,(BOOT,2,600,s['quota']+1000),NOW+5)
        self.assertGreater(s['download'],s['quota'])
    def test_reboot_and_interface_replacement(self):
        s=usage.advance(self.state(),(BOOT,2,600,1100),NOW+5)
        t=usage.advance(s,(BOOT2,3,10,20),NOW+10)
        self.assertEqual((t['upload'],t['download'],t['discontinuities']),(110,220,1))
    def test_counter_decrease(self):
        s=usage.advance(self.state(),(BOOT,2,12,1100),NOW+5)
        self.assertEqual((s['upload'],s['download'],s['discontinuities']),(12,200,1))
    def test_monthly_boundary(self):
        t=ts('2026-12-31T23:55:00')
        s=usage.advance(self.state(now=t),(BOOT,2,600,1000),t+60)
        s=usage.advance(s,(BOOT,2,650,1130),t+360)
        self.assertEqual((s['upload'],s['download'],s['month']),(50,130,'2027-01'))
        self.assertEqual(usage.next_month(t),ts('2027-01-01T00:00:00'))
    def test_lifetime_boundary(self):
        t=ts('2026-12-31T23:55:00')
        s=usage.advance(self.state('lifetime',t),(BOOT,2,600,1000),t+60)
        s=usage.advance(s,(BOOT,2,650,1130),t+360)
        self.assertEqual((s['upload'],s['download']),(150,230))
    def test_backwards_clock(self):
        with self.assertRaises(usage.UsageError):usage.advance(self.state(),(BOOT,2,600,1100),NOW-1)
    def test_invalid_interface_and_types(self):
        for name in ['lo','../x','bad name','x\n','x'*16]:
            with self.subTest(name=name),self.assertRaises(usage.UsageError):usage.interface_name(name)
        for key,value in [('quota',0),('upload',-1),('download',True),('schema',999)]:
            s=self.state();s[key]=value
            with self.subTest(key=key),self.assertRaises(usage.UsageError):usage.validate(s)
    def test_configure_quota_without_reset(self):
        s=usage.advance(self.state(),(BOOT,2,600,1100),NOW+60)
        t=usage.change_quota(s,123,987)
        self.assertEqual((t['upload'],t['download'],t['quota'],t['expiry']),(100,200,123,987))
        self.assertEqual(t['rx'],s['rx'])
        self.assertEqual(usage.change_quota(t,456,0)['expiry'],0)
    def test_expiry_optional_not_reset(self):
        self.assertNotIn('expire',usage.header(self.state()))
        self.assertTrue(usage.header(self.state(expiry=12345)).endswith('expire=12345'))
    def test_render_only_owned_locations_reversible(self):
        original=conf();value=usage.header(self.state())
        result=usage.render(original,TOKEN,value)
        self.assertEqual(result.count('add_header Subscription-Userinfo'),3)
        self.assertIn('listen 127.0.0.1:9000 ssl;',result)
        self.assertEqual(usage.render(result,TOKEN,value),result)
        self.assertEqual(usage.render(result,TOKEN,None),original)
        newer=usage.render(result,TOKEN,usage.header(usage.advance(self.state(),(BOOT,2,510,905),NOW+5)))
        self.assertEqual(newer.count('add_header Subscription-Userinfo'),3)
    def test_render_conflict_rejected(self):
        for bad in (conf()+conf(),conf().replace('default_type text/plain','default_type text/yaml',1),
                    'add_header subscription-userinfo "x";\n'+conf(), 'add_header X-Example "x";\n'+conf()):
            with self.assertRaises(usage.UsageError):usage.render(bad,TOKEN,usage.header(self.state()))
        with self.assertRaises(usage.UsageError):usage.render(conf(),TOKEN,'a"; return 200;')
        with self.assertRaises(usage.UsageError):usage.render(conf(),'bad',usage.header(self.state()))
    def publish_fixture(self,fail=False):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);ng=root/'vpn.conf';ng.write_text(conf())
            (root/'secrets').mkdir();(root/'secrets/credentials.json').write_text(json.dumps({'subscription_token':TOKEN}))
            calls=[]
            def regular(p,private=False):return p.read_bytes(),p.stat()
            def atomic(p,b,prior=None):p.write_bytes(b)
            def command(*args):
                calls.append(args)
                if fail and args==('nginx','-t') and len([x for x in calls if x==args])==1:
                    raise usage.UsageError('fixture failure')
            with patch.multiple(usage,DATA=root,STATE=root,NGINX=ng,regular=regular,atomic=atomic,command=command,sync_dir=lambda _:None):
                if fail:
                    with self.assertRaises(usage.UsageError):usage.publish(self.state())
                    self.assertEqual(ng.read_text(),conf())
                else:
                    usage.publish(self.state())
                    self.assertIn('Subscription-Userinfo',ng.read_text())
                    before=len(calls);usage.publish(self.state())
                    self.assertEqual(len(calls),before)
                    usage.publish(self.state(),remove=True);self.assertEqual(ng.read_text(),conf())
                self.assertEqual((root/'nginx-original.conf').read_text(),conf())
                self.assertTrue(all('restart' not in call for call in calls))
    def test_publish_success_noop_remove(self):self.publish_fixture()
    def test_publish_rollback(self):self.publish_fixture(True)

class OtherTools(unittest.TestCase):
    def test_schedule_pass_pending_and_review(self):
        timer={'LastTriggerUSec':'100'}
        renew=dict(ActiveState='inactive',ExecMainStartTimestamp='101',ExecMainExitTimestamp='103',Result='success',ExecMainCode='1',ExecMainStatus='0')
        with patch.object(audit,'epoch',side_effect=lambda s:int(s)):
            self.assertEqual(audit.scheduled_result(timer,renew,90,110),'PASS')
            self.assertEqual(audit.scheduled_result(timer,renew,105,110),'PENDING')
            self.assertEqual(audit.scheduled_result(timer,{**renew,'ExecMainStatus':'1'},90,110),'REVIEW')
            self.assertEqual(audit.scheduled_result(timer,{**renew,'ActiveState':'activating'},90,110),'PENDING')
    def test_snapshot_modes(self):
        s=dict(schema=1,boot='a',network={},protected={},management={'x':{'sha256':'a','inode':1}},
               backup={'sha256':'b'},services={'x':dict(ActiveState='active',SubState='running',UnitFileState='enabled',MainPID='1')})
        t=copy.deepcopy(s);t['management']['x']['inode']=2
        self.assertEqual(snap.compare(s,t,'upgrade'),[])
        self.assertIn('management',snap.compare(s,t,'idempotency'))
        t['boot']='b';t['services']['x']['MainPID']='2'
        self.assertEqual(snap.compare(s,t,'reboot'),[])
        t['protected']['x']=1
        self.assertIn('protected',snap.compare(s,t,'reboot'))
    def test_zip_ledger_exact_coverage(self):
        h=lambda b:hashlib.sha256(b).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            zpath=Path(tmp)/'release.zip'
            for case in ('pass','extra','traversal','wrong'):
                with zipfile.ZipFile(zpath,'w') as z:
                    z.writestr('package/a.txt',b'a')
                    z.writestr('package/SOURCE-MANIFEST.sha256',(h(b'b' if case=='wrong' else b'a')+'  ./a.txt\n').encode())
                    if case=='extra':z.writestr('package/extra.txt',b'b')
                    if case=='traversal':z.writestr('package/../evil',b'b')
                if case=='pass':self.assertEqual(verify.verify(zpath,h(zpath.read_bytes())),1)
                else:
                    with self.assertRaises(ValueError):verify.verify(zpath,h(zpath.read_bytes()))
    def test_zip_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'a.zip';path.write_bytes(b'invalid')
            with self.assertRaises(ValueError):verify.verify(path,'0'*64)
    def test_zip_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'release.zip'
            with zipfile.ZipFile(path,'w') as z:
                info=zipfile.ZipInfo('root/link');info.create_system=3;info.external_attr=(stat.S_IFLNK|0o777)<<16
                z.writestr(info,'outside');z.writestr('root/SOURCE-MANIFEST.sha256','')
            with self.assertRaises(ValueError):verify.verify(path,hashlib.sha256(path.read_bytes()).hexdigest())
    def test_client_usage_headers(self):
        h=b'HTTP/1.1 200 OK\r\nSubscription-Userinfo: upload=1; download=2; total=50\r\n\r\n'
        self.assertEqual(client.verify_usage(h,50),(1,2,50))
        for bad in (h+h,b'HTTP/1.1 200 OK\r\n',h.replace(b'total=50',b'total=51'),h.replace(b'upload=1',b'upload=-1')):
            with self.assertRaises(client.CheckError):client.verify_usage(bad,50)
    def test_client_remote_inventory_generic(self):
        with patch.multiple(client,HOST='sub.example.net',SERVER='reality.example.net',IP='192.0.2.10',SSH_HOST='example-vps',SUB_PORT=9448,USE_SUDO=True):
            out=''.join(f'{k}\thttps://{client.HOST}:9448/{TOKEN}/{v}\n' for k,v in client.PROFILES.items())
            out+=''.join(f"{'a'*64}  /etc/vpn-deploy/subscriptions/{v}\n" for v in client.PROFILES.values())
            with patch.object(client,'run',return_value=subprocess.CompletedProcess([],0,out.encode(),b'')) as mock:
                urls,hashes=client.get_ssh_metadata()
                self.assertEqual(len(urls),3);self.assertEqual(len(hashes),3)
                self.assertIn('example-vps',mock.call_args.args[0])
                self.assertIn('sudo -n',mock.call_args.args[0][-1])
class PortAndQuota(unittest.TestCase):
    def state(self, amount=0, now=NOW):
        s=usage.new_state('eth0',100,'monthly',0,(BOOT,2,500,900),now,'vpn-ports')
        s['upload']=amount
        return s

    def test_port_scope(self):
        cfg=(ROOT/'config/server.env.example').read_text()
        plan=port_meter.plan_text(cfg,'eth0')
        self.assertIn('tcp dport { 443, 8443, 2053, 8388, 8446, 8447 }',plan)
        self.assertIn('udp sport { 8444, 8445, 8388 }',plan)
        self.assertEqual(plan.count('counter name client_'),4)
        for prohibited in ('8448','9443','drop','reject','flush','masquerade'):
            self.assertNotIn(prohibited,plan)
        self.assertEqual(plan.count('policy accept'),2)
        for bad in ('lo','eth0";drop'):
            with self.assertRaises(ValueError):port_meter.plan_text(cfg,bad)
        with self.assertRaises(ValueError):port_meter.plan_text(cfg.replace('REALITY_PORT=443','REALITY_PORT=22'),'eth0')

    def test_counter_decode(self):
        c=[{'counter':{'family':'inet','table':port_meter.TABLE,'name':n,'bytes':v}} for n,v in [('client_upload',12),('client_download',34)]]
        def raw(entries):return json.dumps({'nftables':entries})
        self.assertEqual(port_meter.parse_counters(raw(c)),(12,34))
        for bad in (c+c,c[:1],c+[{'counter':{'family':'inet','table':port_meter.TABLE,'name':'other','bytes':0}}]):
            with self.assertRaises(ValueError):port_meter.parse_counters(raw(bad))

    def test_foreign_table_refused(self):
        cfg=(ROOT/'config/server.env.example').read_text()
        with tempfile.TemporaryDirectory() as t, patch.object(port_meter,'exists',return_value=True), patch.object(port_meter,'nft') as nft:
            with self.assertRaises(ValueError):port_meter.read('eth0',cfg,Path(t),None,None,True)
            nft.assert_not_called()

    def test_meter_transaction_recreation_and_owned_removal(self):
        cfg=(ROOT/'config/server.env.example').read_text()
        entries=[{'counter':{'family':'inet','table':port_meter.TABLE,'name':n,'bytes':v}} for n,v in [('client_upload',12),('client_download',34)]]
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);calls=[];present=[False]
            def nft(*args,data=None):
                calls.append(args)
                if args==('-f','-'):present[0]=True
                elif args[0]=='delete':present[0]=False
                elif args[:2]==('-j','list'):return json.dumps({'nftables':entries}).encode()
                return b''
            def regular(p,private=False):return p.read_bytes(),p.stat()
            def atomic(p,b):p.write_bytes(b)
            # Stub only the host interface lookup and nft side effects.
            with patch.object(port_meter,'Path',return_value=root), \
                 patch.multiple(port_meter,exists=lambda:present[0],signature=lambda:'a'*64,nft=nft):
                index=root/'eth0'/'ifindex';index.parent.mkdir();index.write_text('2')
                first=port_meter.read('eth0',cfg,root,regular,atomic,True)
                self.assertEqual(first[1:],(2,12,34))
                self.assertEqual(calls[:2],[('-c','-f','-'),('-f','-')])
                self.assertEqual(port_meter.read('eth0',cfg,root,regular,atomic),first)
                present[0]=False
                second=port_meter.read('eth0',cfg,root,regular,atomic)
                self.assertNotEqual(first[0],second[0])
                port_meter.remove(root,regular)
                self.assertFalse(present[0])
                self.assertEqual(calls[-1],('delete','table','inet',port_meter.TABLE))

    def test_meter_remove_refuses_mismatched_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'port-meter.json').write_text(json.dumps({'signature':'a'*64}))
            with patch.multiple(port_meter,exists=lambda:True,signature=lambda:'b'*64), patch.object(port_meter,'nft') as nft:
                with self.assertRaises(ValueError):port_meter.remove(root,lambda p,private=False:(p.read_bytes(),p.stat()))
                nft.assert_not_called()

    def test_paused_and_month_reset(self):
        s=self.state(100,ts('2026-12-31T23:59:00'))
        s=usage.advance(s,(BOOT,2,1300,1900),ts('2027-01-01T00:00:00'),paused=True)
        self.assertEqual((s['upload'],s['download'],s['month']),(0,0,'2027-01'))
        s=usage.advance(s,(BOOT,2,1310,1920),ts('2027-01-01T00:05:00'))
        self.assertEqual((s['upload'],s['download']),(10,20))

    @contextlib.contextmanager
    def fixture(self, policy=True):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);states={u:'active' for u in quota.UNITS};enabled={u:'enabled' for u in quota.UNITS};calls=[]
            if policy:(root/'quota-policy.json').write_text(json.dumps(quota.POLICY))
            def action(verb,unit):
                calls.append((verb,unit));states[unit]='active' if verb=='start' else 'inactive'
            with patch.multiple(quota,DATA=root,owned_gates=lambda:None,active=lambda u:states[u],
                                enabled=lambda u:enabled[u],action=action,get=lambda p:json.loads(p.read_bytes())), \
                 patch.multiple(usage,certificate_guard=contextlib.nullcontext,atomic=lambda p,b:p.write_bytes(b),
                                regular=lambda p,private=False:(p.read_bytes(),p.stat()),sync_dir=lambda p:None), \
                 patch.object(quota.time,'time',return_value=NOW) as clock:
                yield root,states,enabled,calls,clock

    def test_enforcement_no_policy(self):
        with self.fixture(False) as (root,states,enabled,calls,clock):
            quota.reconcile(self.state(101))
            self.assertEqual(calls,[]);self.assertFalse((root/'quota.blocked').exists())

    def test_threshold_stop_and_same_month_noop(self):
        with self.fixture() as (root,states,enabled,calls,clock):
            quota.reconcile(self.state(99));self.assertEqual(calls,[])
            quota.reconcile(self.state(100))
            self.assertEqual(calls,[('stop',u) for u in quota.UNITS])
            self.assertTrue((root/'quota.blocked').exists())
            quota.reconcile(self.state(100));self.assertEqual(len(calls),2)

    def test_next_month_resumes_only_eligible(self):
        with self.fixture() as (root,states,enabled,calls,clock):
            states[quota.UNITS[1]]='inactive'
            quota.reconcile(self.state(101))
            self.assertEqual(calls,[('stop',quota.UNITS[0])])
            nxt=ts('2027-01-01T00:05:00');clock.return_value=nxt
            quota.reconcile(self.state(0,nxt))
            self.assertEqual(calls,[('stop',quota.UNITS[0]),('start',quota.UNITS[0])])
            self.assertFalse((root/'quota.blocked').exists());self.assertFalse((root/'quota-journal.json').exists())

    def test_independently_disabled_not_resumed(self):
        with self.fixture() as (root,states,enabled,calls,clock):
            quota.reconcile(self.state(100));enabled[quota.UNITS[1]]='disabled'
            nxt=ts('2027-01-01T00:05:00');clock.return_value=nxt
            quota.reconcile(self.state(0,nxt))
            self.assertEqual(calls[-1],('start',quota.UNITS[0]))
            self.assertNotIn(('start',quota.UNITS[1]),calls)

    def test_manual_release_requires_headroom(self):
        with self.fixture() as (root,states,enabled,calls,clock):
            quota.reconcile(self.state(100));quota.reconcile(self.state(100),True)
            self.assertTrue((root/'quota.blocked').exists());self.assertEqual(len(calls),2)
            quota.reconcile(self.state(50),True)
            self.assertFalse((root/'quota.blocked').exists());self.assertEqual(len(calls),4)

    def test_stale_sample_and_wrong_source_refused(self):
        with self.fixture() as (root,states,enabled,calls,clock):
            clock.return_value=NOW+361
            with self.assertRaises(ValueError):quota.reconcile(self.state(101))
            clock.return_value=NOW;s=self.state(101);s['source']='interface'
            with self.assertRaises(ValueError):quota.reconcile(s)
            self.assertEqual(calls,[])

    def test_failed_stop_leaves_marker_and_recovery_journal(self):
        with self.fixture() as (root,states,enabled,calls,clock):
            with patch.object(quota,'action',side_effect=ValueError('fixture stop failure')):
                with self.assertRaises(ValueError):quota.reconcile(self.state(100))
            self.assertTrue((root/'quota.blocked').exists())
            self.assertTrue((root/'quota-journal.json').exists())
            quota.reconcile(self.state(100));self.assertEqual(len(calls),2)

if __name__=='__main__':unittest.main(verbosity=2)
