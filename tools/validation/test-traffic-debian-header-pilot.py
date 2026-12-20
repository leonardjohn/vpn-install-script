#!/usr/bin/env python3
"""Unprivileged scope, exact header and HTTPS request tests."""
import copy
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock,patch

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod
w=load('header',Path(__file__).with_name('traffic-debian-header-pilot.py'))
H='upload=5043416; download=56212396; total=7000000000000'
Q=7*10**12
def baseline(raw):
    return {'host':{'protected':{w.NGINX:w.sha(raw),'other':'stay'},'services':{'nginx':1}},
            'runtime':{'protected':{w.NGINX:{'sha256':w.sha(raw),'mode':420},'other':{}},'extra':12},
            'firewall':{'keep':'yes'},'renewal':{'status':'inactive'}}
class Test(unittest.TestCase):
    def test_expected_header(self):
        self.assertEqual(w.validated_header(H,Q),H)
    def test_invalid_header(self):
        for v in ('',H+'; expire=999',H.replace('5043416','-1'),H.replace('7000000000000','9000'),
                  H.replace('5043416',str(Q)),H+'\r\nX: foo'):
            with self.subTest(v=v),self.assertRaises(w.Check):w.validated_header(v,Q)
    def test_take_snapshot_only_nginx_hash(self):
        a=baseline(b'a');before=copy.deepcopy(a)
        b=w.expected_snapshot(a,b'a',b'b')
        self.assertEqual(a,before)
        self.assertEqual(b,baseline(b'b'))
    def test_reject_inconsistent_baseline(self):
        for trail in ('host','runtime'):
            a=baseline(b'a')
            if trail=='host':a[trail]['protected'][w.NGINX]='x'
            else:a[trail]['protected'][w.NGINX]['sha256']='x'
            with self.assertRaises(w.Check):w.expected_snapshot(a,b'a',b'b')
    def test_dump_difference(self):
        w.verify_dump(b'prefix original suffix',b'prefix rendered suffix',b'original',b'rendered')
        for a,b in ((b'original original',b'rendered'),(b'original',b'rendered rendered'),
                    (b'prefix original',b'altered rendered')):
            with self.assertRaises(w.Check):w.verify_dump(a,b,b'original',b'rendered')
    def test_exact_get(self):
        w.verify_response((200,[H],b'body'),200,H,w.sha(b'body'))
    def test_missing_duplicate_stale_header(self):
        for h in ([],[H,H],[H.replace('5043416','0')],[H+'; expire=1']):
            with self.assertRaises(w.Check):w.verify_response((200,h,b'body'),200,H,w.sha(b'body'))
    def test_body_and_status_mismatch(self):
        for r in ((200,[H],b'bad'),(302,[H],b'body'),(401,[H],b'body')):
            with self.assertRaises(w.Check):w.verify_response(r,200,H,w.sha(b'body'))
    def test_negative_probe(self):
        w.verify_response((404,[],b'not found'),404,None)
        for r in ((404,[H],b'not found'),(200,[],b'not found')):
            with self.assertRaises(w.Check):w.verify_response(r,404,None)
    def test_full_https_matrix(self):
        token='f'*64; hashes={n:w.sha(n.encode()) for n in w.PROFILES}
        def response(host,address,path,method,work):
            if not path.startswith('/'+token+'/'):return (404,[],b'not found')
            name=path.split('/')[-1]
            return (200,[H],name.encode() if method=='GET' else b'')
        with patch.object(w,'request',side_effect=response) as m:
            w.verify_https('sub.example.net','127.0.0.1',token,hashes,H,Path('/unused'))
        self.assertEqual(m.call_count,10)
        self.assertTrue(all(t.args[1]=='127.0.0.1' for t in m.call_args_list))
    def test_curl_token_only_stdin_and_direct_tls(self):
        token='a'*64
        def fake(cmd,**kw):
            self.assertNotIn(token,' '.join(cmd));self.assertIn(token.encode(),kw['input'])
            self.assertNotIn('--insecure',cmd);self.assertNotIn('-k',cmd);self.assertNotIn('--location',cmd)
            self.assertIn('--noproxy',cmd);self.assertIn('sub.example.net:8448:127.0.0.1',cmd)
            Path(cmd[cmd.index('--dump-header')+1]).write_bytes(('HTTP/1.1 200 OK\r\nSubscription-Userinfo: '+H+'\r\n\r\n').encode())
            Path(cmd[cmd.index('--output')+1]).write_bytes(b'body')
            return subprocess.CompletedProcess(cmd,0,b'200 127.0.0.1',b'')
        with tempfile.TemporaryDirectory() as d,patch.object(w.subprocess,'run',side_effect=fake):
            self.assertEqual(w.request('sub.example.net','127.0.0.1','/'+token+'/mihomo.yaml','GET',Path(d)),(200,[H],b'body'))
    def test_wrong_peer_or_tls_failure(self):
        with tempfile.TemporaryDirectory() as d:
            for result in (subprocess.CompletedProcess([],0,b'200 192.0.2.2',b''),subprocess.CompletedProcess([],60,b'',b'tls error')):
                with patch.object(w.subprocess,'run',return_value=result),self.assertRaises(w.Check):
                    w.request('sub.example.net','192.0.2.1','/','GET',Path(d))
    def test_bad_url_refused(self):
        with patch.object(w.subprocess,'run') as m,self.assertRaises(w.Check):
            w.request('sub.example.net','192.0.2.1','/../../foo','GET',Path('/unused'))
        m.assert_not_called()
    def test_timer_and_extra_state_refused(self):
        with tempfile.TemporaryDirectory() as d:
            pilot=Mock();pilot.DATA=Path(d)
            for n in ('lock','usage.json','port-meter.json','nginx-original.conf'):(pilot.DATA/n).touch()
            p=Mock();p.ADDED_UNITS=('vpn-traffic-sample.timer',);p.load_state.return_value='not-found'
            with patch.object(w.os.path,'lexists',return_value=False):
                w.check_meter_files(pilot,p,True)
                p.load_state.return_value='loaded'
                with self.assertRaises(w.Check):w.check_meter_files(pilot,p,True)
                p.load_state.return_value='not-found'
                (pilot.DATA/'quota-policy.json').touch()
                with self.assertRaises(w.Check):w.check_meter_files(pilot,p,True)
    def test_released_render_roundtrip(self):
        # Works from the integrated repository layout.
        root=Path(__file__).resolve().parents[2]
        u=load('release_usage',root/'tools/traffic/usage.py')
        token='a'*64
        old='server {\n'+''.join(f'    location = /{token}/{n} {{ alias /etc/vpn-deploy/subscriptions/{n}; default_type text/plain; }}\n' for n in w.PROFILES)+'    location / { return 404; }\n}\n'
        new=u.render(old,token,H)
        self.assertEqual(new.count('add_header Subscription-Userinfo'),3)
        self.assertEqual(u.render(new,token,None),old)
        w.verify_dump(b'prefix\n'+old.encode()+b'\nsuffix',b'prefix\n'+new.encode()+b'\nsuffix',old.encode(),new.encode())
    def test_platform_refuses_arm(self):
        u=Mock()
        with patch.object(w.platform,'machine',return_value='aarch64'),self.assertRaises(w.Check):
            w.publish(Mock(),Mock(),Mock(),u,Mock(),Mock(),Mock())
        u.platform_gate.assert_called_once()
    def test_private_backup_and_ledger_permissions(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as d:
            directory=Path(d); directory.chmod(0o700)
            owner=Mock(DATA=directory);u=Mock()
            for n in ('lock','usage.json','port-meter.json','nginx-original.conf'):(directory/n).touch()
            u.regular.return_value=(b'',SimpleNamespace(st_uid=0,st_gid=0,st_mode=0o100600))
            w.check_private(owner,u,True)
            self.assertEqual(u.regular.call_count,4)
            with self.assertRaises(w.Check):w.check_private(owner,u,False)
            u.regular.return_value=(b'',SimpleNamespace(st_uid=0,st_gid=0,st_mode=0o100644))
            with self.assertRaises(w.Check):w.check_private(owner,u,True)
    def test_client_root_ssh_without_sudo(self):
        from types import SimpleNamespace
        a=SimpleNamespace(host='debian-vps',egress_ip='192.0.2.1',expected_header=H,quota_bytes=Q,
            archive=Path('/unused'),subscription_host='sub.example.net',server='vpn.example.net',mihomo='/unused')
        m=Mock();m.get_ssh_metadata.return_value=({'mihomo.yaml':'https://sub.example.net:8448/'+'f'*64+'/mihomo.yaml'},{})
        with tempfile.TemporaryDirectory() as d,patch.object(w.sys,'platform','darwin'),patch.object(w.os,'geteuid',return_value=1000),patch.object(w.Path,'home',return_value=Path(d)),patch.object(w,'client_module',return_value=m),patch.object(w,'verify_https'):
            w.client(a)
        self.assertIs(m.USE_SUDO,False)
        self.assertEqual(m.EXPECTED_USAGE_TOTAL,Q)
if __name__=='__main__':unittest.main(verbosity=2)
