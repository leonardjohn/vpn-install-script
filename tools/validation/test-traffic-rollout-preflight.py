#!/usr/bin/env python3
"""Pure preflight guard tests; no actual systemd, Nginx or nft interaction."""
import importlib.util
import pathlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('preflight',pathlib.Path(__file__).with_name('traffic-rollout-preflight.py'))
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)

def fixture():
    return {**{k:str(v) for k,v in p.PORTS.items()},'FALLBACK_PORT':'9000',
            'ADDRESS_MODE':'domain','SUBSCRIPTION_HOST':'sub.example.net','SERVER_ADDRESS':'vpn.example.net'}

def socket_rows(cfg):
    out=[]
    for proto,keys in [('tcp',('REALITY_PORT','XHTTP_PORT','ANYTLS_PORT','SS_PORT','TROJAN_PORT','VMESS_PORT','SUBSCRIPTION_PORT')),
                       ('udp',('HY2_PORT','TUIC_PORT','SS_PORT'))]:
        for key in keys:
            owner='nginx' if key=='SUBSCRIPTION_PORT' else ('xray' if key in ('REALITY_PORT','XHTTP_PORT','TROJAN_PORT','VMESS_PORT') else 'sing-box')
            addr='*' if owner=='xray' else '0.0.0.0'
            out.append(f'{proto} LISTEN 0 0 {addr}:{cfg[key]} 0.0.0.0:* users:(("{owner}",pid=123,fd=1))')
    out.append(f'tcp LISTEN 0 0 127.0.0.1:{cfg["FALLBACK_PORT"]} 0.0.0.0:* users:(("nginx",pid=456,fd=1))')
    return ('\n'.join(out)+'\n').encode()

class Test(unittest.TestCase):
    def test_env(self):
        cfg=fixture()
        raw='\n'.join(f'{k}="{v}"' for k,v in cfg.items()).encode()
        self.assertEqual(p.parse_env(raw),cfg)
        p.validate_ports(cfg)
    def test_env_duplicate(self):
        with self.assertRaises(p.Check):p.parse_env(b'REALITY_PORT=443\nREALITY_PORT=444')
    def test_nonstandard_port_rejected(self):
        cfg=fixture();cfg['SS_PORT']='22'
        with self.assertRaises(p.Check):p.validate_ports(cfg)
    def test_ipv4_only_rejected(self):
        cfg=fixture();cfg['ADDRESS_MODE']='ipv4'
        with self.assertRaises(p.Check):p.validate_ports(cfg)
    def test_headers_normal(self):
        raw=b'server {\n  listen 8448 ssl;\n}\n'
        dump=b'# configuration file /etc/nginx/nginx.conf:\nhttp {}\n\n# configuration file /etc/nginx/conf.d/vpn-deploy.conf:\n'+raw+b'\n'
        p.check_headers(dump,raw)
    def test_headers_inheritance_refused(self):
        raw=b'server {}\n'
        for directive in (b'add_header X-Frame-Options DENY;',b'add_header_inherit merge;',b'more_set_headers "x:y";'):
            dump=b'# configuration file /etc/nginx/nginx.conf:\n'+directive+b'\n# configuration file /etc/nginx/conf.d/vpn-deploy.conf:\n'+raw
            with self.assertRaises(p.Check):p.check_headers(dump,raw)
    def test_wrong_include_refused(self):
        with self.assertRaises(p.Check):p.check_headers(b'# configuration file /etc/nginx/conf.d/vpn-deploy.conf:\nserver {}\n',b'server { }\n')
        with self.assertRaises(p.Check):p.check_headers(b'other config',b'server {}')
    def test_interface(self):
        self.assertEqual(p.check_routes('eth0',[{'dst':'default','dev':'eth0'}],[{'ifname':'eth0','flags':['UP'],'ifindex':2}]),2)
    def test_multiple_routes_or_down_refused(self):
        for routes,links in [([{'dst':'default','dev':'eth0'},{'dst':'default','dev':'eth1'}],[{'ifname':'eth0','flags':['UP'],'ifindex':2}]),
                             ([{'dst':'default','dev':'eth0'}],[{'ifname':'eth0','flags':[],'ifindex':2}])]:
            with self.assertRaises(p.Check):p.check_routes('eth0',routes,links)
    def test_listeners(self):
        p.listeners(socket_rows(fixture()),fixture())
    def test_wrong_process(self):
        cfg=fixture()
        with self.assertRaises(p.Check):p.listeners(socket_rows(cfg).replace(b'"xray"',b'"other"'),cfg)
    def test_exposed_fallback(self):
        cfg=fixture()
        with self.assertRaises(p.Check):p.listeners(socket_rows(cfg).replace(b'127.0.0.1:9000',b'0.0.0.0:9000'),cfg)
    def test_missing_udp(self):
        cfg=fixture()
        rows=socket_rows(cfg).splitlines()
        with self.assertRaises(p.Check):p.listeners(b'\n'.join(r for r in rows if not r.startswith(b'udp')),cfg)
    def test_load_notfound(self):
        for code in (0,1,4):
            with patch.object(p.subprocess,'run',return_value=subprocess.CompletedProcess([],code,b'not-found\n',b'')):
                self.assertEqual(p.load_state('vpn-traffic-meter.service'),'not-found')
        with patch.object(p.subprocess,'run',return_value=subprocess.CompletedProcess([],1,b'',b'error')):
            with self.assertRaises(subprocess.CalledProcessError):p.load_state('vpn-traffic-meter.service')
    def test_archive_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive=pathlib.Path(tmp)/'bad.zip';archive.write_bytes(b'invalid')
            with self.assertRaises(p.Check):p.extract(archive,pathlib.Path(tmp))
            self.assertFalse((pathlib.Path(tmp)/'usage.py').exists())

if __name__=='__main__':unittest.main(verbosity=2)
