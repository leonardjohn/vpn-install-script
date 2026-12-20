#!/usr/bin/env python3
"""Unprivileged checks for the manually invoked native lab harness."""
import hashlib
import importlib.util
import io
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('native',HERE/'traffic-native.py')
native=importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)

def archive(path,extra=None,bad_manifest=False):
    contents={'tools/traffic/'+k:('fixture '+k).encode() for k in native.MODULES}
    contents['another.txt']=b'not a module'
    if extra:contents.update(extra)
    lines=[]
    for name,data in contents.items():
        sha=hashlib.sha256(data).hexdigest()
        if bad_manifest and name.endswith('usage.py'):sha='0'*64
        lines.append(sha+'  ./'+name+'\n')
    with zipfile.ZipFile(path,'w') as z:
        for name,data in contents.items():z.writestr('root/'+name,data)
        z.writestr('root/SOURCE-MANIFEST.sha256',''.join(lines))
    return hashlib.sha256(path.read_bytes()).hexdigest()

class HarnessTests(unittest.TestCase):
    def test_extract_only_approved_modules(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);z=p/'a.zip';out=p/'out';out.mkdir()
            native.prepare_modules(z,archive(z),out)
            self.assertEqual({f.name for f in out.iterdir()},set(native.MODULES))
    def test_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);z=p/'a.zip';archive(z)
            with self.assertRaises(native.Stop):native.prepare_modules(z,'0'*64,p)
    def test_module_manifest_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);z=p/'a.zip'
            with self.assertRaises(native.Stop):native.prepare_modules(z,archive(z,bad_manifest=True),p)
    def test_path_traversal_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);z=p/'a.zip'
            with self.assertRaises(native.Stop):native.prepare_modules(z,archive(z,{'../escape':b'no'}),p)
    def test_symlink_archive_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);z=p/'a.zip';sha=archive(z)
            link=p/'link.zip';link.symlink_to(z)
            with self.assertRaises(OSError):native.prepare_modules(link,sha,p)
    def test_same_host_net_or_mount_refused(self):
        with patch.object(native,'ns',side_effect=lambda pid='self',kind='net':{'net':'net-now','mnt':'mnt-now'}[kind]):
            with self.assertRaises(native.Stop):native.assert_isolated('net-now','old')
            with self.assertRaises(native.Stop):native.assert_isolated('old','mnt-now')
    def test_pid_one_namespace_refused(self):
        with patch.object(native,'ns',side_effect=lambda pid='self',kind='net':'same-'+kind):
            with self.assertRaises(native.Stop):native.assert_isolated('old-net','old-mnt')
    def test_isolated_namespace_identity_accepted(self):
        with patch.object(native,'ns',side_effect=lambda pid='self',kind='net':str(pid)+'-'+kind):
            native.assert_isolated('old-net','old-mnt')
    def test_socket_helper_tcp_udp_loopback(self):
        # This test itself uses only unprivileged loopback echo sockets, no nft.
        for proto,t in [('tcp',socket.SOCK_STREAM),('udp',socket.SOCK_DGRAM)]:
            with self.subTest(proto=proto):
                with socket.socket(socket.AF_INET,t) as s:
                    s.bind(('127.0.0.1',0));port=s.getsockname()[1]
                class Peer:pid=1
                native.exchange(Peer(),proto,'127.0.0.1',port,local=True)

if __name__=='__main__':unittest.main(verbosity=2)
