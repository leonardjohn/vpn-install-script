#!/usr/bin/env python3
"""Unprivileged guard tests; do not invoke a real systemd manager."""
import hashlib
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

spec=importlib.util.spec_from_file_location('quota_native',Path(__file__).with_name('quota-native.py'))
native=importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)

class Guards(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work=Path(self.tmp.name)
        self.lab=native.Lab(self.work,'vpn-cd45-lab-0123456789ab')
        self.mock=patch.object(native,'run',return_value='active')
        self.run=self.mock.start();self.addCleanup(self.mock.stop)
    def test_names(self):
        self.assertEqual(self.lab.a,'vpn-cd45-lab-0123456789ab-engine-a.service')
        for prefix,role in [('xray','engine-a.service'),(self.lab.prefix,'xray.service')]:
            with self.assertRaises(native.Stop):native.unit_name(prefix,role)
    def test_production_lifecycle_rejected(self):
        for verb in ('start','stop','reset-failed','enable','disable'):
            for name in native.PRODUCTION+('ssh.service','sshd.service'):
                args=(verb,name) if verb not in ('enable','disable') else (verb,'--no-reload',name)
                with self.assertRaises(native.Stop):self.lab.ctl(*args)
        self.run.assert_not_called()
    def test_extra_flags_rejected(self):
        for args in [('daemon-reload','--user'),('restart',self.lab.a),('stop',self.lab.a,self.lab.b),
                     ('show','-p','Environment','--value',self.lab.a),('enable','--now',self.lab.a)]:
            with self.assertRaises(native.Stop):self.lab.ctl(*args)
        self.run.assert_not_called()
    def test_alias_only_prerequisites(self):
        self.lab.call_adapter('systemctl','start','vpn-traffic-meter.service')
        self.run.assert_called_once_with('systemctl','start',self.lab.meter)
        self.run.reset_mock()
        self.lab.call_adapter('systemctl','is-active','--quiet','vpn-traffic-sample.timer')
        self.run.assert_called_once_with('systemctl','is-active','--quiet',self.lab.sample)
        self.run.reset_mock()
        for args in [('systemctl','stop','vpn-traffic-meter.service'),('systemctl','start','xray.service'),
                     ('systemctl','start','vpn-traffic-publish.timer')]:
            with self.assertRaises(native.Stop):self.lab.call_adapter(*args)
        self.run.assert_not_called()
    def test_restorecon_allowlist(self):
        self.lab.call_adapter('restorecon',str(native.ROOT/(self.lab.a+'.d')/self.lab.drop_name))
        self.run.assert_called_once()
        self.run.reset_mock()
        for path in ('/etc/vpn-deploy','/usr/local/bin/xray','/etc/systemd/system/xray.service'):
            with self.assertRaises(native.Stop):self.lab.call_adapter('restorecon',path)
        self.run.assert_not_called()
    def test_fail_once(self):
        self.lab.failed_once=('stop',self.lab.b)
        with self.assertRaises(subprocess.CalledProcessError):self.lab.ctl('stop',self.lab.b)
        self.run.assert_not_called()
        self.lab.ctl('stop',self.lab.b)
        self.run.assert_called_once_with('systemctl','stop',self.lab.b)
    def test_no_cleanup_before_creation(self):
        self.lab.cleanup()
        self.run.assert_not_called()
    def test_not_found_systemd_compat(self):
        for code in (0,1,4):
            with patch.object(native.subprocess,'run',return_value=subprocess.CompletedProcess([],code,b'not-found\n',b'')):
                self.assertEqual(native.load_state(self.lab.a),'not-found')
        with patch.object(native.subprocess,'run',return_value=subprocess.CompletedProcess([],1,b'',b'error')):
            with self.assertRaises(subprocess.CalledProcessError):native.load_state(self.lab.a)
    def test_exclusive_creation(self):
        path=self.work/'exists'
        native.write_exclusive(path,'one')
        with self.assertRaises(FileExistsError):native.write_exclusive(path,'two')
        self.assertEqual(path.read_text(),'one')
    def archive(self,bad=None):
        entries={'tools/traffic/'+m:('# '+m+'\n').encode() for m in native.MODULES}
        ledger=''.join(hashlib.sha256(v).hexdigest()+'  ./'+k+'\n' for k,v in entries.items())
        if bad=='manifest':ledger=ledger.replace(ledger[:64],'0'*64,1)
        output=io.BytesIO()
        with zipfile.ZipFile(output,'w') as z:
            for k,v in entries.items():z.writestr('candidate/'+k,v)
            z.writestr('candidate/SOURCE-MANIFEST.sha256',ledger)
            if bad=='traversal':z.writestr('candidate/../unsafe',b'bad')
        blob=output.getvalue();path=self.work/'zip';path.write_bytes(blob)
        return path,hashlib.sha256(blob).hexdigest()
    def test_extract_exact_modules(self):
        path,digest=self.archive()
        native.modules(path,digest,self.work)
        for m in native.MODULES:self.assertEqual((self.work/m).read_text(),'# '+m+'\n')
    def test_archive_mismatch(self):
        path,_=self.archive()
        with self.assertRaises(native.Stop):native.modules(path,'0'*64,self.work)
        for m in native.MODULES:self.assertFalse((self.work/m).exists())
    def test_manifest_mismatch(self):
        path,digest=self.archive('manifest')
        with self.assertRaises(native.Stop):native.modules(path,digest,self.work)
    def test_traversal(self):
        path,digest=self.archive('traversal')
        with self.assertRaises(native.Stop):native.modules(path,digest,self.work)
        self.assertFalse((self.work.parent/'unsafe').exists())

if __name__=='__main__':unittest.main(verbosity=2)
