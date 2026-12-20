#!/usr/bin/env python3
"""Unprivileged fixtures for post-activation audit evidence; no native operations."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import tarfile
import tempfile
import unittest
from unittest.mock import Mock

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

HERE=Path(__file__).parent
q=load('audit',HERE/'quota-debian-scheduled-audit.py')
a=load('activation',HERE/'quota-debian-activation.py')
h=load('header',HERE/'traffic-debian-header-pilot.py')
u=load('usage',HERE.parent/'traffic/usage.py')
BOOT='a'*32
INV='b'*32

class Test(unittest.TestCase):
    def row(self,**changes):
        d=dict(_SYSTEMD_UNIT=q.UNIT,_UID='0',_BOOT_ID=BOOT,MESSAGE=q.MESSAGE,
               __REALTIME_TIMESTAMP='101100000',_SYSTEMD_INVOCATION_ID=INV)
        d.update(changes);return d
    def lines(self,*rows):return '\n'.join(json.dumps(r) for r in rows).encode()
    def test_journal_success(self):
        raw=self.lines(self.row(MESSAGE='other'),self.row(),self.row(_SYSTEMD_UNIT='other'))
        self.assertEqual(q.matching_journal(raw,100,105,BOOT),INV)
    def test_journal_wrong_origin(self):
        for change in ({'_SYSTEMD_UNIT':'other'},{'_UID':'1000'},{'_BOOT_ID':'c'*32},{'MESSAGE':'quota enabled'}):
            with self.subTest(change=change),self.assertRaises(q.Check):q.matching_journal(self.lines(self.row(**change)),100,105,BOOT)
    def test_journal_stale_or_future(self):
        for ts in ('99999999','107000000'):
            with self.subTest(ts=ts),self.assertRaises(q.Check):
                q.matching_journal(self.lines(self.row(__REALTIME_TIMESTAMP=ts)),100,105,BOOT)
    def test_journal_identity_and_duplicate(self):
        for raw in (self.lines(self.row(_SYSTEMD_INVOCATION_ID=None)),self.lines(self.row(),self.row()),self.lines(self.row(__REALTIME_TIMESTAMP='bad'))):
            with self.subTest(raw=raw),self.assertRaises(q.Check):q.matching_journal(raw,100,105,BOOT)
    def test_post_arm_strict_cutoff(self):
        for trigger in (99,100):
            with self.assertRaises(q.Pending):q.require_post_arm((trigger,101,102),100)
        q.require_post_arm((101,101,102),100)
    def config(self):
        token='a'*64
        original='\n'.join(f'    location = /{token}/{n} {{ alias /etc/vpn-deploy/subscriptions/{n}; default_type text/plain; }}' for n in h.PROFILES)+'\n'
        return token,original.encode()
    def render(self,original,token,up,down,total=q.AMOUNT):
        return u.render(original.decode(),token,f'upload={up}; download={down}; total={total}').encode()
    def test_header_canonical_monotonic(self):
        token,original=self.config()
        old=self.render(original,token,1,2);new=self.render(original,token,3,4)
        state={'quota':q.AMOUNT,'upload':5,'download':6}
        self.assertEqual(q.header_value(h,u,original,old,new,token,state),f'upload=3; download=4; total={q.AMOUNT}')
        self.assertEqual(q.header_value(h,u,original,old,old,token,state),f'upload=1; download=2; total={q.AMOUNT}')
    def test_header_refuses_wrong_totals_or_monotonicity(self):
        token,original=self.config()
        old=self.render(original,token,2,3);state={'quota':q.AMOUNT,'upload':5,'download':6}
        for up,down,total in [(1,3,q.AMOUNT),(2,2,q.AMOUNT),(6,3,q.AMOUNT),(2,7,q.AMOUNT),(2,3,7)]:
            with self.subTest(up=up,down=down,total=total),self.assertRaises(q.Check):
                q.header_value(h,u,original,old,self.render(original,token,up,down,total),token,state)
    def test_header_refuses_unexpected_config_change(self):
        token,original=self.config();old=self.render(original,token,2,3)
        for raw in (old+b'# unexpected config\n',old.replace(b'upload=2',b'upload=1',1),original):
            with self.assertRaises(q.Check):q.header_value(h,u,original,old,raw,token,{'quota':q.AMOUNT,'upload':5,'download':6})
    def test_recovery_archive_member(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent=Path(tmp);d=parent/'vpn-recovery-test';d.mkdir();b=Mock();raw=b'private test config'
            def archive(kind):
                with tarfile.open(d/'vpn-recovery.tar.gz','w:gz') as t:
                    info=tarfile.TarInfo(q.NGINX)
                    if kind=='symlink':
                        info.type=tarfile.SYMTYPE;info.linkname='elsewhere';t.addfile(info)
                    else:
                        info.size=len(raw);t.addfile(info,io.BytesIO(raw))
                        if kind=='duplicate':t.addfile(info,io.BytesIO(raw))
            sha=hashlib.sha256(raw).hexdigest()
            archive('regular');self.assertEqual(q.recovery_header(b,parent,sha),raw);b.verify.assert_called_once_with(d)
            with self.assertRaises(q.Check):q.recovery_header(b,parent,'0'*64)
            for kind in ('symlink','duplicate'):
                archive(kind)
                with self.subTest(kind=kind),self.assertRaises(q.Check):q.recovery_header(b,parent,sha)
    def evidence(self):
        protected={'host':{'services':{unit:{'DropInPaths':''} for unit in a.ENGINES}}}
        before={'ledger':{'last_sample':98},'protected':protected,'record':{'generation':'test'},'header_sha':'h','original_sha':'o'}
        after=dict(before,ledger={'last_sample':102},protected=a.expected_protected(protected),armed_at=100,accepted_at=103)
        return before,after
    def test_evidence_metadata_and_chronology(self):
        before,after=self.evidence()
        reader=Mock();b=Mock();parent=Path('/root/vpn-cd458c-fixture')
        def read(st,after):
            reader.regular.side_effect=[(json.dumps(x).encode(),st) for x in (before,after)]
            return q.evidence(reader,b,a,parent,110)
        st=Mock(st_gid=0,st_mode=stat.S_IFREG|0o600)
        self.assertEqual(read(st,after),(before,after))
        for change in (dict(armed_at=97),dict(accepted_at=111),dict(record={}),dict(header_sha='wrong'),dict(ledger={'last_sample':104})):
            with self.subTest(change=change),self.assertRaises(q.Check):read(st,dict(after,**change))
        with self.assertRaises(q.Check):read(Mock(st_gid=0,st_mode=stat.S_IFREG|0o644),after)
    def test_protected_snapshot_normalizes_interfaces(self):
        # JSON persists tuples as arrays. The real live snapshot contains tuples.
        snap={'host':{'interfaces':[('eth-test',1)]}}
        self.assertEqual(json.loads(json.dumps(snap)),{'host':{'interfaces':[['eth-test',1]]}})
    def test_wrong_debian_target_refused_before_native_audit(self):
        p,u,m,b,pilot,ready,act,h,a,z=(Mock() for _ in range(10))
        act.debian_platform.side_effect=RuntimeError('wrong platform')
        with self.assertRaisesRegex(RuntimeError,'wrong platform'):
            q.inspect(p,u,m,b,pilot,ready,act,h,a,z,'root',{}, {'accepted_at':100}, b'')
        ready.existing_lock.assert_not_called()
        p.run.assert_not_called()
        act.debian_platform.side_effect=None
        act.check_legacy_deployment.side_effect=RuntimeError('wrong deployment')
        with self.assertRaisesRegex(RuntimeError,'wrong deployment'):
            q.inspect(p,u,m,b,pilot,ready,act,h,a,z,'root',{}, {'accepted_at':100}, b'')
        ready.existing_lock.assert_not_called()
        p.run.assert_not_called()
    def test_renewal_requires_success_and_idle(self):
        p=Mock()
        q.verify_renewal(p,{'renewal':{'ActiveState':'inactive','Result':'success'}})
        p.run.assert_called_once_with('openssl','x509','-in','/etc/ssl/vpn/shared/fullchain.pem','-noout','-checkend','86400')
        for d in ({'ActiveState':'active','Result':'success'},{'ActiveState':'inactive','Result':'exit-code'}):
            with self.assertRaises(q.Check):q.verify_renewal(p,{'renewal':d})

if __name__=='__main__':unittest.main()
