#!/usr/bin/env python3
"""Fetch ONLY an encrypted GPG archive, validate independently recorded SHA-256."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tempfile

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--host',required=True);p.add_argument('--sudo',action='store_true')
    p.add_argument('--remote-path',required=True,help='absolute path ending .gpg')
    p.add_argument('--sha256',required=True,help='independently recorded ciphertext SHA-256')
    p.add_argument('--parent',required=True,type=Path,help='existing private local directory')
    a=p.parse_args()
    os.umask(0o077)
    if os.geteuid()==0 or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',a.host):
        p.error('run as ordinary local user with existing SSH alias')
    if not re.fullmatch(r'/[A-Za-z0-9._/-]+\.gpg',a.remote_path) or '..' in Path(a.remote_path).parts or not re.fullmatch('[0-9a-f]{64}',a.sha256):
        p.error('unsafe remote ciphertext path or digest')
    try:
        st=a.parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:raise ValueError('private parent directory required')
        directory=Path(tempfile.mkdtemp(prefix='vpn-encrypted-',dir=a.parent))
        target=directory/'recovery.tar.gz.gpg'
        cmd=('sudo -n ' if a.sudo else '')+'/usr/bin/cat -- '+shlex.quote(a.remote_path)
        try:
            with target.open('xb') as f:
                subprocess.run(['ssh','-n','-T','-o','BatchMode=yes','-o','ConnectTimeout=10',a.host,cmd],
                               stdout=f,check=True,timeout=600)
            h=hashlib.sha256()
            with target.open('rb') as f:
                for block in iter(lambda:f.read(1048576),b''):h.update(block)
            if h.hexdigest()!=a.sha256:raise ValueError('ciphertext digest mismatch')
        except BaseException:
            target.unlink(missing_ok=True);directory.rmdir();raise
        print('PASS: ciphertext SHA-256 verified:',target)
        print('Retain independent plaintext digest and verify decryption separately.')
        return 0
    except (OSError,ValueError,subprocess.SubprocessError):
        print('STOP: encrypted transfer incomplete.',file=sys.stderr);return 1
if __name__=='__main__':sys.exit(main())
