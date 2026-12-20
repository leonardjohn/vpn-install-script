#!/usr/bin/env python3
"""Independently verify an expected ZIP SHA-256 and its complete source ledger."""
import argparse
import hashlib
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import zipfile

def sha(data): return hashlib.sha256(data).hexdigest()

def verify(zip_path, expected):
    if not re.fullmatch('[0-9a-f]{64}',expected) or sha(zip_path.read_bytes())!=expected:
        raise ValueError('archive digest mismatch')
    with zipfile.ZipFile(zip_path) as z:
        files={}; seen=set(); roots=set(); total=0
        for item in z.infolist():
            p=PurePosixPath(item.filename)
            if (p.is_absolute() or '..' in p.parts or '\\' in item.filename
                or any(x in ('','.git') for x in p.parts) or not p.parts
                or item.filename in seen or str(p)!=item.filename.rstrip('/')):
                raise ValueError('unsafe/duplicate ZIP entry')
            seen.add(item.filename); roots.add(p.parts[0])
            mode=(item.external_attr>>16)&0xffff
            if item.is_dir():
                if stat.S_IFMT(mode) not in (0,stat.S_IFDIR): raise ValueError('non-directory entry')
                continue
            if len(p.parts)<2 or stat.S_IFMT(mode) not in (0,stat.S_IFREG):
                raise ValueError('non-regular ZIP entry')
            total+=item.file_size
            if item.file_size>64*1024*1024 or total>256*1024*1024: raise ValueError('oversized source')
            files['/'.join(p.parts[1:])]=item
        if len(roots)!=1 or 'SOURCE-MANIFEST.sha256' not in files:
            raise ValueError('missing single source root or ledger')
        ledger={}
        for line in z.read(files['SOURCE-MANIFEST.sha256']).decode('utf-8').splitlines():
            m=re.fullmatch(r'([0-9a-f]{64})  (?:\./)?(.+)',line)
            if not m or m[2] in ledger: raise ValueError('invalid manifest row')
            ledger[m[2]]=m[1]
        if set(ledger)!=set(files)-{'SOURCE-MANIFEST.sha256'}:
            raise ValueError('manifest coverage mismatch')
        for name,want in ledger.items():
            if sha(z.read(files[name]))!=want: raise ValueError('source hash mismatch')
        return len(ledger)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('archive',type=Path); p.add_argument('sha256')
    a=p.parse_args()
    try: print(f'PASS: archive SHA-256, ZIP safety and {verify(a.archive,a.sha256)} manifest entries');return 0
    except (OSError,ValueError,zipfile.BadZipFile) as e: print('STOP:',e,file=sys.stderr);return 1
if __name__=='__main__':sys.exit(main())
