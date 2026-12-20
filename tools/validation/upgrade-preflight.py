#!/usr/bin/env python3
"""Review the existing CD3.3.8 transaction WITHOUT invoking its mutating run()."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import stat
import sys

def main():
    if os.geteuid()!=0 or sys.platform!='linux':
        print('Run on the target VPS as root, from a verified release copy.'); return 1
    os.umask(0o077)
    os.environ['PATH']='/usr/sbin:/usr/bin:/sbin:/bin'
    sys.dont_write_bytecode=True
    source=Path(__file__).resolve().parents[2]
    spec=importlib.util.spec_from_file_location('upgrade',source/'scripts/pre10-upgrade.py')
    mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    try:
        mod.validate_platform(Path('/etc/os-release').read_text(),platform.machine())
        txn=mod.Transaction(Path('/'),source)
        txn.reject_other_pending()
        if os.path.lexists(txn.pending):
            raise ValueError('pending journal')
        state,payload=txn.preflight()
        snapshots=txn.snapshots(payload)
        print('PASS: supported platform and transaction preflight')
        for name in mod.FILES:
            same=hashlib.sha256((txn.scripts/name).read_bytes()).digest()==hashlib.sha256(payload[name]).digest()
            print(name+': '+('identical payload' if same else 'would update'))
        meta=json.loads(txn.component_state.read_text()) if txn.component_state.exists() else {}
        if meta.get('version')==mod.RELEASE:
            print('Current management target already recorded; inspect no-op prerequisites and backup before any repeat.')
        else: print('Candidate management version:',mod.RELEASE)
        print('No transaction invoked; snapshots held in memory only.')
        return 0
    except Exception as exc:
        print('STOP: preflight failed ('+type(exc).__name__+'); no transaction invoked.')
        return 1

if __name__=='__main__': sys.exit(main())
