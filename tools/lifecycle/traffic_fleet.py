#!/usr/bin/env python3
"""Dispatch the same verified traffic controller locally or over existing SSH."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

HERE=Path(__file__).resolve().parent
SCHEMA='cd4.8b-fleet-v1'
ALIAS=re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')

def target(text):
    alias,sep,mode=text.rpartition(':')
    if not sep or not ALIAS.fullmatch(alias) or mode not in ('root','sudo'):
        raise argparse.ArgumentTypeError('expected SSH_ALIAS:root or SSH_ALIAS:sudo')
    return alias,mode

def dispatch(t,action,flags):
    alias,mode=t
    argv=['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=10',
          '-o','ClearAllForwardings=yes','-o','PermitLocalCommand=no','-o','ControlMaster=no','--',alias]
    if mode=='sudo':argv+=['/usr/bin/sudo','-n']
    argv+=['/usr/bin/python3','-I','-B','-',action,*flags]
    try:
        r=subprocess.run(argv,input=(HERE/'traffic_control.py').read_bytes(),
                         stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=900)
        if r.returncode not in (0,1) or len(r.stdout)>262144:raise ValueError()
        report=json.loads(r.stdout)
        if (report.get('schema')!='cd4.8b-control-v1' or report.get('action')!=action
                or report.get('complete') is not (r.returncode==0)):raise ValueError()
        return {'target':alias,'report':report}
    except (OSError,ValueError,TypeError,AttributeError,subprocess.SubprocessError):
        return {'target':alias,'report':None,'error':'SSH result unknown; inspect state before retrying'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('status','publication-status','publish','reset-check','reset','release'))
    p.add_argument('--target',type=target,action='append',required=True)
    p.add_argument('--confirm-reset',action='store_true')
    p.add_argument('--confirm-publish',action='store_true')
    p.add_argument('--confirm-release',action='store_true')
    a=p.parse_args(argv)
    if (len({x[0] for x in a.target})!=len(a.target) or len(a.target)>64
        or a.confirm_reset!=(a.action=='reset') or a.confirm_publish!=(a.action=='publish')
        or a.confirm_release!=(a.action=='release')
        or (a.action in ('reset','release') and len(a.target)!=1)):
        p.error('unique targets and exact action confirmation required; reset/release must name one target')
    flags=['--confirm-'+a.action] if a.action in ('reset','publish','release') else []
    results=[dispatch(t,a.action,flags) for t in a.target]
    complete=all(x['report'] and x['report']['complete'] for x in results)
    print(json.dumps({'schema':SCHEMA,'action':a.action,'complete':complete,'targets':results},sort_keys=True,indent=2))
    return 0 if complete else 1

if __name__=='__main__':sys.exit(main())
