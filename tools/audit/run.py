#!/usr/bin/env python3
"""Run the reviewed read-only health/renewal audit over a configured SSH alias."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host',required=True,help='existing SSH alias; identity through normal SSH config')
    parser.add_argument('--sudo',action='store_true',help='use noninteractive sudo on VPS')
    a=parser.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',a.host) or os.geteuid()==0:
        parser.error('use an ordinary local user and a safe SSH alias')
    script=Path(__file__).with_name('health.py').read_bytes()
    command=('sudo -n ' if a.sudo else '')+'/usr/bin/python3 -'
    return subprocess.run(['ssh','-T','-o','BatchMode=yes','-o','ConnectTimeout=10',
                           a.host,command],input=script).returncode

if __name__=='__main__': sys.exit(main())
