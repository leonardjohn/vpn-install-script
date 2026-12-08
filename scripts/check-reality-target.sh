#!/usr/bin/env bash
set -euo pipefail
exec python3 - "$@" <<'PY'
import argparse
import subprocess
import sys

parser = argparse.ArgumentParser(description="Check a REALITY target's TLS compatibility.")
parser.add_argument('target')
parser.add_argument('sni')
args = parser.parse_args()

try:
    handshake = subprocess.run(
        ['openssl', 's_client', '-connect', args.target, '-servername', args.sni,
         '-verify_hostname', args.sni, '-verify_return_error', '-tls1_3', '-alpn', 'h2'],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=20,
    )
except subprocess.TimeoutExpired:
    sys.exit('REALITY target probe timed out after 20 seconds.')
except OSError:
    sys.exit('REALITY target probe could not start OpenSSL.')

if handshake.returncode:
    sys.exit('REALITY target failed a verified TLS 1.3 handshake.')
if b'ALPN protocol: h2' not in handshake.stdout.splitlines():
    sys.exit('REALITY target must negotiate HTTP/2.')
PY
