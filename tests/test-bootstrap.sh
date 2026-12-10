#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

bash "$ROOT/bootstrap.sh" --help >"$work/help"
grep -q 'One-command installation' "$work/help"
grep -q 'SHA-256' "$work/help"
if bash "$ROOT/bootstrap.sh" --not-a-real-option >/dev/null 2>&1; then
  echo 'bootstrap accepted an unknown option' >&2
  exit 1
fi

mkdir -p "$work/bin"
cat >"$work/bin/curl" <<'CURL'
#!/usr/bin/env bash
set -euo pipefail
out=''
while (($#)); do
  case "$1" in
    --output|-o) out="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[[ -n "$out" && -n "${VPN_BOOTSTRAP_FIXTURE:-}" ]]
cp -- "$VPN_BOOTSTRAP_FIXTURE" "$out"
CURL
chmod 0755 "$work/bin/curl"

# Bypass only host eligibility checks in a temporary copy so the test also runs
# on developer workstations. Download, digest and extraction logic is unchanged.
make_test_bootstrap() {
  local destination="$1" replacement="$2"

  python3 - "$ROOT/bootstrap.sh" "$destination" "$replacement" <<'PY'
from pathlib import Path
import re
import sys

source, destination, replacement = sys.argv[1:]
text = Path(source).read_text()

# Bypass production host checks only in the temporary test copy.
pattern = (
    r'(?ms)^\[\[ "\$\(id -u\)" == 0 \]\].*?'
    r'^command -v systemctl.*?$'
)

text, count = re.subn(
    pattern,
    ': # production host checks bypassed in isolated test copy',
    text,
    count=1
)

if count != 1:
    raise SystemExit("Could not replace production host checks")

# macOS stat compatibility.
text, count = re.subn(
    r'(?m)^  local_mode=.*$',
    '  local_mode=700',
    text
)

if count != 1:
    raise SystemExit("Could not replace local permission check")

# Substitute fixture checksum.
text, count = re.subn(
    r"readonly RELEASE_SHA256='[0-9a-f]{64}'",
    f"readonly RELEASE_SHA256='{replacement}'",
    text
)

if count != 1:
    raise SystemExit("Could not replace pinned digest")

Path(destination).write_text(text)
Path(destination).chmod(0o755)
PY
}

fixture_hash() {
  python3 -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$1"
}

# The actual production ZIP digest is pinned in the committed bootstrap.
grep -Eq "RELEASE_SHA256='[0-9a-f]{64}'" "$ROOT/bootstrap.sh"
python3 - "$work/valid.zip" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr('vpn-install-script-v0.1.0-pre9.3/install.sh', '#!/bin/sh\n')
    z.writestr('vpn-install-script-v0.1.0-pre9.3/scripts/server-preflight.sh', '#!/bin/sh\n')
    z.writestr('vpn-install-script-v0.1.0-pre9.3/lib/common.sh', '# common\n')
PY
valid_hash="$(fixture_hash "$work/valid.zip")"
base_bootstrap="$work/bootstrap.sh"
make_test_bootstrap "$base_bootstrap" "$valid_hash"
export PATH="$work/bin:$PATH"
export VPN_BOOTSTRAP_FIXTURE="$work/valid.zip"
"$base_bootstrap" --verify-only >"$work/verified.log"
grep -q 'PASS: pre9.3 payload checksum-verified and safely extracted by v0.1.0-pre9.3 bootstrap.' "$work/verified.log"
"$base_bootstrap" --archive "$work/valid.zip" --verify-only >"$work/offline.log"
grep -q 'payload checksum-verified' "$work/offline.log"
echo 'PASS: pinned release download, checksum verification and safe extraction'

# Locally extracted source remains supported, but only from a complete release
# directory with a non-group/world-writable directory and expected markers.
local_dir="$work/local-release"
mkdir -m 0700 "$local_dir" "$local_dir/scripts"
cp "$base_bootstrap" "$local_dir/bootstrap.sh"
printf 'test release\n' >"$local_dir/BUILD-INFO.txt"
cat >"$local_dir/install.sh" <<'INSTALL'
#!/usr/bin/env bash
printf 'LOCAL_INSTALL_RAN\n'
INSTALL
cat >"$local_dir/scripts/server-preflight.sh" <<'PREFLIGHT'
#!/usr/bin/env bash
printf 'LOCAL_PREFLIGHT_RAN\n'
PREFLIGHT
"$local_dir/bootstrap.sh" >"$work/local.log"
grep -q 'LOCAL_INSTALL_RAN' "$work/local.log"
"$local_dir/bootstrap.sh" --preflight >"$work/local-preflight.log"
grep -q 'LOCAL_PREFLIGHT_RAN' "$work/local-preflight.log"
echo 'PASS: local extracted-release install and preflight modes retained'

# Modified bytes must fail the pinned digest check.
printf 'tampered' >"$work/tampered.zip"
export VPN_BOOTSTRAP_FIXTURE="$work/tampered.zip"
if "$base_bootstrap" --verify-only >"$work/tamper.log" 2>&1; then
  echo 'bootstrap accepted a checksum-mismatched archive' >&2
  exit 1
fi
grep -q 'Release checksum mismatch' "$work/tamper.log"
echo 'PASS: checksum mismatch rejected before extraction'

# A malicious archive with a matching test-only digest must still be rejected.
python3 - "$work/traversal.zip" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr('vpn-install-script-v0.1.0-pre9.3/install.sh', '#!/bin/sh\n')
    z.writestr('vpn-install-script-v0.1.0-pre9.3/scripts/server-preflight.sh', '#!/bin/sh\n')
    z.writestr('vpn-install-script-v0.1.0-pre9.3/lib/common.sh', '# common\n')
    z.writestr('vpn-install-script-v0.1.0-pre9.3/../../escaped.txt', 'nope')
PY
traversal_hash="$(fixture_hash "$work/traversal.zip")"
traversal_bootstrap="$work/bootstrap-traversal.sh"
make_test_bootstrap "$traversal_bootstrap" "$traversal_hash"
export VPN_BOOTSTRAP_FIXTURE="$work/traversal.zip"
if "$traversal_bootstrap" --verify-only >"$work/traversal.log" 2>&1; then
  echo 'bootstrap accepted a path-traversal archive' >&2
  exit 1
fi
grep -q 'Rejected archive path' "$work/traversal.log"
echo 'PASS: ZIP path traversal rejected after digest verification'

# ZIP symlinks are rejected even when all required files are also present.
python3 - "$work/symlink.zip" <<'PY'
import stat, sys, zipfile
with zipfile.ZipFile(sys.argv[1], 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr('vpn-install-script-v0.1.0-pre9.3/install.sh', '#!/bin/sh\n')
    z.writestr('vpn-install-script-v0.1.0-pre9.3/scripts/server-preflight.sh', '#!/bin/sh\n')
    z.writestr('vpn-install-script-v0.1.0-pre9.3/lib/common.sh', '# common\n')
    info=zipfile.ZipInfo('vpn-install-script-v0.1.0-pre9.3/scripts/link')
    info.create_system=3
    info.external_attr=(stat.S_IFLNK | 0o777) << 16
    z.writestr(info, '../install.sh')
PY
symlink_hash="$(fixture_hash "$work/symlink.zip")"
symlink_bootstrap="$work/bootstrap-symlink.sh"
make_test_bootstrap "$symlink_bootstrap" "$symlink_hash"
export VPN_BOOTSTRAP_FIXTURE="$work/symlink.zip"
if "$symlink_bootstrap" --verify-only >"$work/symlink.log" 2>&1; then
  echo 'bootstrap accepted a symlink archive entry' >&2
  exit 1
fi
grep -q 'Rejected non-regular archive entry' "$work/symlink.log"
echo 'PASS: ZIP symlink entry rejected'
