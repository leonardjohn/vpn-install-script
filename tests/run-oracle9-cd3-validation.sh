#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
[[ $EUID -ne 0 ]] || { echo 'Run as an ordinary user, not root.' >&2; exit 1; }
[[ -r /etc/os-release ]] || { echo 'Cannot identify operating system.' >&2; exit 1; }
. /etc/os-release
[[ "${ID:-}" == ol && "${VERSION_ID:-}" == 9* ]] || { echo 'Requires Oracle Linux 9.' >&2; exit 1; }
[[ "$(uname -m)" == aarch64 ]] || { echo 'Requires aarch64.' >&2; exit 1; }
for cmd in python3 bash openssl; do command -v "$cmd" >/dev/null || { echo "Missing required tool: $cmd" >&2; exit 1; }; done

LOG="${HOME}/vpn-cd3-oracle9-validation-$(date -u +%Y%m%dT%H%M%SZ).log"
exec > >(tee "$LOG") 2>&1

echo '========== PLATFORM GATE =========='
printf 'OS: %s %s\n' "$PRETTY_NAME" "$VERSION_ID"
printf 'Architecture: %s\n' "$(uname -m)"
python3 --version
printf 'Source: %s\n' "$ROOT"
echo 'Read-only fixture tests only; no sudo, package installation, service changes, firewall changes or Cloudflare requests.'

echo '========== BASH SYNTAX =========='
for file in "$ROOT/install.sh" "$ROOT/upgrade.sh" "$ROOT/lib/"*.sh "$ROOT/scripts/"*.sh "$ROOT/scripts/vpn-dns" "$ROOT/scripts/vpnctl" "$ROOT/tests/"*.sh "$ROOT/tools/"*/*.sh; do
  bash -n "$file"
done
echo 'PASS: Bash syntax'

echo '========== PYTHON COMPILATION =========='
python3 - "$ROOT" <<'PY'
from pathlib import Path
import sys
root=Path(sys.argv[1])
files=list((root/'scripts').glob('*.py'))+list((root/'tests').glob('*.py'))+[root/'scripts/vpn-sub']+list((root/'tools').rglob('*.py'))
for path in files:
    compile(path.read_bytes(),str(path),'exec')
print(f'PASS: {len(files)} Python files')
PY

run_py() {
  local file="$1"
  echo "========== $file =========="
  (cd "$ROOT" && python3 -u "$file")
}
run_py tests/test-platform-support.py
run_py tests/test-bbr.py
run_py tests/test-cd22-security.py
run_py tests/test-certificates.py
run_py tests/test-installer-integration.py
run_py tests/test-management-upgrade.py
run_py tests/test-mihomo-mlkem.py
run_py tests/test-network-optimization.py
run_py tests/test-pre10-upgrade.py
run_py tests/test-vpn-dns.py
run_py tests/test-cd45-tools.py

echo '========== PRE8 NON-QR REGRESSION =========='
(cd "$ROOT" && python3 -u tests/test-pre8.py \
  Pre8Tests.test_rejects_an_incorrect_protocol_link_count \
  Pre8Tests.test_urls_links_menu_and_credential_preservation \
  Pre8Tests.test_interactive_install_configurations_and_abort \
  Pre8Tests.test_acme_digest_is_pinned_and_not_an_operator_setting \
  Pre8Tests.test_racknerd_token_file_rejects_symlinks_and_broad_permissions \
  Pre8Tests.test_racknerd_preset_is_noninteractive_when_token_file_is_valid \
  Pre8Tests.test_ipv4_dns_identity_and_reality_target_probe)
echo '========== PRE8 REALITY DEADLINE REGRESSION (SEPARATE PROCESS) =========='
(cd "$ROOT" && python3 -u tests/test-pre8.py Pre8Tests.test_reality_target_enforces_twenty_second_timeout)

echo '========== SHELL REGRESSION =========='
if [[ -f "$ROOT/bootstrap.sh" ]]; then
  (cd "$ROOT" && bash tests/test-bootstrap.sh)
else
  echo 'SKIP: legacy bootstrap test (bootstrap.sh is intentionally excluded from CD3 release payload).'
fi
(cd "$ROOT" && bash tests/test-installer-metadata.sh)
(cd "$ROOT" && bash tests/test-pre9-cli.sh)

echo '========== OPTIONAL VALIDATION HARNESS FIXTURES =========='
(cd "$ROOT" && bash tests/run-validation-harness-tests.sh)

echo '========== FINAL RESULT =========='
echo 'PASS: Oracle Linux 9 aarch64 CD3 fixture validation.'
echo 'Not tested: native fresh installation, DNF package transaction, SELinux runtime access, ACME issuance, DNS propagation or VPN client traffic.'
echo "Log retained at: $LOG"
