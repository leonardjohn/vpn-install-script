#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if [[ -f "$ROOT/bootstrap.sh" ]]; then
  bash "$ROOT/bootstrap.sh" --help >"$work/bootstrap-help"
  grep -q 'sudo bash bootstrap.sh --preflight' "$work/bootstrap-help"
  if bash "$ROOT/bootstrap.sh" --unknown >/dev/null 2>&1; then
    echo 'bootstrap accepted an unknown option' >&2; exit 1
  fi
  bash -n "$ROOT/bootstrap.sh"
else
  printf 'SKIP: bootstrap CLI checks (standalone bootstrap is absent).\n'
fi
bash -n "$ROOT/scripts/vpnctl"
"$ROOT/scripts/vpnctl" --help >"$work/vpnctl-help"
for command in status health bbr version logs restart config-test renew subscriptions credentials config ports; do
  grep -q "$command" "$work/vpnctl-help"
done
# Verify installer wiring: both commands are collision-checked, installed privately,
# exposed via symlinks, and removed only when the symlink still targets toolkit code.
grep -q 'CTL_COMMAND=/usr/local/bin/vpnctl' "$ROOT/install.sh"
grep -q 'install -m 0700 "$HERE/scripts/vpnctl"' "$ROOT/install.sh"
grep -q 'vpnctl-info.py' "$ROOT/install.sh"
grep -q 'install -m 0600.*vpnctl-info.py' "$ROOT/install.sh"
grep -q 'ln -s "$STATE/scripts/vpnctl" "$CTL_COMMAND"' "$ROOT/install.sh"
grep -q 'readlink "$CTL_COMMAND"' "$ROOT/install.sh"
grep -q 'vpnctl-info.py' "$ROOT/scripts/vpnctl"
# RackNerd legacy port profile must remain the interactive-install default.
python3 - "$ROOT" <<'CHECK'
from pathlib import Path
import sys
root=Path(sys.argv[1])
expected={"REALITY_PORT":"443", "XHTTP_PORT":"8443", "ANYTLS_PORT":"2053",
          "HY2_PORT":"8444", "TUIC_PORT":"8445", "SS_PORT":"8388",
          "TROJAN_PORT":"8446", "VMESS_PORT":"8447",
          "SUBSCRIPTION_PORT":"8448", "FALLBACK_PORT":"9443"}
for filename in ("server.env.example", "server-ipv4.env.example"):
    values={}
    for line in (root/"config"/filename).read_text().splitlines():
        if line and not line.lstrip().startswith("#") and "=" in line:
            key,value=line.split("=",1); values[key]=value
    for key,value in expected.items():
        if values.get(key) != value:
            raise SystemExit(f"{filename}: expected {key}={value}, got {values.get(key)!r}")
print("PASS: RackNerd legacy port defaults in domain and IPv4 templates")
CHECK

# Exercise the inspection helper against isolated private fixtures. No host
# credentials, services or sockets are accessed by these tests.
python3 - "$ROOT" "$work" <<'CHECK'
import json, os, pathlib, subprocess, sys, tempfile
root, work = map(pathlib.Path, sys.argv[1:])
helper = root / "scripts/vpnctl-info.py"
state = pathlib.Path(tempfile.mkdtemp(prefix="vpnctl-state-", dir=work))
(state / "secrets").mkdir(mode=0o700)
config = {
    "ADDRESS_MODE":"domain", "SERVER_ADDRESS":"reality-node1.vpn-example.test",
    "BASE_DOMAIN":"vpn-example.test", "REALITY_SNI":"web-node1.vpn-example.test",
    "REALITY_TARGET":"127.0.0.1:9443", "REALITY_FLOW":"xtls-rprx-vision",
    "REALITY_MIN_CLIENT_VER":"1.8.2", "TLS_CERT_MODE":"acme",
    "TLS_CERT_HOST":"web-node1.vpn-example.test", "ACME_EMAIL":"ops@example.test",
    "SUBSCRIPTION_HOST":"sub-node1.vpn-example.test", "SUBSCRIPTION_PORT":"8448",
    "TCP_CONGESTION_CONTROL":"auto",
    "CF_TOKEN_FILE":"/root/.secrets/cloudflare/acme.env",
    "REALITY_PORT":"443", "XHTTP_PORT":"8443", "ANYTLS_PORT":"2053",
    "HY2_PORT":"8444", "TUIC_PORT":"8445", "SS_PORT":"8388",
    "TROJAN_PORT":"8446", "VMESS_PORT":"8447", "FALLBACK_PORT":"9443",
}
server = state / "server.env"
server.write_text("".join(f"{k}={v}\n" for k,v in config.items()))
os.chmod(server, 0o600)
secret_values = {
    "vless_reality_uuid":"reality-uuid-fixture", "vless_xhttp_uuid":"xhttp-uuid-fixture",
    "trojan_password":"trojan-password-fixture", "vmess_uuid":"vmess-uuid-fixture",
    "anytls_password":"anytls-password-fixture", "hysteria2_password":"hy2-password-fixture",
    "tuic_uuid":"tuic-uuid-fixture", "tuic_password":"tuic-password-fixture",
    "shadowsocks_password":"ss-password-fixture", "reality_short_id":"short-id-fixture",
    "reality_public_key":"reality-public-key-fixture", "reality_private_key":"PRIVATE-KEY-MUST-NOT-PRINT",
    "subscription_token":"SUBSCRIPTION-TOKEN-MUST-NOT-PRINT",
}
cred = state / "secrets" / "credentials.json"
cred.write_text(json.dumps(secret_values)); os.chmod(cred, 0o600)

def run(command, env=None):
    return subprocess.run([sys.executable, str(helper), command, "--state", str(state)],
                          text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)

metadata = state / "state.json"
metadata.write_text(json.dumps({"version": "0.1.0-pre9.3"}))
os.chmod(metadata, 0o600)
result = run("version")
assert result.returncode == 0 and "VPN Deployment Toolkit 0.1.0-pre9.3" in result.stdout and "Management version: 0.1.0-pre9.3" in result.stdout

result = run("credentials")
assert result.returncode == 0, result.stderr
for value in ("reality-uuid-fixture", "xhttp-uuid-fixture", "trojan-password-fixture",
              "vmess-uuid-fixture", "anytls-password-fixture", "hy2-password-fixture",
              "tuic-uuid-fixture", "tuic-password-fixture", "ss-password-fixture",
              "short-id-fixture", "reality-public-key-fixture"):
    assert value in result.stdout, value
assert "PRIVATE-KEY-MUST-NOT-PRINT" not in result.stdout
assert "SUBSCRIPTION-TOKEN-MUST-NOT-PRINT" not in result.stdout

result = run("config")
assert result.returncode == 0, result.stderr
for expected in ("reality-node1.vpn-example.test", "web-node1.vpn-example.test", "8448",
                 "Cloudflare API token: [not displayed]", "ACME artifact SHA-256 pin: built-in and verified automatically"):
    assert expected in result.stdout, expected
assert "SUBSCRIPTION-TOKEN-MUST-NOT-PRINT" not in result.stdout
assert "/root/.secrets/cloudflare/acme.env" not in result.stdout

fakebin = pathlib.Path(tempfile.mkdtemp(prefix="fake-ss-", dir=work))
ss = fakebin / "ss"
all_ports = [("tcp",443),("tcp",8443),("tcp",2053),("udp",8444),("udp",8445),
             ("tcp",8388),("udp",8388),("tcp",8446),("tcp",8447),("tcp",8448),("tcp",9443)]
def write_ss(rows):
    body = "\n".join(f"{proto} LISTEN 0 128 0.0.0.0:{port} 0.0.0.0:*" for proto,port in rows)
    ss.write_text("#!/bin/sh\ncat <<'OUT'\n" + body + "\nOUT\n"); ss.chmod(0o755)
write_ss(all_ports)
env = dict(os.environ, PATH=str(fakebin)+os.pathsep+os.environ.get("PATH",""))
result = run("ports", env)
assert result.returncode == 0, result.stdout + result.stderr
assert "Subscription HTTPS" in result.stdout and "8448" in result.stdout
write_ss([row for row in all_ports if row != ("tcp",8448)])
result = run("ports", env)
assert result.returncode == 1 and "NOT LISTENING" in result.stdout

# Both sensitive files must be rejected if group/other-readable.
os.chmod(cred, 0o644)
result = run("credentials")
assert result.returncode != 0 and "permissions are too broad" in result.stderr
os.chmod(cred, 0o600)
os.chmod(server, 0o644)
result = run("config")
assert result.returncode != 0 and "permissions are too broad" in result.stderr
os.chmod(server, 0o600)
# Refuse symlinked secret/config files rather than following them.
cred.unlink(); cred.symlink_to(state / "server.env")
result = run("credentials")
assert result.returncode != 0 and "regular, non-symlink" in result.stderr
cred.unlink(); cred.write_text(json.dumps(secret_values)); os.chmod(cred, 0o600)
server.unlink(); server.symlink_to(cred)
result = run("config")
assert result.returncode != 0 and "regular, non-symlink" in result.stderr
# Run the CLI through a temporary state directory and stubbed host commands.
(state / "scripts").mkdir()
(state / "scripts/bbr.py").write_text('import sys; print("BBR action:", sys.argv[1])\n')
for name in ("systemctl", "nginx", "xray", "sing-box"):
    exe = fakebin / name
    exe.write_text("#!/bin/sh\nexit 0\n")
    exe.chmod(0o755)
cli = work / "vpnctl-fixture"
cli.write_text((root / "scripts/vpnctl").read_text()
               .replace("STATE=/etc/vpn-deploy", "STATE=" + str(state))
               .replace('[[ $(id -u) == 0 ]]', 'true')
               .replace('/usr/local/bin/xray', str(fakebin / 'xray'))
               .replace('/usr/local/bin/sing-box', str(fakebin / 'sing-box'))
               .replace('python3 "$STATE/scripts/vpnctl-info.py"', f'python3 "{helper}"'))
for command, options, expected in (
    ("bbr", ["enable"], "BBR action: enable"),
    ("bbr", ["disable"], "BBR action: disable"),
    ("bbr", ["restore"], "BBR action: restore"),
    ("bbr", ["status"], "BBR action: status"),
    ("status", [], "BBR action: status"),
    ("health", [], "BBR action: status"),
    ("version", [], "VPN Deployment Toolkit 0.1.0-pre9.3"),
):
    result = subprocess.run(["bash", cli, command, *options], text=True, capture_output=True, env=env)
    assert result.returncode == 0 and expected in result.stdout, result.stdout + result.stderr

print("PASS: vpnctl credentials redaction, config redaction, private permissions, symlink refusal and listener detection")
CHECK

echo 'PASS: pre9 vpnctl CLI regression'
