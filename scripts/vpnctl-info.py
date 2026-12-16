#!/usr/bin/env python3
"""Safely display selected VPN credentials, configuration and listener status."""
import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from config_reader import parse_env

PORTS = (
    ("VLESS REALITY", "REALITY_PORT", ("tcp",)),
    ("VLESS XHTTP", "XHTTP_PORT", ("tcp",)),
    ("AnyTLS", "ANYTLS_PORT", ("tcp",)),
    ("Hysteria2", "HY2_PORT", ("udp",)),
    ("TUIC", "TUIC_PORT", ("udp",)),
    ("Shadowsocks", "SS_PORT", ("tcp", "udp")),
    ("Trojan", "TROJAN_PORT", ("tcp",)),
    ("VMess WebSocket", "VMESS_PORT", ("tcp",)),
    ("Subscription HTTPS", "SUBSCRIPTION_PORT", ("tcp",)),
    ("Nginx fallback (local)", "FALLBACK_PORT", ("tcp",)),
)
CREDENTIALS = (
    ("VLESS REALITY UUID", "vless_reality_uuid"),
    ("VLESS XHTTP UUID", "vless_xhttp_uuid"),
    ("Trojan password", "trojan_password"),
    ("VMess UUID", "vmess_uuid"),
    ("AnyTLS password", "anytls_password"),
    ("Hysteria2 password", "hysteria2_password"),
    ("TUIC UUID", "tuic_uuid"),
    ("TUIC password", "tuic_password"),
    ("Shadowsocks password", "shadowsocks_password"),
    ("REALITY short ID", "reality_short_id"),
    ("REALITY public key", "reality_public_key"),
)
CONFIG_FIELDS = (
    ("Address mode", "ADDRESS_MODE"),
    ("VPN server address", "SERVER_ADDRESS"),
    ("Base domain", "BASE_DOMAIN"),
    ("REALITY SNI", "REALITY_SNI"),
    ("REALITY target", "REALITY_TARGET"),
    ("REALITY flow", "REALITY_FLOW"),
    ("Minimum REALITY client version", "REALITY_MIN_CLIENT_VER"),
    ("TLS certificate mode", "TLS_CERT_MODE"),
    ("TLS certificate hostname", "TLS_CERT_HOST"),
    ("ACME account email", "ACME_EMAIL"),
    ("Subscription hostname", "SUBSCRIPTION_HOST"),
    ("TCP congestion control", "TCP_CONGESTION_CONTROL"),
)


def private_regular_file(path: Path, label: str) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise SystemExit(f"ERROR: {label} file is missing: {path}")
    if path.is_symlink() or not path.is_file():
        raise SystemExit(f"ERROR: {label} must be a regular, non-symlink file")
    if info.st_mode & 0o077:
        raise SystemExit(f"ERROR: {label} permissions are too broad; expected 0600")


def read_config(state: Path):
    path = state / "server.env"
    private_regular_file(path, "server configuration")
    try:
        return parse_env(path)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"ERROR: cannot read server configuration ({type(exc).__name__})")


def credentials(state: Path) -> int:
    path = state / "secrets" / "credentials.json"
    private_regular_file(path, "credentials")
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"ERROR: cannot read credentials ({type(exc).__name__})")
    if not isinstance(data, dict):
        raise SystemExit("ERROR: credentials file must contain a JSON object")

    print("VPN client credentials (sensitive; handle securely)")
    print("=" * 58)
    missing = []
    for label, key in CREDENTIALS:
        value = data.get(key)
        if not isinstance(value, str) or not value:
            missing.append(label)
            continue
        print(f"{label}: {value}")
    if missing:
        print("\nWARNING: missing fields: " + ", ".join(missing), file=sys.stderr)
    print("\nNot displayed: REALITY private key and subscription access token.")
    print("Cloudflare API credentials are stored separately and are never displayed.")
    return 1 if missing else 0


def config(state: Path) -> int:
    values = read_config(state)
    print("VPN deployment configuration (secrets redacted)")
    print("=" * 58)
    for label, key in CONFIG_FIELDS:
        value = values.get(key, "")
        print(f"{label}: {value if value else '(not configured)'}")
    print("\nConfigured ports")
    for label, key, _transports in PORTS:
        print(f"{label}: {values.get(key, '(not configured)')}")
    print("Cloudflare API token: [not displayed]")
    print("ACME artifact SHA-256 pin: built-in and verified automatically")
    print("Cloudflare token file: " + ("configured" if values.get("CF_TOKEN_FILE") else "not configured"))
    print("\nPrivate keys, passwords, UUIDs and subscription tokens are not displayed by this command.")
    return 0


def ports(state: Path) -> int:
    values = read_config(state)
    try:
        result = subprocess.run(
            ["ss", "-H", "-lntup"], check=True, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"ERROR: cannot inspect listening sockets ({type(exc).__name__})")

    listeners = []
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0] not in ("tcp", "udp"):
            continue
        local = fields[4]
        match = re.search(r":(\d+)$", local)
        if match:
            listeners.append((fields[0], int(match.group(1)), local))

    print("Configured VPN ports and observed listeners")
    print("=" * 70)
    failures = 0
    for label, key, transports in PORTS:
        raw = values.get(key, "")
        if not raw.isdigit() or not 1 <= int(raw) <= 65535:
            print(f"{label:27} {key}={raw or '(unset)':>6}  INVALID CONFIG")
            failures += 1
            continue
        port = int(raw)
        found = [(proto, address) for proto, number, address in listeners
                 if number == port and proto in transports]
        if found:
            endpoints = ", ".join(f"{proto.upper()} {address}" for proto, address in found)
            print(f"{label:27} {port:>5}  LISTENING  {endpoints}")
        else:
            print(f"{label:27} {port:>5}  NOT LISTENING ({'/'.join(transports).upper()})")
            failures += 1
    print("\nListener results reflect the current host, not provider firewall reachability.")
    return 1 if failures else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, default=Path("/etc/vpn-deploy"),
                        help=argparse.SUPPRESS)
    parser.add_argument("command", choices=("credentials", "config", "ports", "version"))
    args = parser.parse_args()
    state = args.state
    if state.is_symlink() or not state.is_dir():
        raise SystemExit("ERROR: deployment state directory is missing or unsafe")
    if args.command == "version":
        path = state / "state.json"
        private_regular_file(path, "deployment metadata")
        metadata = json.loads(path.read_text())
        version = metadata.get("version") if isinstance(metadata, dict) else None
        if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-pre[0-9.]+)?", version):
            raise SystemExit("ERROR: invalid deployment version metadata")
        component_path = state / "component-state.json"
        management_version = "0.1.0-pre9.3"
        if os.path.lexists(component_path):
            private_regular_file(component_path, "management component metadata")
            component = json.loads(component_path.read_text())
            candidate = component.get("version") if isinstance(component, dict) else None
            if (not isinstance(candidate, str) or
                    not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+-]{0,63}", candidate) or
                    component.get("deployment_version") != version):
                raise SystemExit("ERROR: invalid management component metadata")
            management_version = candidate
        print(f"Management version: {management_version}")
        print(f"Original deployment version (recorded): {version}")
        print(f"VPN Deployment Toolkit {version}")
        return 0
    if args.command == "credentials":
        return credentials(state)
    if args.command == "config":
        return config(state)
    return ports(state)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError) as exc:
        sys.exit(f"ERROR: inspection failed ({type(exc).__name__})")
