#!/usr/bin/env python3
"""Read-only verification of the actual negotiated SSH KEX and authentication."""
import argparse
import json
import re
import subprocess

PQ = {"mlkem768x25519-sha256", "sntrup761x25519-sha512",
      "sntrup761x25519-sha512@openssh.com"}
ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,252}\Z")


def probe(alias, runner=subprocess.run):
    result = {"alias":alias, "algorithms":[], "server_version":None,
              "publickey_authenticated":False, "warning":False,
              "exit_status":None, "pass":False}
    if not ALIAS.fullmatch(alias):
        result["error"] = "invalid SSH alias"
        return result
    cmd = ["ssh", "-vv", "-S", "none", "-o", "ControlMaster=no",
           "-o", "ControlPersist=no", "-o", "ConnectTimeout=10",
           "-o", "ConnectionAttempts=1", "-o", "BatchMode=yes",
           "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
           "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
           "-o", "PreferredAuthentications=publickey", "-o", "ClearAllForwardings=yes",
           "-o", "PermitLocalCommand=no", "-o", "RequestTTY=no",
           "-o", "StdinNull=yes", "--", alias, "true"]
    try:
        p = runner(cmd, text=True, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        result["error"] = "SSH unavailable or connection timed out"
        return result
    # Only parse local SSH debug stderr, not the remote command's stdout.
    log = p.stderr
    result["algorithms"] = re.findall(r"^debug1: kex: algorithm: (\S+)\s*$", log, re.M)
    versions = re.findall(r"^debug1: Remote protocol version [^,]+, remote software version ([^\r\n]+)$", log, re.M)
    result["server_version"] = versions[-1] if versions else None
    result["publickey_authenticated"] = bool(re.search(
        r'^Authenticated to .+ using "publickey"\.\s*$', log, re.M))
    result["warning"] = "connection is not using a post-quantum key exchange algorithm" in log.lower()
    result["exit_status"] = p.returncode
    result["pass"] = bool(p.returncode == 0 and result["publickey_authenticated"]
                          and result["algorithms"] and all(x in PQ for x in result["algorithms"])
                          and not result["warning"])
    if not result["pass"]:
        result["error"] = "live PQ/public-key check failed; check SSH alias, host trust, key agent and server"
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("aliases", nargs="+", help="existing SSH config aliases")
    args = ap.parse_args()
    if len(args.aliases) > 25 or len(set(args.aliases)) != len(args.aliases) or any(
            not ALIAS.fullmatch(x) for x in args.aliases):
        ap.error("provide 1..25 distinct valid SSH aliases")
    rows = [probe(alias) for alias in args.aliases]
    passed = all(row["pass"] for row in rows)
    print(json.dumps({"schema":"vpn-ssh-fleet-v1", "complete":passed, "targets":rows}, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
