#!/usr/bin/env python3
"""Optional, local-only SSH hybrid KEX management. Never changes authentication."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import signal
import stat
import subprocess
import tempfile
import uuid

PQ = ("mlkem768x25519-sha256", "sntrup761x25519-sha512",
      "sntrup761x25519-sha512@openssh.com")
NAME = "49-vpn-toolkit-pq.conf"
HEADER = "# VPN Toolkit managed SSH KEX only; see vpnctl ssh pq restore\n"
AUTH = ("permitrootlogin", "pubkeyauthentication", "passwordauthentication",
        "kbdinteractiveauthentication", "authenticationmethods")
ALGORITHM = re.compile(r"[A-Za-z0-9][A-Za-z0-9@._+\-]*\Z")


class Error(RuntimeError):
    pass


def run(args, check=True):
    try:
        p = subprocess.run(args, text=True, capture_output=True, timeout=25,
                           env=dict(os.environ, LC_ALL="C"))
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Error(f"{args[0]} command unavailable or timed out") from exc
    if check and p.returncode:
        raise Error(f"{args[0]} {args[1] if len(args)>1 else ''} failed (exit {p.returncode})")
    return p


def exists(path):
    return os.path.lexists(path)


def directory(path, private=False):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & (0o077 if private else 0o022)):
        raise Error(f"unsafe directory: {path}")


def regular(path, mode):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != mode):
        raise Error(f"unsafe file: {path}")
    return path.read_text(encoding="utf-8")


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def create_file(path, data, mode):
    """Publish a complete file atomically; never replace an existing path."""
    fd, name = tempfile.mkstemp(prefix=".vpn-pq-", dir=path.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(tmp, path)
    finally:
        tmp.unlink()
    sync_dir(path.parent)


def platform(os_release):
    data = {}
    for line in os_release.read_text().splitlines():
        if "=" not in line or line.startswith("#"):
            continue
        key, value = line.split("=", 1)
        fields = shlex.split(value)
        if len(fields) == 1:
            data[key] = fields[0]
    distro, major = data.get("ID"), data.get("VERSION_ID", "").split(".")[0]
    if distro == "debian" and major in ("12", "13"):
        return f"debian-{major}", "ssh.service"
    if distro == "ol" and major == "9":
        return "oracle-linux-9", "sshd.service"
    raise Error("unsupported platform; only Debian 12/13 and Oracle Linux 9")


def effective_values(raw):
    values = {}
    for line in raw.splitlines():
        name, _, value = line.partition(" ")
        if name in ("kexalgorithms", *AUTH):
            if name in values or not value:
                raise Error(f"invalid effective setting: {name}")
            values[name] = value
    if set(values) != {"kexalgorithms", *AUTH}:
        raise Error("incomplete sshd -T report")
    algorithms = values["kexalgorithms"].split(",")
    if not algorithms or not all(ALGORITHM.fullmatch(x) for x in algorithms):
        raise Error("unrecognized effective KEX list")
    return values, algorithms


def without_kex(raw):
    return [line for line in raw.splitlines() if not line.startswith("kexalgorithms ")]


class Manager:
    def __init__(self, config_dir=Path("/etc/ssh/sshd_config.d"),
                 state=Path("/var/lib/vpn-ssh-pq"), os_release=Path("/etc/os-release"),
                 fips=Path("/proc/sys/crypto/fips_enabled"), runner=run):
        self.distro, self.unit = platform(os_release)
        self.config_dir, self.state, self.fips = config_dir, state, fips
        self.conf, self.record = config_dir / NAME, state / "active.json"
        self.run = runner

    def safe_paths(self):
        for path in (self.config_dir.parent, self.config_dir, self.state.parent):
            directory(path)
        if exists(self.state):
            directory(self.state, private=True)

    def effective(self):
        self.run(["/usr/sbin/sshd", "-t"])
        raw = self.run(["/usr/sbin/sshd", "-T"]).stdout
        effective_values(raw)
        return raw

    def active(self):
        return self.run(["/usr/bin/systemctl", "is-active", "--quiet", self.unit],
                        check=False).returncode == 0

    def reload(self):
        self.run(["/usr/bin/systemctl", "reload", self.unit])
        if not self.active():
            raise Error("SSH unit is not active after reload")

    def supported(self):
        out = self.run(["/usr/bin/ssh", "-Q", "kex"]).stdout.splitlines()
        return [alg for alg in PQ if alg in out]

    def fips_guard(self):
        if self.fips.exists() and self.fips.read_text().strip() != "0":
            raise Error("FIPS mode enabled or indeterminate; refusing change")

    def label(self):
        if self.distro == "oracle-linux-9":
            restorecon = Path("/usr/sbin/restorecon")
            if restorecon.is_file():
                self.run([str(restorecon), str(self.conf)])
            elif Path("/sys/fs/selinux/enforce").exists():
                raise Error("SELinux active but restorecon unavailable")

    def read_record(self):
        if not exists(self.record):
            return None
        record = json.loads(regular(self.record, 0o600))
        if not isinstance(record, dict) or set(record) != {"schema", "before", "after", "contents", "id"}:
            raise Error("unrecognized transaction record")
        if record["schema"] != 1 or not re.fullmatch(r"[0-9a-f]{32}", record["id"]):
            raise Error("invalid transaction record")
        _, old = effective_values(record["before"])
        _, new = effective_values(record["after"])
        if (not any(x in PQ for x in new) or any(x not in new for x in old)
                or without_kex(record["before"]) != without_kex(record["after"])
                or record["contents"] != HEADER + "KexAlgorithms " + ",".join(new) + "\n"):
            raise Error("invalid managed record")
        return record

    def owned(self, record):
        if not exists(self.conf):
            return False
        if record is None or regular(self.conf, 0o644) != record["contents"]:
            raise Error("managed filename is occupied or modified; refusing to overwrite/remove")
        return True

    def archive(self, record, reason):
        target = self.state / (record["id"] + "-" + reason + ".json")
        # Retain the private baseline even after a successful restore.
        data = regular(self.record, 0o600)
        if exists(target):
            if regular(target, 0o600) != data:
                raise Error("archive collision; active transaction retained")
        else:
            create_file(target, data, 0o600)
        self.record.unlink()
        sync_dir(self.state)
        return str(target)

    def lock(self):
        self.safe_paths()
        if not exists(self.state):
            try:
                self.state.mkdir(mode=0o700)
            except FileExistsError:
                pass
            sync_dir(self.state.parent)
        directory(self.state, private=True)
        fd = os.open(self.state / "lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            os.close(fd)
            raise Error("unsafe transaction lock")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            raise Error("another SSH PQ transaction is running")
        return fd

    def status(self):
        self.safe_paths()
        raw = self.effective()
        settings, algorithms = effective_values(raw)
        record = self.read_record()
        ownership = "unmanaged"
        if record:
            if self.owned(record) and raw == record["after"]:
                ownership = "managed-configured"
            else:
                ownership = "interrupted-or-drifted"
        elif exists(self.conf):
            ownership = "foreign"
        return {"schema": "vpn-ssh-pq-v1", "platform": self.distro,
                "unit": self.unit, "service_active": self.active(),
                "configured_pq": [x for x in algorithms if x in PQ],
                "client_binary_pq": self.supported(),
                "effective_kex": algorithms, "authentication": {k:settings[k] for k in AUTH},
                "ownership": ownership,
                "live_negotiation_verified": False}

    def enable(self):
        self.safe_paths()
        before = self.effective()
        _, old = effective_values(before)
        record = self.read_record()
        if record and (not self.owned(record) or before != record["after"]):
            raise Error("incomplete or drifted transaction; review and use restore if safe")
        if not self.active():
            raise Error("SSH unit inactive")
        if any(x in PQ for x in old):
            return "already PQ-configured; no files or SSH service changed"
        # Do not create a lock directory or change policy for compliant systems.
        self.fips_guard()
        if exists(self.conf) or record:
            raise Error("existing override/transaction; refusing change")
        fd = self.lock()
        try:
            if self.effective() != before or exists(self.conf) or self.read_record():
                raise Error("configuration changed during preflight")
            self.fips_guard()
            if not self.active():
                raise Error("SSH unit inactive")
            candidates = self.supported()
            if not candidates:
                raise Error("no supported hybrid KEX; no SSH change")
            new = list(dict.fromkeys(candidates + old))
            contents = HEADER + "KexAlgorithms " + ",".join(new) + "\n"
            after = "".join("kexalgorithms " + ",".join(new) + "\n"
                            if line.startswith("kexalgorithms ") else line
                            for line in before.splitlines(keepends=True))
            record = {"schema":1, "id":uuid.uuid4().hex, "before":before,
                      "after":after, "contents":contents}
            # Persist the baseline before publishing the drop-in.
            create_file(self.record, json.dumps(record, indent=2)+"\n", 0o600)
            created, reload_started = False, False
            try:
                create_file(self.conf, contents, 0o644)
                created = True
                self.label()
                actual = self.effective()
                if actual != after:
                    raise Error("effective KEX or other SSH settings differ from plan")
                reload_started = True
                self.reload()
                if self.effective() != after:
                    raise Error("effective SSH configuration drifted after reload")
            except BaseException:
                # Never delete a changed or foreign file. Keep the baseline on failed recovery.
                if created:
                    if not self.owned(record):
                        raise Error("override disappeared; review private transaction record")
                    self.conf.unlink()
                    sync_dir(self.config_dir)
                elif exists(self.conf):
                    raise Error("override collision or interrupted publication; review retained record")
                if self.effective() != before:
                    raise Error("automatic rollback could not verify baseline; record retained")
                if reload_started:
                    self.reload()
                self.archive(record, "rolled-back")
                raise
            return "PQ configured; KEEP CURRENT SSH SESSION OPEN and run a fresh client check"
        finally:
            os.close(fd)

    def restore(self):
        self.safe_paths()
        if self.read_record() is None:
            return "no Toolkit-owned SSH PQ transaction; no change"
        fd = self.lock()
        try:
            record = self.read_record()
            if record is None:
                return "no Toolkit-owned SSH PQ transaction; no change"
            self.fips_guard()
            if not self.active():
                raise Error("SSH unit inactive")
            present = self.owned(record)
            current = self.effective()
            expected = record["after"] if present else record["before"]
            if current != expected:
                raise Error("SSH configuration drift; refusing automatic restore, review private record")
            removed, reload_started = False, False
            try:
                if present:
                    self.conf.unlink()
                    removed = True
                    sync_dir(self.config_dir)
                if self.effective() != record["before"]:
                    raise Error("restored baseline differs; policy/config may have changed")
                reload_started = True
                self.reload()
                if self.effective() != record["before"]:
                    raise Error("baseline drifted after reload")
            except BaseException:
                if removed:
                    create_file(self.conf, record["contents"], 0o644)
                    self.label()
                if self.effective() != current:
                    raise Error("restore rollback could not verify prior configuration; record retained")
                if reload_started:
                    self.reload()
                raise
            return "restored; private baseline archived at " + self.archive(record, "restored") + "; verify a fresh SSH connection"
        finally:
            os.close(fd)


def interruption(signum, _frame):
    raise Error(f"interrupted by signal {signum}; check transaction record and SSH access")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", help="read-only on-disk effective config report")
    sub.add_parser("check", help="check configured PQ and active SSH; not a live test")
    pq = sub.add_parser("pq").add_subparsers(dest="action", required=True)
    pq.add_parser("enable").add_argument("--confirm-enable", action="store_true", required=True)
    pq.add_parser("restore").add_argument("--confirm-restore", action="store_true", required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("run server commands as root")
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interruption)
    try:
        manager = Manager()
        if args.command in ("status", "check"):
            report = manager.status()
            print(json.dumps(report, indent=2))
            if args.command == "check":
                return 0 if (report["configured_pq"] and report["service_active"]
                             and report["ownership"] != "interrupted-or-drifted") else 1
            return 0
        print(manager.enable() if args.action == "enable" else manager.restore())
        return 0
    except (Error, OSError, ValueError, KeyError, TypeError, KeyboardInterrupt) as exc:
        print(f"STOP: {exc}", file=__import__("sys").stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
