#!/usr/bin/env python3
"""Install only the optional SSH CLI on byte-identical CD3.3.8/CD4.8B wrappers."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile

BASE_SHA = "99d0246600e3a73460dc1763323b4cf2f5daed954ee011b9f3f3ec94c7a480b5"
WRAPPER_SHA = "a105db5adf6f0c4d2f40c691ea0a710ec496a2ec139ad257d36fd401b12855aa"
LEGACY_BASE_SHA = "89dda99a56c0d16766b02f6d364fe55b38374c99bbc95a7d4f4c74940786fafc"
LEGACY_WRAPPER_SHA = "594b6d3ce331be032d83af7f4f1ca142d6c9b982af255e0f7ffebe55624f690e"
MODULE_SHA = "077719511d8bb6c6b74198d8f64187f6c023db99973391161d3f98c6207ba732"
VARIANTS = (
    ("CD3.3.8", LEGACY_BASE_SHA, LEGACY_WRAPPER_SHA, "vpnctl.cd338-ssh-pq"),
    ("CD4.8B", BASE_SHA, WRAPPER_SHA, "vpnctl"),
)
SOURCE = Path(__file__).resolve().parents[2] / "scripts"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def safe_dir(path, private=False):
    s = path.lstat()
    if (not stat.S_ISDIR(s.st_mode) or s.st_uid != os.geteuid()
            or s.st_mode & (0o077 if private else 0o022)):
        raise ValueError(f"unsafe directory: {path}")


def read_owned(path, mode):
    s = path.lstat()
    if (not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or s.st_nlink != 1
            or stat.S_IMODE(s.st_mode) != mode):
        raise ValueError(f"unsafe existing file: {path}")
    return path.read_bytes()


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, data, mode, replace=False):
    fd, name = tempfile.mkstemp(prefix=".ssh-cli-", dir=path.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if replace:
            os.replace(tmp, path)
        else:
            os.link(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()
    sync_dir(path.parent)


def lock_cli(state):
    lock = state / "scripts/.ssh-cli-install.lock"
    fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        s = os.fstat(fd)
        if (not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid()
                or s.st_nlink != 1 or stat.S_IMODE(s.st_mode) != 0o600):
            raise ValueError("unsafe install lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BaseException:
        os.close(fd)
        raise


def select(state, command, source):
    for path in (state, state / "scripts"):
        safe_dir(path)
    wrapper = state / "scripts/vpnctl"
    helper = state / "scripts/ssh_pq.py"
    if not command.is_symlink() or command.readlink() != wrapper or command.lstat().st_uid != os.geteuid():
        raise ValueError("vpnctl symlink is not the expected owned absolute Toolkit target")
    old = read_owned(wrapper, 0o700)
    current = sha(old)
    match = next((x for x in VARIANTS if current in x[1:3]), None)
    if match is None:
        raise ValueError("unknown installed vpnctl baseline; use standalone SSH helper (no writes)")
    variant, baseline_hash, candidate_hash, filename = match
    payload = (source / filename).read_bytes()
    module = (source / "ssh_pq.py").read_bytes()
    if sha(payload) != candidate_hash or sha(module) != MODULE_SHA:
        raise ValueError("candidate payload checksum mismatch")
    present = os.path.lexists(helper)
    if present and read_owned(helper, 0o600) != module:
        raise ValueError("foreign SSH helper; no overwrite")
    return wrapper, helper, old, payload, module, present, variant, baseline_hash


def preflight(state, command, source=SOURCE):
    _, _, old, payload, _, present, variant, baseline_hash = select(state, command, source)
    return {
        "schema": "vpn-ssh-cli-install-v1",
        "baseline": variant,
        "baseline_sha256": baseline_hash,
        "installed_wrapper_sha256": sha(old),
        "candidate_wrapper_sha256": sha(payload),
        "helper_present_matching": present,
        "status": "already-installed" if old == payload and present else "ready",
        "ssh_configuration_changed": False,
    }


def label_files(*paths):
    restorecon = Path("/usr/sbin/restorecon")
    if restorecon.is_file():
        subprocess.run([str(restorecon), *(str(p) for p in paths)], check=True, timeout=20)
    elif Path("/sys/fs/selinux/enforce").exists():
        raise ValueError("SELinux active but restorecon unavailable")


def install(state, command, backup_parent, source=SOURCE):
    safe_dir(backup_parent)
    wrapper, helper, old, payload, module, present, variant, baseline_hash = select(state, command, source)
    if old == payload and present:
        return f"already installed ({variant}); no files changed"
    fd = lock_cli(state)
    try:
        if select(state, command, source) != (wrapper, helper, old, payload, module, present, variant, baseline_hash):
            raise ValueError("installed CLI changed during preflight")
        backup = Path(tempfile.mkdtemp(prefix="ssh-pq-cli-backup-", dir=backup_parent))
        publish(backup / "vpnctl", old, 0o700)
        try:
            # Helper first: a matching helper-only interrupted install is safely retryable.
            if not present:
                publish(helper, module, 0o600)
            if old != payload:
                if read_owned(wrapper, 0o700) != old:
                    raise ValueError("vpnctl changed; wrapper not overwritten")
                publish(wrapper, payload, 0o700, replace=True)
            label_files(helper, wrapper)
            if read_owned(wrapper, 0o700) != payload or read_owned(helper, 0o600) != module:
                raise ValueError("post-install checksum mismatch")
        except BaseException as exc:
            # Only reverse a known candidate. A staged helper is retained for safe
            # retry and to avoid deleting a potentially used recovery tool.
            try:
                actual = read_owned(wrapper, 0o700)
                if old != payload and actual == payload:
                    publish(wrapper, old, 0o700, replace=True)
                    label_files(wrapper)
                elif actual != old:
                    raise ValueError("wrapper changed externally; refusing overwrite")
            except BaseException as recovery:
                raise ValueError(f"CLI recovery incomplete; inspect backup {backup}: {recovery}") from exc
            raise ValueError(f"CLI install stopped; original wrapper retained/restored; backup {backup}; helper may be staged: {exc}") from exc
        return f"installed CLI only ({variant}); original vpnctl backup: {backup}; no SSH reload or config change"
    finally:
        os.close(fd)


def restore_cli(state, command, backup_parent, backup, source=SOURCE):
    safe_dir(backup_parent)
    if backup.parent != backup_parent or not backup.name.startswith("ssh-pq-cli-backup-"):
        raise ValueError("backup must be the exact private installer backup under the backup parent")
    safe_dir(backup, private=True)
    original = read_owned(backup / "vpnctl", 0o700)
    wrapper, helper, old, payload, module, present, variant, baseline_hash = select(state, command, source)
    if sha(original) != baseline_hash:
        raise ValueError("backup is not the recognized original wrapper for this version")
    if old == original:
        return f"original {variant} wrapper already present; no files changed"
    if old != payload:
        raise ValueError("installed wrapper is not the exact candidate")
    fd = lock_cli(state)
    try:
        if select(state, command, source) != (wrapper, helper, old, payload, module, present, variant, baseline_hash):
            raise ValueError("installed CLI changed during preflight")
        if read_owned(backup / "vpnctl", 0o700) != original:
            raise ValueError("backup changed during preflight")
        try:
            publish(wrapper, original, 0o700, replace=True)
            label_files(wrapper)
            if read_owned(wrapper, 0o700) != original:
                raise ValueError("restored wrapper checksum mismatch")
        except BaseException as exc:
            try:
                actual = read_owned(wrapper, 0o700)
                if actual == original:
                    publish(wrapper, payload, 0o700, replace=True)
                    label_files(wrapper)
                elif actual != payload:
                    raise ValueError("wrapper changed externally; refusing overwrite")
            except BaseException as recovery:
                raise ValueError(f"CLI restore recovery incomplete; backup {backup}: {recovery}") from exc
            raise ValueError(f"CLI restore stopped; candidate wrapper retained/restored; backup {backup}: {exc}") from exc
        return f"original {variant} wrapper restored; helper retained; SSH configuration unchanged"
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--preflight", action="store_true", help="read-only wrapper/payload compatibility check")
    actions.add_argument("--confirm-install", action="store_true")
    actions.add_argument("--restore-cli", type=Path, metavar="BACKUP_DIR")
    parser.add_argument("--confirm-restore", action="store_true")
    args = parser.parse_args()
    if args.confirm_restore != bool(args.restore_cli):
        parser.error("--restore-cli and --confirm-restore must be used together")
    if os.geteuid() != 0:
        parser.error("run as root")
    state, command, parent = Path("/etc/vpn-deploy"), Path("/usr/local/bin/vpnctl"), Path("/root")
    try:
        if args.preflight:
            print(json.dumps(preflight(state, command), indent=2))
        elif args.restore_cli:
            print(restore_cli(state, command, parent, args.restore_cli))
        else:
            print(install(state, command, parent))
        return 0
    except (OSError, ValueError) as exc:
        print(f"STOP: {exc}", file=__import__("sys").stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
