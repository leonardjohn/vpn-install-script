#!/usr/bin/env python3
"""Stage the Debian 13 CA-bundle variant of the unchanged reviewed helper.

The historical source and upgrade payload remain byte-identical. This is a
deterministic, one-expression transformation of the approved source,
not a runtime monkeypatch, and is only invoked within fresh core install.
"""
import hashlib
import os
from pathlib import Path
import stat
import sys
import tempfile

BASE = '1ad190e8fad4de2483a352c5da25218e60c12ec7f9705258f696cc83dfe38333'
VARIANT = '18fafd227a8e5e1e6610c5aa6ef4b17e4ca47a2171aabe594bfedd5c9949fce7'
OLD = b"release.get('ID') == 'debian' and release.get('VERSION_ID') == '12'"
NEW = b"release.get('ID') == 'debian' and release.get('VERSION_ID') == '13'"


def variant(raw):
    if hashlib.sha256(raw).hexdigest() != BASE or raw.count(OLD) != 1:
        raise ValueError('unrecognized reviewed certificate helper')
    out = raw.replace(OLD, NEW)
    if hashlib.sha256(out).hexdigest() != VARIANT:
        raise ValueError('unexpected Debian 13 helper digest')
    return out


def stage(path):
    # Core has just placed this file in its protected, otherwise new state.
    for parent in path.parents:
        s = parent.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
            raise ValueError('unsafe certificate helper parent')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_nlink != 1 or stat.S_IMODE(s.st_mode) != 0o600:
            raise ValueError('unsafe certificate helper')
        raw = f.read(131073)
        out = variant(raw)
    # The parent is root-owned and protected. Replace atomically instead
    # of leaving a partially written helper if interrupted.
    staged_fd, staged_name = tempfile.mkstemp(prefix='.cert-debian13-', dir=path.parent)
    try:
        with os.fdopen(staged_fd, 'wb') as output:
            output.write(out)
            output.flush()
            os.fsync(output.fileno())
        now = path.lstat()
        if (now.st_dev, now.st_ino, now.st_mode, now.st_uid, now.st_nlink, now.st_size, now.st_mtime_ns, now.st_ctime_ns) != (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns):
            raise ValueError('certificate helper changed during staging')
        os.replace(staged_name, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.lexists(staged_name):
            os.unlink(staged_name)


if __name__ == '__main__':
    try:
        if os.geteuid() != 0 or len(sys.argv) != 2 or sys.argv[1] != '/etc/vpn-deploy/scripts/certificates.py':
            raise ValueError('fresh core stage only')
        stage(Path(sys.argv[1]))
    except (OSError, ValueError):
        sys.exit('STOP: Debian 13 certificate helper staging failed')
