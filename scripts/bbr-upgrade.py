#!/usr/bin/env python3
"""Upgrade only the three installed toolkit management components."""
import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import sys
import tempfile

VERSION = '0.1.0-pre9.3'
MODES = {'bbr.py': 0o600, 'vpnctl-info.py': 0o600, 'vpnctl': 0o700}
LEGACY = {
    'bbr.py': None,
    'vpnctl-info.py': 'd5ba61cb4feb92c71eb8b36a6e9f9fd5215eb72d11b1658e2a96b84512e1e4c2',
    'vpnctl': 'b76ea1d091fbfbae7364a0adaa1075dfd2af918f488c016ea58f5b4c572e57ff',
}
CANDIDATE = {
    'bbr.py': '9817474b4157a3460b5915213529e2b8ab91bcea7426633b14c0de10fe89562e',
    'vpnctl-info.py': 'acccc3c8826f48638dcda69685e26ada63efcf496ca1144e7ea813de5468561d',
    'vpnctl': 'aba0f95c2ba26bd921bdee0e54f693a20ebc52150e3e982ab92a474720ff36fe',
}
READER = 'c0b2b453ff81ea4972a08099f0b390f664af6e1d3009f9e9981294dd0ec7f780'


def digest(data):
    return hashlib.sha256(data).hexdigest() if data is not None else None


def safe_directory(path, *, private=False):
    info = path.lstat()
    denied = 0o077 if private else 0o022
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & denied:
        raise ValueError(f'unsafe directory: {path}')


def safe_file(path, mode):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), 'rb') as file:
        info = os.fstat(file.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != mode or info.st_nlink != 1
                or info.st_size > 1024 * 1024):
            raise ValueError(f'unsafe file: {path}')
        return file.read()


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def replace_file(path, data, mode, *, create=False):
    if data is None:
        path.unlink()
    else:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.vpn-management-', delete=False) as file:
            temporary = Path(file.name)
            try:
                os.fchmod(file.fileno(), mode)
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
                # The private backup directory or root-owned scripts directory
                # and the upgrade lock protect coordinated writers. Rename
                # publishes one name without an interrupted two-link state.
                if create and os.path.lexists(path):
                    raise FileExistsError(f'conflict: file appeared during upgrade: {path}')
                os.replace(temporary, path)
            finally:
                temporary.unlink(missing_ok=True)
    sync_directory(path.parent)


class Upgrade:
    def __init__(self, root, payload):
        self.root = root
        self.state = root / 'etc/vpn-deploy'
        self.scripts = self.state / 'scripts'
        self.backup = self.state / 'management-upgrade'
        self.pending = self.backup / 'pending.json'
        self.previous = self.backup / 'previous.json'
        self.payload = payload

    def deployment(self):
        for directory in ('etc', 'etc/vpn-deploy', 'etc/vpn-deploy/scripts',
                          'usr', 'usr/local', 'usr/local/bin'):
            safe_directory(self.root / directory)
        link = self.root / 'usr/local/bin/vpnctl'
        info = link.lstat()
        if (not stat.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid()
                or os.readlink(link) != '/etc/vpn-deploy/scripts/vpnctl'):
            raise ValueError('unexpected installed vpnctl link')
        metadata = json.loads(safe_file(self.state / 'state.json', 0o600))
        version = metadata.get('version') if isinstance(metadata, dict) else None
        if version not in ('0.1.0-pre9', '0.1.0-pre9.2', VERSION):
            raise ValueError(f'unsupported recorded deployment version: {version!r}')
        if digest(safe_file(self.scripts / 'config_reader.py', 0o600)) != READER:
            raise ValueError('conflict: installed config reader differs from the release')
        return version

    def components(self):
        result = {}
        for name, mode in MODES.items():
            try:
                result[name] = safe_file(self.scripts / name, mode)
            except FileNotFoundError:
                result[name] = None
        return result

    @staticmethod
    def known(version, files):
        hashes = {name: digest(data) for name, data in files.items()}
        return hashes == (CANDIDATE if version == VERSION else LEGACY)

    def recover(self, version):
        journal = json.loads(safe_file(self.pending, 0o600))
        if (journal['version'] != version or set(journal['original']) != set(MODES)
                or journal['target'] != {name: digest(data) for name, data in self.payload.items()}):
            raise ValueError('upgrade journal mismatches the deployment or updater')
        original = {name: base64.b64decode(data, validate=True) if data is not None else None
                    for name, data in journal['original'].items()}
        if not self.known(version, original):
            raise ValueError('upgrade journal originals do not match a supported release')
        current = self.components()
        for name in MODES:
            if current[name] not in (original[name], self.payload[name]):
                raise ValueError(f'conflict during recovery: {name}. Upgrade journal retained.')
        for name in reversed(MODES):
            if current[name] != original[name]:
                replace_file(self.scripts / name, original[name], MODES[name],
                             create=current[name] is None)
        self.pending.unlink()
        sync_directory(self.backup)
        print('Restored the original management components from the pending upgrade.')

    def apply_locked(self, version):
        if os.path.lexists(self.pending):
            self.recover(version)
        original = self.components()
        if original == self.payload:
            print(f'Management components already at {VERSION}.')
            return
        if not self.known(version, original):
            raise ValueError('conflict: management components differ from a supported release')
        if os.path.lexists(self.previous):
            raise ValueError('conflict: retained backup exists for a different installed state')
        journal = {
            'version': version,
            'target': {name: digest(data) for name, data in self.payload.items()},
            'original': {name: base64.b64encode(data).decode() if data is not None else None
                         for name, data in original.items()},
        }
        replace_file(self.pending, json.dumps(journal).encode(), 0o600, create=True)
        try:
            for name, data in self.payload.items():
                if original[name] != data:
                    replace_file(self.scripts / name, data, MODES[name],
                                 create=original[name] is None)
            os.replace(self.pending, self.previous)
        except BaseException:
            self.recover(version)
            raise
        sync_directory(self.backup)
        print(f'Management version: {VERSION}')
        print(f'Original deployment version (recorded): {version}')
        print(f'Private management backup: {self.previous}')

    def execute(self):
        version = self.deployment()
        # Create state only after checking eligibility and validating existing paths.
        if not os.path.lexists(self.backup):
            current = self.components()
            if current == self.payload:
                print(f'Management components already at {VERSION}.')
                return
            if not self.known(version, current):
                raise ValueError('conflict: management components differ from a supported release')
            self.backup.mkdir(mode=0o700, exist_ok=True)
            sync_directory(self.state)
        safe_directory(self.backup, private=True)
        lock = self.backup / 'lock'
        flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(lock, flags, 0o600), 'rb+') as file:
            info = os.fstat(file.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise ValueError('unsafe upgrade lock')
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.apply_locked(self.deployment())


def upgrade_main(encoded):
    parser = argparse.ArgumentParser(description=__doc__, prog='vpn-bbr-update.sh upgrade')
    parser.parse_args()
    if sys.platform != 'linux' or os.geteuid() != 0:
        parser.exit(1, 'The management upgrade requires Linux and root access.\n')
    os.umask(0o077)

    def interrupt(signum, _frame):
        raise SystemExit(128 + signum)

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupt)
    try:
        Upgrade(Path('/'), {name: base64.b64decode(encoded[name], validate=True)
                            for name in MODES}).execute()
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(1, f'Upgrade: {exc}\n')
