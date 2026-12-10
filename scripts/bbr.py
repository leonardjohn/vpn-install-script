#!/usr/bin/env python3
"""Manage the toolkit's persistent Linux TCP congestion-control policy."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile

KEY = 'net.ipv4.tcp_congestion_control'
AVAILABLE = 'net.ipv4.tcp_available_congestion_control'
RULE = re.compile(r'^\s*-?\s*net[./]ipv4[./]tcp_congestion_control\s*(?:=|\s)')
ALGORITHM = re.compile(r'[a-zA-Z0-9_-]{1,15}')
HEADER = '# Managed by VPN Deployment Toolkit BBR\n'


class Conflict(RuntimeError):
    pass


class Unsupported(RuntimeError):
    pass


class RolledBack(RuntimeError):
    pass


def run(*args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, check=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f'{args[0]} operation failed ({type(exc).__name__})') from exc
    return result.stdout.strip()


def atomic_write(path, contents, mode, *, create=False):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.vpn-bbr-', delete=False) as file:
        staging = Path(file.name)
        try:
            os.fchmod(file.fileno(), mode)
            file.write(contents)
            file.flush()
            os.fsync(file.fileno())
            if create:
                os.link(staging, path)
            else:
                os.replace(staging, path)
        finally:
            staging.unlink(missing_ok=True)


def private_path(path, *, directory=False):
    info = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if (not expected(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077):
        raise Conflict(f'unsafe backup path: {path}')


class Manager:
    def __init__(self, root=Path('/'), command=run):
        self.root = root
        self.run = command
        self.state = root / 'etc/vpn-deploy'
        self.backup = self.state / 'bbr'
        self.record = self.backup / 'original.json'
        self.sys = root / 'etc/sysctl.d/99-vpn-bbr.conf'
        self.module = root / 'etc/modules-load.d/vpn-bbr.conf'

    def current(self):
        value = self.run('sysctl', '-n', KEY)
        if not ALGORITHM.fullmatch(value):
            raise RuntimeError('kernel returned an invalid congestion-control algorithm')
        return value

    def available(self):
        return self.run('sysctl', '-n', AVAILABLE).split()

    def ensure_available(self, mode, *, probe=False):
        try:
            if mode in self.available():
                return
            self.run('modprobe', *(['-n'] if probe else []), 'tcp_' + mode)
            if probe or mode in self.available():
                return
        except RuntimeError as exc:
            raise Unsupported(f'kernel cannot supply {mode}: {exc}') from exc
        raise Unsupported(f'kernel did not register {mode}')

    def files(self, mode):
        if mode is None:
            return {}
        files = {self.sys: (HEADER + f'{KEY} = {mode}\n').encode()}
        if mode == 'bbr':
            files[self.module] = (HEADER + 'tcp_bbr\n').encode()
        return files

    def saved(self):
        if not os.path.lexists(self.backup):
            return None
        private_path(self.backup, directory=True)
        if not os.path.lexists(self.record):
            return None
        private_path(self.record)
        saved = json.loads(self.record.read_text())
        if not isinstance(saved, dict) or saved.get('mode') not in ('bbr', 'cubic', None):
            raise Conflict('invalid congestion-control backup')
        if not isinstance(saved.get('original'), str) or not ALGORITHM.fullmatch(saved['original']):
            raise Conflict('invalid original congestion-control algorithm')
        return saved

    def conflicts(self, expected):
        for path in (self.sys, self.module):
            if not os.path.lexists(path):
                if path in expected:
                    raise Conflict(f'managed file is missing: {path}')
                continue
            info = path.lstat()
            if (path not in expected or not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.geteuid() or info.st_mode & 0o022
                    or path.read_bytes() != expected[path]):
                raise Conflict(f'foreign or edited configuration: {path}')
        paths = [self.root / 'etc/sysctl.conf']
        for directory in ('etc/sysctl.d', 'run/sysctl.d', 'usr/local/lib/sysctl.d',
                          'usr/lib/sysctl.d', 'lib/sysctl.d'):
            paths.extend(sorted((self.root / directory).glob('*.conf')))
        for path in paths:
            if path != self.sys and path.is_file():
                if any(RULE.match(line) for line in path.read_text(errors='replace').splitlines()):
                    raise Conflict(f'existing TCP congestion-control setting: {path}')

    def set_runtime(self, mode):
        if self.current() != mode:
            self.run('sysctl', '-w', f'{KEY}={mode}')
        if self.current() != mode:
            raise RuntimeError('kernel did not retain the requested algorithm')

    def change_files(self, before, after, changed):
        for path in (self.module, self.sys):
            old, new = before.get(path), after.get(path)
            if old == new:
                continue
            if new is None:
                path.unlink()
            else:
                atomic_write(path, new, 0o644, create=old is None)
            changed.append(path)

    def apply(self, requested):
        saved = self.saved()
        if requested == 'restore' and saved is None:
            print('BBR: no saved policy to restore.')
            return
        before = self.files(saved['mode'] if saved else None)
        self.conflicts(before)
        target = saved['original'] if requested == 'restore' else requested
        self.ensure_available(target)
        current = self.current()
        if requested == 'restore':
            after = {}
            record = None
        else:
            after = self.files(target)
            record = {'original': saved['original'] if saved else current, 'mode': target}
        if record == saved and current == target:
            print(f'TCP congestion control already managed as {target}.')
            return

        changed = []
        # Save the original value before the first write so recovery has a baseline.
        if saved is None:
            atomic_write(self.record, json.dumps({**record, 'mode': None}).encode(), 0o600, create=True)
        try:
            self.change_files(before, after, changed)
            self.set_runtime(target)
            if record is None:
                self.record.unlink()
            else:
                atomic_write(self.record, json.dumps(record).encode(), 0o600)
        except BaseException as exc:
            errors = []
            for path in reversed(changed):
                try:
                    if path in before:
                        atomic_write(path, before[path], 0o644)
                    else:
                        path.unlink()
                except OSError as exc:
                    errors.append(str(exc))
            try:
                self.set_runtime(current)
            except RuntimeError as exc:
                errors.append(str(exc))
            if errors:
                raise RuntimeError(f'rollback incomplete; backup retained at {self.record}: '
                                   + ', '.join(errors))
            if saved is None:
                self.record.unlink()
            print('BBR: restored previous runtime and persistent settings after failure.', file=sys.stderr)
            if isinstance(exc, (RuntimeError, OSError)):
                raise RolledBack(str(exc)) from exc
            raise
        print(f'TCP congestion control: {target} ({"restored" if record is None else "persistent"}).')

    def status(self):
        current = self.current()
        saved = self.saved()
        print(f'TCP congestion control: {current}')
        print('Available algorithms: ' + ' '.join(self.available()))
        if saved:
            print(f'Toolkit persistent policy: {saved["mode"] or "incomplete"}')
            print(f'Prior runtime policy: {saved["original"]}')
        else:
            print('Toolkit persistent policy: unmanaged')
        try:
            self.conflicts(self.files(saved['mode'] if saved else None))
        except Conflict as exc:
            print(f'WARNING: {exc}')
            return 1 if saved else 0
        if saved and current != saved['mode']:
            print('WARNING: current algorithm differs from the toolkit persistent policy.')
            return 1
        return 0

    def execute(self, action):
        if action == 'auto':
            return 0
        if action == 'status' and not os.path.lexists(self.backup):
            return self.status()
        info = self.state.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise Conflict('deployment directory is unsafe')
        if action == 'restore' and not os.path.lexists(self.backup):
            print('BBR: no saved policy to restore.')
            return 0
        self.backup.mkdir(mode=0o700, exist_ok=True)
        private_path(self.backup, directory=True)
        lock = self.backup / 'lock'
        with os.fdopen(os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), 'rb+') as file:
            private_path(lock)
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if action == 'status':
                return self.status()
            try:
                self.apply({'enable': 'bbr', 'disable': 'cubic', 'default': 'bbr'}.get(action, action))
            except (Unsupported, Conflict, RolledBack) as exc:
                if action != 'default':
                    raise
                print(f'WARNING: BBR default skipped; preserving existing TCP settings ({exc}).',
                      file=sys.stderr)
        return 0

    def check(self, policy):
        if policy == 'auto':
            return
        try:
            self.conflicts({})
            self.ensure_available('bbr' if policy == 'default' else policy, probe=True)
        except (Unsupported, Conflict) as exc:
            if policy != 'default':
                raise
            print(f'WARNING: BBR default may be skipped ({exc}).', file=sys.stderr)


def interrupt(signum, _frame):
    raise SystemExit(128 + signum)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', nargs='?', default='enable',
                        choices=('enable', 'disable', 'status', 'restore', 'fresh', 'check'))
    parser.add_argument('policy', nargs='?', choices=('default', 'auto', 'bbr', 'cubic'))
    args = parser.parse_args()
    if (args.action in ('fresh', 'check')) != (args.policy is not None):
        parser.error('only fresh and check require an installation policy')
    if sys.platform != 'linux' or os.geteuid() != 0:
        parser.exit(1, 'BBR management requires a Linux host and root access.\n')
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    os.umask(0o077)
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupt)
    manager = Manager()
    try:
        if args.action == 'check':
            manager.check(args.policy)
            return 0
        return manager.execute(args.policy if args.action == 'fresh' else args.action)
    except (RuntimeError, OSError, ValueError) as exc:
        parser.exit(1, f'BBR: {exc}\n')


if __name__ == '__main__':
    sys.exit(main())
