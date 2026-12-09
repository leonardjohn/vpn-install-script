#!/usr/bin/env bash
# Local and secure remote bootstrap for the VPN Deployment Toolkit.
# Remote mode downloads source from an immutable Git commit and validates the ZIP
# structure before executing the existing installer.
set -Eeuo pipefail
umask 077

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO="leonardjohn/vpn-install-script"

usage() {
  cat <<'USAGE'
VPN Deployment Toolkit bootstrap

Local extracted-release usage:
  sudo bash bootstrap.sh
  sudo bash bootstrap.sh --config /path/to/server.env
  sudo bash bootstrap.sh --preflight

One-command remote usage (replace COMMIT with the full 40-character commit SHA):
  sudo bash -o pipefail -c 'curl --fail --silent --show-error --location --proto "=https" --tlsv1.2 \
    "https://raw.githubusercontent.com/leonardjohn/vpn-install-script/COMMIT/bootstrap.sh" \
    | bash -s -- --remote-commit COMMIT'

Remote mode downloads the source archive for that exact immutable commit.
The existing installer remains the installation engine and refuses managed-path
collisions. Run only on a fresh Debian 12 amd64 VPS.
USAGE
}

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

remote_commit=""
if [[ "${1:-}" == "--remote-commit" ]]; then
  [[ $# -ge 2 ]] || fail '--remote-commit requires a full commit SHA.'
  remote_commit="$2"
  shift 2
  [[ "$remote_commit" =~ ^[0-9a-fA-F]{40}$ ]] || fail 'Commit must be exactly 40 hexadecimal characters.'
fi

# Only these installer arguments are accepted in either mode.
case "${1:-}" in
  -h|--help)
    [[ $# == 1 ]] || fail '--help takes no additional arguments.'
    usage
    exit 0
    ;;
  --preflight)
    [[ $# == 1 ]] || fail '--preflight takes no additional arguments.'
    ;;
  --config)
    [[ $# == 2 && -f "$2" && ! -L "$2" ]] || fail 'Provide --config with a regular, non-symlink file.'
    ;;
  '')
    ;;
  *)
    usage >&2
    fail 'Unknown option.'
    ;;
esac

[[ "$(id -u)" == 0 ]] || fail 'Run with sudo/root.'
[[ -r /etc/os-release ]] || fail 'Cannot identify the operating system.'
. /etc/os-release
[[ "${ID:-}" == debian && "${VERSION_ID:-}" == 12 ]] || fail 'Only Debian 12 is supported.'
[[ "$(dpkg --print-architecture)" == amd64 ]] || fail 'Only amd64 is supported.'
command -v systemctl >/dev/null 2>&1 || fail 'systemd is required.'
systemctl show-environment >/dev/null 2>&1 || fail 'A running systemd instance is required.'

if [[ -z "$remote_commit" ]]; then
  [[ -f "$HERE/install.sh" && -f "$HERE/lib/common.sh" ]] || fail 'Run from the extracted toolkit release directory.'
  if [[ "${1:-}" == "--preflight" ]]; then
    exec bash "$HERE/scripts/server-preflight.sh"
  elif [[ "${1:-}" == "--config" ]]; then
    exec bash "$HERE/install.sh" --config "$2"
  else
    exec bash "$HERE/install.sh"
  fi
fi

# The bootstrap itself was obtained with curl, so curl should exist. Install only
# missing extraction/runtime prerequisites; all VPN dependencies remain owned
# by install.sh.
missing=()
for cmd in curl python3 unzip; do
  command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
done
if ((${#missing[@]})); then
  command -v apt-get >/dev/null 2>&1 || fail 'apt-get is required to install bootstrap prerequisites.'
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y ca-certificates curl python3 unzip
fi

# A piped script has consumed stdin. Reattach to the controlling terminal so
# interactive configuration prompts work as expected.
if [[ ! -t 0 && -e /dev/tty ]]; then
  exec </dev/tty
fi
if [[ "${1:-}" == "" && ! -t 0 ]]; then
  fail 'Interactive installation needs a terminal. Use --config for unattended setup.'
fi

tmp="$(mktemp -d /var/tmp/vpn-bootstrap.XXXXXXXX)"
chmod 0700 "$tmp"
cleanup() { rm -rf -- "$tmp"; }
trap cleanup EXIT INT TERM

archive="$tmp/source.zip"
url="https://codeload.github.com/${REPO}/zip/${remote_commit}"
printf 'Downloading VPN toolkit source at immutable commit %s...\n' "$remote_commit"
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  --retry 3 --retry-delay 2 --retry-all-errors "$url" -o "$archive"
[[ -s "$archive" ]] || fail 'Downloaded source archive is empty.'
unzip -tq "$archive" >/dev/null || fail 'Source archive integrity check failed.'

# Validate every ZIP member before extraction: fixed root, no traversal,
# absolute paths, backslashes, symlinks, encrypted entries, duplicates or bombs.
python3 - "$archive" "$tmp/source" "$remote_commit" <<'PY'
import os, pathlib, stat, sys, zipfile
archive, destination, commit = sys.argv[1:]
expected_root = f"vpn-install-script-{commit}"
dest = pathlib.Path(destination)
seen = set()
total = 0
with zipfile.ZipFile(archive) as zf:
    infos = zf.infolist()
    if not infos or len(infos) > 2000:
        raise SystemExit("Rejected archive: invalid entry count.")
    for info in infos:
        name = info.filename
        if not name or name.startswith(("/", "\\")) or "\\" in name:
            raise SystemExit(f"Rejected archive path: {name!r}")
        parts = pathlib.PurePosixPath(name).parts
        if not parts or parts[0] != expected_root or any(p in ("", ".", "..") for p in parts):
            raise SystemExit(f"Rejected archive path: {name!r}")
        normalized = "/".join(parts)
        if normalized in seen:
            raise SystemExit(f"Rejected duplicate archive path: {name!r}")
        seen.add(normalized)
        if info.flag_bits & 0x1:
            raise SystemExit("Rejected encrypted archive entry.")
        mode = (info.external_attr >> 16) & 0xFFFF
        if stat.S_ISLNK(mode):
            raise SystemExit(f"Rejected symbolic link: {name!r}")
        if not (info.is_dir() or stat.S_ISREG(mode) or mode == 0):
            raise SystemExit(f"Rejected special file: {name!r}")
        total += info.file_size
        if info.file_size > 50 * 1024 * 1024 or total > 150 * 1024 * 1024:
            raise SystemExit("Rejected archive: uncompressed size limit exceeded.")
    zf.extractall(dest)
root = dest / expected_root
required = ("install.sh", "lib/common.sh", "locks/binaries.env",
            "scripts/interactive-install.py", "scripts/server-preflight.sh")
for item in required:
    if not (root / item).is_file() or (root / item).is_symlink():
        raise SystemExit(f"Rejected archive: required regular file missing: {item}")
print(root)
PY
source_root="$tmp/source/vpn-install-script-${remote_commit}"
[[ -f "$source_root/install.sh" ]] || fail 'Verified source tree is incomplete.'

if [[ "${1:-}" == "--preflight" ]]; then
  bash "$source_root/scripts/server-preflight.sh"
elif [[ "${1:-}" == "--config" ]]; then
  bash "$source_root/install.sh" --config "$2"
else
  bash "$source_root/install.sh"
fi
