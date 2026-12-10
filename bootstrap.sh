#!/usr/bin/env bash
# Secure remote bootstrap for the immutable pre9.3 release.
# The release archive is pinned by SHA-256 and safely extracted before any
# packaged code is executed. Verify the bootstrap script digest before running it as root.
set -Eeuo pipefail
umask 077

readonly RELEASE_TAG='v0.1.0-pre9.3'
readonly PAYLOAD_TAG='v0.1.0-pre9.3'
readonly RELEASE_SHA256='b5c30eea1b9638412994d09a7e9f2c4e6820a74db2a6a1af1b6121bc2a752f3e'
readonly RELEASE_ROOT='vpn-install-script-v0.1.0-pre9.3'
readonly RELEASE_URL="https://github.com/leonardjohn/vpn-install-script/releases/download/${PAYLOAD_TAG}/vpn-install-script-${PAYLOAD_TAG}.zip"

usage() {
  cat <<USAGE
VPN Deployment Toolkit secure bootstrap (${RELEASE_TAG})

One-command installation from the downloaded release:
  sudo bash bootstrap.sh --archive vpn-install-script-v0.1.0-pre9.3.zip

Verify a downloaded archive without installing:
  bash bootstrap.sh --archive vpn-install-script-v0.1.0-pre9.3.zip --verify-only

The bootstrap downloads a pinned release payload and verifies its SHA-256 before execution.

Other commands:
  sudo bash bootstrap.sh --preflight
  sudo bash bootstrap.sh --config /path/to/server.env
  sudo bash bootstrap.sh --help

Remote mode downloads the pinned pre9.3 installation payload, verifies its SHA-256, validates
all archive paths and file types, and only then runs the installer. The RackNerd preset is automatic when its protected Cloudflare token file is valid. Existing
managed deployments are refused; this is a fresh-install workflow.
USAGE
}

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

mode='install'
config=''
local_archive=''
if [[ ${1:-} == --archive ]]; then
  [[ $# -ge 2 && -f "$2" && ! -L "$2" ]] || fail 'Provide a regular, non-symlink ZIP archive.'
  local_archive="$2"
  shift 2
fi
case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  --preflight) [[ $# == 1 ]] || fail '--preflight takes no additional arguments.'; mode='preflight' ;;
  --verify-only) [[ $# == 1 ]] || fail '--verify-only takes no additional arguments.'; mode='verify' ;;
  --config)
    [[ $# == 2 && -f "$2" && ! -L "$2" ]] || fail 'Provide a regular, non-symlink config file.'
    config="$2"; mode='config' ;;
  '') ;;
  *) usage >&2; fail 'Unknown option.' ;;
esac

if [[ "$mode" != verify ]]; then
[[ "$(id -u)" == 0 ]] || fail 'Run installation with sudo/root.'
[[ -r /etc/os-release ]] || fail 'Cannot identify operating system.'
. /etc/os-release
[[ "$ID" == debian && "$VERSION_ID" == 12 ]] || fail 'Only Debian 12 is supported.'
[[ "$(dpkg --print-architecture)" == amd64 ]] || fail 'Only amd64 is supported.'
command -v systemctl >/dev/null && systemctl show-environment >/dev/null || fail 'A running systemd instance is required.'
fi

# Local extracted-release mode remains supported for offline/review workflows.
source_file="${BASH_SOURCE[0]:-}"
if [[ -z "$local_archive" && -n "$source_file" && -f "$source_file" && "$(basename -- "$source_file")" == bootstrap.sh ]]; then
  local_dir="$(cd -- "$(dirname -- "$source_file")" && pwd)"
  local_mode="$(stat -c '%a' "$local_dir" 2>/dev/null || printf '777')"
  if [[ -f "$local_dir/BUILD-INFO.txt" && ! -L "$local_dir/BUILD-INFO.txt" &&
        -f "$local_dir/install.sh" && ! -L "$local_dir/install.sh" &&
        -f "$local_dir/scripts/server-preflight.sh" && ! -L "$local_dir/scripts/server-preflight.sh" ]] &&
        (( (8#$local_mode & 0022) == 0 )); then
    case "$mode" in
      preflight) exec bash "$local_dir/scripts/server-preflight.sh" ;;
      config) exec bash "$local_dir/install.sh" --config "$config" ;;
      verify) fail '--verify-only is available in remote bootstrap mode.' ;;
      install) exec bash "$local_dir/install.sh" ;;
    esac
  fi
fi

command -v python3 >/dev/null || fail 'python3 is required by the secure bootstrap; install it and retry.'
if [[ -z "$local_archive" ]] && ! command -v curl >/dev/null; then
  command -v apt-get >/dev/null || fail 'curl is missing and apt-get is unavailable.'
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y curl ca-certificates
fi

work="$(mktemp -d /tmp/vpn-pre9-bootstrap.XXXXXXXX)"
cleanup() { rm -rf -- "$work"; }
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
archive="$work/release.zip"
extract="$work/extracted"
mkdir -m 0700 "$extract"

if [[ -n "$local_archive" ]]; then
  cp -- "$local_archive" "$archive"
else
  printf '========== DOWNLOAD PINNED PRE9.3 PAYLOAD ==========\n'
  curl --disable --fail --location --silent --show-error \
    --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --retry 3 --retry-delay 2 --output "$archive" "$RELEASE_URL"
fi
[[ -s "$archive" ]] || fail 'Downloaded release archive is empty.'

printf '========== VERIFY RELEASE SHA-256 ==========\n'
actual_sha="$(python3 - "$archive" <<'PYHASH'
import hashlib
import sys

digest = hashlib.sha256()
with open(sys.argv[1], 'rb') as archive:
    for block in iter(lambda: archive.read(1024 * 1024), b''):
        digest.update(block)
print(digest.hexdigest())
PYHASH
)"
[[ "$actual_sha" == "$RELEASE_SHA256" ]] || fail "Release checksum mismatch (expected ${RELEASE_SHA256}, got ${actual_sha})."
printf 'PASS: Release SHA-256 verified.\n'

printf '========== VALIDATE AND EXTRACT ARCHIVE ==========\n'
python3 - "$archive" "$extract" "$RELEASE_ROOT" <<'PY'
import os
import pathlib
import stat
import sys
import zipfile

archive, destination, expected_root = sys.argv[1:]
dest = pathlib.Path(destination).resolve()
max_entries = 1000
max_total = 100 * 1024 * 1024
required = {
    f"{expected_root}/install.sh",
    f"{expected_root}/scripts/server-preflight.sh",
    f"{expected_root}/lib/common.sh",
}
seen = set()
total = 0

with zipfile.ZipFile(archive) as zf:
    infos = zf.infolist()
    if not infos or len(infos) > max_entries:
        raise SystemExit("Rejected archive: invalid entry count.")
    names = set()
    for info in infos:
        name = info.filename
        if not name or "\\" in name or name.startswith("/"):
            raise SystemExit(f"Rejected archive path: {name!r}")
        parts = pathlib.PurePosixPath(name).parts
        if not parts or parts[0] != expected_root or any(p in ("", ".", "..") for p in parts):
            raise SystemExit(f"Rejected archive path: {name!r}")
        normalized = "/".join(parts)
        if normalized in names:
            raise SystemExit(f"Rejected duplicate archive path: {name!r}")
        names.add(normalized)
        mode = (info.external_attr >> 16) & 0o170000
        if mode == stat.S_IFLNK or (mode not in (0, stat.S_IFREG, stat.S_IFDIR)):
            raise SystemExit(f"Rejected non-regular archive entry: {name!r}")
        if info.flag_bits & 0x1:
            raise SystemExit("Rejected encrypted ZIP entry.")
        if not info.is_dir():
            total += info.file_size
            if total > max_total:
                raise SystemExit("Rejected archive: uncompressed size limit exceeded.")
            if info.file_size and info.compress_size == 0:
                raise SystemExit("Rejected archive: invalid compression metadata.")
            if info.compress_size and info.file_size / info.compress_size > 250:
                raise SystemExit("Rejected archive: suspicious compression ratio.")
        seen.add(normalized)
    missing = required - seen
    if missing:
        raise SystemExit("Rejected archive: required files missing: " + ", ".join(sorted(missing)))

    # Extract manually with exclusive file creation; never follow archive-created links.
    for info in infos:
        target = dest.joinpath(*pathlib.PurePosixPath(info.filename).parts)
        if info.is_dir():
            target.mkdir(parents=True, exist_ok=True, mode=0o700)
            continue
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        resolved_parent = target.parent.resolve()
        if dest != resolved_parent and dest not in resolved_parent.parents:
            raise SystemExit(f"Rejected archive destination: {info.filename!r}")
        with zf.open(info, "r") as src, open(target, "xb") as out:
            while True:
                chunk = src.read(1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
        permissions = (info.external_attr >> 16) & 0o777
        # Retain executable bits, but never grant group/other write access.
        permissions &= ~0o022
        os.chmod(target, permissions or 0o600)

root = dest / expected_root
if not (root / "install.sh").is_file() or not (root / "scripts/server-preflight.sh").is_file():
    raise SystemExit("Extracted release failed final structural verification.")
print("PASS: ZIP structure and extraction safety verified.")
PY

release_dir="$extract/$RELEASE_ROOT"
if [[ "$mode" == verify ]]; then
  printf 'PASS: pre9.3 payload checksum-verified and safely extracted by %s bootstrap.\n' "$RELEASE_TAG"
  exit 0
fi

printf '========== START VERIFIED INSTALLER ==========\n'
case "$mode" in
  preflight) bash "$release_dir/scripts/server-preflight.sh" ;;
  config) bash "$release_dir/install.sh" --config "$config" ;;
  install) bash "$release_dir/install.sh" ;;
esac
