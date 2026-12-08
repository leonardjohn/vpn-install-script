#!/usr/bin/env bash
# Safe entry point for a fresh Debian 12 VPS. Existing deployments are never overwritten.
set -Eeuo pipefail
umask 077
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<'USAGE'
VPN Deployment Toolkit bootstrap

Usage:
  sudo bash bootstrap.sh [--config /path/to/server.env]
  sudo bash bootstrap.sh --preflight

Runs the toolkit installer from this verified, extracted release directory.
It does not download or execute remote code. Existing managed paths/services
are refused by install.sh; take a provider snapshot before a fresh deployment.
USAGE
}

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  --preflight)
    [[ $# == 1 ]] || fail '--preflight takes no additional arguments.'
    [[ -x "$HERE/scripts/server-preflight.sh" ]] || fail 'Preflight script missing.'
    exec bash "$HERE/scripts/server-preflight.sh"
    ;;
  --config)
    [[ $# == 2 && -f "$2" && ! -L "$2" ]] || fail 'Provide a regular, non-symlink config file.'
    [[ "$(id -u)" == 0 ]] || fail 'Run with sudo/root.'
    exec bash "$HERE/install.sh" --config "$2"
    ;;
  '')
    [[ "$(id -u)" == 0 ]] || fail 'Run with sudo/root.'
    exec bash "$HERE/install.sh"
    ;;
  *) usage >&2; fail 'Unknown option.' ;;
esac
