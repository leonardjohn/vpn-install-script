#!/usr/bin/env bash
set -Eeuo pipefail

# Installs only the pinned Xray and sing-box executables.
# Does not create configs, users, services, firewall rules, certificates,
# or start daemons.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCK="$ROOT_DIR/locks/binaries.env"
source "$ROOT_DIR/lib/platform.sh"

[[ $EUID -eq 0 ]] || { echo 'Run as root: sudo bash scripts/install-pinned-binaries.sh' >&2; exit 1; }
platform_detect || { echo 'Unsupported platform for pinned binaries.' >&2; exit 1; }
[[ -f "$LOCK" ]] || { echo "Missing lock file: $LOCK" >&2; exit 1; }
# shellcheck disable=SC1090
. "$LOCK"
case "$PLATFORM_FAMILY:$PLATFORM_ARCH" in
  debian:x86_64) XRAY_ASSET='Xray-linux-64.zip'; SINGBOX_ASSET="sing-box-${SINGBOX_TAG#v}-linux-amd64.tar.gz" ;;
  oracle:aarch64) XRAY_ASSET='Xray-linux-arm64-v8a.zip'; SINGBOX_ASSET="sing-box-${SINGBOX_TAG#v}-linux-arm64.tar.gz" ;;
  *) echo 'No pinned binary assets for this platform.' >&2; exit 1 ;;
esac

for bin in curl jq unzip tar sha256sum install file find grep awk; do
  command -v "$bin" >/dev/null 2>&1 || {
    echo "Missing required utility: $bin" >&2
    exit 1
  }
done

platform_selinux_binary_tools || exit 1

# Refuse to overwrite binaries anywhere in PATH, and explicitly protect the
# intended destination even if /usr/local/bin is unexpectedly absent from PATH.
for bin in xray sing-box; do
  if command -v "$bin" >/dev/null 2>&1; then
    echo "REFUSING to overwrite existing $bin at $(command -v "$bin"). Inspect it first." >&2
    exit 1
  fi
done
for dest in /usr/local/bin/xray /usr/local/bin/sing-box; do
  if [[ -e "$dest" || -L "$dest" ]]; then
    echo "REFUSING to overwrite existing destination: $dest" >&2
    exit 1
  fi
done

TMP="$(mktemp -d /var/tmp/vpn-deploy-binaries.XXXXXX)"
chmod 700 "$TMP"
XRAY_PLACED=0
SINGBOX_PLACED=0
cleanup() {
  rc=$?
  if (( rc != 0 )); then
    (( SINGBOX_PLACED == 1 )) && rm -f /usr/local/bin/sing-box
    (( XRAY_PLACED == 1 )) && rm -f /usr/local/bin/xray
  fi
  rm -rf "$TMP"
  exit "$rc"
}
trap cleanup EXIT

fetch_release_asset() {
  local repo="$1" tag="$2" asset="$3" out="$4"
  local api="$TMP/release-${tag//[^a-zA-Z0-9._-]/_}.json"
  local meta url digest count actual expected

  echo "Fetching release metadata: $repo $tag"
  curl --disable --fail --silent --show-error --location \
    --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --retry 3 --retry-delay 2 \
    -H 'Accept: application/vnd.github+json' \
    -H 'X-GitHub-Api-Version: 2022-11-28' \
    "https://api.github.com/repos/$repo/releases/tags/$tag" \
    -o "$api"

  [[ -s "$api" ]] || { echo "Empty GitHub API response for $repo $tag" >&2; return 1; }
  jq -e 'type == "object" and (.assets | type == "array")' "$api" >/dev/null || {
    echo "Invalid GitHub release metadata for $repo $tag" >&2
    return 1
  }

  count="$(jq --arg name "$asset" '[.assets[] | select(.name == $name)] | length' "$api")"
  [[ "$count" == "1" ]] || {
    echo "Expected exactly one release asset named $asset; found $count" >&2
    return 1
  }

  # -c is essential: emit one compact JSON object. Do not pipe through head.
  meta="$(jq -cer --arg name "$asset" \
    '.assets[] | select(.name == $name) | {url: .browser_download_url, digest: .digest}' \
    "$api")"
  url="$(printf '%s' "$meta" | jq -er '.url')"
  digest="$(printf '%s' "$meta" | jq -er '.digest // empty')"

  [[ "$url" == "https://github.com/$repo/releases/download/"* ]] || {
    echo "Unexpected release asset URL for $asset: $url" >&2
    return 1
  }
  [[ "$digest" =~ ^sha256:[a-fA-F0-9]{64}$ ]] || {
    echo "GitHub release API did not provide a valid SHA-256 digest for $asset. Refusing unverified download." >&2
    return 1
  }

  curl --disable --fail --silent --show-error --location \
    --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --retry 3 --retry-delay 2 "$url" -o "$out"
  [[ -s "$out" ]] || { echo "Downloaded archive is empty: $asset" >&2; return 1; }

  expected="${digest#sha256:}"
  actual="$(sha256sum "$out" | awk '{print $1}')"
  [[ "${actual,,}" == "${expected,,}" ]] || {
    echo "SHA-256 mismatch for $asset" >&2
    return 1
  }
  echo "Verified $asset SHA-256: $actual"
}

XRAY_ARCHIVE="$TMP/$XRAY_ASSET"
SB_ARCHIVE="$TMP/$SINGBOX_ASSET"
fetch_release_asset "$XRAY_REPO" "$XRAY_TAG" "$XRAY_ASSET" "$XRAY_ARCHIVE"
fetch_release_asset "$SINGBOX_REPO" "$SINGBOX_TAG" "$SINGBOX_ASSET" "$SB_ARCHIVE"

mkdir "$TMP/xray" "$TMP/singbox"
unzip -q "$XRAY_ARCHIVE" -d "$TMP/xray"
tar -xzf "$SB_ARCHIVE" -C "$TMP/singbox"

XRAY_BIN="$(find "$TMP/xray" -type f -name xray -perm /111 -print -quit)"
SB_BIN="$(find "$TMP/singbox" -type f -name sing-box -perm /111 -print -quit)"
[[ -n "$XRAY_BIN" && -n "$SB_BIN" ]] || {
  echo 'Expected executable not found in verified archives' >&2
  exit 1
}

if [[ "$PLATFORM_ARCH" == x86_64 ]]; then
  ARCH_PATTERN='ELF 64-bit.*x86-64'
else
  ARCH_PATTERN='ELF 64-bit.*(ARM aarch64|aarch64)'
fi
file "$XRAY_BIN" | grep -Eq "$ARCH_PATTERN" || {
  echo "Xray binary architecture mismatch (expected $PLATFORM_ARCH)" >&2
  exit 1
}
file "$SB_BIN" | grep -Eq "$ARCH_PATTERN" || {
  echo "sing-box binary architecture mismatch (expected $PLATFORM_ARCH)" >&2
  exit 1
}

# Check both staged binaries before changing /usr/local/bin.
"$XRAY_BIN" version >/dev/null
"$SB_BIN" version >/dev/null

install -o root -g root -m 0755 "$XRAY_BIN" "$TMP/xray.install"
install -o root -g root -m 0755 "$SB_BIN" "$TMP/sing-box.install"

# Recheck destinations immediately before placement.
[[ ! -e /usr/local/bin/xray && ! -L /usr/local/bin/xray ]] || {
  echo 'Xray destination appeared during installation; refusing placement.' >&2
  exit 1
}
[[ ! -e /usr/local/bin/sing-box && ! -L /usr/local/bin/sing-box ]] || {
  echo 'sing-box destination appeared during installation; refusing placement.' >&2
  exit 1
}

mv "$TMP/xray.install" /usr/local/bin/xray
XRAY_PLACED=1
mv "$TMP/sing-box.install" /usr/local/bin/sing-box
SINGBOX_PLACED=1

platform_selinux_binary_labels /usr/local/bin/xray /usr/local/bin/sing-box || exit 1

printf '\n========== INSTALLED BINARY VERSIONS ==========\n'
/usr/local/bin/xray version
/usr/local/bin/sing-box version
printf '\nBinaries installed. No services or network listeners were created or started.\n'
