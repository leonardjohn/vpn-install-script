#!/usr/bin/env bash
# Local/on-host encryption only; never transfers a backup automatically.
set -euo pipefail
umask 077
[[ $# == 2 ]] || { echo "Usage: bash tools/backup/encrypt.sh INPUT.tar.gz NEW_OUTPUT.gpg"; exit 2; }
input=$1 output=$2
[[ -f "$input" && ! -L "$input" && ! -e "$output" && ! -L "$output" ]] || { echo 'Unsafe input/output.'; exit 1; }
command -v gpg >/dev/null || { echo 'GnuPG is required; no encryption attempted.'; exit 1; }
# GnuPG prompts through pinentry, not command-line arguments or shell variables.
# Stage in private same-filesystem directory, then link only if destination absent.
parent=$(dirname -- "$output")
temp=$(mktemp -d "$parent/.vpn-encrypt.XXXXXXXX")
trap 'rm -rf -- "$temp"' EXIT
gpg --symmetric --cipher-algo AES256 --compress-algo none --output "$temp/archive.gpg" -- "$input"
chmod 600 "$temp/archive.gpg"
# Verify decrypted bytes through a stream (no plaintext file).
if command -v sha256sum >/dev/null; then hash=(sha256sum); else hash=(shasum -a 256); fi
original=$("${hash[@]}" < "$input")
decoded=$(gpg --quiet --decrypt -- "$temp/archive.gpg" | "${hash[@]}")
[[ "${original%% *}" == "${decoded%% *}" ]] || { echo 'Decryption digest mismatch.'; exit 1; }
ln -- "$temp/archive.gpg" "$output"
echo 'PASS: encrypted archive and decrypted-content checksum verified. Keep passphrase private.'
