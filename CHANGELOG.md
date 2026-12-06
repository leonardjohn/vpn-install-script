# v0.1.0-pre7

Base commit: `024ff3bdcad80f39707d9afc45b7ca3ca0f29fd1`.

Optional `TCP_CONGESTION_CONTROL=auto|bbr|cubic` (default auto, no changes). Explicit modes refuse existing dedicated files or detected conflicting sysctl settings; this is a fresh-install feature, not an in-place upgrade. BBR loads tcp_bbr and persists module loading; explicit modes persist sysctl. Original runtime algorithm is saved in `/etc/vpn-deploy/network-backup` and restored on ordinary installer failure. Kernel modules may remain loaded. No queue, MTU, buffer or firewall changes. No reboot. Existing deployments are refused. Live pre7 installation and reboot are pending.

# Changelog

## 0.1.0-pre6

- Replaced the legacy HTTP-01 and incomplete installer wiring with a one-command Debian 12 amd64 installation using the existing credential and configuration generators.
- Added Cloudflare token and zone checks, apex and wildcard DNS-01 issuance, and a digest gate for acme.sh 3.1.7.
- Added IPv4-only operation with a private CA, verified IP SANs, and a separately configured and checked REALITY hostname.
- Added four daily renewal checks, certificate and key validation, atomic activation and rollback on service failure.
- Added HTTPS subscription generation for Mihomo, Shadowrocket and v2rayNG with TLS verification enabled.
- Preserved the pinned Xray and sing-box installer and lock file byte for byte.

## 0.1.0-pre6.2

- Fixed certificate portability with explicit Subject Key Identifier
  and Authority Key Identifier extensions.
- Improved certificate test portability across OpenSSL environments.
- Removed committed Python bytecode cache files.
- Verified certificate, ML-KEM, installer metadata and shell syntax
  tests on Debian 12.

## 0.1.0-pre6.1

- Added Mihomo REALITY `reality-opts.support-x25519mlkem768: true` to generated subscriptions for compatibility with the tested Clash Verge v2.5.10 / Mihomo v1.19.34 client.
- Added regression assertions for the ML-KEM option, REALITY public key and short ID in both domain and IPv4-only profile rendering.
- Preserved pinned Xray and sing-box installer and lock file byte for byte.
