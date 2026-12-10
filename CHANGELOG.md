# v0.1.0-pre9.3

### Final corrective revision

- Added an in-place management upgrade with version and fingerprint checks, private backups, atomic file replacement, rollback and interruption recovery.
- Separated management and original deployment version reporting in vpnctl.
- Recorded the original pre9.3 candidate macOS runs separately from the corrected-source and package regressions.


- Default fresh installs to persistent TCP BBR when supported and conflict-free. Retain explicit preserve, BBR and CUBIC policies.
- Add enable, disable, status and restore commands to vpnctl and a standalone updater for existing deployments. Add kernel compatibility checks, protected state, conflict checks and transactional rollback.
- Report the live TCP policy in vpnctl status and health and report the installed release version.
- Add BBR and CLI regression coverage and a local archive workflow to the pinned bootstrap.

# v0.1.0-pre8.2

- Expanded subscription regression coverage to all six interactive menu choices, all three subscription URLs in both address modes, protocol QR decoding, complete exports, private permissions and collision protection.
- Added a Git whitespace check for working trees and explicit skip diagnostics for Git-free or extracted source.
- Clarified the IPv4 certificate changes introduced in pre8. IPv4 leaf certificates retain the IP SAN and may include a TLS_CERT_HOST DNS SAN. Certificate verification checks both identities when the hostname is configured.
- Retained the existing certificate automation and the verified 20-second REALITY probe.

# v0.1.0-pre8.1

- Replaced the REALITY probe's GNU timeout dependency with Python subprocess deadline handling. A stalled handshake now reports a 20-second timeout. TLS 1.3, chain and SNI hostname verification, and HTTP/2 ALPN remain mandatory.
- Added a regression runner that checks and executes each source file with its own interpreter.
- Added coverage for a trusted certificate, wrong hostname, untrusted chain, incompatible or missing ALPN, and a stalled target with no timeout utility on PATH.
- Final verification requires both QR tools, adds bounded interactive fixture diagnostics and explicitly rejects TLS 1.2-only targets in regression coverage.

# v0.1.0-pre8

- Added guided domain and public IPv4 installation with explicit REALITY SNI, target and certificate identity prompts. Retained unattended configuration-file installation.
- Added `vpn-sub` with HTTPS subscription URLs, per-protocol links, terminal and PNG QR codes, and private client exports using existing deployment credentials.
- Added optional DNS identity for VPN TLS on the IPv4 private CA leaf. HTTPS subscriptions in IPv4 mode continue to use the required IP SAN.
- Added regression tests for both install configurations, TLS 1.3 and HTTP/2 target checks, QR decoding and export permissions.
- Retained all eight protocols, pinned binaries, certificate automation, Mihomo REALITY ML-KEM and the persistent congestion-control options.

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


## 0.1.0-pre9

- Added `bootstrap.sh` as a local, one-command entry point for interactive or config-driven installation, plus a read-only preflight option.
- Added the permanent `vpnctl` operational CLI: service status, health checks, logs, controlled service restart, configuration validation, certificate renewal, and subscription management.
- Added `vpnctl credentials` for explicit display of client-facing protocol credentials and the REALITY public key/short ID. REALITY private key, subscription access token and Cloudflare API token are never displayed by this command.
- Added `vpnctl config` for an allowlisted configuration summary with token paths and secret values redacted, and `vpnctl ports` to compare configured ports with live TCP/UDP listeners.
- Added regression coverage for credential/configuration redaction, root-owned files, exact 0600 file permissions, a root-owned 0700 secrets directory, symlink refusal, expected RackNerd listeners and missing-listener detection.
- Installer now collision-checks, privately installs, symlinks, and rollback-cleans `vpnctl`; its inspection helper is installed root-only under the deployment state directory.
- Preserved the pre8.2 certificate automation, REALITY probe requirements, subscription management and pinned Xray/sing-box installer.
- Explicitly documents that bootstrap is for fresh hosts and refuses in-place replacement of existing managed deployments.


## v0.1.0-pre9.1

- Replaced the local-only bootstrap flow with a secure remote bootstrap for one-command fresh installation on Debian 12 amd64.
- The bootstrap downloads the pre9 installation payload over HTTPS and verifies its pinned SHA-256 before extraction or execution.
- Added archive validation that rejects traversal paths, duplicate entries, symlinks, special files, encrypted entries, excessive uncompressed size and suspicious compression ratios.
- Added `--verify-only` for download, digest and safe-extraction checks without installing; retained local extracted-source, `--preflight` and `--config` workflows.
- Kept the pre9 VPN installation engine, RackNerd port defaults, pinned binaries, credential generation and `vpnctl` implementation unchanged.
- Added offline regression tests for valid downloads, checksum mismatch, path traversal and symlink rejection.

## v0.1.0-pre9.2

- Pin the acme.sh 3.1.7 source archive SHA-256 in code; remove manual checksum entry.
- Make ACME registration email optional.
- Automatically select the established RackNerd domain, hostnames, token-file path and legacy port profile when the known RackNerd host is detected and the Cloudflare token file passes ownership, mode and format checks.
- Permit the verified remote bootstrap to run the installer non-interactively on the recognized RackNerd preset.
- Preserve interactive configuration as a fallback for other servers.
