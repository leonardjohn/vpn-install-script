# Changelog

# v0.1.0-pre10 Phase CD3 multi-platform fresh-install candidate (2026-12-16)

- Add exact platform detection for Debian 12 amd64 and Oracle Linux 9 ARM64.
- Add APT/DNF package adapters, platform-specific Nginx account/default-site handling and Oracle CA bundle selection.
- Select pinned Xray and sing-box Linux assets by architecture; require official release API SHA-256 and verify ELF architecture.
- Add narrow SELinux file-context setup and rollback for Oracle Linux; never disable SELinux.
- Preserve host/provider firewall rules and report required port exposure instead of opening ports automatically.
- Add Oracle-native fixture runner and platform/SELinux/CA-bundle regression coverage.
- Extend transactional management upgrade compatibility to the exact previous CD2.2 component/hash baseline.
- Candidate only: native Oracle fresh-install, SELinux enforcing runtime, DNF dependency resolution, QR-dependent full regression and live service/client tests remain pending.

# v0.1.0-pre10 Phase C/D2.2 security corrective release candidate

- Refuse all Cloudflare API redirects using a dedicated no-redirect opener; bearer authorization is not replayed to redirect targets.
- Handle HTTP error bodies defensively so an unreadable or absent `HTTPError` response stream cannot mask the original HTTP status.
- Open Cloudflare token files with `O_NOFOLLOW` and validate the opened descriptor for root ownership, regular-file type, restrictive permissions, a single hard link, and the configured read-size limit.
- Fix the Cloudflare API destination so environment variables and constructor arguments cannot redirect authenticated requests to an alternate endpoint.
- Harden the DNS operation lock with no-follow opening, descriptor validation, root ownership, regular-file type, restrictive permissions, single-link validation and exclusive locking.
- Pin the exact corrected `scripts/vpn_dns.py` payload SHA-256: `2d0cf11e4f75135ecd8ef32c688d138d1a5f7fd763ec9d785ca885f9568fd071`.
- Retain exact, matched CD2 and CD2.1 component metadata/hash compatibility pairs; preserve the original deployment version during management-only upgrades.
- Add regression coverage for redirect refusal, no bearer-token replay, token-file and lock protections, transaction recovery, and compatibility checks.
- Verification is limited to the evidence recorded in `TEST-REPORT.md` and `CD2.2-VERIFICATION-REPORT.md`. Live Cloudflare mutation, public DNS propagation, ACME issuance/renewal, native Oracle CD2.2 migration and external VPN traffic are not certified by these tests.

# v0.1.0-pre10 Phase C/D2.1 corrective maintenance

- Fix `vpn-dns` wrapper path resolution when invoked through `/usr/local/bin/vpn-dns` symlink.
- Pin the corrected wrapper payload hash and add upgrade compatibility for exact previous Phase C/D2 metadata states (original wrapper and verified production hotfix).
- Add regression tests for symlink invocation and both supported Phase C/D2 to Phase C/D2.1 transitions.
- Record the user-verified RackNerd production migration and keep DNS registration explicitly inactive.
- Carry the current Multi-VPS DNS architecture document and onboarding graphic in the source and repository overlays.

# v0.1.0-pre10 Phase C/D corrective integration

- Add a transactional, idempotent in-place pre9.3 management migration for Debian 12 amd64 and Oracle Linux 9 aarch64.
- Add root-only retained backups, atomic helper replacement, conflict detection, partial-write rollback and interrupted-transaction recovery.
- Install the DNS CLI and per-instance certificate helper without regenerating VPN credentials/configurations or restarting services.
- Record management component version separately from the original deployment version and expose both through `vpnctl version`.
- Add installer integration and upgrade regression fixtures; exclude Python bytecode caches from release archives.
- Preserve opt-in DNS registration and existing certificate verification requirements.

# v0.1.0-pre9.3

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

## pre10 — Multi-VPS DNS core (Phase A/B initial implementation)

- Added `vpn-dns` for opt-in Cloudflare wildcard A-record registration, status, verify, IP update and ownership-safe unregister.
- Added unique opaque per-instance namespaces, canonical provider/region labels and one wildcard record for all one-label protocol hostnames.
- Added OCI IMDSv2 region discovery preferring `canonicalRegionName`; other providers remain explicit/manual.
- Added root-only token/manifest checks, DNS-only policy, lock, dry-run, confirmation gates, exact record ownership checks and rollback on DNS propagation failure.
- Added independent recursive DNS checks using Cloudflare DNS and Google Public DNS.
- Added mocked DNS lifecycle and OCI metadata regression tests; no live zone or VPS is used by tests.
- Certificate issuance/renewal and subscription profile integration remain follow-on work.


## v0.1.0-pre10 DNS Phase C/D

- Added an explicit `vpn-dns configure` operation to apply the registered instance namespace to deployment config with an atomic write and non-overwriting backup.
- Moved the DNS registration manifest to `/etc/vpn-dns/registration.json`, outside installer rollback-managed state.
- Integrated per-instance wildcard ACME DNS-01 issuance and SAN/hostname verification when a valid registration manifest exists.
- Preserved the existing apex-plus-zone-wildcard certificate behavior for deployments without DNS registration.
- Added end-to-end fixture coverage proving all eight protocol profiles use the registered instance hostname and the subscription hostname uses the `sub` label.
- No live Cloudflare zone, VPS, ACME production issuance, or production client was used for these tests.


## v0.1.0-pre10 Phase C/D2 — RackNerd pre9 compatibility

- Added exact legacy management-helper fixture (`vpnctl-info.py`, SHA-256 `13ee09141c7d86ee8b38995454ce1b5f6ca2b94646759aeab80b4300d32dc2a4`) from the user's preserved BBR updater backup.
- Added a matched-baseline policy: pre9 + exact legacy helper, or pre9.3 + exact pre9.3 helper.
- Preserved the original deployment version in `state.json`; component metadata records the actual baseline.
- Added regression tests for the legacy RackNerd baseline and mismatched helper/version rejection.
- Changed release ID to `0.1.0-pre10-phase-cd2.1` to keep backups and transaction journals separate from the earlier candidate.

## Proposed CD2.2 security corrections (pre-release)

- Pin the Cloudflare API destination to the official endpoint; remove environment-controlled bearer-token routing.
- Harden the DNS operation lock with O_NOFOLLOW, descriptor-based validation and exclusive flock.
- Normalize `scripts/vpnctl` to executable mode 0755 and add a regression test to the standard runner.
- Add focused security tests and document the hardening without changing the Multi-VPS DNS topology.


## 0.1.0-pre10-phase-cd2.2 — security corrective release

- Refuse all HTTP redirects for Cloudflare API requests using a dedicated urllib opener; bearer credentials are never replayed to redirect destinations.
- Read Cloudflare token files through an `O_NOFOLLOW` descriptor and validate root ownership, regular-file type, restrictive permissions, single-link status and a 64 KiB read limit using `fstat`.
- Pin the exact corrected `vpn_dns.py` payload hash in the transactional upgrader.
- Preserve exact, release-specific compatibility sets for previous CD2 and CD2.1 management metadata, including the actual CD2.1 fresh-installer payload hash.
- Update fresh-install component metadata to management release `0.1.0-pre10-phase-cd2.2`.
- Add regression coverage for redirect refusal, descriptor-based token-file validation, and direct CD2.1 upgrade compatibility.
- Keep live Cloudflare, DNS propagation, ACME issuance/renewal, native Oracle ARM64 execution and production migration explicitly unverified.

- Validate safe source file modes separately from installed helper modes; normalize protected installed payloads to 0600/0700 while preserving repository/package executable bits.

### CD3 corrective update — integrated Oracle DNS onboarding

- Interactive Oracle domain-mode fresh installs now offer optional per-instance wildcard DNS registration before certificate issuance.
- Registration uses OCI region discovery, the configured Cloudflare zone and protected token file, then requires the DNS manager's explicit `CREATE` confirmation.
- The installer applies hostnames from the verified registration manifest (`reality`, `web`, and `sub`) before continuing.
- Non-interactive `--config` installs, IPv4 deployments and the established RackNerd preset do not invoke the onboarding flow.
- DNS registration remains a separately managed resource and is not automatically deleted by installer rollback.
