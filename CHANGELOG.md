# CD4.9-SEC1 — Repository security and privacy hardening (2026-12-22)

- Sanitize operator-specific endpoints, aliases, hostnames and private-path references in public source, examples and historical evidence; retain acceptance facts.
- Retire the former host-detected legacy fresh-install preset. Explicit private configuration and combined fresh frontend remain supported; domain prompts require explicit hostnames.
- Add sensitive-file ignores, read-only Gitleaks history/staged checks, opt-in local hook and pinned read-only GitHub Actions workflow.
- Document owner-side secret scanning/push protection, safe finding review and repository security checks in the VPN deployment skill. No production changes or history rewrite.

# CD4.9 — Repository-scoped VPN deployment skill (2026-12-22)

- Add the portable, instruction-only end-to-end VPN deployment skill under .agents/skills/vpn-deployment-toolkit, with six reusable reference guides.
- Add Codex/ChatGPT usage documentation and README/command-reference links; use generic examples instead of production identifiers.
- Documentation and skill metadata only. The accepted CD4.9 + SSH-PQ1.1 runtime source, versions, installation/upgrade behavior, tests, and native acceptance gates are unchanged.

# CD4.9 + SSH-PQ1.1 integration candidate — 2026-12-22

- Integrate live-accepted optional SSH fleet checker, exact dual-baseline CLI installer, SSH server helper and legacy wrapper with the exact published CD4.9 source tree.
- Fresh install stages the optional helper; core health adds advisory SSH reporting. No automatic SSH policy mutation, no changes to existing VPN/traffic/DNS/certificate/BBR behavior or core management version.
- Preserve all CD4.9 fresh platform/address-mode candidates and verify the accepted payload hashes. Existing compliant hosts need no new deployment.
- Add integrated regression runner and documentation. Native CD4.9 fresh and mutation acceptance remain pending.

# CD4.9 consolidated release candidate — 2026-12-21

- Consolidate CD4.9A/B/C/D source and update README, platform support and the dedicated command reference to use the combined frontend on eligible new VPSs.
- Add a consolidated development review and future native acceptance checklist covering all six platform/address-mode candidates. Rerun the 506 selected regression tests successfully.
- Documentation-only consolidation relative to CD4.9D; historical runtime/management identities are preserved. No production deployment, native fresh-install acceptance, or GitHub push performed.

# CD4.9D IPv4 combined fresh-deployment candidate — 2026-12-21

- Add explicit domain/IPv4 mode to the one-click frontend for Debian 12/13 AMD64 and Oracle Linux 9 ARM64; IPv4 requires a public IP, private CA, external verified REALITY DNS target and no Cloudflare inputs.
- Add fresh-only planner, preparation, counter and publisher adapters with exact source hashes, unused fallback exclusion and pinned private CA/IP loopback HTTPS identity. Preserve all historical installed runtime source bytes.
- Add IPv4 example, command reference and isolated TLS/regression tests. Do not disable verification, change global CA trust, or arm enforcement. Native fresh installs and client trust acceptance remain deferred; no remote mutations.

# CD4.9C Oracle Linux 9 ARM64 combined fresh-deployment candidate — 2026-12-21

- Extend the provider-neutral fresh frontend with Oracle platform detection and the SELinux-compatible local fallback 9000; retain Debian 9443 and strict explicit billing.
- Add a read-only native RPM/nft identity and firewall gate, fresh-only canonical planner, isolated counter activation with RPM/ruleset invariants and rollback. Refuse active or enabled host firewall managers without changing them.
- Derive an Oracle-specific publisher variant with Python 3.9 annotations, native CA bundle and narrowly scoped SELinux-labelled Nginx include; preserve original installed runtime and publisher source hashes. Unified controller verifies the exact alternate pair only on the matching fresh Oracle adapter.
- Native end-to-end acceptance on all three platforms and active-firewall coexistence remain deferred. No existing VPS or GitHub mutation. Update the command reference and add isolated regression fixtures.

# CD4.9B Debian 13 fresh-deployment candidate — 2026-12-21

- Extend the opt-in combined installer to Debian 13 amd64 using a digest-verified, atomically staged CA-bundle helper variant and a distinct managed-component identity.
- Add explicit fresh-only audit, plan and traffic-preparation scope with the same strict package, firewall, service and listener validation. Historical certificate source, installed traffic runtime/publisher hashes, existing command controller and upgrade payload remain unchanged.
- Add Debian 13 integration fixtures and an updated native acceptance runbook. Native fresh-install validation is deferred for Debian 12 and 13; Oracle combined and IPv4-only remain pending. No remote mutations.

# CD4.9A provider-neutral fresh deployment candidate — 2026-12-21

- Add opt-in `install-vpn.sh` with automatic platform detection, provider-neutral interactive prompts, strict private unattended config and explicit billing policy.
- Retain the existing CD4.8A/B native core, meter and publisher transactions and their separate recovery boundaries. Verify installed management commands, billing policy, VPN health, timers and live subscription loopback TLS after successful native phases.
- Add a neutral configuration example, fixture tests and native acceptance runbook. Debian 12 amd64 domain/fallback only; native combined and additional platform acceptance remain pending.

# CD4.8A/B existing-fleet acceptance — 2026-12-21

- Consolidate CD4.8A unified control and CD4.8B quota-aware reset into one source update.
- Record operator-reported unblocked reset, secure archive verification, preserved quota policy and billing calendar, and header publication on two existing CD4.5 hosts; final status successful on all four existing hosts.
- Link [final acceptance](docs/CD4.8AB-FINAL-ACCEPTANCE.md) from the README and command reference. Independent CD4.5 HTTPS/client verification, live blocked release, and combined fresh installation remain pending.
- Acceptance documentation only; executable and test bytes are unchanged from the tested CD4.8B candidate.

# CD4.8B quota-aware manual reset candidate — 2026-12-21

- Retain the accepted existing native CD4.5/CD4.7 meter, quota, publisher and service bytes; extend the unified controller only.
- Add CD4.5 reset-check, archived same-period manual reset for recognized armed/unblocked and coherently blocked quota state, and separate single-target confirmed release using the native reconciler.
- Preserve exact quota policy, gate and journal bytes during reset, shared accounting lock, quota/expiry, scheduled UTC billing boundaries and original next-month automatic resume. Explicit release only under quota with confirmed coherent block; do not silently resume services on reset.
- Refuse stale, unsupported, orphan, resuming, exhausted-but-unblocked and unverified loaded systemd gate states. Native counters are checked again at actual reset.
- Record operator-reported four-host live CD4.8A status acceptance and scheduled publisher checks. Add regression tests and update commands; fresh installation and live blocked-release acceptance remain pending.

# CD4.8A unified-control / fresh-install candidate — 2026-12-20

- New strict runtime-identity-aware fleet status, publisher status, publish and confirmed single-target reset, with no existing host helper installation.
- Fresh installs stage the unified `vpnctl traffic` controller; the historical management-upgrade transaction and installed core component versions remain unchanged.
- New opt-in combined fresh Debian 12 AMD64 standard domain/fallback install wrapper. Original core, counter and publisher transactions retain distinct failure/rollback boundaries. Native combined acceptance pending.
- Add archived CD4.5 monthly VPN-port reset only with no armed/pending quota state; never modify quota gates. CD4.7 reset delegates unchanged.
- Preserve existing installed meter/publisher module hashes, core credential/certificate/binary/subscription behavior and historical platform gates. Full Debian 13, Oracle combined fresh installation and existing quota migration remain deferred.
- Update the command reference and add selected offline fixture runner. No production or GitHub mutation performed during candidate creation.

# 0.1.0-pre10-phase-cd3.3.8 — 2026-12-18

- Oracle ARM64: verify both engine executables are regular, non-symlink, single-link, root-owned 0755 files before using or relabeling them. On enabled SELinux, require the policy default executable type bin_t for both paths and verify the current context. Use targeted restorecon only if needed, read back the type, and fail closed on unexpected policy or correction failure. No custom policy, chmod, chcon, setenforce, or binary byte changes.
- Apply that correction to the fresh installer (including already-present pinned versions) and standalone pinned-binary placement before service use. Dependency list explicitly includes libselinux-utils. A successful correction of pre-existing engine labels is retained if a later installation stage rolls back; it restores the policy default. Newly placed binaries still use the standalone installer's owned-file rollback on placement failure.
- Replace instantaneous engine active-state acceptance with four snapshots over 15 seconds of the three running daemons. Require valid MainPID and activation identity, successful execution, unchanged identity and restart counts, zero automatic engine startup restarts, and all configured transport/port listeners with the expected owning process. For local fallback, also require the configured loopback listener. Verify the renewal timer becomes active. Fail into the existing installer rollback on a failed gate.
- Retain the four deployed management component bytes and all pins. Advance management release identity to CD3.3.8. Accept the exact CD3.3.7 predecessor component ledger while preserving the original recorded deployment version.
- Add 13 selected regression cases covering label restoration, metadata/default-policy rejection, failure propagation, service stability, listener checks, installer ordering and predecessor identity.
- Record CD3.3.7 live Oracle acceptance and the manually repaired startup incident separately from the new candidate.

# 0.1.0-pre10-phase-cd3.3.7 — 2026-12-17

- Handle the Oracle TCP unreserved_port_t 1024–32767 overlap without hiding exact or service-specific conflicts. Preserve existing HTTP labels. Fail closed on malformed output and policy command failures. Check successful additions by rereading policy.
- Validate the selected local fallback label before ACME. Oracle interactive domain installs propose 127.0.0.1:9000 and keep FALLBACK_PORT synchronized. Explicit config files retain their values. Debian retains its 9443 default.
- Add an explicit Oracle-only retry for a previously staged, active and disabled Nginx package with verified baseline, RPM config digest, empty include directories and no unit drop-ins. Default behavior still refuses active Nginx.
- Capture state and arm rollback before the retry stop. Check TCP 80 after stopping. On an early stop/check failure, restore Nginx without cleaning up unrelated files or services.
- Fix SELinux test shim newlines and failure propagation. Add 16 selected regression cases and a read-only port snapshot checker.
- Preserve the four CD3.3.6 management helpers byte-for-byte. Advance the component version, pin the exact CD3.3.6 predecessor payload and preserve the recorded deployment version.

# 0.1.0-pre10-phase-cd3.3.6 — 2026-12-17

- Correct the DNS permission regression fixture to explicitly chmod its
  temporary directory to 0755 before testing rejection; assert the
  insecure-mode precondition. Retain the native runner's umask 077.
- Preserve the exact CD3.3.5 deployed helper bytes and all production DNS,
  certificate, networking, platform, firewall and service safeguards.
- Advance installer/upgrader release metadata to CD3.3.6; retain original
  deployment version, and allow only the exact CD3.3.5 predecessor hashes.
- Add successful predecessor transition and wrong-release-payload rejection
  regression cases.
- Preserve evidence of the 169-test Oracle native pass on corrected CD3.3.5.
  The CD3.3.6 package requires its own final native regression; no live
  production deployment or Git changes were made.

# 0.1.0-pre10-phase-cd3.3.5 — 2026-12-17

- Separate explicit DNS journal recovery from dry-run and ordinary commands.
- Reject pending transactions before any ordinary local mutation.
- Validate full DNS record identity and expected content; recheck after
  confirmation; persist known create ID; detect known-ID rename/conflict.
- Validate complete recovery intent, original/committed manifest, rollback
  fields, and API responses. Retain journals for ambiguous states.
- Reject unsafe existing state directories without modifying permissions;
  add parent-directory fsync and duplicate-key JSON rejection.
- Correct management release ID and exact predecessor compatibility;
  installed CD3/current hashes must match metadata; block older pending upgrades.
- Preserve deployment version, pinned binaries, platform adapter, SELinux,
  Nginx rollback, certificates, credentials, profiles and firewall.
- Refresh architecture diagram and docs. Exclude incomplete .git, generated
  bytecode, and stale source manifests; normalize entrypoint executable modes.
- 169 selected Python tests and three shell suites passed. Full QR gate and
  native/live acceptance remain pending.
# 0.1.0-pre10-phase-cd3.3.4 (2026-12-17)

- Add durable DNS transaction journal and recovery for interrupted register/update/unregister and rollback operations.
- Harden DNS manifest, journal and state-directory validation against symlinks, hard links and unsafe file types.
- Update multi-VPS DNS architecture documentation and diagram.
- Preserve deployment baseline 0.1.0-pre9.3 and prior platform/security safeguards.

# 0.1.0-pre10-phase-cd3.3.3 (2026-12-17)

- Capture the original Nginx unit load, enabled and active state before package operations.
- Install the rollback handler before package changes and restore the exact original Nginx active/enabled combination after failed installation.
- Handle a previously absent Nginx unit and reject unsupported unit states before mutation.
- Add regression coverage for all four active/inactive × enabled/disabled combinations and absent-unit rollback.
- Preserve CD3.3.2 component identity correction, deployment version 0.1.0-pre9.3, Oracle ARM64, DNS, SELinux, firewall and pinned binary safeguards.

# 0.1.0-pre10-phase-cd3.3.2 (2026-12-17)

- Corrected fresh-install and management-upgrader component version identity.
- Preserved deployment version 0.1.0-pre9.3.
- Added regression coverage.

# Changelog

# 0.1.0-pre10-phase-cd3.2 (2026-12-16)

- Fix configuration validation for Oracle instance hostnames nested multiple labels below the Cloudflare zone (for example, `reality.or-INSTANCE.us-phoenix-1.oracle.vpn-example.test`).
- Use a DNS-label boundary check: accept the configured zone apex or a true subdomain; reject lookalike suffixes such as `example.com.evil`.
- Apply the same nested-zone rule to SERVER_ADDRESS, TLS_CERT_HOST, SUBSCRIPTION_HOST and local-target REALITY_SNI validation.
- Keep the configured `BASE_DOMAIN` as the Cloudflare zone; retain the per-instance namespace wildcard certificate flow.
- Add a regression test that registers/configures a nested Oracle namespace, validates the resulting server configuration, and rejects a deceptive unrelated suffix.
- Source commit: `7c37a8796cd3e365222d2fa2f51a6456dd2e9426`.
- Development candidate only. Native Oracle fresh installation and live certificate/client verification remain pending.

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

## CD3.2 packaging correction

- Corrected release ZIP generation to preserve Unix executable permissions (0755 for executable files, 0644 for ordinary files).
- Verified the extracted `scripts/vpn-dns` wrapper executes through a symbolic link.
- Re-ran installer integration regression: 13/13 passed.


## CD3.3.1 — Oracle installer corrective update

- Validate retained Xray and sing-box binaries using approved absolute paths, paired presence, executable regular-file checks, and ELF64 architecture validation; do not rely on sudo secure_path containing `/usr/local/bin`.
- Configure the subscription listener SELinux TCP port as `http_port_t` when required, preserve matching pre-existing mappings, and fail closed on conflicts.
- Propagate SELinux port and file-context setup failures so installation cannot continue after a failed security policy operation.
- Native Oracle Linux 9.8 ARM64 fresh-install verification remains pending.

## CD4.5 operational tooling development candidate

- Generalized host and renewal audit, private snapshots, transaction preflight,
  recovery/encrypted transfer, release verification and isolated client
  acceptance into optional tools.
- Added configurable monthly client-facing VPN-port counters, private ledger,
  subscription-userinfo publication and optional quota enforcement. Stop only
  the VPN engines at the allowance; journal eligible auto-resume next UTC month.
  Accounting is transport-level, not authenticated-user or billing usage.
- Added fixture regression tests and documentation. Prior CD3.3.8 runtime
  management payloads, engine pins and installer/upgrade behavior unchanged.
- Original development acceptance was pending; see the consolidated follow-up below.

## CD4.5 consolidated acceptance — 2026-12-19

- Added all phased validation harnesses, Mac runners, fixture tests and acceptance documentation through CD4.5.8C1; the regular and Oracle selected fixture drivers invoke the harness suite.
- Operator-reported isolated nftables accounting, disposable systemd quota lifecycle, live display timers, quota arming, natural below-allowance reconciliation and external eight-node acceptance passed on Oracle Linux 9 ARM64 and Debian 12 amd64.
- No change to the immutable CD4.5 traffic runtime or CD3.3.8 installer/upgrade payload. Existing production quota policies are separate from Git integration. Actual live exhaustion, monthly rollover, reboot recovery, restore and new certificate issuance remain unproved.
- See docs/CD4.5-FINAL-ACCEPTANCE.md.

## CD4.7 consolidated acceptance — 2026-12-20

- Added fleet audit, offline planner, native preparation and explicit per-host
  monthly accounting policy, including fixed UTC+8.
- Added additive counter-only installation for the reviewed managed pre6
  Debian 12 and legacy Debian 13 amd64 deployments, private nft userspace
  dependency extraction, scheduled one-minute sampling, manual reset/archive
  and status commands.
- Added separate verified HTTPS subscription-header publication with existing
  header inheritance preservation, scoped edits, backups/rollback, five-minute
  scheduling, and explicit immediate publication after reset.
- Operator-reported installation, meaningful live upload/download, reset and
  archive/rebase, subscription response integrity, scheduled publication and
  client bandwidth display confirmed on both reviewed VPSs. No quota
  enforcement or historical provider usage import.
- Kept the accepted CD4.7 runtime and original CD4.5 / CD3.3.8 installer and
  management payloads byte-identical; added a generic policy example and
  public acceptance documentation. See docs/CD4.7-FINAL-ACCEPTANCE.md for
  remaining unverified gates and security/maintenance limitations.
