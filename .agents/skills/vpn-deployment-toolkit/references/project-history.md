# Project history and source checkpoint

Use this record to understand design decisions, not as current host inventory. Always identify actual authorized hosts, versions, architecture, credentials location and billing policy before acting. This public repository skill intentionally omits production aliases, IPs, domains, private recovery paths, account identifiers and secret values.

## Original manual deployment

The project began with Debian 13 AMD64 and manually configured Xray, sing-box and Nginx. The supported protocol set grew from VLESS REALITY/Vision, VLESS XHTTP/TLS, AnyTLS, Hysteria2/TLS, TUIC/TLS and Shadowsocks to Trojan/TLS and VMess WebSocket/TLS. Original DNS-only Cloudflare and Let's Encrypt ECC apex/wildcard certs with acme.sh renewal served three token-protected HTTPS profiles. REALITY compatibility improved with minClientVer 1.8.2 and chrome fingerprint. Earlier dual-domain manual profiles had 16 Mihomo nodes, 16 Shadowrocket URIs and 8 v2rayNG URIs; they also used Hysteria2 salamander obfs. Current combined Toolkit single-address renderer emits 8/8/5 and does not inherit all manual options. Verify actual installed layout before changes.

## Evolution

- pre3–pre5: strict portable validation, per-host credentials, REALITY key generation, pinned binary installer/verification, Xray and sing-box renderer; automated Debian 12 AMD64 deployment. Avoid long-lived deploy keys and unaudited remote root scripts.
- pre6: automatic Cloudflare DNS-01 wildcard issuance, renewal/promotion and rollback, domain and IPv4 choices, explicit REALITY SNI/target and strict client TLS.
- pre7–pre8.2: interactive/protected unattended installer; vpn-sub URLs, individual links, terminal/PNG QR, private exports; portable bounded REALITY TLS probe (TLS1.3, chain, hostname, HTTP/2 ALPN) without GNU timeout dependency.
- pre9–pre9.3: verified bootstrap payload; vpnctl status, health, logs, config, renewal and subscription management; supported conflict-free BBR and backups/restore.
- pre10 Phase CD1–CD3.3.8: additive management upgrades, original deployment retained; provider/region/opaque-instance DNS namespaces, opt-in wildcard records and transactional journal recovery, Oracle Linux 9 ARM64 package/SELinux support. No automatic DNS migration.
- CD4.5: optional accounting, subscription usage header, quota and service gate; native live existing Debian/Oracle below-quota acceptance, disposable lifecycle tests.
- CD4.7: additive traffic display for exact reviewed managed Debian 12 and legacy Debian 13 layouts, private isolated dependencies, configurable calendar and manual reset archive; publisher, no hard quota enforcement.
- CD4.8A/B: unified fleet controller for recognized CD4.5/CD4.7; quota-aware reset distinct from explicit release, unblocked reset native acceptance.
- CD4.9A/B/C/D: combined fresh candidate for Debian 12/13 AMD64 and Oracle Linux 9 ARM64, domain or IPv4/private-CA, explicit billing, core + counter-only meter + verified usage publisher. Six native fresh gates remain pending at this checkpoint.
- SSH-PQ1/1.1: optional post-quantum fleet check and compatible CLI helper, SSH-only remedy for Oracle crypto policy excluding hybrid KEX, no weakening of key-only authentication or global policy. Source integration did not reinstall deployed hosts.

## Source checkpoint (2026-12-22)

Public repository: https://github.com/leonardjohn/vpn-install-script
- Accepted merged implementation commit (before this documentation-only skill addition): 2e638f42b78de976f17df29fc33db9e4b79c38e5.
- Exact accepted implementation tree: aa1770fc43b51991f1f4ad9887a69419ed11b9b8.
- PR #3 integrated SSH-PQ1.1: https://github.com/leonardjohn/vpn-install-script/pull/3.
- Historical integrated pre-skill test evidence: 506 CD4.9 + 53 SSH + 6 integration = 565/565 selected fixture/development cases, no skips, including temporary loopback TLS/SSH. Earlier native CD3.3.8 fixture test counts Oracle 200/Debian 203 and existing CD4.5/CD4.7/CD4.8B results are separate evidence scopes, not additive counts for the present tree.

The existing managed Oracle Linux 9 ARM64 and Debian 12 AMD64 installations accepted compatible optional SSH CLI without touching effective SSH settings, VPN services or original deployment versions; a standalone Debian 13 AMD64 host was verified with no CLI install. Three independent live public-key hybrid KEX connections passed (ML-KEM or SNTRUP761), no PQ warning. This is historical operator-reported evidence, not current health or fresh-deployment proof. Do not infer installed backend, privilege mode, quota, or alias from platform or provider.

Deferred at this checkpoint: six native CD4.9 fresh platform/mode installations, full QR-dependent suite, native SSH policy mutation/restore on disposable noncompliant target, CD4.5 blocked-release and independent live HTTPS verification, natural rollover/reboot and actual recovery restore, new issuance/renewal and private-CA real-client acceptance on fresh paths. Consult README.md, PLATFORM-SUPPORT.md, docs/CD4.9-FINAL-REVIEW.md, docs/CD4.8AB-FINAL-ACCEPTANCE.md, docs/CD4.9-SSH-PQ.md and the current test reports; update when actual evidence changes. Never claim that the addition of this skill or a Git merge itself completes native deployment acceptance or changes any existing VPS.
