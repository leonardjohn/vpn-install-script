# Network, engines, addressing, DNS and certificates

## Current standard service map (CD4.9 source)

| Engine | Protocol | Transport | Port | Key settings |
|---|---|---|---:|---|
| Xray | VLESS REALITY + Vision | TCP | 443 | raw, xtls-rprx-vision, minClientVer=1.8.2; client chrome fingerprint |
| Xray | VLESS XHTTP + TLS | TCP | 8443 | /xhttp; mode auto |
| sing-box | AnyTLS | TCP | 2053 | verified TLS |
| sing-box | Hysteria2 | UDP | 8444 | TLS/h3 |
| sing-box | TUIC | UDP | 8445 | TLS/h3, TUIC bbr controller |
| sing-box | Shadowsocks | TCP and UDP | 8388 | chacha20-ietf-poly1305 |
| Xray | Trojan + TLS | TCP | 8446 | verified TLS |
| Xray | VMess WebSocket + TLS | TCP | 8447 | /vmess, alterId=0 |
| Nginx | token-protected subscription HTTPS | TCP | 8448 | three profiles; unauthorized response 404 |
| Nginx | REALITY fallback (domain only) | TCP, loopback only | 9443 Debian / 9000 Oracle | 127.0.0.1, TLS and compatible SNI |

Check actual source/config and listeners for older/manual installations; never expose fallback publicly. IPv4 mode reserves the fallback without listening. Do not force a legacy port helper false-negative into opening it. SSH is separate (existing trusted port, typically 22). Cloudflare DNS-only, no generic HTTP proxying of eight non-HTTP transports or alternate ports. Verify provider security rules and Linux policy independently.

## Upstream pins and safe install

Historical current lock: Xray-core v26.10.31, sing-box v1.14.4, acme.sh 3.1.7. Nginx is platform package (original manual VMISS Nginx 1.26.3 was not a lock for other platforms). Check actual locks/binaries.env and docs/VERSION-PINS.md. Official tags:
- XTLS/Xray-core, Xray-linux-64.zip or Xray-linux-arm64-v8a.zip
- SagerNet/sing-box, sing-box-1.14.4-linux-amd64.tar.gz or sing-box-1.14.4-linux-arm64.tar.gz
- acme.sh 3.1.7 historical upstream tag digest 1b674f31aab8844e0ed770d4a5907a777d259f58b476c5f9334cc846832081e7 (verify current source embedded trust pins).

scripts/install-pinned-binaries.sh retrieves exact official GitHub release metadata, requires valid SHA-256 per exact asset, refuses missing/mismatch/unsafe URL, checks ELF architecture and version before placing, refuses existing executable. Use trusted release metadata and separate explicit upgrade plan if newer security version required. No unpinned latest URL or curl to root shell.
Generate unique per-instance UUIDs/passwords, REALITY private/public key and short ID via exact pinned binary; Xray output Password (PublicKey) or Password is public value, not Hash32. Keep key/token secrets locally. Render staged files using actual source (generate-credentials.py, generate-reality-keys.py, render-configs.py, render-subscriptions.py); not final installation by themselves. Validate Xray config with pinned native binary, sing-box check -c and nginx -t. Verify actual service user, root-owned private config, shared cert group, restrictive perms, SELinux labels; never chmod 777.

## Domain mode

Client dial SERVER_ADDRESS and REALITY_SNI are separate. Current combined fresh frontend expects apex or single-label wildcard names under controlled zone (not arbitrary nested per-instance names). Use per-instance unique DNS-only A records to correct public IPv4, no guessed region. Set BASE_DOMAIN, SERVER_ADDRESS, TLS_CERT_HOST, SUBSCRIPTION_HOST, REALITY_SNI, REALITY_TARGET=127.0.0.1:9443 (Debian) or :9000 (Oracle); TLS_CERT_MODE=acme. Match SNI to certificate SAN and actual local Nginx TLS target. Ensure local fallback reachable with verified TLS before Xray starts. Never invent arbitrary external SNI for domain/local target.

Cloudflare: scoped least privilege token for only authorized zone (zone lookup/read and DNS write as needed), avoid Global API Key. Validate token and zone, store root-only mode 0600 e.g. /root/.secrets/cloudflare/acme.env with expected CF_Token syntax; no printing/exporting secrets into shell history, chat, debug traces or Git. Confirm DNS records separately from wildcard certificate coverage; wildcard SAN only covers one label and does not cover apex. Standard issuance uses DNS-01 on apex and wildcard; no HTTP-01 inbound required. Use actual script/manifest for ACME names and SANs.

Managed cert state/promotion: /etc/ssl/vpn/shared/fullchain.pem and private.key, atomically selected current version, verify key matches, expiry, CA chain and hostname/IP, permissions and service access. Do not share private certificate keys between VPSs. Pinned acme.sh DNS API updates challenge records; issue/renew only with authorization. Renewal service/timer verifies and deploys staged cert, rollback on failure, serialized by lock. Keep existing credential/cert/token references stable and check post-renew health. Legacy manual VMISS had cron four times daily; managed timer is vpn-cert-renew.timer, inspect actual schedule rather than install a duplicate.

## IPv4-only mode

SERVER_ADDRESS=assigned public IPv4, no zone/token; TLS_CERT_MODE=private_ca for current CD4.9D. REALITY_TARGET=approved external DNS hostname:443; REALITY_SNI=compatible DNS name. Require verified TLS1.3, valid chain, SNI hostname verification, HTTP/2 ALPN, portable 20s probe (do not depend on GNU timeout on macOS). Fail on timeout, wrong hostname/chain/missing H2. This is distinct from ordinary TLS clients' verification.
Private issuer signs leaf with exact public IPv4 IP SAN and optional separate DNS SAN for TLS protocols. HTTPS subscription identity is IP SAN. Never allow insecure/skip-cert-verify; use app-compatible scoped trust of genuine public CA. Export only public ipv4-ca.pem, verify SHA256 via trusted install report, keep issuer/leaf private keys on VPS. Verify every client's real trust capability; if unsupported, select domain mode instead. Publisher pins exact CA SHA256, IP identity, isolated one-anchor trust. Leaf renewal retains issuer; CA/IP rotation or migration is separately reviewed, not automated. No local fallback listener (reservation unused on 9443/9000). IPv4 mode does not disable host IPv6.
Prior versions described self-signed certs; prefer current private-CA candidate, not old insecure tradeoffs.

## Multi-VPS DNS automation (separate optional lifecycle)

Current managed vpn-dns can register/update/verify/unregister with ownership checks; provider and region auto only where official metadata implemented (OCI IMDSv2 canonical region), explicit overrides elsewhere, stable opaque id rather than raw provider/tenant IDs. Namespace <service>.<instance>.<region>.<provider>.<zone>, one DNS-only wildcard A per instance, separate wildcard cert SAN *.<instance>...; no load balancing or automatic failover. More-specific records may shadow wildcard; verify exact intended endpoint and two resolvers. Existing manual topology remains valid; never migrate just for naming uniformity. Combined CD4.9 fresh frontend's narrower apex/single-label mode does not imply support for every historical nested registration; inspect source before combining.
State root-only /etc/vpn-dns/registration.json, token root:root 0600, no-follow, no redirects, dry-run first, actual ownership/record IDs/name/type/content checks, lock/pending journal. Do not adopt or overwrite non-owned records, treat disagreement as blocker.

Example inspect/preview (placeholder zone):
```bash
sudo vpn-dns status
sudo vpn-dns verify --token-file /root/.secrets/cloudflare/dns.env
sudo vpn-dns register --provider auto --region auto --domain example.net \
  --token-file /root/.secrets/cloudflare/dns.env --dry-run
sudo vpn-dns configure --config /root/server.env --dry-run
```
Only separately approved mutation: register/update/configure after preview, verify DNS/SAN, recover interrupted transaction explicitly; unregister --confirm only exact owned record after impact review. Configure edits a copy with non-overwriting backup, not live engine reload. Recovery can mutate authorized DNS; dry runs must never recover/change local files.
Source reference paths: docs/MULTI-VPS-DNS-ARCHITECTURE.md, docs/CD3.3.8-VERIFICATION.md, docs/CD4.9C-ORACLE9.md, docs/CD4.9D-IPV4.md, scripts/certificates.py, scripts/check-reality-target.sh. Verify current authoritative upstream docs before new security/version claims (https://developers.cloudflare.com/dns/, https://letsencrypt.org/docs/challenge-types/, https://github.com/acmesh-official/acme.sh, https://xtls.github.io/, https://sing-box.sagernet.org/).
