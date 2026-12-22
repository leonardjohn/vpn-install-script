# Fresh VPS installation workflow

## Choose and verify the target

- Confirm whether user wants provisioning instructions or actual authorized installation. Choose an unused disposable VPS with a snapshot or working recovery console, SSH public-key login and sudo/root access, systemd, trusted package repositories, Python >=3.9 at /usr/bin/python3, disk/memory capacity for expected load, known public IPv4 and independent recovery. Use provider's official account console for network rules; never infer public IP from guest private interface. Do not purchase/provision or open broad ingress without user permission.
- From Mac: identify existing SSH alias via ssh -G, trusted host key via provider console, normal SSH key login. If new, install the user's existing public key (never upload private key), test new connection before disabling password and keyboard-interactive authentication; retain access and rollback. Do not enforce direct root login if a sudo account is intended. Remove obsolete deploy keys only when authorized and not needed. For a PQ warning, read docs/CD4.9-SSH-PQ.md and the SSH safety section of operations-traffic.md before planning any SSH change.
- Inspect actual hostname, /etc/os-release, uname -m, ip -br addr, routes, systemctl state, ss -lntup, current nft/iptables policy and packages, disk/memory, existing VPN/Nginx/ACME/traffic files, certificate and service ownership. Confirm public IP using trusted provider evidence. Capture baseline privately; existing production -> operations/upgrade, not fresh.
- Current candidate matrix: Debian 12 AMD64 and Debian 13 AMD64, Oracle Linux 9 ARM64 (9.x); domain or IPv4/private CA on each. All SIX native fresh acceptance gates pending at CD4.9. Other versions/architectures are not automatically eligible even on same provider. Don't enable internal flags to bypass.
- Debian combined candidate requires reviewed nf_tables iptables/ip6tables baseline, no nft executable/manager/config, clean APT simulation for isolated dependencies. Debian 13 certificate adaptation selected through combined frontend only.
- Oracle requires verified preinstalled native AArch64 nftables RPM, supported iptables state (both frontends absent or both nf_tables with save tools), recognized firewall managers absent or inactive and disabled/masked, known package and SELinux baseline. It does not install traffic nft dependencies via DNF or private Debian packages. Active/boot-enabled firewalld etc. or unsupported rules refuse; don't disable security to make a VPS eligible. qrencode must be installed or available in enabled trusted repository; never auto-enable EPEL. Review repo policy separately. CA bundle /etc/pki/tls/certs/ca-bundle.crt, nginx user/group nginx. Debian CA /etc/ssl/certs/ca-certificates.crt and www-data.

## Choose port plan and realm

Use [architecture-certificates.md](architecture-certificates.md) for exact protocol ports. Check listeners and cloud security lists/security groups plus guest firewall independently. Allow only necessary protocol transports and HTTPS subscription port, restrict SSH source when feasible, keep loopback fallback private. Do not flush or rewrite provider/guest firewall to pass gates. Core preflight may require unused TCP 80 even for DNS-01; this does not require public exposure. Combined path assumes standard ports; changes to ports require explicit support and verified testing.

Choose domain/ACME or IPv4/private CA. Gather owned zone, verified records and chosen SNI or verify public IPv4 plus authorized DNS external target. No Cloudflare token for IPv4-only. Gather user's actual decimal byte quota, monthly reset day and timezone (not guessed provider default). UTC+8 fixed offset = Etc/GMT-8; confirm provider timezone rather than use Mac timezone.

## Obtain exact verified source

Use the latest **verified** authorized release/commit from the GitHub repo or saved archive. Prefer verified download, not curl | bash. Check external trusted SHA256 (macOS shasum -a 256 -c; Linux sha256sum -c) and inner manifest, safe archive entry paths/types/links, then extract to private root-controlled staging before any root execution. No GitHub deploy key needed. If user wants repeatable installer bundle, preserve the source release and pinned engine locks. Historical bootstrap.sh is pinned to pre9.3 and must not be called a latest installer.

## CD4.9 combined candidate on unused test VPS only

Inspect root-controlled extracted source and current README, PLATFORM-SUPPORT.md, docs/CD4.9-FINAL-REVIEW.md and mode-specific docs/CD4.9C-ORACLE9.md / CD4.9D-IPV4.md. Do not allow old docs to override later candidate gates.

Read-only platform check and interactive preflight:
```bash
bash install-vpn.sh --platform-check
sudo bash install-vpn.sh --check
```
--check may make an external verified TLS probe for IPv4 mode and other read-only network checks. It does not install. Inspect output and stop on refusal. Do not paste all commands at once.

Unattended mode:
- Debian domain: config/server-cd49a.env.example
- Oracle domain: config/server-cd49c-oracle.env.example
- IPv4: config/server-cd49d-ipv4.env.example (Oracle FALLBACK_PORT=9000)
Copy chosen config to a single-link root-owned regular mode 0600 file outside Git. Replace placeholders; use literal KEY=value, not sourced shell code. Keep token under a protected root directory. The installer parses config rather than evaluating it. Use exact approved billing fields.

```bash
# Example values only — replace with actual approved provider policy
sudo bash install-vpn.sh --config /root/vpn-new.env \
  --quota-bytes 1500000000000 --reset-day 20 --timezone Etc/GMT-8 --check
```

After successful preflight, user explicitly approves named host and settings (including candidate status and potential partial installation). For interactive installation:
```bash
sudo bash install-vpn.sh
```
Review input summary and type INSTALL. For approved unattended installation, repeat the exact preflight invocation replacing --check with --confirm-install. Root login can omit sudo. Do not execute on existing production VPS. No default production rollout.

The combined installer executes core then counter then publisher; an earlier successful phase may remain on later failure. Fresh quota is accounting/display only, not hard enforcement. Do not retry a fresh installer over retained state; inspect transaction logs and backup ownership; recover per the exact failed component. It does not automatically set PQ policy, mutate DNS registration or import provider usage.

Legacy install.sh is core-only for exact earlier supported Debian 12 and Oracle 9 paths. install-with-traffic.sh is narrower Debian 12 domain candidate. Never use fresh installer as upgrade or force flags to make unsupported platform work. The one-click flow supersedes repeated manual configuration on eligible new hosts, but candidate native acceptance is required before production.

## Core transaction checkpoints

The actual source handles these in order; use them to review and troubleshoot, not rewrite or duplicate its code:
1. Safe config, token/ports/host preflight and package availability; private backup/temporary dirs and rollback ownership.
2. Trusted platform packages, pinned verified engine binaries and isolated ACME client. Generate unique UUIDs/passwords/REALITY keys/token locally. Cert issuance/private CA, verified SAN/key/chain; stage rendered configs/three private profiles.
3. Restricted service accounts and certificate/group permissions, platform-specific Nginx fallback/subscription, SELinux labels and approved listener types. Check pinned Xray native config, pinned sing-box check and nginx -t before promotion/start; no insecure runtime retries.
4. systemd units and renewal timer; sustained listener/service startup checks; BBR policy only if supported conflict-free (auto preserves existing). Provider/host firewall unchanged by installer.
5. Counter-only nft table, private ledger/timers and TLS-verified Nginx usage publication; verify unrelated firewall rules and package/SELinux state. Follow client acceptance reference before declaring success.
