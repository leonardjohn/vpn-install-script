# Oracle Linux 9 ARM64 fresh-install notes

## Scope

This guide covers Oracle Linux Server 9.x on `aarch64`. The installer also retains Debian 12 amd64 support. Other platform pairs are refused.

## Required repository/package policy

The installer uses the repositories already enabled on the host. It installs standard dependencies with DNF and does not enable third-party repositories automatically.

The `qrencode` executable is required for QR profile exports. If it is not already installed and is not visible through an enabled repository, preflight exits before package installation. Oracle provides an `oracle-epel-release-el9` release package for its EPEL mirror, but EPEL is separate from the core OS repositories. Review the repository policy and approve it before enabling; the toolkit will not do this on your behalf.

Official Oracle references:

- Oracle Linux 9 repository overview: https://yum.oracle.com/oracle-linux-9.html
- Oracle available repositories, including the EPEL mirror: https://docs.oracle.com/en/operating-systems/oracle-linux/software-management/sfw-mgmt-AvailableYumRepositories.html
- Oracle release package list: https://public-yum.oracle.com/getting-started.html

## Pinned engine assets

The current version pins remain Xray `v26.10.31` and sing-box `v1.14.4`.

- Xray ARM64 asset: `Xray-linux-arm64-v8a.zip`.
- sing-box ARM64 asset: `sing-box-1.14.4-linux-arm64.tar.gz`.

The installer requests release metadata from the official GitHub API, requires a SHA-256 digest for the exact asset, downloads only the matching official release URL, verifies the digest, checks the ELF architecture and tests both binaries before installing them. No unverified fallback download is allowed.

## SELinux

SELinux is not disabled. When enabled, `semanage` and `restorecon` are required. The installer adds exact persistent rules:

- `/etc/ssl/vpn(/.*)?` → `cert_t`.
- `/etc/vpn-deploy` → `httpd_sys_content_t` for directory traversal.
- `/etc/vpn-deploy/subscriptions(/.*)?` → `httpd_sys_content_t`.

The installer then runs `restorecon`. Existing custom rules are not replaced. Failed installation removes only rules that this transaction added and restores default labels.

## Firewall

The installer does not modify firewalld, nftables, iptables, UFW or Oracle Cloud security lists. Review the generated configuration and authorize TCP/UDP ports separately in the host and OCI network firewall layers.

## Fresh-install safety

The installer refuses an existing `/etc/vpn-deploy`, `/etc/ssl/vpn`, toolkit service units, public CLI links, unrelated Nginx configurations, Apache/httpd, unexpected engine binaries or occupied ports. It does not operate as an in-place upgrade tool.

Before a production install, take an OCI boot-volume backup or snapshot. Validate SSH key-only access and keep an independent console/recovery path. Run the installer only after reviewing `PLATFORM-SUPPORT.md` and the test report.

## Interactive wildcard DNS onboarding

For an interactive fresh install in domain mode, `install.sh` now offers optional Oracle wildcard DNS onboarding when `/etc/oracle-release` is present. If accepted, it invokes the existing `vpn-dns register` flow with OCI provider/region auto-detection, the configured Cloudflare zone, and the configured protected token file. The DNS manager displays the proposed DNS-only wildcard A record and requires the operator to type `CREATE` before making the Cloudflare change. After successful registration and recursive DNS verification, the installer applies `SERVER_ADDRESS`, `REALITY_SNI`, `TLS_CERT_HOST`, and `SUBSCRIPTION_HOST` from the protected registration manifest before certificate issuance.

This prompt is not run for non-interactive `install.sh --config` deployments, IPv4-only deployments, or non-Oracle hosts. Existing RackNerd preset behavior is unchanged. DNS registration is intentionally not removed by fresh-install rollback; if later installation stages fail, the operator can inspect it with `vpn-dns status` and explicitly unregister only the toolkit-owned record if desired.
