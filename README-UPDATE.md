# VPN Deployment Toolkit — CD3 multi-platform implementation notes

## Release identity

Development release: `0.1.0-pre10-phase-cd3`.

## Fresh-install scope

- Debian 12 amd64 (`x86_64`): APT, `www-data` Nginx worker group, Debian CA bundle.
- Oracle Linux 9 ARM64 (`aarch64`): DNF, `nginx` worker group, Oracle CA bundle, SELinux persistent file contexts.

The platform adapter is shared by the installer and read-only preflight. The pinned binary installer selects the exact architecture-specific Xray and sing-box release assets, validates the GitHub API SHA-256 digest, and checks the extracted ELF architecture before placing either binary. The existing engine version pins are unchanged.

## Oracle repository policy

`qrencode` is required for QR subscription exports. The installer checks availability before package changes and will not enable EPEL or another repository automatically. If unavailable, an operator must review and enable a trusted source that provides it, then rerun preflight. Oracle documents its EPEL release package separately from core OS repositories.

## SELinux and firewall

SELinux is never disabled. When enabled, the installer requires `semanage` and `restorecon`, adds only exact toolkit-owned file-context rules, and restores default labels on rollback. Nginx subscription files receive `httpd_sys_content_t`; the TLS directory receives `cert_t`; the `/etc/vpn-deploy` parent receives a traversal label while child UNIX permissions continue to enforce access.

The installer does not modify firewalld, nftables, iptables, UFW or OCI security lists. It reports the TCP/UDP ports to authorize separately.

## Upgrade compatibility

The CD3 management component accepts exact prior metadata/hash combinations for CD2, CD2.1 and CD2.2, as well as the original pre9 and pre9.3 deployment/helper pairs. New source payload hashes are pinned. The upgrader remains management-only and does not restart services or change runtime VPN state.

## Oracle native fixture runner

Run `bash tests/run-oracle9-cd3-validation.sh` as an ordinary user on Oracle Linux 9 aarch64. It performs isolated fixture tests only and does not install or upgrade services.

## Verification limits

The current build environment does not have `qrencode` and `zbarimg`, so the QR-dependent pre8 tests and the complete `tests/run-tests.sh` gate cannot be certified here. Native Oracle installation, SELinux enforcing-mode service startup, Oracle DNF dependency resolution, public ACME issuance/renewal, live Cloudflare changes and external VPN client traffic still require native host validation.

## Corrective update: integrated Oracle DNS onboarding

Interactive Oracle domain-mode installations now offer an optional wildcard DNS
registration step. The existing DNS manager remains the only component that
mutates Cloudflare: it displays the proposed DNS-only record and requires the
operator to type `CREATE`. After successful propagation verification, the
installer applies hostnames from the protected registration manifest before
certificate issuance. Non-interactive `--config`, IPv4, and non-Oracle installs
are not affected. See `CD3-DNS-ONBOARDING-APPLY-INSTRUCTIONS.md`.
