# VPN Deployment Toolkit — Oracle Linux 9 ARM64

This is the separate Oracle Linux 9 ARM64 edition based on VPN Deployment Toolkit v0.1.0-pre9.3. It does not replace the Debian release.

Read [README-ORACLE.md](README-ORACLE.md) for platform requirements, installation, SELinux, firewalld and OCI network security requirements. Read [TEST-REPORT.md](TEST-REPORT.md) for executed tests and unverified live-host behavior.

The pre9.3 baseline documentation is retained in the `*-PRE9.3-BASELINE` files.

Oracle Linux 9.x version checks use VERSION_ID major component (e.g. 9.8).

## Multi-VPS DNS architecture (pre10 design)

The proposed provider/region/instance-aware Cloudflare DNS and per-instance wildcard certificate architecture is documented in [docs/MULTI-VPS-DNS-ARCHITECTURE.md](docs/MULTI-VPS-DNS-ARCHITECTURE.md). This is a design specification only; the `vpn-dns` commands and API integration are not implemented in the current Oracle qrfix3 source.
