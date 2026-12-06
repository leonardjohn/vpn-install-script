# VPN Deployment Toolkit v0.1.0-pre6.2

Deploy Xray, sing-box and an HTTPS subscription endpoint on Debian 12 amd64. Certificate setup supports Cloudflare DNS-01 for a domain or private CA trust for a public IPv4 deployment.

- [Update and deployment instructions](README-UPDATE.md)
- [Change history](CHANGELOG.md)
- [Verification and test limits](TEST-REPORT.md)

The existing material under `docs/` records earlier previews and the binary installer design. Use the update instructions for this release.

## Install only the binaries

On a fresh Debian 12 amd64 host, see [Binary installation](docs/BINARY-INSTALL.md) and run:

```bash
sudo bash scripts/install-pinned-binaries.sh
sudo bash scripts/check-binaries.sh
```

The binary-only installer verifies the official release asset digests and installs the executables without creating services or listeners.
