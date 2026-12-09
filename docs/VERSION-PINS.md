# Candidate upstream versions

The VMISS reference deployment used Xray v26.10.31 and sing-box v1.14.4. These are candidate pins for parity, not an installer lockfile yet.

- Xray official release: https://github.com/XTLS/Xray-core/releases/tag/v26.10.31
- sing-box official release: https://github.com/SagerNet/sing-box/releases/tag/v1.14.4

Before writing an installer, resolve the exact Linux amd64 asset names and official SHA-256 values for these tags and store them in a reviewed lockfile. The installer must reject checksum mismatches and must never use an unpinned `latest` download.

## ACME client

- acme.sh version: `3.1.7` (upstream maintainer-signed tag).
- Upstream tag archive SHA-256: `1b674f31aab8844e0ed770d4a5907a777d259f58b476c5f9334cc846832081e7`.
- The digest is embedded in `scripts/certificates.py`; it is not an operator-supplied setting.
- Independent published mirror listing: https://fossies.org/linux/www/acme.sh-3.1.7.tar.gz/index_o.html
- Upstream release/tag information: https://github.com/acmesh-official/acme.sh/releases
