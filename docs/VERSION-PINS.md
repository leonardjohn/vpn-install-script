# Pinned upstream versions

The VMISS reference deployment versions remain pinned for both supported Linux architectures:

- Xray-core `v26.10.31`.
- sing-box `v1.14.4`.

Official release sources:

- Xray v26.10.31: https://github.com/XTLS/Xray-core/releases/tag/v26.10.31
- sing-box v1.14.4: https://github.com/SagerNet/sing-box/releases/tag/v1.14.4

Architecture-specific Linux assets are selected by `scripts/install-pinned-binaries.sh`. The installer requires an official GitHub release API SHA-256 digest for the exact asset and refuses a missing or invalid digest. It does not use an unpinned `latest` URL.

## ACME client

- acme.sh version: `3.1.7` (upstream maintainer-signed tag).
- Upstream tag archive SHA-256: `1b674f31aab8844e0ed770d4a5907a777d259f58b476c5f9334cc846832081e7`.
- The digest is embedded in `scripts/certificates.py`; it is not an operator-supplied setting.
