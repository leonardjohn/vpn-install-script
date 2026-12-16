# Pinned binary installation — CD3 multi-platform candidate

This step installs only the pinned Xray and sing-box executables. It does not create configs, users, services, firewall rules, certificates, or start daemons.

Pinned releases match the existing VMISS reference deployment:

- Xray-core `v26.10.31`.
- sing-box `v1.14.4`.

Architecture-specific assets:

| Platform | Xray asset | sing-box asset |
|---|---|---|
| Linux amd64 | `Xray-linux-64.zip` | `sing-box-1.14.4-linux-amd64.tar.gz` |
| Linux ARM64 | `Xray-linux-arm64-v8a.zip` | `sing-box-1.14.4-linux-arm64.tar.gz` |

The installer retrieves official GitHub release metadata and requires a valid `sha256:` digest for each exact asset. It refuses missing/invalid digests, unexpected download URLs, checksum mismatch and ELF architecture mismatch. It tests both binaries before placement and refuses to overwrite any existing `xray` or `sing-box` executable.

Required utilities: `curl`, `jq`, `unzip`, `tar`, `sha256sum`, `file`, `find`, and `install`. The full installer provisions these using APT on Debian 12 or DNF on Oracle Linux 9. Standalone invocation requires them to be present already.

The temporary root-only directory is created under `/var/tmp` and removed on exit. No systemd services, listeners, configs, users, certificates or firewall rules are created or changed.
