# VPN Deployment Toolkit v0.1.0-pre10 (Phase C/D2.2)

## Platform support

- **Fresh installation:** Debian 12 amd64 only. This is enforced by `install.sh`.
- **In-place management upgrade:** an existing deployment on Debian 12 amd64 or Oracle Linux 9 aarch64, using one of the explicitly supported version/helper pairs below.
- **Oracle package:** upgrade-only. This source tree does not contain an Oracle Linux fresh installer.

The legacy `bootstrap.sh` in the supplied source archive was pinned to pre9.3. It is deliberately excluded from the pre10 release ZIP so it cannot accidentally install the old release. No standalone pre10 bootstrap is included.

## Supported in-place upgrade baselines

The upgrade manager accepts only these matched pairs:

1. Original deployment `0.1.0-pre9` with the exact legacy `vpnctl-info.py` SHA-256 `13ee09141c7d86ee8b38995454ce1b5f6ca2b94646759aeab80b4300d32dc2a4`.
2. Original deployment `0.1.0-pre9.3` with the exact pre9.3 helper SHA-256 `acccc3c8826f48638dcda69685e26ada63efcf496ca1144e7ea813de5468561d`.

Mismatched helper/version pairs and unknown variants are rejected. The original `/etc/vpn-deploy/state.json` is preserved; `component-state.json` records the management release and the actual original deployment version.

## Fresh Debian installation

Verify the Debian ZIP against `SHA256SUMS.txt`, extract it on a fresh Debian 12 amd64 VPS with systemd, then run:

```bash
sudo bash install.sh
```

For unattended installation, prepare a protected config file and run:

```bash
sudo bash install.sh --config /path/to/server.env
```

The installer refuses to overwrite an existing managed deployment. Do not use it to upgrade an existing VPS.

## Existing deployment upgrade

Take a provider snapshot first. Verify and extract the matching platform package into a root-owned working directory, review `docs/PRE10-UPGRADE.md`, then run:

```bash
sudo bash upgrade.sh
```

The migration updates only the DNS/certificate management helpers, `vpnctl-info.py`, component metadata and the owned `/usr/local/bin/vpn-dns` link. It does not reinstall Xray or sing-box, regenerate credentials, replace engine configurations, renew certificates, mutate DNS, change firewall/SSH/qdisc/MTU settings, or restart services.

## Multi-VPS DNS

DNS registration is opt-in. Review `docs/MULTI-VPS-DNS-ARCHITECTURE.md` and use `vpn-dns register --dry-run` before any live DNS change. Live Cloudflare operations and public DNS propagation were not tested for this release.

## Verification

See `PRE10-VERIFICATION-REPORT.md`, `TEST-REPORT.md`, `BUILD-INFO.txt` and `PLATFORM-SUPPORT.md`. Fixture tests do not constitute native Oracle ARM64 or live VPS certification. The full regression runner requires `qrencode` and `zbarimg`.
