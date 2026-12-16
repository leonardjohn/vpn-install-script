# pre10 in-place management upgrade

## Supported starting point

This migration supports two explicitly paired existing deployment/management baselines: **v0.1.0-pre9 with the verified legacy pre9.3 management helper**, or **v0.1.0-pre9.3 with its verified pre9.3 helper**.

- Debian 12 amd64, using the Debian edition ZIP; or
- Oracle Linux 9 aarch64, using the Oracle edition ZIP.

The upgrader checks `/etc/vpn-deploy/state.json` and the SHA-256 of the installed `vpnctl-info.py` as a matched pair. It refuses other recorded versions, mismatched helper/version pairs, and unknown/custom installations. It is not a general-purpose upgrade from pre9.2, pre8, or arbitrary variants. Do not use `install.sh` to upgrade an existing host; `install.sh` remains a fresh-install entry point and intentionally refuses existing deployment paths.

## Run the migration

1. Download and verify the platform-specific source ZIP using its accompanying `SHA256SUMS.txt`.
2. Extract the ZIP on the VPS into a root-owned working directory.
3. Review this document and ensure you have a current VPS snapshot or provider backup.
4. Run:

```bash
sudo bash upgrade.sh
```

The migration is local and does not contact Cloudflare, issue or renew certificates, or create DNS records. DNS registration remains an explicit separate `vpn-dns register` action.

## What is updated

The transaction installs these management helpers under `/etc/vpn-deploy/scripts/`:

- `certificates.py` — adds optional per-instance wildcard certificate handling when a valid registration manifest exists; without a manifest, the previous domain/IPv4 certificate path remains.
- `vpn_dns.py` and `vpn-dns` — install the opt-in DNS manager and its executable wrapper.
- `vpnctl-info.py` — reports the management component release separately from the original deployment version.

It creates `/usr/local/bin/vpn-dns` only if the path is absent, or accepts it if it already points to the toolkit-owned wrapper. Unrelated files, symlinks, and modified helper files cause a conflict rather than being overwritten silently.

The original `/etc/vpn-deploy/state.json` is not rewritten. A separate `/etc/vpn-deploy/component-state.json` records the management component release and the original deployment version.

## What is deliberately not changed

The migration does not regenerate or replace Xray/sing-box binaries, VPN credentials, engine configurations, subscriptions, certificates, ACME account material, Nginx configuration, systemd unit files, firewall rules, SELinux policy, qdisc, MTU, SSH settings, or Cloudflare DNS. It does not stop, restart, or reload any service. The existing certificate renewal timer will use the updated certificate helper on its next scheduled invocation.

After migration, use `sudo vpnctl version` to inspect both version values. DNS registration remains opt-in; do not register or change a live DNS record unless you explicitly intend to do so.

## Transaction, recovery, and backup

- A nonblocking lock prevents concurrent migrations.
- Target files are staged and atomically renamed into place.
- Original bytes and modes are retained in a root-only backup at `/etc/vpn-deploy/upgrade-backups/0.1.0-pre10-phase-cd2.2/backup.json`.
- A private pending journal is written before changes. If the process is interrupted, the next invocation first restores the original helper files and then retries the migration.
- A failed write triggers rollback. If a path changed unexpectedly during rollback, the upgrader refuses to overwrite the conflicting object and retains the journal for inspection.
- Re-running a completed migration is idempotent.

The original Phase C/D2 migration was executed on the user's live RackNerd Debian 12 amd64 VPS and verified with the original deployment version preserved and Xray, sing-box, and nginx active. The Phase C/D2.1 wrapper correction has targeted fixture coverage but has not yet been installed as a new management release on that VPS. For providers without snapshot support, use a root-only recovery archive, verify its checksum, and download an off-host copy; understand that this is not a bootable disk image. Native Oracle Linux 9 ARM64 host execution remains untested.

## CD2.1 platform and production evidence clarification — 2026-12-14

The user reported completion of the Phase C/D2 management upgrade on the
RackNerd Debian 12 amd64 production host. Original deployment version
0.1.0-pre9 was preserved. A subsequent public vpn-dns symlink wrapper
correction was applied and verified; corrected wrapper SHA-256:
aec806111aea9ffd69af21a1e08618e50806edd24c1c773f25f3ea8cfc904780.
This production history does not prove CD2.1 was subsequently deployed.

The user also ran the CD2.1 upgrade-only package's isolated transactional
fixture suite on Oracle Linux Server 9.8 ARM64 (aarch64, Python 3.9.25):
18/18 passed. The Oracle VPS had no existing VPN deployment; tests used
temporary fixture directories. This is native fixture verification, not a
live Oracle migration.

Fresh installation remains Debian 12 amd64 only. The Oracle package is
upgrade-only. Before production migration, take a provider snapshot where
available. If unavailable, create and verify a root-only recovery archive
and download it off-host; this is not a bootable disk image.

## Test evidence scope clarification — 2026-12-14

The earlier 99-check macOS Intel run applies to its earlier tested source
state, not automatically to the later CD2.1 source. The later CD2.1 targeted
run reported 74 targeted Python passes; network optimization timed out, the
pre9 CLI test could not execute the extracted non-executable
`scripts/vpnctl`, and the full QR-dependent runner was not completed.

Oracle Linux 9.8 ARM64 passed 18/18 isolated transaction fixtures on a clean
host; this was not a live migration. RackNerd production history refers to
Phase C/D2 and its wrapper hotfix. CD2.1 has not been installed on RackNerd.
