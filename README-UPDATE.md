# VPN Deployment Toolkit v0.1.0-pre10 — release and migration notes

## Release identity

Management release: `0.1.0-pre10-phase-cd2.2`.

## Platform scope

- Fresh install: Debian 12 amd64 only.
- In-place management upgrade: Debian 12 amd64 or Oracle Linux 9 aarch64, from the exact matched deployment/helper baselines documented in `docs/PRE10-UPGRADE.md`.
- Oracle package is upgrade-only; there is no Oracle fresh installer in this source.
- The supplied legacy `bootstrap.sh` is pinned to pre9.3 and is excluded from the pre10 release packages. No pre10 standalone bootstrap is supplied.

## Upgrade an existing deployment

Take a provider snapshot when the provider offers one. If no snapshot facility is available, create a root-only recovery archive of the relevant system configuration, VPN deployment, binaries, SSH material and secrets; verify its SHA-256 manifest and download a protected copy off-host. Such an archive is not a bootable VPS image and does not replace a provider-level disk snapshot. Then verify the matching package using `SHA256SUMS.txt`, extract it into a root-owned working directory, and run:

```bash
sudo bash upgrade.sh
```

The accepted matched pairs are:

- `state.json` version `0.1.0-pre9` plus the exact legacy helper SHA-256 `13ee09141c7d86ee8b38995454ce1b5f6ca2b94646759aeab80b4300d32dc2a4`.
- `state.json` version `0.1.0-pre9.3` plus the exact pre9.3 helper SHA-256 `acccc3c8826f48638dcda69685e26ada63efcf496ca1144e7ea813de5468561d`.

The migration retains `state.json` unchanged and writes the management release plus actual deployment baseline to `component-state.json`. Mismatched pairs are rejected. It does not restart services, reinstall VPN engines, regenerate credentials, renew certificates, mutate DNS, or modify firewall, SSH, qdisc or MTU settings.

## Fresh Debian installation

Only on a fresh Debian 12 amd64 host, verify the package and run `sudo bash install.sh`. The installer intentionally refuses an existing deployment. Do not use the fresh installer as an upgrade path.

## CD2.2 security and release identity

Management release `0.1.0-pre10-phase-cd2.2` refuses Cloudflare API redirects, validates token files through a no-follow descriptor, and preserves exact CD2/CD2.1 compatibility hash sets. See `docs/CD22-SECURITY-CORRECTIONS.md` and `CD2.2-VERIFICATION-REPORT.md`.

## Verification limitations

The exact RackNerd legacy helper was uploaded and hashed, and fixture tests cover that matched baseline. Native live RackNerd migration, native Oracle Linux 9 ARM64 execution, live Cloudflare mutation, public ACME issuance/renewal and external VPN client traffic remain untested. The full test runner requires `qrencode` and `zbarimg`.
