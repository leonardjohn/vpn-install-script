# pre10 platform support

## Fresh installation

- **Supported:** Debian 12 amd64 with systemd, using `install.sh`.
- **Not supported by this release:** fresh installation on Oracle Linux 9 ARM64. The supplied `install.sh` explicitly rejects non-Debian-12 and non-amd64 systems.
- Oracle Cloud region discovery in the DNS namespace manager does not make the VPN fresh installer Oracle-compatible.

## In-place management upgrade

The CD2.2 transactional manager accepts only these explicitly matched deployment/helper baselines:

- **Legacy pre9 pair:** `/etc/vpn-deploy/state.json` records `0.1.0-pre9` and the installed `vpnctl-info.py` SHA-256 is `13ee09141c7d86ee8b38995454ce1b5f6ca2b94646759aeab80b4300d32dc2a4`.
- **pre9.3 pair:** `/etc/vpn-deploy/state.json` records `0.1.0-pre9.3` and the installed `vpnctl-info.py` SHA-256 is `acccc3c8826f48638dcda69685e26ada63efcf496ca1144e7ea813de5468561d`.

The version and helper hash must match exactly. Mismatched, unknown, or locally modified variants are rejected; the original deployment state is retained.

Supported target platforms:

- **Debian:** Debian 12 amd64, using the Debian package.
- **Oracle:** Oracle Linux 9 aarch64 (ARM64), using the upgrade-only package.

The Oracle package is **not** a fresh installer. It contains only the transactional management upgrade and its management payload. Do not use it to provision a new Oracle VPS.

## Verification status

- **Corrected-source targeted tests:** 97/97 Python tests passed across the nine suites listed in `TEST-REPORT.md`, in an isolated Debian 13 x86_64 environment.
- **Native Debian 12 amd64 package regression:** 107/107 Python tests passed on the pre-documentation package SHA-256 `1acdf62efa970109467c3d335c7827719a4f0c2f46139dd6dae61dc95890fd52`; the full runner also passed pre9 CLI shell checks. This is fixture/regression-only, not installation or upgrade.
- **Package integrity:** the user's post-restoration audit reported 75/75 Debian package members and 19/19 Oracle package members matching source bytes and Unix modes. These package hashes predate the documentation reconciliation overlay and must be regenerated after rebuilding.
- **Native Oracle Linux 9.8 ARM64 fixture validation:** 55/55 passed using Python 3.9.25 (CD2.2 security 9/9, transactional upgrade 22/22, DNS manager 24/24). Tests used isolated fixtures; the host had no existing VPN deployment. This is not a live CD2.2 production migration.
- **RackNerd production history:** the user reported the earlier Phase C/D2 management upgrade on Debian 12 amd64. That history does not establish deployment of the final CD2.2 release.
- **macOS candidate-2 evidence:** the earlier user-supplied 104/104 run applies to a different candidate-2 source revision and must not be attributed to the corrected source or rebuilt packages.

## Remaining limitations

A live Oracle migration, live Cloudflare DNS mutation/propagation, public ACME issuance/renewal, and external VPN client traffic remain unverified. Native Oracle ARM64 fixture validation is recorded above. The complete QR-dependent pre8 and pre9 CLI checks must be completed on the exact final rebuilt package before publication. Take a provider snapshot before any production migration. If unavailable, create and verify a root-only recovery archive downloaded off-host; it is not a bootable VPS image.
