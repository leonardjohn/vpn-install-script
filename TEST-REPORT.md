# VPN Deployment Toolkit v0.1.0-pre9 test report

## Package provenance

Built from the supplied RackNerd-specific pre9 archive `vpn-install-script-v0.1.0-pre9-racknerd.zip`, SHA-256 `6a56d5a73d1723ef764e4eadc10576a14f5eac39e5084e91b02310c26c82236d`. The source archive was extracted and modified locally. It did not contain Git metadata, so no Git commit identity or `git diff --check` result is claimed. The original pinned binary installer and lock file were retained unchanged in this build.

## Changes verified in this build

| Check | Result | Evidence |
|---|---|---|
| Bash syntax | PASS | `bash -n` for bootstrap, installer, library, scripts and tests shell files. |
| Python syntax | PASS | All Python scripts and Python test files compiled. |
| Bootstrap help | PASS | `bash bootstrap.sh --help` returns usage. |
| Bootstrap invalid option | PASS | Unknown option is rejected. |
| Installer CLI help | PASS | `bash install.sh --help` returns usage. |
| vpnctl help and command surface | PASS | Help output includes status, health, logs, restart, config-test, renew, subscriptions, credentials, config and ports. |
| vpnctl credential inspection | PASS | Displays allowlisted client credentials and REALITY public values; private key and subscription token are excluded. |
| vpnctl config inspection | PASS | Displays allowlisted deployment values and port plan; Cloudflare token path and secret values are excluded. |
| vpnctl port inspection | PASS | Fixture-based tests detect expected TCP/UDP listeners and report a missing listener. |
| Inspection-file and directory security | PASS | Tests reject simulated owner mismatch, non-0600 sensitive files, non-0700 secrets directory, symlinked secrets directory, and symlinked credential/config files; valid owned fixtures pass. |
| Installer wiring regression | PASS | Regression verifies collision-check path, private installation, symlink and guarded rollback cleanup for vpnctl and its helper. |
| Certificate/configuration suite | PASS | `tests/test-certificates.py`: 5 tests passed, including real TLS handshake, SAN/key/root checks, domain apex/wildcard, rendering and rollback. |
| Mihomo ML-KEM regression | PASS | `tests/test-mihomo-mlkem.py`: 1 test passed. |
| Network optimization regression | PASS | `tests/test-network-optimization.py`: 4 tests passed. |
| Existing pinned binary installer preservation | PASS | `scripts/install-pinned-binaries.sh` and `locks/binaries.env` were carried over unchanged from the supplied archive. |

## Checks not completed / limitations

- Full `tests/run-tests.sh` was invoked but stopped at its mandatory dependency gate because `qrencode` is not installed in this build container. `zbarimg` is also unavailable. The runner intentionally refuses to proceed without both tools.
- A direct attempt to run `tests/test-pre8.py` could not complete in this environment; its QR/menu and export fixtures reported errors without the required QR utilities and the command exceeded the available execution window. No pre8 QR/subscription regression pass is claimed for this revision. The user's earlier native-macOS pre8.2 pass predates this CLI security-only change.
- No Debian 12 VPS installation was performed in this build environment. Bootstrap and vpnctl have not yet been validated on the user's RackNerd host.
- No real-client end-to-end protocol test, public DNS/ACME issuance, provider firewall test, or forced interrupted-install recovery test was run for pre9.
- `vpnctl health` and service operations require a live installed host with systemd, Xray, sing-box, Nginx and `ss`; they were not executed against a production server here.

## Additional CLI regression execution in this build

- Bash syntax: PASS for installer, bootstrap, scripts and test shell files.
- Python syntax: 15 files compiled successfully.
- Certificate automation: 5/5 PASS.
- Mihomo ML-KEM: 1/1 PASS.
- Network optimization: 4/4 PASS.
- Installer metadata: PASS.
- Pre9 CLI: PASS, including RackNerd domain/IPv4 port defaults, credentials redaction, config redaction, ownership mismatch rejection, exact 0600/0700 permission enforcement, secrets-directory symlink refusal, credential/config file symlink refusal, TCP/UDP listener detection, missing-listener reporting and installer wiring.

The targeted tests above were run directly. They do not replace the full runner's mandatory QR tests.

## Safety behavior

`bootstrap.sh` is a local launcher; it does not download or pipe remote code into a root shell. It delegates to the existing installer. The installer refuses existing managed paths and units and independently configured Nginx. Pre9 deliberately does not provide an in-place replace or uninstall operation. Use a fresh Debian 12 host and take a provider snapshot first.
