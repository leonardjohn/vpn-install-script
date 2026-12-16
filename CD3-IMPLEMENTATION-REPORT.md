# CD3 multi-platform implementation report

## Scope delivered in this candidate

- Exact host gate for Debian 12 x86_64 and Oracle Linux 9 aarch64.
- Shared platform adapter for APT/DNF package provisioning, Nginx service account/group, default-site baseline/restore and CA bundle identity.
- Architecture-specific pinned Xray and sing-box assets with official GitHub API digest verification and ELF architecture checks.
- Oracle SELinux integration with persistent, narrow file-context rules; no `setenforce 0` or SELinux disable operation.
- Oracle-aware read-only server preflight.
- Management upgrade helper payload pin refreshed for platform-aware certificate verification and explicit CD2.2 prior-state hash compatibility.
- Installer leaves firewall policy unchanged and reports required port exposure.

## Important Oracle dependency policy

`qrencode` is needed for QR exports. If not installed and not present in enabled repositories, preflight stops before package installation. The toolkit does not enable EPEL automatically. Oracle's documentation lists `oracle-epel-release-el9` as the EPEL release package; enabling EPEL is an operator decision and may not meet every server's repository policy.

## Local validation results

- Bash syntax: passed.
- Python syntax compilation: 26 files passed.
- Platform support tests: 9/9.
- Certificate tests: 10/10.
- Installer integration: 10/10.
- Transactional upgrade: 23/23.
- BBR: 11/11.
- CD2.2 security: 9/9.
- Management upgrade: 9/9.
- ML-KEM: 1/1.
- Network optimization: 4/4.
- DNS manager: 24/24.
- Selected pre8 non-QR tests: 6/6; the 20-second REALITY probe deadline test passed separately (1/1).
- Bootstrap, installer metadata and pre9 CLI shell checks: passed.

The complete `tests/run-tests.sh` gate did not run because the build container lacks `qrencode` and `zbarimg`. QR-dependent pre8 cases are not certified in this build.

## Not yet verified

- Native Oracle Linux 9.8 ARM64 CD3 fresh installation.
- DNF package resolution for the complete dependency set on the user's Oracle instance.
- Oracle SELinux enforcing-mode Nginx certificate/profile access and AVC review.
- Live ACME DNS-01 issuance and renewal on Oracle.
- OCI security list and host firewall configuration.
- Live external client connections for all eight protocols.
- Final Debian 12 and Oracle package regression against the exact CD3 ZIPs.

## Release decision

Development candidate only. Do not publish as production-ready or install on the user's Oracle VPS until native Oracle validation is complete and a provider snapshot/recovery plan is confirmed.
