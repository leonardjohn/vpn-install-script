# CD3 candidate test report

## Build-container test results

| Suite | Result |
|---|---:|
| BBR | 11/11 PASS |
| CD2.2 security | 9/9 PASS |
| Certificates | 10/10 PASS |
| Installer integration | 10/10 PASS |
| Management upgrade | 9/9 PASS |
| Mihomo ML-KEM | 1/1 PASS |
| Network optimization | 4/4 PASS |
| Platform support | 9/9 PASS |
| Pre10 transactional upgrade | 23/23 PASS |
| VPN DNS | 24/24 PASS |
| Pre8 selected non-QR tests | 6/6 PASS |
| REALITY 20-second deadline test (separate process) | 1/1 PASS |
| Legacy bootstrap shell checks (source tree only; bootstrap excluded from package) | PASS |
| Installer metadata shell checks | PASS |
| Pre9 CLI shell checks | PASS |

Bash syntax passed for the shell scripts. Python syntax compilation passed for 26 Python files.

## Not completed

`tests/run-tests.sh` exits at its prerequisite gate because `qrencode` and `zbarimg` are not installed in the build container. QR-dependent pre8 tests are therefore not counted. The 20-second REALITY probe deadline test passed separately (1/1 in 20.857 seconds); the existing user-reported native Debian 12 and macOS test evidence belongs to earlier CD2.2 package revisions and is not attributed to CD3.

## Native platform testing still required

- Debian 12 amd64: run the complete test runner against the exact CD3 package with `qrencode` and `zbarimg` installed.
- Oracle Linux 9 aarch64: run platform preflight and the CD3 fixture kit, then test the fresh installer only on a disposable/snapshotted VPS.
- SELinux enforcing mode: verify Nginx access to TLS certificates and subscription profiles; review AVC denials.
- Live ACME, DNS propagation and VPN client traffic are not tested.

### Integrated Oracle DNS onboarding corrective tests

- Added static integration checks proving the interactive Oracle domain-mode installer offers DNS onboarding, calls registration and manifest-based configuration before certificate issuance, and does not invoke the flow for non-interactive config or IPv4 deployments.
- The existing DNS unit suite continues to cover explicit CREATE confirmation, DNS-only wildcard creation, recursive resolver verification, manifest permissions, idempotency, ownership checks, and rollback on propagation failure.
- These new tests are source-level regression checks; no additional live Cloudflare mutation was performed for this corrective update.
