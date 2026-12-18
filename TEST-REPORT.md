# CD3.3.8 verification report — 2026-12-18

**Decision: native fixture regression passed on both supported platforms; not a production-certified fresh installer.**

Local environment: Debian 13 x86_64, Python 3.12.16, ordinary user, umask 077. Tests used temporary fixture directories, synthetic systemctl/ss/SELinux commands and no production systems.

| Suite | Passed / run |
|---|---:|
| Platform support | 36/36 |
| Installer integration | 22/22 |
| Pre10 upgrade | 34/34 |
| Management upgrade | 9/9 |
| VPN DNS | 55/55 |
| BBR | 11/11 |
| CD2.2 security | 9/9 |
| Certificates | 11/11 |
| Network optimization | 4/4 |
| Mihomo ML-KEM | 1/1 |
| Selected pre8 non-QR | 7/7 |
| REALITY deadline | 1/1 |
| **Total selected Python cases** | **200/200** |

Bash syntax and compilation of 26 Python script/test files succeeded. Three shell suites passed: bootstrap, installer metadata and pre9 CLI. The complete runner stopped at the missing qrencode prerequisite; zbarimg is also absent. The post-build Debian 12 full suite passed all three QR-dependent cases; those cases remain excluded from the Oracle selected suite.

## New fixture coverage

- Original user_tmp_t labels corrected to bin_t for both approved executable fixtures, with unchanged executable bytes.
- Correct labels produce no relabel command. Wrong metadata, symlinks, unexpected policy default or unknown SELinux state reject without relabeling. Command failure and unsuccessful readback propagate failure. Debian and disabled SELinux do not relabel.
- Four samples (three mocked five-second sleeps) confirm all three services; fixture fails on delayed 203/EXEC, restart count, process or activation identity change, failed query, missing state or activating state.
- Listener gate rejects absent transport, wrong process, wrong or additional non-loopback fallback, or failed socket query.
- Static installation order checks enforce label correction before certificate issuance, within standalone binary placement, and readiness/listener gates before recording deployment state. Exact CD3.3.7 management predecessor upgrade and rejection of a wrong predecessor payload pass.
- All original regression cases in the selected suite remain green.

## Evidence boundaries

CD3.3.7 was tested on native Oracle and Debian 12 and subsequently accepted live on the original Oracle host after manual SELinux relabeling. See docs/CD3.3.8-VERIFICATION.md. The new candidate has **not** been installed on either VPS. Its label, systemd and socket fixtures do not establish real Oracle policy/runtime compatibility, actual DNF resolution, live rollback, actual scheduled renewal, reboot persistence, or service reachability. Native fixture suites have passed; plan a separate fresh-install gate only on an appropriate unused or recoverable host. Do not reinstall the healthy Oracle instance for this regression. The management payload is unchanged and a live management upgrade is not needed for the startup fix.

No Git commit, push, existing deployment changes or new DNS/firewall operations were performed.

## Native evidence supplement (2026-12-18)

Oracle Linux 9.8 ARM64: 200/200 selected Python executions. Debian 12 amd64: 203/203 full Python executions. Each passed three shell suites. Runner return codes were zero, and observed production service states were unchanged. See [verification](docs/CD3.3.8-VERIFICATION.md).

## Historical original-base report (not current candidate results)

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
