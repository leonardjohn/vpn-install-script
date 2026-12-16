# CD2.2 candidate notice

Not approved for production. See `CD2.2-VERIFICATION-REPORT.md` at the package root for current evidence and blockers. The following earlier material is retained as historical context.

# pre10 Phase C/D2 source and compatibility verification

Build date: 2026-12-13
Release ID: `0.1.0-pre10-phase-cd2.1`

## RackNerd legacy baseline evidence

The uploaded `pre9.3-vpnctl-info.py` was inspected. Its SHA-256 is `13ee09141c7d86ee8b38995454ce1b5f6ca2b94646759aeab80b4300d32dc2a4`, matching the helper hash reported by the user's RackNerd VPS. It was added byte-for-byte as a regression fixture.

The upgrader accepts only these matched pairs:

- Recorded deployment `0.1.0-pre9` plus helper SHA-256 `13ee09141c7d86ee8b38995454ce1b5f6ca2b94646759aeab80b4300d32dc2a4`.
- Recorded deployment `0.1.0-pre9.3` plus helper SHA-256 `acccc3c8826f48638dcda69685e26ada63efcf496ca1144e7ea813de5468561d`.

It rejects other deployment versions and mismatched helper/version pairs. The original `/etc/vpn-deploy/state.json` is not rewritten; `component-state.json` records the actual deployment version separately.

## Phase C/D2 test results in the build environment

| Suite | Result |
|---|---:|
| Pre10 transactional upgrade | 16/16 |
| Installer integration | 9/9 |
| Certificate manager | 7/7 |
| DNS manager | 18/18 |
| BBR manager | 11/11 |
| Management upgrade | 9/9 |
| Mihomo ML-KEM | 1/1 |
| Network optimization | 4/4 |
| Pre9 CLI regression | Passed |
| Shell syntax / Python compilation | Passed |

The 16 pre10 tests include a successful fixture migration from pre9 with the exact uploaded helper, preservation of original deployment metadata and protected files, and rejection of both mismatched helper/version pairings.

The earlier Phase C/D1 native macOS run passed 82/82 Python tests. The new Phase C/D2 tests have not yet been rerun on the user's Mac; the affected suites above were run in the build environment.

## Platform boundary

- Fresh installation: Debian 12 amd64 only; enforced by `install.sh`.
- In-place upgrade: Debian 12 amd64 and Oracle Linux 9 aarch64, subject to matched baseline checks.
- Oracle package is upgrade-only; no Oracle fresh installer is present.
- The supplied legacy bootstrap was pinned to pre9.3 and is excluded from the pre10 release packages. No pre10 bootstrap is included.

## Outstanding validation

- Native Oracle Linux 9 ARM64 host run.
- Native macOS rerun of the Phase C/D2 regression suite.
- Live RackNerd pre9 migration.
- Live Cloudflare DNS mutation and public DNS propagation.
- Public ACME issuance/renewal.
- External VPN client traffic.
- Full pre8 QR-dependent regression in the build environment: `qrencode` and `zbarimg` are unavailable; the interactive test did not complete.
- Production deployment certification.

No live VPS, production DNS, user local repository or GitHub repository was modified.


## Native Oracle Linux 9.8 ARM64 verification — 2026-12-14

The user ran the extracted CD2.1 Oracle upgrade-only package on the native Oracle Linux Server 9.8 ARM64 host (`aarch64`, UEK kernel, Python 3.9.25). The source archive checksum matched `528558777136ca78ac41e682e8f51465ad4d3bff1c97759ca86ab9077a69b6d2`. Package extraction, Python compilation, Bash syntax, upgrader `--help`, and package content checks passed. The user then ran the native transactional fixture suite: **18/18 passed**. The Oracle host had no existing VPN deployment; all transaction tests used temporary fixture directories. No live upgrade or service installation was performed.

The native suite covered transaction recovery, partial-write rollback, payload integrity rejection, unsupported deployment refusal, matched and mismatched helper/version baselines, compatibility transitions from the exact prior CD2 component metadata with both original and corrected wrapper hashes, idempotency, protected configuration handling, and runtime-state preservation.

## Corrective-build regression run in this packaging environment — 2026-12-14

| Suite | Result |
|---|---:|
| Pre10 transactional upgrade | 18/18 passed |
| Installer integration | 10/10 passed |
| Certificate manager | 7/7 passed |
| DNS manager | 18/18 passed |
| BBR manager | 11/11 passed |
| Management upgrade regression | 9/9 passed |
| Mihomo ML-KEM | 1/1 passed |
| Network optimization | 4/4 passed |
| Python compilation and Bash syntax | Passed for changed package files |

The pre8 regression suite was attempted but did not complete within the execution window; it stalled during the interactive install tests. The full `tests/run-tests.sh` could not start because `qrencode` and `zbarimg` are unavailable in this packaging environment. These are not counted as passing. Earlier user-reported macOS results (99 total checks) remain separately identified as user-run evidence.

## Remaining unverified behavior

No live Oracle migration, Oracle fresh installation, live Cloudflare DNS registration/propagation, public ACME issuance/renewal, or external VPN client traffic has been performed. Oracle Linux 9 ARM64 remains upgrade-only; fresh installation is Debian 12 amd64 only.

## CD2.2 candidate-2 regression evidence update (2026-12-15)

The user supplied a complete regression log from macOS 26.4.1 Intel (Darwin x86_64, Python 3.13.2), executed from the extracted Debian 12 amd64 candidate-2 archive. The log records 104/104 passing Python tests: BBR 11/11; CD2.2 security 9/9; certificates 7/7; installer integration 10/10; management upgrade 9/9; Mihomo ML-KEM 1/1; network optimization 4/4; pre10 transactional upgrade 19/19; pre8/QR 10/10; DNS manager 24/24. Installer metadata shell checks passed 3/3, pre9 CLI shell checks passed 3/3, and Python syntax compilation passed for 25 files.

The standalone bootstrap shell and bootstrap CLI checks were skipped because `bootstrap.sh` is not part of this package. `git diff --check` was skipped because the extracted package directory is not a Git working tree. This is user-supplied macOS evidence for the extracted candidate-2 archive, not native Debian 12 or Oracle Linux 9 host testing. Earlier build-container limitations remain historical evidence for that separate environment and do not negate this later macOS run.


## CD2.2 corrected source verification — 2026-12-15

The user-supplied 77-file source snapshot was checksum-verified and reviewed in an isolated workspace. The initial snapshot exposed a stale `vpn_dns.py` payload pin and release identifier; CD2.2 corrections now set release identity `0.1.0-pre10-phase-cd2.2`, pin the corrected module bytes, and recognize exact previous CD2/CD2.1 component hash sets. The CD2.1 compatibility fixtures cover both the manager-pinned historical hash and the actual fresh-installer hash observed in the source.

The corrected transactional upgrade suite passed 22/22. It includes idempotency, partial-write rollback, interrupted recovery, protected component preservation, platform eligibility, exact legacy pre9 helper matching, and direct upgrades from recognized CD2/CD2.1 component metadata. This is fixture-based verification only; it is not a live RackNerd or Oracle upgrade.
