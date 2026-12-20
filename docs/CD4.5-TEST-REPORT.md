# CD4.5 development candidate — historical verification report

This is the original development snapshot; subsequent native and production gates are recorded in [CD4.5 final acceptance](CD4.5-FINAL-ACCEPTANCE.md). The statements below about pending gates describe the state on the report date.

**Date:** 2026-12-18 (Asia/Shanghai).
**Base:** published CD3.3.8, merged commit 35d13bdc9108a0de0920c34987d085d6d044c8c2, tree c2590425d9f10fb7daa8f278397f83579de15a2e.
**Scope:** optional reusable operations and traffic quota tooling. Not a new management payload or deployment version. No production or GitHub operation taken.

## Automated checks performed

The isolated build environment is Debian 13 x86_64, unprivileged. The original selected fixture suites passed, and the final expanded CD4.5 suite passed independently:

| Python suite | Passed |
|---|---:|
| Platform support | 36 |
| BBR | 11 |
| CD2.2 security | 9 |
| Certificates | 11 |
| Installer integration | 22 |
| Management upgrade | 9 |
| Mihomo ML-KEM | 1 |
| Network optimization | 4 |
| pre10 upgrade | 34 |
| VPN DNS | 55 |
| Selected pre8 non-QR | 7 |
| REALITY deadline | 1 |
| CD4.5 tools (final suite) | 35 |
| **Selected total** | **235** |

Bash syntax and Python compilation (38 files) passed. Bootstrap, installer metadata and pre9 CLI shell suites passed. The new tests use fixture config, mocked service and nftables calls, temporary files and mocked clock/network data. They cover counting direction and scope, counter generations and resets, UTC turnover, quota changes, malformed ledgers, duplicate table/ownership refusal, marker and journal recovery, threshold and eligible resume, manual release, stale sampling, Nginx header shape/rollback/idempotency, renewal result classification, snapshot comparison, client metadata and ZIP checksums/safety. They do not demonstrate actual native service control, nftables, HTTPS, certificate operations, encryption transfer, or recovery restoration. The systemd calendar expressions were parsed locally; this is not unit-runtime validation.

The full QR-dependent regression gate was not executed: qrencode and zbarimg are unavailable. Neither nft nor nginx is available here. No actual packet counters, host firewall changes, systemd service starts/stops, Nginx reloads, DNS changes, ACME issuance, provider traffic or GUI rendering were exercised. Existing installer, management runtime scripts, lock and config bytes are unchanged.

## Required next gates

- Repeat the selected fixture suite (expected 235 cases) on Oracle Linux 9 ARM64; repeat the complete suite (expected 238 cases if all existing QR tests run) on Debian 12 amd64 using an ordinary account. Review exact runner results.
- Use an isolated native test instance to establish correct client-facing nftables accounting with real TCP and UDP, no SSH/subscription/upstream counting in the standard flow, correct native SELinux labels, firewall compatibility, lost-table recovery, timer and Nginx behavior, quota threshold, reboot while blocked, UTC reset and eligible restart. Test failed steps and recovery. No artificial exhaustion on production.
- Validate actual header on all three HTTPS profiles and the GUI card on Clash Verge Rev; other client display support remains unverified. Native encrypted recovery/restore drill and actual new-certificate renewal remain separate.
- Existing Oracle CD3.3.8 management upgrade needed a targeted component-state.json SELinux type correction; do not claim that the base upgrader has been corrected by CD4.5. No fresh CD3.3.8 install on a clean Oracle VPS has been certified. Both production VPSs passed prior eight-node client acceptance after management upgrades.

## Meter qualification

The monthly quota is transport-level bytes on selected client-facing ports, not authenticated per-user bytes or provider billing. Failed connection attempts can count and can exhaust the quota. Five-minute sample/checkpoint enforcement is not a hard byte cap. Reboot, delayed sampling and clock/month boundaries can introduce accounting error. An accounting failure may prevent new enforcement until a later successful sample. The add-on is opt-in and has not been enabled on either production VPS.

**Development candidate only.** Do not install any new operational services or arm quota until native acceptance and explicit per-host approval.
