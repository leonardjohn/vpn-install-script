# CD4.8A/B — Existing-fleet final acceptance

Date: 2026-12-21 (UTC+8 operator context).

## Scope and provenance

- Published base commit: `2b9c77ea5aa22ce0827531882ae9459ec2c79858`
- Published base tree: `152e13806892ce1272f0b779684e42c688cc4736`
- CD4.8A candidate tree: `d5f5931f7d71444f7a5441bfacba5881be20046d`
- Tested CD4.8B candidate tree: `f262e8e0d5882948d003964d974fc54acf34cde1`

This is a cumulative source update from the published base. The final
consolidation adds acceptance documentation only to the tested CD4.8B
candidate; executable, test, native runtime and service-unit bytes are
unchanged from that candidate. This document does not claim that the
update has been pushed or that an existing VPS has been upgraded.

## Operator-reported live results

The operator ran the candidate controller using existing key-based SSH
access to four previously deployed servers. All four final status and
publication-status reports completed successfully. Both timers were active
on each host, and all ledgers reported zero discontinuities.

| Existing deployment | Runtime | Traffic status | Manual reset | Subscription verification |
|---|---|---|---|---|
| Managed Debian 12 amd64 | CD4.7 | Pass | Native CD4.7 previously passed | Live loopback TLS, three profiles and wrong-token protection passed; header current |
| Legacy Debian 13 amd64 | CD4.7 | Pass | Native CD4.7 previously passed | Live loopback TLS, three profiles and wrong-token protection passed; small ledger/publisher delta |
| Managed Debian 12 amd64 | CD4.5 | Pass | CD4.8B armed/unblocked passed | Manual publish and on-disk header match passed; live TLS not checked |
| Managed Oracle Linux 9 ARM64 | CD4.5 | Pass | CD4.8B armed/unblocked passed | Manual publish and on-disk header match passed; live TLS not checked |

The legacy Debian 13 host retained its fixed-offset UTC+8 reset at
midnight on the 20th. The other three retained midnight UTC on the first.
No provider usage was imported; the usage values are toolkit accounting,
not verified provider billing. CD4.7 remains counter-only; the CD4.5
quota policies remain armed. Operator-specific aliases, quota amounts,
credentials and archive identifiers are deliberately omitted.

CD4.7 publication is periodic: a small change between the last published
header and the current ledger does not indicate a broken publisher.
Use the publication-specific action to assess CD4.7 headers; the older
nested runtime status field is not a live header check. CD4.5 status
reads the saved ledger; it does not take a new counter sample.
Both CD4.5 hourly publication timers previously reported successful
service exits. The subsequent manual publish reports matched the
on-disk header to the saved ledger. CD4.5's `live_tls_verified: false`
means the controller did not perform that verification, not a detected
TLS failure. A successful command is not proof of client display.

## CD4.8B live reset acceptance

Both CD4.5 hosts reported a ready, armed/unblocked quota state with no
pending quota transaction. Each was reset separately with operator
confirmation. The reported results established:

- Reset committed with zero upload/download immediately after reset.
- Prior traffic preserved in a unique manual reset archive; separate
  operator archive verification reported secure permissions and
  preserved usage.
- Quota policy SHA-256 unchanged; billing period, quota, next UTC
  monthly reset and automatic monthly resume policy preserved.
- No block marker, engine service actions requested, or quota
  transaction pending; sampler and publisher timers remained active.
- Separately confirmed manual publication completed; saved header
  matched the current ledger on both hosts.
- The final status showed new post-reset traffic on one host and zero
  recorded traffic on the other. It did not show a discontinuity.

A manual reset affects local accounting and the local remaining
allowance. It does not reset provider-side metering or billing. The
CD4.8B wrapper delegates CD4.7 reset to the earlier accepted runtime;
a new CD4.8B-wrapper reset on those CD4.7 hosts was not separately
executed in this acceptance round.

## Development verification

The CD4.8B candidate passed 341 selected Python fixture cases:
179 prior CD4.5/CD4.7, 30 unified-control, 22 installer integration,
34 management upgrade, 36 platform support, and 40 quota reset/release.
The pre9 CLI and installer metadata shell tests also passed. The
candidate tests used temporary ledgers and mocked service actions,
not production servers. Full repository regression was not run
because QR test dependencies were unavailable in the development
environment. The final documentation-only consolidation retains those
test results rather than claiming a new execution.

## Remaining gates

- Independently verify HTTPS subscription headers and client display
  after CD4.8B publication on each CD4.5 host. The operator has not yet
  reported these checks.
- Live blocked reset and separate explicit release are fixture-tested
  only; use a disposable test deployment for native acceptance, not an
  intentionally exhausted production allowance. Manual reset never
  implicitly releases blocked engines; the native next-month UTC
  automatic resume policy remains unchanged.
- Actual next billing-boundary rollover, reboot and recovery behavior,
  and provider-meter equivalence have not been newly verified.
- The narrow Debian 12 amd64 domain/fallback combined fresh installer
  remains a candidate pending native end-to-end acceptance. Full Debian
  13 fresh installation, Oracle combined fresh installation, IPv4-only
  combined installation, and custom-port combined installation are not
  asserted supported by this acceptance.

## Day-to-day operation

Use the Mac dispatcher with the existing SSH aliases and privilege
modes. No migration of existing CD4.5 or CD4.7 runtimes is required.
The local management command is `vpnctl`; local `vpnctl traffic`
commands are staged on new managed installs, not retroactively deployed
to existing hosts by this source update.

See [Command Reference](COMMAND-REFERENCE.md),
[CD4.8A unified control](CD4.8A-UNIFIED.md),
[CD4.8B quota-aware reset and release](CD4.8B-QUOTA-RESET.md),
and the [CD4.7 final acceptance](CD4.7-FINAL-ACCEPTANCE.md).
