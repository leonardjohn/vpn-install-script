# CD4.7B3 — native traffic preparation candidate

> Superseded as an acceptance record by [CD4.7 consolidated acceptance](CD4.7-FINAL-ACCEPTANCE.md). This document describes the original phase and its instructions/limits.

This additive candidate continues the CD4.7A/B1/B2 lifecycle entry point,
based on published CD4.5 commit 1f9fffc56bc2c980e2a5abe252237d7cf2cb347f,
tree 2543abd414e459135c6324529acfa3356b37ed20.

## Run a single fleet command from the ordinary operator account

Use the verified CD4.7B3 standalone bundle outside the Git working tree.
The private `FLEET-POLICY.json` bundled for the operator is NOT in the
cumulative Git patch. It specifies only the two approved targets, existing
SSH aliases and modes, decimal quotas, explicit monthly reset days and IANA
timezones. Fixed UTC+8 uses `Etc/GMT-8` (the sign is intentionally reversed).
Other production VPSs are not included. Review the policy file before run.

```bash
umask 077
set -o pipefail
bash vpn-toolkit.sh --prepare-traffic --fleet-policy FLEET-POLICY.json \
  | tee CD4.7B3-READINESS.json
```

The one command sequentially repeats the audit, evaluates the explicit quota
and billing preview on the actual target, simulates a dependency plan,
checks engine config and service command identity, SSH/fallback exclusion,
and executes the standard Nginx configuration test/dump privately. It tests
the generated counter-only transaction with `nft -c -f -` only when the
userspace tool is present and the traffic table/add-on is known absent.
No native rule is actually applied. Nginx config testing may open configured
log files; it does not reload or edit the configuration. The nft syntax
check is not a rule application. No apt update, package install, service
activation, firewall flush, engine restart, backup, header edit, quota
arming, SSH key modification or remote staging is performed. Output contains
only bounded summarized facts; credentials, engine configurations, raw
Nginx dump and raw dependency/error diagnostics are not printed.

The output distinguishes a collected check from readiness, and always has
`apply_ready: false` and `write_authorized: false`. Exit 0 means collection
completed, not production clearance. Exit 1 indicates at least one failed
probe/target; remaining usable evidence and other targets are retained.
Exit 2 indicates an invalid policy; no connection is attempted.

The dependency plan only simulates package operations using existing apt
metadata. Even a clean simulation is not permission to install nftables:
package service activation/stop/reload must be prevented by a separately
reviewed install transaction. A missing nft executable cannot establish
kernel table absence. Engine command-path and inbound matching is
intentionally conservative and does not endorse alternative include paths.
A legacy Nginx subscription-location match is exploratory only. No guessed
token, port, renewal coordination or rewrite is approved by the scanner.

## Review tree and compatibility boundary

The cumulative patch contains new CD4.7 paths only; the original CD4.5
runtime, installer, management, existing ledger, meter, quota and certificate
implementation remain unchanged. The standalone bundle additionally includes
the exact, unmodified CD4.5 usage.py and port_meter.py modules for their pure
render/plan functions; there is no installation or usage-main invocation.
The older CD4.7A/B1/B2 documents describe their historical stages. Follow
this document for the current preparatory operation.

Real server acceptance is pending. The next write-capable candidate needs
this evidence, a verified recovery path and native package/transaction tests.
Enforcement remains a separate opt-in after meter, header and timer
acceptance. Portal usage is not imported into the new VPN ledger.
