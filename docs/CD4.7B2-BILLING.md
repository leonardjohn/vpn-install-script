# CD4.7B2 candidate — configurable billing-cycle accounting

> Superseded as an acceptance record by [CD4.7 consolidated acceptance](CD4.7-FINAL-ACCEPTANCE.md). This document describes the original phase and its instructions/limits.

Published base: CD4.5 commit `1f9fffc56bc2c980e2a5abe252237d7cf2cb347f`,
Git tree `2543abd414e459135c6324529acfa3356b37ed20`. Additive continuation of
CD4.7A/B1. Existing CD4.5 traffic scripts, ledger schema 2, management and
installation/upgrade behavior are not modified.

The new pure billing module supports a positive byte quota, explicit day of
month (1–28; days 29–31 need a separate short-month policy), and confirmed IANA
timezone. The reset boundary is local midnight converted to UTC. It computes
both the current and next period start/end and respects DST offsets. A
nonexistent or ambiguous local midnight fails closed rather than silently
selecting an arbitrary instant. The exact provider timezone is required;
no provider timezone is inferred from server city, account country, VPS
system timezone, or a bare portal date string.

The new entry point previews the calculation without writes or SSH:
```bash
bash vpn-toolkit.sh --billing-cycle \
  --quota-bytes 200000000000 --reset-day 1 --timezone UTC
```

For any 20th-of-month policy, substitute the actual confirmed timezone:
```bash
bash vpn-toolkit.sh --billing-cycle \
  --quota-bytes 1500000000000 --reset-day 20 --timezone CONFIRMED_IANA_TIMEZONE
```

The second example intentionally has an unresolved placeholder; it will
reject that value. The operator chooses a timezone only after confirming the
provider's monthly reset timestamp. For testing use explicit UTC or a known
IANA timezone as a hypothetical case. Preview output explicitly sets
write and enforcement authorization false.

The new schema-3 **pure candidate** accounting functions start at zero from
a known counter observation (no invented prior provider usage), account
subsequent deltas, handle reset/different meter identity and counter
discontinuities, reset on the correct billing boundary and refuse a backward
clock. A delta spanning a boundary is attributed to the current period,
as in CD4.5, since cumulative packet counters cannot reconstruct the exact
split. The usage header never mislabels billing reset as subscription expiry.
The exhaustion predicate is only a calculation, not an engine stop/resume.

No runtime source adapter, native nftables install/table transaction, timer,
header publishing, schema-2 migration, or quota-service gate uses these
functions in this candidate yet. Production GCP/VMISS traffic accounting
still needs the dependency, configuration, backup and acceptance work.
Oracle and RackNerd are not rollout targets for this change.

## Why dependency handling remains separate

Debian's packaged nftables unit executes the configured system ruleset on
start/reload and flushes the ruleset on stop. Installing a userspace command
does not imply permission to activate or stop this unit. Inspect actual
package versions and service/firewall state, perform a dependency simulation,
confirm private recovery, and keep the system firewall separate from the
toolkit-owned counter table. Do not run a global firewall start/stop/flush to
make the VPN meter work. Source references:
- https://sources.debian.org/src/nftables/1.0.6-2%2Bdeb12u2/debian/nftables.service
- https://salsa.debian.org/pkg-netfilter-team/pkg-nftables/-/blob/debian/trixie/debian/nftables.service
