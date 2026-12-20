# CD4.5.5A — Production accounting readiness (read-only)

## Prior native evidence

Operator-reported CD4.5.3B (both native platforms) passed isolated kernel
counter, exclusion, ownership, ledger, recovery and TLS/header acceptance.
CD4.5.4A (both native platforms) passed actual disposable systemd start,
stop, enable/disable, quota marker, threshold, synthetic UTC rollover,
interrupted stop/resume, manual release, lock/stale-sample refusal and
cleanup. The expected UsageError while trying to disable a blocked quota
was part of the test. Production service states/PIDs, firewall, interfaces,
protected config and add-on paths were unchanged. Both collected logs
verified against checksums under operator-local CD4.5.4A-QUOTA.ibxJpwLG.
No native production accounting or quota has been activated.

## Purpose

This is an additive operator validation overlay, not a changed runtime
release. It pins the original tested CD4.5 ZIP:
4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b.
Verify all 116 manifest entries, then import only the exact archive-pinned
usage.py, port_meter.py and health.py from private root staging.

On both supported live servers, verify platform, installed CD3.3.8 component
hashes, original deployment identity, expected external NIC and IPv4
default route, eight standard VPN protocol listeners and process names,
subscription listener and loopback-only fallback. Refuse existing add-on
paths, traffic units, quota gate or named nft table. Run the exact
counter-only nft transaction with -c (check, no commit). Check in-memory
header roundtrip using the canonical three aliases and a placeholder
header (never published) with actual token kept in memory. Run nginx -T
without printing its dump; check the active included file matches disk
and conservatively refuse any pre-existing add_header/add_header_inherit
or headers-more directives in the complete dump. This prevents silently
suppressing inherited headers; a custom configuration needs separate
review, even if an unrelated header would not conflict. Check available
certificate-operation lock, certificate validity for at least 24 hours,
SELinux enforcing/context matches on Oracle, and space for a new root-only
recovery directory. Check production service state/PIDs, firewall,
interfaces, protected content, certificate pointer and add-on absence
before and after. Output deliberately excludes token, subscription URLs,
raw Nginx config, raw nft rules and private key material.

No production file, rule, header, unit, ledger, or quota is installed or
changed. The wrapper creates private temporary upload/root stage and
local logs. The root stage is deleted; uploaded copies of the public
source/harness may remain in the account-private upload directory.
Nginx configuration test opens referenced resources and certificate guard
briefly obtains a nonblocking lock; do not use during maintenance.
A concurrent renewal or production config change can cause a conservative
STOP. Review before proceeding; no automatic service action.

## Run from the ordinary Mac terminal

Retain the original verified CD4.5 ZIP adjacent to the standalone files.
Use existing SSH aliases and sudo mode. Example interface names below
are placeholders; use the interface confirmed on your actual VPS.

```sh
cd "$HOME/Downloads"
shasum -a 256 -c SHA256SUMS-CD4.5.5A.txt
bash CD4.5.5A-RUN-PREFLIGHT.sh host-a:sudo:enp0s6 host-b:root:eth0
```

The source-integrated launcher is tools/validation/run-traffic-rollout-preflight-mac.sh.
Set VPN_TRAFFIC_PREFLIGHT_ARCHIVE if the exact pinned original ZIP is elsewhere.
The launcher runs both requested targets and marks any failure. A failed
gate is not authorization to bypass the check.

## Local verification

15/15 unprivileged tests passed: environment/port constraints, domain-mode
requirement, effective include match, header inheritance refusal, route and
NIC constraints, listener owner and local fallback checks, missing UDP,
systemd not-found variants, and archive pin refusal. Exact archive extraction
and complete manifest verification passed. Python and Bash syntax and
additive integration patch application passed. The current build environment
did not exercise live Nginx, nft dry-run or production state checks. Native
CD4.5.5A results remain pending.

## Next gate

After successful review, capture and verify a fresh private recovery archive
on ONE chosen pilot VPS, then explicitly opt into metering only using its
operator-approved display allowance. Keep production enforcement unarmed.
Check redacted port-counter changes, unchanged existing firewall, service
PIDs and protected content, then separately authorize Nginx header
publication with exact rollback bytes and permission/context checks.
Verify all three external subscription headers and unchanged profile bodies,
all eight client protocols and the actual client's UI before timers or
the second VPS. Historical usage is unknown: start the meter at zero and
reset at UTC month boundaries. Port-based transport counts are not
authenticated payload or provider billing data. Do not enable enforcement
until the per-VPS quota and operational stop/resume policy are confirmed.

References:
- https://nginx.org/en/docs/http/ngx_http_headers_module.html
- https://manpages.debian.org/bullseye/nftables/nft.8.en.html
