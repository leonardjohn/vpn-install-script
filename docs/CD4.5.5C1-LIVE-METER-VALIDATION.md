# CD4.5.5C1 — Oracle live accounting acceptance

## Evidence carried forward (operator-reported, 2026-12-19 UTC)

- CD4.3.1: both Oracle and RackNerd completed scheduled post-upgrade certificate checks; current certificates and keys match, protected files unchanged, services healthy. Actual new certificate issuance is not yet demonstrated.
- CD4.5.3B isolated native counters and TLS metadata: PASS both targets.
- CD4.5.4A disposable native systemd quota lifecycle: PASS both targets (no real quota active).
- CD4.5.5A read-only production preflight: PASS both targets.
- CD4.5.5B Oracle live accounting-only init and sample: PASS. Owned counter-only table, private ledger, 10,000,000,000,000-byte monthly allowance, initial observed use zero, no counter discontinuity; no Nginx header, timers or enforcement enabled. Original production configuration, certificate, firewall tables and service PIDs unchanged. This is not a fresh install or a new release.
- RackNerd production add-on remains uninstalled.

## Scope and operator instructions

Use the independently pinned CD4.5 archive and CD4.5.5A and CD4.5.5B Python harnesses. The stage creates a private sampling session on Oracle, anchored to the existing pilot evidence. Only the existing usage ledger is sampled. It never initializes or removes an nftables table, publishes a header, installs a timer, changes a quota, changes an engine/service/firewall, or reads a subscription credential onto terminal output.

The native sample selects the existing owned table, reads its counters using nft list only, and calls the exact release ledger advance/store functions under the usage lock. Unlike the normal sample CLI this acceptance adapter deliberately refuses a missing table instead of allowing meter recreation. Both stages verify the exact plan, generation, current UTC month, native interface and counter continuity, production fingerprints and no enforcement/header state. A scheduled certificate check between the earlier pilot and the new test is allowed only if all other fingerprints remain identical. No renewal check may overlap the new paired test; require at least 15 minutes before the next scheduled renewal for the initial sample. A legitimate changed certificate, service PID or firewall configuration fails this strict comparison and needs a reviewed fresh baseline.

From the ordinary macOS account, verify the delivered checksums, then run the Mac wrapper with:

```sh
bash CD4.5.5C1-RUN-ORACLE-LIVE.sh oracle-host:sudo:enp0s6 10000000000000 \
  /root/vpn-cd455b-REPLACE_WITH_VERIFIED_PILOT_PARENT \
  sub.example.net reality.example.net 192.0.2.1
```

Use actual values from the validated deployment, not the example placeholders. Require the exact existing Clash Verge Mihomo core; the wrapper extracts only the hash-pinned client acceptance member from the CD4.5 archive. Explicit confirmation is required before the first remote sample. Three verified HTTPS profile downloads, eight live node egress checks, and the Shadowsocks UDP relay check run in the temporary isolated core. Both directions of the native aggregate counter must increase, and ledger deltas must exactly equal native counter deltas from the fresh before sample. Other concurrent legitimate VPN traffic may contribute to those aggregate deltas; this is not per-node attribution or a provider billing reconciliation. The previous isolated native harness validated the count/exclusion rules individually.

The private local evidence directory contains redacted terminal logs and SHA256SUMS. The original client acceptance helper retains credentials and subscription URLs in a separate mode-0700 Mac directory; never upload those files. The VPS session JSON contains protected hashes and private baseline details; keep on VPS. The wrapper does not transfer backups or private profiles into logs.

If a check fails, do not reinitialize, remove the table, publish headers, or arm quota. If client tests fail, the wrapper still attempts to collect the second sample but the final result is REVIEW REQUIRED. A successful pass does not establish actual subscription GUI rendering; publication and GUI refresh are the next separate gate.

## Provider semantics

Configured subscription allowances are 10 TB (10^13 bytes) Oracle and 7 TB (7*10^12 bytes) RackNerd (decimal settings selected by operator). Oracle's public free outbound egress allowance is not a per-VPS client-facing transfer meter. RackNerd's dashboard reports provider use (7,000 GB shown as 6.84 TB); its billing period and byte/direction definitions are not established by the toolkit. UTC month reset is toolkit policy, not necessarily provider policy. First partial month only includes traffic since initialization. Provider billing includes different scope and may include traffic excluded from the toolkit. Use verified provider usage dashboards for billing and consider a separate safety margin before enabling actual quota enforcement.

## Local verification

11/11 local guard tests pass; Bash syntax and Python compilation pass. Additive overlay is application-checked against the prior validation overlay and leaves runtime release bytes unchanged. Local tests are mocked where native state would be required; the paired real client/meter test has not run in this build environment. No Git commit, push, production deployment, Nginx change or service operation has been performed by the builder. Existing native reports above are operator-reported. This artifact is validation tooling, not a new production-certified package.
