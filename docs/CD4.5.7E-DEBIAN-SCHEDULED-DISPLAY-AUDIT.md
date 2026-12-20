# CD4.5.7E — Debian scheduled display audit

The operator's 2026-12-19 CD4.5.7D production pilot passed explicit starts of the exact released sample and publish oneshots, with three HTTPS subscription bodies unchanged and 184875353 bytes reported in the usage metadata (7000000000000-byte monthly allowance). No engine restart, quota gate or existing firewall change was observed. Explicit starts do not establish automatic execution.

After both the five-minute sampling and hourly publishing timers have fired naturally, run the read-only audit from an ordinary Mac account. Keep the immutable CD4.5 ZIP and previously validated preflight, meter, live, header and timer harnesses; all exact digests are required. For a repository checkout, set VPN_TRAFFIC_TIMER_ARCHIVE to the absolute path of the original archive. Generic example (substitute your actual reviewed parameters):

    bash tools/validation/run-traffic-debian-timer-audit-mac.sh \
      debian-vps:root:eth0 7000000000000 \
      /root/vpn-cd457d-EXAMPLE sub.example.com reality.example.com

No manual starts of the sample or publish services before or during verification. The audit validates trigger timing strictly after rollout completion, matching successful oneshot execution, cadence, unit identities, continued meter/ledger integrity, bounded published counters, HTTPS authentication and bodies, production service PIDs and protected configuration. It does not sample, publish, install, restart, change firewall rules or activate quota. It stages verified scripts and writes private logs; the original accounting lock is opened without creation or truncation. Timing correlation is evidence consistent with scheduled execution, not immutable provenance of the service invocation.

PASS: both scheduled triggers verified. PENDING: wait for the next natural event (or lock release), then rerun only this audit. REVIEW: stop rollout and inspect privately; do not repeat installation or manually start timers to satisfy the gate.

Counters measure client-facing VPN traffic in both directions, not provider billing. Usage before initialization is not reconstructed. UTC month rollover and actual production quota enforcement require separate acceptance. Keep production evidence, private endpoints and recovery files out of Git.
