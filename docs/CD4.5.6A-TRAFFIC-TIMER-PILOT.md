# CD4.5.6A — Oracle automatic subscription metadata pilot

## Accepted baseline and rollout

Operator-reported: CD4.5.5C2 local and external HTTPS metadata acceptance passed on 2026-12-19; all eight VPN protocols and Shadowsocks UDP relay verified; 158,867 bytes displayed against a decimal 10 TB allowance. The operator subsequently reported that the existing subscription works in the client. This is not an independently observed GUI screenshot.

This additive operator harness installs the exact immutable CD4.5 timer setup, three modules and five unit files on the Oracle ARM64 pilot only. It pins the archive and previous acceptance helpers. It refuses a changed accepted ledger, meter generation, certificate or protected runtime baseline, foreign units, quota policy or gates. No new source/runtime release is issued by this overlay. The installer can cause a systemd daemon reload and the publication service can gracefully reload Nginx, replacing workers; a brief interruption is possible. The VPN engines and SSH are not stopped or restarted. Do not run concurrently with maintenance or other administrative traffic/renewal actions. A 15-minute renewal and month-boundary window is required.

The two installed persistent timers run the released sampler every five minutes (UTC) and the publisher each hour at :07 UTC (systemd scheduling tolerance applies). The sampler uses the released quota reconciliation entry point, but without the explicit policy file it does not perform quota enforcement. The publisher samples again, then updates the three existing authenticated location headers only when their values change. A manual start of each exact new oneshot verifies the installed runtime before returning success; actual *scheduled* invocations require a follow-up audit. The meter startup service remains static and inactive until a future separately authorized enforcement stage. No quota policy or engine gate is installed. No RackNerd changes.

The pilot preserves the original accounting history, including lack of any retroactive usage before initialization. Sampled usage resets on the first sample of the new UTC month. The sample delta straddling the boundary is assigned to the new month; in routine operation this is normally at most one sample interval, but a delayed job or outage can extend the uncertainty. A vanished/recreated meter or restart can lose unsampled transport bytes; discontinuities require review. This is a client-facing transport-byte meter, not provider billing or an exact provider-limit mechanism. Usage displayed in clients only updates when the client refreshes its profile after publication; decimal allowance and client unit formatting can differ.

Evidence is root-only, including exact Nginx bytes and protected-file checksums. Never share it or private client profiles. The runner preserves a sanitized log and checksum locally. An incomplete rollout may leave timers active; inspect the private evidence and service status before retrying, altering quota, or removing anything. The released installer attempts a scoped setup rollback if its own transaction fails. The outer acceptance gate deliberately does not blindly revert a completed installation on an unrelated verification failure.

## Execution

Run from the Mac with the original CD4.5 archive, prior A/B/C1/C2 harnesses and the new runner and timer harness in the same directory (environment overrides documented in runner). For repository use the named standalone files or those overrides. Confirm ENABLE ORACLE DISPLAY TIMERS only after checking the target and maintenance window. The local wrapper verifies all six pinned inputs and stages a private root copy. It does not need to access client credentials on the Mac.

After a pass, allow at least one scheduled hourly publication and one subsequent sample, then collect actual scheduled invocation evidence. Refresh the existing subscription to see the current published amount. Do not enable live enforcement or roll out RackNerd before review.

## Verification status

Local non-mutating helper tests, source extraction and patch verification are performed in the delivery build; actual production systemd setup, scheduled timers, header refresh, and post-rollout native acceptance remain to be performed by the operator. No commit/push or VPS actions by the builder.
