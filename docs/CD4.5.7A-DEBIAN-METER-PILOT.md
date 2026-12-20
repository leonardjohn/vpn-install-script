# CD4.5.7A — Debian accounting-only rollout

## Prior acceptance (operator-reported)

2026-12-19: Oracle CD4.5.6A exact installed systemd runtime accepted, then CD4.5.6B scheduled audit passed. The sample timer triggered at 09:15 UTC and the publication timer at 09:07 UTC; the corresponding services completed successfully. Persisted upload/download were 1,656,771 / 12,202,945 bytes and published upload/download were 1,651,554 / 12,197,854 bytes, with configured decimal 10 TB display allowance. All three authenticated TLS profile GET/HEAD bodies and metadata passed, wrong-token/root 404 had no usage metadata, native counter continuity and protected production PIDs, firewall, SELinux Enforcing and disabled quota policy were verified. Actual production enforcement, provider-billing agreement and UTC rollover remain unverified. This is sanitized operator evidence, not a builder-observed VPS test.

## Debian stage

This additive harness uses the same immutable CD4.5 runtime archive and pinned native preflight and Oracle accounting pilot adapter as the preceding accepted stages. It explicitly permits Debian 12 AMD64 only. It rechecks the actual production deployment, interface, services, transport listener ports, Nginx configuration, counter-only transaction dry run, certificate lock, certificate validity, absence of existing traffic state, and space for recovery. It creates and verifies a new private recovery archive of the existing deployment and its protected baseline. The archive contains sensitive runtime files and remains on the VPS.

After explicit approval, the only live feature change is the dedicated counter-only nftables meter table and the private ledger. Initial usage is zero; usage before initialization is not recovered. A first native sample is persisted and verified, even if idle counters remain zero. Existing non-meter nftables tables, protected runtime, service PIDs, manual DNS and certificate must remain unchanged. No subscription metadata is published; no timers, policy, gates, firewall-service operations, production service starts/stops/reloads, or Oracle actions. The scope is client-facing VPN-port traffic in both directions, not the hosting provider's billable transfer. The configured allowance is display-only; not a provider cap. The period resets on UTC month boundaries.

If interrupted, do not repeat initialization, delete the meter table or assume rollback. Retain the private evidence and inspect first. Avoid concurrent operations and certificate renewal or UTC month rollover; the preflight refuses insufficient safety windows. A checksum/structure-verified recovery archive is not a rehearsed restore.

## Operator use

Download the new runner, adapter, integration patch, report and checksum ledger beside the original release ZIP and prior preflight/Oracle meter harnesses. Verify the ledger, invoke the Mac runner with a Debian root SSH alias, external interface and allowance in bytes. Confirm INITIALIZE RACKNERD ACCOUNTING if appropriate. The launcher pins all four inputs and stages private copies on the VPS. The script verifies the host OS/architecture and installed release again, and refuses an occupied meter state. The local evidence log is sanitized; do not share root-only archives, config or raw logs.

Follow-up: separately verify actual live VPN counter deltas, first authenticated header publication and both background timers, then a scheduled execution audit. Keep enforcement disabled pending separate acceptance. Existing Oracle scheduled display remains installed, untouched.

## Builder verification

9/9 local unit tests passed (Debian gate, Oracle refusal, allowance bounds, verified previous adapter loader, bad digest, unsafe modes and symlink refusal, unexpected inventory, root-only ledger metadata). Bash syntax and Python compilation checked. Additive patch checked against accumulated CD4.5.6B source. Runtime ZIP unchanged. Native RackNerd accounting-only rollout not yet performed by builder. No Git commit/push or VPS action by builder.
