# CD4.5.8B — controlled Oracle quota activation

## Prior evidence (operator reported, 2026-12-19)

Both targets passed CD4.5.8A2 in production with no mutation: both engine fragments root:root 0600, four affirmative empty stop-hook arrays per host, clean loaded units, no propagation hooks, owned counter table, fresh ledger, exact scheduled events, protected PIDs and unchanged firewall. Oracle persisted/projected 14,977,680 bytes of 10,000,000,000,000. Debian persisted 903,512,925 and projected 917,239,424 bytes of 7,000,000,000,000. Actual live enforcement was still disabled on both.

## Scope and commands

This launcher is only for the Oracle ARM64 deployment, existing 10 TB decimal monthly VPN-port allowance, and exact original immutable CD4.5 archive. From an ordinary Mac account with previously validated harnesses and the verified archive (set VPN_QUOTA_READINESS_ARCHIVE for a source checkout):

    bash tools/validation/run-quota-oracle-activation-mac.sh oracle-vps:sudo:enp0s6 10000000000000

Enter the exact confirmation only when ready. Maintain independent direct SSH/console access and a second working VPN. No production threshold experiment, clock change, quota reduction, RackNerd access, credential rotation or engine restart is authorized. The addon remains a sampled subscription quota, not a hard transfer or provider billing cap. Do not stop/restart the meter service while enforcement is armed: the reviewed systemd Requires dependency can propagate explicit stop/restart operations to the engines (systemd 252 systemd.unit documentation).

The launcher pins the original archive, preflight, meter pilot, A2 readiness gate and activation payload. It stages files privately, checks fresh readiness, creates and verifies a new root-only compressed recovery archive while the existing usage and certificate locks are held, compares before/after state, then releases both locks. It repeats full readiness after backup and verifies exact ledger delta, unchanged protected state, timer headroom (at least 90 seconds) and current quota headroom. The only mutation boundary is the exact installed quota.py enable --apply, outside both locks so the required meter oneshot can acquire the ledger lock. The call starts the dedicated meter service and installs the exact two drop-ins and policy with manager configuration reload; no explicit engine/Nginx/SSH service operations. Post checks validate the exact loaded policy, dependencies, stop hooks, original fragments, meter result, private metadata, counter continuity, existing header, PIDs, listener inventory, certificate and firewall. All private evidence/backup stays on the host except sanitized command log. The backup is not a rehearsed restoration; restoring an old ledger could discard later usage.

If any check before the mutation boundary fails, no enable attempted. If any step at/after the boundary fails or connection drops, inspect the private evidence and live policy/status first. Never blindly retry, disable, remove gates, restart meter, or restore the archive. A pre-mutation retry after inspection creates another private recovery archive. No auto-rollback is attempted across potentially partially completed production policy changes.

Expected PASS indicates policy armed and below quota, not proof of actual exhaustion. Observe the next natural five-minute sample with a separate read-only audit; do not manually trigger it. External client acceptance, actual threshold, reboot behavior, and UTC-month reset remain separate gates. Debian remains display-only until separately approved and verified.

## Operator-reported native result (2026-12-19)

Oracle activation passed (armed, not blocked). Persisted and projected usage
were both 14,977,680 / 10,000,000,000,000 bytes. The loaded policy and owned
drop-ins were verified; production service PIDs, protected runtime, existing
firewall and HTTPS header were unchanged, and SELinux remained Enforcing.
The recovery archive was privately retained; restoration was not rehearsed.
Natural post-activation reconciliation and isolated external client
acceptance are separate gates in CD4.5.8B1; actual production threshold and
UTC rollover remain separate unverified gates.
