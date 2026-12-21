# CD4.8B — Quota-aware manual reset and explicit release candidate

Date: 2026-12-21 (UTC+8 operator context).
Published baseline: `2b9c77ea5aa22ce0827531882ae9459ec2c79858`
(tree `152e13806892ce1272f0b779684e42c688cc4736`).
Previous CD4.8A candidate tree: `d5f5931f7d71444f7a5441bfacba5881be20046d`.
CD4.8A was not yet committed/pushed; the supplied cumulative patch is
against the published baseline, not an assumed new commit.

**Acceptance update:** See the [CD4.8A/B final acceptance record](CD4.8AB-FINAL-ACCEPTANCE.md) for the later operator-reported unblocked resets, archive checks and publication on both CD4.5 hosts. Live blocked release remains a candidate.

## CD4.8A live fleet status acceptance

The operator reported successful unified traffic and subscription status
queries on four existing hosts: managed Debian 12, legacy Debian 13,
CD4.5 Debian 12 and CD4.5 Oracle Linux 9 ARM64. CD4.7 was recognized on the
first two, CD4.5 on the other two; all reports were complete, both timers
active, counters showed no discontinuities, existing quota values and
billing calendars were retained. The two CD4.7 hosts passed loopback TLS
and wrong-token verification. A modest publisher/ledger delta between
ticks is expected. For both CD4.5 hosts the publication-status command
returned on-disk mismatch and did not run live TLS validation; separate
native timer inspection confirmed hourly publication, last service
`Result=success` and `ExecMainStatus=0`. These are operator-reported
status and scheduled-publisher checks, not new live CD4.5 TLS acceptance,
quota-reset, release, or fresh-install acceptance.

## Policy and command behavior

The CD4.8B controller retains the exact reviewed CD4.5 usage, port-meter,
quota, timer and service bytes, and the accepted CD4.7 meter/publisher
modules. No runtime deployment or replacement on existing hosts is
required. It sends the new controller over existing authenticated SSH
stdin, with strict host-key checking and a fixed command argument list.
It verifies the installed runtime file hashes before using them. No
private operator aliases, tokens or provider usage are in this package.

CD4.7 reset continues to delegate to its native counter-only runtime.
CD4.5 manual reset is now possible for a recognized monthly VPN-port
ledger in three coherent states:

| State | Reset behavior |
|---|---|
| Display-only, no quota policy or gate artifacts | Archive and rebase ledger |
| Armed, below quota, not blocked | Archive and rebase ledger; policy, gate drop-ins and native enforcement unchanged |
| Armed, coherently blocked, both VPN engines inactive, current UTC month | Archive and rebase ledger; block marker/journal and quota-policy bytes unchanged, no engine starts or stops |
| Orphan state, partial or resuming journal, unknown policy/drop-in, stale loaded unit metadata, inactive sampler/meter, retired meter, unsupported ledger, or pending UTC billing boundary | Refuse; investigate rather than force |

An armed-unblocked reset checks an actual new counter sample and refuses
if that sample has exhausted the configured allowance. Let the existing
scheduled quota reconciliation handle exhaustion. The check-only command
cannot know this without a fresh sample, and reports that limitation.
A blocked reset uses the original CD4.5 paused-accounting semantics:
when both engines are inactive, incoming packet attempts are not billed.
No raw kernel counter reset is requested. The native owned meter may
perform its normal recovery if an owned table needs recreation.

**Manual reset never releases a quota block.** The separately authorized
release command is available only for CD4.5, a coherent block, current
month, both engines confirmed inactive and usage strictly below quota.
It delegates to the original native `quota.reconcile(force_release=True)`
under the same exclusive usage lock and existing certificate guard.
Only native-recorded previously active/enabled VPN engines that remain
enabled are eligible to resume. It does not start SSH/Nginx or change
quota allowance, policy or billing day.

The pre-existing `next-utc-month` automatic rollover/resume policy is
unchanged. This means a manually reset blocked VPS remains blocked for
the rest of the current period unless an explicit release succeeds;
normal automatic resumption at the next monthly boundary remains a
separate existing policy action. This is not an indefinite administrative
hold across billing months. Boundary-crossing/manual operations are
refused until the regular sampler has settled the new period. A failed
authorized release can leave the native resuming journal for the next
scheduled reconciliation; it is not silently retried by the controller.

## Stage 1 — Non-destructive reset readiness

From a verified extracted source or reviewed checkout on the Mac:

```bash
bash vpn-toolkit.sh --traffic reset-check \
  --target managed-vps:root --target other-vps:sudo
```

Use actual existing SSH aliases/modes for CD4.5 hosts only. The command
checks saved ledger chronology, quota files, known native policy and
drop-in bytes, systemd loaded drop-in paths and daemon-reload state,
timer and meter service. It acquires the existing usage lock (as does
status), but does not sample counters, write the ledger, publish headers,
change gate state or call service start/stop.

Expected current armed/unblocked host result:
`complete: true`, `preflight.ready_for_reset: true`,
`preflight.quota_state: armed-unblocked`,
`preflight.quota_policy_present: true`, and
`preflight.fresh_counter_sample_taken: false`.
If refused, do not edit quota files, reload systemd, change firewall rules
or disable quota just to get past the gate. Review the failure separately.

## Stage 2 — Confirmed manual reset and publication

Only after reviewing readiness, preserving off-host evidence as needed
and explicitly choosing a single target to clear existing **local** usage:

```bash
bash vpn-toolkit.sh --traffic reset --target managed-vps:root --confirm-reset
```

The native usage lock serializes reset with normal quota reconciliation
and publishing. The controller samples the pending counter delta,
validates the state again, archives the original and sampled pre-reset
ledger and proposed replacement to a unique root-only JSON under
`/var/lib/vpn-deploy-traffic/manual-resets/`, then atomically stores the
zero-usage replacement rebaselined to the current counters. The archive
includes quota state and SHA-256 of existing quota policy/gate/journal
bytes. Its existence alone is **not** proof of completed reset: archive
creation precedes ledger commit. On incomplete results inspect the
archive, current ledger, and service/marker state before retrying.
It is not a universal restore function.

Check the reset report, including `reset_committed`,
`quota_files_unchanged`, `billing_period_unchanged`,
`engine_service_actions_requested: false`, and the archive filename.
A background sample may already contain new traffic in subsequent status.
The quota and scheduled calendar remain unchanged (CD4.5 monthly UTC).
Manual reset clears the toolkit's accounting, not provider-side usage,
billing or provider quota. Explicitly resetting can increase the local
allowance available for this period, despite historical provider traffic.

Publishing is a separate authorized command, not an implicit side effect:

```bash
bash vpn-toolkit.sh --traffic publish --target managed-vps:root --confirm-publish
bash vpn-toolkit.sh --traffic status --target managed-vps:root
bash vpn-toolkit.sh --traffic publication-status --target managed-vps:root
```

The original CD4.5 publisher samples before publishing and may gracefully
reload Nginx; it cannot clear the quota gate. On-disk match checks do not
prove independently served live TLS response values. Refresh the client
profile for actual display acceptance.

## Stage 3 — Separate explicit release, only if already blocked

Do NOT run release on an armed-but-unblocked VPS or any CD4.7 host.
Only after reviewing the block and fresh below-quota ledger:

```bash
bash vpn-toolkit.sh --traffic release --target managed-vps:root --confirm-release
```

The release checks the current quota files and exact native drop-ins,
requires the current UTC month, both engines inactive and usage strictly
below quota, updates one paused sample then calls the native quota
reconciler. It verifies that the policy bytes were preserved and the
marker and journal are gone. An incomplete release may already have
changed some services; inspect native journal and statuses before
retrying. Do not manually delete state or deliberately block a live
production host to test this behavior.

New fresh managed installs of this source stage the corresponding local
commands: `sudo vpnctl traffic reset-check`,
`sudo vpnctl traffic reset --confirm-reset`,
`sudo vpnctl traffic release --confirm-release`, and the existing
status/publication actions. Previously installed local vpnctl wrappers
are not updated; use the Mac dispatcher.

## Verification boundary

Execute `bash tests/run-cd48b-tests.sh` as an ordinary user. The new
fixtures call the original CD4.5 quota reconciler against temporary
ledgers and mocked services, including same-month blocked preservation,
separate release, disabled/masked engine exclusion, partial release,
next-month native auto-resume, orphan and stale state refusal, archived
deltas, and failure ordering. No real reset, actual VPN service release,
native reboot/rollover, provider parity or recovery was performed in the
development workspace. Subsequently, the operator completed native
CD4.5 unblocked reset acceptance on two hosts; see the
[final acceptance record](CD4.8AB-FINAL-ACCEPTANCE.md). Live blocked
release still needs a disposable test deployment.
CD4.8A's narrow combined fresh path remains a candidate. Debian 13 full
fresh support and the Oracle combined fresh path remain deferred.
