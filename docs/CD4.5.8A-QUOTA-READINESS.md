# CD4.5.8A — live quota readiness (read-only)

## Accepted prior gates (operator-reported, 2026-12-19)
Oracle and Debian both passed the native disposable quota lifecycle and live subscription display. Debian CD4.5.7E scheduled sample at 13:55 UTC (successful exit 13:55:01 UTC) and publish at 13:07:09 UTC (successful exit same second) passed the read-only audit. Persisted 580601255 bytes, published 532952550 bytes, configured allowance 7000000000000 bytes. All three HTTPS bodies and authenticated headers, denied unauthenticated requests, counter continuity, protected runtime, PIDs, modes and existing firewall verified. Oracle previously passed CD4.5.6B. Actual VPS measurement and timing are operator evidence, not rerun in the build environment.

## Admission only
From an ordinary Mac account with the verified original CD4.5 ZIP and previously validated preflight/meter harnesses, run the standalone launcher. For a source checkout set VPN_QUOTA_READINESS_ARCHIVE to the exact original ZIP. Generic example:

    bash tools/validation/run-quota-rollout-preflight-mac.sh \
      oracle-vps:sudo:enp0s6 10000000000000 \
      debian-vps:root:eth0 7000000000000

The gate does not activate quota, sample, set allowance, publish, start/stop/reload services, change firewall/SELinux or create a recovery archive. It stages exact hashed ZIP and scripts in a private root directory and collects checksum-verified local logs. No credentials or subscription URLs are emitted. Existing lock acquired read-only, certificate lock inspected; the audit may be refused while automatic jobs run.

Checks: exact installed modules and loaded five units; no quota policy/gates/journal or retired meter; no pending reload; active/enabled engines and reviewed service account/executable; no configured reverse stop propagation or stop hooks; root-private ledger; expected CD3.3.8 management components, interfaces, listeners, owned native meter and fresh UTC ledger; current projected usage including unsampled counter delta; canonical bounded subscription metadata; certificate validity and renewal window; scheduled successful runs; unchanged production baseline. First-activation admission requires at least 10% allowance and at least 1 GiB remaining, 15 minutes to renewal and UTC rollover, and no counter discontinuity. These are conservative gate criteria, not an alteration of the configured monthly quota. The static checks are not proof against every possible future systemd configuration or service failure.

PASS means readiness only. PENDING means wait for the next natural event or lock release and retry the audit; REVIEW means examine output before any activation. The next stage requires a fresh private recovery backup, a repeat of the readiness checks and separately confirmed single-host quota activation. No lowering of production quota to force exhaustion is planned. Stopping real engines affects VPN clients; keep direct SSH/console access and a second VPN available. Quota enforcement is sampled, not an instantaneous hard bandwidth cap, and may overshoot; provider billing scope differs. First month is partial; actual production threshold/resume/reboot and UTC rollover remain unverified. No changes to previous runtime ZIP.

Do not commit private production logs, backup content, endpoints or credentials. See the validation test driver for unprivileged fixture coverage.

## CD4.5.8A2 — legacy engine unit permissions

On both native systemd 252 targets, the CD4.5.8A1 read-only gate advanced past the loaded Xray stop-hook check, then refused the Xray fragment's ownership/mode. The previous audit did not display the actual mode or owner. The committed CD3.3.8 installer uses `umask 077` and creates both engine fragments through shell redirection, so a newly created unit may be mode 0600 rather than 0644. The original admission helper incorrectly required 0644 for these fragments.

CD4.5.8A2 accepts exactly root:root regular single-link files at either 0600 or 0644 for the two fixed engine fragment paths. All other mode checks remain exact. No chmod, chown, relabel, unit reload, or service operation is performed. The gate reports verified mode and retains digest, metadata, and inode comparisons across the audit. It still requires affirmative D-Bus empty stop-hook arrays on both units and refuses missing dependencies, arbitrary fragment paths, unreviewed drop-ins, and pending reloads. If installed metadata differs from the two reviewed modes, the gate still refuses; inspect privately instead of changing permissions to appease the test.

Local regression: 37/37 readiness fixture tests; 215/215 cumulative harness fixture tests. Both actual corrected target runs remain pending. This correction changes validation sources only, not the immutable original CD4.5 ZIP or deployed runtime. Do not enable enforcement until both readiness results are PASS.
