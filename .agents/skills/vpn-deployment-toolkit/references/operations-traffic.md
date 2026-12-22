# Production operations, multi-VPS traffic and quota

Source authority: docs/COMMAND-REFERENCE.md, docs/OPERATIONS-CD4.5.md, docs/CD4.7-FINAL-ACCEPTANCE.md, docs/CD4.8B-QUOTA-RESET.md, docs/CD4.8AB-FINAL-ACCEPTANCE.md. Check actual version/help and installed runtime hash before selecting commands. All alias/privilege examples are placeholders; run only the needed command. Explicitly separate Mac/operator vs root on VPS. Label inspect, sample, private credential display, and state changes.

## Audit before changing

Mac from verified checkout, existing key-only aliases; use actual root/sudo mode:
```bash
bash vpn-toolkit.sh --audit --target managed-vps:sudo --target legacy-vps:root
```
Local root audit: sudo bash vpn-toolkit.sh --audit. To derive an installation/migration proposal from private audit JSON, use --plan --audit-file PATH; plan makes no changes. Keep audit file mode 0600 (umask 077, new non-overwriting path), inspect exit/completeness. A host can have plain xray/sing-box/nginx and a traffic addon with no management CLI. Never install fresh Toolkit to solve PATH/not found. Check actual /etc/vpn-deploy/scripts/vpnctl and ownership/path if managed, otherwise inspect native service status, listeners and config. Avoid printing full logs or secrets.

Managed VPS inspect:
```bash
sudo vpnctl version
sudo vpnctl status
sudo vpnctl health
sudo vpnctl config-test
sudo vpnctl ports
```
version reports management vs original deployment, status informative, health exit code authoritative for its scope (SSH advisory only). Legacy IPv4 reserved fallback may be reported missing by ports helper; don't expose it. Logs (private): sudo vpnctl logs xray 60, or sing-box/nginx/vpn-cert-renew. Config/credentials/URLs may disclose sensitive material; only show redacted necessary fields. Native inspection: systemctl status xray sing-box nginx --no-pager; ss -lntup; nginx -t. Inspect listener and recent journal rather than restarting. Planned restarts (sudo vpnctl restart xray/sing-box/nginx) interrupt relevant sessions; config-test first, separate approval and health after. A quota block can intentionally stop engines.

Certificate maintenance on managed VPS: systemctl status vpn-cert-renew.timer --no-pager; sudo vpnctl logs vpn-cert-renew 60. sudo vpnctl renew is a change, may reload services; maintain lock and check exact new cert chain/time/scope. Legacy manual VMISS uses actual acme.sh cron mechanism; do not create redundant renewer or force concurrent publishing. See architecture-certificates.md for DNS management. Recovery-development.md for safe backup.

BBR: sudo vpnctl bbr status (inspect), enable/disable/restore are mutations with explicit approval. Standalone vpn-bbr-update.sh has status/enable/disable/restore and DEFAULT no-arg action enables, not inspect. Check kernel support, available algorithms, existing sysctl and qdisc settings; preserve conflicting/unsupported states with warning; secure backup and exact restore; validate native state/persistence. TCP BBR does not change UDP quota or QUIC controller. Avoid tuning arbitrary MTU/qdisc/SSH. Current setup default enables supported conflict-free BBR, auto preserves. Check actual config.

SSH PQ: from Mac verified checkout:
```bash
bash vpn-toolkit.sh --ssh-check managed-vps legacy-vps
```
Require complete, publickey_authenticated, warning=false, exit_status=0, all approved PQ KEX and pass true. Live ML-KEM or SNTRUP761. Inspect local SSH version, supported and effective KEX (ssh -V, ssh -Q kex, ssh -G ALIAS), server native effective sshd -T, config Include ordering, crypto policy and live negotiation. If already compliant, stop. Never suppress the warning or weaken host-key/authentication controls. Read docs/CD4.9-SSH-PQ.md for exact approved wrapper compatibility, private backups and rollback. For a separately authorized policy mutation, keep an original authenticated session and verified independent console, capture baseline, validate syntax and effective settings (only KEX may change), reload only SSH, independently verify new public-key hybrid login, and use console/held session to restore if unsuccessful. Do not change FIPS/global policy or managed/unowned conflicting settings; no automatic rollback on connection loss is guaranteed. A standalone host needs no CLI installation.

## Traffic accounting — do not conflate backends

- CD4.5: existing optional meter and quota gate; monthly first day UTC; five-minute sampler and hourly publisher (minute 07 UTC). Status reads saved ledger, not fresh sample. Usage header on-disk match not live HTTPS proof. Armed/unblocked policy can stop both engines on threshold; SSH/subscription remain intended available. Existing live accepted below allowance; production exhausted/reboot/rollover remain unproved. Do not lower quota/clocks, stop meter or start engines manually to simulate block.
- CD4.7: counter-only existing reviewed Debian 12/13 layouts, private isolated nft dependencies, one-minute sample/five-minute publisher, configurable monthly day/timezone, no hard quota enforcement. Status samples counter ledger (not pure inspect). Publishing verifies loopback TLS; slight current-ledger/published delta normal. Existing CD4.5 is refused, not migrated. New CD4.9 fresh combined uses counter-only backend/recognized variants, including Oracle native nft and private-CA publisher.
- Both meter client-facing VPN ports' transport bytes (headers/retransmissions/unwanted attempts may count); no SSH, fallback/subscription ports; not per-user payload, provider-billed usage or account-wide inbound/outbound allowance. No provider usage import. Decimal GB=1e9 bytes, GiB=2^30. Do not infer exact provider headroom or imply local reset changes provider billing. Calendar values confirmed by operator, not inferred from platform or local timezone.
- Preserve actual backend and quota policy, no automatic migration or quota arming. Recognize runtime hash and current installed variant before executing.

## Unified fleet operations from Mac (CD4.8B / CD4.9)

From verified source, existing aliases with correct privilege mode:
```bash
bash vpn-toolkit.sh --traffic status --target managed-vps:sudo --target legacy-vps:root
bash vpn-toolkit.sh --traffic publication-status --target managed-vps:sudo --target legacy-vps:root
```
Actual CD4.5-only reset eligibility check is read-only/non-sampling:
```bash
bash vpn-toolkit.sh --traffic reset-check --target managed-vps:sudo
```
**Separate authorized reset change** selects EXACTLY ONE explicit target:
```bash
bash vpn-toolkit.sh --traffic reset --target managed-vps:sudo --confirm-reset
```
Inspect result and independently verify private old-usage archive and unchanged billing/calendar/quota policy; immediate zero counters may grow after new traffic. Does not zero raw kernel counters, reset provider or release engines. CD4.5 eligible armed/unblocked or coherent blocked state with matching current month and ownership; refuses unclear resume/partial state, exhausted-but-unblocked, pending boundary and drift. CD4.7 no gate release/reset-check. Only separately approved publish AFTER reset succeeds:
```bash
bash vpn-toolkit.sh --traffic publish --target managed-vps:sudo --confirm-publish
```
May sample and gracefully reload Nginx; verify client refresh and actual HTTPS header. CD4.5 live_tls_verified=false means not verified, not proof of a TLS failure. Avoid forced renew/publish concurrency (managed lock, legacy best-effort process check).
CD4.5-only separate blocked and under-allowance release:
```bash
bash vpn-toolkit.sh --traffic release --target managed-vps:sudo --confirm-release
```
Never implicit on reset; check gate/recovery journal and native reconciler eligibility; may resume only previously active eligible enabled services. Do not run on unblocked or CD4.7. Native production blocked-release remains a deferred test; use disposable hosts.

New combined managed source may stage local vpnctl traffic status/publication-status/reset --confirm-reset/publish --confirm-publish commands. Local helper not retroactively installed on existing hosts by source merge. CD4.5-only commands aren't available on counter-only path. Direct existing CD4.5 (root) python3 -B /opt/vpn-toolkit-traffic/usage.py status, quota.py status; original usage.py publish --apply samples and may reload, original no manual zero reset. Do not delete ledger/table or use CD4.7 as replacement. Existing supported quota.py enable/reconcile/release/disable --apply are separate disruptive operations per current CD4.5 operation guide.

## Optional CD4.7 existing compatible meter/publisher installation

Use private real policy outside Git, mode 0600 (example config/fleet-policy.example.json), not fictional quota. Read-only --prepare-traffic --fleet-policy PATH, inspect audit/plan/eligibility. Only compatible recognized layout, recovery backup and explicit approved single target: --install-traffic --fleet-policy PATH --target ALIAS --confirm-install. Verify real delta, reset archive/calendar. Separate approved --install-subscription-traffic --fleet-policy PATH --target ALIAS --confirm-publish after reviewing Nginx layout and renewal lock. Omitted target can select all policy targets; avoid unintended bulk changes. CD4.7 private dependencies need their own security update review. Never run installer as status. No CD4.5 migration; no universal in-place quota policy/calendar change.

## Trouble cases

- SSH no connection: existing key/known host/alias/privilege and independent console; no host-key bypass.
- Engine offline: inspect config/listeners and quota gate journal first; no restart as default.
- Usage flat: verify actual client node and generate normal traffic, then controlled sample/read timer journal.
- Header stale: verify correct publisher edition, live or on-disk proof, timer and ledger vs published difference; refresh subscription client. No credential exposure or disabling TLS on failure.
- Renewal stale: inspect timer, chain/key/SAN, expiry and private journal; don't force repeated issuance. Check lock/ownership before any action.
- Provider vs meter mismatch: compare scope/timezone/direction and historical untracked bytes; local reset doesn't alter provider allowance.
