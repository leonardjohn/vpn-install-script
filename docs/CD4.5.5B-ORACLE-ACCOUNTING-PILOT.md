# CD4.5.5B — Oracle production accounting-only pilot

## Evidence and boundary

Operator-reported CD4.5.5A passed both production preflights on Oracle Linux
9.8 ARM64 and Debian 12 amd64. The exact native nft dry-run, existing port and
process ownership, Nginx config/header inheritance, certificate lock, Oracle
SELinux and no-existing-add-on checks passed. Services/PIDs, protected files,
firewall and interface baseline remained unchanged. Both local logs verified
under CD4.5.5A-PREFLIGHT.qV8KKDq0. Prior isolated counter and disposable
systemd validations (CD4.5.3B/4A) passed on both hosts.

This additive harness does not change the pinned CD4.5 runtime or the
installed CD3.3.8 management identity. No source commit or publication.
The worker is limited to Oracle Linux 9 ARM64; no second host in the rollout.
The previously accepted preflight and original release are pinned separately.
The launcher requires explicit operator confirmation before contacting the
host, and the worker requires explicit accounting-only authorization.

## Actual operations

1. Verify the source archive and exact 116 source manifest entries plus
   the pinned previous preflight. Re-run preflight against the chosen host.
2. Require at least 15 minutes before the next certificate timer check and
   UTC month boundary. Verify stable production baseline and an absent
   traffic add-on. The later init gate requires at least two minutes left.
3. Create a root-only recovery directory beneath /root, using the unchanged
   CD4.5 recovery helper. Archive protected deployment, certificates,
   binaries, existing configuration/SELinux metadata and Cloudflare token.
   Verify compressed archive and SHA-256 and before/after consistency.
   This archive contains real credentials and private keys; retain it
   privately. No archive is transferred off-host in this step. A backup
   is not a restoration rehearsal, and is not a whole-system snapshot.
4. Under the existing nonblocking certificate lock, recheck baseline and
   absence of any competing meter. Invoke ONLY the released usage.py init
   with source vpn-ports, selected NIC, explicit monthly allowance in bytes,
   and no expiry, then sample once. Init adds precisely the owned
   inet vpn_toolkit_usage counter table and /var/lib/vpn-deploy-traffic
   root-only state. Verify exact plan/ownership signature and initial zero
   usage baseline. Require persisted delta to match the native counter
   delta, with no discontinuity or rollover. Zero traffic is allowed while
   idle. Capture initial and sampled ledger privately. The displayed
   metadata is printed locally as numbers only; it is NOT published.
5. Verify unchanged existing tables individually (stateless hashes),
   SSH/VPN/Nginx/renewal service states and PIDs, runtime and management
   hashes, certificate pointer, network identity and tuning, Nginx config,
   and SELinux Enforcing/default contexts for the new private ledger.
   Confirm no timers, /opt add-on, policy, marker, or engine quota drop-in.

No Nginx reload, subscription header, quota enforcement, service action,
provider firewall change, existing host firewall-rule change, timer or
automatic service change. Only the dedicated counter-only table, root-only
ledger, private backup/evidence and temporary staging files are new.
The counter-only base chains do not override a drop decision in another
chain. See https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains.

This is the first production accounting operation, not production quota
enforcement or client display acceptance. The actual client-facing
measurement must be exercised and re-sampled, with separate explicit
header publication approval later. The original subscription content and
links stay unchanged. On the first month, only traffic occurring after
the initial sample is included. A reboot or counter recreation can lose the
unsampled interval; no timer or boot unit is installed in this phase.
Port-based transport packet bytes include some overhead and unsolicited
attempts; they are not provider billing or authenticated per-user bytes.

## Run from the Mac

Retain the exact original verified CD4.5 ZIP and previously downloaded
CD4.5.5A-TRAFFIC-PREFLIGHT.py in the same folder as the pilot files.

```sh
cd "$HOME/Downloads"
shasum -a 256 -c SHA256SUMS-CD4.5.5B.txt
# Replace host/interface and decimal byte allowance with approved values.
bash CD4.5.5B-RUN-ORACLE-PILOT.sh oracle-alias:sudo:enp0s6 10000000000000
```

Type INITIALIZE ORACLE ACCOUNTING only after reviewing target and quota.
The example is 10 decimal TB, not 10 TiB. Root-stage files are digest-verified
with bounded regular-file reads; no unverified archive script is executed.
A private local evidence directory contains redacted operator output; private
backup and full fingerprint files stay on the VPS. Upload staging may retain
copies of public source/test files only. The source-integrated launcher
supports VPN_TRAFFIC_PILOT_ARCHIVE and VPN_TRAFFIC_PILOT_PREFLIGHT overrides
for the exact already pinned files.

If STOP or REVIEW appears, do not retry init, flush rulesets, delete the
meter table or restore the archive automatically. A failure before init
may leave a new recovery directory; a failure during or after init may
leave an initialized or partial meter/ledger. The guard refuses already
present state; a separate ownership-aware inspection and, if needed,
operator-approved retirement/rollback are required. A concurrent genuine
renewal or firewall modification may produce a conservative failure.
Never deliberately exhaust a production allowance to test stopping.

## Local verification (build environment)

11/11 unprivileged guard tests passed: numeric allowance bounds, ownership
table partition, foreign/duplicate table rejection, protected comparison,
exact delta, ledger invariants, command allowlist and failure, pinned file
and symlink rejection, certificate window. Pinned original archive and
previous preflight verified; exact recovery modules extracted/imported.
Bash/Python syntax passed; actual wrapper cancelled before SSH with
noninteractive input. Additive integration patch checked alongside all
previous validation overlays. No real VPS backup, live nft table mutation,
SELinux runtime or production sample occurred in the build environment.
Native pilot execution remains pending.
