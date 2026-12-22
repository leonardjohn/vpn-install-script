# VPN Deployment Toolkit — Command Reference

**Edition:** CD4.9 consolidated release candidate (December 21, 2026).
**Source baseline:** `dc31926c313ce1784a67a6f32c37209b396a23df` plus cumulative CD4.9 A/B/C/D update.
**Verification:** [Existing-fleet acceptance](CD4.8AB-FINAL-ACCEPTANCE.md); [CD4.9 candidate review and pending gates](CD4.9-FINAL-REVIEW.md).

Use this guide for day-to-day operations. It describes the commands that
exist in the accepted existing-fleet baseline and CD4.9 candidate source.
Publishing the source does not update any host. In particular,
the management command is **`vpnctl`**, not `vpnctrl`. There is no
`vpnctl reset-traffic` subcommand in this edition.

For agent-assisted planning, see [VPN Deployment Toolkit skill usage](SKILL-USAGE.md). The skill selects and explains these commands; it does not execute them or authorize a change.

## Repository credential scans (workstation only)

| Command | Scope |
|---|---|
| `bash tools/security/scan-secrets.sh --history` | Scan reachable history in a non-shallow Git clone |
| `bash tools/security/scan-secrets.sh --staged` | Scan staged changes before committing |
| `bash tools/security/install-pre-commit.sh` | Opt-in local hook; refuses existing hooks/custom path |

Requires Gitleaks. See [CD4.9-SEC1 repository protection](CD4.9-SEC1-REPOSITORY-SECURITY.md) for scope, first CI acceptance, owner settings and private finding review.

## Optional SSH security checks (CD4.9 + SSH-PQ1.1)

| Command | Scope |
|---|---|
| `bash vpn-toolkit.sh --ssh-check SSH_ALIAS [SSH_ALIAS ...]` | Live fleet check; read-only, no remote installation |
| `bash scripts/vpn-fleet ssh-check SSH_ALIAS [SSH_ALIAS ...]` | Equivalent repo-local fleet check |
| `sudo /usr/local/bin/vpnctl ssh status` | Local global effective configuration report |
| `sudo /usr/local/bin/vpnctl ssh check` | Configured hybrid KEX and active unit check |
| `sudo /usr/local/bin/vpnctl ssh pq enable --confirm-enable` | Explicit noncompliant-host-only policy mutation |
| `sudo /usr/local/bin/vpnctl ssh pq restore --confirm-restore` | Explicit managed-file-only policy recovery |

See [full SSH integration, exact wrapper compatibility and recovery](CD4.9-SSH-PQ.md).
SSH reporting in health is advisory; original core health semantics
remain unchanged. No automatic SSH policy change on fresh install or
existing CLI-only integration. The Mac fleet checker requires no server
upgrade.

## CD4.9 combined fresh deployment (candidate)

On a new disposable Debian 12/13 AMD64 or Oracle Linux 9 ARM64 VPS, from verified source:

```bash
bash install-vpn.sh --platform-check
sudo bash install-vpn.sh --check
sudo bash install-vpn.sh
```

The second command performs interactive preflight; the third requires
typing INSTALL after review. Unattended operation accepts a private
`--config` with explicit `--quota-bytes`, `--reset-day`, `--timezone`
and `--check` or `--confirm-install`. Read the
[CD4.9C platform scope, prerequisites and acceptance runbook](CD4.9C-ORACLE9.md)
before use. Existing hosts and unsupported platform combinations are refused.
CD4.9D adds an explicit IPv4/private-CA choice: no Cloudflare token,
separate verified external REALITY DNS target/SNI, public IP certificate
identity and pinned publisher trust. Use the
[IPv4 guide and example](CD4.9D-IPV4.md) for preflight and CA export/import.
Native acceptance is still pending; do not deploy on existing VPSs.
See the [combined platform/mode matrix and private configuration examples](CD4.9-FINAL-REVIEW.md).
`vpnctl ports` retains a legacy false negative for the deliberately
unused fallback in IPv4 mode; use `vpnctl health` and traffic status.

## CD4.8B unified traffic commands

From the Mac, change to your repository checkout first. Use explicit
existing SSH aliases/modes (no new VPS-side helper is required). The controller
identifies approved CD4.5 or CD4.7 runtime hashes without installing software
on the existing VPS. CD4.7 status samples; CD4.5 status reads the saved ledger.

```bash
cd ~/git/vpn-install-script
bash vpn-toolkit.sh --traffic status --target managed-vps:sudo --target legacy-vps:root
bash vpn-toolkit.sh --traffic publication-status --target managed-vps:sudo --target legacy-vps:root
# CD4.5 only: check reset eligibility without sampling.
bash vpn-toolkit.sh --traffic reset-check --target legacy-vps:root
bash vpn-toolkit.sh --traffic reset --target managed-vps:sudo --confirm-reset
bash vpn-toolkit.sh --traffic publish --target managed-vps:sudo --confirm-publish
```

Reset/publish are separate **Change** actions. Reset must target exactly one
VPS. CD4.5 reset is now gated for a recognized monthly VPN-port ledger:
display-only, armed/unblocked below quota, or a coherent current-month
block with both VPN engines inactive. It archives and rebaselines the
ledger under the existing usage lock, preserving policy, quota, expiry,
calendar, block marker and journal. Unknown or partial/resuming quota
state, pending UTC boundary, exhausted-but-unblocked and unverified gate
state are refused. Check-only does not sample native counters. CD4.7
keeps its original reset semantics.

**Manual reset does not release blocked engines.** When a CD4.5 VPS is
already blocked and below quota, a separate explicit release is available:

```bash
bash vpn-toolkit.sh --traffic release --target managed-vps:sudo --confirm-release
```

The existing native quota reconciler owns service release. It resumes
only eligible previously active/enabled engines that remain enabled.
The original first-of-month UTC automatic resume policy remains unchanged.
Do not use release on an unblocked VPS or CD4.7, or to test quota
exhaustion on production. See [CD4.8B acceptance and safety gates](CD4.8B-QUOTA-RESET.md).
CD4.5 publication check is on-disk only; CD4.7 verifies live loopback TLS.
After reset succeeds, publish when approved and refresh the client profile.
Live unblocked reset and archive checks passed on two CD4.5 hosts.
Live blocked reset/release and independent CD4.5 HTTPS/client verification
remain pending; see [final acceptance](CD4.8AB-FINAL-ACCEPTANCE.md).

New managed installs from this source stage a local helper. For CD4.9
combined fresh candidates (CD4.7 counter-only backend), use:

```bash
sudo vpnctl traffic status
sudo vpnctl traffic publication-status
# Only after deliberately choosing to reset this server:
sudo vpnctl traffic reset --confirm-reset
# Separate explicit publication after a successful reset:
sudo vpnctl traffic publish --confirm-publish
```

The local helper has the same backend gates as the Mac controller:
`reset-check` and `release` are CD4.5-only, not available on a CD4.9
fresh counter-only backend. Existing management installations are not
upgraded by this source. The historical `install-with-traffic.sh` wrapper
remains a narrow Debian 12 domain candidate; `install-vpn.sh` is the
expanded CD4.9 frontend. Neither has completed native fresh acceptance.

## Contents

- [1. Choose the right interface](#1-choose-the-right-interface)
- [2. Everyday server management](#2-everyday-server-management)
- [3. Subscriptions, node links and QR codes](#3-subscriptions-node-links-and-qr-codes)
- [4. CD4.7 traffic and manual reset](#4-cd47-traffic-and-manual-reset)
- [5. CD4.5 traffic and quota](#5-cd45-traffic-and-quota)
- [6. TCP BBR](#6-tcp-bbr)
- [7. DNS and certificates](#7-dns-and-certificates)
- [8. Installation, upgrade and audit](#8-installation-upgrade-and-audit)
- [9. Backup and recovery](#9-backup-and-recovery)
- [10. Troubleshooting](#10-troubleshooting)
- [11. Further documentation](#11-further-documentation)

## 1. Choose the right interface

| Command family | Run where | Applies to |
|---|---|---|
| `vpnctl`, `vpn-sub`, `vpn-dns` | On a VPS, normally with sudo or as root | Managed installations with those commands installed |
| `bash vpn-toolkit.sh --traffic ...` | On your Mac, from the verified source checkout | Recognized CD4.5/CD4.7 runtime, including eligible CD4.9 fresh variants |
| `bash vpn-toolkit.sh --audit / --plan / ...` | On your Mac, from verified source (except local root audit) | Release-specific audit/add-on gates; not a fresh upgrade |
| `bash install-vpn.sh ...` | On a new eligible VPS only | CD4.9 combined domain or public IPv4 candidate |
| CD4.5 `usage.py`, `quota.py` | On the VPS, as root | Existing CD4.5 traffic runtime on Debian 12 amd64 or Oracle Linux 9 ARM64 |
| Installer, upgrader, operations tools | The system specified for each command below | Supported platform and release-specific baseline only |

CD4.7 is additive monitoring and publication for the accepted managed pre6
Debian 12 and manually configured Debian 13 layouts. It is not a new
fresh-install release. It does not install the management CLI, migrate CD4.5
or enable enforcement. A legacy server can have working VPN services and
CD4.7 traffic monitoring without having `vpnctl`, `vpn-sub` or `vpn-dns`.
The managed CD3.3.8 deployments with existing CD4.5 traffic and quota use
their own tools. Never select a tool based only on the provider name or OS.

For SSH key-based access, use your existing alias:

```bash
ssh managed-vps
# or, from your Mac:
ssh managed-vps 'command -v vpnctl vpn-sub vpn-dns'
```

All example aliases, domains, quotas and paths are illustrative: replace them
with your approved private values. A root login needs no sudo. Do not copy
the entire guide into a terminal: run only the commands needed. Commands are
labeled **Inspect** (no intended configuration/service changes),
**Sample** (updates traffic ledger), **Private** (may reveal or write secrets),
or **Change** (may modify configuration, files, services, or remote DNS).
Network/configuration tests may generate normal access logs.

Find built-in usage without executing an operation:

```bash
vpnctl help
vpn-sub --help
vpn-dns --help
```

On the Mac:

```bash
cd ~/git/vpn-install-script
bash vpn-toolkit.sh --help
```

Do not reinstall to resolve a missing CLI. Inspect the deployment and use
the correct supported interface first.

## 2. Everyday server management

Run these commands on a managed VPS with the installed CLI.

| Command | Effect | What it does |
|---|---|---|
| `sudo vpnctl version` | Inspect | Management and original deployment versions |
| `sudo vpnctl status` | Inspect | Version, service status, certificate renewal timer and TCP policy |
| `sudo vpnctl health` | Inspect | Checks services, configs, listeners and BBR; nonzero on a detected failure |
| `sudo vpnctl config-test` | Inspect | Validates Xray, sing-box and Nginx configs |
| `sudo vpnctl ports` | Inspect | Compares expected ports and active listeners |
| `sudo vpnctl config` | Inspect | Deployment configuration with secrets redacted; keep output private |
| `sudo vpnctl logs` | Private | Recent Xray journal entries (60 by default) |
| `sudo vpnctl logs sing-box 100` | Private | Last 100 sing-box entries |
| `sudo vpnctl logs nginx 100` | Private | Nginx service journal |
| `sudo vpnctl logs vpn-cert-renew 100` | Private | Managed renewal service journal |
| `sudo vpnctl credentials` | Private | Displays actual client credentials |
| `sudo vpnctl restart xray` | Change | Restart Xray, disrupting its current sessions |
| `sudo vpnctl restart sing-box` | Change | Restart sing-box, disrupting its current sessions |
| `sudo vpnctl restart nginx` | Change | Restart Nginx (subscription and applicable TLS/fallback services) |
| `sudo vpnctl renew` | Change | Start the managed certificate renewal service |

Logs accept `xray`, `sing-box`, `nginx`, `vpn-cert-renew` and an optional
line count (1–9999). Restart accepts only the three listed VPN/web services.
Run a config test before a planned restart; check health afterward. A
CD4.5 enforcement block may intentionally stop both VPN engines: check
quota status rather than trying to bypass the gate. `status` is informational;
use `health` when you need a failure exit code.

On a legacy VPS without the management CLI, inspect the existing native
services instead (root or sudo):

```bash
systemctl status xray sing-box nginx --no-pager
ss -lntup
nginx -t
```

These are only inspection commands, not proof of a managed toolkit layout.

## 3. Subscriptions, node links and QR codes

On a managed VPS with `vpn-sub` installed:

| Command | Purpose |
|---|---|
| `sudo vpn-sub` | Interactive menu |
| `sudo vpn-sub urls` | URLs for Mihomo, Shadowrocket and v2rayNG |
| `sudo vpn-sub links` | All individual protocol links |
| `sudo vpn-sub links reality` | One protocol link |
| `sudo vpn-sub qr mihomo` | Subscription QR code in the terminal |
| `sudo vpn-sub qr hysteria2` | Individual protocol QR code |
| `sudo vpn-sub png shadowrocket /root/vpn-qr-new` | PNG in a new private directory |
| `sudo vpn-sub export /root/vpn-export-new` | Export profiles to a new private directory |
| `sudo vpn-sub export /root/vpn-export-qr-new --qr` | Export profiles and PNG QR codes |

The same arguments work via `sudo vpnctl subscriptions`, for example
`sudo vpnctl subscriptions urls` or
`sudo vpnctl subscriptions export /root/vpn-export-qr-new --qr`.

Supported profile selectors: `mihomo`, `shadowrocket`, `v2rayng`.
Protocol selectors: `reality`, `xhttp`, `anytls`, `hysteria2`, `tuic`,
`shadowsocks`, `trojan`, `vmess`. Use the full protocol names here, not
the shorter DNS service labels. `links` accepts a protocol or no selector;
`qr` and `png` accept either a profile or a protocol. Export destinations
must be new (choose a different name for every export). QR features require
the installed encoder.

**Private:** URLs, rendered profiles, links and QR codes contain access
credentials or subscription tokens. Do not post screenshots, commit exports,
or paste raw values into support messages. The commands do not rotate tokens.
The subscription usage bar is separate HTTP response metadata; retrieving a
URL or QR code does not publish usage.

## 4. CD4.7 traffic and manual reset

### Set up the Mac command context once per terminal

From a verified source checkout, use the private fleet policy that was used
for the approved CD4.7 rollout:

```bash
cd ~/git/vpn-install-script
umask 077
POLICY="$HOME/private-vpn/FLEET-POLICY.json"
```

Set `POLICY` to the actual existing file location, not the illustrative path.
Keep this policy outside Git, mode 0600, and do not replace approved billing
values with the example. The [example policy](../config/fleet-policy.example.json)
shows the schema: each target has an existing SSH alias, login mode
(`root` or noninteractive `sudo`), quota in bytes, monthly reset day and
confirmed IANA timezone. SSH uses existing keys and known host keys. Execute
as your ordinary Mac account; there is no need for local sudo.

### Check current traffic and subscription display

**Sample — updates the ledger with the newest counters:**

```bash
bash vpn-toolkit.sh --traffic-status --fleet-policy "$POLICY"
```

For only one target:

```bash
bash vpn-toolkit.sh --traffic-status --fleet-policy "$POLICY" --target managed-vps
```

**Inspect — actual loopback HTTPS subscription headers, no Nginx reload:**

```bash
bash vpn-toolkit.sh --subscription-traffic-status --fleet-policy "$POLICY"
```

Both status commands can take `--target ALIAS`; without it, they operate on
every applicable target in the policy. Check `complete` for the overall
result and for each target. Key fields:

| Field | Meaning |
|---|---|
| `meter_active`, `timer_active` | Meter and one-minute sampler are active |
| `upload_bytes`, `download_bytes`, `total_bytes` | Local client-facing transport volume |
| `quota_bytes`, `remaining_bytes` | Configured allowance and local remainder, in bytes |
| `next_reset_local`, `next_reset_utc` | Same next boundary in configured local time and UTC |
| `discontinuities` | Counter discontinuities; investigate increases |
| `publisher_timer_active` | Five-minute subscription publisher timer is active |
| `published_header`, `current_ledger_header` | Last published usage versus current ledger |
| `publication_verified_loopback_tls` | Verified actual HTTPS response on the VPS |
| `publication_current` | Whether the published values equal the latest ledger |

A false `publication_current` can be normal between sampling and
publication ticks. Verify that publishing progresses over successive timer
intervals and that TLS checks pass. The older CD4.7C status/reset output
may say `subscription_header_published: false`; use the CD4.7D
subscription-specific status instead. Refresh the existing subscription
profile (not merely a node latency test) in the client to see new metadata.

### Reset usage manually — one VPS at a time

**Change — clears the toolkit's local usage for the selected target.**
Only run when you intend to reset local accounting. Replace the alias with
the desired policy target. First capture traffic status above; then:

```bash
bash vpn-toolkit.sh --reset-traffic --fleet-policy "$POLICY" \
  --target managed-vps --confirm-reset
```

Check that the reset report is complete, upload/download/total are zero,
`manual_reset_archive` contains an archive filename, and the next reset
boundary is unchanged. A later sample may already show new traffic.

The runtime saves the preceding period/usage in a unique, root-only archive
under `/var/lib/vpn-deploy-traffic/manual-resets/`, samples pending deltas,
and rebases raw counters. It does not zero the kernel counters, change the
quota or change the regular billing reset date. Later status does not repeat
the archive filename; the reset report and archive are the evidence.

If a CD4.7D publisher is installed, update the client-visible value now
rather than waiting for its scheduled publication:

```bash
bash vpn-toolkit.sh --publish-subscription-traffic --fleet-policy "$POLICY" \
  --target managed-vps --confirm-publish
bash vpn-toolkit.sh --subscription-traffic-status --fleet-policy "$POLICY" \
  --target managed-vps
```

Only do this after the reset succeeded. Refresh the subscription in the
client. The publisher may gracefully reload Nginx if the usage changed.
It does not restart VPN engines. The same refresh command without
`--target` publishes to all configured targets.

**Important:** manual reset does not reset a provider's usage, import
pre-installation traffic, change charges, or change the provider's billing
cycle. Do not treat local remaining bytes as guaranteed provider allowance.
Measured traffic is packet/transport bytes, not authenticated user payload:
headers, retransmissions and unwanted traffic can count. SSH, ordinary
upstream traffic and subscription/fallback ports are outside the selected
scope. CD4.7 does not enforce the configured quota.

### Billing calendar

**Inspect** a proposed billing policy locally; this does not set it:

```bash
bash vpn-toolkit.sh --billing-cycle \
  --quota-bytes 200000000000 --reset-day 1 --timezone UTC
bash vpn-toolkit.sh --billing-cycle \
  --quota-bytes 1500000000000 --reset-day 20 --timezone Etc/GMT-8
```

These are examples of the accepted calendar models. UTC+8 fixed offset is
represented by `Etc/GMT-8` (the IANA Etc/GMT naming sign is reversed).
`--at UNIX_EPOCH_SECONDS` optionally evaluates a specific timestamp.
A decimal GB is 1,000,000,000 bytes; a GiB is 1,073,741,824 bytes.
Automatic rollover uses configured monthly boundaries, not the date of
manual reset. A sample crossing a boundary attributes its delta to the
new period; unsampled traffic may be lost during counter recreation.
The actual live automatic rollover is still unverified in this edition.
There is no general CD4.7 CLI operation to change an installed quota/timezone
policy in place. Do not edit the live ledger or installed policy to force a
change; review a compatible migration first.

### Installation on another reviewed existing VPS

For compatible existing deployments ONLY. Audit and prepare first; stop on
unrecognized layout, conflicts, or incomplete reports.

```bash
bash vpn-toolkit.sh --audit --target managed-vps:sudo --target legacy-vps:root
bash vpn-toolkit.sh --prepare-traffic --fleet-policy "$POLICY"
```

Preparation is read-only, not authorization to write. Some dependency and
native dry-run gates are intentionally deferred to the installation
transaction. Review [preparation](CD4.7B3-PREPARE.md) and
[meter installation](CD4.7C-TRAFFIC.md) before approving them.
After backup and explicit target review, **Change**:

```bash
bash vpn-toolkit.sh --install-traffic --fleet-policy "$POLICY" \
  --target managed-vps --confirm-install
```

Verify meaningful upload/download and manual reset behavior on that host.
After header layout and renewal coordination review, **Change**:

```bash
bash vpn-toolkit.sh --install-subscription-traffic --fleet-policy "$POLICY" \
  --target managed-vps --confirm-publish
```

Follow [subscription acceptance](CD4.7D-SUBSCRIPTION.md) and the
[consolidated acceptance record](CD4.7-FINAL-ACCEPTANCE.md).
The per-target flags avoid unnecessary changes to other VPSs; omitting them
for installation selects all policy targets. Do not rerun installation as
a maintenance/status command on accepted servers. CD4.7 uses private nft
dependencies, not a global nftables installation or service activation.
Existing CD4.5 state is refused, not migrated.

## 5. CD4.5 traffic and quota

Only for hosts with the **existing CD4.5** runtime and reviewed policy.
Do not execute these commands on CD4.7. Both editions use the same runtime
and ledger directory names but have different code and behavior.
On an existing CD4.5 timer-enabled VPS, run locally as root:

| Script and arguments (see full invocation below) | Effect |
|---|---|
| `usage.py status` | Inspect saved usage, next UTC reset and discontinuities |
| `usage.py header` | Inspect the current ledger header |
| `usage.py verify-header` | Inspect on-disk header; not live HTTPS |
| `usage.py sample` | Sample new counters |
| `quota.py status` | Inspect policy enabled, blocked state and allowance |

Full examples:

```bash
sudo python3 -B /opt/vpn-toolkit-traffic/usage.py status
sudo python3 -B /opt/vpn-toolkit-traffic/quota.py status
```

CD4.5 monthly accounting resets on the first of the month UTC.
The standard sampler runs every five minutes and the publisher hourly
(minute 07 UTC). A manual publish is a **Change** that samples counters
and may gracefully reload Nginx:

```bash
sudo python3 -B /opt/vpn-toolkit-traffic/usage.py publish --apply
```

The original CD4.5 CLI has **no manual zero-reset command**. The CD4.8B unified helper adds the quota-aware reset described above; native unblocked reset acceptance passed. The original CD4.5 `init` refuses an existing
ledger; do not delete the ledger/table or use CD4.7 to reset it. If an
allowance change is approved, the CD4.5 `configure --apply --quota-bytes
NEW_BYTES` (or `--quota-gib NEW_GIB`) changes allowance without resetting
usage. Publish separately. This is not a provider-side quota change.

The following are disruptive, separately approved CD4.5 operations, NOT
routine traffic queries. Read the complete
[CD4.5 operations guide](OPERATIONS-CD4.5.md) before use.

| Command syntax (installed `quota.py`, root) | Effect |
|---|---|
| `enable --apply` | Arm enforcement; a fresh sample can stop Xray and sing-box |
| `reconcile --apply` | Evaluate quota state and perform eligible gate/service actions |
| `release --apply` | Release an eligible block when under quota; may resume engines |
| `disable --apply` | Remove enforcement only after block/journal safely cleared |

Never force service starts or delete gate markers to evade an active quota.
Enforcement can interrupt VPN access; keep independent SSH/console access.
Initialize or retire meters, enable/disable timers, remove headers or
counters only with the ordered documented procedure; those are not manual
reset mechanisms. CD4.5 native acceptance and remaining gates are recorded
[in its final acceptance](CD4.5-FINAL-ACCEPTANCE.md).

## 6. TCP BBR

Use this on a managed VPS with a compatible installed BBR helper.

| Command | Effect | Purpose |
|---|---|---|
| `sudo vpnctl bbr status` | Inspect | Current TCP policy and kernel support |
| `sudo vpnctl bbr enable` | Change | Enable supported BBR policy |
| `sudo vpnctl bbr disable` | Change | Disable toolkit BBR policy |
| `sudo vpnctl bbr restore` | Change | Restore pre-toolkit state from its saved backup |

The older standalone `vpn-bbr-update.sh` has explicit `status`, `enable`,
`disable`, `restore` actions on supported root Linux hosts. Its default
action without arguments is enable, not status. Do not use it merely because
a legacy host lacks `vpnctl`: review support, existing TCP policies and backups.
BBR changes TCP congestion-control settings; it is not a bandwidth counter,
quota reset, or setting for UDP congestion control.

## 7. DNS and certificates

On a managed VPS with `vpn-dns` installed. DNS examples intentionally use a
fictional domain and the documented protected token-file path.

**Inspect:**

```bash
sudo vpn-dns status
sudo vpn-dns verify
sudo vpn-dns verify --token-file /root/.secrets/cloudflare/dns.env
```

Status reports the local registration; verify checks DNS resolution, with
optional Cloudflare ownership/value verification using the token. A token
file must meet the implementation's root ownership and mode 0600 checks.
Never include the token itself as a command argument.

**Preview (dry run):**

```bash
sudo vpn-dns register --provider auto --region auto --domain example.net \
  --token-file /root/.secrets/cloudflare/dns.env --dry-run
sudo vpn-dns update --token-file /root/.secrets/cloudflare/dns.env --dry-run
sudo vpn-dns configure --config /root/server.env --dry-run
```

These can perform discovery/API reads but do not apply proposed changes.

**Change — only after reviewing the namespace, ownership and dry run:**

| Syntax after `sudo vpn-dns` | Purpose |
|---|---|
| `register --provider auto --region auto --domain DOMAIN --token-file TOKEN_FILE` | Register toolkit-owned instance names |
| `update --token-file TOKEN_FILE` | Update owned records for the current public IP (optional `--public-ip ADDRESS`) |
| `configure --config CONFIG_FILE` | Apply registered hostnames to the specified config file with backup; not a live engine reload |
| `recover --token-file TOKEN_FILE` | Reconcile known interrupted DNS transaction; may change owned records |
| `unregister --token-file TOKEN_FILE --confirm` | Remove registered owned DNS records; can break connectivity |

Register also supports `--public-ip ADDRESS` and `--instance-id ID`.
Unregister supports `--dry-run` for review. Do not unregister shared or
active hostnames as routine troubleshooting. See the full
[DNS architecture](MULTI-VPS-DNS-ARCHITECTURE.md).

For certificates on managed hosts:

```bash
sudo systemctl status vpn-cert-renew.timer --no-pager
sudo vpnctl logs vpn-cert-renew 60
```

`sudo vpnctl renew` is a **Change**: invokes the existing certificate
renewal workflow, which may deploy renewed certificate files and reload
services. A successful timer or command is not proof of new issuance;
inspect validity and workflow records privately. Legacy ACME/cron hosts must
use their existing reviewed renewal mechanism, not this managed service.
CD4.7 publishing honors the managed certificate lock where present, but
legacy renewal coordination uses a best-effort active-process check. Do not
force legacy renewal and publication concurrently.

## 8. Installation, upgrade and audit

The CD4.9 combined installer is for a genuinely unused Debian 12/13
AMD64 or Oracle Linux 9 ARM64 VPS only. On that VPS from verified source:

```bash
bash install-vpn.sh --platform-check
sudo bash install-vpn.sh --check
# Explicit approval required; fresh test host only:
sudo bash install-vpn.sh
```

For unattended mode, use a private root-owned mode 0600 config outside
Git and explicit billing inputs; see [the consolidated runbook](CD4.9-FINAL-REVIEW.md).
The historical `sudo bash install.sh` (or `--config /path/to/server.env`)
is the core-only path, not the combined installer. Debian 13's staged
candidate is invoked by `install-vpn.sh`, not by manually setting
internal authorization flags. Do not use either fresh entry point to
replace an existing deployment.

For a supported existing managed baseline, review
[the management upgrade guide](PRE10-UPGRADE.md), perform preflight and
take a verified off-host recovery archive before authorizing:

```bash
sudo bash upgrade.sh
```

This is the existing release-specific management upgrader, not the CD4.7
traffic add-on. The historical `bootstrap.sh` is pinned to pre9.3, not
CD4.7; do not use it as a latest-version installer. If the installer stops,
inspect the cause; do not bypass platform, TLS, port or version checks.

**Inspect** from the Mac using existing SSH aliases:

```bash
bash vpn-toolkit.sh --audit --target managed-vps:sudo --target legacy-vps:root
```

Or run local inspection on the target as root from verified source:

```bash
sudo bash vpn-toolkit.sh --audit
```

To create a private audit file and derive a proposed plan on the Mac:

```bash
umask 077
bash vpn-toolkit.sh --audit --target managed-vps:sudo > "$HOME/vpn-audit-new.json"
bash vpn-toolkit.sh --plan --audit-file "$HOME/vpn-audit-new.json"
```

Choose a fresh output filename, check the audit exit status and completeness
before planning. The plan never installs anything. See
[audit](CD4.7A-AUDIT.md) and [planning](CD4.7B1-PLAN.md).
For supported CD4.5 managed deployments, the separate tools are:

```bash
# From Mac; omit --sudo for a root SSH alias.
python3 tools/audit/run.py --host managed-vps --sudo
# On the supported managed VPS:
sudo python3 -B tools/audit/health.py
sudo python3 -B tools/validation/upgrade-preflight.py
```

Audit output can reveal infrastructure details. Keep reports private.
Run the CD4.7 regression fixtures from the source checkout as an ordinary
user: `bash tests/run-cd47-tests.sh`. They are not live VPS tests.

## 9. Backup and recovery

The existing CD4.5 recovery helper is for the supported managed layout and
expects the managed services/renewal timer. It has not been established as a
full backup/restore procedure for the legacy Debian 13 or all CD4.7 layouts.
For those hosts, use a reviewed, host-specific off-host recovery archive
or provider snapshot and retain CD4.7 private transaction backups.

**Private — creates an archive only, no restore**, on a supported managed
VPS as root from verified source:

```bash
umask 077
python3 -B tools/backup/recovery.py create /root
python3 -B tools/backup/recovery.py verify /root/NEW-RECOVERY-DIRECTORY
```

Replace the second path with the directory printed by the first command.
Archive verification is not a restore rehearsal. A recovery archive contains
secrets and is not a complete filesystem or SSH-key backup. To encrypt it
locally on the VPS with installed GnuPG:

```bash
bash tools/backup/encrypt.sh /root/NEW-RECOVERY-DIRECTORY/vpn-recovery.tar.gz /root/recovery-new.tar.gz.gpg
sha256sum /root/recovery-new.tar.gz.gpg
```

Use a new output filename and record the digest independently. On the Mac,
use the fetch tool and an existing private 0700 parent directory:

```bash
python3 tools/backup/fetch-encrypted.py --host managed-vps --sudo \
  --remote-path /root/recovery-new.tar.gz.gpg \
  --sha256 EXPECTED_CIPHERTEXT_SHA256 --parent "$HOME/private-recovery"
```

Omit `--sudo` for a root alias. Follow the verification and recovery notes
in [CD4.5 operations](OPERATIONS-CD4.5.md); keep all secrets offline/private.

CD4.7 records meter installation backups in
`/var/backups/vpn-cd47c-UUID/` (actual directory in install report), and
publisher state/recovery under
`/var/lib/vpn-deploy-traffic/subscription-publisher/`. Manual reset archives
are not full recovery backups. On any interrupted transaction, inspect its
private journal and actual state before retrying. Do not manually flush
nftables or replace Nginx files. There is no universal one-command restore
or uninstall interface in this edition; production rollback, reboot
recovery and a full restore remain unproved for the CD4.7 rollout.

## 10. Troubleshooting

| Symptom | First step |
|---|---|
| `vpnctrl: command not found` | Correct spelling is `vpnctl`; check installed version/location. |
| `vpnctl: command not found` | Audit the host. Legacy/CD4.7-only installation may not include management CLI. |
| Fleet command cannot connect | Check `ssh ALIAS`, existing key/known host and approved login mode; for sudo target, verify `ssh ALIAS 'sudo -n true'`. |
| VPN endpoint fails | On managed host, use `vpnctl health`, `config-test`, `ports` and appropriate logs. Check CD4.5 quota status where applicable. |
| Usage stays flat | Confirm the client is actually selecting that VPS; make a normal VPN request and compare samples. Check sampler journal if flat persists. |
| Subscriptions show old usage | Check publisher status, compare published vs ledger header after five minutes (CD4.7) or next scheduled publication (CD4.5); refresh the client profile. |
| Reset appears nonzero later | New traffic may be counted immediately; inspect the reset report and next boundary. |
| Publisher reports drift or TLS failure | Stop and inspect private Nginx/renewal evidence, do not disable TLS validation or force rewrite. |
| Provider and toolkit figures differ | They meter different scopes; historical traffic and manual resets are not reflected at the provider. |
| Quota reached on CD4.5 | Check `quota.py status`; follow authorized quota release procedure. CD4.7 only displays usage. |

On a VPS with installed CD4.7 or CD4.5 timer services, inspect without
restarting anything:

```bash
sudo systemctl status vpn-traffic-sample.timer vpn-traffic-publish.timer --no-pager
sudo journalctl -u vpn-traffic-sample.service -n 60 --no-pager
sudo journalctl -u vpn-traffic-publish.service -n 60 --no-pager
```

Check missed/failed samples and repeated publication errors. If reporting a
problem, share sanitized status fields and error categories only. Redact
hostnames, IPs, tokens, private paths, credentials, raw logs and profile bodies.

## 11. Further documentation

- [CD4.9 consolidated review, platform/mode support and deferred native acceptance](CD4.9-FINAL-REVIEW.md)
- [CD4.9 IPv4/private CA](CD4.9D-IPV4.md) and [Oracle prerequisites](CD4.9C-ORACLE9.md)

- [CD4.8A/B final acceptance and remaining gates](CD4.8AB-FINAL-ACCEPTANCE.md)
- [CD4.8B quota-aware reset and explicit release](CD4.8B-QUOTA-RESET.md)
- [CD4.8A unified controls and combined fresh candidate](CD4.8A-UNIFIED.md)

- [README](../README.md), [platform support](../PLATFORM-SUPPORT.md),
  [upgrade](PRE10-UPGRADE.md), [security notes](SECURITY-NOTES.md)
- [DNS architecture](MULTI-VPS-DNS-ARCHITECTURE.md)
- [CD4.5 operations](OPERATIONS-CD4.5.md) and [acceptance](CD4.5-FINAL-ACCEPTANCE.md)
- [CD4.7 audit](CD4.7A-AUDIT.md), [plan](CD4.7B1-PLAN.md),
  [billing](CD4.7B2-BILLING.md), [preparation](CD4.7B3-PREPARE.md),
  [meter/reset](CD4.7C-TRAFFIC.md), [subscription publisher](CD4.7D-SUBSCRIPTION.md)
- [CD4.7 consolidated live acceptance and limitations](CD4.7-FINAL-ACCEPTANCE.md)

The acceptance records distinguish operator-reported live tests from
fixture/mocked tests. CD4.7 has passed installation, meaningful traffic,
manual reset, automatic publication and client-visible bandwidth display on
the two approved layouts. Actual monthly rollover, production reboot,
live failure rollback, provider billing parity, full restoration and safe
coordination of concurrent legacy renewals are not established.
