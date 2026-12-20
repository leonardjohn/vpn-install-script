# CD4.5 — Optional operations and subscription traffic tools

This consolidated review candidate is based on the exact published CD3.3.8 Git tree
`c2590425d9f10fb7daa8f278397f83579de15a2e`. The installed management
component identity stays **0.1.0-pre10-phase-cd3.3.8**. CD4.5 identifies
the development source/tooling distribution, not a new deployed management
version. No existing installer, upgrade transaction, engine configuration,
binary pin, credentials, DNS registration, certificate helper or subscription
body generator is modified. The optional tools do not run as part of install
or upgrade.

See [final acceptance](CD4.5-FINAL-ACCEPTANCE.md) for tests completed on the two production hosts and the remaining unverified gates. The phased wrappers pin the original CD4.5 ZIP, not the consolidated source archive.

## Operator tools

All paths and SSH aliases in examples are placeholders. Keep actual hostnames,
credentials, backup directories, raw logs and private SSH configuration outside
the public repository. Review a verified source tree before running tools with
root permissions. The following are intended for Debian 12 amd64 and Oracle
Linux 9 ARM64; the client acceptance wrapper targets ordinary macOS users.

| Utility | Purpose | Mutation boundary |
|---|---|---|
| tools/audit/health.py | Local root host, management, certificate/timer, services, ports, SELinux, DNS presence and network audit | Read-only |
| tools/audit/run.py | Run the reviewed audit over an existing SSH alias | Read-only remote collection |
| tools/validation/upgrade-preflight.py | Invoke existing transaction preflight/snapshots in memory; no run() | Read-only, root |
| tools/validation/snapshot.py | Private before/after fingerprints, upgrade/idempotency/reboot comparisons | Read-only capture; operator controls private output |
| tools/validation/client-acceptance.py | HTTPS body checksums, 8 standard nodes, isolated Mihomo egress and SS UDP, optional usage header | Private local files; temporary client process only |
| tools/backup/recovery.py | Private tar with ACLs, xattrs, SELinux metadata, checksum and service/protected snapshots | Writes recovery directory only; no restore |
| tools/backup/encrypt.sh | GnuPG AES256 encryption and stream-decryption digest check | Creates new ciphertext only |
| tools/backup/fetch-encrypted.py | Download GPG ciphertext over configured SSH, compare independently recorded digest | Creates private local directory; no plaintext |
| tools/release/verify.py | Verify expected archive digest and exact source coverage without extraction | Read-only |
| tools/traffic/usage.py | VPN-port meter, monthly ledger, metadata header publication/removal | Explicit opt-in; writes private ledger; publish/remove gracefully reload Nginx |
| tools/traffic/enable-timers.sh | Install optional meter/publish timers after header acceptance | Explicit root --apply only |
| tools/traffic/quota.py | Arm monthly service gate, reconcile, status, release/disable | Opt-in; can stop/resume Xray and sing-box only |
| tools/traffic/port_meter.py | Owned nftables named counters (internal module) | Dedicated counter-only table; no ingress allow/drop rules |
| tools/traffic/disable-timers.sh | Stop the optional timers, let any executing job finish | Explicit root --apply only; no engine action |

Existing platform, binary, source-manifest, fixture and shell regression checks
remain in the original source. The full and Oracle selected test runners now
also include the CD4.5 fixture and validation-harness suites. The phased native and rollout wrappers through CD4.5.8C1 live under tools/validation, with fixture tests and corresponding docs/CD4.5.* reports. One-off corrective/recovery/Git wrapper commands that contain private deployment information are intentionally not copied verbatim: reuse the reviewed transaction, generic snapshots, and the tools above. The Git patch is intended for review
against the published main tree, not automated push/merge.

### Read-only audits

From an ordinary Mac user with an existing SSH alias:

```sh
python3 tools/audit/run.py --host my-vps --sudo
# omit --sudo when the alias already authenticates as root
```

Or on the VPS from the verified source:

```sh
sudo python3 -B tools/audit/health.py
sudo python3 -B tools/validation/upgrade-preflight.py
```

Health independently verifies reviewed CD3.3.8 component hashes when the
recorded version matches; other component versions are only checked for
metadata consistency. PASS on a timer run is not proof of actual new issuance.
A PENDING result when the last timer trigger predates the upgrade is expected.
The preflight wrapper is read-only, not a promise that invoking the upgrader
will be a no-op. The existing CD3.3.8 transaction remains unchanged.

### Capture private comparison evidence

From a root shell on the target VPS, start with `umask 077`:

```sh
python3 -B tools/validation/snapshot.py capture > /root/before.json
# independently authorized operator action, then:
python3 -B tools/validation/snapshot.py capture > /root/after.json
python3 tools/validation/snapshot.py compare /root/before.json /root/after.json --mode idempotency
```

Use `--mode upgrade` to compare protected files, service/boot and network
state while allowing management payload changes. Use `--mode reboot` only
after separately authorized maintenance, allowing PID/inode/timestamp changes
while requiring changed boot identity and unchanged protected/management bytes
and appropriate service state. No tool reboots a host, invokes an upgrade,
tests rollback on production, or restores a backup. A natural renewal can
legitimately change certificate fingerprints and PIDs and requires separate
review. Snapshot hashes and private paths are not public release evidence.

### Recovery

On the VPS as root, select an existing root-only parent such as /root:

```sh
python3 -B tools/backup/recovery.py create /root
# review reported newly created private directory:
python3 -B tools/backup/recovery.py verify /root/NEW-RECOVERY-DIRECTORY
```

The archive includes deployment, certificate, ACME, DNS, configured Cloudflare
token (domain mode), Nginx, toolkit binaries, service units and selected system
configuration. If the optional traffic add-on exists, its files/units are
included. It intentionally does not archive root SSH private keys or general
user home folders. The archive contains secrets; do not share it, extract it
into a public directory, or commit it. Tar creation verifies archive structure,
SHA-256 and before/after service and protected runtime snapshots.
This is not whole-filesystem atomicity or a restoration rehearsal.

Optional GnuPG encryption, with pinentry passphrase prompt (requires already
installed GnuPG):

```sh
bash tools/backup/encrypt.sh /root/NEW-RECOVERY-DIRECTORY/vpn-recovery.tar.gz /root/recovery.tar.gz.gpg
sha256sum /root/recovery.tar.gz.gpg
```

Record the ciphertext digest separately. On the ordinary Mac user, choose an
existing 0700 parent directory and run:

```sh
python3 tools/backup/fetch-encrypted.py --host my-vps --sudo \
  --remote-path /root/recovery.tar.gz.gpg --sha256 EXPECTED_CIPHERTEXT_SHA256 \
  --parent "$HOME/private-recovery"
```

Verify the decrypted content against the independently retained plaintext
digest with a streaming GPG decrypt and SHA-256, using a shell with pipefail.
This is a new optional GPG format; older AES-CBC .enc archives are not migrated.
Never put passphrases in argv, files or logs. A ciphertext checksum alone does
not replace secret storage, authentic encryption or a recovery rehearsal.

## Subscription traffic metadata (opt-in)

Clash Verge Rev documents the subscription response header
`Subscription-Userinfo`: upload/download/total are bytes; optional expire is
an actual subscription expiration Unix timestamp. The client displays usage
from response metadata; there is no need to edit its UI or add fake nodes.
Reference: https://clashvergerev.com/en/guide/url_schemes
and https://docs.kernel.org/networking/statistics.html.

**Accounting scope and enforcement:** monthly per-VPS quota; only traffic
on the selected external interface and configured client-facing VPN protocol
ports is metered. The dedicated `inet vpn_toolkit_usage` nftables table counts
INPUT destination ports and OUTPUT source ports for the eight VPN protocols
(TCP and UDP as configured). SSH, HTTPS subscription, local fallback, system
updates and ordinary upstream proxy connections are outside this port-based
scope. No existing firewall table, service, allow/drop policy or SSH setting
is edited. A counter-only base chain does not grant access denied by another
firewall chain. Rules cover IPv4 and IPv6 on the chosen interface. The meter
requires nftables support and prechecks its own table transaction; conflicts
are refused, not adopted. This must be tested against the host's actual
firewall configuration before production use.

**Important limitation:** these are transport packet bytes, NOT authenticated
per-user payload bytes or a provider billing counter. TCP/IP overhead,
retransmissions, attempted connections and scans reaching the hook can count;
a hostile flood could exhaust the quota and cause a denial of service. An
unusual unrelated flow using a configured VPN port can also count. Traffic
on another interface is not counted. If you need authenticated-user quota
instead, engine-specific accounting and a separate design are required.
The interface source is an optional display-only alternative which includes
all NIC traffic and is not eligible for enforcement.

The configured allowance is independent of VPS provider allowances. The ledger
begins at zero at opt-in (no invented historical usage). UTC calendar-month
reset is automatic. A counter reset, interface change or new nft table
generation is recorded as a discontinuity; traffic lost between checkpoints
cannot be reconstructed. A delta spanning a month boundary is allocated to the
new month. The normal sample interval is five minutes, but scheduling, failed
samples and traffic bursts can allow more than five minutes of overshoot; this
is an operational quota, not a strict byte-level cap. A failed sample does not
trigger a new stop based on stale data and must be investigated. When both
engines have been stopped by quota, new port probes do not increase the ledger.

Enforcement is separate and explicitly armed only after header and meter
validation. At or above quota, persist a private recovery journal and gate
marker, then stop only Xray and sing-box. Nginx (including subscription HTTPS),
SSH, certificate timer and other services remain available. A systemd condition
prevents ordinary engine starts while the marker exists; a meter dependency
ensures counters are established before gated engine starts. The meter unit
becoming inactive can also stop dependent engines. This is not a protection
against a root operator changing units or clearing the marker. A failure or
power loss during a transaction may require manual review; persistent marker
and journal support retries but cannot guarantee atomic stop/resume of two
services. On the first successful new-month sample, release the gate once under
quota and start only engines recorded as active and enabled before the stop
and still enabled. A separately disabled engine stays disabled. The operator
may raise the allowance and explicitly release early. The optional subscription
expiration field is genuine expiry only, not the monthly reset date.

### Candidate acceptance procedure (requires separate authorization for each VPS)

Do not deploy to both live servers first. Verify source integrity, confirm the
interface and quota definition, retain a private recovery archive, and choose
one host with a maintenance window. The meter is separate from the installed
CD3.3.8 management state; it does not require reinstalling or re-running
`upgrade.sh`. Existing /etc/nginx/conf.d/vpn-deploy.conf must use the exact
toolkit-generated token-protected aliases; customized layouts are rejected.
Review effective inherited Nginx response headers privately before opting in.
No plain-text token or private URL is printed.

1. Inspect `ip -brief link` and the default route to identify the actual NIC.
   Do not assume eth0 or enp0s6 on every provider.
2. As root from the verified source initialize once (example quota only, 50 GiB
   = 53,687,091,200 bytes; choose actual interface and quota):

```sh
python3 -B tools/traffic/usage.py init --source vpn-ports --interface IFACE --quota-gib 50 --period monthly --apply
python3 -B tools/traffic/usage.py sample
python3 -B tools/traffic/usage.py status
python3 -B tools/traffic/usage.py header
```

Initialization refuses an existing ledger. It creates the dedicated nftables
counting table and /var/lib/vpn-deploy-traffic, a private root-only directory;
it does not publish a header or enforce quota. Verify `nft -s list table inet
vpn_toolkit_usage` privately and make sure the selected interface and ports
are correct. Native Nginx and nftables tools must already be available; the
add-on does not install packages. Capture the initial private state. Monthly or lifetime accounting selection is explicit; the allowance can be
changed without resetting usage with `usage.py configure --apply --quota-gib NEW_GIB`
and published separately. Interface and period are not silently changed.

3. If the sample is correct, confirm the Nginx config is the canonical generated
   shape and the certificate service is idle, then explicitly publish:

```sh
python3 -B tools/traffic/usage.py publish --apply
python3 -B tools/traffic/usage.py verify-header
```

The tool locks the private ledger and takes the existing certificate-operation
lock non-blockingly. It injects only a single numeric add_header into the three
exact token-protected locations. It keeps the original config in a private
root-only backup, preserves existing mode/owner/xattrs, atomically replaces
the Nginx config, runs nginx -t, gracefully reloads Nginx, and tries to restore
the prior bytes and reload on a detected failure. An unchanged header skips the
reload. This is not a crash-safe multi-file transaction and native SELinux
label preservation/reload/rollback still needs execution on Oracle/Debian.
No VPN engine restart, credential rewrite, existing firewall-rule change, DNS
change, certificate issuance, subscription-body change, or quota enforcement
is performed by this publication step.

4. From the Mac, use a configured SSH alias, expected subscription and
   connection hostnames, and explicit expected public egress:

```sh
python3 tools/validation/client-acceptance.py --host my-vps --sudo \
  --subscription-host sub.example.net --server reality.example.net \
  --egress-ip 192.0.2.10 --subscription-port 8448 \
  --expected-usage-total 53687091200 --profiles-only
```

Remove --sudo for a root SSH alias. Use full acceptance (omit --profiles-only,
supply --mihomo with your existing executable if needed) for live eight-node
and SS UDP validation. The tool targets the existing standard eight-node port
plan and single shared domain-mode server; custom port plans, IPv4-only
certificate trust and other profile layouts require further extension.
The optional usage check performs verified HTTPS HEAD requests and checks the
header on each profile. The exact profile-body SHA checks remain in place.
The client acceptance script retains private profile URLs, bodies and logs in
a mode-0700 directory in the Mac user's home; never upload those files.
The actual Clash Verge GUI card must be checked by refreshing the profile in
the existing application after the independent acceptance passes. A valid
header alone does not guarantee every client displays it. Shadowrocket/v2rayNG
traffic cards are not certified by this candidate.

5. After the manual header and repeated client checks succeed, optionally
   install the five-minute sampler and hourly publisher:

```sh
bash tools/traffic/enable-timers.sh --apply
```

The script refuses pre-existing add-on paths/unit conflicts. It installs only
the separate root-only /opt/vpn-toolkit-traffic program and optional units;
systemd reload/enable operations apply to those units. Publication occurs
hourly at minute 07 UTC; current clients see the latest published snapshot
on their next subscription refresh. The timer may legitimately reload Nginx
when the header changes. It does not edit the original renewal timer.
Review effective unit/SELinux behavior on each native platform first.

6. **Only after native acceptance** and explicit approval of the real quota on
   this host, arm enforcement. Keep independent console and SSH access.
   Ensure the ledger is below quota unless an intentional stop is approved.
   The next fresh sample can stop both engines, so do not run this during an
   unapproved production maintenance window.

```sh
python3 -B /opt/vpn-toolkit-traffic/quota.py status
python3 -B /opt/vpn-toolkit-traffic/quota.py enable --apply
python3 -B /opt/vpn-toolkit-traffic/quota.py status
```

Do not test exhaustion on an active production server by deliberately setting
a tiny limit. Use an isolated native test instance first. Inspect sampler logs
locally (`journalctl -u vpn-traffic-sample.service`), meter discontinuities,
timer status, private gate/journal and external HTTPS. The audit health tool
will flag deliberately stopped engines; use quota status to distinguish the
expected block from a service fault. No expiry is synthesized by default;
the used/total bar updates when the client refreshes its subscription.

7. To stop enforcing and retire the feature, first ensure no quota block or
   journal remains. If blocked, either wait for the next successful monthly
   reset or, after separate approval, raise the allowance above current use
   and explicitly release. This can resume eligible engines. Then:

```sh
python3 -B /opt/vpn-toolkit-traffic/quota.py disable --apply
bash tools/traffic/disable-timers.sh --apply
# after both optional jobs are confirmed finished:
python3 -B tools/traffic/usage.py remove-header --apply
python3 -B tools/traffic/usage.py remove-meter --apply
```

If enforcement was never armed, skip quota disable. Removal of the header
restores only the owned directives, not unrelated historical config. Removal
of the meter deletes only the owned table if its shape matches; retains a
retired marker and accounting evidence and refuses subsequent sampling.
The disable script refuses active quota policy, journal, marker or unexpected
unit content. Backups, ledger and installed files remain for evidence.
Do not run the commands concurrently, remove markers/drop-ins by hand,
disable the existing certificate service, or reinstall a working VPN.
A detected error requires inspection, not repeated execution.

## Native verification open items

Candidate regression tests simulate Nginx commands and file writes; no live
Nginx or service operation was performed in the build workspace. Actual
Debian/Oracle audit, backup/encryption transfer, header publication, nft table creation/ownership/reset, quota block/resume/reboot, Nginx
rollback, timer installation and UI rendering need operator validation.
Native fresh-install, actual certificate rotation, rollback and reboot
acceptance for the base release are still separate gates.
