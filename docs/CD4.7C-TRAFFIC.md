# CD4.7C — isolated VPN port meter candidate and manual reset

> Superseded as an acceptance record by [CD4.7 consolidated acceptance](CD4.7-FINAL-ACCEPTANCE.md). This document describes the original phase and its instructions/limits.

This additive candidate targets the previously audited GCP managed pre6 and VMISS
legacy Debian 13 deployments. It installs a **counter-only** runtime and a
one-minute sampling timer. It does not upgrade the core toolkit or alter Xray,
sing-box, Nginx, certificate renewal, existing firewall policies, SSH, or
subscription files. It does NOT publish Subscription-Userinfo headers or enforce
quotas. The Nginx subscription-header adapter/renewal review is still required
(GCP canonical candidate; VMISS customized-header and service-layout candidate).
The legacy adapter validates the audited inbound tuples and live socket owners
without claiming the sing-box service's effective command path matches.

## One command from the Mac

Verify outer SHA256SUMS and inner MANIFEST before invoking the bundle outside
your Git working tree. Use the ordinary operator account; SSH will use existing
keys and strict pre-existing host key verification, with noninteractive sudo
on GCP. No GitHub credentials or new SSH keys are needed.

```bash
umask 077
set -o pipefail
bash vpn-toolkit.sh --install-traffic --fleet-policy FLEET-POLICY.json --confirm-install | tee CD4.7C-INSTALL.json
```

Runs sequentially for both aliases, re-audits each, refuses changed package or
listener baselines, snapshots existing iptables and private stateless nft rules,
and creates a root-only recovery journal under /var/backups/vpn-cd47c-UUID.
The approved three packages (libjansson4, libnftables1, nftables) are downloaded
from the target's configured APT repository metadata with authentication
required, pinned to the current candidate versions, checked for package name,
version and amd64 architecture, then extracted into the private runtime
directory. This is not global dpkg installation: package maintainer scripts are
not run and the default nftables service is not installed/started/enabled.
No apt update, global upgrade/removal, service mask, firewall restore or
ruleset flush. The private dependencies are not managed by system-wide apt
security updates; a future toolkit maintenance release must update them.
An unavailable or changed repository/package baseline is a safe stop.

Only after the private nft binary runs, the owned table is confirmed absent,
and the native `nft -c` dry run succeeds, an atomic, counter-only table is created.
Other stateless rule objects are compared before/after, and system package
and active VPN service status are rechecked. The runtime is installed under
/opt/vpn-toolkit-traffic; private ledger and ownership record are under
/var/lib/vpn-deploy-traffic. Only a new vpn-traffic-sample.service and
vpn-traffic-sample.timer are enabled. Existing CD4.5 traffic installations
are refused, not migrated. The sample checks listener ownership, SSH/fallback
exclusions and interface before reading counters, reconstructing only its
owned table when needed. Reboot recovery begins when the timer and verified
listeners are available; traffic before sampling after reboot can be missed.
Changes to ports, interface, rule shape, or configuration require review.

The installer automatically attempts to remove **only its own** table and
units/files on a caught failure; a missing ownership record or changed signature
causes it to stop rather than delete unknown firewall state. Backups remain.
Abrupt power loss, termination, SSH disconnect or an incomplete rollback is
not proof of successful recovery. Read the private transaction journal and
do not blindly retry. A verified already-installed matching release returns
current status and never resets the ledger or overwrites existing state.

## Status

```bash
bash vpn-toolkit.sh --traffic-status --fleet-policy FLEET-POLICY.json
```

Status takes a serialized fresh sample, updating the ledger. Verify by creating
ordinary VPN client traffic on each server and sampling status before and after;
both direction totals should reflect the measured packet bytes. These are
client-facing VPN transport bytes, not provider billing counters; they include
packet overhead and exclude SSH, fallback and subscription endpoints. Previous
provider usage is not imported. A delta spanning a billing boundary is attributed
to the new period (not retroactively split), and unsampled traffic may be lost on
counter recreation.

## Manual reset (explicit confirmation; exactly one named target)

```bash
bash vpn-toolkit.sh --reset-traffic --fleet-policy FLEET-POLICY.json --target legacy-vps --confirm-reset
bash vpn-toolkit.sh --reset-traffic --fleet-policy FLEET-POLICY.json --target managed-vps --confirm-reset
```

Run only the command for the server you want to reset. The operation shares the
timer's exclusive lock, samples pending byte deltas, archives the original ledger
and sampled totals with the replacement ledger in a root-only unique file under
/var/lib/vpn-deploy-traffic/manual-resets, then atomically commits zero local
upload/download and a new raw-counter baseline. The raw kernel counters are not
reset. The next scheduled monthly reset, quota and timezone remain unchanged.
A subsequent sample counts only new deltas. Archive-write failure prevents the
reset; a failed replacement can leave an archive without a committed reset.
Manual reset does not affect provider billing, and will not modify any client
subscription headers in this candidate. Reset is never invoked by install/status.

GCP: 200 GB, first of month at 00:00 UTC (operator-selected calendar assumption).
VMISS: 1500 GB, twentieth at 00:00 fixed UTC+8 (Etc/GMT-8).
These are toolkit policies, not independently verified provider billing rules.

## Acceptance boundary

Executed offline fixture/mocked transaction tests, including actual extraction
of synthetic .deb archives without maintainer script execution. No real package
download, native nft kernel rule application, systemd activation, actual VPS
rollback, production traffic or header publication was exercised here. The
native target checks are mandatory and the generated release is a candidate for
operator-supervised installation. Do not use quota enforcement until actual
meter/headers/timers are accepted, and do not change the existing RackNerd or
Oracle deployments.
