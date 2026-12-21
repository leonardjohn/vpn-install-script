# CD4.8A — Unified control and fresh-install integration candidate

> Historical candidate. The CD4.5 reset limitations below are superseded by the
> [CD4.8B quota-aware reset and release candidate](CD4.8B-QUOTA-RESET.md),
> which also records the operator-reported four-host status acceptance.
> See [final acceptance](CD4.8AB-FINAL-ACCEPTANCE.md) for the subsequent live CD4.5 unblocked resets and remaining gates.

Base: public commit `2b9c77ea5aa22ce0827531882ae9459ec2c79858`, tree
`152e13806892ce1272f0b779684e42c688cc4736`. This is a candidate source
update, not a deployed upgrade or an assertion of new platform support.

## Scope

- A single fleet CLI works with recognized CD4.5 and CD4.7 runtime file
  identities, without installing any new software on existing targets.
- Fresh managed installations stage the controller with the existing
  `vpnctl` wrapper. The historical management upgrader and recorded core
  component versions are unchanged; it will not install this helper on
  existing hosts.
- An explicit new wrapper combines the original core installer, CD4.7
  counter-only transaction, and verified subscription publisher on a
  narrow Debian 12 amd64 domain/fallback baseline.
- The original CD4.7C installed runtime hashes, CD4.7D publisher hashes,
  CD4.5 counter/usage/quota code, service units, binaries, certificates,
  subscription body renderer, and existing release-specific management
  upgrade transaction remain unchanged.
- This is *not* automatic CD4.5-to-CD4.7 migration or a new quota-enforcement
  mechanism. Debian 13 fresh install, Oracle combined install, IPv4-only
  combined install, custom-port combined install, quota-enabled CD4.5
  reset, and native fresh acceptance remain later gates.

## Existing fleet — no management upgrade required

With verified source on the Mac, use the existing SSH aliases. Examples use
fictional aliases; select login mode root or noninteractive sudo to match
the existing SSH setup. Existing known-host verification is mandatory.
No billing policy file is needed just to query installed counters.

```bash
bash vpn-toolkit.sh --traffic status --target managed-vps:sudo --target legacy-vps:root
bash vpn-toolkit.sh --traffic publication-status --target managed-vps:sudo --target legacy-vps:root
```

Add additional `--target ALIAS:root` or `--target ALIAS:sudo` flags for
recognized CD4.5 hosts. Only explicitly named hosts are contacted.
The controller is sent through SSH stdin, executed in isolated Python mode,
and not installed on the host. Strict root-only directory/file checks and
byte-level expected hashes select a compatible runtime. Unknown, modified,
partially installed, or mixed CD4.5/CD4.7 runtimes stop without dispatch.
A host with an earlier/later runtime hash requires separate review; the
controller does not "repair" or overwrite it.

CD4.7 status samples and updates its existing ledger; CD4.5 status reads
the saved ledger under its existing lock without triggering quota service
actions. Check last sample time and timer activity. CD4.5 publication
status checks on-disk headers only; CD4.7 checks actual authorized and
negative loopback TLS responses through its existing publisher. These
are different evidence levels. A false on-disk/current-match may occur
between scheduled publications. No raw subscription URLs, credentials or
Nginx configuration are printed.

### Authorized write commands — one target for reset

```bash
bash vpn-toolkit.sh --traffic reset --target managed-vps:sudo --confirm-reset
bash vpn-toolkit.sh --traffic publish --target managed-vps:sudo --confirm-publish
```

Run publish only after verifying the intended reset succeeded. The native
publisher may gracefully reload Nginx. Reset never resets provider billing
and does not alter the monthly boundary. CD4.7 delegates to the existing
runtime; CD4.5 can reset only a recognized monthly VPN-port ledger with the
sampler active and **no quota policy, block marker, pending quota journal or quota gate drop-in**.
The new CD4.5 reset reads pending counters under its shared lock, writes
a root-only unique archive, then atomically commits a rebase; it does not
reset raw counters or change expiry, allowance or calendar. A later status
may already show fresh traffic. If an explicit reset is needed on a
quota-enabled host, stop and review a separately designed policy; do not
disable quota merely to bypass this gate. The existing enforceable CD4.5
deployments are consequently eligible for status and publication but not
manual reset in this candidate. Do not delete gates or ledger files.

If an SSH result is unknown after a write, inspect runtime and archive
state before retrying. Multi-target publish is sequential, not atomic.
A partial failure is reported as incomplete; there is no automatic undo
of already completed actions on other targets.

### New managed installation — local command

Only installs with this new helper have these commands directly:

```bash
sudo vpnctl traffic status
sudo vpnctl traffic publication-status
sudo vpnctl traffic reset --confirm-reset
sudo vpnctl traffic publish --confirm-publish
```

Existing `vpnctl` installations remain untouched. Continue using the Mac
fleet command on them, including legacy hosts without vpnctl.

## One-command combined fresh installation (candidate)

Run only on an unused Debian 12 AMD64 VPS with an approved private,
root-owned mode 0600 `server.env` derived from the existing domain-mode
configuration example. Complete the existing DNS/Cloudflare token and
provider firewall prerequisites first. The wrapper never changes provider
firewall rules. Do not invoke it on any of your four running servers.

The supported candidate requires domain-mode ACME TLS, standard ports,
local REALITY fallback 127.0.0.1:9443, the existing exact management
component hashes, no existing VPN/Web/traffic configuration, no nft
binary or nftables config, no active/conflicting firewall manager units,
nf_tables iptables/ip6tables backend, and the exact clean three-package
APT simulation. It does not install or mask a firewall manager to force
a match. Other clean but different VPS images may be refused. The existing
core installer remains available with its historical support boundaries.

Check without mutation:

```bash
sudo bash install-with-traffic.sh --config /root/server.env \
  --quota-bytes 200000000000 --reset-day 1 --timezone UTC --check
```

Quota here is an example of 200 decimal GB. Supply the real confirmed
provider limit and reset policy. For fixed UTC+8 use `Etc/GMT-8`; days
1–28 are supported by the underlying billing model. This check validates
initial gates, not successful issuance, native startup, final package
simulation, installed listeners or native nft execution.

Only after the check and reviewing the initial conditions, authorize:

```bash
sudo bash install-with-traffic.sh --config /root/server.env \
  --quota-bytes 200000000000 --reset-day 1 --timezone UTC --confirm-install
```

The wrapper runs the original core installer, then a local-only gated
managed-layout adapter with exact CD3.3.8 component identity, verified
engine socket ownership, private authenticated APT extraction and native
nft check, then the original checked CD4.7 publisher. The old remote
installation route cannot use the new fresh-only adapter: its strict
fleet policy has no internal fresh flag. The publisher verifies existing
runtime hashes and performs actual HTTPS checks before/after modifications.
No old runtime bytes are changed and no enforcement is enabled. The fresh
installer requires a prepared config rather than a new interactive wizard.

The core and add-ons are separate transactions. If the core fails, its
original rollback runs and traffic does not start. If the meter fails after
the core succeeds, the successful core stays installed, and the meter's
existing owned-only rollback/journal is retained. If the publisher fails,
the core and meter remain. Do not rerun the fresh installer on a partially
successful deployment. Inspect the transaction report, backups and state,
and request a reviewed continuation; the wrapper is not an automatic
resumption/migration tool. In particular, the original CD4.7 fleet planner
does not silently recognize the new fresh adapter. Abrupt interruption or
SSH loss needs independent review.

Once all phases succeed on a disposable/native test target, test ordinary
VPN client traffic, both sampled directions, reset archive, publishing,
three unchanged subscription bodies and actual client bandwidth display.
Repeat on the real fresh provider only after native acceptance. Real
rollover, reboot recovery, provider billing parity and rollback/restore
remain separate tests.

## Offline verification

```bash
bash tests/run-cd48a-tests.sh
```

Execute as ordinary user from verified source. These selected tests use
mocked transactions and private fixtures. They do not access VPSs, run
native traffic writes, configure services, or issue certificates.
The full suite requires additional QR tools and is a separate gate.
See the delivered test report and the prior [CD4.7 final acceptance](CD4.7-FINAL-ACCEPTANCE.md).
