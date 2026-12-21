# CD4.9A — Provider-neutral combined fresh installer (candidate)

> Historical CD4.9A platform scope. [CD4.9B](CD4.9B-DEBIAN13.md) extends the combined frontend to Debian 13 amd64; native acceptance for both remains pending.

Published base commit: `dc31926c313ce1784a67a6f32c37209b396a23df`.
Base tree: `a370de345e5b9f6492fdeb4cb7e4e8cb8dd4c111`.

## What this increment changes

The new `install-vpn.sh` provides a provider-neutral interactive wizard
and a noninteractive mode, wrapping the CD4.8A/B combined fresh
coordinator and its existing core/traffic/publisher transactions.
No existing core, engine, certificate, subscription, traffic runtime,
quota enforcement or management-upgrade code is changed. The existing
fleet CLI and server-local commands retain the accepted syntax. In
particular, this does not modify existing VPSs or migrate their ledgers.

**Candidate only:** Debian 12 AMD64, domain-mode ACME, a local REALITY
fallback at 127.0.0.1:9443 and the existing standard port set. Debian 13,
Oracle Linux, IPv4-only mode and custom ports are refused by this combined
entry point until their separate native acceptance paths are implemented.
The original core installer retains its previous scope, including its
separate Oracle and IPv4 deployment paths; it is not replaced.

## Prerequisites and safety controls

- A new, disposable Debian 12 AMD64 VPS with Python 3, systemd, SSH key
  access and independent recovery-console access. The combined
  preflight requires the existing CD4.8A narrow firewall/dependency
  baseline: no existing VPN/Web/traffic services or state, no native nft
  executable/config, nf_tables iptables/ip6tables backend, no conflicting
  firewall units, a known default interface and free standard ports.
  A clean image can still be refused; do not uninstall packages or
  disable a firewall simply to pass the gate.
- An owned Cloudflare zone and DNS-only A records for the selected VPN,
  TLS/REALITY and subscription hostnames, pointing to that VPS. The
  command does not create DNS records or alter cloud or host firewall
  policy. Allow the required ports through your provider and host firewall,
  restricting SSH as appropriate. The three hostnames suggested by the
  wizard use a unique supplied label, not a provider preset.
- A pre-existing protected Cloudflare token file containing an unquoted
  literal `CF_Token=...` line, root-owned mode 0600, single-link regular
  file under root-owned non-writable-by-other-users parents. Do not paste
  a token into a command or include it in source control. Local syntax is
  checked before any installation; the unchanged core performs active
  token/zone verification at certificate issuance. A syntax check is
  not proof of API permissions or DNS propagation.
- All chosen hostnames must be covered by the zone apex or its
  single-label wildcard, which is the certificate the unchanged core
  issues on this path. No existing ACME home, DNS registration manifest,
  VPN config, Apache or Nginx state is adopted.
- Billing requires exact allowance in bytes (decimal GB in the wizard),
  reset day 1–28, and an explicit IANA timezone. Fixed UTC+8 is
  `Etc/GMT-8`; the sign follows the IANA Etc/GMT convention.
  CD4.7 counter-only accounting begins at installation, not the
  provider's historical usage; hard quota enforcement is not enabled.

## Use the installer

From a verified extracted source directory **on the disposable VPS**:

```bash
bash install-vpn.sh --platform-check
```

This detects the platform without root or a provider alias and prints a
structured platform report. `candidate: true` does not establish
native readiness. Unsupported platforms exit nonzero. Python 3 must
already be installed from the target's trusted OS repository.

### Interactive

```bash
sudo bash install-vpn.sh
```

The wizard collects the zone, unique node label, explicit hostnames,
Cloudflare token path, optional email, congestion control, allowance,
reset day and timezone. It runs initial gates, prints the selected policy
and next reset, then asks for the exact word `INSTALL`. Any other
answer cancels; no core or add-on transaction starts. Use
`sudo bash install-vpn.sh --check` to use the same interactive questions
but stop after initial preflight. This does not install packages,
contact Cloudflare, change firewall/services or issue certificates.
A private temporary configuration is created and removed.

### Noninteractive

Copy the neutral example outside Git and edit it as root:

```bash
sudo install -m 0600 config/server-cd49a.env.example /root/server-cd49a.env
sudoedit /root/server-cd49a.env
```

Replace the example zone/hostnames and ensure the required DNS and token
prerequisites. The configuration must contain literal unquoted KEY=value
fields and be a root-owned, mode 0600 regular file with trusted parents.
Do not add tokens directly. All standard protocol ports and fixed
parameters in the example are required. A 200 decimal GB example:

```bash
sudo bash install-vpn.sh --config /root/server-cd49a.env \
  --quota-bytes 200000000000 --reset-day 1 --timezone UTC --check
```

Only on the approved disposable VPS after reviewing that report:

```bash
sudo bash install-vpn.sh --config /root/server-cd49a.env \
  --quota-bytes 200000000000 --reset-day 1 --timezone UTC --confirm-install
```

Example parameters are not defaults for new providers. Supply the
confirmed allowance and reset boundary. No installation is authorized
without an interactive confirmation or explicit noninteractive flag.
The private config is snapshotted to prevent changes by other users
between validation and use. The entry point serializes its own
installations under a root-owned lock and revalidates initial gates
before dispatch. Do not concurrently invoke the older standalone
installers; they have their own lock.

## Transaction and final checks

The underlying core installer installs pinned binaries, certificate
automation, engines, subscriptions and management tools. It is followed
by the isolated CD4.7 meter and CD4.7 subscription publisher. Each
transaction retains its prior validation, backup/rollback boundary and
native checks. If a later phase fails, the already successful core
and/or meter are retained. Core rollback may retain OS packages, service
accounts and verified binaries. This is NOT whole-machine atomic
rollback and not an automatic resume or repair tool.

After native phases report success, the new front end validates the
installed billing policy, three management symlinks, `vpnctl health`,
the installed `vpnctl traffic status` and
`vpnctl traffic publication-status`. Completion requires the CD4.7
runtime, active sampler/publisher timers, meter, correct allowance and
reset boundary, three verified profiles, live HTTPS loopback and
wrong-token protection. Small publication lag is allowed. Provider
usage is not imported. A boundary rollover or verification failure can
result in an incomplete outcome even after installation has succeeded;
inspect the native reports before any action. Never rerun fresh
installation over a successful or partial deployment.

The new front end's final report is `schema: cd4.9a-deploy-v1`,
`action: install`, `complete: true`. Earlier component/check reports
are not the final result. Native logs may contain deployment hostnames
or other operational details; protect logs and never paste secrets.

## Native acceptance runbook (pending)

1. Run platform detection and initial check on a new isolated Debian
   12 VPS. Review the output before authorizing writes.
2. Confirm DNS-only resolution, provider firewall, protected token and
   independent SSH/console.
3. Run the confirmed install. Preserve the phase reports privately.
4. Confirm `sudo vpnctl health`, `sudo vpnctl traffic status`,
   `sudo vpnctl traffic publication-status`, and
   `sudo vpn-sub urls` locally (the last command exposes private URLs).
5. Test normal client traffic and all intended protocols, confirm
   upload/download growth, refresh the subscription and verify displayed
   allowance. On this disposable target, run a separately confirmed
   manual reset, verify the archive and new traffic. Test a separately
   approved reboot and billing-boundary behavior.
6. Record native acceptance/failures before promoting this candidate.
   No active production server should be used as a new-install test.

See [command reference](COMMAND-REFERENCE.md), [original combined
coordinator](CD4.8A-UNIFIED.md), and [CD4.8A/B acceptance](CD4.8AB-FINAL-ACCEPTANCE.md).

## Offline development verification

```bash
bash tests/run-cd49a-tests.sh
```

Run as an ordinary user, not root. Tests use fixtures and mock native
writes. They are not proof of live ACME issuance, native dependency
availability, live VPN connectivity, rollback on a real VPS, or actual
provider billing. The new entry point is opt-in and is not deployed
automatically on existing hosts.
