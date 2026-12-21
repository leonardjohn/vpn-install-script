# CD4.9 — Consolidated release candidate and final development review

Date: 2026-12-21 (UTC+8 operator context).

**Status: development/fixture review complete; native fresh-install acceptance
deferred at the operator's request.** This is not a production-certified
fresh installer, a migration or an upgrade for the existing fleet.

## Source provenance

- Published baseline at review: commit `dc31926c313ce1784a67a6f32c37209b396a23df`,
  tree `a370de345e5b9f6492fdeb4cb7e4e8cb8dd4c111`.
- CD4.9A candidate tree `f26f57b242a22a230dce229e3b1d9b7bdf21b917`.
- CD4.9B candidate tree `d6afe127b98a1b81f442e19370caa86a7f10e7dd`.
- CD4.9C candidate tree `04b4e1ee8668a2d8a2e91d0f14a20a1e702cd428`.
- CD4.9D tested candidate tree `532e2da55562d5718f56582c3a805f9e09eba537`.
- Consolidation changes documentation only relative to the exact CD4.9D
  candidate, including this record, platform support, README, changelog,
  and command reference. No runtime or test code changed at consolidation.
  Final patch and output tree are recorded in the delivery manifest/report.

| Phase | Completed development |
|---|---|
| A | Interactive/unattended provider-neutral one-click combined frontend |
| B | Explicit fresh Debian 13 AMD64 certificate/platform adapter |
| C | Oracle Linux 9 ARM64 narrow native nft/RPM/SELinux integration |
| D | IPv4-only/private-CA fresh path and verified IP subscription identity |

Earlier phase documents preserve historical scope. Use this consolidated
document first, then the detailed mode/platform guide when needed.

## Matrix and scope

| OS / architecture | Domain mode | IPv4-only mode | Native acceptance |
|---|---|---|---|
| Debian 12 AMD64 | Candidate | Candidate | Deferred |
| Debian 13 AMD64 | Candidate | Candidate | Deferred |
| Oracle Linux 9 ARM64 (9.x) | Narrow candidate | Narrow candidate | Deferred |
| Other OS/architecture | Refused | Refused | Not in scope |

Platform check establishes only OS/version/architecture candidacy.
Provider brand does not guarantee eligibility. The new VPS needs the
standard protocol ports, systemd, trusted package repositories, Python
3.9+ at /usr/bin/python3 and authenticated SSH/independent console access.
The combined installer deliberately refuses existing managed or legacy
deployments, conflicting services, traffic state or unsupported firewall
baselines. Keep all provider and SSH safeguards intact.

- Debian requires the reviewed nf_tables iptables/ip6tables baseline, no
  nft executable/manager/config and a clean package simulation for its
  isolated nft dependencies; existing arbitrary firewall managers are
  not yet accepted.
- Oracle requires a preinstalled validated native AArch64 nftables RPM,
  approved iptables state and recognized firewall managers absent or
  inactive and disabled/masked, and eligible trusted package repositories
  including QR dependencies. Actual SELinux behavior is pending native
  acceptance. Never disable firewall/SELinux protections for eligibility.
- The wrapper preserves the pinned core engine versions and standard
  port plan, then adds only a counter table, usage ledger, timer and
  verified subscription publisher. It does not automate provider
  firewall changes or import provider usage. Its fresh meter is
  accounting/display-only: no hard enforcement is armed.

## Future installation (after eligibility review)

Run from verified source on a disposable new VPS, not an existing server:

```bash
bash install-vpn.sh --platform-check
sudo bash install-vpn.sh --check
sudo bash install-vpn.sh
```

The second command is preflight only (including an external TLS probe in
IPv4 mode); the third repeats checks and requires entering INSTALL after
review. It executes core, then counter, then publisher. If a later phase
fails, a successful earlier phase may remain installed. Do not rerun
the fresh installer over retained state; inspect owner-specific recovery
journals first.

Choose private unattended inputs as follows:

| Mode | Protected example to adapt |
|---|---|
| Debian 12/13 domain | `config/server-cd49a.env.example` |
| Oracle 9 domain | `config/server-cd49c-oracle.env.example` |
| Any eligible IPv4 | `config/server-cd49d-ipv4.env.example` (Oracle reserves 9000 instead of 9443) |

Keep the actual root-owned single-link mode 0600 config and any
Cloudflare token outside the Git checkout, under a trusted private parent.
Use literal KEY=value entries. Do not commit secrets. Domain mode
requires valid DNS/ACME setup with apex or single-label wildcard names
and a local fallback (9443 Debian, 9000 Oracle). See
[domain guide and Oracle gates](CD4.9C-ORACLE9.md). IPv4 mode requires
the assigned public IPv4, independently verified external DNS REALITY
target/SNI, private CA, and unused fallback reservation. See
[IPv4 guide and client CA trust](CD4.9D-IPV4.md).

For unattended preflight and installation, supply exact provider quota
and reset schedule. For illustration, 1500 decimal GB resetting at
00:00 on the 20th UTC+8:

```bash
sudo bash install-vpn.sh --config /root/vpn-new.env \
  --quota-bytes 1500000000000 --reset-day 20 --timezone Etc/GMT-8 --check
# Only after approved preflight on a disposable target:
sudo bash install-vpn.sh --config /root/vpn-new.env \
  --quota-bytes 1500000000000 --reset-day 20 --timezone Etc/GMT-8 --confirm-install
```

These are examples, not provider defaults. UTC+8 is represented by
`Etc/GMT-8` (IANA reversed sign). No existing billing policy is modified.

## Operations after installation

From the target use `sudo vpnctl health`, `sudo vpn-sub urls` (private),
`sudo vpnctl traffic status`, and `sudo vpnctl traffic publication-status`.
Manual reset requires `sudo vpnctl traffic reset --confirm-reset`, and
publication refresh separately requires
`sudo vpnctl traffic publish --confirm-publish`. Reset archives old
counters and retains the billing calendar; it does not reset the
provider's bandwidth meter. The newer counter-only backend has no
quota-gate reset-check or release command.

From a Mac checkout, the unified `vpn-toolkit.sh --traffic` interface
remains available for recognized existing CD4.5 and CD4.7 backends, plus
the new approved variant identities. No install on the existing hosts is
required to use that interface. CD4.5 status reads a saved ledger;
CD4.7 status samples. CD4.5 reset-check is non-sampling; authorized
manual reset is separate from quota release. See
[Command Reference](COMMAND-REFERENCE.md) and
[CD4.8A/B existing-fleet final acceptance](CD4.8AB-FINAL-ACCEPTANCE.md).

The existing four-host live acceptance is historical, not a new test
of this expanded fresh installer. Publishing a source patch alone
does not modify runtime files, quotas, certificates, DNS, services
or firewall policy on any deployed host.

## Actual fixture results

Reconstructed the exact CD4.9D tree from the published baseline and
re-ran `bash tests/run-cd49d-tests.sh` as an ordinary user in the
Debian 13 AMD64 development workspace (not a deployed VPS).

| Selected tests | Passed | Failed |
|---|---:|---:|
| Prior selected CD4.9C regression suite | 466 | 0 |
| IPv4-specific CD4.9D suite (system Python 3.13) | 40 | 0 |
| Total, 17 unittest suites | **506** | **0** |

Shell and Python grammar checks passed. Actual isolated loopback TLS
tests verified IP SAN, CA pin and token/header behavior with both
publisher variants; negative tests rejected wrong IP, wrong or extra
CA, wrong configured identity and unexpected Nginx alias. Native
firewall writes, package installation and SELinux commands in fixtures
were simulated. This is not a live client, actual native Oracle test
or full repository/QR integration run. No SSH to production or cloud
provider changes were made in the consolidation.

## Pending acceptance checklist

For **each** eligible platform/mode pair, use a disposable new host,
snapshot/recovery access and appropriate client software:
- [ ] Native clean-host gates and dependency availability, no unrelated
  firewall/SSH changes.
- [ ] Core installation and pinned binary identity, correct config and
  protocol listeners, independent SSH availability.
- [ ] Domain certificate issuance/renewal or IPv4 CA trust, IP SAN, leaf
  renewal with the same issuer, actual client identity verification.
- [ ] All expected client profiles connect; upload/download tests increase
  the VPN-port ledger only, wrong token remains protected.
- [ ] Publisher/collector timers, manual reset/secure archive and
  unchanged billing calendar; scheduled rollover and reboot persistence.
- [ ] Tested failure/rollback path; provider billing comparison without
  assuming VPN-port bytes equal provider traffic.

The historical `vpnctl ports` helper can report an intentionally unused
fallback as missing in IPv4 mode. Do not open it to satisfy that helper;
use health, traffic status, and independent listener checks. Actual
private-CA client support, safe CA/IP migration, full application-level
acceptance, CD4.5 blocked-release and independent CD4.5 live TLS checks
remain pending. Full native acceptance has **not** been performed.
