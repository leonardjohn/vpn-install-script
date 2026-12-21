# CD4.9C — Oracle Linux 9 ARM64 combined fresh-install candidate

Historical domain-mode scope below. CD4.9D subsequently adds a fresh-only
[IPv4/private-CA candidate](CD4.9D-IPV4.md) with this same Oracle gate.

Base: published commit `dc31926c313ce1784a67a6f32c37209b396a23df`
(tree `a370de345e5b9f6492fdeb4cb7e4e8cb8dd4c111`).
This candidate extends CD4.9A/B; no existing VPS deployment or remote
Git repository is modified. The user explicitly deferred native fresh-install testing.

| Platform | Combined installer | Local REALITY fallback |
|---|---|---|
| Debian 12 AMD64 | CD4.9A candidate | 127.0.0.1:9443 |
| Debian 13 AMD64 | CD4.9B candidate | 127.0.0.1:9443 |
| Oracle Linux 9 ARM64 (9.x) | CD4.9C candidate | 127.0.0.1:9000 |
| Other OS or architecture; IPv4-only combined | Not yet supported | — |

All three combined options require **native acceptance**, not merely the
platform-check passing. Domain mode, the standard eight VPN protocols and
three token-protected subscription profiles are retained. Provider billing
usage is not imported. The new meter is counter-only, with configurable
monthly billing day/timezone and manual reset archives; it does not arm
hard quota enforcement.

## Oracle prerequisites — narrow first candidate

- A genuinely unused OL9 ARM64 VPS, Python 3.9 or newer at /usr/bin/python3,
  systemd, independent recovery-console and SSH key access. Existing VPN,
  traffic, Nginx or ACME state is refused. No in-place migration.
- The original Oracle core installer handles trusted DNF packages, pinned
  ARM64 engines, CA verification and narrow SELinux port/file labels. It
  requires qrencode available from already enabled trusted repositories.
  No repository is enabled by this combined wrapper.
- Stock `/usr/sbin/nft` must already be installed, root-owned and verified
  by its owning AArch64 nftables RPM. No DNF installation or private Debian
  package extraction occurs in the traffic phase. Both iptables frontends
  must be absent, or both must be nf_tables with their save tools.
- Active, boot-enabled, unusual, or unverified nftables/firewalld/iptables/
  ip6tables/netfilter-persistent/UFW services are refused. An already
  inactive and disabled/masked service is eligible. **Do not disable a
  firewall to pass this gate.** Default Oracle images may be refused. Safe
  coexistence with active firewall managers is deferred; existing provider
  and host firewall rules are never flushed, altered or bypassed.
- The preconfigured provider/host firewall must allow the desired VPN
  transports and subscription TCP port. Keep the existing SSH policy.
  The local fallback 9000 is not a public port.
- A private root-owned mode 0600 Cloudflare token, controlled zone, and
  DNS-only records pointing to the new host. The example uses one-label
  names under the zone; the existing combined frontend deliberately
  rejects nested names.

## Future deployment workflow (do not run on current Oracle VPS)

From the verified extracted source directly on a new unused host:

```bash
bash install-vpn.sh --platform-check
sudo bash install-vpn.sh --check
sudo bash install-vpn.sh
```

The platform check is read-only and does not prove native prerequisites.
The second command checks the interactive inputs and current host; the
third repeats all gates and requires typing INSTALL. For unattended mode,
copy `config/server-cd49c-oracle.env.example` outside the repository as a
private regular root-owned mode 0600 config, edit it with your own values,
and supply explicit billing policy:

```bash
sudo bash install-vpn.sh --config /root/vpn-new.env \
  --quota-bytes 10000000000000 --reset-day 1 --timezone UTC --check
# Only after an eligible unused host and deliberate approval:
sudo bash install-vpn.sh --config /root/vpn-new.env \
  --quota-bytes 10000000000000 --reset-day 1 --timezone UTC --confirm-install
```

The numerical quota is an example, not a provider default. The wizard
sets fallback 9000 on Oracle, and config validation refuses the Debian
fallback on Oracle or vice versa. Use the exact provider billing policy.

## Transaction design

1. Core installer uses the existing Oracle adapter and unchanged four
   managed component source hashes. A failure stops before meter actions.
2. The fresh-only planner requires exact management identity, standard
   protocol listeners, expected config paths, absent ledger/table and
   active core/renewal services. The native meter transaction reads the
   RPM inventory, verifies the native executable, takes a stateless
   unrelated ruleset snapshot, confirms a native dry run, applies only
   its isolated counter table, initializes the ledger and verifies the
   minute timer. It compares unrelated rules and RPM state again. Backups
   are root-private under /var/lib/vpn-cd47c-<uuid> (not Debian's
   /var/backups). Any rollback removes only proven owned state/table.
3. The Oracle-only publisher derives exact, digest-pinned variants from
   unchanged CD4.7D source. Python 3.9-compatible Optional annotations
   replace runtime union annotations. Loopback HTTPS verifies the Oracle
   system CA at /etc/pki/tls/certs/ca-bundle.crt, hostname and authenticated
   profile responses. The root-only include is
   /etc/nginx/conf.d/vpn-toolkit-usage.inc (outside the *.conf auto-load
   glob); it is inserted only inside the three token-protected locations.
   Targeted restorecon and matchpathcon verify its policy-default label
   when SELinux is enabled; existing atomic refresh preserves extended
   labels. The rollback removes only its verified owned include and
   restores the original Nginx configuration. No global CA symlink or
   SELinux disablement.
4. The unified controller adds a strict alternate hash pair guarded by
   Oracle OS, architecture and the fresh adapter metadata. The original
   CD4.5 and CD4.7D source identities remain recognized. Mixed pairs
   fail closed. Local and fleet CLI schema/command syntax is unchanged.

All phases have individual recovery boundaries. If a later phase fails,
the successful earlier phase remains installed; inspect the private
journal and **do not blindly rerun fresh install**. Legacy CD4.7 fleet
installation commands are not Oracle migration commands; manage the new
candidate through unified `vpnctl traffic` or `vpn-toolkit.sh --traffic`.

## Acceptance still pending

On a disposable, eligible native ARM64 host, perform native RPM and SELinux
readback, DNF/QR availability, full pinned binary and ACME issuance,
Nginx stable startup and fallback TLS, nft dry run and application,
unrelated firewall rules comparison, live external client upload/download,
both timers, all three profiles, wrong-token denial, archive/reset and
follow-up sampling, renewal and reboot persistence. Validate the next
billing boundary separately. Confirm all firewall guards on the actual
image. Do not claim acceptance based on fixture success.

Regression: `bash tests/run-cd49c-tests.sh` as an ordinary user in an
isolated development workspace. See the package test report and log for
the exact tested tree. Native Oracle ARM64, Python 3.9 execution, SELinux
enforcement, actual RPM verification and native fresh installs are not
tested in this delivery. IPv4-only combined support is the next proposed
increment.
